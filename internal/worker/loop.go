package worker

import (
	"context"
	"encoding/json/jsontext"
	"fmt"
	"strings"
	"time"

	"rail/internal/inference"
	"rail/internal/plan"
	"rail/internal/verifier"
	"rail/internal/workspace"
)

const (
	maxProseNudges   = 2
	defaultMaxTurns  = 40
	defaultKeepTools = 3
)

// Client is the minimal inference contract required by the worker loop.
type Client interface {
	StreamChat(ctx context.Context, req inference.ChatRequest) (*inference.ChatResponse, error)
}

// AttemptRecord summarizes one attempt for SQLite persistence and escalation packets.
type AttemptRecord struct {
	AttemptNum  int
	Effort      inference.ReasoningEffort
	Outcome     verifier.Outcome
	Hypothesis  string
	ErrorHash   string
	ErrorTail   string
	DiffStat    string
	TurnsUsed   int
	Blocked     *BlockedSignal
	GateResult  *verifier.GateResult
	PauseReason string
	StartedAt   time.Time
	FinishedAt  time.Time
}

// StepResult is returned by Loop.RunStep.
type StepResult struct {
	Outcome     verifier.Outcome
	PauseReason string
	LastGate    *verifier.GateResult
	Blocked     *BlockedSignal
	Attempts    []AttemptRecord
	Messages    []inference.Message // Final transcript for redacted artifact persistence
}

// Config configures one worker Loop execution for a single active step.
type Config struct {
	Client             Client
	Router             *ToolRouter
	Step               plan.Step
	ContextItems       []plan.ContextItem
	FileList           []string
	Attempt1Effort     inference.ReasoningEffort
	RetryEffort        inference.ReasoningEffort
	MaxFailedAttempt   int
	StartingFailed     int
	StartingAttemptNum int
	StartingIdleResets int
	MaxIdleTurns       int
	MaxTurnsPerAtt     int
	ContextWindow      int
	MaxOutputTokens    int
	PreserveThinking   bool
	InitialErrorTail   string
	InitialDiff        string
	Redact             func(string) string
	OnAttemptStart     func(attemptNum int, effort inference.ReasoningEffort)
	OnUsage            func(attemptNum, turnNum int, usage inference.Usage, latency time.Duration)
	OnAttemptFinish    func(rec AttemptRecord)
	OnTurn             func(attemptNum, turnNum int, toolNames []string)
}

// Loop drives the local 30B-35B coding worker across attempts with effort
// escalation (high -> xhigh), observation masking, loop guards, and Ralph resets.
type Loop struct {
	cfg   Config
	tools []inference.ToolDef
}

// NewLoop constructs a Loop with the canonical lexicographically sorted 6 tools.
func NewLoop(cfg Config) (*Loop, error) {
	if cfg.Client == nil {
		return nil, fmt.Errorf("worker: Client must not be nil")
	}
	if cfg.Router == nil {
		return nil, fmt.Errorf("worker: Router must not be nil")
	}
	if cfg.Attempt1Effort == "" {
		cfg.Attempt1Effort = inference.EffortHigh
	}
	if cfg.RetryEffort == "" {
		cfg.RetryEffort = inference.EffortXHigh
	}
	if cfg.MaxFailedAttempt <= 0 {
		cfg.MaxFailedAttempt = 3
	}
	if cfg.MaxIdleTurns <= 0 {
		cfg.MaxIdleTurns = 3
	}
	if cfg.MaxTurnsPerAtt <= 0 {
		cfg.MaxTurnsPerAtt = defaultMaxTurns
	}
	if cfg.ContextWindow <= 0 {
		cfg.ContextWindow = 131072
	}
	if cfg.MaxOutputTokens <= 0 {
		cfg.MaxOutputTokens = 8192
	}
	return &Loop{
		cfg:   cfg,
		tools: ToolDefs(),
	}, nil
}

// RunStep executes attempts until verify passes, a pause/block/budget condition
// triggers, or ctx is cancelled.
func (l *Loop) RunStep(ctx context.Context) StepResult {
	var (
		result           StepResult
		failedCount      = l.cfg.StartingFailed
		noChangeResets   int
		lastErrHash      string
		errRepeatCount   int
		failedHypotheses []string
		lastErrTail      string
		resetNext        bool
	)

	softBudget := max((l.cfg.ContextWindow-l.cfg.MaxOutputTokens)*70/100, 8192)
	attemptNum := max(failedCount, l.cfg.StartingAttemptNum)
	idleResets := l.cfg.StartingIdleResets
	if l.cfg.InitialErrorTail != "" && attemptNum > 0 {
		lastErrTail = verifier.TruncateHeadTailUTF8(l.cfg.InitialErrorTail, verifier.RalphErrorTailBytes)
	}
	useInitialDiff := attemptNum > 0 && l.cfg.InitialDiff != ""

	for failedCount < l.cfg.MaxFailedAttempt {
		if ctx.Err() != nil {
			result.Outcome = verifier.OutcomeInterrupted
			result.PauseReason = "interrupted"
			return result
		}

		attemptNum++
		effort := l.cfg.Attempt1Effort
		if attemptNum > 1 || resetNext {
			effort = l.cfg.RetryEffort
		}

		var brief string
		if !resetNext && attemptNum == 1 && lastErrTail == "" {
			initDiff := l.cfg.InitialDiff
			if len(l.cfg.Router.ExcludePaths) > 0 {
				initDiff = filterExcludedDiffSections(initDiff, l.cfg.Router.ExcludePaths)
			}
			if l.cfg.Redact != nil {
				initDiff = l.cfg.Redact(initDiff)
			}
			brief = BuildStepBriefWithContext(l.cfg.Step, l.cfg.FileList, l.cfg.ContextItems, 200, l.cfg.InitialErrorTail, initDiff)
		} else {
			dir := l.cfg.Router.WorktreeRoot.Dir()
			diffStat, _ := workspace.DiffStatVsHead(ctx, dir)
			var currentDiff string
			if useInitialDiff {
				currentDiff = l.cfg.InitialDiff
				useInitialDiff = false
			} else {
				currentDiff, _ = workspace.DiffVsHead(ctx, dir, "", false, true)
			}
			if len(l.cfg.Router.ExcludePaths) > 0 {
				currentDiff = filterExcludedDiffSections(currentDiff, l.cfg.Router.ExcludePaths)
			}
			if l.cfg.Redact != nil {
				currentDiff = l.cfg.Redact(currentDiff)
			}
			currentDiff = truncateUTF8Prefix(strings.TrimSpace(currentDiff), maxBriefDiffBytes, "\n... [diff truncated]")
			repeatedHash := ""
			if errRepeatCount >= 2 {
				repeatedHash = lastErrHash
			}
			brief = BuildRalphResetBrief(l.cfg.Step, l.cfg.FileList, l.cfg.ContextItems, diffStat, currentDiff, repeatedHash, lastErrTail, failedHypotheses)
			resetNext = false
		}

		msgs := []inference.Message{
			{Role: "system", Content: SystemPrompt},
			{Role: "user", Content: brief},
		}

		if l.cfg.OnAttemptStart != nil {
			l.cfg.OnAttemptStart(attemptNum, effort)
		}
		rec := l.runAttempt(ctx, attemptNum, effort, &msgs, softBudget)
		result.Attempts = append(result.Attempts, rec)
		result.Messages = msgs
		if rec.GateResult != nil {
			result.LastGate = rec.GateResult
		}
		if l.cfg.OnAttemptFinish != nil {
			l.cfg.OnAttemptFinish(rec)
		}

		switch rec.Outcome {
		case verifier.OutcomePassed:
			result.Outcome = verifier.OutcomePassed
			return result

		case verifier.OutcomeInterrupted:
			result.Outcome = verifier.OutcomeInterrupted
			result.PauseReason = "interrupted"
			return result

		case verifier.OutcomeBlocked:
			result.Outcome = verifier.OutcomeBlocked
			result.PauseReason = "worker_blocked"
			result.Blocked = rec.Blocked
			return result

		case verifier.OutcomeInfraError, verifier.OutcomeFlaky:
			result.Outcome = rec.Outcome
			result.PauseReason = rec.PauseReason
			if result.PauseReason == "" && rec.GateResult != nil {
				result.PauseReason = rec.GateResult.PauseReason
			}
			if result.PauseReason == "" {
				if rec.Outcome == verifier.OutcomeInfraError {
					result.PauseReason = verifier.PauseInfraUnavailable
				} else {
					result.PauseReason = verifier.PauseFlakyTestDetected
				}
			}
			return result

		case verifier.OutcomeReset:
			// Idle guard triggered a fresh-context reset. Cap separately from failedCount
			// so in-memory counts match step_states.failed_attempts across restarts.
			idleResets++
			if idleResets >= l.cfg.MaxFailedAttempt {
				result.Outcome = verifier.OutcomeFailed
				result.PauseReason = "max_attempts_exhausted"
				return result
			}
			if rec.Hypothesis != "" {
				failedHypotheses = append(failedHypotheses, rec.Hypothesis)
			}
			resetNext = true
			continue

		case verifier.OutcomeNoChange:
			// no_change costs 0 attempt budget; guard against infinite loops with a separate cap.
			noChangeResets++
			if noChangeResets >= l.cfg.MaxIdleTurns {
				result.Outcome = verifier.OutcomeNoChange
				result.PauseReason = "no_change_loop"
				return result
			}
			if rec.Hypothesis != "" {
				failedHypotheses = append(failedHypotheses, rec.Hypothesis)
			}
			resetNext = true
			continue

		case verifier.OutcomeFailed:
			if rec.GateResult != nil && (rec.GateResult.PauseReason == verifier.PauseScopeViolation || rec.GateResult.PauseReason == verifier.PausePreEditAlreadyPassed) {
				result.Outcome = verifier.OutcomeFailed
				result.PauseReason = rec.GateResult.PauseReason
				return result
			}
			failedCount++
			if rec.Hypothesis != "" {
				failedHypotheses = append(failedHypotheses, rec.Hypothesis)
			}
			if rec.ErrorHash != "" && rec.ErrorHash == lastErrHash {
				errRepeatCount++
			} else {
				lastErrHash = rec.ErrorHash
				errRepeatCount = 1
			}
			if rec.ErrorTail != "" {
				lastErrTail = verifier.TruncateHeadTailUTF8(rec.ErrorTail, verifier.RalphErrorTailBytes)
			}
			// Ralph Loop: fresh-context reset when identical error_hash repeats twice.
			if errRepeatCount >= 2 {
				resetNext = true
			}
		}
	}

	result.Outcome = verifier.OutcomeFailed
	result.PauseReason = "max_attempts_exhausted"
	return result
}

func (l *Loop) runAttempt(
	ctx context.Context,
	attemptNum int,
	effort inference.ReasoningEffort,
	msgs *[]inference.Message,
	softBudget int,
) AttemptRecord {
	rec := AttemptRecord{
		AttemptNum: attemptNum,
		Effort:     effort,
		StartedAt:  time.Now().UTC(),
	}
	defer func() {
		rec.FinishedAt = time.Now().UTC()
		if ds, err := workspace.DiffStatVsHead(ctx, l.cfg.Router.WorktreeRoot.Dir()); err == nil {
			rec.DiffStat = strings.TrimSpace(ds)
		}
	}()

	var (
		proseNudges    int
		idleTurns      int
		unverifiedEdit bool
		lastHypothesis string
		lastFailedEdit struct {
			name string
			args string
		}
	)

	preserve := l.cfg.PreserveThinking
	for turn := 1; turn <= l.cfg.MaxTurnsPerAtt; turn++ {
		if ctx.Err() != nil {
			rec.Outcome = verifier.OutcomeInterrupted
			return rec
		}

		// Batch observation masking before invoking inference.
		masked, _ := MaskOldObservations(*msgs, l.tools, softBudget, defaultKeepTools)
		*msgs = masked

		resp, err := l.cfg.Client.StreamChat(ctx, inference.ChatRequest{
			Messages:         *msgs,
			Tools:            l.tools,
			ReasoningEffort:  effort,
			MaxOutputTokens:  l.cfg.MaxOutputTokens,
			PreserveThinking: &preserve,
		})
		if err != nil {
			if ctx.Err() != nil {
				rec.Outcome = verifier.OutcomeInterrupted
				return rec
			}
			rec.Outcome = verifier.OutcomeInfraError
			rec.PauseReason = verifier.PauseInfraUnavailable
			rec.ErrorTail = err.Error()
			return rec
		}
		rec.TurnsUsed = turn
		if l.cfg.OnUsage != nil {
			l.cfg.OnUsage(attemptNum, turn, resp.Usage, resp.Latency)
		}

		if t := strings.TrimSpace(resp.Content); t != "" {
			lastHypothesis = truncateUTF8Prefix(t, 160, "...")
		}

		assistantMsg := inference.Message{
			Role:             "assistant",
			Content:          resp.Content,
			ReasoningContent: resp.ReasoningContent,
			ToolCalls:        resp.ToolCalls,
		}
		*msgs = append(*msgs, assistantMsg)

		// Truncated output guard -> smaller patch nudge (handles both prose and truncated tool_call JSON).
		if resp.FinishReason == "length" && len(resp.ToolCalls) == 0 {
			idleTurns++
			if idleTurns >= l.cfg.MaxIdleTurns {
				rec.Outcome = verifier.OutcomeReset
				rec.Hypothesis = "repeated length truncation"
				return rec
			}
			*msgs = append(*msgs, inference.Message{
				Role:    "user",
				Content: "Output was truncated (finish_reason=length). Emit a smaller, incremental edit tool call.",
			})
			continue
		}
		if resp.FinishReason == "length" && len(resp.ToolCalls) > 0 {
			hasInvalidJSON := false
			for _, tc := range resp.ToolCalls {
				if !jsontext.Value(tc.Function.Arguments).IsValid() {
					hasInvalidJSON = true
					break
				}
			}
			if hasInvalidJSON {
				for _, tc := range resp.ToolCalls {
					content := "skipped: tool call was not executed because another tool call in this truncated response had invalid JSON arguments"
					if !jsontext.Value(tc.Function.Arguments).IsValid() {
						content = "error: tool call arguments were truncated (finish_reason=length) and are invalid JSON"
					}
					*msgs = append(*msgs, inference.Message{
						Role:       "tool",
						ToolCallID: tc.ID,
						Name:       tc.Function.Name,
						Content:    content,
					})
				}
				idleTurns++
				if idleTurns >= l.cfg.MaxIdleTurns {
					rec.Outcome = verifier.OutcomeReset
					rec.Hypothesis = "repeated length truncation"
					return rec
				}
				*msgs = append(*msgs, inference.Message{
					Role:    "user",
					Content: "Tool call arguments were truncated (finish_reason=length). Emit a smaller edit.",
				})
				continue
			}
		}

		// Prose turn guard.
		if len(resp.ToolCalls) == 0 {
			if unverifiedEdit {
				// Auto-dispatch verify when prose follows edits.
				gr, err := l.cfg.Router.Verifier.RunGate(ctx, "", 0)
				if err != nil {
					if ctx.Err() != nil {
						rec.Outcome = verifier.OutcomeInterrupted
						return rec
					}
					rec.Outcome = verifier.OutcomeInfraError
					rec.PauseReason = verifier.PauseInfraUnavailable
					rec.ErrorTail = err.Error()
					return rec
				}
				rec.GateResult = gr
				rec.Hypothesis = lastHypothesis
				rec.ErrorHash = gr.ErrorHash
				rec.ErrorTail = gr.ErrorTail
				rec.Outcome = gr.Outcome
				return rec
			}
			proseNudges++
			idleTurns++
			if proseNudges > maxProseNudges || idleTurns >= l.cfg.MaxIdleTurns {
				rec.Outcome = verifier.OutcomeReset
				rec.Hypothesis = "stalled in prose without edits or tool calls"
				return rec
			}
			*msgs = append(*msgs, inference.Message{
				Role:    "user",
				Content: "Call a tool (search, read, edit, diff, verify, or blocked) instead of replying with prose.",
			})
			continue
		}

		proseNudges = 0
		toolNames := make([]string, 0, len(resp.ToolCalls))
		editFailedInTurn := false
		didProgress := false
		var lastGate *verifier.GateResult

		for _, tc := range resp.ToolCalls {
			toolNames = append(toolNames, tc.Function.Name)

			// Same-turn verify guard: short-circuit verify if an edit failed earlier in the same turn.
			if tc.Function.Name == "verify" && editFailedInTurn {
				*msgs = append(*msgs, inference.Message{
					Role:       "tool",
					ToolCallID: tc.ID,
					Name:       tc.Function.Name,
					Content:    "skipped: an earlier edit in this turn failed; fix the edit before calling verify",
				})
				continue
			}

			out := l.cfg.Router.DispatchTool(ctx, tc)
			content := out.Content
			if tc.Function.Name == "edit" {
				if out.EditOK {
					lastFailedEdit.name = ""
					lastFailedEdit.args = ""
					unverifiedEdit = true
					didProgress = true
					// Any edit after a verify in the same turn invalidates the prior gate pass.
					lastGate = nil
				} else {
					editFailedInTurn = true
					if lastFailedEdit.name == tc.Function.Name && lastFailedEdit.args == tc.Function.Arguments {
						content += "\n[hint: identical edit failed again — inspect the error or target line range before retrying]"
					}
					lastFailedEdit.name = tc.Function.Name
					lastFailedEdit.args = tc.Function.Arguments
				}
			}
			*msgs = append(*msgs, inference.Message{
				Role:       "tool",
				ToolCallID: tc.ID,
				Name:       tc.Function.Name,
				Content:    content,
			})

			if out.Blocked != nil {
				rec.Outcome = verifier.OutcomeBlocked
				rec.Blocked = out.Blocked
				rec.Hypothesis = lastHypothesis
				return rec
			}
			if tc.Function.Name == "verify" && out.GateResult != nil {
				lastGate = out.GateResult
				unverifiedEdit = false
				didProgress = true
			}
		}

		if l.cfg.OnTurn != nil {
			l.cfg.OnTurn(attemptNum, turn, toolNames)
		}

		if lastGate != nil {
			rec.GateResult = lastGate
			rec.Hypothesis = lastHypothesis
			rec.ErrorHash = lastGate.ErrorHash
			rec.ErrorTail = lastGate.ErrorTail
			if lastGate.Outcome == verifier.OutcomePassed {
				// Prevent verify_only from bypassing a configured regression_cmd.
				if len(l.cfg.Step.RegressionCmd) > 0 && !lastGate.RegressionRan {
					unverifiedEdit = true
					*msgs = append(*msgs, inference.Message{
						Role:    "user",
						Content: "verify_only passed, but regression_cmd is required for step completion. Call verify with command_id=null.",
					})
					continue
				}
				rec.Outcome = verifier.OutcomePassed
				return rec
			}
			if lastGate.Outcome == verifier.OutcomeInterrupted {
				rec.Outcome = verifier.OutcomeInterrupted
				return rec
			}
			if lastGate.Outcome == verifier.OutcomeInfraError || lastGate.Outcome == verifier.OutcomeFlaky {
				rec.Outcome = lastGate.Outcome
				return rec
			}
			if lastGate.Outcome == verifier.OutcomeFailed {
				rec.Outcome = verifier.OutcomeFailed
				return rec
			}
			// OutcomeNoChange keeps the attempt going until idle guard triggers.
		}

		if didProgress {
			idleTurns = 0
		} else {
			idleTurns++
			if idleTurns >= l.cfg.MaxIdleTurns {
				rec.Outcome = verifier.OutcomeReset
				rec.Hypothesis = fmt.Sprintf("idle for %d consecutive turns", idleTurns)
				return rec
			}
		}
	}

	rec.Outcome = verifier.OutcomeReset
	rec.Hypothesis = fmt.Sprintf("reached max %d turns without completing verify", l.cfg.MaxTurnsPerAtt)
	return rec
}
