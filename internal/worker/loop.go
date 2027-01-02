package worker

import (
	"context"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"fmt"
	"path"
	"slices"
	"strings"
	"time"

	"rail/internal/inference"
	"rail/internal/plan"
	"rail/internal/verifier"
	"rail/internal/workspace"
)

const (
	maxProseNudges      = 2
	defaultMaxTurns     = 64
	defaultKeepTools    = 6
	exploreNudgeTurn    = 16
	maxExploreTurns     = 32
	maskTriggerPct      = 75
	maskTargetPct       = 55
	maxTrackedReadEdits = 16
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
	Messages    []inference.Message
}

// Config configures one worker Loop execution for a single active step.
type Config struct {
	Client                 Client
	Router                 *ToolRouter
	Step                   plan.Step
	ContextItems           []plan.ContextItem
	FileList               []string
	Attempt1Effort         inference.ReasoningEffort
	RetryEffort            inference.ReasoningEffort
	MaxFailedAttempt       int
	StartingFailed         int
	StartingAttemptNum     int
	StartingIdleResets     int
	StartingNoChangeResets int
	MaxIdleTurns           int
	MaxTurnsPerAtt         int
	ContextWindow          int
	MaxOutputTokens        int
	PreserveThinking       bool
	InitialErrorTail       string
	InitialDiff            string
	Redact                 func(string) string
	OnAttemptStart         func(attemptNum int, effort inference.ReasoningEffort)
	OnUsage                func(attemptNum, turnNum int, usage inference.Usage, latency time.Duration)
	OnAttemptFinish        func(rec AttemptRecord)
}

// Loop drives the local 30B-35B coding worker across attempts with in-context
// error repair, effort escalation, hysteresis observation masking, loop guards,
// and fresh-context Ralph resets when identical failures repeat or stalls occur.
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
		cfg.MaxOutputTokens = 16384
	}
	return &Loop{
		cfg:   cfg,
		tools: ToolDefs(),
	}, nil
}

// IsChargeableFailure reports whether a failed outcome counts against max_failed_attempts.
func IsChargeableFailure(outcome verifier.Outcome, gate *verifier.GateResult) bool {
	if outcome != verifier.OutcomeFailed {
		return false
	}
	return gate == nil || (gate.PauseReason != verifier.PauseScopeViolation && gate.PauseReason != verifier.PausePreEditAlreadyPassed)
}

type stepState struct {
	failedCount      int
	attemptNum       int
	idleResets       int
	noChangeResets   int
	lastErrHash      string
	errRepeatCount   int
	lastErrTail      string
	failedHypotheses []string
	useInitialDiff   bool
}

type seenCall struct {
	toolCallID string
	name       string
	targetPath string
}

// RunStep executes attempts until verify passes, a pause/block/budget condition
// triggers, or ctx is cancelled.
//
// On a brand-new verify failure (errRepeatCount == 1), the warm KV-cached
// transcript and pinned reasoning effort are preserved so the model repairs the
// failure in-context without re-reading the repository or flipping effort.
// A fresh-context Ralph reset runs when the same normalized error_hash repeats
// twice, on idle/explore/length stalls, or on no_change resets, escalating
// subsequent warm sessions to RetryEffort.
func (l *Loop) RunStep(ctx context.Context) StepResult {
	var result StepResult
	st := &stepState{
		failedCount:    l.cfg.StartingFailed,
		noChangeResets: l.cfg.StartingNoChangeResets,
		attemptNum:     max(l.cfg.StartingFailed, l.cfg.StartingAttemptNum),
		idleResets:     l.cfg.StartingIdleResets,
	}
	if l.cfg.InitialErrorTail != "" {
		st.lastErrTail = l.redactText(l.cfg.InitialErrorTail)
	}
	st.useInitialDiff = st.attemptNum > 0 && l.cfg.InitialDiff != ""

	usable := max(l.cfg.ContextWindow-l.cfg.MaxOutputTokens, 8192)
	triggerBudget := max(usable*maskTriggerPct/100, 8192)
	targetBudget := max(usable*maskTargetPct/100, 4096)

	for st.failedCount < l.cfg.MaxFailedAttempt {
		if ctx.Err() != nil {
			result.Outcome = verifier.OutcomeInterrupted
			result.PauseReason = verifier.PauseInterrupted
			return result
		}

		brief := l.buildAttemptBrief(ctx, st)
		msgs := []inference.Message{
			{Role: "system", Content: SystemPrompt},
			{Role: "user", Content: brief},
		}

		termOutcome, termReason, termBlocked := l.runWarmSession(ctx, st, &msgs, triggerBudget, targetBudget, &result)
		result.Messages = msgs
		if termOutcome != "" {
			result.Outcome = termOutcome
			result.PauseReason = termReason
			result.Blocked = termBlocked
			return result
		}
	}

	result.Outcome = verifier.OutcomeFailed
	result.PauseReason = verifier.PauseMaxAttemptsExhausted
	return result
}

func (l *Loop) buildAttemptBrief(ctx context.Context, st *stepState) string {
	if st.attemptNum == 0 {
		initDiff := l.sanitizeDiff(l.cfg.InitialDiff)
		return BuildStepBriefWithContext(l.cfg.Step, l.cfg.FileList, l.cfg.ContextItems, defaultBriefMaxFiles, st.lastErrTail, initDiff)
	}
	dir := l.cfg.Router.WorktreeRoot.Dir()
	diffStat, dsErr := workspace.DiffStatVsHeadWithUntracked(ctx, dir, l.cfg.Router.isExcludedFromDiff)
	if dsErr != nil {
		diffStat = fmt.Sprintf("[diff stat unavailable: %v]", dsErr)
	} else {
		diffStat = l.redactText(diffStat)
	}
	var currentDiff string
	if st.useInitialDiff {
		currentDiff = l.sanitizeDiff(l.cfg.InitialDiff)
		st.useInitialDiff = false
	} else {
		var dErr error
		currentDiff, dErr = workspace.DiffVsHeadFiltered(ctx, dir, "", false, true, l.cfg.Router.isExcludedFromDiff)
		if dErr != nil {
			currentDiff = fmt.Sprintf("[diff unavailable: %v]", dErr)
		} else {
			currentDiff = l.redactText(currentDiff)
		}
	}
	repeatedHash := ""
	if st.errRepeatCount >= 2 {
		repeatedHash = st.lastErrHash
	}
	return BuildRalphResetBrief(l.cfg.Step, l.cfg.FileList, l.cfg.ContextItems, diffStat, currentDiff, repeatedHash, st.lastErrTail, st.failedHypotheses)
}

func (l *Loop) sanitizeDiff(diff string) string {
	diff = workspace.StripExcludedDiffsFunc(diff, l.cfg.Router.isExcludedFromDiff)
	return l.redactText(diff)
}

func (l *Loop) redactText(s string) string {
	if l.cfg.Redact != nil {
		return l.cfg.Redact(s)
	}
	return s
}

func (l *Loop) recordAttemptFinish(st *stepState, rec AttemptRecord, result *StepResult) {
	rec.FinishedAt = time.Now().UTC()
	result.Attempts = append(result.Attempts, rec)
	if rec.GateResult != nil {
		result.LastGate = rec.GateResult
	}
	if l.cfg.OnAttemptFinish != nil {
		l.cfg.OnAttemptFinish(rec)
	}
	if rec.Hypothesis != "" && (rec.Outcome == verifier.OutcomeFailed || rec.Outcome == verifier.OutcomeReset || rec.Outcome == verifier.OutcomeNoChange) {
		st.failedHypotheses = append(st.failedHypotheses, rec.Hypothesis)
	}
}

func (l *Loop) startAttemptWithEffort(st *stepState, effort inference.ReasoningEffort) AttemptRecord {
	st.attemptNum++
	if l.cfg.OnAttemptStart != nil {
		l.cfg.OnAttemptStart(st.attemptNum, effort)
	}
	return AttemptRecord{
		AttemptNum: st.attemptNum,
		Effort:     effort,
		StartedAt:  time.Now().UTC(),
	}
}

// runWarmSession runs one KV-cached conversation with reasoning effort pinned
// for the entire session. Returning a non-empty termOutcome terminates RunStep;
// returning "" requests a fresh-context Ralph reset.
func (l *Loop) runWarmSession(
	ctx context.Context,
	st *stepState,
	msgs *[]inference.Message,
	triggerBudget, targetBudget int,
	result *StepResult,
) (termOutcome verifier.Outcome, termReason string, termBlocked *BlockedSignal) {
	effort := l.cfg.RetryEffort
	if st.attemptNum == 0 {
		effort = l.cfg.Attempt1Effort
	}
	rec := l.startAttemptWithEffort(st, effort)
	finishAndReturn := func(outcome verifier.Outcome, reason string, blocked *BlockedSignal) (verifier.Outcome, string, *BlockedSignal) {
		rec.Outcome = outcome
		rec.PauseReason = reason
		rec.Blocked = blocked
		l.recordAttemptFinish(st, rec, result)
		return outcome, reason, blocked
	}

	var (
		proseNudges        int
		idleTurns          int
		exploreTurns       int
		attemptTurn        int
		seenReadCalls      = make(map[string]seenCall)
		unverifiedEdit     bool
		pendingRegression  bool
		lastHypothesis     string
		failedEditKeys     = make(map[string]struct{})
		lastServerPrompt   int
		estAtLastServerUse int
		preserve           = l.cfg.PreserveThinking
	)

	handleGateFailure := func(gr *verifier.GateResult) (done bool, reset bool, out verifier.Outcome, reason string) {
		rec.GateResult = gr
		rec.Hypothesis = lastHypothesis
		rec.ErrorHash = gr.ErrorHash
		rec.ErrorTail = gr.ErrorTail
		rec.PauseReason = gr.PauseReason
		switch gr.Outcome {
		case verifier.OutcomeInterrupted:
			rec.Outcome = verifier.OutcomeInterrupted
			rec.PauseReason = verifier.PauseInterrupted
			l.recordAttemptFinish(st, rec, result)
			return true, false, verifier.OutcomeInterrupted, verifier.PauseInterrupted
		case verifier.OutcomeInfraError, verifier.OutcomeFlaky:
			r := gr.PauseReason
			if r == "" {
				if gr.Outcome == verifier.OutcomeInfraError {
					r = verifier.PauseInfraUnavailable
				} else {
					r = verifier.PauseFlakyTestDetected
				}
			}
			rec.Outcome = gr.Outcome
			rec.PauseReason = r
			l.recordAttemptFinish(st, rec, result)
			return true, false, gr.Outcome, r
		case verifier.OutcomeFailed:
			if !IsChargeableFailure(gr.Outcome, gr) {
				rec.Outcome = verifier.OutcomeFailed
				rec.PauseReason = gr.PauseReason
				l.recordAttemptFinish(st, rec, result)
				return true, false, verifier.OutcomeFailed, gr.PauseReason
			}
			rec.Outcome = verifier.OutcomeFailed
			l.recordAttemptFinish(st, rec, result)
			st.failedCount++
			if gr.ErrorHash != "" && gr.ErrorHash == st.lastErrHash {
				st.errRepeatCount++
			} else {
				st.lastErrHash = gr.ErrorHash
				st.errRepeatCount = 1
			}
			if gr.ErrorTail != "" {
				st.lastErrTail = l.redactText(gr.ErrorTail)
			}
			if st.failedCount >= l.cfg.MaxFailedAttempt {
				return true, false, verifier.OutcomeFailed, verifier.PauseMaxAttemptsExhausted
			}
			// Ralph Loop: fresh-context reset only when identical error_hash repeats twice.
			if st.errRepeatCount >= 2 {
				return false, true, "", ""
			}
			// Keep warm KV-cached transcript and pinned effort on distinct failures.
			rec = l.startAttemptWithEffort(st, effort)
			attemptTurn = 0
			idleTurns = 0
			exploreTurns = 0
			proseNudges = 0
			pendingRegression = false
			lastHypothesis = ""
			clear(failedEditKeys)
			return false, false, "", ""
		default:
			rec.Outcome = verifier.OutcomeInfraError
			rec.PauseReason = verifier.PauseInfraUnavailable
			l.recordAttemptFinish(st, rec, result)
			return true, false, verifier.OutcomeInfraError, verifier.PauseInfraUnavailable
		}
	}

	for attemptTurn < l.cfg.MaxTurnsPerAtt {
		if ctx.Err() != nil {
			return finishAndReturn(verifier.OutcomeInterrupted, verifier.PauseInterrupted, nil)
		}

		estNow := estimateWireMessagesTokens(*msgs, l.tools, preserve)
		curTokens := estNow
		if lastServerPrompt > 0 {
			curTokens = lastServerPrompt + max(0, estNow-estAtLastServerUse)
		}
		masked, maskedIDs, changed := maskOldObservations(*msgs, curTokens, triggerBudget, targetBudget, defaultKeepTools, preserve)
		if len(maskedIDs) > 0 {
			evictSeenByIDs(seenReadCalls, maskedIDs)
		}
		if changed {
			// Force next turn to resync from server-reported prompt_tokens after masking or reasoning eviction.
			lastServerPrompt = 0
		}
		*msgs = masked

		attemptTurn++
		resp, err := l.cfg.Client.StreamChat(ctx, inference.ChatRequest{
			Messages:         *msgs,
			Tools:            l.tools,
			ReasoningEffort:  effort,
			MaxOutputTokens:  l.cfg.MaxOutputTokens,
			PreserveThinking: &preserve,
		})
		if err != nil {
			if ctx.Err() != nil {
				return finishAndReturn(verifier.OutcomeInterrupted, verifier.PauseInterrupted, nil)
			}
			rec.ErrorTail = l.redactText(err.Error())
			return finishAndReturn(verifier.OutcomeInfraError, verifier.PauseInfraUnavailable, nil)
		}
		rec.TurnsUsed = attemptTurn
		if resp.Usage.Source == inference.UsageSourceServer && resp.Usage.PromptTokens > 0 {
			lastServerPrompt = resp.Usage.PromptTokens
			estAtLastServerUse = estimateWireMessagesTokens(*msgs, l.tools, preserve)
		}
		if l.cfg.OnUsage != nil {
			l.cfg.OnUsage(st.attemptNum, attemptTurn, resp.Usage, resp.Latency)
		}

		if t := strings.TrimSpace(resp.Content); t != "" {
			lastHypothesis = verifier.TruncateUTF8Prefix(t, 160, "...")
		}

		*msgs = append(*msgs, inference.Message{
			Role:             "assistant",
			Content:          resp.Content,
			ReasoningContent: resp.ReasoningContent,
			ToolCalls:        resp.ToolCalls,
		})

		if resp.FinishReason == "length" && len(resp.ToolCalls) == 0 {
			idleTurns++
			if idleTurns >= l.cfg.MaxIdleTurns {
				rec.Hypothesis = "repeated length truncation"
				return l.finishResetOutcome(st, &rec, verifier.OutcomeReset, result)
			}
			*msgs = append(*msgs, inference.Message{
				Role:    "user",
				Content: "Output was truncated (finish_reason=length). Emit a smaller, incremental edit tool call.",
			})
			continue
		}
		if resp.FinishReason == "length" && len(resp.ToolCalls) > 0 && hasInvalidToolArgsJSON(resp.ToolCalls) {
			idleTurns++
			exhausted := idleTurns >= l.cfg.MaxIdleTurns
			for i, tc := range resp.ToolCalls {
				content := "skipped: another tool call in this truncated response had invalid JSON arguments"
				if !jsontext.Value(tc.Function.Arguments).IsValid() {
					content = "error: tool call arguments were truncated (finish_reason=length) and are invalid JSON"
				}
				if i == len(resp.ToolCalls)-1 && !exhausted {
					content += "\n[note: emit a smaller edit tool call]"
				}
				*msgs = append(*msgs, inference.Message{
					Role:       "tool",
					ToolCallID: tc.ID,
					Name:       tc.Function.Name,
					Content:    content,
				})
			}
			if exhausted {
				rec.Hypothesis = "repeated length truncation"
				return l.finishResetOutcome(st, &rec, verifier.OutcomeReset, result)
			}
			continue
		}

		if len(resp.ToolCalls) == 0 {
			if unverifiedEdit || pendingRegression {
				gr, gerr := l.cfg.Router.Verifier.RunGate(ctx, "", 0)
				if gerr != nil {
					if ctx.Err() != nil {
						return finishAndReturn(verifier.OutcomeInterrupted, verifier.PauseInterrupted, nil)
					}
					rec.ErrorTail = l.redactText(gerr.Error())
					return finishAndReturn(verifier.OutcomeInfraError, verifier.PauseInfraUnavailable, nil)
				}
				if gr.Outcome == verifier.OutcomePassed {
					rec.GateResult = gr
					rec.Hypothesis = lastHypothesis
					rec.ErrorHash = gr.ErrorHash
					rec.ErrorTail = gr.ErrorTail
					return finishAndReturn(verifier.OutcomePassed, "", nil)
				}
				if gr.Outcome == verifier.OutcomeNoChange {
					rec.GateResult = gr
					rec.Hypothesis = lastHypothesis
					return l.finishResetOutcome(st, &rec, verifier.OutcomeNoChange, result)
				}
				done, reset, out, reason := handleGateFailure(gr)
				if done {
					return out, reason, nil
				}
				if reset {
					return "", "", nil
				}
				unverifiedEdit = false
				pendingRegression = false
				*msgs = append(*msgs, inference.Message{
					Role:    "user",
					Content: fmt.Sprintf("Verification failed (exit=%d):\n%s", gr.ExitCode, verifier.TruncateHeadTailUTF8(l.redactText(gr.ErrorTail), verifier.MaxVerifyOutputBytes)),
				})
				continue
			}
			proseNudges++
			idleTurns++
			if proseNudges > maxProseNudges || idleTurns >= l.cfg.MaxIdleTurns {
				rec.Hypothesis = "stalled in prose without edits or tool calls"
				return l.finishResetOutcome(st, &rec, verifier.OutcomeReset, result)
			}
			*msgs = append(*msgs, inference.Message{
				Role:    "user",
				Content: "Call a tool (search, read, edit, diff, verify, or blocked) instead of replying with prose.",
			})
			continue
		}

		proseNudges = 0
		editFailedInTurn := false
		didProgress := false
		didExplore := false
		var lastGate *verifier.GateResult
		lastToolMsgIdx := -1
		lastVerifyMsgIdx := -1
		for _, tc := range resp.ToolCalls {
			if tc.Function.Name == "verify" && editFailedInTurn {
				*msgs = append(*msgs, inference.Message{
					Role:       "tool",
					ToolCallID: tc.ID,
					Name:       tc.Function.Name,
					Content:    "skipped: an earlier edit in this turn failed; fix the edit before calling verify",
				})
				lastVerifyMsgIdx = len(*msgs) - 1
				continue
			}

			out := l.cfg.Router.DispatchTool(ctx, tc)
			content := out.Content
			switch tc.Function.Name {
			case "edit":
				if out.EditOK {
					clear(failedEditKeys)
					unverifiedEdit = true
					pendingRegression = false
					didProgress = true
					evictSeenForEdit(seenReadCalls, out.EditedPath)
					// Discard a passing or no_change gate when a later edit in the same turn supersedes it.
					if lastGate != nil && (lastGate.Outcome == verifier.OutcomePassed || lastGate.Outcome == verifier.OutcomeNoChange) {
						lastGate = nil
					}
				} else {
					editFailedInTurn = true
					key := canonicalJSONKey(tc.Function.Arguments)
					if _, dup := failedEditKeys[key]; dup {
						content += "\n[hint: this edit already failed in this attempt — call read on the target line range before retrying]"
					} else if len(failedEditKeys) < maxTrackedReadEdits {
						failedEditKeys[key] = struct{}{}
					}
				}
			case "read", "search", "diff":
				callKey := tc.Function.Name + "\x00" + canonicalJSONKey(tc.Function.Arguments)
				if _, dup := seenReadCalls[callKey]; dup {
					content += "\n[hint: identical call already returned earlier in this attempt — use that result or inspect a different path/range]"
				} else if out.OK {
					seenReadCalls[callKey] = seenCall{
						toolCallID: tc.ID,
						name:       tc.Function.Name,
						targetPath: extractToolTargetPath(tc.Function.Name, tc.Function.Arguments),
					}
					didExplore = true
				}
			}
			*msgs = append(*msgs, inference.Message{
				Role:       "tool",
				ToolCallID: tc.ID,
				Name:       tc.Function.Name,
				Content:    content,
			})
			lastToolMsgIdx = len(*msgs) - 1

			if out.Blocked != nil {
				rec.Hypothesis = lastHypothesis
				return finishAndReturn(verifier.OutcomeBlocked, verifier.PauseWorkerBlocked, out.Blocked)
			}
			if tc.Function.Name == "verify" && out.GateResult != nil {
				lastGate = out.GateResult
				lastVerifyMsgIdx = len(*msgs) - 1
				unverifiedEdit = false
				pendingRegression = false
				didProgress = true
			}
		}

		if lastGate != nil {
			if lastGate.Outcome == verifier.OutcomePassed {
				// Prevent verify_only or regression-only from bypassing full verification.
				if len(l.cfg.Step.RegressionCmd) > 0 && !lastGate.RegressionRan {
					pendingRegression = true
					idleTurns++
					if idleTurns >= l.cfg.MaxIdleTurns {
						rec.GateResult = lastGate
						rec.Hypothesis = "repeated non-full verify without running regression_cmd"
						return l.finishResetOutcome(st, &rec, verifier.OutcomeReset, result)
					}
					if lastVerifyMsgIdx >= 0 {
						note := "\n[note: verify_only passed, but regression_cmd is required for step completion. Call verify with command_id=null.]"
						if slices.Equal(lastGate.CommandArgv, l.cfg.Step.RegressionCmd) {
							note = "\n[note: regression passed, but full verify (command_id=null) is required for step completion.]"
						}
						(*msgs)[lastVerifyMsgIdx].Content += note
					}
					continue
				}
				rec.GateResult = lastGate
				rec.Hypothesis = lastHypothesis
				rec.ErrorHash = lastGate.ErrorHash
				rec.ErrorTail = lastGate.ErrorTail
				return finishAndReturn(verifier.OutcomePassed, "", nil)
			}
			if lastGate.Outcome == verifier.OutcomeNoChange {
				// OutcomeNoChange keeps the attempt going until the idle guard triggers.
				idleTurns++
				if idleTurns >= l.cfg.MaxIdleTurns {
					rec.GateResult = lastGate
					rec.Hypothesis = lastHypothesis
					return l.finishResetOutcome(st, &rec, verifier.OutcomeNoChange, result)
				}
				continue
			}
			done, reset, out, reason := handleGateFailure(lastGate)
			if done {
				return out, reason, nil
			}
			if reset {
				return "", "", nil
			}
			// Warm continuation after distinct verify failure: error is already in the tool message.
			continue
		}

		if didProgress {
			idleTurns = 0
			exploreTurns = 0
		} else if didExplore {
			idleTurns = 0
			exploreTurns++
			if exploreTurns == exploreNudgeTurn && lastToolMsgIdx >= 0 {
				(*msgs)[lastToolMsgIdx].Content += fmt.Sprintf("\n[note: you have spent %d turns exploring without editing or verifying. If you have enough context, batch your planned edits now; if missing dependencies or scope conflicts prevent progress, call blocked.]", exploreTurns)
			} else if exploreTurns >= maxExploreTurns {
				rec.Hypothesis = fmt.Sprintf("spent %d consecutive turns exploring without editing or verifying", exploreTurns)
				return l.finishResetOutcome(st, &rec, verifier.OutcomeReset, result)
			}
		} else {
			idleTurns++
			if idleTurns >= l.cfg.MaxIdleTurns {
				rec.Hypothesis = fmt.Sprintf("idle for %d consecutive turns", idleTurns)
				return l.finishResetOutcome(st, &rec, verifier.OutcomeReset, result)
			}
		}
	}

	rec.Hypothesis = fmt.Sprintf("reached max %d turns without completing verify", l.cfg.MaxTurnsPerAtt)
	return l.finishResetOutcome(st, &rec, verifier.OutcomeReset, result)
}

func (l *Loop) finishResetOutcome(st *stepState, rec *AttemptRecord, outcome verifier.Outcome, result *StepResult) (verifier.Outcome, string, *BlockedSignal) {
	rec.Outcome = outcome
	l.recordAttemptFinish(st, *rec, result)
	if outcome == verifier.OutcomeNoChange {
		st.noChangeResets++
		if st.noChangeResets >= l.cfg.MaxIdleTurns {
			return verifier.OutcomeNoChange, verifier.PauseNoChangeLoop, nil
		}
		return "", "", nil
	}
	st.idleResets++
	if st.idleResets >= l.cfg.MaxFailedAttempt {
		return verifier.OutcomeFailed, verifier.PauseIdleLoop, nil
	}
	return "", "", nil
}

func hasInvalidToolArgsJSON(calls []inference.ToolCall) bool {
	for _, tc := range calls {
		if !jsontext.Value(tc.Function.Arguments).IsValid() {
			return true
		}
	}
	return false
}

func canonicalJSONKey(raw string) string {
	val := jsontext.Value(slices.Clone([]byte(raw)))
	if err := val.Canonicalize(); err != nil {
		return raw
	}
	return string(val)
}

func evictSeenByIDs(seen map[string]seenCall, maskedIDs []string) {
	if len(seen) == 0 || len(maskedIDs) == 0 {
		return
	}
	idSet := make(map[string]struct{}, len(maskedIDs))
	for _, id := range maskedIDs {
		if id != "" {
			idSet[id] = struct{}{}
		}
	}
	for k, v := range seen {
		if _, drop := idSet[v.toolCallID]; drop {
			delete(seen, k)
		}
	}
}

func evictSeenForEdit(seen map[string]seenCall, editedPath string) {
	if len(seen) == 0 {
		return
	}
	clean := path.Clean(editedPath)
	for k, v := range seen {
		if v.name == "search" || v.targetPath == "" || v.targetPath == clean {
			delete(seen, k)
		}
	}
}

func extractToolTargetPath(name, rawArgs string) string {
	switch name {
	case "read":
		var args readArgs
		if err := jsonv2.Unmarshal([]byte(rawArgs), &args); err == nil && args.Path != "" {
			return path.Clean(args.Path)
		}
	case "diff":
		var args diffArgs
		if err := jsonv2.Unmarshal([]byte(rawArgs), &args); err == nil && args.Path != nil && *args.Path != "" {
			return path.Clean(*args.Path)
		}
	}
	return ""
}

func estimateWireMessagesTokens(msgs []inference.Message, tools []inference.ToolDef, preserveThinking bool) int {
	total := inference.EstimateMessagesTokens(msgs, tools)
	if preserveThinking {
		return total
	}
	var omittedBytes int
	for _, m := range msgs {
		if m.Role == "assistant" && m.ReasoningContent != "" {
			omittedBytes += len(m.ReasoningContent)
		}
	}
	return max(0, total-int(float64(omittedBytes)/3.5))
}
