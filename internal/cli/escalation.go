package cli

import (
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/charmbracelet/x/ansi"

	"rail/internal/plan"
	"rail/internal/redact"
	"rail/internal/worker"
)

// RunSummary is emitted once to stdout (strictly <= 12 KB) for exit 0, 5, 130, 3, 4.
type RunSummary struct {
	RunID         string   `json:"run_id,omitempty"`
	RequestID     string   `json:"request_id,omitempty"`
	Status        string   `json:"status"`
	ExitCode      int      `json:"exit_code"`
	Branch        string   `json:"branch,omitempty"`
	BaseCommit    string   `json:"base_commit,omitempty"`
	CurrentCommit string   `json:"current_commit,omitempty"`
	CommittedSHAs []string `json:"committed_shas,omitempty"`
	Revision      int      `json:"revision,omitempty"`
	ActiveStep    int      `json:"active_step_index,omitempty"`
	TotalSteps    int      `json:"total_steps,omitempty"`
	PauseReason   string   `json:"pause_reason,omitempty"`
	Message       string   `json:"message,omitempty"`
	Errors        []string `json:"errors,omitempty"`
	NextCmd       string   `json:"next_cmd,omitempty"`
}

// EscalationPacket is the self-contained 1.5K-4K token JSON payload emitted on exit 2.
type EscalationPacket struct {
	RunID           string                `json:"run_id"`
	Revision        int                   `json:"revision"`
	ActiveStepIndex int                   `json:"active_step_index"`
	StepID          string                `json:"step_id"`
	AttemptNum      int                   `json:"attempt_num"`
	ReasoningEffort string                `json:"reasoning_effort"`
	PauseReason     string                `json:"pause_reason"`
	ExitCode        int                   `json:"exit_code"`
	Objective       string                `json:"objective"`
	Interfaces      []string              `json:"interfaces,omitempty"`
	Invariants      []string              `json:"invariants"`
	WritableGlobs   []string              `json:"writable_globs,omitempty"`
	ProtectedGlobs  []string              `json:"protected_globs,omitempty"`
	OraclePaths     []string              `json:"oracle_paths,omitempty"`
	DiffStat        string                `json:"diff_stat,omitempty"`
	Diff            string                `json:"diff,omitempty"`
	CommandArgv     []string              `json:"command_argv,omitempty"`
	CommandExitCode *int                  `json:"command_exit_code,omitempty"`
	ErrorHash       string                `json:"error_hash,omitempty"`
	ErrorTail       string                `json:"error_tail,omitempty"`
	AttemptLedger   []string              `json:"attempt_ledger,omitempty"`
	Blocked         *worker.BlockedSignal `json:"blocked,omitempty"`
	NextCmd         string                `json:"next_cmd"`
}

func buildEscalationPacket(
	runID string,
	revision int,
	activeStepIdx int,
	step plan.Step,
	attemptNum int,
	effort string,
	pauseReason string,
	diffStat string,
	diff string,
	cmdArgv []string,
	cmdExit *int,
	errorHash string,
	errorTail string,
	attempts []worker.AttemptRecord,
	blocked *worker.BlockedSignal,
	redactor *redact.Redactor,
) EscalationPacket {
	if redactor == nil {
		redactor = redact.NewFromEnv()
	}
	// Enforce target section bounds from docs/plan.md Section 4:
	// objective+invariants <= ~300 tok, diff <= ~1000 tok, error_tail <= ~1200 tok, ledger <= ~300 tok.
	safeRunID := redactor.RedactString(runID)
	safeStepID := redactor.RedactString(step.ID)
	safeReason := redactor.RedactString(pauseReason)
	obj := clampBytes(redactor.RedactString(step.Objective), 700)
	invs := make([]string, 0, len(step.Invariants))
	invBudget := 500
	for _, iv := range step.Invariants {
		clean := redactor.RedactString(iv)
		if len(clean) > invBudget {
			if invBudget > 16 {
				invs = append(invs, clampBytes(clean, invBudget))
			}
			break
		}
		invs = append(invs, clean)
		invBudget -= len(clean)
	}
	ifaces := redactClampedList(step.Interfaces, 500, redactor)
	writable := redactClampedList(step.WritableGlobs, 300, redactor)
	protected := redactClampedList(step.ProtectedGlobs, 300, redactor)
	var oraclePaths []string
	if len(step.OracleTests) > 0 {
		rawOracles := make([]string, 0, len(step.OracleTests))
		for _, ot := range step.OracleTests {
			rawOracles = append(rawOracles, ot.Path)
		}
		oraclePaths = redactClampedList(rawOracles, 300, redactor)
	}

	dStat := clampBytes(redactor.RedactString(strings.TrimSpace(diffStat)), 400)
	dBody := clampBytes(redactor.RedactString(strings.TrimSpace(diff)), 3500)
	eTail := clampBytes(redactor.RedactString(ansi.Strip(strings.TrimSpace(errorTail))), 4000)

	var safeArgv []string
	if len(cmdArgv) > 0 {
		safeArgv = make([]string, len(cmdArgv))
		for i, a := range cmdArgv {
			safeArgv[i] = redactor.RedactString(a)
		}
	}

	var revLedger []string
	ledgerBudget := 1100
	for i := len(attempts) - 1; i >= 0; i-- {
		a := attempts[i]
		eh := a.ErrorHash
		if len(eh) > 12 {
			eh = eh[:12]
		}
		hyp := truncateSingleLine(redactor.RedactString(stripThinkTags(a.Hypothesis)), 120)
		line := fmt.Sprintf("#%d (%s) -> %s | hyp=%s | err=%s", a.AttemptNum, a.Effort, a.Outcome, hyp, eh)
		if len(line) > ledgerBudget {
			break
		}
		revLedger = append(revLedger, line)
		ledgerBudget -= len(line)
	}
	slices.Reverse(revLedger)
	ledger := revLedger

	var safeBlocked *worker.BlockedSignal
	if blocked != nil {
		b := worker.BlockedSignal{
			Reason:   redactor.RedactString(blocked.Reason),
			Evidence: clampBytes(redactor.RedactString(stripThinkTags(blocked.Evidence)), 1000),
		}
		if len(blocked.Attempted) > 0 {
			b.Attempted = make([]string, len(blocked.Attempted))
			for i, a := range blocked.Attempted {
				b.Attempted[i] = clampBytes(redactor.RedactString(stripThinkTags(a)), 200)
			}
		}
		safeBlocked = &b
	}

	nextCmd := redactor.RedactString(fmt.Sprintf("rail resume %s --plan /tmp/rail-plan-%s-rev%d.json --json --wall-budget 100s", safeRunID, safeStepID, revision+1))

	return EscalationPacket{
		RunID:           safeRunID,
		Revision:        revision,
		ActiveStepIndex: activeStepIdx,
		StepID:          safeStepID,
		AttemptNum:      attemptNum,
		ReasoningEffort: effort,
		PauseReason:     safeReason,
		ExitCode:        ExitPaused,
		Objective:       obj,
		Interfaces:      ifaces,
		Invariants:      invs,
		WritableGlobs:   writable,
		ProtectedGlobs:  protected,
		OraclePaths:     oraclePaths,
		DiffStat:        dStat,
		Diff:            dBody,
		CommandArgv:     safeArgv,
		CommandExitCode: cmdExit,
		ErrorHash:       errorHash,
		ErrorTail:       eTail,
		AttemptLedger:   ledger,
		Blocked:         safeBlocked,
		NextCmd:         nextCmd,
	}
}

func redactClampedList(items []string, budget int, redactor *redact.Redactor) []string {
	if len(items) == 0 || budget <= 0 {
		return nil
	}
	out := make([]string, 0, len(items))
	remaining := budget
	for _, item := range items {
		clean := redactor.RedactString(item)
		cost := len(clean) + 3 // account for JSON quotes and comma
		if cost > remaining {
			if remaining > 19 {
				out = append(out, clampBytes(clean, remaining-3))
			}
			break
		}
		out = append(out, clean)
		remaining -= cost
	}
	return out
}

func redactBytesJSON(raw []byte, redactor *redact.Redactor) []byte {
	if redactor == nil {
		return raw
	}
	if safe, err := redactor.RedactJSON(raw); err == nil {
		return safe
	}
	return redactor.RedactBytes(raw)
}

var thinkBlockRe = regexp.MustCompile(`(?s)<think>.*?(?:</think>|$)`)

func stripThinkTags(s string) string {
	if !strings.Contains(s, "<think>") {
		return s
	}
	return strings.TrimSpace(thinkBlockRe.ReplaceAllString(s, ""))
}

func marshalBoundedJSON(v any, redactor *redact.Redactor) ([]byte, error) {
	return marshalBoundedJSONWithExit(v, ExitPaused, redactor)
}

func marshalBoundedJSONWithExit(v any, fallbackExit int, redactor *redact.Redactor) ([]byte, error) {
	if redactor == nil {
		redactor = redact.NewFromEnv()
	}
	raw, err := jsonv2.Marshal(v, jsontext.Multiline(true), jsontext.WithIndent("  "))
	if err != nil {
		return nil, err
	}
	raw = redactBytesJSON(raw, redactor)
	if len(raw)+1 <= maxStdoutBytes {
		return append(raw, '\n'), nil
	}

	var fallbackRunID string
	// Progressively shrink bulky escalation fields while staying valid redacted JSON <= 12 KB.
	if pkt, ok := v.(EscalationPacket); ok {
		fallbackRunID = redactor.RedactString(pkt.RunID)
		fallbackExit = ExitPaused
		for _, limit := range []int{2000, 1000, 500, 200} {
			pkt.Diff = clampBytes(pkt.Diff, limit)
			pkt.ErrorTail = clampBytes(pkt.ErrorTail, limit)
			b, err := jsonv2.Marshal(pkt)
			if err != nil {
				return nil, err
			}
			b = redactBytesJSON(b, redactor)
			if len(b)+1 <= maxStdoutBytes {
				return append(b, '\n'), nil
			}
		}
		pkt.DiffStat = clampBytes(pkt.DiffStat, 120)
		pkt.Objective = clampBytes(pkt.Objective, 250)
		if len(pkt.Invariants) > 2 {
			pkt.Invariants = pkt.Invariants[:2]
		}
		if len(pkt.Interfaces) > 2 {
			pkt.Interfaces = pkt.Interfaces[:2]
		}
		if len(pkt.WritableGlobs) > 4 {
			pkt.WritableGlobs = pkt.WritableGlobs[:4]
		}
		if len(pkt.ProtectedGlobs) > 4 {
			pkt.ProtectedGlobs = pkt.ProtectedGlobs[:4]
		}
		if len(pkt.OraclePaths) > 4 {
			pkt.OraclePaths = pkt.OraclePaths[:4]
		}
		if len(pkt.AttemptLedger) > 2 {
			pkt.AttemptLedger = pkt.AttemptLedger[len(pkt.AttemptLedger)-2:]
		}
		if pkt.Blocked != nil {
			bCopy := *pkt.Blocked
			bCopy.Evidence = clampBytes(bCopy.Evidence, 300)
			bCopy.Attempted = nil
			pkt.Blocked = &bCopy
		}
		b, err := jsonv2.Marshal(pkt)
		if err != nil {
			return nil, err
		}
		b = redactBytesJSON(b, redactor)
		if len(b)+1 <= maxStdoutBytes {
			return append(b, '\n'), nil
		}
	} else if s, ok := v.(RunSummary); ok {
		fallbackRunID = redactor.RedactString(s.RunID)
		fallbackExit = s.ExitCode
	}

	compact, err := jsonv2.Marshal(v)
	if err != nil {
		return nil, err
	}
	compact = redactBytesJSON(compact, redactor)
	if len(compact)+1 <= maxStdoutBytes {
		return append(compact, '\n'), nil
	}
	fallback, _ := jsonv2.Marshal(RunSummary{
		RunID:    fallbackRunID,
		Status:   "truncated",
		ExitCode: fallbackExit,
		Message:  "output exceeded 12KB stdout ceiling; use rail inspect",
	})
	return append(redactBytesJSON(fallback, redactor), '\n'), nil
}

// clampBytes truncates s to at most maxBytes without splitting a multi-byte UTF-8 rune.
func clampBytes(s string, maxBytes int) string {
	if maxBytes <= 0 || len(s) <= maxBytes {
		return s
	}
	const marker = "\n... [truncated]"
	if maxBytes <= len(marker)+1 {
		return truncateUTF8(s, maxBytes)
	}
	return truncateUTF8(s, maxBytes-len(marker)) + marker
}

func truncateSingleLine(s string, maxBytes int) string {
	s = strings.Join(strings.Fields(s), " ")
	if maxBytes <= 0 || len(s) <= maxBytes {
		return s
	}
	const ellipsis = "..."
	if maxBytes <= len(ellipsis) {
		return truncateUTF8(s, maxBytes)
	}
	return truncateUTF8(s, maxBytes-len(ellipsis)) + ellipsis
}

func truncateUTF8(s string, maxBytes int) string {
	if maxBytes <= 0 {
		return ""
	}
	if len(s) <= maxBytes {
		return s
	}
	cut := maxBytes
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut]
}
