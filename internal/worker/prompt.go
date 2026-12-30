package worker

import (
	"fmt"
	"strings"

	"rail/internal/plan"
	"rail/internal/verifier"
)

const (
	maxBriefErrorTailBytes = 2048
	maxBriefDiffBytes      = 2560
)

// SystemPrompt returns the 100% immutable static system prompt used across all
// turns and attempts so the KV-cache prefix stays byte-stable.
const SystemPrompt = `You are a focused local software-engineering worker running inside rail.
You have exactly six tools: blocked, diff, edit, read, search, verify.
Rules:
1. Outline a brief 2-4 line plan before your first edit, then issue targeted tool calls.
2. Inspect only what you need using search and read.
3. Modify only files allowed by writable_globs using edit (atomic exact unique matches). Protected files and oracle tests are read-only.
4. Never copy line-number prefixes (e.g. ` + "`  42| `" + `) from ` + "`read`" + ` into ` + "`edit.old_text`" + `.
5. Preserve existing style, formatting, line endings, and EOF newline behavior.
6. Run verify after completing your edits to prove correctness via exit code 0.
7. Pass ` + "`command_id=null`" + ` to ` + "`verify`" + ` so ` + "`regression_cmd`" + ` (if configured) runs as well.
8. Never claim success without verify returning outcome=passed.
9. Call blocked immediately if missing dependencies, contradictory specs, or scope conflicts make the step impossible.
Keep responses concise and prefer tool calls over prose.`

// BuildStepBrief formats the opening user message for a step without mutating
// the byte-stable system prompt.
func BuildStepBrief(step plan.Step, fileList []string, contextItems []plan.ContextItem, maxFiles int) string {
	return BuildStepBriefWithContext(step, fileList, contextItems, maxFiles, "", "")
}

// BuildStepBriefWithContext formats the opening user message for a step and
// optionally appends bounded pre-edit failure output and worktree diff without
// mutating the byte-stable system prompt.
func BuildStepBriefWithContext(
	step plan.Step,
	fileList []string,
	contextItems []plan.ContextItem,
	maxFiles int,
	initialErrorTail string,
	initialDiff string,
) string {
	if maxFiles <= 0 {
		maxFiles = 200
	}
	var b strings.Builder
	fmt.Fprintf(&b, "# Step: %s\n\n", step.ID)
	fmt.Fprintf(&b, "## Objective\n%s\n\n", step.Objective)

	if len(step.Interfaces) > 0 {
		b.WriteString("## Interfaces\n")
		for _, s := range step.Interfaces {
			fmt.Fprintf(&b, "- %s\n", s)
		}
		b.WriteByte('\n')
	}
	if len(step.Invariants) > 0 {
		b.WriteString("## Invariants\n")
		for _, s := range step.Invariants {
			fmt.Fprintf(&b, "- %s\n", s)
		}
		b.WriteByte('\n')
	}

	b.WriteString("## Scope\n")
	fmt.Fprintf(&b, "- writable_globs: %s\n", strings.Join(step.WritableGlobs, ", "))
	if len(step.ProtectedGlobs) > 0 {
		fmt.Fprintf(&b, "- protected_globs: %s\n", strings.Join(step.ProtectedGlobs, ", "))
	}
	fmt.Fprintf(&b, "- verify_cmd: %s\n", strings.Join(step.VerifyCmd, " "))
	if len(step.RegressionCmd) > 0 {
		fmt.Fprintf(&b, "- regression_cmd: %s\n", strings.Join(step.RegressionCmd, " "))
	}
	b.WriteByte('\n')

	if len(contextItems) > 0 {
		b.WriteString("## Context\n")
		for _, c := range contextItems {
			fmt.Fprintf(&b, "- %s (%s)\n", c.Statement, c.Source)
		}
		b.WriteByte('\n')
	}

	if len(fileList) > 0 {
		b.WriteString("## Relevant Files\n")
		limit := min(len(fileList), maxFiles)
		for _, f := range fileList[:limit] {
			fmt.Fprintf(&b, "- %s\n", f)
		}
		if len(fileList) > limit {
			fmt.Fprintf(&b, "- ... (%d more files; use search)\n", len(fileList)-limit)
		}
	}

	if tail := strings.TrimSpace(initialErrorTail); tail != "" {
		fmt.Fprintf(&b, "\n## Failing Pre-Edit Output\n%s\n", verifier.TruncateHeadTailUTF8(tail, maxBriefErrorTailBytes))
	}
	if diff := strings.TrimSpace(initialDiff); diff != "" {
		fmt.Fprintf(&b, "\n## Current Worktree Diff\n%s\n", truncateUTF8Prefix(diff, maxBriefDiffBytes, "\n... [diff truncated]"))
	}
	return b.String()
}

// BuildRalphResetBrief builds a fresh-context reset user brief for retries and
// repeated failures, carrying a compact worktree diff, a <= 1 KB head+tail
// error summary, and failed hypotheses so the retry at xhigh explores a new
// approach without starting blind.
func BuildRalphResetBrief(
	step plan.Step,
	fileList []string,
	contextItems []plan.ContextItem,
	diffStat string,
	currentDiff string,
	repeatedErrorHash string,
	errorTail string,
	failedHypotheses []string,
) string {
	var b strings.Builder
	b.WriteString(BuildStepBrief(step, fileList, contextItems, 120))
	if repeatedErrorHash != "" {
		b.WriteString("\n## Fresh-Context Reset (Repeated Failure)\n")
		fmt.Fprintf(&b, "The same normalized error_hash (%s) repeated twice. Change strategy. If the failure is an unfixable environment/permission/scope blocker outside writable_globs, call blocked instead of re-running verify.\n", repeatedErrorHash[:min(len(repeatedErrorHash), 12)])
	} else {
		b.WriteString("\n## Fresh-Context Reset\n")
	}
	if diffStat = strings.TrimSpace(diffStat); diffStat != "" {
		diffStat = truncateUTF8Prefix(diffStat, 1024, "\n... [diff stat truncated]")
		fmt.Fprintf(&b, "\n### Current Diff Stat\n%s\n", diffStat)
	}
	if currentDiff = strings.TrimSpace(currentDiff); currentDiff != "" {
		fmt.Fprintf(&b, "\n### Current Diff (<= 2.5 KB)\n%s\n", truncateUTF8Prefix(currentDiff, maxBriefDiffBytes, "\n... [diff truncated]"))
	}
	if errorTail = strings.TrimSpace(errorTail); errorTail != "" {
		errorTail = verifier.TruncateHeadTailUTF8(errorTail, verifier.RalphErrorTailBytes)
		fmt.Fprintf(&b, "\n### Deduplicated Error Tail (<= 1 KB)\n%s\n", errorTail)
	}
	if len(failedHypotheses) > 0 {
		b.WriteString("\n### Do Not Repeat\n")
		for _, h := range failedHypotheses {
			fmt.Fprintf(&b, "- %s\n", h)
		}
	}
	return b.String()
}
