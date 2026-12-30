package worker

import (
	"fmt"
	"strings"

	"rail/internal/plan"
)

// SystemPrompt returns the 100% immutable static system prompt used across all
// turns and attempts so the KV-cache prefix stays byte-stable.
const SystemPrompt = `You are a focused local software-engineering worker running inside rail.
You have exactly six tools: blocked, diff, edit, read, search, verify.
Rules:
1. Inspect only what you need using search and read.
2. Modify only files allowed by writable_globs using edit (atomic exact unique matches). Protected files and oracle tests are read-only.
3. Preserve existing style, formatting, line endings, and EOF newline behavior.
4. Run verify after completing your edits to prove correctness via exit code 0.
5. Never claim success without verify returning outcome=passed.
6. Call blocked immediately if missing dependencies, contradictory specs, or scope conflicts make the step impossible.
Keep responses concise and prefer tool calls over prose.`

// BuildStepBrief formats the opening user message for a step without mutating
// the byte-stable system prompt.
func BuildStepBrief(step plan.Step, fileList []string, contextItems []plan.ContextItem, maxFiles int) string {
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
	return b.String()
}

// BuildRalphResetBrief builds a fresh-context reset user brief after the same
// normalized error_hash repeats twice, carrying a <= 1 KB error tail and
// failed hypotheses so the retry at xhigh explores a new approach.
func BuildRalphResetBrief(
	step plan.Step,
	fileList []string,
	contextItems []plan.ContextItem,
	diffStat string,
	repeatedErrorHash string,
	errorTail string,
	failedHypotheses []string,
) string {
	var b strings.Builder
	b.WriteString(BuildStepBrief(step, fileList, contextItems, 120))
	b.WriteString("\n## Fresh-Context Reset (Repeated Failure)\n")
	if repeatedErrorHash != "" {
		fmt.Fprintf(&b, "The same normalized error_hash (%s) repeated twice. Change strategy.\n", repeatedErrorHash[:min(len(repeatedErrorHash), 12)])
	}
	if diffStat != "" {
		fmt.Fprintf(&b, "\n### Current Diff Stat\n%s\n", strings.TrimSpace(diffStat))
	}
	if errorTail != "" {
		if len(errorTail) > 1024 {
			errorTail = errorTail[len(errorTail)-1024:]
		}
		fmt.Fprintf(&b, "\n### Deduplicated Error Tail (<= 1 KB)\n%s\n", strings.TrimSpace(errorTail))
	}
	if len(failedHypotheses) > 0 {
		b.WriteString("\n### Do Not Repeat\n")
		for _, h := range failedHypotheses {
			fmt.Fprintf(&b, "- %s\n", h)
		}
	}
	return b.String()
}
