package worker

import (
	"fmt"
	"path"
	"slices"
	"strings"

	"rail/internal/plan"
	"rail/internal/verifier"
)

const (
	defaultBriefMaxFiles   = 200
	maxBriefOmittedDirs    = 12
	maxBriefErrorTailBytes = verifier.DefaultErrorTailBytes
	maxBriefDiffBytes      = 8192
	maxBriefDiffStatBytes  = 2048
)

// SystemPrompt is the 100% immutable static system prompt used across all
// turns and attempts so the KV-cache prefix stays byte-stable.
const SystemPrompt = `You are a focused local software-engineering worker running inside rail.
You have exactly six tools: blocked, diff, edit, read, search, verify.
Rules:
1. Outline a brief 2-4 line plan before your first edit, then batch independent read/search calls and group multiple edits to the same file into a single edit call.
2. Inspect only what you need using search (use files_only=true with a glob to list file paths) and read.
3. Modify only files allowed by writable_globs using edit (mode=replace for atomic exact unique matches, mode=replace_all for mechanical renames within one file, mode=create for new files, mode=delete for removing files). Protected files and oracle tests are read-only.
4. Never copy line-number prefixes (e.g. ` + "`  42| `" + `) from ` + "`read`" + ` into ` + "`edit.old_text`" + `.
5. Preserve existing style, formatting, line endings, and EOF newline behavior.
6. Run verify after completing your edits to prove correctness via exit code 0.
7. Pass ` + "`command_id=null`" + ` to ` + "`verify`" + ` so ` + "`regression_cmd`" + ` (if configured) runs as well.
8. Never claim success without verify returning outcome=passed.
9. Call blocked immediately if missing dependencies, contradictory specs, or scope conflicts make the step impossible.
Keep responses concise and prefer tool calls over prose.`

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
		maxFiles = defaultBriefMaxFiles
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
			if summary := summarizeOmittedDirs(fileList[limit:]); summary != "" {
				fmt.Fprintf(&b, "- ... (%d more files: %s; use search)\n", len(fileList)-limit, summary)
			} else {
				fmt.Fprintf(&b, "- ... (%d more files; use search)\n", len(fileList)-limit)
			}
		}
	}

	if tail := strings.TrimSpace(initialErrorTail); tail != "" {
		fmt.Fprintf(&b, "\n## Failing Pre-Edit Output\n%s\n", verifier.TruncateHeadTailUTF8(tail, maxBriefErrorTailBytes))
	}
	if diff := strings.TrimSpace(initialDiff); diff != "" {
		fmt.Fprintf(&b, "\n## Current Worktree Diff\n%s\n", verifier.TruncateUTF8Prefix(diff, maxBriefDiffBytes, "\n... [diff truncated]"))
	}
	return b.String()
}

// BuildRalphResetBrief builds a fresh-context reset user brief for retries and
// repeated failures, carrying a bounded worktree diff, a <= 4 KB head+tail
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
	b.WriteString(BuildStepBriefWithContext(step, fileList, contextItems, defaultBriefMaxFiles, "", ""))
	if repeatedErrorHash != "" {
		b.WriteString("\n## Fresh-Context Reset (Repeated Failure)\n")
		fmt.Fprintf(&b, "The same normalized error_hash (%s) repeated twice. Change strategy. If the failure is an unfixable environment/permission/scope blocker outside writable_globs, call blocked instead of re-running verify.\n", repeatedErrorHash[:min(len(repeatedErrorHash), 12)])
	} else {
		b.WriteString("\n## Fresh-Context Reset\n")
	}
	if diffStat = strings.TrimSpace(diffStat); diffStat != "" {
		diffStat = verifier.TruncateUTF8Prefix(diffStat, maxBriefDiffStatBytes, "\n... [diff stat truncated]")
		fmt.Fprintf(&b, "\n### Current Diff Stat\n%s\n", diffStat)
	}
	if currentDiff = strings.TrimSpace(currentDiff); currentDiff != "" {
		fmt.Fprintf(&b, "\n### Current Diff (<= %d KB)\n%s\n", maxBriefDiffBytes/1024, verifier.TruncateUTF8Prefix(currentDiff, maxBriefDiffBytes, "\n... [diff truncated]"))
	}
	if errorTail = strings.TrimSpace(errorTail); errorTail != "" {
		errorTail = verifier.TruncateHeadTailUTF8(errorTail, maxBriefErrorTailBytes)
		fmt.Fprintf(&b, "\n### Deduplicated Error Tail (<= %d KB)\n%s\n", maxBriefErrorTailBytes/1024, errorTail)
	}
	if len(failedHypotheses) > 0 {
		b.WriteString("\n### Do Not Repeat\n")
		for _, h := range failedHypotheses {
			fmt.Fprintf(&b, "- %s\n", h)
		}
	}
	return b.String()
}

func summarizeOmittedDirs(files []string) string {
	if len(files) == 0 {
		return ""
	}
	counts := make(map[string]int)
	for _, f := range files {
		clean := path.Clean(strings.TrimPrefix(f, "./"))
		top, _, hasSlash := strings.Cut(clean, "/")
		key := "(root)"
		if hasSlash && top != "" && top != "." {
			key = top + "/"
		}
		counts[key]++
	}
	type dirCount struct {
		dir   string
		count int
	}
	entries := make([]dirCount, 0, len(counts))
	for dir, count := range counts {
		entries = append(entries, dirCount{dir: dir, count: count})
	}
	slices.SortFunc(entries, func(a, b dirCount) int {
		if a.count != b.count {
			return b.count - a.count
		}
		return strings.Compare(a.dir, b.dir)
	})
	shown := min(len(entries), maxBriefOmittedDirs)
	parts := make([]string, 0, shown+1)
	for _, e := range entries[:shown] {
		noun := "files"
		if e.count == 1 {
			noun = "file"
		}
		parts = append(parts, fmt.Sprintf("%s (%d %s)", e.dir, e.count, noun))
	}
	if len(entries) > shown {
		parts = append(parts, fmt.Sprintf("+%d other dirs", len(entries)-shown))
	}
	return strings.Join(parts, ", ")
}
