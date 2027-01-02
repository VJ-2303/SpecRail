package worker

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"rail/internal/inference"
	"rail/internal/plan"
	"rail/internal/verifier"
	"rail/internal/workspace"
)

const (
	defaultReadMaxLines    = 800
	defaultReadMaxBytes    = 48 * 1024
	defaultSearchResults   = 50
	maxSearchResults       = 200
	maxSearchPerFile       = 10
	maxSearchContextLines  = 5
	maxSearchColumns       = 2000
	maxMultilineMatchBytes = 2000
	maxDiffOutputBytes     = 48 * 1024
	maxToolResultBytes     = 64 * 1024
	maxVerifyStdoutInTool  = verifier.MaxVerifyOutputBytes
	maxVerifyTimeoutSec    = 600
	maxSearchStdoutBytes   = 4 * 1024 * 1024
)

// ToolDefs returns the canonical, flat, lexicographically sorted 6-tool surface
// (blocked, diff, edit, read, search, verify) with zero $ref/anyOf/oneOf and
// additionalProperties: false on every object.
func ToolDefs() []inference.ToolDef {
	defs := []inference.ToolDef{
		{
			Type: "function",
			Function: inference.FunctionDef{
				Name:        "blocked",
				Description: "Escalate immediately when blocked by missing dependencies, contradictions, or scope conflicts.",
				Parameters: jsontext.Value(`{
  "type": "object",
  "additionalProperties": false,
  "properties": {
    "reason": {
      "type": "string",
      "enum": ["missing_dependency", "contradictory_spec", "scope_conflict", "preexisting_failure", "other"]
    },
    "evidence": { "type": "string" },
    "attempted": { "type": "array", "items": { "type": "string" } }
  },
  "required": ["reason", "evidence", "attempted"]
}`),
			},
		},
		{
			Type: "function",
			Function: inference.FunctionDef{
				Name:        "diff",
				Description: "Show unified diff against the step checkpoint (including untracked files when staged is false).",
				Parameters: jsontext.Value(`{
  "type": "object",
  "additionalProperties": false,
  "properties": {
    "path": { "type": ["string", "null"] },
    "staged": { "type": "boolean" }
  },
  "required": ["path", "staged"]
}`),
			},
		},
		{
			Type: "function",
			Function: inference.FunctionDef{
				Name:        "edit",
				Description: "Atomically modify a file inside writable_globs. mode=replace requires non-empty edits (exact unique matches) and content=null; mode=replace_all replaces every non-overlapping occurrence of each edit.old_text; mode=create requires edits=[] and string content; mode=delete requires edits=[] and content=null.",
				Parameters: jsontext.Value(`{
  "type": "object",
  "additionalProperties": false,
  "properties": {
    "path": { "type": "string" },
    "mode": { "type": "string", "enum": ["replace", "replace_all", "create", "delete"] },
    "edits": {
      "type": "array",
      "items": {
        "type": "object",
        "additionalProperties": false,
        "properties": {
          "old_text": { "type": "string" },
          "new_text": { "type": "string" }
        },
        "required": ["old_text", "new_text"]
      }
    },
    "content": { "type": ["string", "null"] }
  },
  "required": ["path", "mode", "edits", "content"]
}`),
			},
		},
		{
			Type: "function",
			Function: inference.FunctionDef{
				Name:        "read",
				Description: fmt.Sprintf("Read a line-numbered slice of a file (max %d lines / %d KB).", defaultReadMaxLines, defaultReadMaxBytes/1024),
				Parameters: jsontext.Value(`{
  "type": "object",
  "additionalProperties": false,
  "properties": {
    "path": { "type": "string" },
    "start_line": { "type": ["integer", "null"] },
    "end_line": { "type": ["integer", "null"] }
  },
  "required": ["path", "start_line", "end_line"]
}`),
			},
		},
		{
			Type: "function",
			Function: inference.FunctionDef{
				Name:        "search",
				Description: fmt.Sprintf("Search repository files (including dotfiles, excluding secrets/.git/node_modules) with ripgrep (up to %d matches per file). Set files_only=true to list matching file paths (empty query lists files matching glob); context_lines adds 0-%d surrounding lines; offset skips the first N results; multiline regexes with \\n auto-enable --multiline.", maxSearchPerFile, maxSearchContextLines),
				Parameters: jsontext.Value(`{
  "type": "object",
  "additionalProperties": false,
  "properties": {
    "query": { "type": "string" },
    "glob": { "type": ["string", "null"] },
    "fixed_strings": { "type": "boolean" },
    "case_sensitive": { "type": "boolean" },
    "files_only": { "type": "boolean" },
    "max_results": { "type": ["integer", "null"] },
    "context_lines": { "type": ["integer", "null"] },
    "offset": { "type": ["integer", "null"] }
  },
  "required": ["query", "glob", "fixed_strings", "case_sensitive", "files_only", "max_results", "context_lines", "offset"]
}`),
			},
		},
		{
			Type: "function",
			Function: inference.FunctionDef{
				Name:        "verify",
				Description: fmt.Sprintf(`Run the step verification gate in the isolated Linux sandbox. command_id: null or "verify" runs verify_cmd and regression_cmd; "verify_only" runs verify_cmd only; "regression" runs regression_cmd only. timeout_sec: default 120, max %d (also bounded by step budget).`, maxVerifyTimeoutSec),
				Parameters: jsontext.Value(`{
  "type": "object",
  "additionalProperties": false,
  "properties": {
    "command_id": { "type": ["string", "null"], "enum": ["verify", "verify_only", "regression", null] },
    "timeout_sec": { "type": ["integer", "null"] }
  },
  "required": ["command_id", "timeout_sec"]
}`),
			},
		},
	}
	return inference.SortTools(defs)
}

// BlockedSignal captures structured escalation info from the worker's blocked tool.
type BlockedSignal struct {
	Reason    string   `json:"reason"`
	Evidence  string   `json:"evidence"`
	Attempted []string `json:"attempted"`
}

// ToolOutput is the structured outcome of dispatching one tool call.
type ToolOutput struct {
	Content    string
	OK         bool
	EditOK     bool
	EditedPath string
	GateResult *verifier.GateResult
	Blocked    *BlockedSignal
}

// ToolRouter enforces allowlist policy and executes the 6 flat worker tools.
type ToolRouter struct {
	WorktreeRoot *workspace.Root
	Policy       *plan.PolicyEngine
	Verifier     *verifier.Verifier
	ExcludePaths map[string]bool
	Redact       func(string) string
}

// DispatchTool parses arguments strictly and executes a single tool call.
func (tr *ToolRouter) DispatchTool(ctx context.Context, tc inference.ToolCall) ToolOutput {
	var out ToolOutput
	switch tc.Function.Name {
	case "blocked":
		out = tr.toolBlocked(tc.Function.Arguments)
	case "diff":
		out = tr.toolDiff(ctx, tc.Function.Arguments)
	case "edit":
		out = tr.toolEdit(tc.Function.Arguments)
	case "read":
		out = tr.toolRead(tc.Function.Arguments)
	case "search":
		out = tr.toolSearch(ctx, tc.Function.Arguments)
	case "verify":
		out = tr.toolVerify(ctx, tc.Function.Arguments)
	default:
		out = ToolOutput{
			Content: fmt.Sprintf("error: unknown tool %q (valid: blocked, diff, edit, read, search, verify)", tc.Function.Name),
			OK:      false,
		}
	}
	out.Content = verifier.TruncateUTF8Prefix(out.Content, maxToolResultBytes, "\n... [output truncated]")
	return out
}

func (tr *ToolRouter) isExcludedFromDiff(clean string) bool {
	return workspace.IsGitInternalPath(clean) || tr.ExcludePaths[clean] || isSecretFilename(clean)
}

func (tr *ToolRouter) isForbiddenReadPath(clean string) string {
	if workspace.IsGitInternalPath(clean) {
		return "error: .git paths are forbidden"
	}
	if tr.ExcludePaths[clean] || isSecretFilename(clean) {
		return "error: file is excluded from worker access"
	}
	return ""
}

func (tr *ToolRouter) toolBlocked(raw string) ToolOutput {
	var args BlockedSignal
	if err := jsonv2.Unmarshal([]byte(raw), &args, jsonv2.RejectUnknownMembers(true)); err != nil {
		return ToolOutput{Content: "error: invalid blocked arguments: " + err.Error()}
	}
	switch args.Reason {
	case "missing_dependency", "contradictory_spec", "scope_conflict", "preexisting_failure", "other":
	default:
		return ToolOutput{Content: fmt.Sprintf("error: invalid blocked reason %q", args.Reason)}
	}
	if strings.TrimSpace(args.Evidence) == "" {
		return ToolOutput{Content: "error: blocked evidence must not be empty"}
	}
	return ToolOutput{
		Content: "blocked escalation recorded",
		OK:      true,
		Blocked: &args,
	}
}

type diffArgs struct {
	Path   *string `json:"path"`
	Staged bool    `json:"staged"`
}

func (tr *ToolRouter) toolDiff(ctx context.Context, raw string) ToolOutput {
	var args diffArgs
	if err := jsonv2.Unmarshal([]byte(raw), &args, jsonv2.RejectUnknownMembers(true)); err != nil {
		return ToolOutput{Content: "error: invalid diff arguments: " + err.Error()}
	}
	relPath := ""
	if args.Path != nil && *args.Path != "" {
		if err := workspace.ValidateRelPath(*args.Path); err != nil {
			return ToolOutput{Content: "error: " + err.Error()}
		}
		relPath = path.Clean(*args.Path)
		if msg := tr.isForbiddenReadPath(relPath); msg != "" {
			return ToolOutput{Content: msg}
		}
	}
	diff, err := workspace.DiffVsHeadFiltered(ctx, tr.WorktreeRoot.Dir(), relPath, args.Staged, !args.Staged, tr.isExcludedFromDiff)
	if err != nil {
		return ToolOutput{Content: "error: diff failed: " + err.Error()}
	}
	if tr.Redact != nil {
		diff = tr.Redact(diff)
	}
	if strings.TrimSpace(diff) == "" {
		return ToolOutput{Content: "(no diff)", OK: true}
	}
	if len(diff) > maxDiffOutputBytes {
		const suffix = "\n... [diff truncated]"
		var header string
		if !args.Staged && relPath == "" {
			if stat, serr := workspace.DiffStatVsHeadWithUntracked(ctx, tr.WorktreeRoot.Dir(), tr.isExcludedFromDiff); serr == nil && strings.TrimSpace(stat) != "" {
				header = verifier.TruncateUTF8Prefix(strings.TrimSpace(stat), maxBriefDiffStatBytes, "\n... [diff stat truncated]") + "\n\n"
			}
		}
		diffBudget := max(maxDiffOutputBytes-len(header), len(suffix)+1)
		diff = header + verifier.TruncateUTF8Prefix(diff, diffBudget, suffix)
	}
	return ToolOutput{Content: diff, OK: true}
}

type readArgs struct {
	Path      string `json:"path"`
	StartLine *int   `json:"start_line"`
	EndLine   *int   `json:"end_line"`
}

func (tr *ToolRouter) toolRead(raw string) ToolOutput {
	var args readArgs
	if err := jsonv2.Unmarshal([]byte(raw), &args, jsonv2.RejectUnknownMembers(true)); err != nil {
		return ToolOutput{Content: "error: invalid read arguments: " + err.Error()}
	}
	if err := workspace.ValidateRelPath(args.Path); err != nil {
		return ToolOutput{Content: "error: " + err.Error()}
	}
	clean := path.Clean(args.Path)
	if msg := tr.isForbiddenReadPath(clean); msg != "" {
		return ToolOutput{Content: msg}
	}
	start, end := 1, 0
	if args.StartLine != nil {
		start = *args.StartLine
	}
	if args.EndLine != nil {
		end = *args.EndLine
	}
	res, err := tr.WorktreeRoot.ReadLines(clean, start, end, defaultReadMaxLines, defaultReadMaxBytes)
	if err != nil {
		msg := "error: read failed: " + err.Error()
		if errors.Is(err, workspace.ErrNotFound) {
			msg += " (use search with files_only=true and a glob to locate the path)"
		}
		return ToolOutput{Content: msg}
	}
	if strings.IndexByte(res.Content, 0) >= 0 {
		return ToolOutput{Content: fmt.Sprintf("error: %s appears to be a binary file (contains NUL bytes)", clean)}
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%s | lines %d-%d/%d | eol=%s | eof_newline=%t",
		clean, res.StartLine, res.EndLine, res.TotalLines, res.LineEnding, res.EOFNewline)
	if res.Truncated {
		fmt.Fprintf(&b, " | truncated=true | next_start_line=%d", res.EndLine+1)
	}
	if res.EndLine == 0 && res.TotalLines > 0 {
		b.WriteString(" (start_line exceeds total_lines)")
	}
	b.WriteByte('\n')
	if res.Content != "" {
		lines := strings.Split(strings.TrimSuffix(res.Content, "\n"), "\n")
		for i, line := range lines {
			fmt.Fprintf(&b, "%4d| %s\n", res.StartLine+i, strings.TrimSuffix(line, "\r"))
		}
	}
	return ToolOutput{Content: b.String(), OK: true}
}

type editArgs struct {
	Path    string      `json:"path"`
	Mode    string      `json:"mode"`
	Edits   []editPatch `json:"edits"`
	Content *string     `json:"content"`
}

type editPatch struct {
	OldText string `json:"old_text"`
	NewText string `json:"new_text"`
}

func (tr *ToolRouter) toolEdit(raw string) ToolOutput {
	var args editArgs
	if err := jsonv2.Unmarshal([]byte(raw), &args, jsonv2.RejectUnknownMembers(true)); err != nil {
		return ToolOutput{Content: "error: invalid edit arguments: " + err.Error()}
	}
	if err := workspace.ValidateRelPath(args.Path); err != nil {
		return ToolOutput{Content: "error: write rejected: " + err.Error()}
	}
	clean := path.Clean(args.Path)
	if err := tr.Policy.AuthorizeWrite(clean); err != nil {
		return ToolOutput{Content: "error: write rejected: " + err.Error()}
	}

	switch args.Mode {
	case "create":
		return tr.editCreate(clean, args)
	case "replace":
		return tr.editReplace(clean, args, false)
	case "replace_all":
		return tr.editReplace(clean, args, true)
	case "delete":
		return tr.editDelete(clean, args)
	default:
		return ToolOutput{Content: fmt.Sprintf("error: invalid edit mode %q (expected replace, replace_all, create, or delete)", args.Mode)}
	}
}

func (tr *ToolRouter) editCreate(clean string, args editArgs) ToolOutput {
	if args.Content == nil {
		return ToolOutput{Content: "error: mode=create requires non-null content"}
	}
	if len(args.Edits) > 0 {
		return ToolOutput{Content: "error: mode=create must pass empty edits array"}
	}
	if _, err := tr.WorktreeRoot.StatFile(clean); err == nil {
		return ToolOutput{Content: fmt.Sprintf("error: file %s already exists; use mode=replace", clean)}
	} else if !errors.Is(err, workspace.ErrNotFound) {
		return ToolOutput{Content: "error: stat failed: " + err.Error()}
	}
	data := []byte(*args.Content)
	if err := tr.WorktreeRoot.WriteFileAtomic(clean, data, 0o644); err != nil {
		return ToolOutput{Content: "error: create failed: " + err.Error()}
	}
	return ToolOutput{
		Content:    fmt.Sprintf("created %s (%d bytes)%s", clean, len(data), syntaxNote(clean, data)),
		OK:         true,
		EditOK:     true,
		EditedPath: clean,
	}
}

func (tr *ToolRouter) editDelete(clean string, args editArgs) ToolOutput {
	if args.Content != nil && *args.Content != "" {
		return ToolOutput{Content: "error: mode=delete requires null or empty content"}
	}
	if len(args.Edits) > 0 {
		return ToolOutput{Content: "error: mode=delete must pass empty edits array"}
	}
	if err := tr.WorktreeRoot.RemoveFile(clean); err != nil {
		if errors.Is(err, workspace.ErrNotFound) {
			return ToolOutput{Content: fmt.Sprintf("error: file %s not found", clean)}
		}
		return ToolOutput{Content: "error: delete failed: " + err.Error()}
	}
	return ToolOutput{
		Content:    fmt.Sprintf("deleted %s", clean),
		OK:         true,
		EditOK:     true,
		EditedPath: clean,
	}
}

type editSpan struct {
	start, end int
	newText    string
}

func (tr *ToolRouter) editReplace(clean string, args editArgs, replaceAll bool) ToolOutput {
	modeLabel := "replace"
	if replaceAll {
		modeLabel = "replace_all"
	}
	if args.Content != nil && *args.Content != "" {
		return ToolOutput{Content: fmt.Sprintf("error: mode=%s requires null or empty content", modeLabel)}
	}
	if len(args.Edits) == 0 {
		return ToolOutput{Content: fmt.Sprintf("error: mode=%s requires at least one edit", modeLabel)}
	}
	origBytes, err := tr.WorktreeRoot.ReadFile(clean, 8<<20)
	if err != nil {
		return ToolOutput{Content: "error: read target failed: " + err.Error()}
	}
	if bytes.IndexByte(origBytes, 0) >= 0 {
		return ToolOutput{Content: fmt.Sprintf("error: %s appears to be a binary file (contains NUL bytes); cannot edit in text mode", clean)}
	}
	fi, err := tr.WorktreeRoot.StatFile(clean)
	if err != nil {
		return ToolOutput{Content: "error: stat target failed: " + err.Error()}
	}
	origEOL, origEOFNL := workspace.DetectEOL(origBytes)
	// For MIXED-EOL files, match and replace directly against raw bytes so
	// untouched lines keep their exact original endings.
	working := string(origBytes)
	normalizeSpan := origEOL != workspace.LineEndingMixed
	if normalizeSpan {
		working = strings.ReplaceAll(working, "\r\n", "\n")
	}
	fileLines := splitIndexedLines(working)

	spans, autoStrippedPrefixes, normalizedIndent, errMsg := resolveEditSpans(clean, working, fileLines, normalizeSpan, args.Edits, replaceAll)
	if errMsg != "" {
		return ToolOutput{Content: errMsg}
	}

	resultText, applied := applyEditSpans(working, spans)
	var finalBytes []byte
	if normalizeSpan {
		finalBytes = workspace.NormalizeLineEndings([]byte(resultText), origEOL)
	} else {
		finalBytes = []byte(resultText)
	}
	_, newEOFNL := workspace.DetectEOL(finalBytes)

	perm := fi.Mode.Perm()
	if perm == 0 {
		perm = 0o644
	}
	if err := tr.WorktreeRoot.WriteFileAtomic(clean, finalBytes, perm); err != nil {
		return ToolOutput{Content: "error: atomic write failed: " + err.Error()}
	}

	msg := fmt.Sprintf("updated %s (%d edit(s), eol=%s)", clean, len(args.Edits), origEOL)
	if replaceAll {
		msg = fmt.Sprintf("updated %s (%d edit(s), %d replacement(s), eol=%s)", clean, len(args.Edits), len(spans), origEOL)
	}
	if autoStrippedPrefixes {
		msg += " [auto-stripped read line prefixes]"
	}
	if normalizedIndent {
		msg += " [normalized indentation]"
	}
	if origEOFNL != newEOFNL {
		msg += fmt.Sprintf(" [warning: eof_newline changed %t -> %t]", origEOFNL, newEOFNL)
	}
	msg += syntaxNote(clean, finalBytes)
	if len(spans) <= 8 {
		msg += buildEditReceipt(resultText, applied)
	}
	msg = verifier.TruncateUTF8Prefix(msg, maxEditReceiptBytes, "\n... [receipt truncated]")
	return ToolOutput{Content: msg, OK: true, EditOK: true, EditedPath: clean}
}

func resolveEditSpans(clean, working string, fileLines []indexedLine, normalizeSpan bool, edits []editPatch, replaceAll bool) (spans []editSpan, autoStripped, normalizedIndent bool, errMsg string) {
	spans = make([]editSpan, 0, len(edits))
	for i, e := range edits {
		if e.OldText == "" {
			return nil, false, false, fmt.Sprintf("error: edit[%d].old_text must not be empty", i)
		}
		oldTarget := e.OldText
		newTarget := e.NewText
		if normalizeSpan {
			oldTarget = strings.ReplaceAll(e.OldText, "\r\n", "\n")
			newTarget = strings.ReplaceAll(e.NewText, "\r\n", "\n")
		}
		if replaceAll {
			matches := findNonOverlappingOccurrences(working, oldTarget)
			if len(matches) == 0 {
				if strippedOld, ok := stripReadLinePrefixes(oldTarget); ok {
					if candMatches := findNonOverlappingOccurrences(working, strippedOld); len(candMatches) > 0 {
						oldTarget = strippedOld
						autoStripped = true
						if strippedNew, okNew := stripReadLinePrefixesMin(newTarget, 1); okNew {
							newTarget = strippedNew
						}
						matches = candMatches
					}
				}
			}
			if len(matches) == 0 {
				return nil, false, false, fmt.Sprintf("error: edit[%d].old_text not found in %s%s", i, clean, nearestLineHint(fileLines, oldTarget))
			}
			for _, pos := range matches {
				spans = append(spans, editSpan{start: pos, end: pos + len(oldTarget), newText: newTarget})
			}
			continue
		}
		matches, moreMatches := findAllOccurrences(working, oldTarget)
		if len(matches) == 0 {
			if strippedOld, ok := stripReadLinePrefixes(oldTarget); ok {
				if candMatches, candMore := findAllOccurrences(working, strippedOld); len(candMatches) > 0 {
					oldTarget = strippedOld
					autoStripped = true
					if strippedNew, okNew := stripReadLinePrefixesMin(newTarget, 1); okNew {
						newTarget = strippedNew
					}
					matches = candMatches
					moreMatches = candMore
				}
			}
		}
		switch len(matches) {
		case 0:
			sp, errText := resolveIndentFallback(i, clean, fileLines, normalizeSpan, oldTarget, newTarget)
			if errText != "" {
				return nil, false, false, errText
			}
			spans = append(spans, sp)
			normalizedIndent = true
		case 1:
			spans = append(spans, editSpan{start: matches[0], end: matches[0] + len(oldTarget), newText: newTarget})
		default:
			lineNumsInt := lineNumbersForOffsets(working, matches)
			lineIdxs := make([]int, len(lineNumsInt))
			lineNums := make([]string, len(lineNumsInt))
			for j, ln := range lineNumsInt {
				lineIdxs[j] = ln - 1
				lineNums[j] = strconv.Itoa(ln)
			}
			countStr := strconv.Itoa(len(matches))
			if moreMatches {
				countStr = fmt.Sprintf("%d+", len(matches))
			}
			snippets := formatDisambigSnippets(fileLines, lineIdxs)
			return nil, false, false, fmt.Sprintf("error: edit[%d].old_text matched %s times in %s (lines %s); include more surrounding context%s", i, countStr, clean, strings.Join(lineNums, ", "), snippets)
		}
	}

	slices.SortFunc(spans, func(a, b editSpan) int {
		if a.start != b.start {
			return a.start - b.start
		}
		return a.end - b.end
	})
	for i := 1; i < len(spans); i++ {
		if spans[i].start < spans[i-1].end {
			return nil, false, false, fmt.Sprintf("error: edits overlap in %s", clean)
		}
	}
	return spans, autoStripped, normalizedIndent, ""
}

func resolveIndentFallback(i int, clean string, fileLines []indexedLine, normalizeSpan bool, oldTarget, newTarget string) (editSpan, string) {
	oldBody := oldTarget
	oldHasTrailingNL := false
	if !normalizeSpan && strings.HasSuffix(oldBody, "\r\n") {
		oldBody = strings.TrimSuffix(oldBody, "\r\n")
		oldHasTrailingNL = true
	} else if strings.HasSuffix(oldBody, "\n") {
		oldBody = strings.TrimSuffix(oldBody, "\n")
		oldHasTrailingNL = true
	}
	oldLines := strings.Split(oldBody, "\n")
	if !normalizeSpan {
		for idx := range oldLines {
			oldLines[idx] = strings.TrimSuffix(oldLines[idx], "\r")
		}
	}
	trimmedMatches := findTrimmedMatches(fileLines, oldLines)
	if len(trimmedMatches) == 1 {
		mIdx := trimmedMatches[0]
		endLine := fileLines[mIdx+len(oldLines)-1]
		block := formatLineNumberedBlock(fileLines, mIdx, len(oldLines))
		mismatchErr := fmt.Sprintf("error: edit[%d].old_text not found in %s: indentation mismatch — copy exact leading whitespace shown below:\n%s", i, clean, block)
		if !normalizeSpan && strings.Contains(newTarget, "\n") {
			return editSpan{}, mismatchErr
		}
		if oldHasTrailingNL && (endLine.eol == "" || (newTarget != "" && !strings.HasSuffix(newTarget, "\n"))) {
			return editSpan{}, mismatchErr
		}
		mode, delta, ok := computeUniformIndentDelta(fileLines, mIdx, oldLines)
		if !ok {
			if isTrailingWhitespaceOnlyMismatch(fileLines, mIdx, oldLines) {
				return editSpan{}, fmt.Sprintf("error: edit[%d].old_text not found in %s: trailing whitespace mismatch — copy exact whitespace shown below:\n%s", i, clean, block)
			}
			return editSpan{}, mismatchErr
		}
		adjustedNew, ok := applyIndentDelta(fileLines, mIdx, newTarget, mode, delta)
		if !ok {
			return editSpan{}, mismatchErr
		}
		spanEnd := endLine.start + len(endLine.content)
		if oldHasTrailingNL {
			spanEnd = endLine.end
		}
		return editSpan{start: fileLines[mIdx].start, end: spanEnd, newText: adjustedNew}, ""
	}
	if len(trimmedMatches) > 1 {
		shown := trimmedMatches
		countStr := strconv.Itoa(len(trimmedMatches))
		if len(shown) > maxSearchReportMatches {
			shown = shown[:maxSearchReportMatches]
			countStr = fmt.Sprintf("%d+", maxSearchReportMatches)
		}
		lineNums := make([]string, len(shown))
		for j, idx := range shown {
			lineNums[j] = strconv.Itoa(idx + 1)
		}
		snippets := formatDisambigSnippets(fileLines, shown)
		return editSpan{}, fmt.Sprintf("error: edit[%d].old_text matched %s times in %s ignoring indentation (lines %s); include more surrounding context%s", i, countStr, clean, strings.Join(lineNums, ", "), snippets)
	}
	return editSpan{}, fmt.Sprintf("error: edit[%d].old_text not found in %s%s", i, clean, nearestLineHint(fileLines, oldTarget))
}

func applyEditSpans(working string, spans []editSpan) (string, [][2]int) {
	var outBuf strings.Builder
	applied := make([][2]int, 0, len(spans))
	cursor := 0
	for _, sp := range spans {
		outBuf.WriteString(working[cursor:sp.start])
		newStart := outBuf.Len()
		outBuf.WriteString(sp.newText)
		newEnd := outBuf.Len()
		applied = append(applied, [2]int{newStart, newEnd})
		cursor = sp.end
	}
	outBuf.WriteString(working[cursor:])
	return outBuf.String(), applied
}

type searchArgs struct {
	Query         string  `json:"query"`
	Glob          *string `json:"glob"`
	FixedStrings  bool    `json:"fixed_strings"`
	CaseSensitive bool    `json:"case_sensitive"`
	FilesOnly     bool    `json:"files_only"`
	MaxResults    *int    `json:"max_results"`
	ContextLines  *int    `json:"context_lines"`
	Offset        *int    `json:"offset"`
}

type rgEnvelope struct {
	Type string `json:"type"`
	Data struct {
		Path struct {
			Text string `json:"text"`
		} `json:"path"`
		Lines struct {
			Text  string `json:"text"`
			Bytes string `json:"bytes"`
		} `json:"lines"`
		LineNumber int `json:"line_number"`
	} `json:"data"`
}

func needsMultilineRegex(query string) bool {
	for i := 0; i < len(query); i++ {
		switch query[i] {
		case '\n', '\r':
			return true
		case '\\':
			if i+1 < len(query) {
				if query[i+1] == 'n' || query[i+1] == 'r' {
					return true
				}
				i++
			}
		}
	}
	return false
}

func (tr *ToolRouter) toolSearch(ctx context.Context, raw string) ToolOutput {
	var args searchArgs
	if err := jsonv2.Unmarshal([]byte(raw), &args, jsonv2.RejectUnknownMembers(true)); err != nil {
		return ToolOutput{Content: "error: invalid search arguments: " + err.Error()}
	}
	if args.Query == "" && !args.FilesOnly {
		return ToolOutput{Content: "error: search query must not be empty (or set files_only=true to list files)"}
	}
	limit := defaultSearchResults
	if args.MaxResults != nil {
		limit = min(max(*args.MaxResults, 1), maxSearchResults)
	}
	ctxLines := 0
	if !args.FilesOnly && args.ContextLines != nil {
		ctxLines = min(max(*args.ContextLines, 0), maxSearchContextLines)
	}
	offset := 0
	if args.Offset != nil {
		offset = max(*args.Offset, 0)
	}

	var rgArgs []string
	multiline := !args.FixedStrings && args.Query != "" && needsMultilineRegex(args.Query)
	if args.FilesOnly {
		if args.Query == "" {
			rgArgs = []string{"--files", "--null", "--no-config", "--hidden"}
		} else {
			rgArgs = []string{"--files-with-matches", "--null", "--no-config", "--hidden"}
		}
	} else {
		rgArgs = []string{
			"--json",
			"--no-config",
			"--hidden",
			fmt.Sprintf("--max-count=%d", maxSearchPerFile+1),
			fmt.Sprintf("--max-columns=%d", maxSearchColumns),
		}
		if ctxLines > 0 {
			rgArgs = append(rgArgs, "-C", strconv.Itoa(ctxLines))
		}
	}
	// Place caller glob BEFORE mandatory '!' exclusions so ripgrep exclusions always win.
	if args.Glob != nil && *args.Glob != "" {
		if err := plan.ValidateGlobPattern(*args.Glob, false); err != nil {
			return ToolOutput{Content: "error: invalid search glob: " + err.Error()}
		}
		rgArgs = append(rgArgs, "--glob", *args.Glob)
	}
	rgArgs = append(rgArgs,
		"--glob", "!.git",
		"--glob", "!node_modules",
		"--glob", "!.ssh",
		"--glob", "!.aws",
		"--glob", "!.gnupg",
		"--glob", "!.npmrc",
		"--glob", "!.netrc",
		"--glob", "!.pypirc",
		"--glob", "!.git-credentials",
		"--glob", "!.[eE][nN][vV]",
		"--glob", "!.[eE][nN][vV].*",
		"--glob", "!*.[pP][eE][mM]",
		"--glob", "!*.[kK][eE][yY]",
	)
	if args.Query != "" {
		if args.FixedStrings {
			rgArgs = append(rgArgs, "--fixed-strings")
		}
		if multiline {
			rgArgs = append(rgArgs, "--multiline")
		}
		if args.CaseSensitive {
			rgArgs = append(rgArgs, "--case-sensitive")
		} else {
			rgArgs = append(rgArgs, "--ignore-case")
		}
		rgArgs = append(rgArgs, "--", args.Query, ".")
	} else {
		rgArgs = append(rgArgs, ".")
	}

	if err := ctx.Err(); err != nil {
		return ToolOutput{Content: "error: search canceled: " + err.Error()}
	}
	searchCtx, cancelSearch := context.WithCancel(ctx)
	defer cancelSearch()

	cmd := exec.CommandContext(searchCtx, "rg", rgArgs...)
	cmd.Dir = tr.WorktreeRoot.Dir()
	stdoutPipe, err := cmd.StdoutPipe()
	if err != nil {
		return ToolOutput{Content: "error: search pipe failed: " + err.Error()}
	}
	defer func() { _ = stdoutPipe.Close() }()
	var stderr cappedBuffer
	stderr.limit = 64 * 1024
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		return ToolOutput{Content: "error: search failed: " + err.Error()}
	}

	delim := byte('\n')
	noun := "matches"
	zeroMsg := "(0 matches)"
	if args.FilesOnly {
		delim = 0
		noun = "files"
		zeroMsg = "(0 files)"
	}

	var out strings.Builder
	count := 0
	skipped := 0
	bytesRead := 0
	truncated := false
	perFileCount := make(map[string]int)
	moreNoted := make(map[string]bool)
	pendingCtx := make(map[string][]string)
	lastEmittedLine := make(map[string]int)
	var readErr error
	br := bufio.NewReaderSize(io.LimitReader(stdoutPipe, maxSearchStdoutBytes), 32*1024)

	emitItem := func(filePath, formatted string, lineNum int) bool {
		if skipped < offset {
			skipped++
			if filePath != "" {
				delete(pendingCtx, filePath)
			}
			return false
		}
		if count >= limit {
			fmt.Fprintf(&out, "... [capped at %d %s (use offset=%d for more)]\n", limit, noun, offset+count)
			truncated = true
			cancelSearch()
			return true
		}
		if filePath != "" {
			for _, cl := range pendingCtx[filePath] {
				out.WriteString(cl)
				out.WriteByte('\n')
			}
			delete(pendingCtx, filePath)
			lastEmittedLine[filePath] = lineNum
		}
		out.WriteString(formatted)
		out.WriteByte('\n')
		count++
		return false
	}

	for {
		rec, rerr := br.ReadBytes(delim)
		bytesRead += len(rec)
		if args.FilesOnly {
			if rawPath := string(bytes.TrimSuffix(rec, []byte{0})); rawPath != "" {
				p := path.Clean(strings.TrimPrefix(rawPath, "./"))
				if tr.isForbiddenReadPath(p) == "" && emitItem("", p, 0) {
					break
				}
			}
		} else if len(bytes.TrimSpace(rec)) > 0 {
			var env rgEnvelope
			if err := jsonv2.Unmarshal(rec, &env); err == nil && (env.Type == "match" || (ctxLines > 0 && env.Type == "context")) {
				// Skip non-UTF8 lines emitted under lines.bytes cleanly.
				if env.Data.Lines.Bytes == "" && env.Data.Path.Text != "" {
					p := path.Clean(strings.TrimPrefix(env.Data.Path.Text, "./"))
					if tr.isForbiddenReadPath(p) != "" {
						continue
					}
					if env.Type == "context" {
						text := strings.TrimRight(env.Data.Lines.Text, "\r\n")
						formatted := fmt.Sprintf("%s-%d- %s", p, env.Data.LineNumber, text)
						if lastLn, ok := lastEmittedLine[p]; ok && env.Data.LineNumber > lastLn && env.Data.LineNumber <= lastLn+ctxLines && perFileCount[p] <= maxSearchPerFile {
							out.WriteString(formatted)
							out.WriteByte('\n')
						} else if perFileCount[p] < maxSearchPerFile {
							buf := append(pendingCtx[p], formatted)
							if len(buf) > ctxLines {
								buf = buf[len(buf)-ctxLines:]
							}
							pendingCtx[p] = buf
						}
						continue
					}
					perFileCount[p]++
					if perFileCount[p] > maxSearchPerFile {
						delete(pendingCtx, p)
						if skipped >= offset && !moreNoted[p] {
							moreNoted[p] = true
							fmt.Fprintf(&out, "... (+more matches in %s)\n", p)
						}
						continue
					}
					text := strings.TrimRight(env.Data.Lines.Text, "\r\n")
					if multiline {
						text = verifier.TruncateUTF8Prefix(text, maxMultilineMatchBytes, "...")
					}
					if emitItem(p, fmt.Sprintf("%s:%d: %s", p, env.Data.LineNumber, text), env.Data.LineNumber) {
						break
					}
				}
			}
		}
		if bytesRead >= maxSearchStdoutBytes {
			fmt.Fprintf(&out, "... [search output capped]\n")
			truncated = true
			cancelSearch()
			break
		}
		if rerr != nil {
			if !errors.Is(rerr, io.EOF) {
				readErr = rerr
			}
			break
		}
	}

	waitErr := cmd.Wait()
	if !truncated {
		if err := ctx.Err(); err != nil {
			return ToolOutput{Content: "error: search canceled: " + err.Error()}
		}
		if waitErr != nil {
			var exitErr *exec.ExitError
			if errors.As(waitErr, &exitErr) && exitErr.ExitCode() == 1 {
				return ToolOutput{Content: zeroMsg, OK: true}
			}
			errMsg := strings.TrimSpace(stderr.buf.String())
			if errors.As(waitErr, &exitErr) && exitErr.ExitCode() == 2 && count > 0 {
				if errMsg != "" {
					fmt.Fprintf(&out, "... [warning: partial search results: %s]\n", errMsg)
				}
				return ToolOutput{Content: out.String(), OK: true}
			}
			if errMsg != "" {
				return ToolOutput{Content: "error: search failed: " + errMsg}
			}
			return ToolOutput{Content: "error: search failed: " + waitErr.Error()}
		}
		if readErr != nil {
			return ToolOutput{Content: "error: search read failed: " + readErr.Error()}
		}
	}
	if count == 0 && !truncated {
		return ToolOutput{Content: zeroMsg, OK: true}
	}
	return ToolOutput{Content: out.String(), OK: true}
}

type cappedBuffer struct {
	buf   bytes.Buffer
	limit int
}

func (c *cappedBuffer) Write(p []byte) (int, error) {
	rem := c.limit - c.buf.Len()
	if rem > 0 {
		if len(p) > rem {
			c.buf.Write(p[:rem])
		} else {
			c.buf.Write(p)
		}
	}
	return len(p), nil
}

type verifyArgs struct {
	CommandID  *string `json:"command_id"`
	TimeoutSec *int    `json:"timeout_sec"`
}

func (tr *ToolRouter) toolVerify(ctx context.Context, raw string) ToolOutput {
	var args verifyArgs
	if err := jsonv2.Unmarshal([]byte(raw), &args, jsonv2.RejectUnknownMembers(true)); err != nil {
		return ToolOutput{Content: "error: invalid verify arguments: " + err.Error()}
	}
	cmdID := ""
	if args.CommandID != nil {
		cmdID = *args.CommandID
	}
	var timeout time.Duration
	if args.TimeoutSec != nil && *args.TimeoutSec > 0 {
		sec := min(*args.TimeoutSec, maxVerifyTimeoutSec)
		timeout = time.Duration(sec) * time.Second
	}
	res, err := tr.Verifier.RunGate(ctx, cmdID, timeout)
	if err != nil {
		return ToolOutput{
			Content:    "error: verify failed: " + err.Error(),
			GateResult: res,
		}
	}
	var b strings.Builder
	fmt.Fprintf(&b, "outcome=%s exit_code=%d", res.Outcome, res.ExitCode)
	if res.FromCache {
		b.WriteString(" cached=true")
	}
	if res.PauseReason != "" {
		fmt.Fprintf(&b, " pause_reason=%s", res.PauseReason)
	}
	if res.ErrorHash != "" {
		fmt.Fprintf(&b, " error_hash=%s", res.ErrorHash[:min(len(res.ErrorHash), 12)])
	}
	b.WriteByte('\n')
	if res.ErrorTail != "" {
		tail := res.ErrorTail
		if tr.Redact != nil {
			tail = tr.Redact(tail)
		}
		tail = verifier.TruncateHeadTailUTF8(tail, maxVerifyStdoutInTool)
		b.WriteString(tail)
		b.WriteByte('\n')
	}
	return ToolOutput{
		Content:    b.String(),
		OK:         res.Outcome == verifier.OutcomePassed,
		GateResult: res,
	}
}
