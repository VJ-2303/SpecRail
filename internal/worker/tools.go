package worker

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"math"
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
	defaultReadMaxLines   = 400
	defaultReadMaxBytes   = 24 * 1024
	defaultSearchResults  = 50
	maxSearchResults      = 200
	maxDiffOutputBytes    = 24 * 1024
	maxToolResultBytes    = 28 * 1024
	maxVerifyStdoutInTool = 10 * 1024
	maxVerifyTimeoutSec   = 300
	maxSearchStdoutBytes  = 4 * 1024 * 1024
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
				Description: "Atomically replace exact unique substrings or create a new file inside writable_globs.",
				Parameters: jsontext.Value(`{
  "type": "object",
  "additionalProperties": false,
  "properties": {
    "path": { "type": "string" },
    "mode": { "type": "string", "enum": ["replace", "create"] },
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
				Description: "Read a line-numbered slice of a file (max 400 lines / 24 KB).",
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
				Description: "Search repository files with ripgrep JSON output.",
				Parameters: jsontext.Value(`{
  "type": "object",
  "additionalProperties": false,
  "properties": {
    "query": { "type": "string" },
    "glob": { "type": ["string", "null"] },
    "fixed_strings": { "type": "boolean" },
    "case_sensitive": { "type": "boolean" },
    "max_results": { "type": ["integer", "null"] }
  },
  "required": ["query", "glob", "fixed_strings", "case_sensitive", "max_results"]
}`),
			},
		},
		{
			Type: "function",
			Function: inference.FunctionDef{
				Name:        "verify",
				Description: "Run the step verification gate in the isolated Linux sandbox.",
				Parameters: jsontext.Value(`{
  "type": "object",
  "additionalProperties": false,
  "properties": {
    "command_id": { "type": ["string", "null"] },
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
	GateResult *verifier.GateResult
	Blocked    *BlockedSignal
}

// ToolRouter enforces allowlist policy and executes the 6 flat worker tools.
type ToolRouter struct {
	WorktreeRoot *workspace.Root
	Policy       *plan.PolicyEngine
	Verifier     *verifier.Verifier
	ExcludePaths map[string]bool
}

// DispatchTool parses arguments strictly and executes a single tool call.
// Calling this directly also powers rail qualify's protection probe.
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
	if len(out.Content) > maxToolResultBytes {
		out.Content = out.Content[:maxToolResultBytes] + "\n... [output truncated]"
	}
	return out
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
		if isGitInternalPath(relPath) {
			return ToolOutput{Content: "error: .git paths are forbidden"}
		}
		if tr.ExcludePaths[relPath] {
			return ToolOutput{Content: "error: file is excluded from worker access"}
		}
	}
	diff, err := workspace.DiffVsHead(ctx, tr.WorktreeRoot.Dir(), relPath, args.Staged, !args.Staged)
	if err != nil {
		return ToolOutput{Content: "error: diff failed: " + err.Error()}
	}
	if len(tr.ExcludePaths) > 0 {
		diff = filterExcludedDiffSections(diff, tr.ExcludePaths)
	}
	if strings.TrimSpace(diff) == "" {
		return ToolOutput{Content: "(no diff)", OK: true}
	}
	if len(diff) > maxDiffOutputBytes {
		diff = diff[:maxDiffOutputBytes] + "\n... [diff truncated]"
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
	if isGitInternalPath(clean) {
		return ToolOutput{Content: "error: .git paths are forbidden"}
	}
	if tr.ExcludePaths[clean] {
		return ToolOutput{Content: "error: file is excluded from worker access"}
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
		return ToolOutput{Content: "error: read failed: " + err.Error()}
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%s | lines %d-%d/%d | eol=%s | eof_newline=%t",
		clean, res.StartLine, res.EndLine, res.TotalLines, res.LineEnding, res.EOFNewline)
	if res.Truncated {
		b.WriteString(" | truncated=true")
	}
	b.WriteByte('\n')
	if res.Content != "" {
		lines := strings.Split(strings.TrimSuffix(res.Content, "\n"), "\n")
		for i, line := range lines {
			fmt.Fprintf(&b, "%4d| %s\n", res.StartLine+i, line)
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
		if err := tr.WorktreeRoot.WriteFileAtomic(clean, []byte(*args.Content), 0o644); err != nil {
			return ToolOutput{Content: "error: create failed: " + err.Error()}
		}
		return ToolOutput{
			Content: fmt.Sprintf("created %s (%d bytes)", clean, len(*args.Content)),
			OK:      true,
			EditOK:  true,
		}

	case "replace":
		if len(args.Edits) == 0 {
			return ToolOutput{Content: "error: mode=replace requires at least one edit"}
		}
		origBytes, err := tr.WorktreeRoot.ReadFile(clean, 8<<20)
		if err != nil {
			return ToolOutput{Content: "error: read target failed: " + err.Error()}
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

		// Validate ALL edits against original content before modifying any byte.
		type span struct {
			start, end int
			newText    string
		}
		spans := make([]span, 0, len(args.Edits))
		for i, e := range args.Edits {
			if e.OldText == "" {
				return ToolOutput{Content: fmt.Sprintf("error: edit[%d].old_text must not be empty", i)}
			}
			oldTarget := e.OldText
			newTarget := e.NewText
			if normalizeSpan {
				oldTarget = strings.ReplaceAll(e.OldText, "\r\n", "\n")
				newTarget = strings.ReplaceAll(e.NewText, "\r\n", "\n")
			}
			matches := findAllOccurrences(working, oldTarget)
			switch len(matches) {
			case 0:
				hint := nearestLineHint(working, oldTarget)
				return ToolOutput{
					Content: fmt.Sprintf("error: edit[%d].old_text not found in %s%s", i, clean, hint),
				}
			case 1:
				spans = append(spans, span{start: matches[0], end: matches[0] + len(oldTarget), newText: newTarget})
			default:
				lineNums := make([]string, 0, len(matches))
				for _, idx := range matches {
					lineNums = append(lineNums, strconv.Itoa(lineNumberAt(working, idx)))
				}
				return ToolOutput{
					Content: fmt.Sprintf("error: edit[%d].old_text matched %d times in %s (lines %s); include more surrounding context", i, len(matches), clean, strings.Join(lineNums, ", ")),
				}
			}
		}

		// Sort spans and reject overlapping edits before applying.
		slices.SortFunc(spans, func(a, b span) int {
			if a.start != b.start {
				return a.start - b.start
			}
			return a.end - b.end
		})
		for i := 1; i < len(spans); i++ {
			if spans[i].start < spans[i-1].end {
				return ToolOutput{Content: fmt.Sprintf("error: edits overlap in %s", clean)}
			}
		}

		var outBuf strings.Builder
		cursor := 0
		for _, sp := range spans {
			outBuf.WriteString(working[cursor:sp.start])
			outBuf.WriteString(sp.newText)
			cursor = sp.end
		}
		outBuf.WriteString(working[cursor:])

		var finalBytes []byte
		if normalizeSpan {
			finalBytes = workspace.NormalizeLineEndings([]byte(outBuf.String()), origEOL)
		} else {
			finalBytes = []byte(outBuf.String())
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
		if origEOFNL != newEOFNL {
			msg += fmt.Sprintf(" [warning: eof_newline changed %t -> %t]", origEOFNL, newEOFNL)
		}
		return ToolOutput{Content: msg, OK: true, EditOK: true}

	default:
		return ToolOutput{Content: fmt.Sprintf("error: invalid edit mode %q (expected replace or create)", args.Mode)}
	}
}

type searchArgs struct {
	Query         string  `json:"query"`
	Glob          *string `json:"glob"`
	FixedStrings  bool    `json:"fixed_strings"`
	CaseSensitive bool    `json:"case_sensitive"`
	MaxResults    *int    `json:"max_results"`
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

func (tr *ToolRouter) toolSearch(ctx context.Context, raw string) ToolOutput {
	var args searchArgs
	if err := jsonv2.Unmarshal([]byte(raw), &args, jsonv2.RejectUnknownMembers(true)); err != nil {
		return ToolOutput{Content: "error: invalid search arguments: " + err.Error()}
	}
	if args.Query == "" {
		return ToolOutput{Content: "error: search query must not be empty"}
	}
	limit := defaultSearchResults
	if args.MaxResults != nil {
		limit = min(max(*args.MaxResults, 1), maxSearchResults)
	}

	rgArgs := []string{
		"--json",
		"--no-config",
		"--max-count=10",
		"--max-columns=240",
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
		"--glob", "!.env",
		"--glob", "!.env.*",
		"--glob", "!*.pem",
		"--glob", "!*.key",
	)
	if args.FixedStrings {
		rgArgs = append(rgArgs, "--fixed-strings")
	}
	if args.CaseSensitive {
		rgArgs = append(rgArgs, "--case-sensitive")
	} else {
		rgArgs = append(rgArgs, "--ignore-case")
	}
	rgArgs = append(rgArgs, "--", args.Query, ".")

	searchCtx, cancelSearch := context.WithCancel(ctx)
	defer cancelSearch()

	cmd := exec.CommandContext(searchCtx, "rg", rgArgs...)
	cmd.Dir = tr.WorktreeRoot.Dir()
	stdoutPipe, err := cmd.StdoutPipe()
	if err != nil {
		return ToolOutput{Content: "error: search pipe failed: " + err.Error()}
	}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		return ToolOutput{Content: "error: search failed: " + err.Error()}
	}

	var out strings.Builder
	count := 0
	bytesRead := 0
	truncated := false
	br := bufio.NewReaderSize(stdoutPipe, 32*1024)
	for {
		line, rerr := br.ReadBytes('\n')
		bytesRead += len(line)
		if len(bytes.TrimSpace(line)) > 0 {
			var env rgEnvelope
			if err := jsonv2.Unmarshal(line, &env); err == nil && env.Type == "match" {
				// Skip non-UTF8 matches emitted under lines.bytes cleanly.
				if env.Data.Lines.Bytes == "" && env.Data.Path.Text != "" {
					p := path.Clean(strings.TrimPrefix(env.Data.Path.Text, "./"))
					if !tr.ExcludePaths[p] && !isSecretFilename(p) && !isGitInternalPath(p) {
						text := strings.TrimRight(env.Data.Lines.Text, "\r\n")
						fmt.Fprintf(&out, "%s:%d: %s\n", p, env.Data.LineNumber, text)
						count++
						if count >= limit {
							fmt.Fprintf(&out, "... [capped at %d matches]\n", limit)
							truncated = true
							cancelSearch()
							break
						}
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
			break
		}
	}
	_ = stdoutPipe.Close()
	waitErr := cmd.Wait()
	if !truncated && waitErr != nil {
		var exitErr *exec.ExitError
		if errors.As(waitErr, &exitErr) && exitErr.ExitCode() == 1 {
			return ToolOutput{Content: "(0 matches)", OK: true}
		}
		if errMsg := strings.TrimSpace(stderr.String()); errMsg != "" {
			return ToolOutput{Content: "error: search failed: " + errMsg}
		}
		return ToolOutput{Content: "error: search failed: " + waitErr.Error()}
	}
	if count == 0 {
		return ToolOutput{Content: "(0 matches)", OK: true}
	}
	return ToolOutput{Content: out.String(), OK: true}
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
		if len(tail) > maxVerifyStdoutInTool {
			tail = tail[len(tail)-maxVerifyStdoutInTool:]
		}
		b.WriteString(tail)
		b.WriteByte('\n')
	}
	return ToolOutput{
		Content:    b.String(),
		OK:         res.Outcome == verifier.OutcomePassed,
		GateResult: res,
	}
}

func findAllOccurrences(haystack, needle string) []int {
	var out []int
	off := 0
	for {
		idx := strings.Index(haystack[off:], needle)
		if idx < 0 {
			return out
		}
		out = append(out, off+idx)
		off += idx + max(len(needle), 1)
	}
}

func lineNumberAt(s string, byteIdx int) int {
	return 1 + strings.Count(s[:byteIdx], "\n")
}

// nearestLineHint returns a short similarity hint pointing at the closest
// matching window when edit.old_text misses verbatim.
func nearestLineHint(content, needle string) string {
	fileLines := strings.Split(content, "\n")
	needleLines := strings.Split(needle, "\n")
	if len(fileLines) == 0 || len(needleLines) == 0 {
		return ""
	}
	win := len(needleLines)
	if win > len(fileLines) {
		win = len(fileLines)
	}
	needleNorm := strings.TrimSpace(strings.Join(needleLines, "\n"))
	if needleNorm == "" {
		return ""
	}
	needleTokens := tokenSet(needleNorm)

	bestScore := 0.0
	bestStart := 0
	for i := 0; i <= len(fileLines)-win; i++ {
		cand := strings.TrimSpace(strings.Join(fileLines[i:i+win], "\n"))
		score := jaccardScore(needleTokens, tokenSet(cand))
		if score > bestScore {
			bestScore = score
			bestStart = i
		}
	}
	if bestScore < 0.25 {
		return ""
	}
	end := min(bestStart+win, len(fileLines))
	snippet := strings.Join(fileLines[bestStart:end], "\n")
	if len(snippet) > 400 {
		snippet = snippet[:400] + "..."
	}
	return fmt.Sprintf(" (closest match at lines %d-%d, similarity=%.0f%%):\n%s", bestStart+1, end, math.Round(bestScore*100), snippet)
}

func tokenSet(s string) map[string]struct{} {
	fields := strings.Fields(s)
	out := make(map[string]struct{}, len(fields))
	for _, f := range fields {
		out[f] = struct{}{}
	}
	return out
}

func jaccardScore(a, b map[string]struct{}) float64 {
	if len(a) == 0 && len(b) == 0 {
		return 1
	}
	if len(a) == 0 || len(b) == 0 {
		return 0
	}
	inter := 0
	for k := range a {
		if _, ok := b[k]; ok {
			inter++
		}
	}
	union := len(a) + len(b) - inter
	return float64(inter) / float64(union)
}

func isGitInternalPath(clean string) bool {
	return clean == ".git" || strings.HasPrefix(clean, ".git/")
}

func isSecretFilename(clean string) bool {
	base := path.Base(clean)
	return base == ".env" || strings.HasPrefix(base, ".env.") ||
		strings.HasSuffix(base, ".pem") || strings.HasSuffix(base, ".key")
}

func filterExcludedDiffSections(diff string, excluded map[string]bool) string {
	lines := strings.Split(diff, "\n")
	var out strings.Builder
	skip := false
	for i, line := range lines {
		if strings.HasPrefix(line, "diff --git ") {
			skip = false
			fields := strings.Fields(line)
			if len(fields) >= 4 {
				a := strings.TrimPrefix(fields[2], "a/")
				b := strings.TrimPrefix(fields[3], "b/")
				if excluded[path.Clean(a)] || excluded[path.Clean(b)] {
					skip = true
				}
			}
		}
		if skip {
			continue
		}
		out.WriteString(line)
		if i < len(lines)-1 {
			out.WriteByte('\n')
		}
	}
	return out.String()
}
