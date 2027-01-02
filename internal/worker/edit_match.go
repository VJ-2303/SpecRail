package worker

import (
	"bytes"
	"encoding/json/jsontext"
	"encoding/xml"
	"errors"
	"fmt"
	"go/parser"
	"go/token"
	"io"
	"math"
	"path"
	"regexp"
	"strings"

	"github.com/pelletier/go-toml/v2"

	"rail/internal/verifier"
)

const (
	maxEditReceiptBytes  = 2048
	maxEditDisambigBytes = 1536
	maxDisambigMatches   = 4
)

var (
	// Match toolRead's "%4d| " format strictly (space prefix, pipe+space or EOL).
	reReadLinePrefix = regexp.MustCompile(`^ *\d+\|(?: |$)`)
	// Tokenize identifiers/numbers separately from punctuation so foo(a) matches foo(b).
	reSimilarityToken = regexp.MustCompile(`[A-Za-z0-9_]+|[^\sA-Za-z0-9_]`)
	// Match real heredoc starts (<<EOF, <<-EOF, << 'END') without rejecting bitshifts (x << 1) or trailing stream ops (std::cout <<).
	reHeredocStart = regexp.MustCompile("<<-?[ \t]*['\"]?[A-Za-z_]\\w*")
)

const maxSearchReportMatches = 32

func findAllOccurrences(haystack, needle string) ([]int, bool) {
	if needle == "" {
		return nil, false
	}
	var out []int
	off := 0
	for {
		idx := strings.Index(haystack[off:], needle)
		if idx < 0 {
			return out, false
		}
		if len(out) >= maxSearchReportMatches {
			return out, true
		}
		out = append(out, off+idx)
		off += idx + 1
	}
}

func findNonOverlappingOccurrences(haystack, needle string) []int {
	if needle == "" {
		return nil
	}
	var out []int
	off := 0
	for {
		idx := strings.Index(haystack[off:], needle)
		if idx < 0 {
			return out
		}
		out = append(out, off+idx)
		off += idx + len(needle)
	}
}

func lineNumberAt(s string, byteIdx int) int {
	return 1 + strings.Count(s[:byteIdx], "\n")
}

// lineNumbersForOffsets maps sorted byte offsets to 1-based line numbers in one forward pass.
func lineNumbersForOffsets(s string, offsets []int) []int {
	lines := make([]int, len(offsets))
	pos := 0
	line := 1
	for i, off := range offsets {
		if off > pos {
			line += strings.Count(s[pos:off], "\n")
			pos = off
		}
		lines[i] = line
	}
	return lines
}

type indexedLine struct {
	start   int
	end     int
	content string
	eol     string
}

func splitIndexedLines(s string) []indexedLine {
	if s == "" {
		return nil
	}
	var out []indexedLine
	start := 0
	for start < len(s) {
		nl := strings.IndexByte(s[start:], '\n')
		if nl < 0 {
			content := s[start:]
			eol := ""
			if strings.HasSuffix(content, "\r") {
				content = strings.TrimSuffix(content, "\r")
				eol = "\r"
			}
			out = append(out, indexedLine{start: start, end: len(s), content: content, eol: eol})
			break
		}
		end := start + nl + 1
		content := s[start : start+nl]
		eol := "\n"
		if strings.HasSuffix(content, "\r") {
			content = strings.TrimSuffix(content, "\r")
			eol = "\r\n"
		}
		out = append(out, indexedLine{start: start, end: end, content: content, eol: eol})
		start = end
	}
	return out
}

func stripReadLinePrefixes(s string) (string, bool) {
	return stripReadLinePrefixesMin(s, 2)
}

func stripReadLinePrefixesMin(s string, minLines int) (string, bool) {
	lines := strings.Split(s, "\n")
	stripped := make([]string, len(lines))
	matchedCount := 0
	for i, line := range lines {
		if strings.TrimRight(line, "\r") == "" {
			stripped[i] = line
			continue
		}
		loc := reReadLinePrefix.FindStringIndex(line)
		if loc == nil {
			return s, false
		}
		matchedCount++
		stripped[i] = line[loc[1]:]
	}
	// Require at least minLines prefixed non-empty lines (2 by default to avoid
	// stripping legitimate single-line pipe expressions like "1|2").
	if matchedCount < minLines {
		return s, false
	}
	out := strings.Join(stripped, "\n")
	if out == "" {
		return s, false
	}
	return out, true
}

func findTrimmedMatches(fileLines []indexedLine, oldLines []string) []int {
	if len(oldLines) == 0 || len(oldLines) > len(fileLines) {
		return nil
	}
	hasNonEmpty := false
	oldTrimmed := make([]string, len(oldLines))
	for i, l := range oldLines {
		t := strings.TrimSpace(l)
		if t != "" {
			hasNonEmpty = true
		}
		oldTrimmed[i] = t
	}
	if !hasNonEmpty {
		return nil
	}
	var out []int
	for i := 0; i <= len(fileLines)-len(oldTrimmed); i++ {
		match := true
		for j, want := range oldTrimmed {
			if strings.TrimSpace(fileLines[i+j].content) != want {
				match = false
				break
			}
		}
		if match {
			out = append(out, i)
		}
	}
	return out
}

func leadingWhitespace(s string) string {
	i := 0
	for i < len(s) && (s[i] == ' ' || s[i] == '\t') {
		i++
	}
	return s[:i]
}

func trailingWhitespace(s string) string {
	i := len(s)
	for i > 0 && (s[i-1] == ' ' || s[i-1] == '\t') {
		i--
	}
	return s[i:]
}

func computeUniformIndentDelta(fileLines []indexedLine, matchIdx int, oldLines []string) (int, string, bool) {
	mode := 0
	delta := ""
	seen := false
	for j, oldLine := range oldLines {
		if strings.TrimSpace(oldLine) == "" {
			continue
		}
		fileLine := fileLines[matchIdx+j].content
		if trailingWhitespace(fileLine) != trailingWhitespace(oldLine) {
			return 0, "", false
		}
		fIndent := leadingWhitespace(fileLine)
		oIndent := leadingWhitespace(oldLine)
		var curMode int
		var curDelta string
		switch {
		case fIndent == oIndent:
			curMode = 0
			curDelta = ""
		case strings.HasPrefix(fIndent, oIndent):
			curMode = 1
			curDelta = fIndent[len(oIndent):]
		case strings.HasPrefix(oIndent, fIndent):
			curMode = -1
			curDelta = oIndent[len(fIndent):]
		default:
			return 0, "", false
		}
		if !seen {
			seen = true
			mode = curMode
			delta = curDelta
			continue
		}
		if curMode != mode || curDelta != delta {
			return 0, "", false
		}
	}
	if !seen || mode == 0 || delta == "" {
		return 0, "", false
	}
	return mode, delta, true
}

func isTrailingWhitespaceOnlyMismatch(fileLines []indexedLine, matchIdx int, oldLines []string) bool {
	trailingDiff := false
	for j, oldLine := range oldLines {
		fileLine := fileLines[matchIdx+j].content
		if strings.TrimSpace(oldLine) == "" {
			if fileLine != oldLine {
				trailingDiff = true
			}
			continue
		}
		if leadingWhitespace(fileLine) != leadingWhitespace(oldLine) {
			return false
		}
		if trailingWhitespace(fileLine) != trailingWhitespace(oldLine) {
			trailingDiff = true
		}
	}
	return trailingDiff
}

func hasMultilineBacktick(s string) bool {
	for line := range strings.SplitSeq(s, "\n") {
		if strings.Count(line, "`")%2 != 0 {
			return true
		}
	}
	return false
}

func hasUnsafeIndentDelimiter(s string) bool {
	return hasMultilineBacktick(s) ||
		strings.Contains(s, `"""`) ||
		strings.Contains(s, `'''`) ||
		reHeredocStart.MatchString(s)
}

func hasUnsafeIndentContext(fileLines []indexedLine, mIdx int, newText string) bool {
	if hasUnsafeIndentDelimiter(newText) {
		return true
	}
	var backticks, tripleDouble, tripleSingle int
	for i := range mIdx {
		c := fileLines[i].content
		backticks += strings.Count(c, "`")
		tripleDouble += strings.Count(c, `"""`)
		tripleSingle += strings.Count(c, `'''`)
	}
	return backticks%2 != 0 || tripleDouble%2 != 0 || tripleSingle%2 != 0
}

func applyIndentDelta(fileLines []indexedLine, mIdx int, newText string, mode int, delta string) (string, bool) {
	if newText == "" || mode == 0 || delta == "" {
		return newText, true
	}
	// Never rewrite indentation inside multiline raw/triple-quoted/heredoc literals
	// (either introduced in newText or already open before mIdx).
	if hasUnsafeIndentContext(fileLines, mIdx, newText) {
		return "", false
	}
	deltaHasTab := strings.ContainsRune(delta, '\t')
	deltaHasSpace := strings.ContainsRune(delta, ' ')
	lines := strings.Split(newText, "\n")
	for i, line := range lines {
		if strings.TrimSpace(strings.TrimRight(line, "\r")) == "" {
			continue
		}
		if mode > 0 {
			// Refuse shifts that would mix tabs and spaces on indented lines.
			if (deltaHasTab && strings.HasPrefix(line, " ")) || (deltaHasSpace && strings.HasPrefix(line, "\t")) {
				return "", false
			}
			lines[i] = delta + line
			continue
		}
		if !strings.HasPrefix(line, delta) {
			return "", false
		}
		lines[i] = line[len(delta):]
	}
	return strings.Join(lines, "\n"), true
}

func formatLineNumberedBlock(fileLines []indexedLine, startIdx, count int) string {
	endIdx := min(startIdx+count, len(fileLines))
	var b strings.Builder
	for i := startIdx; i < endIdx; i++ {
		fmt.Fprintf(&b, "%4d| %s\n", i+1, fileLines[i].content)
	}
	return verifier.TruncateUTF8Prefix(strings.TrimSuffix(b.String(), "\n"), 1200, "\n... [block truncated]")
}

// formatDisambigSnippets renders compact line-numbered ±1-line snippets around
// up to maxDisambigMatches ambiguous match sites so the worker can add context
// immediately without spending an extra read turn.
func formatDisambigSnippets(fileLines []indexedLine, matchLineIdxs []int) string {
	if len(fileLines) == 0 || len(matchLineIdxs) == 0 {
		return ""
	}
	var b strings.Builder
	shown := min(len(matchLineIdxs), maxDisambigMatches)
	for _, idx := range matchLineIdxs[:shown] {
		lo := max(0, idx-1)
		hi := min(len(fileLines), idx+2)
		fmt.Fprintf(&b, "\n--- match near line %d ---\n", idx+1)
		for i := lo; i < hi; i++ {
			fmt.Fprintf(&b, "%4d| %s\n", i+1, fileLines[i].content)
		}
	}
	if len(matchLineIdxs) > shown {
		fmt.Fprintf(&b, "... (%d more matches)\n", len(matchLineIdxs)-shown)
	}
	return verifier.TruncateUTF8Prefix(b.String(), maxEditDisambigBytes, "\n... [snippets truncated]")
}

func buildEditReceipt(resultText string, applied [][2]int) string {
	if resultText == "" || len(applied) == 0 {
		return ""
	}
	lines := strings.Split(resultText, "\n")
	if strings.HasSuffix(resultText, "\n") && len(lines) > 0 {
		lines = lines[:len(lines)-1]
	}
	if len(lines) == 0 {
		return ""
	}
	type win struct{ start, end int }
	wins := make([]win, 0, len(applied))
	for _, sp := range applied {
		sIdx := min(sp[0], len(resultText))
		eIdx := min(sp[1], len(resultText))
		if eIdx > sIdx && resultText[eIdx-1] == '\n' {
			eIdx--
		}
		startLine := lineNumberAt(resultText, sIdx)
		endLine := lineNumberAt(resultText, eIdx)
		lo := max(1, startLine-2)
		hi := min(len(lines), endLine+2)
		if len(wins) > 0 && lo <= wins[len(wins)-1].end {
			wins[len(wins)-1].end = max(wins[len(wins)-1].end, hi)
		} else {
			wins = append(wins, win{start: lo, end: hi})
		}
	}
	var b strings.Builder
	for _, w := range wins {
		fmt.Fprintf(&b, "\n--- lines %d-%d ---\n", w.start, w.end)
		for ln := w.start; ln <= w.end; ln++ {
			text := strings.TrimSuffix(lines[ln-1], "\r")
			fmt.Fprintf(&b, "%4d| %s\n", ln, text)
		}
	}
	return b.String()
}

// syntaxNote runs fast, zero-subprocess syntax validation for Go, JSON, TOML,
// and XML-family files after a successful edit. Diagnostics are strictly
// informational and never block multi-edit sequences.
func syntaxNote(cleanPath string, data []byte) string {
	switch strings.ToLower(path.Ext(cleanPath)) {
	case ".go":
		fset := token.NewFileSet()
		if _, err := parser.ParseFile(fset, cleanPath, data, parser.SkipObjectResolution); err != nil {
			return fmt.Sprintf("\n[syntax warning: %s]", verifier.TruncateUTF8Prefix(err.Error(), 240, "..."))
		}
	case ".json":
		if !jsontext.Value(data).IsValid() {
			return "\n[syntax note: file is not valid strict JSON]"
		}
	case ".toml":
		var doc any
		if err := toml.Unmarshal(data, &doc); err != nil {
			return fmt.Sprintf("\n[syntax warning: %s]", verifier.TruncateUTF8Prefix(err.Error(), 240, "..."))
		}
	case ".xml", ".svg", ".pom", ".csproj":
		dec := xml.NewDecoder(bytes.NewReader(data))
		for {
			if _, err := dec.Token(); err != nil {
				if errors.Is(err, io.EOF) {
					break
				}
				return fmt.Sprintf("\n[syntax warning: %s]", verifier.TruncateUTF8Prefix(err.Error(), 240, "..."))
			}
		}
	}
	return ""
}

const (
	maxNearestHintLines = 10000
	maxNearestHintWin   = 80
)

// nearestLineHint returns a line-numbered similarity hint pointing at the closest
// matching window (with ±1 line of surrounding context) when edit.old_text
// misses verbatim.
func nearestLineHint(fileLines []indexedLine, needle string) string {
	needle = strings.TrimRight(needle, "\r\n")
	needleLines := strings.Split(needle, "\n")
	if len(fileLines) == 0 || len(needleLines) == 0 || len(fileLines) > maxNearestHintLines {
		return ""
	}
	win := min(len(needleLines), len(fileLines))
	if win > maxNearestHintWin {
		return ""
	}
	needleNorm := strings.TrimSpace(needle)
	if needleNorm == "" {
		return ""
	}
	needleTokens := tokenSet(needleNorm)
	if len(needleTokens) == 0 {
		return ""
	}

	const maxHintLineBytes = 4096
	lineToks := make([][]string, len(fileLines))
	for i, fl := range fileLines {
		if len(fl.content) <= maxHintLineBytes {
			lineToks[i] = reSimilarityToken.FindAllString(fl.content, -1)
		}
	}

	winCounts := make(map[string]int, len(needleTokens)*2)
	inter := 0
	addLine := func(toks []string) {
		for _, tok := range toks {
			if winCounts[tok] == 0 {
				if _, ok := needleTokens[tok]; ok {
					inter++
				}
			}
			winCounts[tok]++
		}
	}
	removeLine := func(toks []string) {
		for _, tok := range toks {
			winCounts[tok]--
			if winCounts[tok] == 0 {
				delete(winCounts, tok)
				if _, ok := needleTokens[tok]; ok {
					inter--
				}
			}
		}
	}
	scoreWin := func() float64 {
		if len(winCounts) == 0 {
			return 0
		}
		return float64(inter) / float64(len(needleTokens)+len(winCounts)-inter)
	}

	for j := range win {
		addLine(lineToks[j])
	}
	bestScore := scoreWin()
	bestStart := 0
	for i := 1; i <= len(fileLines)-win; i++ {
		removeLine(lineToks[i-1])
		addLine(lineToks[i+win-1])
		if score := scoreWin(); score > bestScore {
			bestScore = score
			bestStart = i
		}
	}
	if bestScore < 0.25 {
		return ""
	}
	end := min(bestStart+win, len(fileLines))
	ctxStart := max(0, bestStart-1)
	ctxEnd := min(len(fileLines), end+1)
	block := formatLineNumberedBlock(fileLines, ctxStart, ctxEnd-ctxStart)
	return fmt.Sprintf(" (closest match at lines %d-%d, similarity=%.0f%%):\n%s", bestStart+1, end, math.Round(bestScore*100), block)
}

func tokenSet(s string) map[string]struct{} {
	toks := reSimilarityToken.FindAllString(s, -1)
	out := make(map[string]struct{}, len(toks))
	for _, tok := range toks {
		out[tok] = struct{}{}
	}
	return out
}

func isSecretFilename(clean string) bool {
	lower := strings.ToLower(clean)
	for seg := range strings.SplitSeq(lower, "/") {
		switch seg {
		case ".ssh", ".aws", ".gnupg":
			return true
		}
	}
	base := path.Base(lower)
	switch base {
	case ".env", ".npmrc", ".netrc", ".pypirc", ".git-credentials":
		return true
	}
	return strings.HasPrefix(base, ".env.") ||
		strings.HasSuffix(base, ".pem") || strings.HasSuffix(base, ".key")
}
