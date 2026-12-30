package workspace

import (
	"path"
	"strings"
)

const diffMnemonicPrefixes = "abcwio12"

// StripExcludedDiffs removes unified diff sections whose source or destination
// path appears in excluded.
func StripExcludedDiffs(diff string, excluded map[string]bool) string {
	if diff == "" || len(excluded) == 0 {
		return diff
	}
	return StripExcludedDiffsFunc(diff, func(p string) bool { return excluded[p] })
}

// StripExcludedDiffsFunc removes unified diff sections for which drop(path)
// returns true. It handles quoted C-escaped Git paths, paths with spaces,
// mnemonic prefixes (a/b, c/w, i/o, 1/2), /dev/null, and Binary files lines.
func StripExcludedDiffsFunc(diff string, drop func(string) bool) string {
	if diff == "" || drop == nil {
		return diff
	}
	lines := strings.Split(diff, "\n")
	kept := make([]string, 0, len(lines))
	for i := 0; i < len(lines); {
		if !strings.HasPrefix(lines[i], "diff --git ") {
			kept = append(kept, lines[i])
			i++
			continue
		}
		j := i + 1
		for j < len(lines) && !strings.HasPrefix(lines[j], "diff --git ") {
			j++
		}
		if !diffSectionExcluded(lines[i:j], drop) {
			kept = append(kept, lines[i:j]...)
		}
		i = j
	}
	return strings.Join(kept, "\n")
}

// StripExcludedDiffStat removes `git diff --stat` lines naming any excluded path
// and drops the trailing summary line when any entry was filtered so counts stay accurate.
func StripExcludedDiffStat(stat string, excluded map[string]bool) string {
	if stat == "" || len(excluded) == 0 {
		return stat
	}
	return StripExcludedDiffStatFunc(stat, func(p string) bool { return excluded[p] })
}

// StripExcludedDiffStatFunc removes `git diff --stat --no-renames` lines for
// which drop(path) returns true and drops the trailing summary line if any line
// was removed.
func StripExcludedDiffStatFunc(stat string, drop func(string) bool) string {
	if stat == "" || drop == nil {
		return stat
	}
	lines := strings.Split(stat, "\n")
	kept := make([]string, 0, len(lines))
	keptIsSummaryCandidate := make([]bool, 0, len(lines))
	dropped := false
	for _, line := range lines {
		sep := strings.LastIndex(line, " | ")
		if sep < 0 {
			kept = append(kept, line)
			trim := strings.TrimSpace(line)
			keptIsSummaryCandidate = append(keptIsSummaryCandidate, strings.Contains(trim, "file changed") || strings.Contains(trim, "files changed"))
			continue
		}
		name := parseDiffHeaderToken(line[:sep])
		if name != "" && drop(name) {
			dropped = true
			continue
		}
		kept = append(kept, line)
		keptIsSummaryCandidate = append(keptIsSummaryCandidate, false)
	}
	if !dropped {
		return stat
	}
	out := make([]string, 0, len(kept))
	for i, line := range kept {
		if keptIsSummaryCandidate[i] {
			continue
		}
		out = append(out, line)
	}
	return strings.Join(out, "\n")
}

func diffSectionExcluded(section []string, drop func(string) bool) bool {
	for _, line := range section {
		if strings.HasPrefix(line, "@@") {
			break
		}
		switch {
		case strings.HasPrefix(line, "diff --git "):
			a, b := splitDiffGitHeader(strings.TrimPrefix(line, "diff --git "))
			if (a != "" && drop(a)) || (b != "" && drop(b)) {
				return true
			}
		case strings.HasPrefix(line, "--- "):
			if p := parseDiffFileLine(strings.TrimPrefix(line, "--- ")); p != "" && drop(p) {
				return true
			}
		case strings.HasPrefix(line, "+++ "):
			if p := parseDiffFileLine(strings.TrimPrefix(line, "+++ ")); p != "" && drop(p) {
				return true
			}
		case strings.HasPrefix(line, "Binary files ") && strings.HasSuffix(line, " differ"):
			body := strings.TrimSuffix(strings.TrimPrefix(line, "Binary files "), " differ")
			if a, b, ok := splitBinaryFilesLine(body); ok && (drop(a) || drop(b)) {
				return true
			}
		}
	}
	return false
}

func parseDiffFileLine(raw string) string {
	return parseDiffHeaderToken(strings.TrimSuffix(raw, "\t"))
}

func hasDiffMnemonicPrefix(p string) bool {
	return len(p) >= 2 && p[1] == '/' && strings.ContainsRune(diffMnemonicPrefixes, rune(p[0]))
}

func normalizeDiffPath(p string) string {
	if p == "" || p == "/dev/null" {
		return ""
	}
	if hasDiffMnemonicPrefix(p) {
		p = p[2:]
	}
	if p == "" {
		return ""
	}
	return path.Clean(p)
}

func unquoteGitPath(raw string) (string, bool) {
	if len(raw) < 2 || raw[0] != '"' {
		return raw, true
	}
	var b strings.Builder
	for i := 1; i < len(raw); i++ {
		c := raw[i]
		if c == '"' {
			return b.String(), true
		}
		if c != '\\' {
			b.WriteByte(c)
			continue
		}
		i++
		if i >= len(raw) {
			return raw, false
		}
		switch raw[i] {
		case 'a':
			b.WriteByte('\a')
		case 'b':
			b.WriteByte('\b')
		case 'f':
			b.WriteByte('\f')
		case 'n':
			b.WriteByte('\n')
		case 'r':
			b.WriteByte('\r')
		case 't':
			b.WriteByte('\t')
		case 'v':
			b.WriteByte('\v')
		case '\\', '"':
			b.WriteByte(raw[i])
		default:
			if raw[i] >= '0' && raw[i] <= '7' {
				val := 0
				digits := 0
				for digits < 3 && i < len(raw) && raw[i] >= '0' && raw[i] <= '7' {
					val = val*8 + int(raw[i]-'0')
					i++
					digits++
				}
				i--
				b.WriteByte(byte(val))
			} else {
				b.WriteByte(raw[i])
			}
		}
	}
	return raw, false
}

func parseDiffHeaderToken(tok string) string {
	tok = strings.TrimSpace(tok)
	if strings.HasPrefix(tok, `"`) {
		if decoded, ok := unquoteGitPath(tok); ok {
			tok = decoded
		}
	}
	return normalizeDiffPath(tok)
}

func splitDiffGitHeader(rest string) (string, string) {
	var tokens []string
	for i := 0; i < len(rest); {
		for i < len(rest) && rest[i] == ' ' {
			i++
		}
		if i >= len(rest) {
			break
		}
		start := i
		if rest[i] == '"' {
			i++
			for i < len(rest) {
				if rest[i] == '\\' {
					if i+1 >= len(rest) {
						i++
						break
					}
					i += 2
					continue
				}
				if rest[i] == '"' {
					i++
					break
				}
				i++
			}
		} else {
			for i < len(rest) && rest[i] != ' ' {
				i++
			}
		}
		tokens = append(tokens, rest[start:i])
	}
	if len(tokens) == 2 {
		return parseDiffHeaderToken(tokens[0]), parseDiffHeaderToken(tokens[1])
	}
	for i := 0; i < len(rest); i++ {
		if rest[i] != ' ' {
			continue
		}
		left := strings.TrimSpace(rest[:i])
		right := strings.TrimSpace(rest[i+1:])
		if looksDiffPrefixed(left) && looksDiffPrefixed(right) {
			return parseDiffHeaderToken(left), parseDiffHeaderToken(right)
		}
	}
	return "", ""
}

func looksDiffPrefixed(tok string) bool {
	raw := tok
	if strings.HasPrefix(raw, `"`) {
		decoded, ok := unquoteGitPath(raw)
		if !ok {
			return false
		}
		raw = decoded
	}
	return hasDiffMnemonicPrefix(raw)
}

func splitBinaryFilesLine(body string) (string, string, bool) {
	off := 0
	for {
		idx := strings.Index(body[off:], " and ")
		if idx < 0 {
			return "", "", false
		}
		idx += off
		left := strings.TrimSpace(body[:idx])
		right := strings.TrimSpace(body[idx+5:])
		a := parseDiffHeaderToken(left)
		b := parseDiffHeaderToken(right)
		if a != "" && b != "" {
			return a, b, true
		}
		off = idx + 1
	}
}
