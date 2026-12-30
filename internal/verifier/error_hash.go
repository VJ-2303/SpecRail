package verifier

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"regexp"
	"strings"
	"unicode/utf8"

	"github.com/charmbracelet/x/ansi"
)

var (
	reHexAddr      = regexp.MustCompile(`0x[0-9a-fA-F]{6,16}`)
	reTimestamp    = regexp.MustCompile(`\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?`)
	reTmpPath      = regexp.MustCompile(`/tmp/[A-Za-z0-9._-]+(?:/[A-Za-z0-9._-]+)*`)
	reDuration     = regexp.MustCompile(`\b\d+(?:\.\d+)?(?:ns|µs|us|ms|s)\b`)
	reNodeDuration = regexp.MustCompile(`\bduration_ms[: ]+\d+(?:\.\d+)?\b`)
	reRubyRate     = regexp.MustCompile(`\b\d+(?:\.\d+)? (runs|assertions)/s\b`)
	reGoroutine    = regexp.MustCompile(`\bgoroutine \d+\b`)
	rePID          = regexp.MustCompile(`\b(?:pid|PID)[= ]\d+\b`)
	reMultiSpace   = regexp.MustCompile(`[ \t]+`)
)

// NormalizeErrorOutput strips ANSI escapes and volatile runtime noise so
// identical underlying failures produce stable error hashes.
func NormalizeErrorOutput(output string) string {
	s := ansi.Strip(output)
	s = strings.ReplaceAll(s, "\r\n", "\n")
	s = reTimestamp.ReplaceAllString(s, "<TS>")
	s = reTmpPath.ReplaceAllString(s, "<TMP>")
	s = reHexAddr.ReplaceAllString(s, "<ADDR>")
	s = reGoroutine.ReplaceAllString(s, "goroutine <N>")
	s = rePID.ReplaceAllString(s, "pid=<N>")
	s = reDuration.ReplaceAllString(s, "<DUR>")
	s = reNodeDuration.ReplaceAllString(s, "duration_ms <DUR>")
	s = reRubyRate.ReplaceAllString(s, "<N> $1/s")

	lines := strings.Split(s, "\n")
	out := make([]string, 0, len(lines))
	for _, line := range lines {
		trimmed := strings.TrimSpace(reMultiSpace.ReplaceAllString(line, " "))
		if trimmed == "" {
			continue
		}
		out = append(out, trimmed)
	}
	return strings.Join(out, "\n")
}

// NormalizeErrorHash returns the deterministic SHA-256 hex digest of argv and
// normalized failure output.
func NormalizeErrorHash(argv []string, output string) string {
	h := sha256.New()
	for _, a := range argv {
		h.Write([]byte(a))
		h.Write([]byte{0})
	}
	h.Write([]byte{1})
	h.Write([]byte(NormalizeErrorOutput(output)))
	return hex.EncodeToString(h.Sum(nil))
}

// DeduplicatedErrorTail strips ANSI codes, combines stderr and stdout,
// collapses duplicate consecutive lines, and caps output at maxBytes while
// preserving ~40% head (compiler root causes) and ~60% tail (test summaries).
func DeduplicatedErrorTail(stdout, stderr string, maxBytes int) string {
	if maxBytes <= 0 {
		maxBytes = DefaultErrorTailBytes
	}
	var combined strings.Builder
	sOut := strings.TrimSpace(ansi.Strip(strings.ReplaceAll(stdout, "\r\n", "\n")))
	sErr := strings.TrimSpace(ansi.Strip(strings.ReplaceAll(stderr, "\r\n", "\n")))
	if sOut != "" {
		combined.WriteString(sOut)
	}
	if sErr != "" {
		if combined.Len() > 0 {
			combined.WriteString("\n--- stderr ---\n")
		}
		combined.WriteString(sErr)
	}
	if combined.Len() == 0 {
		return ""
	}

	rawLines := strings.Split(combined.String(), "\n")
	deduped := make([]string, 0, len(rawLines))
	runCount := 0
	flushRun := func() {
		if runCount > 1 && len(deduped) > 0 {
			deduped[len(deduped)-1] = fmt.Sprintf("%s  [x%d]", deduped[len(deduped)-1], runCount)
		}
		runCount = 0
	}
	for _, line := range rawLines {
		trimmed := strings.TrimRight(line, " \t")
		if trimmed == "" {
			if len(deduped) > 0 && deduped[len(deduped)-1] != "" {
				flushRun()
				deduped = append(deduped, "")
			}
			continue
		}
		if len(deduped) > 0 && deduped[len(deduped)-1] == trimmed {
			runCount++
			continue
		}
		flushRun()
		deduped = append(deduped, trimmed)
		runCount = 1
	}
	flushRun()

	result := strings.Join(deduped, "\n")
	return TruncateHeadTailUTF8(result, maxBytes)
}

// TruncateHeadTailUTF8 caps s at maxBytes while staying UTF-8-safe.
// When line boundaries fit, it keeps roughly 40% head (compiler root causes)
// and 60% tail (test runner summaries) separated by an omission marker.
func TruncateHeadTailUTF8(s string, maxBytes int) string {
	if maxBytes <= 0 {
		return ""
	}
	if len(s) <= maxBytes {
		return s
	}

	lines := strings.Split(s, "\n")
	worstMarkerLen := len(fmt.Sprintf("\n... [%d lines omitted] ...\n", len(lines)))
	if len(lines) >= 3 && maxBytes > worstMarkerLen+2 {
		budget := maxBytes - worstMarkerLen
		headBudget := budget * 40 / 100
		headEnd := 0
		headBytes := 0
		for headEnd < len(lines) {
			add := len(lines[headEnd])
			if headEnd > 0 {
				add++
			}
			if headBytes+add > headBudget {
				break
			}
			headBytes += add
			headEnd++
		}
		tailBudget := budget - headBytes
		tailStart := len(lines)
		tailBytes := 0
		for tailStart > headEnd {
			add := len(lines[tailStart-1])
			if tailStart < len(lines) {
				add++
			}
			if tailBytes+add > tailBudget {
				break
			}
			tailBytes += add
			tailStart--
		}
		if headEnd > 0 && tailStart < len(lines) && tailStart > headEnd {
			omitted := tailStart - headEnd
			marker := fmt.Sprintf("\n... [%d lines omitted] ...\n", omitted)
			return strings.Join(lines[:headEnd], "\n") + marker + strings.Join(lines[tailStart:], "\n")
		}
	}

	// Byte-level UTF-8-safe 40% head / 60% tail fallback for huge lines or small limits.
	const shortMarker = "\n...\n"
	if maxBytes > len(shortMarker)+2 {
		rem := maxBytes - len(shortMarker)
		headBudget := rem * 40 / 100
		tailBudget := rem - headBudget
		headEnd := headBudget
		for headEnd > 0 && !utf8.RuneStart(s[headEnd]) {
			headEnd--
		}
		tailStart := len(s) - tailBudget
		for tailStart < len(s) && !utf8.RuneStart(s[tailStart]) {
			tailStart++
		}
		return s[:headEnd] + shortMarker + s[tailStart:]
	}

	start := len(s) - maxBytes
	for start < len(s) && !utf8.RuneStart(s[start]) {
		start++
	}
	return s[start:]
}

// TruncateUTF8Prefix caps s at maxBytes without splitting a multi-byte UTF-8 rune,
// appending suffix when truncation occurs.
func TruncateUTF8Prefix(s string, maxBytes int, suffix string) string {
	if maxBytes <= 0 {
		return ""
	}
	if len(s) <= maxBytes {
		return s
	}
	if len(suffix) > maxBytes {
		suffix = suffix[:maxBytes]
	}
	budget := maxBytes - len(suffix)
	if budget <= 0 {
		return suffix
	}
	cut := min(budget, len(s))
	for cut > 0 && cut < len(s) && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + suffix
}
