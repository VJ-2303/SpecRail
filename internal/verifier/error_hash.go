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
	reHexAddr    = regexp.MustCompile(`0x[0-9a-fA-F]{6,16}`)
	reTimestamp  = regexp.MustCompile(`\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?`)
	reTmpPath    = regexp.MustCompile(`/tmp/[A-Za-z0-9._-]+(?:/[A-Za-z0-9._-]+)*`)
	reDuration   = regexp.MustCompile(`\b\d+(?:\.\d+)?(?:ns|µs|us|ms|s)\b`)
	reGoroutine  = regexp.MustCompile(`\bgoroutine \d+\b`)
	rePID        = regexp.MustCompile(`\b(?:pid|PID)[= ]\d+\b`)
	reMultiSpace = regexp.MustCompile(`[ \t]+`)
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
// collapses duplicate consecutive lines, and keeps at most maxBytes from the
// end (where compilers and test runners emit root-cause diagnostics).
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

	// Keep the tail bounded at line boundaries.
	result := strings.Join(deduped, "\n")
	if len(result) <= maxBytes {
		return result
	}
	// Walk backward keeping full trailing lines.
	var kept []string
	total := 0
	const marker = "... [truncated]\n"
	budget := max(maxBytes-len(marker), 64)
	for i := len(deduped) - 1; i >= 0; i-- {
		lineLen := len(deduped[i]) + 1
		if total+lineLen > budget && len(kept) > 0 {
			break
		}
		kept = append(kept, deduped[i])
		total += lineLen
	}
	var out strings.Builder
	out.WriteString(marker)
	for i := len(kept) - 1; i >= 0; i-- {
		if i < len(kept)-1 {
			out.WriteByte('\n')
		}
		out.WriteString(kept[i])
	}
	s := out.String()
	if len(s) > maxBytes {
		start := len(s) - maxBytes
		for start < len(s) && !utf8.RuneStart(s[start]) {
			start++
		}
		return s[start:]
	}
	return s
}
