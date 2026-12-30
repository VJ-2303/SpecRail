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
	reHexAddr       = regexp.MustCompile(`0x[0-9a-fA-F]{6,16}`)
	reTimestamp     = regexp.MustCompile(`\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?`)
	reClock         = regexp.MustCompile(`\b(?:[01]\d|2[0-3]):[0-5]\d:[0-5]\d(?:\.\d+)?\b`)
	reUUID          = regexp.MustCompile(`\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b`)
	reTmpPath       = regexp.MustCompile(`/tmp/[A-Za-z0-9._-]+(?:/[A-Za-z0-9._-]+)*`)
	reJavaIdentity  = regexp.MustCompile(`\b([A-Za-z_][A-Za-z0-9_.$]*)@[0-9a-fA-F]{6,16}\b`)
	reSanitizerPID  = regexp.MustCompile(`==\d+==`)
	reRustThreadTID = regexp.MustCompile(`(thread '[^']*' )\(\d+\)`)
	reMultiUnitDur  = regexp.MustCompile(`\b(?:\d+h\d+m(?:\d+(?:\.\d+)?s)?|\d+h\d+(?:\.\d+)?s|\d+m\d+(?:\.\d+)?s)(?:\d+(?:\.\d+)?ms)?\b`)
	reDuration      = regexp.MustCompile(`\b\d+(?:\.\d+)?(?:ns|µs|us|ms|s|secs?|seconds?|\s+(?:secs?|seconds?))\b`)
	reNodeDuration  = regexp.MustCompile(`\bduration_ms[: ]+\d+(?:\.\d+)?\b`)
	reRubyRate      = regexp.MustCompile(`\b\d+(?:\.\d+)? (runs|assertions)/s\b`)
	reGoroutine     = regexp.MustCompile(`\bgoroutine \d+\b`)
	rePID           = regexp.MustCompile(`\b(?:pid|PID)[= ]\d+\b`)
	reMultiSpace    = regexp.MustCompile(`[ \t]+`)
)

var signalMarkers = []string{
	"FAIL",
	"ERROR",
	"error:",
	"error[",
	"panic",
	"AssertionError",
	"Exception",
	"undefined reference",
	"Traceback",
}

func isHighSignalLine(line string) bool {
	for _, m := range signalMarkers {
		if strings.Contains(line, m) {
			return true
		}
	}
	return false
}

// NormalizeErrorOutput strips ANSI escapes and volatile runtime noise so
// identical underlying failures produce stable error hashes.
func NormalizeErrorOutput(output string) string {
	s := ansi.Strip(output)
	s = strings.ReplaceAll(s, "\r\n", "\n")
	s = reTimestamp.ReplaceAllString(s, "<TS>")
	s = reClock.ReplaceAllString(s, "<TIME>")
	s = reTmpPath.ReplaceAllString(s, "<TMP>")
	s = reUUID.ReplaceAllString(s, "<UUID>")
	s = reHexAddr.ReplaceAllString(s, "<ADDR>")
	s = reJavaIdentity.ReplaceAllString(s, "${1}@<hex>")
	s = reSanitizerPID.ReplaceAllString(s, "==<PID>==")
	s = reRustThreadTID.ReplaceAllString(s, "${1}(<tid>)")
	s = reGoroutine.ReplaceAllString(s, "goroutine <N>")
	s = rePID.ReplaceAllString(s, "pid=<N>")
	s = reMultiUnitDur.ReplaceAllString(s, "<DUR>")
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
// When line boundaries fit and high-signal error lines exist in the omitted
// middle, it allocates ~30% head / ~30% high-signal middle / ~40% tail;
// otherwise it falls back to ~40% head / ~60% tail.
func TruncateHeadTailUTF8(s string, maxBytes int) string {
	if maxBytes <= 0 {
		return ""
	}
	if len(s) <= maxBytes {
		return s
	}

	lines := strings.Split(s, "\n")
	worstMarkerLen := len(fmt.Sprintf("\n... [%d lines omitted] ...\n", len(lines)))
	if len(lines) >= 4 && maxBytes > 2*worstMarkerLen+3 {
		if out, ok := truncateHeadSignalTail(lines, maxBytes, worstMarkerLen); ok {
			return out
		}
	}
	if len(lines) >= 3 && maxBytes > worstMarkerLen+2 {
		budget := maxBytes - worstMarkerLen
		headBudget := budget * 40 / 100
		headEnd, headBytes := fitHeadLines(lines, headBudget)
		tailStart := fitTailLines(lines, headEnd, budget-headBytes)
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

func fitHeadLines(lines []string, headBudget int) (headEnd, headBytes int) {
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
	return headEnd, headBytes
}

func fitTailLines(lines []string, minExclusive, tailBudget int) int {
	tailStart := len(lines)
	tailBytes := 0
	for tailStart > minExclusive {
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
	return tailStart
}

func omitGapSep(gap int) string {
	if gap <= 0 {
		return "\n"
	}
	return fmt.Sprintf("\n... [%d lines omitted] ...\n", gap)
}

func truncateHeadSignalTail(lines []string, maxBytes, worstMarkerLen int) (string, bool) {
	twoMarkers := 2 * worstMarkerLen
	budget := maxBytes - twoMarkers
	headBudget := budget * 30 / 100
	midBudget := budget * 30 / 100
	tailBudget := budget - headBudget - midBudget

	headEnd, _ := fitHeadLines(lines, headBudget)
	tailStart := fitTailLines(lines, headEnd, tailBudget)
	if headEnd == 0 || tailStart >= len(lines) || tailStart <= headEnd {
		return "", false
	}

	head := strings.Join(lines[:headEnd], "\n")
	tail := strings.Join(lines[tailStart:], "\n")
	rem := maxBytes - len(head) - len(tail)
	midCap := min(rem, midBudget+twoMarkers)

	var midBuf strings.Builder
	prev := headEnd - 1
	picked := 0
	for i := headEnd; i < tailStart; i++ {
		if !isHighSignalLine(lines[i]) {
			continue
		}
		sepBefore := omitGapSep(i - prev - 1)
		sepAfter := omitGapSep(tailStart - i - 1)
		projected := midBuf.Len() + len(sepBefore) + len(lines[i]) + len(sepAfter)
		if projected > midCap {
			if midBuf.Len() >= midCap {
				break
			}
			continue
		}
		midBuf.WriteString(sepBefore)
		midBuf.WriteString(lines[i])
		prev = i
		picked++
	}
	if picked == 0 {
		return "", false
	}
	midBuf.WriteString(omitGapSep(tailStart - prev - 1))
	out := head + midBuf.String() + tail
	if len(out) > maxBytes {
		return "", false
	}
	return out, true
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
