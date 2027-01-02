package worker

import (
	jsonv2 "encoding/json/v2"
	"fmt"
	"strings"

	"rail/internal/inference"
	"rail/internal/verifier"
)

// MaskOldObservations replaces bulky tool results older than the newest
// keepRecent tool messages when estimated tokens exceed softTokenBudget.
func MaskOldObservations(msgs []inference.Message, tools []inference.ToolDef, softTokenBudget, keepRecent int) ([]inference.Message, int) {
	if softTokenBudget <= 0 {
		return msgs, 0
	}
	out, maskedIDs := MaskOldObservationsWithTarget(msgs, inference.EstimateMessagesTokens(msgs, tools), softTokenBudget, 0, keepRecent)
	return out, len(maskedIDs)
}

// MaskOldObservationsWithTarget applies hysteresis-based observation masking:
// nothing is touched until currentTokens exceeds triggerTokens; once triggered,
// old bulky tool outputs before keepRecent are masked oldest-first until
// estimated tokens drop to targetTokens (or none remain). It returns the
// updated messages and the tool_call_ids that were masked so callers can evict
// only those entries from duplicate-read tracking without breaking unrelated hits.
func MaskOldObservationsWithTarget(msgs []inference.Message, currentTokens, triggerTokens, targetTokens, keepRecent int) ([]inference.Message, []string) {
	out, maskedIDs, _ := maskOldObservations(msgs, currentTokens, triggerTokens, targetTokens, keepRecent, true)
	return out, maskedIDs
}

func maskOldObservations(msgs []inference.Message, currentTokens, triggerTokens, targetTokens, keepRecent int, includeReasoning bool) ([]inference.Message, []string, bool) {
	if triggerTokens <= 0 || currentTokens <= triggerTokens {
		return msgs, nil, false
	}
	if keepRecent < 1 {
		keepRecent = 3
	}

	var toolIndices []int
	for i, m := range msgs {
		if m.Role == "tool" {
			toolIndices = append(toolIndices, i)
		}
	}
	if len(toolIndices) <= keepRecent {
		return msgs, nil, false
	}

	cutoff := len(toolIndices) - keepRecent
	cutoffMsgIdx := toolIndices[cutoff]
	callsByID := make(map[string]inference.ToolCall)
	for _, m := range msgs {
		if m.Role != "assistant" {
			continue
		}
		for _, tc := range m.ToolCalls {
			if tc.ID != "" {
				callsByID[tc.ID] = tc
			}
		}
	}

	toolNameAt := func(idx int) string {
		m := msgs[idx]
		if m.Name != "" {
			return m.Name
		}
		return callsByID[m.ToolCallID].Function.Name
	}

	latestVerifyIdx := -1
	for i := len(toolIndices) - 1; i >= 0; i-- {
		if toolNameAt(toolIndices[i]) == "verify" {
			latestVerifyIdx = toolIndices[i]
			break
		}
	}

	var out []inference.Message
	est := currentTokens
	var maskedIDs []string
	ensureOut := func() {
		if out == nil {
			out = make([]inference.Message, len(msgs))
			copy(out, msgs)
		}
	}
	maskToolAt := func(idx int) bool {
		m := msgs[idx]
		if len(m.Content) <= 160 || (strings.HasPrefix(m.Content, "[masked ") && strings.HasSuffix(m.Content, " — re-read if needed]")) {
			return false
		}
		tc := callsByID[m.ToolCallID]
		name := toolNameAt(idx)
		if name == "blocked" {
			return false
		}
		if name == "" {
			name = "tool"
		}
		label := formatMaskedLabel(name, tc.Function.Arguments, m.Content)
		replacement := fmt.Sprintf("[masked %s (%dB) — re-read if needed]", label, len(m.Content))
		if len(replacement) >= len(m.Content) {
			return false
		}
		ensureOut()
		savedBytes := len(m.Content) - len(replacement)
		m.Content = replacement
		out[idx] = m
		maskedIDs = append(maskedIDs, m.ToolCallID)
		est -= int(float64(savedBytes) / 3.5)
		return true
	}

	goal := targetTokens
	if goal <= 0 {
		goal = triggerTokens
	}

	// Pass 1: mask old bulky non-pinned tool outputs oldest-first.
	for _, idx := range toolIndices[:cutoff] {
		if est <= goal {
			break
		}
		if idx == latestVerifyIdx {
			continue
		}
		maskToolAt(idx)
	}

	// Pass 2: if still above goal and reasoning is sent on the wire,
	// clear old assistant ReasoningContent strictly before cutoffMsgIdx oldest-first
	// before touching the pinned latest verify output.
	if includeReasoning && est > goal {
		for i := range cutoffMsgIdx {
			if est <= goal {
				break
			}
			if msgs[i].Role != "assistant" || msgs[i].ReasoningContent == "" {
				continue
			}
			ensureOut()
			savedBytes := len(msgs[i].ReasoningContent)
			out[i].ReasoningContent = ""
			est -= int(float64(savedBytes) / 3.5)
		}
	}

	// Pass 3: only mask the pinned latest verify message if nothing else got below triggerTokens.
	if latestVerifyIdx >= 0 && latestVerifyIdx < cutoffMsgIdx && est > triggerTokens {
		maskToolAt(latestVerifyIdx)
	}

	if out == nil {
		return msgs, nil, false
	}
	return out, maskedIDs, true
}

func formatMaskedLabel(name, rawArgs, content string) string {
	switch name {
	case "verify":
		firstLine, _, _ := strings.Cut(strings.TrimSpace(content), "\n")
		firstLine = verifier.TruncateUTF8Prefix(strings.TrimSpace(firstLine), 160, "...")
		if firstLine != "" {
			return "verify " + firstLine
		}
		return "verify"

	case "read":
		var args readArgs
		if err := jsonv2.Unmarshal([]byte(rawArgs), &args); err == nil && args.Path != "" {
			switch {
			case args.StartLine != nil && args.EndLine != nil:
				return fmt.Sprintf("read %s:%d-%d", args.Path, *args.StartLine, *args.EndLine)
			case args.StartLine != nil:
				return fmt.Sprintf("read %s:%d-eof", args.Path, *args.StartLine)
			case args.EndLine != nil:
				return fmt.Sprintf("read %s:1-%d", args.Path, *args.EndLine)
			default:
				if span := parseReadHeaderSpan(content); span != "" {
					return fmt.Sprintf("read %s:%s", args.Path, span)
				}
				return "read " + args.Path
			}
		}
		return "read"

	case "search":
		var args searchArgs
		if err := jsonv2.Unmarshal([]byte(rawArgs), &args); err == nil {
			if args.FilesOnly {
				var parts []string
				parts = append(parts, "search files")
				if args.Glob != nil && *args.Glob != "" {
					parts = append(parts, fmt.Sprintf("glob=%q", verifier.TruncateUTF8Prefix(*args.Glob, 60, "...")))
				}
				if args.Query != "" {
					parts = append(parts, fmt.Sprintf("%q", verifier.TruncateUTF8Prefix(args.Query, 60, "...")))
				}
				return strings.Join(parts, " ")
			}
			if args.Query != "" {
				q := verifier.TruncateUTF8Prefix(args.Query, 60, "...")
				return fmt.Sprintf("search %q", q)
			}
		}
		return "search"

	case "diff":
		var args diffArgs
		if err := jsonv2.Unmarshal([]byte(rawArgs), &args); err == nil && args.Path != nil && *args.Path != "" {
			return "diff " + *args.Path
		}
		return "diff"

	case "edit":
		var args editArgs
		if err := jsonv2.Unmarshal([]byte(rawArgs), &args); err == nil && args.Path != "" {
			return "edit " + args.Path
		}
		return "edit"

	default:
		return name
	}
}

func parseReadHeaderSpan(content string) string {
	firstLine, _, _ := strings.Cut(content, "\n")
	_, after, ok := strings.Cut(firstLine, " | lines ")
	if !ok {
		return ""
	}
	rng, _, _ := strings.Cut(after, "/")
	rng, _, _ = strings.Cut(rng, " |")
	return strings.TrimSpace(rng)
}
