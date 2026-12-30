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
// Every tool_call_id pairing, system prompt, user brief, and assistant turn
// stays intact so KV-cache prefixes and API invariants are preserved.
func MaskOldObservations(msgs []inference.Message, tools []inference.ToolDef, softTokenBudget, keepRecent int) ([]inference.Message, int) {
	if softTokenBudget <= 0 {
		return msgs, 0
	}
	if keepRecent < 1 {
		keepRecent = 3
	}
	if inference.EstimateMessagesTokens(msgs, tools) <= softTokenBudget {
		return msgs, 0
	}

	var toolIndices []int
	for i, m := range msgs {
		if m.Role == "tool" {
			toolIndices = append(toolIndices, i)
		}
	}
	if len(toolIndices) <= keepRecent {
		return msgs, 0
	}

	cutoff := len(toolIndices) - keepRecent
	cutoffMsgIdx := toolIndices[cutoff]
	callsByID := make(map[string]inference.ToolCall)
	for _, m := range msgs[:cutoffMsgIdx] {
		if m.Role != "assistant" {
			continue
		}
		for _, tc := range m.ToolCalls {
			if tc.ID != "" {
				callsByID[tc.ID] = tc
			}
		}
	}

	out := make([]inference.Message, len(msgs))
	copy(out, msgs)

	masked := 0
	for _, idx := range toolIndices[:cutoff] {
		m := out[idx]
		if m.Name == "blocked" || len(m.Content) <= 160 {
			continue
		}
		if strings.HasPrefix(m.Content, "[masked ") {
			continue
		}
		tc := callsByID[m.ToolCallID]
		name := m.Name
		if name == "" {
			name = tc.Function.Name
		}
		if name == "blocked" {
			continue
		}
		if name == "" {
			name = "tool"
		}
		label := formatMaskedLabel(name, tc.Function.Arguments, m.Content)
		replacement := fmt.Sprintf("[masked %s (%dB) — re-read if needed]", label, len(m.Content))
		if len(replacement) >= len(m.Content) {
			continue
		}
		m.Content = replacement
		out[idx] = m
		masked++
	}
	return out, masked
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
