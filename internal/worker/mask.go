package worker

import (
	"fmt"
	"strings"

	"rail/internal/inference"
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
		name := m.Name
		if name == "" {
			name = "tool"
		}
		m.Content = fmt.Sprintf("[masked %s result: %dB omitted — re-read if needed]", name, len(m.Content))
		out[idx] = m
		masked++
	}
	return out, masked
}
