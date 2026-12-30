package inference

import (
	"encoding/json/jsontext"
	"fmt"
	"math"
	"slices"
	"strings"
	"time"
)

// ReasoningEffort matches the valid effort values across Muse Glimmer 1.5 and Qwen4-35B-A3B.
type ReasoningEffort string

const (
	EffortOff   ReasoningEffort = "off"
	EffortLow   ReasoningEffort = "low"
	EffortHigh  ReasoningEffort = "high"
	EffortXHigh ReasoningEffort = "xhigh"
)

// ValidReasoningEffort reports whether s is a supported reasoning effort level.
func ValidReasoningEffort(s string) bool {
	switch ReasoningEffort(s) {
	case EffortOff, EffortLow, EffortHigh, EffortXHigh:
		return true
	default:
		return false
	}
}

// UsageSource indicates whether token counts came from the server or estimation.
const (
	UsageSourceServer    = "server"
	UsageSourceEstimated = "estimated"
)

// Message represents a single OpenAI-compatible chat message.
type Message struct {
	Role             string     `json:"role"`
	Content          string     `json:"content"`
	ReasoningContent string     `json:"reasoning_content,omitempty"`
	ToolCalls        []ToolCall `json:"tool_calls,omitempty"`
	ToolCallID       string     `json:"tool_call_id,omitempty"`
	Name             string     `json:"name,omitempty"`
}

// ToolDef defines a flat OpenAI-compatible function tool schema.
type ToolDef struct {
	Type     string      `json:"type"`
	Function FunctionDef `json:"function"`
}

// FunctionDef describes a callable tool name, description, and JSON parameters schema.
type FunctionDef struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	Parameters  jsontext.Value `json:"parameters"`
}

// ToolCall represents a completed assistant tool call.
type ToolCall struct {
	ID       string           `json:"id"`
	Type     string           `json:"type"`
	Function ToolCallFunction `json:"function"`
}

// ToolCallFunction carries the invoked tool name and JSON arguments string.
type ToolCallFunction struct {
	Name      string `json:"name"`
	Arguments string `json:"arguments"`
}

// Usage holds token accounting for one model call.
type Usage struct {
	PromptTokens     int    `json:"prompt_tokens"`
	CachedTokens     int    `json:"cached_tokens"`
	CompletionTokens int    `json:"completion_tokens"`
	ReasoningTokens  int    `json:"reasoning_tokens"`
	Source           string `json:"usage_source"`
}

// StreamDelta reports incremental streaming output for telemetry/TTFT hooks.
type StreamDelta struct {
	Content   string
	Reasoning string
	HasTool   bool
}

// ChatRequest configures a single streaming chat completion turn.
type ChatRequest struct {
	ModelID                          string
	Messages                         []Message
	Tools                            []ToolDef
	ReasoningEffort                  ReasoningEffort
	MaxOutputTokens                  int
	Temperature                      *float64
	TopP                             *float64
	TopK                             *int
	PreserveThinking                 *bool
	MirrorEffortInChatTemplateKwargs *bool
	CachePrompt                      *bool
	OnDelta                          func(StreamDelta)
}

// ChatResponse is the fully assembled result of one streaming chat turn.
type ChatResponse struct {
	Content          string
	ReasoningContent string
	ToolCalls        []ToolCall
	FinishReason     string
	Usage            Usage
	Latency          time.Duration
	RawModel         string
}

// ProbeResult summarizes the outcome of rail check-env's inference_probe.
type ProbeResult struct {
	OK            bool
	Model         string
	Latency       time.Duration
	ToolCallSeen  bool
	ReasoningSeen bool
	Message       string
}

// APIError represents a non-2xx HTTP response from the inference endpoint.
// It never embeds bearer tokens or API keys.
type APIError struct {
	StatusCode int
	Endpoint   string
	Body       string
}

func (e *APIError) Error() string {
	return fmt.Sprintf("inference API %s returned HTTP %d: %s", e.Endpoint, e.StatusCode, e.Body)
}

// SortTools returns a lexicographically sorted copy of tools by function name
// to keep the KV-cache prefix byte-stable across turns.
func SortTools(tools []ToolDef) []ToolDef {
	out := slices.Clone(tools)
	slices.SortFunc(out, func(a, b ToolDef) int {
		return strings.Compare(a.Function.Name, b.Function.Name)
	})
	return out
}

// EstimateTokens estimates token count using the anchored len/3.5 heuristic.
func EstimateTokens(text string) int {
	return estimateTokenCount(len(text))
}

func estimateTokenCount(byteLen int) int {
	if byteLen <= 0 {
		return 0
	}
	return int(math.Ceil(float64(byteLen) / 3.5))
}

// EstimateMessagesTokens approximates total prompt token size for observation masking.
func EstimateMessagesTokens(msgs []Message, tools []ToolDef) int {
	total := 0
	for _, m := range msgs {
		total += len(m.Role) + len(m.Content) + len(m.ReasoningContent) + len(m.ToolCallID) + len(m.Name) + 12
		for _, tc := range m.ToolCalls {
			total += len(tc.ID) + len(tc.Function.Name) + len(tc.Function.Arguments) + 8
		}
	}
	for _, t := range tools {
		total += len(t.Function.Name) + len(t.Function.Description) + len(t.Function.Parameters) + 16
	}
	return int(math.Ceil(float64(total) / 3.5))
}
