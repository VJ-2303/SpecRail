package inference

import (
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/tmaxmax/go-sse"
)

// maxSSEEventBytes allows large tool-call argument chunks while still bounding memory.
const maxSSEEventBytes = 16 << 20

type sseChunk struct {
	Model   string      `json:"model"`
	Choices []sseChoice `json:"choices"`
	Usage   *sseUsage   `json:"usage"`
	Timings *sseTimings `json:"timings"`
	Error   *sseError   `json:"error"`
}

type sseTimings struct {
	CacheN int `json:"cache_n"`
}

type sseError struct {
	Message string `json:"message"`
	Type    string `json:"type"`
	Code    string `json:"code"`
}

func (e *sseError) UnmarshalJSON(data []byte) error {
	trimmed := strings.TrimSpace(string(data))
	if trimmed == "" || trimmed == "null" {
		return nil
	}
	var msg string
	if err := jsonv2.Unmarshal(data, &msg); err == nil {
		e.Message = msg
		return nil
	}
	var obj struct {
		Message string         `json:"message"`
		Type    string         `json:"type"`
		Code    jsontext.Value `json:"code"`
	}
	if err := jsonv2.Unmarshal(data, &obj); err == nil {
		e.Message = obj.Message
		e.Type = obj.Type
		if code := strings.Trim(strings.TrimSpace(string(obj.Code)), `"`); code != "" && code != "null" {
			e.Code = code
		}
		return nil
	}
	e.Message = trimmed
	return nil
}

func (e *sseError) Error() string {
	var parts []string
	if e.Type != "" {
		parts = append(parts, e.Type)
	}
	if e.Code != "" {
		parts = append(parts, "code="+e.Code)
	}
	if e.Message != "" {
		if len(parts) > 0 {
			return fmt.Sprintf("SSE stream error (%s): %s", strings.Join(parts, ", "), e.Message)
		}
		return fmt.Sprintf("SSE stream error: %s", e.Message)
	}
	if len(parts) > 0 {
		return fmt.Sprintf("SSE stream error (%s)", strings.Join(parts, ", "))
	}
	return "SSE stream error"
}

type sseChoice struct {
	Index        int      `json:"index"`
	Delta        sseDelta `json:"delta"`
	FinishReason *string  `json:"finish_reason"`
}

type sseDelta struct {
	Content          string             `json:"content"`
	ReasoningContent string             `json:"reasoning_content"`
	Reasoning        string             `json:"reasoning"`
	ToolCalls        []sseToolCallDelta `json:"tool_calls"`
}

type sseToolCallDelta struct {
	Index    *int                `json:"index"`
	ID       string              `json:"id"`
	Type     string              `json:"type"`
	Function sseToolFunctionPart `json:"function"`
}

type sseToolFunctionPart struct {
	Name      string `json:"name"`
	Arguments string `json:"arguments"`
}

type sseUsage struct {
	PromptTokens            int                    `json:"prompt_tokens"`
	CompletionTokens        int                    `json:"completion_tokens"`
	PromptTokensDetails     *ssePromptTokenDetails `json:"prompt_tokens_details"`
	CompletionTokensDetails *sseCompletionDetails  `json:"completion_tokens_details"`
}

type ssePromptTokenDetails struct {
	CachedTokens int `json:"cached_tokens"`
}

type sseCompletionDetails struct {
	ReasoningTokens int `json:"reasoning_tokens"`
}

type toolCallBuilder struct {
	index int
	id    string
	typ   string
	name  string
	args  strings.Builder
}

func parseSSEStream(r io.Reader, promptEstimate int, onDelta func(StreamDelta)) (*ChatResponse, error) {
	var (
		contentBuf            strings.Builder
		reasoningBuf          strings.Builder
		splitter              thinkTagSplitter
		finishReason          string
		rawModel              string
		usage                 Usage
		sawUsage              bool
		sawPromptTokenDetails bool
		timingsCacheN         int
		sawReasoningTokens    bool
		builders              = make(map[int]*toolCallBuilder)
		activeIdx             = -1
		nextSeqIdx            = 0
	)

	guarded := &sseEOFGuardReader{r: r}
	cfg := &sse.ReadConfig{MaxEventSize: maxSSEEventBytes}
	for ev, err := range sse.Read(guarded, cfg) {
		if err != nil {
			return nil, fmt.Errorf("read SSE stream: %w", err)
		}
		data := strings.TrimSpace(ev.Data)
		if data == "" {
			continue
		}
		if data == "[DONE]" {
			break
		}

		var chunk sseChunk
		if err := jsonv2.Unmarshal([]byte(data), &chunk); err != nil {
			return nil, fmt.Errorf("decode SSE chunk: %w", err)
		}
		if chunk.Error != nil {
			return nil, chunk.Error
		}
		if chunk.Model != "" && rawModel == "" {
			rawModel = chunk.Model
		}
		if chunk.Usage != nil {
			sawUsage = true
			prevPrompt := usage.PromptTokens
			prevComp := usage.CompletionTokens
			prevReason := usage.ReasoningTokens
			prevSawReason := sawReasoningTokens
			prevCached := usage.CachedTokens
			promptTok := chunk.Usage.PromptTokens
			if promptTok == 0 && prevPrompt > 0 {
				promptTok = prevPrompt
			}
			compTok := chunk.Usage.CompletionTokens
			if compTok == 0 && prevComp > 0 {
				compTok = prevComp
			}
			usage = Usage{
				PromptTokens:     promptTok,
				CompletionTokens: compTok,
				Source:           UsageSourceServer,
			}
			if chunk.Usage.PromptTokensDetails != nil {
				usage.CachedTokens = chunk.Usage.PromptTokensDetails.CachedTokens
				sawPromptTokenDetails = true
			} else if sawPromptTokenDetails {
				usage.CachedTokens = prevCached
			}
			if chunk.Usage.CompletionTokensDetails != nil {
				usage.ReasoningTokens = chunk.Usage.CompletionTokensDetails.ReasoningTokens
				sawReasoningTokens = true
			} else {
				usage.ReasoningTokens = prevReason
				sawReasoningTokens = prevSawReason
			}
		}
		if chunk.Timings != nil && chunk.Timings.CacheN > 0 {
			timingsCacheN = chunk.Timings.CacheN
		}

		// Final usage-only chunk in OpenAI/vLLM streaming carries empty choices.
		if len(chunk.Choices) == 0 {
			continue
		}

		choice := chunk.Choices[0]
		if choice.FinishReason != nil && *choice.FinishReason != "" {
			finishReason = *choice.FinishReason
		}

		delta := choice.Delta
		var emitted StreamDelta

		explicitReasoning := delta.ReasoningContent
		if explicitReasoning == "" {
			explicitReasoning = delta.Reasoning
		}
		if explicitReasoning != "" {
			reasoningBuf.WriteString(explicitReasoning)
			emitted.Reasoning += explicitReasoning
		}

		if delta.Content != "" {
			vis, rsn := splitter.Feed(delta.Content)
			if vis != "" {
				contentBuf.WriteString(vis)
				emitted.Content += vis
			}
			if rsn != "" {
				reasoningBuf.WriteString(rsn)
				emitted.Reasoning += rsn
			}
		}

		for _, tc := range delta.ToolCalls {
			idx := resolveToolCallIndex(tc, builders, &activeIdx, &nextSeqIdx)
			b := builders[idx]
			if b == nil {
				b = &toolCallBuilder{index: idx, typ: "function"}
				builders[idx] = b
			}
			if tc.ID != "" {
				b.id = tc.ID
			}
			if tc.Type != "" {
				b.typ = tc.Type
			}
			if tc.Function.Name != "" {
				b.name = tc.Function.Name
			}
			if tc.Function.Arguments != "" {
				b.args.WriteString(tc.Function.Arguments)
			}
			emitted.HasTool = true
		}

		if onDelta != nil && (emitted.Content != "" || emitted.Reasoning != "" || emitted.HasTool) {
			onDelta(emitted)
		}
	}

	if vis, rsn := splitter.Flush(); vis != "" || rsn != "" {
		contentBuf.WriteString(vis)
		reasoningBuf.WriteString(rsn)
		if onDelta != nil {
			onDelta(StreamDelta{Content: vis, Reasoning: rsn})
		}
	}

	indices := make([]int, 0, len(builders))
	for idx := range builders {
		indices = append(indices, idx)
	}
	slices.Sort(indices)
	toolCalls := make([]ToolCall, 0, len(indices))
	completionTextLen := contentBuf.Len() + reasoningBuf.Len()
	for _, idx := range indices {
		b := builders[idx]
		args := b.args.String()
		completionTextLen += len(b.name) + len(args)
		toolCalls = append(toolCalls, ToolCall{
			ID:   b.id,
			Type: b.typ,
			Function: ToolCallFunction{
				Name:      b.name,
				Arguments: args,
			},
		})
	}

	if !sawUsage || (usage.PromptTokens == 0 && usage.CompletionTokens == 0) {
		estComp := estimateTokenCount(completionTextLen)
		usage = Usage{
			PromptTokens:     promptEstimate,
			CachedTokens:     timingsCacheN,
			CompletionTokens: estComp,
			ReasoningTokens:  min(estimateTokenCount(reasoningBuf.Len()), estComp),
			Source:           UsageSourceEstimated,
		}
	} else {
		if !sawPromptTokenDetails && timingsCacheN > 0 {
			usage.CachedTokens = timingsCacheN
		}
		if !sawReasoningTokens && reasoningBuf.Len() > 0 {
			usage.ReasoningTokens = min(estimateTokenCount(reasoningBuf.Len()), usage.CompletionTokens)
		}
	}

	return &ChatResponse{
		Content:          contentBuf.String(),
		ReasoningContent: reasoningBuf.String(),
		ToolCalls:        toolCalls,
		FinishReason:     finishReason,
		Usage:            usage,
		RawModel:         rawModel,
	}, nil
}

// sseEOFGuardReader detects mid-event EOF truncation that go-sse's Read swallows
// when an HTTP/1.0 or Connection: close stream drops before the blank-line delimiter.
// A terminal `data: [DONE]` line without a trailing blank line is still accepted.
type sseEOFGuardReader struct {
	r            io.Reader
	inEvent      bool
	lastLine     []byte
	lineHasBytes bool
}

func (g *sseEOFGuardReader) Read(p []byte) (int, error) {
	n, err := g.r.Read(p)
	for _, b := range p[:n] {
		switch b {
		case '\n':
			if !g.lineHasBytes {
				g.inEvent = false
			} else {
				g.inEvent = true
			}
			g.lineHasBytes = false
			if len(g.lastLine) > 0 && string(g.lastLine) == "data: [DONE]" {
				g.inEvent = false
			}
			g.lastLine = g.lastLine[:0]
		case '\r':
		default:
			g.lineHasBytes = true
			g.inEvent = true
			if len(g.lastLine) < 16 {
				g.lastLine = append(g.lastLine, b)
			}
		}
	}
	if err == io.EOF && g.inEvent {
		if g.lineHasBytes && string(g.lastLine) == "data: [DONE]" {
			return n, io.EOF
		}
		return n, io.ErrUnexpectedEOF
	}
	return n, err
}

// resolveToolCallIndex handles both explicit indices and vLLM #18412 streams
// that omit tool_calls[].index, inferring sequential indices on new id/name.
func resolveToolCallIndex(tc sseToolCallDelta, builders map[int]*toolCallBuilder, activeIdx, nextSeqIdx *int) int {
	if tc.Index != nil {
		*activeIdx = *tc.Index
		if *tc.Index >= *nextSeqIdx {
			*nextSeqIdx = *tc.Index + 1
		}
		return *tc.Index
	}

	hasStart := tc.ID != "" || tc.Function.Name != ""
	if *activeIdx < 0 {
		idx := *nextSeqIdx
		*nextSeqIdx++
		*activeIdx = idx
		return idx
	}
	cur := builders[*activeIdx]
	if hasStart && cur != nil {
		// Two consecutive unnamed calls to the same tool must not coalesce.
		unnamedRepeat := tc.ID == "" && tc.Function.Name != "" && (cur.args.Len() > 0 || cur.name != "")
		newID := tc.ID != "" && cur.id != "" && tc.ID != cur.id
		newName := tc.Function.Name != "" && cur.name != "" && tc.Function.Name != cur.name
		if unnamedRepeat || newID || newName {
			idx := *nextSeqIdx
			*nextSeqIdx++
			*activeIdx = idx
			return idx
		}
	}
	return *activeIdx
}
