package inference

import (
	"context"
	"crypto/x509"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestThinkTagSplitter_ArbitraryChunkBoundaries(t *testing.T) {
	input := "pre<think>step 1\nstep 2</think>mid<think>more</think>post"
	for chunkSize := 1; chunkSize <= 8; chunkSize++ {
		var sp thinkTagSplitter
		var c, r strings.Builder
		for i := 0; i < len(input); i += chunkSize {
			end := min(i+chunkSize, len(input))
			vc, vr := sp.Feed(input[i:end])
			c.WriteString(vc)
			r.WriteString(vr)
		}
		vc, vr := sp.Flush()
		c.WriteString(vc)
		r.WriteString(vr)
		if c.String() != "premidpost" {
			t.Fatalf("chunkSize=%d content=%q, want premidpost", chunkSize, c.String())
		}
		if r.String() != "step 1\nstep 2more" {
			t.Fatalf("chunkSize=%d reasoning=%q, want 'step 1\\nstep 2more'", chunkSize, r.String())
		}
	}
}

func TestStreamChat_ToolCallsUsageAndReasoning(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.Header.Get("Authorization"); got != "Bearer test-secret" {
			t.Errorf("unexpected auth header: %q", got)
		}
		w.Header().Set("Content-Type", "text/event-stream")
		flusher := w.(http.Flusher)
		chunks := []string{
			`{"model":"Muse-Glimmer-1.5-30B","choices":[{"index":0,"delta":{"reasoning_content":"think "}}]}`,
			`{"choices":[{"index":0,"delta":{"reasoning":"more","content":"hello "}}]}`,
			`{"choices":[{"index":0,"delta":{"content":"world"}}]}`,
			`{"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"id":"c1","type":"function","function":{"name":"read","arguments":"{\"path\":"}}]}}]}`,
			`{"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"function":{"arguments":"\"a.go\"}"}}]}}]}`,
			`{"choices":[{"index":0,"delta":{},"finish_reason":"tool_calls"}]}`,
			`{"choices":[],"usage":{"prompt_tokens":120,"completion_tokens":45,"prompt_tokens_details":{"cached_tokens":90},"completion_tokens_details":{"reasoning_tokens":12}}}`,
		}
		for _, ch := range chunks {
			_, _ = fmt.Fprintf(w, "data: %s\n\n", ch)
			flusher.Flush()
		}
		_, _ = fmt.Fprint(w, "data: [DONE]\n\n")
		flusher.Flush()
	}))
	defer srv.Close()

	client, err := NewClient(ClientConfig{
		BaseURL:          srv.URL,
		APIKey:           "test-secret",
		ModelID:          "Muse-Glimmer-1.5-30B",
		Timeout:          5 * time.Second,
		Attempt1Effort:   EffortHigh,
		RetryEffort:      EffortXHigh,
		PreserveThinking: true,
		CachePrompt:      true,
		Temperature:      1.0,
		TopP:             0.95,
		TopK:             64,
		MaxOutputTokens:  1024,
	})
	if err != nil {
		t.Fatal(err)
	}

	resp, err := client.StreamChat(context.Background(), ChatRequest{
		Messages: []Message{{Role: "user", Content: "hi"}},
	})
	if err != nil {
		t.Fatalf("StreamChat: %v", err)
	}
	if resp.Content != "hello world" {
		t.Fatalf("Content = %q", resp.Content)
	}
	if resp.ReasoningContent != "think more" {
		t.Fatalf("ReasoningContent = %q", resp.ReasoningContent)
	}
	if resp.FinishReason != "tool_calls" {
		t.Fatalf("FinishReason = %q", resp.FinishReason)
	}
	if len(resp.ToolCalls) != 1 || resp.ToolCalls[0].ID != "c1" || resp.ToolCalls[0].Function.Name != "read" || resp.ToolCalls[0].Function.Arguments != `{"path":"a.go"}` {
		t.Fatalf("unexpected ToolCalls: %+v", resp.ToolCalls)
	}
	if resp.Usage.Source != UsageSourceServer || resp.Usage.PromptTokens != 120 || resp.Usage.CachedTokens != 90 || resp.Usage.CompletionTokens != 45 || resp.Usage.ReasoningTokens != 12 {
		t.Fatalf("unexpected Usage: %+v", resp.Usage)
	}
}

func TestStreamChat_MissingToolCallIndex_vLLM18412(t *testing.T) {
	stream := strings.Join([]string{
		`data: {"choices":[{"index":0,"delta":{"tool_calls":[{"id":"call_a","type":"function","function":{"name":"read","arguments":"{\"p\":\"1\"}"}}]}}]}`,
		``,
		`data: {"choices":[{"index":0,"delta":{"tool_calls":[{"id":"call_b","type":"function","function":{"name":"search","arguments":"{\"q\":"}}]}}]}`,
		``,
		`data: {"choices":[{"index":0,"delta":{"tool_calls":[{"function":{"arguments":"\"hi\"}"}}]}}]}`,
		``,
		`data: [DONE]`,
		``,
	}, "\n")

	resp, err := parseSSEStream(strings.NewReader(stream), 50, nil)
	if err != nil {
		t.Fatalf("parseSSEStream: %v", err)
	}
	if len(resp.ToolCalls) != 2 {
		t.Fatalf("expected 2 tool calls, got %+v", resp.ToolCalls)
	}
	if resp.ToolCalls[0].ID != "call_a" || resp.ToolCalls[0].Function.Arguments != `{"p":"1"}` {
		t.Fatalf("bad call 0: %+v", resp.ToolCalls[0])
	}
	if resp.ToolCalls[1].ID != "call_b" || resp.ToolCalls[1].Function.Name != "search" || resp.ToolCalls[1].Function.Arguments != `{"q":"hi"}` {
		t.Fatalf("bad call 1: %+v", resp.ToolCalls[1])
	}
	if resp.Usage.Source != UsageSourceEstimated || resp.Usage.PromptTokens != 50 || resp.Usage.CompletionTokens == 0 {
		t.Fatalf("expected estimated usage fallback, got %+v", resp.Usage)
	}
}

func TestParseSSEStream_LargeEventOver64KB(t *testing.T) {
	big := strings.Repeat("a", 128*1024)
	payload, err := jsonv2.Marshal(map[string]any{
		"choices": []map[string]any{
			{"index": 0, "delta": map[string]any{"tool_calls": []map[string]any{
				{"index": 0, "id": "big", "type": "function", "function": map[string]string{"name": "edit", "arguments": big}},
			}}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	stream := fmt.Sprintf("data: %s\n\ndata: [DONE]\n\n", string(payload))
	resp, err := parseSSEStream(strings.NewReader(stream), 10, nil)
	if err != nil {
		t.Fatalf("parseSSEStream large event: %v", err)
	}
	if len(resp.ToolCalls) != 1 || len(resp.ToolCalls[0].Function.Arguments) != len(big) {
		t.Fatalf("unexpected big tool call length: %d", len(resp.ToolCalls[0].Function.Arguments))
	}
}

func TestMarshalRequestBody_PreserveThinkingAndStability(t *testing.T) {
	c, err := NewClient(ClientConfig{
		BaseURL:                          "http://127.0.0.1:8000/v1",
		ModelID:                          "Qwen4-35B-A3B",
		Attempt1Effort:                   EffortHigh,
		RetryEffort:                      EffortXHigh,
		MirrorEffortInChatTemplateKwargs: true,
		PreserveThinking:                 true,
		CachePrompt:                      true,
		Temperature:                      1.0,
		TopP:                             0.95,
		TopK:                             20,
		MaxOutputTokens:                  4096,
	})
	if err != nil {
		t.Fatal(err)
	}
	req := ChatRequest{
		Messages: []Message{
			{Role: "system", Content: "sys"},
			{Role: "assistant", Content: "ok", ReasoningContent: "deep thought"},
		},
		Tools: SortTools([]ToolDef{
			{Type: "function", Function: FunctionDef{Name: "verify", Parameters: jsontext.Value(`{"type":"object"}`)}},
			{Type: "function", Function: FunctionDef{Name: "blocked", Parameters: jsontext.Value(`{"type":"object"}`)}},
		}),
		ReasoningEffort: EffortXHigh,
	}
	b1, err := c.MarshalRequestBody(req)
	if err != nil {
		t.Fatal(err)
	}
	b2, err := c.MarshalRequestBody(req)
	if err != nil {
		t.Fatal(err)
	}
	if string(b1) != string(b2) {
		t.Fatalf("request body not byte-stable:\n%s\nvs\n%s", b1, b2)
	}
	s := string(b1)
	if !strings.Contains(s, `"reasoning_content":"deep thought"`) {
		t.Fatalf("expected reasoning_content preserved: %s", s)
	}
	if !strings.Contains(s, `"chat_template_kwargs":{"reasoning_effort":"xhigh"}`) {
		t.Fatalf("expected chat_template_kwargs mirror: %s", s)
	}
	if !strings.Contains(s, `"cache_prompt":true`) {
		t.Fatalf("expected cache_prompt:true: %s", s)
	}
	if strings.Index(s, `"blocked"`) > strings.Index(s, `"verify"`) {
		t.Fatalf("expected sorted tools: %s", s)
	}

	off := false
	req.PreserveThinking = &off
	b3, err := c.MarshalRequestBody(req)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b3), `"reasoning_content"`) {
		t.Fatalf("expected reasoning_content omitted when preserve_thinking=false: %s", b3)
	}
}

func TestStreamChat_InstantShutdownCancellation(t *testing.T) {
	serverClosed := make(chan struct{})
	stopServer := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.Header().Set("Content-Type", "text/event-stream")
		flusher := w.(http.Flusher)
		_, _ = fmt.Fprint(w, "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"start\"}}]}\n\n")
		flusher.Flush()
		select {
		case <-r.Context().Done():
			close(serverClosed)
		case <-stopServer:
		}
	}))
	defer func() {
		close(stopServer)
		srv.Close()
	}()

	client, err := NewClient(ClientConfig{
		BaseURL: srv.URL,
		ModelID: "m",
		Timeout: 10 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	gotChunk := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		_, err := client.StreamChat(ctx, ChatRequest{
			Messages: []Message{{Role: "user", Content: "go"}},
			OnDelta: func(d StreamDelta) {
				if d.Content == "start" {
					close(gotChunk)
				}
			},
		})
		done <- err
	}()

	select {
	case <-gotChunk:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for first chunk")
	}

	cancelStart := time.Now()
	cancel()

	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("expected context.Canceled, got %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("StreamChat did not cancel promptly via SHUT_RDWR")
	}
	select {
	case <-serverClosed:
	case <-time.After(2 * time.Second):
		t.Fatal("server did not observe immediate TCP shutdown")
	}
	if time.Since(cancelStart) > 2*time.Second {
		t.Fatalf("cancellation too slow: %v", time.Since(cancelStart))
	}
}

func TestProbe(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = fmt.Fprint(w, "data: {\"model\":\"Qwen4-35B-A3B\",\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"p1\",\"type\":\"function\",\"function\":{\"name\":\"ping\",\"arguments\":\"{\\\"ok\\\":true}\"}}]}}]}\n\ndata: [DONE]\n\n")
	}))
	defer srv.Close()

	client, err := NewClient(ClientConfig{BaseURL: srv.URL, ModelID: "Qwen4-35B-A3B"})
	if err != nil {
		t.Fatal(err)
	}
	res := client.Probe(context.Background())
	if !res.OK || !res.ToolCallSeen || res.Model != "Qwen4-35B-A3B" {
		t.Fatalf("unexpected ProbeResult: %+v", res)
	}
}

func TestProbe_FailsWithoutFlatToolCall(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = fmt.Fprint(w, "data: {\"model\":\"Qwen4-35B-A3B\",\"choices\":[{\"index\":0,\"delta\":{\"reasoning_content\":\"thinking\",\"content\":\"hello\"}}]}\n\ndata: [DONE]\n\n")
	}))
	defer srv.Close()

	client, err := NewClient(ClientConfig{BaseURL: srv.URL, ModelID: "Qwen4-35B-A3B"})
	if err != nil {
		t.Fatal(err)
	}
	res := client.Probe(context.Background())
	if res.OK {
		t.Fatalf("Probe returned OK without flat tool_call: %+v", res)
	}
	if res.ToolCallSeen {
		t.Errorf("ToolCallSeen = true, want false: %+v", res)
	}
	if !res.ReasoningSeen {
		t.Errorf("ReasoningSeen = false, want true: %+v", res)
	}
	if res.Model != "Qwen4-35B-A3B" {
		t.Errorf("Model = %q, want Qwen4-35B-A3B", res.Model)
	}
	if res.Latency <= 0 {
		t.Errorf("Latency = %v, want > 0", res.Latency)
	}
	const wantMsg = "endpoint streamed successfully but did not return a flat tool_call"
	if res.Message != wantMsg {
		t.Errorf("Message = %q, want %q", res.Message, wantMsg)
	}
}

func TestParseSSEStream_UnnamedSameToolCallsDoNotCoalesce(t *testing.T) {
	stream := strings.Join([]string{
		`data: {"choices":[{"index":0,"delta":{"tool_calls":[{"function":{"name":"read","arguments":"{\"p\":\"1\"}"}}]}}]}`,
		``,
		`data: {"choices":[{"index":0,"delta":{"tool_calls":[{"function":{"name":"read","arguments":"{\"p\":\"2\"}"}}]}}]}`,
		``,
		`data: {"choices":[{"index":0,"delta":{"tool_calls":[{"function":{"arguments":""}}]}}]}`,
		``,
		`data: [DONE]`,
		``,
	}, "\n")

	resp, err := parseSSEStream(strings.NewReader(stream), 10, nil)
	if err != nil {
		t.Fatalf("parseSSEStream: %v", err)
	}
	if len(resp.ToolCalls) != 2 {
		t.Fatalf("expected 2 unnamed tool calls, got %+v", resp.ToolCalls)
	}
	if resp.ToolCalls[0].Function.Name != "read" || resp.ToolCalls[0].Function.Arguments != `{"p":"1"}` {
		t.Errorf("bad call 0: %+v", resp.ToolCalls[0])
	}
	if resp.ToolCalls[1].Function.Name != "read" || resp.ToolCalls[1].Function.Arguments != `{"p":"2"}` {
		t.Errorf("bad call 1: %+v", resp.ToolCalls[1])
	}
}

func TestParseSSEStream_UnnamedArgumentChunksStillAccumulate(t *testing.T) {
	stream := strings.Join([]string{
		`data: {"choices":[{"index":0,"delta":{"tool_calls":[{"id":"c1","type":"function","function":{"name":"read","arguments":"{\"p\":"}}]}}]}`,
		``,
		`data: {"choices":[{"index":0,"delta":{"tool_calls":[{"function":{"arguments":"\"a.go\"}"}}]}}]}`,
		``,
		`data: [DONE]`,
		``,
	}, "\n")

	resp, err := parseSSEStream(strings.NewReader(stream), 10, nil)
	if err != nil {
		t.Fatalf("parseSSEStream: %v", err)
	}
	if len(resp.ToolCalls) != 1 || resp.ToolCalls[0].Function.Arguments != `{"p":"a.go"}` {
		t.Fatalf("unexpected tool calls: %+v", resp.ToolCalls)
	}
}

func TestMarshalRequestBody_SortsUnsortedTools(t *testing.T) {
	c, err := NewClient(ClientConfig{BaseURL: "http://127.0.0.1:8000/v1", ModelID: "m"})
	if err != nil {
		t.Fatal(err)
	}
	body, err := c.MarshalRequestBody(ChatRequest{
		Messages: []Message{{Role: "user", Content: "hi"}},
		Tools: []ToolDef{
			{Type: "function", Function: FunctionDef{Name: "verify", Parameters: jsontext.Value(`{"type":"object"}`)}},
			{Type: "function", Function: FunctionDef{Name: "blocked", Parameters: jsontext.Value(`{"type":"object"}`)}},
			{Type: "function", Function: FunctionDef{Name: "read", Parameters: jsontext.Value(`{"type":"object"}`)}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	s := string(body)
	bi := strings.Index(s, `"name":"blocked"`)
	ri := strings.Index(s, `"name":"read"`)
	vi := strings.Index(s, `"name":"verify"`)
	if bi < 0 || ri < bi || vi < ri {
		t.Fatalf("tools were not sorted: %s", s)
	}
}

func TestStreamChat_APIErrorAndProbeRedactSecrets(t *testing.T) {
	const key = "SUPER_SECRET_KEY"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "bad key "+key+" (Bearer "+key+")", http.StatusUnauthorized)
	}))
	defer srv.Close()

	client, err := NewClient(ClientConfig{BaseURL: srv.URL, APIKey: key, ModelID: "m"})
	if err != nil {
		t.Fatal(err)
	}
	_, err = client.StreamChat(context.Background(), ChatRequest{Messages: []Message{{Role: "user", Content: "x"}}})
	var apiErr *APIError
	if !errors.As(err, &apiErr) {
		t.Fatalf("expected APIError, got %v", err)
	}
	if strings.Contains(apiErr.Body, key) || strings.Contains(apiErr.Endpoint, key) || strings.Contains(apiErr.Error(), key) {
		t.Fatalf("APIError leaked secret: %+v", apiErr)
	}

	probe := client.Probe(context.Background())
	if probe.OK || strings.Contains(probe.Message, key) {
		t.Fatalf("Probe leaked secret or succeeded: %+v", probe)
	}
}

func TestParseSSEStream_EdgeCases(t *testing.T) {
	stream := strings.Join([]string{
		`: keepalive`, ``,
		`data:`, ``,
		`data: {"model":"m","choices":[{"index":0,"delta":{"reasoning":"r1","content":"a"}}]}`, ``,
		`: another comment`, ``,
		`data: {"choices":[{"index":0,"delta":{"reasoning_content":"r2","content":"b"}}]}`, ``,
		// Abrupt EOF without [DONE] after a complete event.
		``,
	}, "\n")
	resp, err := parseSSEStream(strings.NewReader(stream), 10, nil)
	if err != nil {
		t.Fatalf("parseSSEStream: %v", err)
	}
	if resp.Content != "ab" || resp.ReasoningContent != "r1r2" {
		t.Fatalf("unexpected response: content=%q reasoning=%q", resp.Content, resp.ReasoningContent)
	}
	if resp.Usage.Source != UsageSourceEstimated {
		t.Fatalf("expected estimated usage, got %+v", resp.Usage)
	}
}

func TestParseSSEStream_SplitUTF8Chunks(t *testing.T) {
	payload := `data: {"choices":[{"index":0,"delta":{"content":"héllo 世界"}}]}` + "\n\ndata: [DONE]\n\n"
	r := &oneByteReader{data: []byte(payload)}
	resp, err := parseSSEStream(r, 10, nil)
	if err != nil {
		t.Fatalf("parseSSEStream: %v", err)
	}
	if resp.Content != "héllo 世界" {
		t.Fatalf("Content = %q", resp.Content)
	}
}

type oneByteReader struct {
	data []byte
}

func (r *oneByteReader) Read(p []byte) (int, error) {
	if len(r.data) == 0 {
		return 0, io.EOF
	}
	if len(p) == 0 {
		return 0, nil
	}
	p[0] = r.data[0]
	r.data = r.data[1:]
	return 1, nil
}

func TestThinkTagSplitter_UnclosedAndNested(t *testing.T) {
	open := "<" + "think" + ">"
	close := "<" + "/" + "think" + ">"

	var sp thinkTagSplitter
	c1, r1 := sp.Feed("prefix " + open + "outer " + open + "inner " + close + " tail")
	if c1 != "prefix  tail" || r1 != "outer "+open+"inner " {
		t.Fatalf("unexpected split: content=%q reasoning=%q", c1, r1)
	}

	var unclosed thinkTagSplitter
	c2, r2 := unclosed.Feed("prefix " + open + "never closed")
	cf, rf := unclosed.Flush()
	if c2+cf != "prefix " || r2+rf != "never closed" {
		t.Fatalf("unclosed think split: content=%q reasoning=%q", c2+cf, r2+rf)
	}
}

func TestStreamChat_TLSInstantShutdownCancellation(t *testing.T) {
	serverClosed := make(chan struct{})
	stopServer := make(chan struct{})
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.Header().Set("Content-Type", "text/event-stream")
		flusher := w.(http.Flusher)
		_, _ = fmt.Fprint(w, "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"start\"}}]}\n\n")
		flusher.Flush()
		select {
		case <-r.Context().Done():
			close(serverClosed)
		case <-stopServer:
		}
	}))
	defer func() {
		close(stopServer)
		srv.Close()
	}()

	client, err := NewClient(ClientConfig{BaseURL: srv.URL, ModelID: "m", Timeout: 10 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	tr := client.httpClient.Transport.(*http.Transport)
	tlsCfg := tr.TLSClientConfig.Clone()
	tlsCfg.RootCAs = pool
	tr.TLSClientConfig = tlsCfg

	ctx, cancel := context.WithCancel(context.Background())
	gotChunk := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		_, err := client.StreamChat(ctx, ChatRequest{
			Messages: []Message{{Role: "user", Content: "go"}},
			OnDelta: func(d StreamDelta) {
				if d.Content == "start" {
					close(gotChunk)
				}
			},
		})
		done <- err
	}()

	select {
	case <-gotChunk:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for first TLS chunk")
	}
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("expected context.Canceled, got %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("TLS StreamChat did not cancel promptly via SHUT_RDWR")
	}
	select {
	case <-serverClosed:
	case <-time.After(2 * time.Second):
		t.Fatal("TLS server did not observe immediate TCP shutdown")
	}
}

func TestParseSSEStream_ReasoningTokensFallback(t *testing.T) {
	omitted := strings.Join([]string{
		`data: {"choices":[{"index":0,"delta":{"reasoning_content":"checking edge cases carefully"}}]}`,
		`data: {"choices":[{"index":0,"delta":{"content":"ok"},"finish_reason":"stop"}]}`,
		`data: {"choices":[],"usage":{"prompt_tokens":50,"completion_tokens":20,"prompt_tokens_details":{"cached_tokens":40}}}`,
		`data: [DONE]`,
	}, "\n\n")
	resp, err := parseSSEStream(strings.NewReader(omitted), 99, nil)
	if err != nil {
		t.Fatal(err)
	}
	if resp.Usage.Source != UsageSourceServer || resp.Usage.CachedTokens != 40 || resp.Usage.ReasoningTokens <= 0 {
		t.Fatalf("expected server usage with estimated reasoning tokens, got %+v", resp.Usage)
	}

	explicitZero := strings.Join([]string{
		`data: {"choices":[{"index":0,"delta":{"reasoning_content":"checking"}}]}`,
		`data: {"choices":[],"usage":{"prompt_tokens":50,"completion_tokens":20,"completion_tokens_details":{"reasoning_tokens":0}}}`,
		`data: [DONE]`,
	}, "\n\n")
	respZero, err := parseSSEStream(strings.NewReader(explicitZero), 99, nil)
	if err != nil {
		t.Fatal(err)
	}
	if respZero.Usage.ReasoningTokens != 0 {
		t.Fatalf("expected explicit server reasoning_tokens=0 preserved, got %+v", respZero.Usage)
	}

	clamped := strings.Join([]string{
		`data: {"choices":[{"index":0,"delta":{"reasoning_content":"` + strings.Repeat("word ", 400) + `"}}]}`,
		`data: {"choices":[],"usage":{"prompt_tokens":50,"completion_tokens":12}}`,
		`data: [DONE]`,
	}, "\n\n")
	respClamped, err := parseSSEStream(strings.NewReader(clamped), 99, nil)
	if err != nil {
		t.Fatal(err)
	}
	if respClamped.Usage.ReasoningTokens != 12 {
		t.Fatalf("expected fallback reasoning_tokens clamped to completion_tokens=12, got %+v", respClamped.Usage)
	}
}

func TestStripThinkTags(t *testing.T) {
	if got := StripThinkTags("  plain text  "); got != "  plain text  " {
		t.Fatalf("expected input without <think> preserved verbatim, got %q", got)
	}
	if got := StripThinkTags("<think>internal</think> visible <think>tail"); got != "visible" {
		t.Fatalf("unexpected stripped result: %q", got)
	}
}

func TestParseSSEStream_ErrorChunkAndTimingsFallback(t *testing.T) {
	// Object error with message, type, and numeric code.
	objErrStream := `data: {"error":{"message":"context overflow","type":"invalid_request","code":400}}` + "\n\ndata: [DONE]\n\n"
	if _, err := parseSSEStream(strings.NewReader(objErrStream), 10, nil); err == nil ||
		!strings.Contains(err.Error(), "context overflow") ||
		!strings.Contains(err.Error(), "invalid_request") ||
		!strings.Contains(err.Error(), "code=400") {
		t.Fatalf("expected structured SSE error, got %v", err)
	}

	// Object error with string code.
	strCodeStream := `data: {"error":{"message":"rate limited","type":"rate_limit","code":"too_many"}}` + "\n\ndata: [DONE]\n\n"
	if _, err := parseSSEStream(strings.NewReader(strCodeStream), 10, nil); err == nil ||
		!strings.Contains(err.Error(), "rate limited") ||
		!strings.Contains(err.Error(), "code=too_many") {
		t.Fatalf("expected string-code SSE error, got %v", err)
	}

	// String error.
	strErrStream := `data: {"error":"backend overloaded"}` + "\n\ndata: [DONE]\n\n"
	if _, err := parseSSEStream(strings.NewReader(strErrStream), 10, nil); err == nil ||
		!strings.Contains(err.Error(), "backend overloaded") {
		t.Fatalf("expected string SSE error, got %v", err)
	}

	// Null error must not fail.
	nullErrStream := strings.Join([]string{
		`data: {"error":null,"choices":[{"index":0,"delta":{"content":"ok"}}]}`,
		`data: [DONE]`,
	}, "\n\n")
	resp, err := parseSSEStream(strings.NewReader(nullErrStream), 10, nil)
	if err != nil || resp.Content != "ok" {
		t.Fatalf("null error chunk failed: resp=%+v err=%v", resp, err)
	}

	// timings.cache_n fallback when prompt_tokens_details is omitted (separate chunk too).
	timingsStream := strings.Join([]string{
		`data: {"choices":[{"index":0,"delta":{"content":"ok"},"finish_reason":"stop"}]}`,
		`data: {"choices":[],"usage":{"prompt_tokens":100,"completion_tokens":20}}`,
		`data: {"choices":[],"timings":{"cache_n":77}}`,
		`data: [DONE]`,
	}, "\n\n")
	resp, err = parseSSEStream(strings.NewReader(timingsStream), 10, nil)
	if err != nil {
		t.Fatalf("timings fallback parse failed: %v", err)
	}
	if resp.Usage.CachedTokens != 77 || resp.Usage.Source != UsageSourceServer {
		t.Fatalf("expected CachedTokens=77 from timings.cache_n, got %+v", resp.Usage)
	}

	// Explicit prompt_tokens_details (even 0) takes precedence over timings.cache_n.
	explicitZeroCached := strings.Join([]string{
		`data: {"choices":[],"usage":{"prompt_tokens":100,"completion_tokens":20,"prompt_tokens_details":{"cached_tokens":0}},"timings":{"cache_n":55}}`,
		`data: [DONE]`,
	}, "\n\n")
	resp, err = parseSSEStream(strings.NewReader(explicitZeroCached), 10, nil)
	if err != nil {
		t.Fatalf("explicit zero cached parse failed: %v", err)
	}
	if resp.Usage.CachedTokens != 0 {
		t.Fatalf("expected explicit prompt_tokens_details.cached_tokens=0 to win, got %+v", resp.Usage)
	}
}

func TestParseRetryAfter(t *testing.T) {
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	if d, ok := parseRetryAfter("3", now); !ok || d != 3*time.Second {
		t.Fatalf("integer Retry-After got (%v, %v)", d, ok)
	}
	if d, ok := parseRetryAfter("120", now); !ok || d != maxRetryAfterDelay {
		t.Fatalf("capped Retry-After got (%v, %v), want %v", d, ok, maxRetryAfterDelay)
	}
	if d, ok := parseRetryAfter("0", now); !ok || d != 0 {
		t.Fatalf("zero Retry-After got (%v, %v)", d, ok)
	}
	futureDate := now.Add(2 * time.Second).Format(http.TimeFormat)
	if d, ok := parseRetryAfter(futureDate, now); !ok || d != 2*time.Second {
		t.Fatalf("HTTP-date Retry-After got (%v, %v)", d, ok)
	}
	farDate := now.Add(60 * time.Second).Format(http.TimeFormat)
	if d, ok := parseRetryAfter(farDate, now); !ok || d != maxRetryAfterDelay {
		t.Fatalf("capped HTTP-date Retry-After got (%v, %v)", d, ok)
	}
	for _, bad := range []string{"", "-1", "not-a-date"} {
		if _, ok := parseRetryAfter(bad, now); ok {
			t.Errorf("parseRetryAfter(%q) unexpectedly succeeded", bad)
		}
	}
}

func TestStreamChat_PreFirstDeltaRetryPolicies(t *testing.T) {
	// 1. Retries on 429 and 503 with Retry-After: 0 and succeeds on attempt 3.
	var attempts int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		attempts++
		switch attempts {
		case 1:
			w.Header().Set("Retry-After", "0")
			http.Error(w, "rate limit", http.StatusTooManyRequests)
		case 2:
			w.Header().Set("Retry-After", "0")
			http.Error(w, "unavailable", http.StatusServiceUnavailable)
		default:
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = fmt.Fprint(w, "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"recovered\"}}]}\n\ndata: [DONE]\n\n")
		}
	}))
	defer srv.Close()

	client, err := NewClient(ClientConfig{BaseURL: srv.URL, ModelID: "m", Timeout: 10 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	resp, err := client.StreamChat(context.Background(), ChatRequest{
		Messages: []Message{{Role: "user", Content: "hi"}},
	})
	if err != nil || resp.Content != "recovered" || attempts != 3 {
		t.Fatalf("retry recovery failed: resp=%+v err=%v attempts=%d", resp, err, attempts)
	}

	// 2. Does NOT retry on non-429 4xx (e.g. 400).
	attempts = 0
	badReqSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		attempts++
		http.Error(w, "bad request", http.StatusBadRequest)
	}))
	defer badReqSrv.Close()
	c2, err := NewClient(ClientConfig{BaseURL: badReqSrv.URL, ModelID: "m", Timeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	var apiErr *APIError
	if _, err := c2.StreamChat(context.Background(), ChatRequest{Messages: []Message{{Role: "user", Content: "hi"}}}); !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusBadRequest || attempts != 1 {
		t.Fatalf("400 should not retry: err=%v attempts=%d", err, attempts)
	}

	// 3. Exhausts after 2 retries (3 attempts total) on persistent 502.
	attempts = 0
	fail502Srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		attempts++
		w.Header().Set("Retry-After", "0")
		http.Error(w, "bad gateway", http.StatusBadGateway)
	}))
	defer fail502Srv.Close()
	c3, err := NewClient(ClientConfig{BaseURL: fail502Srv.URL, ModelID: "m", Timeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c3.StreamChat(context.Background(), ChatRequest{Messages: []Message{{Role: "user", Content: "hi"}}}); !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusBadGateway || attempts != 3 {
		t.Fatalf("502 should stop after 3 attempts: err=%v attempts=%d", err, attempts)
	}

	// 4. Retries on transient drop before headers, succeeds on attempt 2.
	attempts = 0
	dropSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		attempts++
		if attempts == 1 {
			if hj, ok := w.(http.Hijacker); ok {
				if conn, _, herr := hj.Hijack(); herr == nil {
					_ = conn.Close()
					return
				}
			}
		}
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = fmt.Fprint(w, "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"after-drop\"}}]}\n\ndata: [DONE]\n\n")
	}))
	defer dropSrv.Close()
	c4, err := NewClient(ClientConfig{BaseURL: dropSrv.URL, ModelID: "m", Timeout: 10 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	resp, err = c4.StreamChat(context.Background(), ChatRequest{Messages: []Message{{Role: "user", Content: "hi"}}})
	if err != nil || resp.Content != "after-drop" || attempts != 2 {
		t.Fatalf("transient pre-header drop should retry: resp=%+v err=%v attempts=%d", resp, err, attempts)
	}

	// 5. Never retries after first delta is delivered.
	attempts = 0
	midDropSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		attempts++
		w.Header().Set("Content-Type", "text/event-stream")
		flusher := w.(http.Flusher)
		_, _ = fmt.Fprint(w, "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"partial\"}}]}\n\n")
		flusher.Flush()
		if hj, ok := w.(http.Hijacker); ok {
			if conn, _, herr := hj.Hijack(); herr == nil {
				_ = conn.Close()
			}
		}
	}))
	defer midDropSrv.Close()
	c5, err := NewClient(ClientConfig{BaseURL: midDropSrv.URL, ModelID: "m", Timeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	sawDelta := false
	_, _ = c5.StreamChat(context.Background(), ChatRequest{
		Messages: []Message{{Role: "user", Content: "hi"}},
		OnDelta:  func(StreamDelta) { sawDelta = true },
	})
	if !sawDelta || attempts != 1 {
		t.Fatalf("post-delta drop must not retry: sawDelta=%v attempts=%d", sawDelta, attempts)
	}

	// 6. Honors ctx cancellation during retry backoff.
	attempts = 0
	waitSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		attempts++
		w.Header().Set("Retry-After", "10")
		http.Error(w, "busy", http.StatusGatewayTimeout)
	}))
	defer waitSrv.Close()
	c6, err := NewClient(ClientConfig{BaseURL: waitSrv.URL, ModelID: "m", Timeout: 15 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err = c6.StreamChat(ctx, ChatRequest{Messages: []Message{{Role: "user", Content: "hi"}}})
	if !errors.Is(err, context.DeadlineExceeded) || attempts != 1 || time.Since(start) > 2*time.Second {
		t.Fatalf("expected prompt ctx cancellation during Retry-After: err=%v attempts=%d elapsed=%v", err, attempts, time.Since(start))
	}
}

func TestParseSSEStream_TimingsCacheNWithoutUsage(t *testing.T) {
	stream := strings.Join([]string{
		`data: {"choices":[{"index":0,"delta":{"content":"ok"},"finish_reason":"stop"}],"timings":{"cache_n":42}}`,
		`data: [DONE]`,
	}, "\n\n")
	resp, err := parseSSEStream(strings.NewReader(stream), 100, nil)
	if err != nil {
		t.Fatal(err)
	}
	if resp.Usage.CachedTokens != 42 || resp.Usage.Source != UsageSourceEstimated {
		t.Fatalf("expected CachedTokens=42 with estimated source, got %+v", resp.Usage)
	}

	// Mid-event EOF without blank-line terminator returns io.ErrUnexpectedEOF.
	truncated := `data: {"choices":[{"index":0,"delta":{"content":"cut"}}]}`
	if _, err := parseSSEStream(strings.NewReader(truncated), 10, nil); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("expected ErrUnexpectedEOF on unterminated SSE event, got %v", err)
	}

	// Trailing zero usage chunk must not overwrite prior non-zero server counts.
	twoUsage := strings.Join([]string{
		`data: {"choices":[{"index":0,"delta":{"content":"ok"}}],"usage":{"prompt_tokens":80,"completion_tokens":15}}`,
		`data: {"choices":[],"usage":{"prompt_tokens":0,"completion_tokens":0}}`,
		`data: [DONE]`,
	}, "\n\n")
	respTwo, err := parseSSEStream(strings.NewReader(twoUsage), 10, nil)
	if err != nil {
		t.Fatal(err)
	}
	if respTwo.Usage.PromptTokens != 80 || respTwo.Usage.CompletionTokens != 15 || respTwo.Usage.Source != UsageSourceServer {
		t.Fatalf("zero trailing usage overwrote real counts: %+v", respTwo.Usage)
	}

	// Query parameters on BaseURL must survive endpoint construction.
	qc, err := NewClient(ClientConfig{BaseURL: "https://example.com/openai?api-version=2026-01", ModelID: "m"})
	if err != nil {
		t.Fatal(err)
	}
	if qc.endpoint != "https://example.com/openai/chat/completions?api-version=2026-01" {
		t.Fatalf("unexpected endpoint with query string: %q", qc.endpoint)
	}
}
