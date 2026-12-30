package inference

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

const (
	maxErrorBodyBytes  = 16 * 1024
	maxStreamRetries   = 2
	maxRetryAfterDelay = 10 * time.Second
)

var retryBackoffs = [maxStreamRetries]time.Duration{
	500 * time.Millisecond,
	1500 * time.Millisecond,
}

var (
	reURLUserinfo = regexp.MustCompile(`://[^/@\s]+@`)
	reBearerToken = regexp.MustCompile(`(?i)\bBearer[ \t]+[A-Za-z0-9._~+/=-]+`)
)

// redactSecret removes the configured API key (and its URL-encoded form) plus
// bearer credentials and URL userinfo from text before it can reach errors,
// logs, or probe messages.
func redactSecret(s, secret string) string {
	if s == "" {
		return s
	}
	if secret != "" {
		s = strings.ReplaceAll(s, "Bearer "+secret, "Bearer [REDACTED]")
		s = strings.ReplaceAll(s, secret, "[REDACTED]")
		if escaped := url.QueryEscape(secret); escaped != "" && escaped != secret {
			s = strings.ReplaceAll(s, escaped, "[REDACTED]")
		}
	}
	s = reBearerToken.ReplaceAllString(s, "Bearer [REDACTED]")
	return reURLUserinfo.ReplaceAllString(s, "://[REDACTED]@")
}

type ClientConfig struct {
	BaseURL                          string
	APIKey                           string
	ModelID                          string
	Timeout                          time.Duration
	Attempt1Effort                   ReasoningEffort
	RetryEffort                      ReasoningEffort
	MirrorEffortInChatTemplateKwargs bool
	PreserveThinking                 bool
	CachePrompt                      bool
	Temperature                      float64
	TopP                             float64
	TopK                             int
	MaxOutputTokens                  int
}

// Client streams OpenAI-compatible chat completions with instant TCP SHUT_RDWR
// cancellation when the caller's context is cancelled.
type Client struct {
	cfg        ClientConfig
	endpoint   string
	httpClient *http.Client
}

type connTrackerKey struct{}

// connTracker holds the underlying TCP socket for a single request so
// context cancellation can immediately issue shutdown(SHUT_RDWR) and stop
// local GPU decoding.
type connTracker struct {
	mu        sync.Mutex
	rawConns  []net.Conn
	cancelled bool
}

func (t *connTracker) add(c net.Conn) {
	t.mu.Lock()
	if t.cancelled {
		t.mu.Unlock()
		shutdownAndClose(c)
		return
	}
	t.rawConns = append(t.rawConns, c)
	t.mu.Unlock()
}

func (t *connTracker) cancel() {
	t.mu.Lock()
	if t.cancelled {
		t.mu.Unlock()
		return
	}
	t.cancelled = true
	conns := t.rawConns
	t.rawConns = nil
	t.mu.Unlock()
	for _, c := range conns {
		shutdownAndClose(c)
	}
}

func (t *connTracker) clear() {
	t.mu.Lock()
	t.rawConns = nil
	t.mu.Unlock()
}

func shutdownAndClose(c net.Conn) {
	if c == nil {
		return
	}
	if sc, ok := c.(syscall.Conn); ok {
		if raw, err := sc.SyscallConn(); err == nil {
			_ = raw.Control(func(fd uintptr) {
				_ = unix.Shutdown(int(fd), unix.SHUT_RDWR)
			})
		}
	}
	_ = c.Close()
}

// NewClient validates cfg and builds a streaming inference Client.
func NewClient(cfg ClientConfig) (*Client, error) {
	base := strings.TrimSpace(cfg.BaseURL)
	u, err := url.Parse(base)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, fmt.Errorf("invalid inference base_url %q", cfg.BaseURL)
	}
	if strings.TrimSpace(cfg.ModelID) == "" {
		return nil, errors.New("inference model_id must not be empty")
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = 120 * time.Second
	}
	if cfg.Attempt1Effort == "" {
		cfg.Attempt1Effort = EffortHigh
	}
	if cfg.RetryEffort == "" {
		cfg.RetryEffort = EffortXHigh
	}
	if !ValidReasoningEffort(string(cfg.Attempt1Effort)) {
		return nil, fmt.Errorf("invalid attempt1_reasoning_effort %q", cfg.Attempt1Effort)
	}
	if !ValidReasoningEffort(string(cfg.RetryEffort)) {
		return nil, fmt.Errorf("invalid retry_reasoning_effort %q", cfg.RetryEffort)
	}

	endpoint := strings.TrimRight(u.String(), "/") + "/chat/completions"
	dialer := &net.Dialer{Timeout: 15 * time.Second, KeepAlive: 30 * time.Second}

	tr := &http.Transport{
		DisableKeepAlives:     true, // ensure every request owns a dedicated socket safe to SHUT_RDWR
		ResponseHeaderTimeout: cfg.Timeout,
		TLSClientConfig:       &tls.Config{MinVersion: tls.VersionTLS12},
	}
	dialTracked := func(ctx context.Context, network, addr string) (net.Conn, error) {
		conn, err := dialer.DialContext(ctx, network, addr)
		if err != nil {
			return nil, err
		}
		if tracker, ok := ctx.Value(connTrackerKey{}).(*connTracker); ok && tracker != nil {
			tracker.add(conn)
		}
		return conn, nil
	}
	tr.DialContext = dialTracked
	tr.DialTLSContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		raw, err := dialTracked(ctx, network, addr)
		if err != nil {
			return nil, err
		}
		host, _, err := net.SplitHostPort(addr)
		if err != nil {
			host = addr
		}
		tlsCfg := tr.TLSClientConfig.Clone()
		if tlsCfg.ServerName == "" {
			tlsCfg.ServerName = host
		}
		tlsConn := tls.Client(raw, tlsCfg)
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			shutdownAndClose(raw)
			return nil, err
		}
		return tlsConn, nil
	}

	return &Client{
		cfg:        cfg,
		endpoint:   endpoint,
		httpClient: &http.Client{Transport: tr},
	}, nil
}

// wire structs guarantee deterministic byte-stable JSON field ordering for KV-cache prefix hits.
type wireChatRequest struct {
	Model              string             `json:"model"`
	Messages           []Message          `json:"messages"`
	Tools              []ToolDef          `json:"tools,omitempty"`
	Stream             bool               `json:"stream"`
	StreamOptions      wireStreamOptions  `json:"stream_options"`
	MaxTokens          int                `json:"max_tokens,omitempty"`
	Temperature        *float64           `json:"temperature,omitempty"`
	TopP               *float64           `json:"top_p,omitempty"`
	TopK               *int               `json:"top_k,omitempty"`
	ReasoningEffort    ReasoningEffort    `json:"reasoning_effort,omitempty"`
	ChatTemplateKwargs *wireTemplateFlags `json:"chat_template_kwargs,omitempty"`
	CachePrompt        *bool              `json:"cache_prompt,omitempty"`
}

type wireStreamOptions struct {
	IncludeUsage bool `json:"include_usage"`
}

type wireTemplateFlags struct {
	ReasoningEffort ReasoningEffort `json:"reasoning_effort"`
}

// MarshalRequestBody builds the deterministic JSON payload sent to /chat/completions.
func (c *Client) MarshalRequestBody(req ChatRequest) ([]byte, error) {
	effort := req.ReasoningEffort
	if effort == "" {
		effort = c.cfg.Attempt1Effort
	}
	if !ValidReasoningEffort(string(effort)) {
		return nil, fmt.Errorf("invalid reasoning_effort %q", effort)
	}

	preserveThinking := c.cfg.PreserveThinking
	if req.PreserveThinking != nil {
		preserveThinking = *req.PreserveThinking
	}

	maxTokens := req.MaxOutputTokens
	if maxTokens <= 0 {
		maxTokens = c.cfg.MaxOutputTokens
	}
	tempVal := c.cfg.Temperature
	temp := &tempVal
	var topP *float64
	if c.cfg.TopP > 0 {
		v := c.cfg.TopP
		topP = &v
	}
	var topK *int
	if c.cfg.TopK > 0 {
		v := c.cfg.TopK
		topK = &v
	}

	msgs := make([]Message, 0, len(req.Messages))
	for _, m := range req.Messages {
		wm := Message{
			Role:       m.Role,
			Content:    m.Content,
			ToolCalls:  m.ToolCalls,
			ToolCallID: m.ToolCallID,
			Name:       m.Name,
		}
		if preserveThinking && m.Role == "assistant" && m.ReasoningContent != "" {
			wm.ReasoningContent = m.ReasoningContent
		}
		msgs = append(msgs, wm)
	}

	var kw *wireTemplateFlags
	if c.cfg.MirrorEffortInChatTemplateKwargs {
		kw = &wireTemplateFlags{ReasoningEffort: effort}
	}
	var cp *bool
	if c.cfg.CachePrompt {
		v := true
		cp = &v
	}

	body := wireChatRequest{
		Model:              c.cfg.ModelID,
		Messages:           msgs,
		Tools:              SortTools(req.Tools),
		Stream:             true,
		StreamOptions:      wireStreamOptions{IncludeUsage: true},
		MaxTokens:          maxTokens,
		Temperature:        temp,
		TopP:               topP,
		TopK:               topK,
		ReasoningEffort:    effort,
		ChatTemplateKwargs: kw,
		CachePrompt:        cp,
	}
	raw, err := jsonv2.Marshal(body)
	if err != nil {
		return nil, fmt.Errorf("marshal chat request: %w", err)
	}
	return raw, nil
}

// StreamChat performs one streaming chat completion turn with bounded
// pre-first-delta retries on transient transport errors or HTTP 429/502/503/504.
// When ctx is cancelled, the live TCP socket receives shutdown(SHUT_RDWR) immediately.
func (c *Client) StreamChat(ctx context.Context, req ChatRequest) (*ChatResponse, error) {
	payload, err := c.MarshalRequestBody(req)
	if err != nil {
		return nil, err
	}
	promptEst := EstimateTokens(string(payload))

	reqCtx, cancel := context.WithTimeout(ctx, c.cfg.Timeout)
	defer cancel()

	tracker := &connTracker{}
	reqCtx = context.WithValue(reqCtx, connTrackerKey{}, tracker)

	stopWatch := make(chan struct{})
	defer func() {
		close(stopWatch)
		tracker.clear()
	}()
	go func() {
		select {
		case <-reqCtx.Done():
			tracker.cancel()
		case <-stopWatch:
		}
	}()

	start := time.Now()
	for attempt := 0; ; attempt++ {
		out, retryDelay, retryable, err := c.doStreamAttempt(reqCtx, payload, promptEst, req.OnDelta)
		if err == nil {
			out.Latency = time.Since(start)
			return out, nil
		}
		if !retryable || attempt >= maxStreamRetries || reqCtx.Err() != nil {
			return nil, err
		}
		if retryDelay <= 0 {
			retryDelay = retryBackoffs[attempt]
		}
		if waitErr := waitRetryDelay(reqCtx, retryDelay); waitErr != nil {
			return nil, fmt.Errorf("inference stream cancelled: %w", waitErr)
		}
		tracker.clear()
	}
}

func (c *Client) doStreamAttempt(reqCtx context.Context, payload []byte, promptEst int, onDelta func(StreamDelta)) (out *ChatResponse, retryDelay time.Duration, retryable bool, err error) {
	httpReq, err := http.NewRequestWithContext(reqCtx, http.MethodPost, c.endpoint, bytes.NewReader(payload))
	if err != nil {
		return nil, 0, false, fmt.Errorf("build inference request: %w", err)
	}
	httpReq.Header.Set("Content-Type", "application/json")
	httpReq.Header.Set("Accept", "text/event-stream")
	if c.cfg.APIKey != "" {
		httpReq.Header.Set("Authorization", "Bearer "+c.cfg.APIKey)
	}

	resp, err := c.httpClient.Do(httpReq)
	if err != nil {
		if reqCtx.Err() != nil {
			return nil, 0, false, fmt.Errorf("inference stream cancelled: %w", reqCtx.Err())
		}
		return nil, 0, isTransientTransportError(err), fmt.Errorf("send inference request: %s", redactSecret(err.Error(), c.cfg.APIKey))
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		bodyBytes, readErr := io.ReadAll(io.LimitReader(resp.Body, maxErrorBodyBytes))
		body := strings.TrimSpace(redactSecret(string(bodyBytes), c.cfg.APIKey))
		if readErr != nil {
			readMsg := redactSecret(readErr.Error(), c.cfg.APIKey)
			if body == "" {
				body = fmt.Sprintf("(failed to read error body: %s)", readMsg)
			} else {
				body = fmt.Sprintf("%s (truncated reading error body: %s)", body, readMsg)
			}
		}
		apiErr := &APIError{
			StatusCode: resp.StatusCode,
			Endpoint:   redactSecret(c.endpoint, c.cfg.APIKey),
			Body:       body,
		}
		if isRetryableStatus(resp.StatusCode) {
			if d, ok := parseRetryAfter(resp.Header.Get("Retry-After"), time.Now()); ok {
				return nil, d, true, apiErr
			}
			return nil, 0, true, apiErr
		}
		return nil, 0, false, apiErr
	}

	sawDelta := false
	wrappedOnDelta := func(d StreamDelta) {
		sawDelta = true
		if onDelta != nil {
			onDelta(d)
		}
	}
	out, err = parseSSEStream(resp.Body, promptEst, wrappedOnDelta)
	if err != nil {
		if reqCtx.Err() != nil {
			return nil, 0, false, fmt.Errorf("inference stream cancelled: %w", reqCtx.Err())
		}
		canRetry := !sawDelta && isTransientTransportError(err)
		return nil, 0, canRetry, fmt.Errorf("%s", redactSecret(err.Error(), c.cfg.APIKey))
	}
	return out, 0, false, nil
}

func isRetryableStatus(code int) bool {
	switch code {
	case http.StatusTooManyRequests,
		http.StatusBadGateway,
		http.StatusServiceUnavailable,
		http.StatusGatewayTimeout:
		return true
	default:
		return false
	}
}

func parseRetryAfter(val string, now time.Time) (time.Duration, bool) {
	val = strings.TrimSpace(val)
	if val == "" {
		return 0, false
	}
	if secs, err := strconv.Atoi(val); err == nil {
		if secs < 0 {
			return 0, false
		}
		return min(time.Duration(secs)*time.Second, maxRetryAfterDelay), true
	}
	if t, err := http.ParseTime(val); err == nil {
		d := max(t.Sub(now), 0)
		return min(d, maxRetryAfterDelay), true
	}
	return 0, false
}

func isTransientTransportError(err error) bool {
	if err == nil || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return false
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return true
	}
	for _, errno := range []syscall.Errno{
		syscall.ECONNREFUSED,
		syscall.ECONNRESET,
		syscall.ECONNABORTED,
		syscall.EPIPE,
		syscall.ETIMEDOUT,
		syscall.ENETUNREACH,
		syscall.EHOSTUNREACH,
	} {
		if errors.Is(err, errno) {
			return true
		}
	}
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		return dnsErr.Temporary()
	}
	var netErr net.Error
	if errors.As(err, &netErr) {
		return netErr.Timeout()
	}
	return false
}

func waitRetryDelay(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return ctx.Err()
	}
	timer := time.NewTimer(d)
	defer func() {
		if !timer.Stop() {
			select {
			case <-timer.C:
			default:
			}
		}
	}()
	select {
	case <-timer.C:
		return ctx.Err()
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Probe verifies endpoint streaming and flat tool-call response handling for
// `rail check-env` without exposing API keys.
func (c *Client) Probe(ctx context.Context) ProbeResult {
	start := time.Now()
	probeTool := []ToolDef{
		{
			Type: "function",
			Function: FunctionDef{
				Name:        "ping",
				Description: "Acknowledge the health check probe.",
				Parameters:  jsontext.Value(`{"type":"object","additionalProperties":false,"properties":{"ok":{"type":"boolean"}},"required":["ok"]}`),
			},
		},
	}
	resp, err := c.StreamChat(ctx, ChatRequest{
		Messages: []Message{
			{Role: "user", Content: "Call the ping tool with {\"ok\": true}."},
		},
		Tools:           probeTool,
		ReasoningEffort: c.cfg.Attempt1Effort,
		MaxOutputTokens: 1024,
	})
	elapsed := time.Since(start)
	if err != nil {
		return ProbeResult{
			OK:      false,
			Latency: elapsed,
			Message: redactSecret(err.Error(), c.cfg.APIKey),
		}
	}
	toolSeen := len(resp.ToolCalls) > 0
	reasoningSeen := resp.ReasoningContent != ""
	model := resp.RawModel
	if model == "" {
		model = c.cfg.ModelID
	}
	model = redactSecret(model, c.cfg.APIKey)
	if !toolSeen && resp.Content == "" && !reasoningSeen {
		return ProbeResult{
			OK:            false,
			Model:         model,
			Latency:       elapsed,
			ReasoningSeen: reasoningSeen,
			Message:       "endpoint returned an empty stream",
		}
	}
	if !toolSeen {
		return ProbeResult{
			OK:            false,
			Model:         model,
			Latency:       elapsed,
			ReasoningSeen: reasoningSeen,
			Message:       "endpoint streamed successfully but did not return a flat tool_call",
		}
	}
	return ProbeResult{
		OK:            true,
		Model:         model,
		Latency:       elapsed,
		ToolCallSeen:  true,
		ReasoningSeen: reasoningSeen,
		Message:       "streaming + flat tool_call ok",
	}
}
