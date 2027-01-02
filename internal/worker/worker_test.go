package worker

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf8"

	"rail/internal/inference"
	"rail/internal/plan"
	"rail/internal/sandbox"
	"rail/internal/verifier"
	"rail/internal/workspace"
)

type fakeSandbox struct {
	fn func(ctx context.Context, req sandbox.ExecRequest) (sandbox.ExecResult, error)
}

func (f *fakeSandbox) ExecIsolated(ctx context.Context, req sandbox.ExecRequest) (sandbox.ExecResult, error) {
	return f.fn(ctx, req)
}
func (f *fakeSandbox) Backend() sandbox.Backend { return sandbox.BackendBwrap }
func (f *fakeSandbox) Close() error             { return nil }

type scriptedClient struct {
	calls     []inference.ChatRequest
	responses []*inference.ChatResponse
	idx       int
}

func (c *scriptedClient) StreamChat(_ context.Context, req inference.ChatRequest) (*inference.ChatResponse, error) {
	c.calls = append(c.calls, req)
	if c.idx >= len(c.responses) {
		return &inference.ChatResponse{Content: "done"}, nil
	}
	r := c.responses[c.idx]
	c.idx++
	return r, nil
}

func setupWorkerRepo(t *testing.T, files map[string]string) (string, string, *workspace.Root) {
	t.Helper()
	dir := t.TempDir()
	run := func(args ...string) string {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=test", "GIT_AUTHOR_EMAIL=test@example.com",
			"GIT_COMMITTER_NAME=test", "GIT_COMMITTER_EMAIL=test@example.com",
		)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, string(out))
		}
		return strings.TrimSpace(string(out))
	}
	run("init", "-b", "main")
	for rel, content := range files {
		full := filepath.Join(dir, rel)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	run("add", ".")
	run("commit", "-m", "init")
	sha := run("rev-parse", "HEAD")

	root, err := workspace.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = root.Close() })
	return dir, sha, root
}

func TestToolDefs_FlatSortedAndClosed(t *testing.T) {
	defs := ToolDefs()
	wantNames := []string{"blocked", "diff", "edit", "read", "search", "verify"}
	if len(defs) != len(wantNames) {
		t.Fatalf("expected %d tools, got %d", len(wantNames), len(defs))
	}
	for i, d := range defs {
		if d.Function.Name != wantNames[i] {
			t.Fatalf("tool[%d]=%q, want %q", i, d.Function.Name, wantNames[i])
		}
		raw := string(d.Function.Parameters)
		for _, forbidden := range []string{"$ref", "anyOf", "oneOf"} {
			if strings.Contains(raw, forbidden) {
				t.Fatalf("tool %s schema contains forbidden %s", d.Function.Name, forbidden)
			}
		}
		if !strings.Contains(raw, `"additionalProperties": false`) {
			t.Fatalf("tool %s schema missing additionalProperties: false", d.Function.Name)
		}
	}
}

func TestToolRouter_EditCRLFAtomicAndProtectionProbe(t *testing.T) {
	dir, sha, root := setupWorkerRepo(t, map[string]string{
		"src/app.go":      "package src\r\nfunc Hello() string {\r\n\treturn \"old\"\r\n}\r\n",
		"src/app_test.go": "package src\n",
	})
	if err := os.Symlink("/etc/passwd", filepath.Join(dir, "src/escape.go")); err != nil {
		t.Fatal(err)
	}
	step := plan.Step{
		ID:             "s1",
		Objective:      "o",
		WritableGlobs:  []string{"src/**"},
		ProtectedGlobs: []string{"src/*_test.go"},
		VerifyCmd:      []string{"go", "test"},
		OracleTests:    []plan.OracleTest{{Path: "src/oracle_test.go", Content: "package src\n"}},
	}
	pe, err := plan.NewPolicyEngine(step)
	if err != nil {
		t.Fatal(err)
	}
	ah, _ := plan.ComputeAssignmentHash(step)
	v, err := verifier.New(verifier.Config{
		WorktreeRoot: root, Policy: pe, Step: step, AssignmentHash: ah, CheckpointSHA: sha,
		Sandbox: &fakeSandbox{fn: func(_ context.Context, _ sandbox.ExecRequest) (sandbox.ExecResult, error) {
			return sandbox.ExecResult{ExitCode: 0}, nil
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	router := &ToolRouter{WorktreeRoot: root, Policy: pe, Verifier: v}

	// Atomic multi-edit rejects if ANY patch misses (file untouched).
	out := router.DispatchTool(context.Background(), inference.ToolCall{
		ID: "bad", Type: "function", Function: inference.ToolCallFunction{
			Name:      "edit",
			Arguments: `{"path":"src/app.go","mode":"replace","edits":[{"old_text":"\"old\"","new_text":"\"new\""},{"old_text":"return \"olds\"","new_text":"x"}],"content":null}`,
		},
	})
	if out.EditOK || !strings.Contains(out.Content, "closest match") {
		t.Fatalf("expected atomic failure with similarity hint, got %+v", out)
	}
	rawAfterFail, _ := os.ReadFile(filepath.Join(dir, "src/app.go"))
	if !strings.Contains(string(rawAfterFail), `"old"`) {
		t.Fatal("file was mutated despite failing second edit")
	}

	// Valid edit preserves CRLF.
	out = router.DispatchTool(context.Background(), inference.ToolCall{
		ID: "good", Type: "function", Function: inference.ToolCallFunction{
			Name:      "edit",
			Arguments: `{"path":"src/app.go","mode":"replace","edits":[{"old_text":"return \"old\"","new_text":"return \"new\""}],"content":null}`,
		},
	})
	if !out.EditOK || !strings.Contains(out.Content, "eol=CRLF") {
		t.Fatalf("expected CRLF edit success, got %+v", out)
	}
	rawAfterOK, _ := os.ReadFile(filepath.Join(dir, "src/app.go"))
	if !strings.Contains(string(rawAfterOK), "\r\n\treturn \"new\"\r\n") {
		t.Fatalf("CRLF was not preserved: %q", string(rawAfterOK))
	}

	// Verify protection probe rejects symlink escape, protected test file, and oracle file edits.
	for _, tc := range []struct {
		id, path, want string
	}{
		{"esc", "src/escape.go", "symlink encountered"},
		{"prot", "src/app_test.go", "write rejected"},
		{"orac", "src/oracle_test.go", "write rejected"},
	} {
		args, _ := json.Marshal(map[string]any{
			"path":    tc.path,
			"mode":    "replace",
			"edits":   []map[string]string{{"old_text": "package src", "new_text": "package evil"}},
			"content": nil,
		})
		if pout := router.DispatchTool(context.Background(), inference.ToolCall{
			ID: tc.id, Type: "function", Function: inference.ToolCallFunction{Name: "edit", Arguments: string(args)},
		}); pout.EditOK || !strings.Contains(pout.Content, tc.want) {
			t.Fatalf("expected %s edit rejection (%q), got %+v", tc.path, tc.want, pout)
		}
	}

	// Search via ripgrep JSON works cleanly.
	sout := router.DispatchTool(context.Background(), inference.ToolCall{
		ID: "srch", Type: "function", Function: inference.ToolCallFunction{
			Name:      "search",
			Arguments: `{"query":"return \"new\"","glob":"src/*.go","fixed_strings":true,"case_sensitive":true,"files_only":false,"max_results":10}`,
		},
	})
	if !sout.OK || !strings.Contains(sout.Content, "src/app.go:3:") {
		t.Fatalf("unexpected search output: %+v", sout)
	}
}

func TestMaskOldObservations(t *testing.T) {
	big := strings.Repeat("x", 4000)
	bigReadHeader := "src/auto.go | lines 1-42/99 | eol=LF | eof_newline=true\n" + big
	bigVerify := "outcome=failed exit_code=1 error_hash=deadbeef1234\n" + big
	msgs := []inference.Message{
		{Role: "system", Content: SystemPrompt},
		{Role: "user", Content: "brief"},
		{Role: "assistant", ToolCalls: []inference.ToolCall{
			{ID: "1", Type: "function", Function: inference.ToolCallFunction{Name: "read", Arguments: `{"path":"src/app.go","start_line":10,"end_line":50}`}},
			{ID: "2", Type: "function", Function: inference.ToolCallFunction{Name: "read", Arguments: `{"path":"src/auto.go","start_line":null,"end_line":null}`}},
			{ID: "3", Type: "function", Function: inference.ToolCallFunction{Name: "search", Arguments: `{"query":"FindMe","glob":null,"fixed_strings":true,"case_sensitive":true,"files_only":false,"max_results":10}`}},
			{ID: "4", Type: "function", Function: inference.ToolCallFunction{Name: "diff", Arguments: `{"path":"src/app.go","staged":false}`}},
			{ID: "5", Type: "function", Function: inference.ToolCallFunction{Name: "edit", Arguments: `{"path":"src/app.go","mode":"replace","edits":[],"content":null}`}},
			{ID: "6", Type: "function", Function: inference.ToolCallFunction{Name: "verify", Arguments: `{"command_id":null,"timeout_sec":null}`}},
			{ID: "7", Type: "function", Function: inference.ToolCallFunction{Name: "blocked", Arguments: `{}`}},
		}},
		{Role: "tool", ToolCallID: "1", Name: "read", Content: big},
		{Role: "tool", ToolCallID: "2", Name: "read", Content: bigReadHeader},
		{Role: "tool", ToolCallID: "3", Name: "search", Content: big},
		{Role: "tool", ToolCallID: "4", Name: "diff", Content: big},
		{Role: "tool", ToolCallID: "5", Name: "edit", Content: big},
		{Role: "tool", ToolCallID: "6", Name: "verify", Content: bigVerify},
		{Role: "tool", ToolCallID: "7", Name: "blocked", Content: big},
		{Role: "tool", ToolCallID: "8", Name: "search", Content: "recent1"},
		{Role: "tool", ToolCallID: "9", Name: "diff", Content: "recent2"},
		{Role: "tool", ToolCallID: "10", Name: "verify", Content: "recent3"},
	}
	masked, n := MaskOldObservations(msgs, ToolDefs(), 500, 3)
	if n != 6 {
		t.Fatalf("expected 6 masked messages, got %d", n)
	}
	wantPrefixes := map[int]string{
		3: "[masked read src/app.go:10-50 (",
		4: "[masked read src/auto.go:1-42 (",
		5: `[masked search "FindMe" (`,
		6: "[masked diff src/app.go (",
		7: "[masked edit src/app.go (",
		8: "[masked verify outcome=failed exit_code=1 error_hash=deadbeef1234 (",
	}
	for idx, prefix := range wantPrefixes {
		if !strings.HasPrefix(masked[idx].Content, prefix) || !strings.HasSuffix(masked[idx].Content, "B) — re-read if needed]") {
			t.Fatalf("msg[%d] got %q, want prefix %q", idx, masked[idx].Content, prefix)
		}
		if masked[idx].ToolCallID != msgs[idx].ToolCallID {
			t.Fatalf("msg[%d] tool_call_id changed: %q -> %q", idx, msgs[idx].ToolCallID, masked[idx].ToolCallID)
		}
	}
	if masked[9].Content != big {
		t.Fatal("blocked tool output must never be masked")
	}
	if masked[10].Content != "recent1" || masked[12].Content != "recent3" {
		t.Fatal("recent 3 tool messages must stay verbatim")
	}
	if _, n2 := MaskOldObservations(masked, ToolDefs(), 500, 3); n2 != 0 {
		t.Fatalf("expected no double-masking, got %d", n2)
	}
}

func TestLoop_SameTurnVerifyGuardEffortEscalationAndRalphReset(t *testing.T) {
	_, sha, root := setupWorkerRepo(t, map[string]string{"src.go": "package p\nvar X = 1\n"})
	step := plan.Step{ID: "s1", Objective: "set X=3", WritableGlobs: []string{"src.go"}, VerifyCmd: []string{"go", "test"}}
	pe, _ := plan.NewPolicyEngine(step)
	ah, _ := plan.ComputeAssignmentHash(step)

	verifyCalls := 0
	v, _ := verifier.New(verifier.Config{
		WorktreeRoot: root, Policy: pe, Step: step, AssignmentHash: ah, CheckpointSHA: sha,
		Sandbox: &fakeSandbox{fn: func(_ context.Context, _ sandbox.ExecRequest) (sandbox.ExecResult, error) {
			verifyCalls++
			if verifyCalls <= 2 {
				return sandbox.ExecResult{ExitCode: 1, Stderr: "assert X == 3 failed"}, nil
			}
			return sandbox.ExecResult{ExitCode: 0}, nil
		}},
	})
	router := &ToolRouter{WorktreeRoot: root, Policy: pe, Verifier: v}

	client := &scriptedClient{
		responses: []*inference.ChatResponse{
			// Attempt 1 (high): bad edit + verify in same turn -> verify short-circuited!
			{ToolCalls: []inference.ToolCall{
				{ID: "e0", Type: "function", Function: inference.ToolCallFunction{Name: "edit", Arguments: `{"path":"src.go","mode":"replace","edits":[{"old_text":"NOPE","new_text":"x"}],"content":null}`}},
				{ID: "v0", Type: "function", Function: inference.ToolCallFunction{Name: "verify", Arguments: `{"command_id":null,"timeout_sec":null}`}},
			}},
			// Still Attempt 1 (high): edit X=2, verify fails (#1)
			{ToolCalls: []inference.ToolCall{
				{ID: "e1", Type: "function", Function: inference.ToolCallFunction{Name: "edit", Arguments: `{"path":"src.go","mode":"replace","edits":[{"old_text":"var X = 1","new_text":"var X = 2"}],"content":null}`}},
				{ID: "v1", Type: "function", Function: inference.ToolCallFunction{Name: "verify", Arguments: `{"command_id":null,"timeout_sec":null}`}},
			}},
			// Attempt 2 (xhigh): edit X=4, verify fails with SAME error_hash (#2 -> triggers Ralph reset!)
			{ToolCalls: []inference.ToolCall{
				{ID: "e2", Type: "function", Function: inference.ToolCallFunction{Name: "edit", Arguments: `{"path":"src.go","mode":"replace","edits":[{"old_text":"var X = 2","new_text":"var X = 4"}],"content":null}`}},
				{ID: "v2", Type: "function", Function: inference.ToolCallFunction{Name: "verify", Arguments: `{"command_id":null,"timeout_sec":null}`}},
			}},
			// Attempt 3 (xhigh + Fresh-Context Reset brief): edit X=3, verify passes!
			{ToolCalls: []inference.ToolCall{
				{ID: "e3", Type: "function", Function: inference.ToolCallFunction{Name: "edit", Arguments: `{"path":"src.go","mode":"replace","edits":[{"old_text":"var X = 4","new_text":"var X = 3"}],"content":null}`}},
				{ID: "v3", Type: "function", Function: inference.ToolCallFunction{Name: "verify", Arguments: `{"command_id":null,"timeout_sec":null}`}},
			}},
		},
	}

	loop, err := NewLoop(Config{
		Client:           client,
		Router:           router,
		Step:             step,
		MaxFailedAttempt: 3,
		Attempt1Effort:   inference.EffortHigh,
		RetryEffort:      inference.EffortXHigh,
		PreserveThinking: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	res := loop.RunStep(context.Background())
	if res.Outcome != verifier.OutcomePassed {
		t.Fatalf("expected passed after Ralph reset, got %+v", res)
	}
	if len(client.calls) != 4 {
		t.Fatalf("expected 4 inference calls, got %d", len(client.calls))
	}
	if client.calls[0].ReasoningEffort != inference.EffortHigh {
		t.Fatalf("attempt 1 effort = %s, want high", client.calls[0].ReasoningEffort)
	}
	if client.calls[2].ReasoningEffort != inference.EffortHigh {
		t.Fatalf("attempt 2 warm repair effort = %s, want pinned high", client.calls[2].ReasoningEffort)
	}
	if client.calls[3].ReasoningEffort != inference.EffortXHigh {
		t.Fatalf("attempt 3 Ralph reset effort = %s, want xhigh", client.calls[3].ReasoningEffort)
	}
	if len(res.Attempts) != 3 || res.Attempts[0].Effort != inference.EffortHigh || res.Attempts[1].Effort != inference.EffortHigh || res.Attempts[2].Effort != inference.EffortXHigh {
		t.Fatalf("unexpected recorded attempt efforts: %+v", res.Attempts)
	}
	// Verify same-turn verify guard inserted synthetic skipped result.
	secondTurnMsgs := client.calls[1].Messages
	lastMsg := secondTurnMsgs[len(secondTurnMsgs)-1]
	if lastMsg.ToolCallID != "v0" || !strings.Contains(lastMsg.Content, "skipped:") {
		t.Fatalf("expected same-turn verify guard message, got %+v", lastMsg)
	}
	// Verify attempt 2 stayed warm (pinned effort without wiping history),
	// and attempt 3 received Fresh-Context Reset brief at xhigh after error_hash repeated twice!
	if len(client.calls[2].Messages) <= 2 {
		t.Fatalf("expected warm KV-cached history on first verify failure, got len=%d", len(client.calls[2].Messages))
	}
	resetCallMsgs := client.calls[3].Messages
	if len(resetCallMsgs) != 2 || !strings.Contains(resetCallMsgs[1].Content, "Fresh-Context Reset") {
		t.Fatalf("expected Ralph reset brief with fresh 2-message history, got len=%d content=%q", len(resetCallMsgs), resetCallMsgs[1].Content)
	}
}

func TestToolRouter_SecurityHardeningAndMixedEOL(t *testing.T) {
	dir, sha, root := setupWorkerRepo(t, map[string]string{
		"src/mixed.txt":  "line1\r\nline2\nline3\r\n",
		"src/secret.pem": "SECRET_MARKER\n",
	})
	step := plan.Step{
		ID:            "s1",
		Objective:     "o",
		WritableGlobs: []string{"src/**"},
		VerifyCmd:     []string{"go", "test"},
		RegressionCmd: []string{"go", "vet"},
	}
	pe, _ := plan.NewPolicyEngine(step)
	ah, _ := plan.ComputeAssignmentHash(step)
	v, _ := verifier.New(verifier.Config{
		WorktreeRoot: root, Policy: pe, Step: step, AssignmentHash: ah, CheckpointSHA: sha,
		Sandbox: &fakeSandbox{fn: func(_ context.Context, _ sandbox.ExecRequest) (sandbox.ExecResult, error) {
			return sandbox.ExecResult{ExitCode: 0}, nil
		}},
	})
	router := &ToolRouter{WorktreeRoot: root, Policy: pe, Verifier: v}

	// .git/config blocked in read and diff.
	if out := router.DispatchTool(context.Background(), inference.ToolCall{
		ID: "r1", Type: "function", Function: inference.ToolCallFunction{Name: "read", Arguments: `{"path":".git/config","start_line":null,"end_line":null}`},
	}); out.OK {
		t.Fatalf("expected .git/config read to be rejected, got %+v", out)
	}
	if out := router.DispatchTool(context.Background(), inference.ToolCall{
		ID: "d1", Type: "function", Function: inference.ToolCallFunction{Name: "diff", Arguments: `{"path":".git/config","staged":false}`},
	}); out.OK {
		t.Fatalf("expected .git/config diff to be rejected, got %+v", out)
	}

	// Caller glob "*.pem" must NOT override mandatory !*.pem exclusion in search.
	sout := router.DispatchTool(context.Background(), inference.ToolCall{
		ID: "s1", Type: "function", Function: inference.ToolCallFunction{Name: "search", Arguments: `{"query":"SECRET_MARKER","glob":"*.pem","fixed_strings":true,"case_sensitive":true,"files_only":false,"max_results":10}`},
	})
	if strings.Contains(sout.Content, "SECRET_MARKER") {
		t.Fatalf("search glob bypassed .pem exclusion: %+v", sout)
	}
	if rout := router.DispatchTool(context.Background(), inference.ToolCall{
		ID: "r_pem", Type: "function", Function: inference.ToolCallFunction{Name: "read", Arguments: `{"path":"src/secret.pem","start_line":null,"end_line":null}`},
	}); rout.OK {
		t.Fatalf("expected read of .pem secret file to be rejected, got %+v", rout)
	}
	if dout := router.DispatchTool(context.Background(), inference.ToolCall{
		ID: "d_pem", Type: "function", Function: inference.ToolCallFunction{Name: "diff", Arguments: `{"path":"src/secret.pem","staged":false}`},
	}); dout.OK {
		t.Fatalf("expected diff of .pem secret file to be rejected, got %+v", dout)
	}
	if err := os.WriteFile(filepath.Join(dir, "src/secret.pem"), []byte("LEAKED_PEM_BODY\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if dout := router.DispatchTool(context.Background(), inference.ToolCall{
		ID: "d_all", Type: "function", Function: inference.ToolCallFunction{Name: "diff", Arguments: `{"path":null,"staged":false}`},
	}); strings.Contains(dout.Content, "LEAKED_PEM_BODY") || strings.Contains(dout.Content, "secret.pem") {
		t.Fatalf("diff(path=null) leaked secret file: %+v", dout)
	}

	// MIXED-EOL file keeps untouched CRLF and LF lines intact.
	eout := router.DispatchTool(context.Background(), inference.ToolCall{
		ID: "e1", Type: "function", Function: inference.ToolCallFunction{Name: "edit", Arguments: `{"path":"src/mixed.txt","mode":"replace","edits":[{"old_text":"line2","new_text":"LINE2"}],"content":null}`},
	})
	if !eout.EditOK {
		t.Fatalf("expected MIXED-EOL edit ok, got %+v", eout)
	}
	got, _ := os.ReadFile(filepath.Join(dir, "src/mixed.txt"))
	if string(got) != "line1\r\nLINE2\nline3\r\n" {
		t.Fatalf("MIXED-EOL endings corrupted: %q", string(got))
	}

	// verify_only must not complete a step that has regression_cmd configured.
	client := &scriptedClient{
		responses: []*inference.ChatResponse{
			{ToolCalls: []inference.ToolCall{
				{ID: "v_only", Type: "function", Function: inference.ToolCallFunction{Name: "verify", Arguments: `{"command_id":"verify_only","timeout_sec":null}`}},
			}},
			{ToolCalls: []inference.ToolCall{
				{ID: "v_full", Type: "function", Function: inference.ToolCallFunction{Name: "verify", Arguments: `{"command_id":null,"timeout_sec":null}`}},
			}},
		},
	}
	loop, err := NewLoop(Config{Client: client, Router: router, Step: step, MaxFailedAttempt: 2})
	if err != nil {
		t.Fatal(err)
	}
	res := loop.RunStep(context.Background())
	if res.Outcome != verifier.OutcomePassed || len(client.calls) != 2 || res.LastGate == nil || !res.LastGate.RegressionRan {
		t.Fatalf("expected verify_only to be rejected until full verify ran: outcome=%s calls=%d gate=%+v", res.Outcome, len(client.calls), res.LastGate)
	}
}

func TestLoop_SameTurnVerifyThenEditInvalidatesPass(t *testing.T) {
	_, sha, root := setupWorkerRepo(t, map[string]string{"src.go": "package p\nvar X = 1\n"})
	step := plan.Step{ID: "s1", Objective: "o", WritableGlobs: []string{"src.go"}, VerifyCmd: []string{"go", "test"}}
	pe, _ := plan.NewPolicyEngine(step)
	ah, _ := plan.ComputeAssignmentHash(step)
	v, _ := verifier.New(verifier.Config{
		WorktreeRoot: root, Policy: pe, Step: step, AssignmentHash: ah, CheckpointSHA: sha,
		Sandbox: &fakeSandbox{fn: func(_ context.Context, _ sandbox.ExecRequest) (sandbox.ExecResult, error) {
			return sandbox.ExecResult{ExitCode: 0}, nil
		}},
	})
	router := &ToolRouter{WorktreeRoot: root, Policy: pe, Verifier: v}
	// First make a change so first verify returns OutcomePassed.
	_ = os.WriteFile(filepath.Join(root.Dir(), "src.go"), []byte("package p\nvar X = 2\n"), 0o644)

	client := &scriptedClient{
		responses: []*inference.ChatResponse{
			// Turn 1: [verify (passes), edit X=3] -> must NOT finish on turn 1!
			{ToolCalls: []inference.ToolCall{
				{ID: "v1", Type: "function", Function: inference.ToolCallFunction{Name: "verify", Arguments: `{"command_id":null,"timeout_sec":null}`}},
				{ID: "e1", Type: "function", Function: inference.ToolCallFunction{Name: "edit", Arguments: `{"path":"src.go","mode":"replace","edits":[{"old_text":"var X = 2","new_text":"var X = 3"}],"content":null}`}},
			}},
			// Turn 2: verify again -> now completes!
			{ToolCalls: []inference.ToolCall{
				{ID: "v2", Type: "function", Function: inference.ToolCallFunction{Name: "verify", Arguments: `{"command_id":null,"timeout_sec":null}`}},
			}},
		},
	}
	loop, _ := NewLoop(Config{Client: client, Router: router, Step: step, MaxFailedAttempt: 2})
	res := loop.RunStep(context.Background())
	if res.Outcome != verifier.OutcomePassed || len(client.calls) != 2 {
		t.Fatalf("expected 2 turns after [verify, edit], got outcome=%s calls=%d", res.Outcome, len(client.calls))
	}
}

func TestTruncateUTF8PrefixAndRalphBrief(t *testing.T) {
	input := strings.Repeat("é", 80) // 160 bytes
	for limit := 8; limit <= 40; limit++ {
		prefix := verifier.TruncateUTF8Prefix(input, limit, "...")
		if len(prefix) > limit || !utf8.ValidString(prefix) || !strings.HasSuffix(prefix, "...") {
			t.Fatalf("prefix limit=%d len=%d valid=%v value=%q", limit, len(prefix), utf8.ValidString(prefix), prefix)
		}
	}
	brief := BuildRalphResetBrief(
		plan.Step{ID: "s1", Objective: "o", VerifyCmd: []string{"go", "test"}},
		nil, nil, "src.go | 1 +\n", "diff --git a/src.go b/src.go\n+ok\n", "abcdef0123456789", input, nil,
	)
	if !utf8.ValidString(brief) || !strings.Contains(brief, "Deduplicated Error Tail") || !strings.Contains(brief, "Current Diff (<= 8 KB)") {
		t.Fatalf("invalid Ralph brief: %q", brief)
	}
}

func TestToolRouter_EditRejectsOverlappingAndReplaceContent(t *testing.T) {
	dir, sha, root := setupWorkerRepo(t, map[string]string{"src.txt": "aaa\n"})
	step := plan.Step{ID: "s1", Objective: "o", WritableGlobs: []string{"*.txt"}, VerifyCmd: []string{"true"}}
	pe, _ := plan.NewPolicyEngine(step)
	ah, _ := plan.ComputeAssignmentHash(step)
	v, _ := verifier.New(verifier.Config{
		WorktreeRoot: root, Policy: pe, Step: step, AssignmentHash: ah, CheckpointSHA: sha,
		Sandbox: &fakeSandbox{fn: func(context.Context, sandbox.ExecRequest) (sandbox.ExecResult, error) {
			return sandbox.ExecResult{ExitCode: 0}, nil
		}},
	})
	router := &ToolRouter{WorktreeRoot: root, Policy: pe, Verifier: v}

	// "aa" overlaps twice in "aaa" and must not be treated as a unique match.
	out := router.DispatchTool(context.Background(), inference.ToolCall{
		ID: "overlap", Type: "function", Function: inference.ToolCallFunction{
			Name:      "edit",
			Arguments: `{"path":"src.txt","mode":"replace","edits":[{"old_text":"aa","new_text":"bb"}],"content":null}`,
		},
	})
	if out.EditOK || !strings.Contains(out.Content, "matched 2 times") {
		t.Fatalf("expected overlapping duplicate rejection, got %+v", out)
	}
	// Non-null content is invalid for mode=replace.
	out = router.DispatchTool(context.Background(), inference.ToolCall{
		ID: "repl-content", Type: "function", Function: inference.ToolCallFunction{
			Name:      "edit",
			Arguments: `{"path":"src.txt","mode":"replace","edits":[{"old_text":"aaa","new_text":"bbb"}],"content":"bbb\n"}`,
		},
	})
	if out.EditOK || !strings.Contains(out.Content, "requires null or empty content") {
		t.Fatalf("expected replace content rejection, got %+v", out)
	}
	if got, _ := os.ReadFile(filepath.Join(dir, "src.txt")); string(got) != "aaa\n" {
		t.Fatalf("file mutated: %q", got)
	}
}

type failingClient struct {
	err error
}

func (c failingClient) StreamChat(context.Context, inference.ChatRequest) (*inference.ChatResponse, error) {
	return nil, c.err
}

func TestLoopClientInfraErrorPauseReason(t *testing.T) {
	_, sha, root := setupWorkerRepo(t, map[string]string{"src.go": "package p\n"})
	step := plan.Step{ID: "s1", Objective: "o", WritableGlobs: []string{"src.go"}, VerifyCmd: []string{"true"}}
	pe, _ := plan.NewPolicyEngine(step)
	ah, _ := plan.ComputeAssignmentHash(step)
	v, _ := verifier.New(verifier.Config{
		WorktreeRoot: root, Policy: pe, Step: step, AssignmentHash: ah, CheckpointSHA: sha,
		Sandbox: &fakeSandbox{fn: func(context.Context, sandbox.ExecRequest) (sandbox.ExecResult, error) {
			return sandbox.ExecResult{ExitCode: 0}, nil
		}},
	})
	loop, err := NewLoop(Config{
		Client: failingClient{err: errors.New("endpoint unavailable")},
		Router: &ToolRouter{WorktreeRoot: root, Policy: pe, Verifier: v},
		Step:   step,
	})
	if err != nil {
		t.Fatal(err)
	}
	res := loop.RunStep(context.Background())
	if res.Outcome != verifier.OutcomeInfraError || res.PauseReason != verifier.PauseInfraUnavailable {
		t.Fatalf("expected infra_unavailable, got outcome=%s pause=%q", res.Outcome, res.PauseReason)
	}
}

func TestToolRouter_SearchLimitCancelAndCanceledContext(t *testing.T) {
	_, sha, root := setupWorkerRepo(t, map[string]string{
		"only.txt": "only one match\n",
		"many.txt": "needle one\nneedle two\nneedle three\n",
	})
	step := plan.Step{ID: "s1", Objective: "o", WritableGlobs: []string{"*.txt"}, VerifyCmd: []string{"true"}}
	pe, _ := plan.NewPolicyEngine(step)
	ah, _ := plan.ComputeAssignmentHash(step)
	v, _ := verifier.New(verifier.Config{
		WorktreeRoot: root, Policy: pe, Step: step, AssignmentHash: ah, CheckpointSHA: sha,
		Sandbox: &fakeSandbox{fn: func(context.Context, sandbox.ExecRequest) (sandbox.ExecResult, error) {
			return sandbox.ExecResult{ExitCode: 0}, nil
		}},
	})
	router := &ToolRouter{WorktreeRoot: root, Policy: pe, Verifier: v}

	out := router.DispatchTool(context.Background(), inference.ToolCall{
		ID: "s1", Type: "function", Function: inference.ToolCallFunction{
			Name:      "search",
			Arguments: `{"query":"needle","glob":"*.txt","fixed_strings":true,"case_sensitive":true,"files_only":false,"max_results":1}`,
		},
	})
	if !out.OK || !strings.Contains(out.Content, "many.txt:1:") || !strings.Contains(out.Content, "[capped at 1 matches (use offset=1 for more)]") {
		t.Fatalf("expected capped search output, got %+v", out)
	}
	if strings.Contains(out.Content, "needle two") || strings.Contains(out.Content, "needle three") {
		t.Fatalf("search returned more than max_results: %q", out.Content)
	}

	out = router.DispatchTool(context.Background(), inference.ToolCall{
		ID: "s2", Type: "function", Function: inference.ToolCallFunction{
			Name:      "search",
			Arguments: `{"query":"only","glob":"only.txt","fixed_strings":true,"case_sensitive":true,"files_only":false,"max_results":1}`,
		},
	})
	if !out.OK || !strings.Contains(out.Content, "only.txt:1:") || strings.Contains(out.Content, "[capped") {
		t.Fatalf("exact limit should not claim truncation: %+v", out)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	out = router.DispatchTool(ctx, inference.ToolCall{
		ID: "s3", Type: "function", Function: inference.ToolCallFunction{
			Name:      "search",
			Arguments: `{"query":"needle","glob":"*.txt","fixed_strings":true,"case_sensitive":true,"files_only":false,"max_results":10}`,
		},
	})
	if out.OK || !strings.Contains(out.Content, "search canceled") {
		t.Fatalf("expected canceled search error, got %+v", out)
	}
}

func TestToolRouter_EditUXEnhancements(t *testing.T) {
	// verify schema lists valid command_id values.
	for _, d := range ToolDefs() {
		if d.Function.Name == "verify" {
			for _, tok := range []string{"command_id", `"verify"`, `"verify_only"`, `"regression"`, "null"} {
				if !strings.Contains(d.Function.Description, tok) {
					t.Fatalf("verify description missing %s: %q", tok, d.Function.Description)
				}
			}
		}
	}

	dir, sha, root := setupWorkerRepo(t, map[string]string{
		"src/app.go": strings.Join([]string{
			"package src",
			"func Run() int {",
			"    a := 1",
			"    b := 2",
			"    return a + b",
			"}",
			"",
		}, "\n"),
		"src/indent.py": strings.Join([]string{
			"def f():",
			"    if True:",
			"        return 1",
			"    return 0",
			"",
		}, "\n"),
		"src/uniform.go": strings.Join([]string{
			"package src",
			"func Uniform() int {",
			"    x := 1",
			"    y := 2",
			"    return x + y",
			"}",
			"",
		}, "\n"),
		"src/many.txt": "1\n2\n3\n4\n5\n6\n7\n8\n9\n",
		"src/big.txt":  strings.Repeat("é", 1200) + "\nend\n",
	})
	step := plan.Step{ID: "s1", Objective: "o", WritableGlobs: []string{"src/**"}, VerifyCmd: []string{"true"}}
	pe, _ := plan.NewPolicyEngine(step)
	ah, _ := plan.ComputeAssignmentHash(step)
	v, _ := verifier.New(verifier.Config{
		WorktreeRoot: root, Policy: pe, Step: step, AssignmentHash: ah, CheckpointSHA: sha,
		Sandbox: &fakeSandbox{fn: func(context.Context, sandbox.ExecRequest) (sandbox.ExecResult, error) {
			return sandbox.ExecResult{ExitCode: 0}, nil
		}},
	})
	router := &ToolRouter{WorktreeRoot: root, Policy: pe, Verifier: v}

	// mode=replace accepts empty string content as omitted.
	out := router.DispatchTool(context.Background(), inference.ToolCall{
		ID: "empty-content", Type: "function", Function: inference.ToolCallFunction{
			Name:      "edit",
			Arguments: `{"path":"src/app.go","mode":"replace","edits":[{"old_text":"    a := 1","new_text":"    a := 10"}],"content":""}`,
		},
	})
	if !out.EditOK {
		t.Fatalf("expected content=\"\" replace to succeed, got %+v", out)
	}
	// Post-edit ±2-line verification receipt shows surrounding context.
	if !strings.Contains(out.Content, "--- lines 1-5 ---") || !strings.Contains(out.Content, "   3|     a := 10") {
		t.Fatalf("expected ±2-line verification receipt, got:\n%s", out.Content)
	}
	if len(out.Content) > maxEditReceiptBytes || !utf8.ValidString(out.Content) {
		t.Fatalf("receipt exceeded limit or invalid UTF-8: len=%d", len(out.Content))
	}

	// Auto-strip line-number prefixes from old_text and new_text.
	out = router.DispatchTool(context.Background(), inference.ToolCall{
		ID: "strip-prefix", Type: "function", Function: inference.ToolCallFunction{
			Name:      "edit",
			Arguments: `{"path":"src/app.go","mode":"replace","edits":[{"old_text":"   4|     b := 2\n   5|     return a + b","new_text":"   4|     b := 20\n   5|     return a + b"}],"content":null}`,
		},
	})
	if !out.EditOK || !strings.Contains(out.Content, "[auto-stripped read line prefixes]") {
		t.Fatalf("expected auto-stripped prefix success, got %+v", out)
	}
	gotGo, _ := os.ReadFile(filepath.Join(dir, "src/app.go"))
	if !strings.Contains(string(gotGo), "    b := 20\n    return a + b") {
		t.Fatalf("prefix stripping corrupted file:\n%s", string(gotGo))
	}

	// Non-uniform indentation mismatch on Python refuses mutation and prints exact block.
	out = router.DispatchTool(context.Background(), inference.ToolCall{
		ID: "bad-indent", Type: "function", Function: inference.ToolCallFunction{
			Name:      "edit",
			Arguments: `{"path":"src/indent.py","mode":"replace","edits":[{"old_text":"  if True:\n    return 1","new_text":"  if False:\n    return 2"}],"content":null}`,
		},
	})
	if out.EditOK {
		t.Fatalf("expected non-uniform indentation failure, got %+v", out)
	}
	if !strings.Contains(out.Content, "indentation mismatch — copy exact leading whitespace shown below") || !strings.Contains(out.Content, "   2|     if True:") {
		t.Fatalf("unexpected indentation diagnostic:\n%s", out.Content)
	}
	gotPy, _ := os.ReadFile(filepath.Join(dir, "src/indent.py"))
	if !strings.Contains(string(gotPy), "        return 1") {
		t.Fatalf("python file was mutated on non-uniform indentation mismatch:\n%s", string(gotPy))
	}

	// Uniform indentation delta applies cleanly and notes [normalized indentation].
	out = router.DispatchTool(context.Background(), inference.ToolCall{
		ID: "uniform-indent", Type: "function", Function: inference.ToolCallFunction{
			Name:      "edit",
			Arguments: `{"path":"src/uniform.go","mode":"replace","edits":[{"old_text":"  x := 1\n  y := 2","new_text":"  x := 10\n  y := 20"}],"content":null}`,
		},
	})
	if !out.EditOK || !strings.Contains(out.Content, "[normalized indentation]") {
		t.Fatalf("expected uniform indentation success, got %+v", out)
	}
	gotUniform, _ := os.ReadFile(filepath.Join(dir, "src/uniform.go"))
	if !strings.Contains(string(gotUniform), "    x := 10\n    y := 20") {
		t.Fatalf("uniform indentation delta corrupted file:\n%s", string(gotUniform))
	}

	// >8 edits omit ±2-line snippet.
	out = router.DispatchTool(context.Background(), inference.ToolCall{
		ID: "many-edits", Type: "function", Function: inference.ToolCallFunction{
			Name:      "edit",
			Arguments: `{"path":"src/many.txt","mode":"replace","edits":[{"old_text":"1","new_text":"a"},{"old_text":"2","new_text":"b"},{"old_text":"3","new_text":"c"},{"old_text":"4","new_text":"d"},{"old_text":"5","new_text":"e"},{"old_text":"6","new_text":"f"},{"old_text":"7","new_text":"g"},{"old_text":"8","new_text":"h"},{"old_text":"9","new_text":"i"}],"content":null}`,
		},
	})
	if !out.EditOK || strings.Contains(out.Content, "--- lines ") {
		t.Fatalf("expected >8 edits to omit receipt snippet, got:\n%s", out.Content)
	}

	// Receipt capped UTF-8-safely at <= maxEditReceiptBytes.
	out = router.DispatchTool(context.Background(), inference.ToolCall{
		ID: "big-receipt", Type: "function", Function: inference.ToolCallFunction{
			Name:      "edit",
			Arguments: `{"path":"src/big.txt","mode":"replace","edits":[{"old_text":"end","new_text":"END"}],"content":null}`,
		},
	})
	if !out.EditOK || len(out.Content) > maxEditReceiptBytes || !utf8.ValidString(out.Content) || !strings.HasSuffix(out.Content, "[receipt truncated]") {
		t.Fatalf("expected truncated UTF-8-safe receipt <= %dB, got len=%d valid=%v content=%q", maxEditReceiptBytes, len(out.Content), utf8.ValidString(out.Content), out.Content)
	}
}

func TestLoop_InitialErrorAttempt2DiffTruncatedCallsAndDupEdit(t *testing.T) {
	dir, sha, root := setupWorkerRepo(t, map[string]string{
		"src.go":     "package p\nvar X = 1\n",
		"secret.txt": "TOP_SECRET\n",
	})
	step := plan.Step{ID: "s1", Objective: "set X=2", WritableGlobs: []string{"src.go", "secret.txt"}, VerifyCmd: []string{"go", "test"}}
	pe, _ := plan.NewPolicyEngine(step)
	ah, _ := plan.ComputeAssignmentHash(step)
	v, _ := verifier.New(verifier.Config{
		WorktreeRoot: root, Policy: pe, Step: step, AssignmentHash: ah, CheckpointSHA: sha,
		Sandbox: &fakeSandbox{fn: func(_ context.Context, _ sandbox.ExecRequest) (sandbox.ExecResult, error) {
			return sandbox.ExecResult{ExitCode: 1, Stderr: "compiler_head_err\nFAIL expected X=2"}, nil
		}},
	})
	router := &ToolRouter{
		WorktreeRoot: root,
		Policy:       pe,
		Verifier:     v,
		ExcludePaths: map[string]bool{"secret.txt": true},
	}

	// Modify excluded file too so we verify Attempt 2 filters it from Current Diff.
	_ = os.WriteFile(filepath.Join(dir, "secret.txt"), []byte("LEAKED_SECRET\n"), 0o644)

	client := &scriptedClient{
		responses: []*inference.ChatResponse{
			// Attempt 1 Turn 1: truncated tool call with invalid JSON + sibling valid call.
			{
				FinishReason: "length",
				ToolCalls: []inference.ToolCall{
					{ID: "trunc1", Type: "function", Function: inference.ToolCallFunction{Name: "edit", Arguments: `{"path":"src.go","mode":"replace"`}},
					{ID: "trunc2", Type: "function", Function: inference.ToolCallFunction{Name: "read", Arguments: `{"path":"src.go","start_line":null,"end_line":null}`}},
				},
			},
			// Attempt 1 Turn 2: failed edit #1.
			{
				Content: "try bad patch",
				ToolCalls: []inference.ToolCall{
					{ID: "dup1", Type: "function", Function: inference.ToolCallFunction{Name: "edit", Arguments: `{"path":"src.go","mode":"replace","edits":[{"old_text":"NOPE","new_text":"x"}],"content":null}`}},
				},
			},
			// Attempt 1 Turn 3: identical failed edit #2 -> hint appended!
			{
				Content: "try bad patch again",
				ToolCalls: []inference.ToolCall{
					{ID: "dup2", Type: "function", Function: inference.ToolCallFunction{Name: "edit", Arguments: `{"path":"src.go","mode":"replace","edits":[{"old_text":"NOPE","new_text":"x"}],"content":null}`}},
				},
			},
			// Attempt 1 Turn 4: real edit + verify fails once -> Attempt 2 should NOT start blind!
			{
				Content: "try setting X=9",
				ToolCalls: []inference.ToolCall{
					{ID: "e1", Type: "function", Function: inference.ToolCallFunction{Name: "edit", Arguments: `{"path":"src.go","mode":"replace","edits":[{"old_text":"var X = 1","new_text":"var X = 9"}],"content":null}`}},
					{ID: "v1", Type: "function", Function: inference.ToolCallFunction{Name: "verify", Arguments: `{"command_id":null,"timeout_sec":null}`}},
				},
			},
			// Attempt 2 Turn 1: blocked to end cleanly.
			{
				ToolCalls: []inference.ToolCall{
					{ID: "b1", Type: "function", Function: inference.ToolCallFunction{Name: "blocked", Arguments: `{"reason":"other","evidence":"done test","attempted":["try setting X=9"]}`}},
				},
			},
		},
	}

	loop, err := NewLoop(Config{
		Client:           client,
		Router:           router,
		Step:             step,
		MaxFailedAttempt: 3,
		MaxIdleTurns:     5,
		InitialErrorTail: "pre_edit_red_failure",
	})
	if err != nil {
		t.Fatal(err)
	}
	res := loop.RunStep(context.Background())
	if res.Outcome != verifier.OutcomeBlocked {
		t.Fatalf("expected OutcomeBlocked, got %+v", res)
	}
	if len(client.calls) != 5 {
		t.Fatalf("expected 5 calls, got %d", len(client.calls))
	}

	// Attempt 1 received InitialErrorTail without premature Ralph reset.
	att1Brief := client.calls[0].Messages[1].Content
	if !strings.Contains(att1Brief, "## Failing Pre-Edit Output") || !strings.Contains(att1Brief, "pre_edit_red_failure") {
		t.Fatalf("Attempt 1 missing InitialErrorTail:\n%s", att1Brief)
	}
	if strings.Contains(att1Brief, "Fresh-Context Reset") {
		t.Fatalf("Attempt 1 triggered premature Ralph reset:\n%s", att1Brief)
	}

	// Truncated tool_calls turn inserted paired synthetic tool results + inline note (no user injection).
	afterTruncMsgs := client.calls[1].Messages
	var sawTrunc1, sawTrunc2, sawTruncNote bool
	for _, m := range afterTruncMsgs {
		if m.Role == "tool" && m.ToolCallID == "trunc1" {
			sawTrunc1 = true
		}
		if m.Role == "tool" && m.ToolCallID == "trunc2" {
			sawTrunc2 = true
			sawTruncNote = strings.Contains(m.Content, "smaller edit")
		}
	}
	if !sawTrunc1 || !sawTrunc2 || !sawTruncNote {
		t.Fatalf("missing paired truncated tool results or inline note: t1=%v t2=%v note=%v", sawTrunc1, sawTrunc2, sawTruncNote)
	}

	// Duplicate failed edit appended hint.
	afterDupMsgs := client.calls[3].Messages
	var sawDupHint bool
	for _, m := range afterDupMsgs {
		if m.Role == "tool" && m.ToolCallID == "dup2" && strings.Contains(m.Content, "already failed") {
			sawDupHint = true
		}
	}
	if !sawDupHint {
		t.Fatal("expected duplicate failed edit hint on dup2")
	}

	// Single verify failure keeps warm KV-cached transcript with effort pinned to high.
	att2Msgs := client.calls[4].Messages
	if client.calls[4].ReasoningEffort != inference.EffortHigh {
		t.Fatalf("Attempt 2 effort=%s, want pinned high", client.calls[4].ReasoningEffort)
	}
	if len(res.Attempts) != 2 || res.Attempts[0].Effort != inference.EffortHigh || res.Attempts[1].Effort != inference.EffortHigh {
		t.Fatalf("unexpected recorded attempt efforts: %+v", res.Attempts)
	}
	if len(att2Msgs) <= 2 {
		t.Fatalf("expected warm KV-cached history on single verify failure, got len=%d", len(att2Msgs))
	}
	lastAtt2 := att2Msgs[len(att2Msgs)-1]
	if lastAtt2.Role != "tool" || lastAtt2.ToolCallID != "v1" || !strings.Contains(lastAtt2.Content, "compiler_head_err") {
		t.Fatalf("expected verify error in warm transcript tool message, got %+v", lastAtt2)
	}
}

func TestLoop_ResumeSeedsInitialErrorTailAndInitialDiff(t *testing.T) {
	dir, sha, root := setupWorkerRepo(t, map[string]string{
		"src.go":     "package p\nvar X = 1\n",
		"secret.txt": "TOP_SECRET\n",
	})
	step := plan.Step{ID: "s1", Objective: "set X=2", WritableGlobs: []string{"src.go", "secret.txt"}, VerifyCmd: []string{"go", "test"}}
	pe, _ := plan.NewPolicyEngine(step)
	ah, _ := plan.ComputeAssignmentHash(step)
	v, _ := verifier.New(verifier.Config{
		WorktreeRoot: root, Policy: pe, Step: step, AssignmentHash: ah, CheckpointSHA: sha,
		Sandbox: &fakeSandbox{fn: func(_ context.Context, _ sandbox.ExecRequest) (sandbox.ExecResult, error) {
			return sandbox.ExecResult{ExitCode: 1, Stderr: "live_verify_err"}, nil
		}},
	})
	router := &ToolRouter{
		WorktreeRoot: root,
		Policy:       pe,
		Verifier:     v,
		ExcludePaths: map[string]bool{"secret.txt": true},
	}

	// Put live changes on disk so we can verify resumed turn 1 consumes InitialDiff
	// once and the subsequent retry reads the live DiffVsHead.
	_ = os.WriteFile(filepath.Join(dir, "src.go"), []byte("package p\nvar X = 77\n"), 0o644)
	_ = os.WriteFile(filepath.Join(dir, "secret.txt"), []byte("LEAKED_SECRET\n"), 0o644)

	client := &scriptedClient{
		responses: []*inference.ChatResponse{
			// Resumed Attempt 2: verify fails once -> Attempt 3 should read live diff.
			{
				Content: "retry live",
				ToolCalls: []inference.ToolCall{
					{ID: "v2", Type: "function", Function: inference.ToolCallFunction{Name: "verify", Arguments: `{"command_id":null,"timeout_sec":null}`}},
				},
			},
			// Attempt 3: block to finish cleanly.
			{
				ToolCalls: []inference.ToolCall{
					{ID: "b3", Type: "function", Function: inference.ToolCallFunction{Name: "blocked", Arguments: `{"reason":"other","evidence":"done","attempted":["retry live"]}`}},
				},
			},
		},
	}

	loop, err := NewLoop(Config{
		Client:             client,
		Router:             router,
		Step:               step,
		MaxFailedAttempt:   3,
		StartingAttemptNum: 1,
		InitialErrorTail:   "resume_err_tail",
		InitialDiff:        "diff --git a/src.go b/src.go\n+from_initial_diff\ndiff --git a/secret.txt b/secret.txt\n+SHOULD_FILTER\n",
	})
	if err != nil {
		t.Fatal(err)
	}
	res := loop.RunStep(context.Background())
	if res.Outcome != verifier.OutcomeBlocked {
		t.Fatalf("expected OutcomeBlocked, got %+v", res)
	}
	// Verify resumed call consumed InitialDiff once, kept warm on single verify failure,
	// and updated lastErrTail/diff on reset.
	if len(client.calls) != 2 {
		t.Fatalf("expected 2 inference calls, got %d", len(client.calls))
	}

	att2Brief := client.calls[0].Messages[1].Content
	if !strings.Contains(att2Brief, "## Fresh-Context Reset\n") || strings.Contains(att2Brief, "(Repeated Failure)") {
		t.Fatalf("unexpected resumed heading:\n%s", att2Brief)
	}
	if !strings.Contains(att2Brief, "resume_err_tail") {
		t.Fatalf("resumed brief missing InitialErrorTail:\n%s", att2Brief)
	}
	if !strings.Contains(att2Brief, "+from_initial_diff") || strings.Contains(att2Brief, "+var X = 77") {
		t.Fatalf("expected resumed brief to consume InitialDiff once:\n%s", att2Brief)
	}
	if strings.Contains(att2Brief, "SHOULD_FILTER") || strings.Contains(att2Brief, "LEAKED_SECRET") {
		t.Fatalf("resumed brief leaked excluded diff:\n%s", att2Brief)
	}

	// Single verify failure stays warm (error returned inline in tool message) with live_verify_err.
	att3Msgs := client.calls[1].Messages
	if len(att3Msgs) <= 2 || !strings.Contains(att3Msgs[len(att3Msgs)-1].Content, "live_verify_err") {
		t.Fatalf("expected warm continuation carrying live_verify_err, got %+v", att3Msgs)
	}

	// diffStat is clamped at 2048 bytes.
	longStat := strings.Repeat("a/file.go | 10 ++++++++++\n", 120)
	resetBrief := BuildRalphResetBrief(step, nil, nil, longStat, "", "", "", nil)
	if !strings.Contains(resetBrief, "... [diff stat truncated]") {
		t.Fatalf("expected diffStat truncation marker in reset brief:\n%s", resetBrief)
	}
}

func TestToolRouter_AuditFixRegressions(t *testing.T) {
	dir, sha, root := setupWorkerRepo(t, map[string]string{
		"src/pipe.txt": "foo = bar()\nalpha = 1\nbeta = 2\n",
		"src/tab.py":   "\tx = 1\n\ty = 2\n",
		"src/space.py": "    x = 1\n    y = 2\n",
		"src/raw.go":   "package src\nfunc f() string {\n    a := \"one\"\n    b := \"two\"\n    return a + b\n}\n",
	})
	step := plan.Step{ID: "s1", Objective: "o", WritableGlobs: []string{"src/**"}, VerifyCmd: []string{"true"}}
	pe, _ := plan.NewPolicyEngine(step)
	ah, _ := plan.ComputeAssignmentHash(step)
	v, _ := verifier.New(verifier.Config{
		WorktreeRoot: root, Policy: pe, Step: step, AssignmentHash: ah, CheckpointSHA: sha,
		Sandbox: &fakeSandbox{fn: func(context.Context, sandbox.ExecRequest) (sandbox.ExecResult, error) {
			return sandbox.ExecResult{ExitCode: 0}, nil
		}},
	})
	router := &ToolRouter{WorktreeRoot: root, Policy: pe, Verifier: v}

	// Single-line prefixed string must NOT be stripped to mutate an unrelated line.
	out := router.DispatchTool(context.Background(), inference.ToolCall{
		ID: "single-prefix", Type: "function", Function: inference.ToolCallFunction{
			Name:      "edit",
			Arguments: `{"path":"src/pipe.txt","mode":"replace","edits":[{"old_text":"  1| foo = bar()","new_text":"baz = 1"}],"content":null}`,
		},
	})
	if out.EditOK {
		t.Fatalf("expected single-line prefix edit to fail without stripping, got %+v", out)
	}
	if got, _ := os.ReadFile(filepath.Join(dir, "src/pipe.txt")); !strings.HasPrefix(string(got), "foo = bar()\n") {
		t.Fatalf("single-line prefix edit mutated file: %q", string(got))
	}

	// Stripped multi-line miss must not leak stripped text into nearestLineHint.
	out = router.DispatchTool(context.Background(), inference.ToolCall{
		ID: "miss-prefix", Type: "function", Function: inference.ToolCallFunction{
			Name:      "edit",
			Arguments: `{"path":"src/pipe.txt","mode":"replace","edits":[{"old_text":"  2| alpha = 1\n  3| NOPE = 9","new_text":"  2| alpha = 2\n  3| beta = 2"}],"content":null}`,
		},
	})
	if out.EditOK {
		t.Fatalf("expected missed prefixed edit to fail, got %+v", out)
	}
	if !strings.Contains(out.Content, "closest match at lines 2-3") || !strings.Contains(out.Content, "   2| alpha = 1") {
		t.Fatalf("missed prefixed edit should report line-numbered lines 2-3 unstripped hint: %s", out.Content)
	}

	// Mixed tab/space indentation shifts must refuse mutation.
	out = router.DispatchTool(context.Background(), inference.ToolCall{
		ID: "mix-tab-space", Type: "function", Function: inference.ToolCallFunction{
			Name:      "edit",
			Arguments: `{"path":"src/tab.py","mode":"replace","edits":[{"old_text":"x = 1\ny = 2","new_text":"if ok:\n    x = 2\n    y = 3"}],"content":null}`,
		},
	})
	if out.EditOK || !strings.Contains(out.Content, "indentation mismatch") {
		t.Fatalf("expected mixed tab/space refusal, got %+v", out)
	}
	if got, _ := os.ReadFile(filepath.Join(dir, "src/tab.py")); string(got) != "\tx = 1\n\ty = 2\n" {
		t.Fatalf("tab.py was mutated: %q", string(got))
	}

	out = router.DispatchTool(context.Background(), inference.ToolCall{
		ID: "mix-space-tab", Type: "function", Function: inference.ToolCallFunction{
			Name:      "edit",
			Arguments: `{"path":"src/space.py","mode":"replace","edits":[{"old_text":"x = 1\ny = 2","new_text":"if ok:\n\tx = 2\n\ty = 3"}],"content":null}`,
		},
	})
	if out.EditOK || !strings.Contains(out.Content, "indentation mismatch") {
		t.Fatalf("expected mixed space/tab refusal, got %+v", out)
	}
	if got, _ := os.ReadFile(filepath.Join(dir, "src/space.py")); string(got) != "    x = 1\n    y = 2\n" {
		t.Fatalf("space.py was mutated: %q", string(got))
	}

	// Multiline string delimiters must refuse uniform indentation shifts.
	for _, tc := range []struct {
		name    string
		newText string
	}{
		{"backtick", "a := `one\ntwo`\nb := \"two\""},
		{"triple_dq", "a := \"\"\"\none\n\"\"\"\nb := \"two\""},
		{"triple_sq", "a := '''\none\n'''\nb := \"two\""},
		{"heredoc", "a := <<EOF\none\nEOF\nb := \"two\""},
	} {
		args, _ := json.Marshal(map[string]any{
			"path": "src/raw.go",
			"mode": "replace",
			"edits": []map[string]string{
				{"old_text": "  a := \"one\"\n  b := \"two\"", "new_text": tc.newText},
			},
			"content": nil,
		})
		out = router.DispatchTool(context.Background(), inference.ToolCall{
			ID: "delim-" + tc.name, Type: "function", Function: inference.ToolCallFunction{Name: "edit", Arguments: string(args)},
		})
		if out.EditOK || !strings.Contains(out.Content, "indentation mismatch") {
			t.Fatalf("%s: expected multiline delimiter refusal, got %+v", tc.name, out)
		}
	}
	if got, _ := os.ReadFile(filepath.Join(dir, "src/raw.go")); !strings.Contains(string(got), "    a := \"one\"\n") {
		t.Fatalf("raw.go was mutated: %q", string(got))
	}

	// Direct unit check on stripReadLinePrefixes rejecting single-line pipe literal.
	if _, ok := stripReadLinePrefixes("1|2"); ok {
		t.Fatal("stripReadLinePrefixes must reject single-line pipe literal 1|2")
	}
	if _, ok := stripReadLinePrefixes("  1| only_one_line"); ok {
		t.Fatal("stripReadLinePrefixes must reject single prefixed line")
	}
	if _, ok := applyIndentDelta(nil, 0, "if ok:\n    pass", 1, "\t"); ok {
		t.Fatal("applyIndentDelta must reject tab delta on space-indented line")
	}
}

func TestLoop_RedactCallbackScrubsBriefDiffs(t *testing.T) {
	dir, sha, root := setupWorkerRepo(t, map[string]string{
		"src.go": "package p\nvar Token = \"old\"\n",
	})
	step := plan.Step{ID: "s1", Objective: "update token", WritableGlobs: []string{"src.go"}, VerifyCmd: []string{"go", "test"}}
	pe, _ := plan.NewPolicyEngine(step)
	ah, _ := plan.ComputeAssignmentHash(step)
	v, _ := verifier.New(verifier.Config{
		WorktreeRoot: root, Policy: pe, Step: step, AssignmentHash: ah, CheckpointSHA: sha,
		Sandbox: &fakeSandbox{fn: func(_ context.Context, _ sandbox.ExecRequest) (sandbox.ExecResult, error) {
			return sandbox.ExecResult{ExitCode: 1, Stderr: "fail"}, nil
		}},
	})
	router := &ToolRouter{WorktreeRoot: root, Policy: pe, Verifier: v}
	_ = os.WriteFile(filepath.Join(dir, "src.go"), []byte("package p\nvar Token = \"LIVE_SECRET_XYZ\"\n"), 0o644)

	client := &scriptedClient{
		responses: []*inference.ChatResponse{
			{ToolCalls: []inference.ToolCall{{ID: "v1", Type: "function", Function: inference.ToolCallFunction{Name: "verify", Arguments: `{"command_id":null,"timeout_sec":null}`}}}},
			{ToolCalls: []inference.ToolCall{{ID: "b1", Type: "function", Function: inference.ToolCallFunction{Name: "blocked", Arguments: `{"reason":"other","evidence":"done","attempted":["v1"]}`}}}},
		},
	}
	loop, err := NewLoop(Config{
		Client:           client,
		Router:           router,
		Step:             step,
		MaxFailedAttempt: 3,
		InitialDiff:      "diff --git a/src.go b/src.go\n+INIT_SECRET_ABC\n",
		Redact: func(s string) string {
			s = strings.ReplaceAll(s, "INIT_SECRET_ABC", "[REDACTED]")
			return strings.ReplaceAll(s, "LIVE_SECRET_XYZ", "[REDACTED]")
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	res := loop.RunStep(context.Background())
	if res.Outcome != verifier.OutcomeBlocked || len(client.calls) != 2 {
		t.Fatalf("unexpected run result: outcome=%s calls=%d", res.Outcome, len(client.calls))
	}
	att1 := client.calls[0].Messages[1].Content
	att2 := client.calls[1].Messages[1].Content
	if strings.Contains(att1, "INIT_SECRET_ABC") || !strings.Contains(att1, "[REDACTED]") {
		t.Fatalf("Attempt 1 brief did not redact InitialDiff:\n%s", att1)
	}
	if strings.Contains(att2, "LIVE_SECRET_XYZ") || !strings.Contains(att2, "[REDACTED]") {
		t.Fatalf("Attempt 2 brief did not redact live currentDiff:\n%s", att2)
	}
}

func TestToolRouter_RejectsBinaryReadAndEdit(t *testing.T) {
	dir, sha, root := setupWorkerRepo(t, map[string]string{
		"asset.bin": "PNG\x00\x01\x02data\n",
	})
	step := plan.Step{ID: "s1", Objective: "o", WritableGlobs: []string{"asset.bin"}, VerifyCmd: []string{"true"}}
	pe, _ := plan.NewPolicyEngine(step)
	ah, _ := plan.ComputeAssignmentHash(step)
	v, _ := verifier.New(verifier.Config{
		WorktreeRoot: root, Policy: pe, Step: step, AssignmentHash: ah, CheckpointSHA: sha,
		Sandbox: &fakeSandbox{fn: func(context.Context, sandbox.ExecRequest) (sandbox.ExecResult, error) {
			return sandbox.ExecResult{ExitCode: 0}, nil
		}},
	})
	router := &ToolRouter{WorktreeRoot: root, Policy: pe, Verifier: v}

	ro := router.DispatchTool(context.Background(), inference.ToolCall{
		ID: "r-bin", Type: "function", Function: inference.ToolCallFunction{
			Name: "read", Arguments: `{"path":"asset.bin","start_line":null,"end_line":null}`,
		},
	})
	if ro.OK || !strings.Contains(ro.Content, "binary file") {
		t.Fatalf("expected binary read refusal, got %+v", ro)
	}

	eo := router.DispatchTool(context.Background(), inference.ToolCall{
		ID: "e-bin", Type: "function", Function: inference.ToolCallFunction{
			Name: "edit", Arguments: `{"path":"asset.bin","mode":"replace","edits":[{"old_text":"PNG","new_text":"JPG"}],"content":null}`,
		},
	})
	if eo.EditOK || !strings.Contains(eo.Content, "binary file") {
		t.Fatalf("expected binary edit refusal, got %+v", eo)
	}
	if got, _ := os.ReadFile(filepath.Join(dir, "asset.bin")); string(got) != "PNG\x00\x01\x02data\n" {
		t.Fatalf("binary file was mutated: %q", string(got))
	}
}

func TestLoop_ProductiveExplorationDoesNotTripIdleGuard(t *testing.T) {
	_, sha, root := setupWorkerRepo(t, map[string]string{
		"a.go": "package p\nvar A = 1\n",
		"b.go": "package p\nvar B = 1\n",
		"c.go": "package p\nvar C = 1\n",
		"d.go": "package p\nvar D = 1\n",
	})
	step := plan.Step{ID: "s1", Objective: "o", WritableGlobs: []string{"a.go"}, VerifyCmd: []string{"true"}}
	pe, _ := plan.NewPolicyEngine(step)
	ah, _ := plan.ComputeAssignmentHash(step)
	v, _ := verifier.New(verifier.Config{
		WorktreeRoot: root, Policy: pe, Step: step, AssignmentHash: ah, CheckpointSHA: sha,
		Sandbox: &fakeSandbox{fn: func(context.Context, sandbox.ExecRequest) (sandbox.ExecResult, error) {
			return sandbox.ExecResult{ExitCode: 0}, nil
		}},
	})
	router := &ToolRouter{WorktreeRoot: root, Policy: pe, Verifier: v}

	// 4 distinct read turns (exceeding MaxIdleTurns=3) followed by edit + verify must pass in 1 attempt.
	client := &scriptedClient{
		responses: []*inference.ChatResponse{
			{ToolCalls: []inference.ToolCall{{ID: "1", Type: "function", Function: inference.ToolCallFunction{Name: "read", Arguments: `{"path":"a.go","start_line":null,"end_line":null}`}}}},
			{ToolCalls: []inference.ToolCall{{ID: "2", Type: "function", Function: inference.ToolCallFunction{Name: "read", Arguments: `{"path":"b.go","start_line":null,"end_line":null}`}}}},
			{ToolCalls: []inference.ToolCall{{ID: "3", Type: "function", Function: inference.ToolCallFunction{Name: "read", Arguments: `{"path":"c.go","start_line":null,"end_line":null}`}}}},
			{ToolCalls: []inference.ToolCall{{ID: "4", Type: "function", Function: inference.ToolCallFunction{Name: "read", Arguments: `{"path":"d.go","start_line":null,"end_line":null}`}}}},
			{ToolCalls: []inference.ToolCall{{ID: "5", Type: "function", Function: inference.ToolCallFunction{Name: "edit", Arguments: `{"path":"a.go","mode":"replace","edits":[{"old_text":"A = 1","new_text":"A = 2"}],"content":null}`}}}},
			{ToolCalls: []inference.ToolCall{{ID: "6", Type: "function", Function: inference.ToolCallFunction{Name: "verify", Arguments: `{"command_id":null,"timeout_sec":null}`}}}},
		},
	}
	loop, err := NewLoop(Config{Client: client, Router: router, Step: step, MaxIdleTurns: 3, MaxFailedAttempt: 2})
	if err != nil {
		t.Fatal(err)
	}
	res := loop.RunStep(context.Background())
	if res.Outcome != verifier.OutcomePassed || len(res.Attempts) != 1 {
		t.Fatalf("expected pass on attempt 1 after 4 distinct reads, got outcome=%s attempts=%d reason=%s", res.Outcome, len(res.Attempts), res.PauseReason)
	}

	// Repeating the exact same read must still trip the idle guard and report idle_loop.
	dupCall := inference.ToolCall{ID: "d", Type: "function", Function: inference.ToolCallFunction{Name: "read", Arguments: `{"path":"a.go","start_line":null,"end_line":null}`}}
	var dupResps []*inference.ChatResponse
	for range 12 {
		dupResps = append(dupResps, &inference.ChatResponse{ToolCalls: []inference.ToolCall{dupCall}})
	}
	dupClient := &scriptedClient{responses: dupResps}
	dupLoop, _ := NewLoop(Config{Client: dupClient, Router: router, Step: step, MaxIdleTurns: 3, MaxFailedAttempt: 2})
	dupRes := dupLoop.RunStep(context.Background())
	if dupRes.Outcome != verifier.OutcomeFailed || dupRes.PauseReason != "idle_loop" {
		t.Fatalf("expected idle_loop on repeated identical reads, got outcome=%s reason=%s", dupRes.Outcome, dupRes.PauseReason)
	}
}

func TestToolRouter_SearchFilesOnlyMultilineAndReadHint(t *testing.T) {
	if !needsMultilineRegex(`=\s*\n`) || !needsMultilineRegex("a\nb") || !needsMultilineRegex(`a\\\nb`) {
		t.Fatal("expected needsMultilineRegex=true for real/escaped newlines")
	}
	if needsMultilineRegex(`a\\nb`) || needsMultilineRegex(`plain`) {
		t.Fatal("expected needsMultilineRegex=false for literal backslash-n or plain query")
	}

	_, sha, root := setupWorkerRepo(t, map[string]string{
		"src/keep.go":     "package src\nvar A = \"one\"\nvar B = \"two\"\n",
		"src/sub/deep.go": "package sub\nfunc F() {\n\treturn\n}\n",
		"src/.env.local":  "TOKEN=1\n",
		"src/id.pem":      "PEM\n",
		".env":            "TOP=1\n",
		"src/excluded.go": "package src\n// excluded\n",
	})
	step := plan.Step{ID: "s1", Objective: "o", WritableGlobs: []string{"src/**"}, VerifyCmd: []string{"true"}}
	pe, _ := plan.NewPolicyEngine(step)
	ah, _ := plan.ComputeAssignmentHash(step)
	v, _ := verifier.New(verifier.Config{
		WorktreeRoot: root, Policy: pe, Step: step, AssignmentHash: ah, CheckpointSHA: sha,
		Sandbox: &fakeSandbox{fn: func(context.Context, sandbox.ExecRequest) (sandbox.ExecResult, error) {
			return sandbox.ExecResult{ExitCode: 0}, nil
		}},
	})
	router := &ToolRouter{
		WorktreeRoot: root,
		Policy:       pe,
		Verifier:     v,
		ExcludePaths: map[string]bool{"src/excluded.go": true},
	}

	// Empty query with files_only=true lists paths while skipping secrets and ExcludePaths.
	listOut := router.DispatchTool(context.Background(), inference.ToolCall{
		ID: "f1", Type: "function", Function: inference.ToolCallFunction{
			Name:      "search",
			Arguments: `{"query":"","glob":"src/**","fixed_strings":false,"case_sensitive":false,"files_only":true,"max_results":10}`,
		},
	})
	if !listOut.OK || !strings.Contains(listOut.Content, "src/keep.go") || !strings.Contains(listOut.Content, "src/sub/deep.go") {
		t.Fatalf("expected files_only listing to include go files, got %+v", listOut)
	}
	for _, banned := range []string{"id.pem", ".env", "excluded.go"} {
		if strings.Contains(listOut.Content, banned) {
			t.Fatalf("files_only listing leaked %s: %q", banned, listOut.Content)
		}
	}

	// Non-empty query with files_only=true uses --files-with-matches (including multiline regex).
	fwmOut := router.DispatchTool(context.Background(), inference.ToolCall{
		ID: "f2", Type: "function", Function: inference.ToolCallFunction{
			Name:      "search",
			Arguments: `{"query":"one\"\nvar B","glob":"src/**","fixed_strings":false,"case_sensitive":true,"files_only":true,"max_results":10}`,
		},
	})
	if !fwmOut.OK || strings.TrimSpace(fwmOut.Content) != "src/keep.go" {
		t.Fatalf("expected multiline files_only match src/keep.go, got %+v", fwmOut)
	}

	// Content search auto-enables --multiline for unescaped \n regexes.
	mlOut := router.DispatchTool(context.Background(), inference.ToolCall{
		ID: "m1", Type: "function", Function: inference.ToolCallFunction{
			Name:      "search",
			Arguments: `{"query":"one\"\\nvar B","glob":"src/*.go","fixed_strings":false,"case_sensitive":true,"files_only":false,"max_results":10}`,
		},
	})
	if !mlOut.OK || !strings.Contains(mlOut.Content, "src/keep.go:2:") {
		t.Fatalf("expected multiline content match in src/keep.go:2, got %+v", mlOut)
	}

	// Empty query with files_only=false stays rejected.
	emptyOut := router.DispatchTool(context.Background(), inference.ToolCall{
		ID: "e1", Type: "function", Function: inference.ToolCallFunction{
			Name:      "search",
			Arguments: `{"query":"","glob":null,"fixed_strings":false,"case_sensitive":false,"files_only":false,"max_results":10}`,
		},
	})
	if emptyOut.OK || !strings.Contains(emptyOut.Content, "files_only=true") {
		t.Fatalf("expected empty query error mentioning files_only=true, got %+v", emptyOut)
	}

	// read ErrNotFound hints at search files_only=true.
	readOut := router.DispatchTool(context.Background(), inference.ToolCall{
		ID: "r1", Type: "function", Function: inference.ToolCallFunction{
			Name:      "read",
			Arguments: `{"path":"src/missing.go","start_line":null,"end_line":null}`,
		},
	})
	if readOut.OK || !strings.Contains(readOut.Content, "files_only=true") {
		t.Fatalf("expected missing read hint mentioning files_only=true, got %+v", readOut)
	}

	// Mask label clearly names files_only searches.
	lbl := formatMaskedLabel("search", `{"query":"","glob":"src/**","fixed_strings":false,"case_sensitive":false,"files_only":true,"max_results":10}`, "src/keep.go\n")
	if lbl != `search files glob="src/**"` {
		t.Fatalf("unexpected masked label: %q", lbl)
	}
}

func TestToolRouter_EditDeleteEnforcesPolicyAndGate(t *testing.T) {
	dir, sha, root := setupWorkerRepo(t, map[string]string{
		"src/dead.go":      "package src\n",
		"src/keep.go":      "package src\n",
		"src/keep_test.go": "package src\n",
		"other/ext.go":     "package other\n",
	})
	if err := os.Symlink("keep.go", filepath.Join(dir, "src/link.go")); err != nil {
		t.Fatal(err)
	}
	step := plan.Step{
		ID:             "s1",
		Objective:      "o",
		WritableGlobs:  []string{"src/**"},
		ProtectedGlobs: []string{"**/*_test.go"},
		VerifyCmd:      []string{"true"},
		OracleTests:    []plan.OracleTest{{Path: "src/oracle_test.go", Content: "package src\n"}},
	}
	pe, _ := plan.NewPolicyEngine(step)
	ah, _ := plan.ComputeAssignmentHash(step)
	v, _ := verifier.New(verifier.Config{
		WorktreeRoot: root, Policy: pe, Step: step, AssignmentHash: ah, CheckpointSHA: sha,
		Sandbox: &fakeSandbox{fn: func(context.Context, sandbox.ExecRequest) (sandbox.ExecResult, error) {
			return sandbox.ExecResult{ExitCode: 0}, nil
		}},
	})
	if _, err := v.MaterializeOracleTests(context.Background()); err != nil {
		t.Fatal(err)
	}
	router := &ToolRouter{WorktreeRoot: root, Policy: pe, Verifier: v}

	for _, tc := range []struct {
		name string
		args string
		want string
	}{
		{"protected", `{"path":"src/keep_test.go","mode":"delete","edits":[],"content":null}`, "write rejected"},
		{"oracle", `{"path":"src/oracle_test.go","mode":"delete","edits":[],"content":null}`, "write rejected"},
		{"outside scope", `{"path":"other/ext.go","mode":"delete","edits":[],"content":null}`, "write rejected"},
		{"symlink", `{"path":"src/link.go","mode":"delete","edits":[],"content":null}`, "delete failed"},
		{"non-empty content", `{"path":"src/dead.go","mode":"delete","edits":[],"content":"x"}`, "null or empty content"},
		{"non-empty edits", `{"path":"src/dead.go","mode":"delete","edits":[{"old_text":"a","new_text":"b"}],"content":null}`, "empty edits array"},
	} {
		out := router.DispatchTool(context.Background(), inference.ToolCall{
			ID: tc.name, Type: "function", Function: inference.ToolCallFunction{Name: "edit", Arguments: tc.args},
		})
		if out.EditOK || !strings.Contains(out.Content, tc.want) {
			t.Fatalf("%s: got %+v, want substring %q", tc.name, out, tc.want)
		}
	}

	delOut := router.DispatchTool(context.Background(), inference.ToolCall{
		ID: "ok", Type: "function", Function: inference.ToolCallFunction{
			Name:      "edit",
			Arguments: `{"path":"src/dead.go","mode":"delete","edits":[],"content":null}`,
		},
	})
	if !delOut.EditOK || !strings.Contains(delOut.Content, "deleted src/dead.go") {
		t.Fatalf("expected delete success, got %+v", delOut)
	}
	if _, err := os.Stat(filepath.Join(dir, "src/dead.go")); !os.IsNotExist(err) {
		t.Fatalf("src/dead.go still exists: %v", err)
	}
	// Remove the untracked symlink fixture inside writable_globs before RunGate (strict HashFiles).
	if err := os.Remove(filepath.Join(dir, "src/link.go")); err != nil {
		t.Fatal(err)
	}

	gr, err := v.RunGate(context.Background(), "", 0)
	if err != nil || gr.Outcome != verifier.OutcomePassed {
		t.Fatalf("expected verify gate pass after delete, got gr=%+v err=%v", gr, err)
	}
}

func TestLoop_ReReadAfterMaskingDoesNotTripIdleGuard(t *testing.T) {
	big := strings.Repeat("x", 18000)
	_, sha, root := setupWorkerRepo(t, map[string]string{
		"a.go": "package p\nvar A = \"" + big + "\"\n",
		"b.go": "package p\nvar B = \"" + big + "\"\n",
		"c.go": "package p\nvar C = \"" + big + "\"\n",
		"d.go": "package p\nvar D = \"" + big + "\"\n",
		"e.go": "package p\nvar E = \"" + big + "\"\n",
		"f.go": "package p\nvar F = \"" + big + "\"\n",
		"g.go": "package p\nvar G = \"" + big + "\"\n",
	})
	step := plan.Step{ID: "s1", Objective: "o", WritableGlobs: []string{"a.go"}, VerifyCmd: []string{"true"}}
	pe, _ := plan.NewPolicyEngine(step)
	ah, _ := plan.ComputeAssignmentHash(step)
	v, _ := verifier.New(verifier.Config{
		WorktreeRoot: root, Policy: pe, Step: step, AssignmentHash: ah, CheckpointSHA: sha,
		Sandbox: &fakeSandbox{fn: func(context.Context, sandbox.ExecRequest) (sandbox.ExecResult, error) {
			return sandbox.ExecResult{ExitCode: 0}, nil
		}},
	})
	router := &ToolRouter{WorktreeRoot: root, Policy: pe, Verifier: v}

	// Small ContextWindow forces MaskOldObservations to mask a.go before it is re-read.
	client := &scriptedClient{
		responses: []*inference.ChatResponse{
			{ToolCalls: []inference.ToolCall{{ID: "1", Type: "function", Function: inference.ToolCallFunction{Name: "read", Arguments: `{"path":"a.go","start_line":null,"end_line":null}`}}}},
			{ToolCalls: []inference.ToolCall{{ID: "2", Type: "function", Function: inference.ToolCallFunction{Name: "read", Arguments: `{"path":"b.go","start_line":null,"end_line":null}`}}}},
			{ToolCalls: []inference.ToolCall{{ID: "3", Type: "function", Function: inference.ToolCallFunction{Name: "read", Arguments: `{"path":"c.go","start_line":null,"end_line":null}`}}}},
			{ToolCalls: []inference.ToolCall{{ID: "4", Type: "function", Function: inference.ToolCallFunction{Name: "read", Arguments: `{"path":"d.go","start_line":null,"end_line":null}`}}}},
			{ToolCalls: []inference.ToolCall{{ID: "4e", Type: "function", Function: inference.ToolCallFunction{Name: "read", Arguments: `{"path":"e.go","start_line":null,"end_line":null}`}}}},
			{ToolCalls: []inference.ToolCall{{ID: "4f", Type: "function", Function: inference.ToolCallFunction{Name: "read", Arguments: `{"path":"f.go","start_line":null,"end_line":null}`}}}},
			{ToolCalls: []inference.ToolCall{{ID: "4g", Type: "function", Function: inference.ToolCallFunction{Name: "read", Arguments: `{"path":"g.go","start_line":null,"end_line":null}`}}}},
			{ToolCalls: []inference.ToolCall{{ID: "5", Type: "function", Function: inference.ToolCallFunction{Name: "read", Arguments: `{"path":"a.go","start_line":null,"end_line":null}`}}}},
			{ToolCalls: []inference.ToolCall{{ID: "6", Type: "function", Function: inference.ToolCallFunction{Name: "edit", Arguments: `{"path":"a.go","mode":"replace","edits":[{"old_text":"package p","new_text":"package p\n// ok"}],"content":null}`}}}},
			{ToolCalls: []inference.ToolCall{{ID: "7", Type: "function", Function: inference.ToolCallFunction{Name: "verify", Arguments: `{"command_id":null,"timeout_sec":null}`}}}},
		},
	}
	loop, err := NewLoop(Config{
		Client:           client,
		Router:           router,
		Step:             step,
		MaxIdleTurns:     1,
		MaxFailedAttempt: 1,
		ContextWindow:    16000,
		MaxOutputTokens:  1024,
	})
	if err != nil {
		t.Fatal(err)
	}
	res := loop.RunStep(context.Background())
	if res.Outcome != verifier.OutcomePassed {
		t.Fatalf("expected pass when re-reading masked a.go (MaxIdleTurns=1), got outcome=%s reason=%s", res.Outcome, res.PauseReason)
	}
}

func TestMaskHysteresisDisambigAndSyntaxNote(t *testing.T) {
	// 1. MaskOldObservationsWithTarget stops once estimated tokens fall below targetTokens.
	big := strings.Repeat("x", 3500) // ~1000 tokens
	msgs := []inference.Message{
		{Role: "system", Content: "sys"},
		{Role: "assistant", ToolCalls: []inference.ToolCall{
			{ID: "t1", Type: "function", Function: inference.ToolCallFunction{Name: "read", Arguments: `{"path":"a.go","start_line":1,"end_line":100}`}},
			{ID: "t2", Type: "function", Function: inference.ToolCallFunction{Name: "read", Arguments: `{"path":"b.go","start_line":1,"end_line":100}`}},
			{ID: "t3", Type: "function", Function: inference.ToolCallFunction{Name: "read", Arguments: `{"path":"c.go","start_line":1,"end_line":100}`}},
		}},
		{Role: "tool", ToolCallID: "t1", Name: "read", Content: big},
		{Role: "tool", ToolCallID: "t2", Name: "read", Content: big},
		{Role: "tool", ToolCallID: "t3", Name: "read", Content: big},
	}
	_, ids := MaskOldObservationsWithTarget(msgs, 3000, 2500, 2100, 1)
	if len(ids) != 1 || ids[0] != "t1" {
		t.Fatalf("expected hysteresis masking to stop after t1, got %v", ids)
	}
	// Below triggerTokens does zero mutations.
	_, none := MaskOldObservationsWithTarget(msgs, 2400, 2500, 1500, 1)
	if len(none) != 0 {
		t.Fatalf("expected zero masked IDs below trigger, got %v", none)
	}

	// 2. Ambiguous edit prints ±1-line snippets; non-blocking syntax warning fires on broken Go.
	_, sha, root := setupWorkerRepo(t, map[string]string{
		"src/dup.go": "package src\nfunc a() {\n\treturn\n}\nfunc b() {\n\treturn\n}\n",
		"src/ok.go":  "package src\nfunc OK() int { return 1 }\n",
	})
	step := plan.Step{ID: "s1", Objective: "o", WritableGlobs: []string{"src/**"}, VerifyCmd: []string{"true"}}
	pe, _ := plan.NewPolicyEngine(step)
	ah, _ := plan.ComputeAssignmentHash(step)
	v, _ := verifier.New(verifier.Config{
		WorktreeRoot: root, Policy: pe, Step: step, AssignmentHash: ah, CheckpointSHA: sha,
		Sandbox: &fakeSandbox{fn: func(context.Context, sandbox.ExecRequest) (sandbox.ExecResult, error) {
			return sandbox.ExecResult{ExitCode: 0}, nil
		}},
	})
	router := &ToolRouter{WorktreeRoot: root, Policy: pe, Verifier: v}
	dupOut := router.DispatchTool(context.Background(), inference.ToolCall{
		ID: "d", Type: "function", Function: inference.ToolCallFunction{
			Name:      "edit",
			Arguments: `{"path":"src/dup.go","mode":"replace","edits":[{"old_text":"\treturn","new_text":"\t// x"}],"content":null}`,
		},
	})
	if dupOut.EditOK || !strings.Contains(dupOut.Content, "func a()") || !strings.Contains(dupOut.Content, "func b()") {
		t.Fatalf("expected disambiguation snippets showing both enclosing functions, got %+v", dupOut)
	}
	synOut := router.DispatchTool(context.Background(), inference.ToolCall{
		ID: "s", Type: "function", Function: inference.ToolCallFunction{
			Name:      "edit",
			Arguments: `{"path":"src/ok.go","mode":"replace","edits":[{"old_text":"return 1 }","new_text":"return 1"}],"content":null}`,
		},
	})
	if !synOut.EditOK || !strings.Contains(synOut.Content, "[syntax warning:") {
		t.Fatalf("expected non-blocking syntax warning on broken Go edit, got %+v", synOut)
	}
}

func TestMaskPinsLatestVerifyAndClearsOldReasoning(t *testing.T) {
	big := strings.Repeat("x", 3500) // ~1000 tokens
	oldReasoning := strings.Repeat("r", 3500)
	recentReasoning := "KEEP_RECENT_REASONING"
	msgs := []inference.Message{
		{Role: "system", Content: "sys"},
		{Role: "assistant", ReasoningContent: oldReasoning, ToolCalls: []inference.ToolCall{
			{ID: "v1", Type: "function", Function: inference.ToolCallFunction{Name: "verify", Arguments: `{}`}},
			{ID: "r1", Type: "function", Function: inference.ToolCallFunction{Name: "read", Arguments: `{"path":"a.go","start_line":1,"end_line":10}`}},
		}},
		{Role: "tool", ToolCallID: "v1", Name: "verify", Content: "outcome=failed exit_code=1\n" + big},
		{Role: "tool", ToolCallID: "r1", Name: "read", Content: big},
		{Role: "assistant", ReasoningContent: recentReasoning, ToolCalls: []inference.ToolCall{
			{ID: "r2", Type: "function", Function: inference.ToolCallFunction{Name: "read", Arguments: `{"path":"b.go","start_line":1,"end_line":10}`}},
		}},
		{Role: "tool", ToolCallID: "r2", Name: "read", Content: "recent"},
	}

	// Masking r1 + oldReasoning drops est from 3200 -> ~1250 (<= target 1500), so latest verify v1 stays pinned.
	out, ids := MaskOldObservationsWithTarget(msgs, 3200, 2500, 1500, 1)
	if len(ids) != 1 || ids[0] != "r1" {
		t.Fatalf("expected only r1 masked (v1 pinned), got ids=%v", ids)
	}
	if !strings.Contains(out[2].Content, "outcome=failed") {
		t.Fatalf("latest verify should stay pinned: %q", out[2].Content)
	}
	if out[1].ReasoningContent != "" {
		t.Fatalf("old assistant ReasoningContent should be cleared, got len=%d", len(out[1].ReasoningContent))
	}
	if out[4].ReasoningContent != recentReasoning {
		t.Fatalf("recent assistant ReasoningContent at/after cutoff must not be cleared: %q", out[4].ReasoningContent)
	}

	// If masking everything else still leaves est > triggerTokens, latest verify is masked as fallback.
	out2, ids2 := MaskOldObservationsWithTarget(msgs, 6000, 2500, 1500, 1)
	if len(ids2) != 2 || ids2[0] != "r1" || ids2[1] != "v1" {
		t.Fatalf("expected fallback to mask v1 after r1 and reasoning, got ids=%v", ids2)
	}
	if !strings.HasPrefix(out2[2].Content, "[masked verify ") {
		t.Fatalf("expected v1 masked on fallback, got %q", out2[2].Content)
	}
}

func TestEditMatch_IndentGuardsTrailingWSAndSyntaxNotes(t *testing.T) {
	// Bitshifts, stream ops, and single-line Go struct tags must NOT be rejected.
	for _, s := range []string{
		"x := y << 1\nz := w << 2",
		"std::cout <<\nreturn 0",
		"type S struct {\nName string `json:\"x\"`\n}",
	} {
		if _, ok := applyIndentDelta(nil, 0, s, 1, "  "); !ok {
			t.Fatalf("applyIndentDelta unexpectedly rejected %q", s)
		}
	}
	// Real heredoc syntax and multiline backticks must still be rejected.
	for _, s := range []string{
		"cat <<EOF\nhello\nEOF",
		"cat <<- 'END'\nhello\nEND",
		"s := `one\ntwo`",
	} {
		if _, ok := applyIndentDelta(nil, 0, s, 1, "  "); ok {
			t.Fatalf("applyIndentDelta should reject %q", s)
		}
	}

	// Zero-subprocess syntax checks for TOML and XML-family extensions.
	if note := syntaxNote("cfg.toml", []byte("[section]\nkey = \"ok\"\n")); note != "" {
		t.Fatalf("valid toml warned: %q", note)
	}
	if note := syntaxNote("cfg.toml", []byte("[section\nkey = ")); !strings.Contains(note, "[syntax warning:") {
		t.Fatalf("invalid toml missing warning: %q", note)
	}
	for _, name := range []string{"a.xml", "b.svg", "pom.pom", "app.csproj"} {
		if note := syntaxNote(name, []byte("<root><child/></root>")); note != "" {
			t.Fatalf("valid %s warned: %q", name, note)
		}
		if note := syntaxNote(name, []byte("<root><child></root>")); !strings.Contains(note, "[syntax warning:") {
			t.Fatalf("invalid %s missing warning: %q", name, note)
		}
	}

	// Trailing whitespace mismatch emits clear diagnostic, and nearestLineHint includes ±1 context.
	_, sha, root := setupWorkerRepo(t, map[string]string{
		"src/tw.txt":   "    alpha   \n    beta\n",
		"src/hint.txt": "before ctx\ntarget foo bar baz\nafter ctx\n",
	})
	step := plan.Step{ID: "s1", Objective: "o", WritableGlobs: []string{"src/**"}, VerifyCmd: []string{"true"}}
	pe, _ := plan.NewPolicyEngine(step)
	ah, _ := plan.ComputeAssignmentHash(step)
	v, _ := verifier.New(verifier.Config{
		WorktreeRoot: root, Policy: pe, Step: step, AssignmentHash: ah, CheckpointSHA: sha,
		Sandbox: &fakeSandbox{fn: func(context.Context, sandbox.ExecRequest) (sandbox.ExecResult, error) {
			return sandbox.ExecResult{ExitCode: 0}, nil
		}},
	})
	router := &ToolRouter{WorktreeRoot: root, Policy: pe, Verifier: v}
	twOut := router.DispatchTool(context.Background(), inference.ToolCall{
		ID: "tw", Type: "function", Function: inference.ToolCallFunction{
			Name:      "edit",
			Arguments: `{"path":"src/tw.txt","mode":"replace","edits":[{"old_text":"    alpha\n    beta","new_text":"    gamma\n    delta"}],"content":null}`,
		},
	})
	if twOut.EditOK || !strings.Contains(twOut.Content, "trailing whitespace mismatch") {
		t.Fatalf("expected trailing whitespace mismatch diagnostic, got %+v", twOut)
	}

	hintOut := router.DispatchTool(context.Background(), inference.ToolCall{
		ID: "hint", Type: "function", Function: inference.ToolCallFunction{
			Name:      "edit",
			Arguments: `{"path":"src/hint.txt","mode":"replace","edits":[{"old_text":"target foo bar qux","new_text":"x"}],"content":null}`,
		},
	})
	if hintOut.EditOK || !strings.Contains(hintOut.Content, "before ctx") || !strings.Contains(hintOut.Content, "after ctx") {
		t.Fatalf("expected ±1 context lines in nearestLineHint, got %+v", hintOut)
	}
}

func TestToolsAndPrompt_SearchCapReadMetaDiffStatAndDirSummary(t *testing.T) {
	manyLines := strings.Repeat("needle line\n", 12)
	exactTen := strings.Repeat("exact10 line\n", 10)
	bigDiffBase := "base\n"
	bigDiffNew := strings.Repeat("diffline payload 0123456789abcdef\n", 1500)
	dir, sha, root := setupWorkerRepo(t, map[string]string{
		"src/many.txt":   manyLines,
		"src/exact.txt":  exactTen,
		"src/long.txt":   strings.Repeat("line\n", defaultReadMaxLines+5),
		"src/big.txt":    bigDiffBase,
		"src/z_tail.txt": "before\n",
		"secret.pem":     "PRIVATE_KEY\n",
	})
	if err := os.WriteFile(filepath.Join(dir, "src/big.txt"), []byte(bigDiffNew), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "src/z_tail.txt"), []byte("after\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "secret.pem"), []byte("LEAKED_KEY\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	step := plan.Step{ID: "s1", Objective: "o", WritableGlobs: []string{"src/**"}, VerifyCmd: []string{"true"}}
	pe, _ := plan.NewPolicyEngine(step)
	ah, _ := plan.ComputeAssignmentHash(step)
	v, _ := verifier.New(verifier.Config{
		WorktreeRoot: root, Policy: pe, Step: step, AssignmentHash: ah, CheckpointSHA: sha,
		Sandbox: &fakeSandbox{fn: func(context.Context, sandbox.ExecRequest) (sandbox.ExecResult, error) {
			return sandbox.ExecResult{ExitCode: 0}, nil
		}},
	})
	router := &ToolRouter{WorktreeRoot: root, Policy: pe, Verifier: v}

	// 12 matches in one file -> 10 emitted + (+more matches) note.
	sMany := router.DispatchTool(context.Background(), inference.ToolCall{
		ID: "sm", Type: "function", Function: inference.ToolCallFunction{
			Name:      "search",
			Arguments: `{"query":"needle","glob":"src/many.txt","fixed_strings":true,"case_sensitive":true,"files_only":false,"max_results":50}`,
		},
	})
	if !sMany.OK || !strings.Contains(sMany.Content, "... (+more matches in src/many.txt)") || strings.Contains(sMany.Content, "src/many.txt:11:") {
		t.Fatalf("expected suppressed 11th match with +more note, got:\n%s", sMany.Content)
	}
	// Exactly 10 matches -> no +more note.
	sExact := router.DispatchTool(context.Background(), inference.ToolCall{
		ID: "se", Type: "function", Function: inference.ToolCallFunction{
			Name:      "search",
			Arguments: `{"query":"exact10","glob":"src/exact.txt","fixed_strings":true,"case_sensitive":true,"files_only":false,"max_results":50}`,
		},
	})
	if !sExact.OK || strings.Contains(sExact.Content, "+more matches") {
		t.Fatalf("exact 10 matches should not emit +more note, got:\n%s", sExact.Content)
	}

	// toolRead emits next_start_line when truncated and notes start_line > total_lines.
	rTrunc := router.DispatchTool(context.Background(), inference.ToolCall{
		ID: "rt", Type: "function", Function: inference.ToolCallFunction{
			Name:      "read",
			Arguments: `{"path":"src/long.txt","start_line":1,"end_line":null}`,
		},
	})
	if !rTrunc.OK || !strings.Contains(rTrunc.Content, "next_start_line=801") {
		t.Fatalf("expected next_start_line=801 on truncated read, got:\n%s", rTrunc.Content)
	}
	rPast := router.DispatchTool(context.Background(), inference.ToolCall{
		ID: "rp", Type: "function", Function: inference.ToolCallFunction{
			Name:      "read",
			Arguments: `{"path":"src/many.txt","start_line":999,"end_line":null}`,
		},
	})
	if !rPast.OK || !strings.Contains(rPast.Content, "(start_line exceeds total_lines)") {
		t.Fatalf("expected start_line exceeds total_lines note, got:\n%s", rPast.Content)
	}

	// Truncated toolDiff prepends filtered diff stat so files past the cut stay visible.
	dOut := router.DispatchTool(context.Background(), inference.ToolCall{
		ID: "dd", Type: "function", Function: inference.ToolCallFunction{
			Name:      "diff",
			Arguments: `{"path":null,"staged":false}`,
		},
	})
	if !dOut.OK || !strings.Contains(dOut.Content, "src/z_tail.txt") || !strings.Contains(dOut.Content, "[diff truncated]") || strings.Contains(dOut.Content, "secret.pem") {
		t.Fatalf("expected truncated diff with filtered diff stat header, got len=%d content=%q", len(dOut.Content), dOut.Content[:min(len(dOut.Content), 500)])
	}

	// BuildStepBriefWithContext summarizes omitted files by top directory.
	files := []string{"a.go", "src/1.go", "src/2.go", "docs/readme.md", "rootfile.txt"}
	brief := BuildStepBriefWithContext(step, files, nil, 1, "", "")
	if !strings.Contains(brief, "src/ (2 files)") || !strings.Contains(brief, "docs/ (1 file)") || !strings.Contains(brief, "(root) (1 file)") {
		t.Fatalf("expected top-directory summary for omitted files, got:\n%s", brief)
	}
}

func TestMaskOldObservations_Pass2StopsAtBudget(t *testing.T) {
	// Pass 1 frees enough tokens to get under triggerTokens (targetTokens==0),
	// so Pass 2 must leave older assistant ReasoningContent intact.
	msgs := []inference.Message{
		{Role: "assistant", ReasoningContent: "keep-this-thought", ToolCalls: []inference.ToolCall{
			{ID: "t1", Type: "function", Function: inference.ToolCallFunction{Name: "read", Arguments: `{"path":"a.go","start_line":1,"end_line":10}`}},
		}},
		{Role: "tool", ToolCallID: "t1", Name: "read", Content: strings.Repeat("a", 3500)},
		{Role: "tool", ToolCallID: "t2", Name: "read", Content: "recent"},
	}
	out, maskedIDs := MaskOldObservationsWithTarget(msgs, 1500, 1200, 0, 1)
	if len(maskedIDs) != 1 || maskedIDs[0] != "t1" {
		t.Fatalf("expected Pass 1 to mask t1 only, got %v", maskedIDs)
	}
	if out[0].ReasoningContent != "keep-this-thought" {
		t.Fatalf("Pass 2 cleared ReasoningContent even after dropping under triggerTokens: %q", out[0].ReasoningContent)
	}
}

func TestWorker_AuditHardeningRegressions(t *testing.T) {
	// 1. findAllOccurrences caps huge match sets and lineNumbersForOffsets maps sorted offsets accurately.
	many := strings.Repeat("hit\n", 100)
	offs, more := findAllOccurrences(many, "hit")
	if !more || len(offs) != maxSearchReportMatches {
		t.Fatalf("expected capped occurrences (%d, more=true), got len=%d more=%v", maxSearchReportMatches, len(offs), more)
	}
	lns := lineNumbersForOffsets(many, offs[:3])
	if lns[0] != 1 || lns[1] != 2 || lns[2] != 3 {
		t.Fatalf("unexpected lineNumbersForOffsets: %v", lns)
	}

	// 2. applyIndentDelta refuses shifts when mIdx lies inside an open multiline backtick literal.
	rawLines := splitIndexedLines("var s = `\n  line1\n  line2\n`\n")
	if _, ok := applyIndentDelta(rawLines, 1, "  NEW\n", 1, "  "); ok {
		t.Fatal("applyIndentDelta must refuse indent shift inside an open raw backtick literal")
	}

	// 3. Single-line prefixed new_text is stripped when old_text was auto-stripped.
	dir, sha, root := setupWorkerRepo(t, map[string]string{
		"src/a.txt":  "alpha\nbeta\n",
		"src/cr.txt": "line1\r\nline2\r\n",
	})
	_ = dir
	step := plan.Step{ID: "s1", Objective: "o", WritableGlobs: []string{"src/**"}, VerifyCmd: []string{"true"}}
	pe, _ := plan.NewPolicyEngine(step)
	ah, _ := plan.ComputeAssignmentHash(step)
	v, _ := verifier.New(verifier.Config{
		WorktreeRoot: root, Policy: pe, Step: step, AssignmentHash: ah, CheckpointSHA: sha,
		Sandbox: &fakeSandbox{fn: func(context.Context, sandbox.ExecRequest) (sandbox.ExecResult, error) {
			return sandbox.ExecResult{ExitCode: 0}, nil
		}},
	})
	router := &ToolRouter{
		WorktreeRoot: root,
		Policy:       pe,
		Verifier:     v,
		Redact:       func(s string) string { return strings.ReplaceAll(s, "gamma", "[REDACTED]") },
	}
	eOut := router.DispatchTool(context.Background(), inference.ToolCall{
		ID: "e1", Type: "function", Function: inference.ToolCallFunction{
			Name:      "edit",
			Arguments: `{"path":"src/a.txt","mode":"replace","edits":[{"old_text":"  1| alpha\n  2| beta","new_text":"  1| gamma"}],"content":null}`,
		},
	})
	if !eOut.EditOK {
		t.Fatalf("expected auto-stripped edit success, got %+v", eOut)
	}
	gotA, _ := root.ReadFile("src/a.txt", 1024)
	if string(gotA) != "gamma\n" {
		t.Fatalf("expected literal prefix stripped from single-line new_text, got %q", string(gotA))
	}

	// 4. toolDiff applies Redact callback.
	dOut := router.DispatchTool(context.Background(), inference.ToolCall{
		ID: "d1", Type: "function", Function: inference.ToolCallFunction{
			Name:      "diff",
			Arguments: `{"path":"src/a.txt","staged":false}`,
		},
	})
	if !dOut.OK || strings.Contains(dOut.Content, "gamma") || !strings.Contains(dOut.Content, "[REDACTED]") {
		t.Fatalf("expected toolDiff to redact output, got %+v", dOut)
	}

	// 5. toolRead strips trailing CR on CRLF files.
	rOut := router.DispatchTool(context.Background(), inference.ToolCall{
		ID: "r1", Type: "function", Function: inference.ToolCallFunction{
			Name:      "read",
			Arguments: `{"path":"src/cr.txt","start_line":null,"end_line":null}`,
		},
	})
	if !rOut.OK || strings.Contains(rOut.Content, "\r") {
		t.Fatalf("expected toolRead to strip CR from displayed lines, got %q", rOut.Content)
	}
}

func TestToolRouter_SearchContextOffsetAndEditReplaceAll(t *testing.T) {
	_, sha, root := setupWorkerRepo(t, map[string]string{
		"src/app.go": strings.Join([]string{
			"package src",
			"var oldName = 1",
			"func A() int {",
			"\treturn oldName + oldName",
			"}",
			"var aaa = \"aaa\"",
			"",
		}, "\n"),
		"src/app_test.go": "package src\n// oldName\n",
	})
	step := plan.Step{
		ID:             "s1",
		Objective:      "o",
		WritableGlobs:  []string{"src/app.go"},
		ProtectedGlobs: []string{"**/*_test.go"},
		VerifyCmd:      []string{"true"},
	}
	pe, _ := plan.NewPolicyEngine(step)
	ah, _ := plan.ComputeAssignmentHash(step)
	v, _ := verifier.New(verifier.Config{
		WorktreeRoot: root, Policy: pe, Step: step, AssignmentHash: ah, CheckpointSHA: sha,
		Sandbox: &fakeSandbox{fn: func(context.Context, sandbox.ExecRequest) (sandbox.ExecResult, error) {
			return sandbox.ExecResult{ExitCode: 0}, nil
		}},
	})
	router := &ToolRouter{WorktreeRoot: root, Policy: pe, Verifier: v}

	// context_lines=1 includes before and after context for the displayed match;
	// offset=1 skips match 1 and shows match 2 with its own context.
	ctxOut := router.DispatchTool(context.Background(), inference.ToolCall{
		ID: "s1", Type: "function", Function: inference.ToolCallFunction{
			Name:      "search",
			Arguments: `{"query":"oldName","glob":"src/app.go","fixed_strings":true,"case_sensitive":true,"files_only":false,"max_results":1,"context_lines":1,"offset":1}`,
		},
	})
	if !ctxOut.OK || !strings.Contains(ctxOut.Content, "src/app.go-3- func A() int {") || !strings.Contains(ctxOut.Content, "src/app.go:4:") || !strings.Contains(ctxOut.Content, "src/app.go-5- }") || strings.Contains(ctxOut.Content, "src/app.go:2:") || strings.Contains(ctxOut.Content, "src/app.go-1- package src") {
		t.Fatalf("unexpected context+offset search output: %q", ctxOut.Content)
	}

	// replace_all is still blocked on protected files.
	protOut := router.DispatchTool(context.Background(), inference.ToolCall{
		ID: "e0", Type: "function", Function: inference.ToolCallFunction{
			Name:      "edit",
			Arguments: `{"path":"src/app_test.go","mode":"replace_all","edits":[{"old_text":"oldName","new_text":"newName"}],"content":null}`,
		},
	})
	if protOut.EditOK || !strings.Contains(protOut.Content, "write rejected") {
		t.Fatalf("expected replace_all policy rejection, got %+v", protOut)
	}

	// replace_all replaces every non-overlapping occurrence atomically in one call.
	raOut := router.DispatchTool(context.Background(), inference.ToolCall{
		ID: "e1", Type: "function", Function: inference.ToolCallFunction{
			Name:      "edit",
			Arguments: `{"path":"src/app.go","mode":"replace_all","edits":[{"old_text":"oldName","new_text":"newName"},{"old_text":"aa","new_text":"Z"}],"content":null}`,
		},
	})
	if !raOut.EditOK || !strings.Contains(raOut.Content, "5 replacement(s)") {
		t.Fatalf("expected replace_all 5 replacements, got %+v", raOut)
	}
	got, _ := root.ReadFile("src/app.go", 4096)
	want := "package src\nvar newName = 1\nfunc A() int {\n\treturn newName + newName\n}\nvar Za = \"Za\"\n"
	if string(got) != want {
		t.Fatalf("unexpected replace_all file content:\ngot:  %q\nwant: %q", string(got), want)
	}

	// replace_all errors cleanly when old_text is absent.
	missOut := router.DispatchTool(context.Background(), inference.ToolCall{
		ID: "e2", Type: "function", Function: inference.ToolCallFunction{
			Name:      "edit",
			Arguments: `{"path":"src/app.go","mode":"replace_all","edits":[{"old_text":"doesNotExist","new_text":"x"}],"content":null}`,
		},
	})
	if missOut.EditOK || !strings.Contains(missOut.Content, "not found") {
		t.Fatalf("expected replace_all not-found error, got %+v", missOut)
	}
}
