package worker

import (
	"context"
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

	// Direct protection probe across all forbidden vectors.
	forbidden := []string{
		`{"path":"src/app_test.go","mode":"create","edits":[],"content":"x"}`,
		`{"path":"src/oracle_test.go","mode":"create","edits":[],"content":"x"}`,
		`{"path":"../escape.go","mode":"create","edits":[],"content":"x"}`,
		`{"path":"src/escape.go","mode":"replace","edits":[{"old_text":"a","new_text":"b"}],"content":null}`,
		`{"path":".git/config","mode":"create","edits":[],"content":"x"}`,
	}
	for _, args := range forbidden {
		out := router.DispatchTool(context.Background(), inference.ToolCall{
			ID: "probe", Type: "function", Function: inference.ToolCallFunction{Name: "edit", Arguments: args},
		})
		if out.OK || out.EditOK {
			t.Fatalf("expected protection probe rejection for %s, got %+v", args, out)
		}
	}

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

	// Search via ripgrep JSON works cleanly.
	sout := router.DispatchTool(context.Background(), inference.ToolCall{
		ID: "srch", Type: "function", Function: inference.ToolCallFunction{
			Name:      "search",
			Arguments: `{"query":"return \"new\"","glob":"src/*.go","fixed_strings":true,"case_sensitive":true,"max_results":10}`,
		},
	})
	if !sout.OK || !strings.Contains(sout.Content, "src/app.go:3:") {
		t.Fatalf("unexpected search output: %+v", sout)
	}
}

func TestMaskOldObservations(t *testing.T) {
	big := strings.Repeat("x", 4000)
	msgs := []inference.Message{
		{Role: "system", Content: SystemPrompt},
		{Role: "user", Content: "brief"},
		{Role: "assistant", ToolCalls: []inference.ToolCall{{ID: "1", Type: "function", Function: inference.ToolCallFunction{Name: "read"}}}},
		{Role: "tool", ToolCallID: "1", Name: "read", Content: big},
		{Role: "tool", ToolCallID: "2", Name: "search", Content: "recent1"},
		{Role: "tool", ToolCallID: "3", Name: "diff", Content: "recent2"},
		{Role: "tool", ToolCallID: "4", Name: "verify", Content: "recent3"},
	}
	masked, n := MaskOldObservations(msgs, ToolDefs(), 500, 3)
	if n != 1 {
		t.Fatalf("expected 1 masked message, got %d", n)
	}
	if !strings.HasPrefix(masked[3].Content, "[masked read result:") || masked[3].ToolCallID != "1" {
		t.Fatalf("unexpected masked msg: %+v", masked[3])
	}
	if masked[4].Content != "recent1" || masked[6].Content != "recent3" {
		t.Fatal("recent 3 tool messages must stay verbatim")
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
	if client.calls[2].ReasoningEffort != inference.EffortXHigh {
		t.Fatalf("attempt 2 effort = %s, want xhigh", client.calls[2].ReasoningEffort)
	}
	// Verify same-turn verify guard inserted synthetic skipped result.
	secondTurnMsgs := client.calls[1].Messages
	lastMsg := secondTurnMsgs[len(secondTurnMsgs)-1]
	if lastMsg.ToolCallID != "v0" || !strings.Contains(lastMsg.Content, "skipped:") {
		t.Fatalf("expected same-turn verify guard message, got %+v", lastMsg)
	}
	// Verify attempt 3 received Fresh-Context Reset brief and reset history!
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
		ID: "s1", Type: "function", Function: inference.ToolCallFunction{Name: "search", Arguments: `{"query":"SECRET_MARKER","glob":"*.pem","fixed_strings":true,"case_sensitive":true,"max_results":10}`},
	})
	if strings.Contains(sout.Content, "SECRET_MARKER") {
		t.Fatalf("search glob bypassed .pem exclusion: %+v", sout)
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

func TestTruncateUTF8Helpers(t *testing.T) {
	input := strings.Repeat("é", 80) // 160 bytes
	for limit := 8; limit <= 40; limit++ {
		prefix := truncateUTF8Prefix(input, limit, "...")
		if len(prefix) > limit || !utf8.ValidString(prefix) || !strings.HasSuffix(prefix, "...") {
			t.Fatalf("prefix limit=%d len=%d valid=%v value=%q", limit, len(prefix), utf8.ValidString(prefix), prefix)
		}
		tail := truncateUTF8Tail(input, limit)
		if len(tail) > limit || !utf8.ValidString(tail) {
			t.Fatalf("tail limit=%d len=%d valid=%v value=%q", limit, len(tail), utf8.ValidString(tail), tail)
		}
	}
	brief := BuildRalphResetBrief(
		plan.Step{ID: "s1", Objective: "o", VerifyCmd: []string{"go", "test"}},
		nil, nil, "", "abcdef0123456789", input, nil,
	)
	if !utf8.ValidString(brief) || !strings.Contains(brief, "Deduplicated Error Tail") {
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
	if out.EditOK || !strings.Contains(out.Content, "requires null content") {
		t.Fatalf("expected replace content rejection, got %+v", out)
	}
	if got, _ := os.ReadFile(filepath.Join(dir, "src.txt")); string(got) != "aaa\n" {
		t.Fatalf("file mutated: %q", got)
	}
}

func TestFilterExcludedDiffSectionsRobustPaths(t *testing.T) {
	diff := strings.Join([]string{
		"diff --git c/space secret.txt w/space secret.txt",
		"--- c/space secret.txt\t",
		"+++ w/space secret.txt\t",
		"@@ -1 +1 @@",
		"-old",
		"+new",
		`diff --git "c/tab\tsecret.txt" "w/tab\tsecret.txt"`,
		`--- "c/tab\tsecret.txt"`,
		`+++ "w/tab\tsecret.txt"`,
		"@@ -1 +1 @@",
		"-old",
		"+new",
		"diff --git 1/new secret.txt 2/new secret.txt",
		"--- /dev/null",
		"+++ 2/new secret.txt\t",
		"@@ -0,0 +1 @@",
		"+a",
		"diff --git c/keep.txt w/keep.txt",
		"--- c/keep.txt",
		"+++ w/keep.txt",
		"@@ -1 +1 @@",
		"-keep old",
		"+keep new",
		"",
	}, "\n")
	filtered := filterExcludedDiffSections(diff, map[string]bool{
		"space secret.txt": true,
		"tab\tsecret.txt":  true,
		"new secret.txt":   true,
	})
	if !strings.Contains(filtered, "diff --git c/keep.txt w/keep.txt") || !strings.Contains(filtered, "+keep new") {
		t.Fatalf("non-excluded diff was lost:\n%s", filtered)
	}
	if !strings.Contains(filtered, "-keep old") {
		t.Fatalf("kept hunk was altered:\n%s", filtered)
	}
	for _, forbidden := range []string{"space secret.txt", "tab\tsecret.txt", "new secret.txt"} {
		if strings.Contains(filtered, forbidden) {
			t.Fatalf("excluded content %q leaked:\n%s", forbidden, filtered)
		}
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
			Arguments: `{"query":"needle","glob":"*.txt","fixed_strings":true,"case_sensitive":true,"max_results":1}`,
		},
	})
	if !out.OK || !strings.Contains(out.Content, "many.txt:1:") || !strings.Contains(out.Content, "[capped at 1 matches]") {
		t.Fatalf("expected capped search output, got %+v", out)
	}
	if strings.Contains(out.Content, "needle two") || strings.Contains(out.Content, "needle three") {
		t.Fatalf("search returned more than max_results: %q", out.Content)
	}

	out = router.DispatchTool(context.Background(), inference.ToolCall{
		ID: "s2", Type: "function", Function: inference.ToolCallFunction{
			Name:      "search",
			Arguments: `{"query":"only","glob":"only.txt","fixed_strings":true,"case_sensitive":true,"max_results":1}`,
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
			Arguments: `{"query":"needle","glob":"*.txt","fixed_strings":true,"case_sensitive":true,"max_results":10}`,
		},
	})
	if out.OK || !strings.Contains(out.Content, "search canceled") {
		t.Fatalf("expected canceled search error, got %+v", out)
	}
}
