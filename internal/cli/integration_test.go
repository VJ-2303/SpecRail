package cli

import (
	"bytes"
	"context"
	jsonv2 "encoding/json/v2"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"rail/internal/config"
	"rail/internal/plan"
	"rail/internal/redact"
	"rail/internal/sandbox"
	"rail/internal/store"
	"rail/internal/verifier"
)

// Support Landlock self-reexec when integration tests run nested inside bwrap
// (where --disable-userns forces fallback from bwrap to Landlock).
func TestMain(m *testing.M) {
	if handled, code := sandbox.MaybeRunLandlockChild(); handled {
		os.Exit(code)
	}
	os.Exit(m.Run())
}

type sseScriptTurn struct {
	content   string
	reasoning string
	toolName  string
	toolArgs  string
	finish    string
}

type scriptedSSEServer struct {
	mu     sync.Mutex
	turns  []sseScriptTurn
	cursor int
	server *httptest.Server
}

func newScriptedSSEServer(t *testing.T, turns []sseScriptTurn) *scriptedSSEServer {
	t.Helper()
	s := &scriptedSSEServer{turns: turns}
	s.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/chat/completions" {
			http.NotFound(w, r)
			return
		}
		s.mu.Lock()
		if s.cursor >= len(s.turns) {
			s.mu.Unlock()
			http.Error(w, "no more scripted turns", http.StatusInternalServerError)
			return
		}
		turn := s.turns[s.cursor]
		s.cursor++
		callIdx := s.cursor
		s.mu.Unlock()

		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		flusher, _ := w.(http.Flusher)

		emit := func(payload map[string]any) {
			b, _ := jsonv2.Marshal(payload)
			_, _ = fmt.Fprintf(w, "data: %s\n\n", string(b))
			if flusher != nil {
				flusher.Flush()
			}
		}

		if turn.reasoning != "" {
			emit(map[string]any{
				"model": "scripted-model",
				"choices": []map[string]any{{
					"index": 0,
					"delta": map[string]any{"reasoning_content": turn.reasoning},
				}},
			})
		}
		if turn.content != "" {
			emit(map[string]any{
				"model": "scripted-model",
				"choices": []map[string]any{{
					"index": 0,
					"delta": map[string]any{"content": turn.content},
				}},
			})
		}
		if turn.toolName != "" {
			emit(map[string]any{
				"model": "scripted-model",
				"choices": []map[string]any{{
					"index": 0,
					"delta": map[string]any{
						"tool_calls": []map[string]any{{
							"index": 0,
							"id":    fmt.Sprintf("call_%d", callIdx),
							"type":  "function",
							"function": map[string]any{
								"name":      turn.toolName,
								"arguments": turn.toolArgs,
							},
						}},
					},
				}},
			})
		}
		finish := turn.finish
		if finish == "" {
			if turn.toolName != "" {
				finish = "tool_calls"
			} else {
				finish = "stop"
			}
		}
		emit(map[string]any{
			"model": "scripted-model",
			"choices": []map[string]any{{
				"index":         0,
				"delta":         map[string]any{},
				"finish_reason": finish,
			}},
		})
		emit(map[string]any{
			"model":   "scripted-model",
			"choices": []map[string]any{},
			"usage": map[string]any{
				"prompt_tokens":     100,
				"completion_tokens": 20,
				"completion_tokens_details": map[string]any{
					"reasoning_tokens": 10,
				},
			},
		})
		_, _ = fmt.Fprint(w, "data: [DONE]\n\n")
		if flusher != nil {
			flusher.Flush()
		}
	}))
	t.Cleanup(s.server.Close)
	return s
}

func requireSandbox(t *testing.T) {
	t.Helper()
	cacheBase := filepath.Join(t.TempDir(), "cache")
	rep := sandbox.ProbeEnv(context.Background(), cacheBase, 1<<30, nil)
	if !rep.OK {
		t.Skipf("sandbox unavailable on this host: backend=%s", rep.SelectedBackend)
	}
}

func setupIsolatedXDG(t *testing.T, baseURL, apiKeyEnv string) string {
	t.Helper()
	root := t.TempDir()
	cfgHome := filepath.Join(root, "cfg")
	stateHome := filepath.Join(root, "state")
	cacheHome := filepath.Join(root, "cache")
	t.Setenv("XDG_CONFIG_HOME", cfgHome)
	t.Setenv("XDG_STATE_HOME", stateHome)
	t.Setenv("XDG_CACHE_HOME", cacheHome)

	cfgDir := filepath.Join(cfgHome, "rail")
	if err := os.MkdirAll(cfgDir, 0o700); err != nil {
		t.Fatal(err)
	}
	var keyLine string
	if apiKeyEnv != "" {
		keyLine = fmt.Sprintf("api_key_env = %q\n", apiKeyEnv)
	}
	cfgTOML := fmt.Sprintf(`
schema_version = 1

[inference]
base_url = %q
%smodel_id = "scripted-model"
timeout_s = 30
attempt1_reasoning_effort = "high"
retry_reasoning_effort = "xhigh"

[budgets]
max_failed_attempts = 2
step_active_budget_s = 60
max_idle_turns = 3
cache_max_bytes = 1073741824
`, baseURL, keyLine)
	if err := os.WriteFile(filepath.Join(cfgDir, "config.toml"), []byte(cfgTOML), 0o600); err != nil {
		t.Fatal(err)
	}
	return root
}

func runGitTest(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(),
		"GIT_AUTHOR_NAME=rail-test", "GIT_AUTHOR_EMAIL=test@rail.local",
		"GIT_COMMITTER_NAME=rail-test", "GIT_COMMITTER_EMAIL=test@rail.local",
	)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
	}
	return strings.TrimSpace(string(out))
}

func createTestRepo(t *testing.T, files map[string]string, ignoredFiles map[string]string) (repoDir, baseSHA string) {
	t.Helper()
	repoDir = t.TempDir()
	for rel, content := range files {
		full := filepath.Join(repoDir, rel)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	runGitTest(t, repoDir, "init", "-b", "main")
	runGitTest(t, repoDir, "config", "user.name", "rail-test")
	runGitTest(t, repoDir, "config", "user.email", "test@rail.local")
	runGitTest(t, repoDir, "add", ".")
	runGitTest(t, repoDir, "commit", "-m", "initial")
	baseSHA = runGitTest(t, repoDir, "rev-parse", "HEAD")

	for rel, content := range ignoredFiles {
		full := filepath.Join(repoDir, rel)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return repoDir, baseSHA
}

func writePlanFile(t *testing.T, p plan.Plan) string {
	t.Helper()
	raw, err := jsonv2.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "plan.json")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func mustLoadCoord(t *testing.T, repoRoot string, stderr *bytes.Buffer) *coordinator {
	t.Helper()
	cfgPath, err := config.DefaultConfigPath()
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(cfgPath, repoRoot)
	if err != nil {
		t.Fatal(err)
	}
	apiKey, err := cfg.ResolveAPIKey()
	if err != nil {
		t.Fatal(err)
	}
	coord, err := newCoordinator(cfg, apiKey, nil, stderr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = coord.close() })
	return coord
}

func runNewPlanForTest(t *testing.T, coord *coordinator, repoDir, planPath string, maxSteps int) (int, any) {
	t.Helper()
	rawPlan, err := os.ReadFile(planPath)
	if err != nil {
		t.Fatal(err)
	}
	p, ve := plan.ParseAndValidate(rawPlan)
	if ve != nil {
		t.Fatalf("ParseAndValidate: %v", ve)
	}
	return coord.runNewParsed(context.Background(), context.Background(), repoDir, rawPlan, p, maxSteps)
}

func TestIntegration_FullTwoStepWithOracleAndWorktreeInclude(t *testing.T) {
	requireSandbox(t)
	const secretVal = "INTEGRATION_CUSTOM_SECRET_98765"
	t.Setenv("MY_RAIL_CUSTOM_CRED", secretVal)

	repoDir, baseSHA := createTestRepo(t, map[string]string{
		".gitignore":       ".env\n",
		".worktreeinclude": ".env\n",
		"src/one.txt":      "pending\n",
		"src/two.txt":      "pending\n",
		"protected.txt":    "locked\n",
	}, map[string]string{
		".env": "API_TOKEN=" + secretVal + "\n",
	})

	editStep1Args, _ := jsonv2.Marshal(map[string]any{
		"path":    "src/one.txt",
		"mode":    "replace",
		"edits":   []map[string]string{{"old_text": "pending", "new_text": "done-one"}},
		"content": nil,
	})
	editStep2Args, _ := jsonv2.Marshal(map[string]any{
		"path":    "src/two.txt",
		"mode":    "replace",
		"edits":   []map[string]string{{"old_text": "pending", "new_text": "done-two"}},
		"content": nil,
	})
	verifyArgs := `{"command_id":null,"timeout_sec":null}`

	srv := newScriptedSSEServer(t, []sseScriptTurn{
		{reasoning: "secret thought " + secretVal, content: "updating step 1", toolName: "edit", toolArgs: string(editStep1Args)},
		{reasoning: "verify step 1", toolName: "verify", toolArgs: verifyArgs},
		{reasoning: "secret thought 2 " + secretVal, content: "updating step 2", toolName: "edit", toolArgs: string(editStep2Args)},
		{reasoning: "verify step 2", toolName: "verify", toolArgs: verifyArgs},
	})
	setupIsolatedXDG(t, srv.server.URL+"/v1", "MY_RAIL_CUSTOM_CRED")

	p := plan.Plan{
		SchemaVersion: 1,
		RequestID:     "req_int_two_step",
		BaseCommit:    baseSHA,
		Goal:          "Complete two steps with oracle tests and .worktreeinclude",
		Steps: []plan.Step{
			{
				ID:             "step-one",
				Objective:      "Update src/one.txt to done-one",
				Interfaces:     []string{"src/one.txt"},
				Invariants:     []string{"Matches oracle/one.txt"},
				WritableGlobs:  []string{"src/one.txt"},
				ProtectedGlobs: []string{"protected.txt"},
				VerifyCmd:      []string{"cmp", "-s", "src/one.txt", "oracle/one.txt"},
				OracleTests:    []plan.OracleTest{{Path: "oracle/one.txt", Content: "done-one\n"}},
			},
			{
				ID:             "step-two",
				Objective:      "Update src/two.txt to done-two",
				Interfaces:     []string{"src/two.txt"},
				Invariants:     []string{"Matches oracle/two.txt"},
				WritableGlobs:  []string{"src/two.txt"},
				ProtectedGlobs: []string{"protected.txt"},
				VerifyCmd:      []string{"cmp", "-s", "src/two.txt", "oracle/two.txt"},
				OracleTests:    []plan.OracleTest{{Path: "oracle/two.txt", Content: "done-two\n"}},
			},
		},
	}
	planPath := writePlanFile(t, p)

	var stderr bytes.Buffer
	coord := mustLoadCoord(t, repoDir, &stderr)
	code, payload := runNewPlanForTest(t, coord, repoDir, planPath, 0)
	if code != ExitOK {
		t.Fatalf("expected exit 0, got %d payload=%+v stderr=%s", code, payload, stderr.String())
	}
	summary, ok := payload.(RunSummary)
	if !ok {
		t.Fatalf("expected RunSummary, got %T", payload)
	}
	if len(summary.CommittedSHAs) != 2 {
		t.Fatalf("expected 2 committed SHAs, got %v", summary.CommittedSHAs)
	}
	if !strings.HasPrefix(summary.Branch, "rail/"+summary.RunID) {
		t.Fatalf("unexpected branch %q", summary.Branch)
	}

	// Verify stdout summary is bounded and secret-free.
	outBytes, err := marshalBoundedJSONWithExit(summary, code, coord.redactor)
	if err != nil {
		t.Fatal(err)
	}
	if len(outBytes) > maxStdoutBytes || strings.Contains(string(outBytes), secretVal) {
		t.Fatalf("bad stdout summary: len=%d body=%s", len(outBytes), string(outBytes))
	}

	// Verify .env copied to worktree, NOT committed on branch, and oracle files committed.
	stateDir, _ := config.StateDir()
	wtEnv := filepath.Join(stateDir, "worktrees", summary.RunID, ".env")
	if b, err := os.ReadFile(wtEnv); err != nil || !strings.Contains(string(b), secretVal) {
		t.Fatalf("expected .env copied into worktree, err=%v", err)
	}
	committedFiles := runGitTest(t, repoDir, "ls-tree", "-r", "--name-only", summary.Branch)
	if slices.Contains(strings.Split(strings.TrimSpace(committedFiles), "\n"), ".env") {
		t.Fatalf(".env must NOT be committed on branch:\n%s", committedFiles)
	}
	for _, want := range []string{"src/one.txt", "src/two.txt", "oracle/one.txt", "oracle/two.txt"} {
		if !strings.Contains(committedFiles, want) {
			t.Fatalf("expected %s committed on branch:\n%s", want, committedFiles)
		}
	}

	// Verify all artifact sinks exist and contain zero leaked secret.
	runsDir, _ := config.RunsDir()
	runDir := filepath.Join(runsDir, summary.RunID)
	for _, rel := range []string{"events.jsonl", "conversation.json", "attempts/step-0-rev-1-att-1.diff", "attempts/step-0-rev-1-att-1.json", "attempts/step-1-rev-1-att-1.diff", "attempts/step-1-rev-1-att-1.json"} {
		data, err := os.ReadFile(filepath.Join(runDir, rel))
		if err != nil {
			t.Fatalf("missing artifact %s: %v", rel, err)
		}
		if strings.Contains(string(data), secretVal) {
			t.Fatalf("secret leaked into artifact %s: %s", rel, string(data))
		}
	}
	if !strings.Contains(stderr.String(), "pre-edit: red") {
		t.Fatalf("expected pre-edit: red milestone on stderr, got:\n%s", stderr.String())
	}
	if strings.Contains(stderr.String(), secretVal) || strings.Contains(stderr.String(), "secret thought") {
		t.Fatalf("secret or reasoning leaked to stderr:\n%s", stderr.String())
	}
}

func TestIntegration_MaxStepsPauseAndResume(t *testing.T) {
	requireSandbox(t)
	repoDir, baseSHA := createTestRepo(t, map[string]string{
		"a.txt": "old\n",
		"b.txt": "old\n",
	}, nil)
	editA, _ := jsonv2.Marshal(map[string]any{
		"path": "a.txt", "mode": "replace",
		"edits": []map[string]string{{"old_text": "old", "new_text": "newA"}}, "content": nil,
	})
	editB, _ := jsonv2.Marshal(map[string]any{
		"path": "b.txt", "mode": "replace",
		"edits": []map[string]string{{"old_text": "old", "new_text": "newB"}}, "content": nil,
	})
	srv := newScriptedSSEServer(t, []sseScriptTurn{
		{toolName: "edit", toolArgs: string(editA)},
		{toolName: "verify", toolArgs: `{"command_id":null,"timeout_sec":null}`},
		{toolName: "edit", toolArgs: string(editB)},
		{toolName: "verify", toolArgs: `{"command_id":null,"timeout_sec":null}`},
	})
	setupIsolatedXDG(t, srv.server.URL+"/v1", "")

	planPath := writePlanFile(t, plan.Plan{
		SchemaVersion: 1, RequestID: "req_max_steps", BaseCommit: baseSHA, Goal: "two steps",
		Steps: []plan.Step{
			{ID: "s1", Objective: "set a", Interfaces: []string{}, Invariants: []string{}, WritableGlobs: []string{"a.txt"}, VerifyCmd: []string{"grep", "-qx", "newA", "a.txt"}},
			{ID: "s2", Objective: "set b", Interfaces: []string{}, Invariants: []string{}, WritableGlobs: []string{"b.txt"}, VerifyCmd: []string{"grep", "-qx", "newB", "b.txt"}},
		},
	})

	var stderr bytes.Buffer
	coord := mustLoadCoord(t, repoDir, &stderr)
	code, payload := runNewPlanForTest(t, coord, repoDir, planPath, 1)
	if code != ExitBudget {
		t.Fatalf("expected exit 5, got %d payload=%+v", code, payload)
	}
	s1 := payload.(RunSummary)
	if s1.PauseReason != "max_steps_reached" || s1.ActiveStep != 1 || len(s1.CommittedSHAs) != 1 {
		t.Fatalf("unexpected pause summary: %+v", s1)
	}

	code, payload = coord.resumeRun(context.Background(), context.Background(), s1.RunID, "", 0)
	if code != ExitOK {
		t.Fatalf("expected resume exit 0, got %d payload=%+v stderr=%s", code, payload, stderr.String())
	}
	s2 := payload.(RunSummary)
	if s2.ActiveStep != 2 || len(s2.CommittedSHAs) != 2 || s2.CommittedSHAs[0] != s1.CommittedSHAs[0] || s2.CommittedSHAs[1] != s2.CurrentCommit || s2.Usage == nil {
		t.Fatalf("unexpected resumed summary: %+v", s2)
	}
}

func TestIntegration_EscalationPacketResumeRenameAndObjectiveChangeAndInspect(t *testing.T) {
	requireSandbox(t)
	const secretVal = "ESC_CUSTOM_SECRET_55443322"
	t.Setenv("ESC_SECRET_ENV_VAR", secretVal)

	repoDir, baseSHA := createTestRepo(t, map[string]string{
		".gitignore":       ".env\n",
		".worktreeinclude": ".env\n",
		"work.txt":         "init\n",
		"guard.txt":        "untouched\n",
	}, map[string]string{
		".env": "TOKEN=" + secretVal + "\n",
	})

	badEdit, _ := jsonv2.Marshal(map[string]any{
		"path": "work.txt", "mode": "replace",
		"edits": []map[string]string{{"old_text": "init", "new_text": "wrong-" + secretVal}}, "content": nil,
	})
	goodEdit, _ := jsonv2.Marshal(map[string]any{
		"path": "work.txt", "mode": "replace",
		"edits": []map[string]string{{"old_text": "init", "new_text": "right"}}, "content": nil,
	})

	srv := newScriptedSSEServer(t, []sseScriptTurn{
		// Initial run: 2 failed attempts (max_failed_attempts=2) -> exit 2 escalation.
		{reasoning: "TOP_SECRET_COT_ALPHA", content: "attempt one " + secretVal, toolName: "edit", toolArgs: string(badEdit)},
		{reasoning: "TOP_SECRET_COT_BETA", toolName: "verify", toolArgs: `{"command_id":null,"timeout_sec":null}`},
		{reasoning: "TOP_SECRET_COT_GAMMA", content: "attempt two", toolName: "verify", toolArgs: `{"command_id":null,"timeout_sec":null}`},
		// Modified-objective resume: edit from reset checkpoint -> verify passes -> exit 0.
		{reasoning: "fresh attempt", content: "fix work.txt", toolName: "edit", toolArgs: string(goodEdit)},
		{toolName: "verify", toolArgs: `{"command_id":null,"timeout_sec":null}`},
	})
	setupIsolatedXDG(t, srv.server.URL+"/v1", "ESC_SECRET_ENV_VAR")

	basePlan := plan.Plan{
		SchemaVersion: 1, RequestID: "req_esc", BaseCommit: baseSHA, Goal: "make work.txt right",
		Steps: []plan.Step{{
			ID: "step-orig", Objective: "Write right into work.txt", Interfaces: []string{}, Invariants: []string{"guard intact"},
			WritableGlobs: []string{"work.txt"}, ProtectedGlobs: []string{"guard.txt"},
			VerifyCmd: []string{"grep", "-qx", "right", "work.txt"},
		}},
	}
	planPath := writePlanFile(t, basePlan)

	var stderr bytes.Buffer
	coord := mustLoadCoord(t, repoDir, &stderr)
	code, payload := runNewPlanForTest(t, coord, repoDir, planPath, 0)
	if code != ExitPaused {
		t.Fatalf("expected exit 2 escalation, got %d payload=%+v stderr=%s", code, payload, stderr.String())
	}
	pkt, ok := payload.(EscalationPacket)
	if !ok {
		t.Fatalf("expected EscalationPacket, got %T", payload)
	}
	pktRaw, err := marshalBoundedJSONWithExit(pkt, code, coord.redactor)
	if err != nil {
		t.Fatal(err)
	}
	if len(pktRaw) > maxStdoutBytes {
		t.Fatalf("escalation exceeded 12KB: %d", len(pktRaw))
	}
	pktStr := string(pktRaw)
	for _, forbidden := range []string{secretVal, "TOP_SECRET_COT_ALPHA", "TOP_SECRET_COT_BETA", "TOP_SECRET_COT_GAMMA", "reasoning_content", ".env"} {
		if strings.Contains(pktStr, forbidden) {
			t.Fatalf("forbidden content %q leaked in escalation packet:\n%s", forbidden, pktStr)
		}
	}

	// Resume with cosmetic rename (same assignment_hash) -> budget preserved (still 2/2 -> immediate exit 2, zero new SSE calls).
	renamedPlan := basePlan
	renamedPlan.Steps = []plan.Step{basePlan.Steps[0]}
	renamedPlan.Steps[0].ID = "step-renamed"
	renamedPath := writePlanFile(t, renamedPlan)
	code, payload = coord.resumeRun(context.Background(), context.Background(), pkt.RunID, renamedPath, 0)
	if code != ExitPaused {
		t.Fatalf("expected cosmetic rename to keep exhausted budget and exit 2, got %d payload=%+v", code, payload)
	}
	rev2States, err := coord.db.ListStepStatesForRevision(context.Background(), pkt.RunID, 2)
	if err != nil || len(rev2States) != 1 || rev2States[0].FailedAttempts != 2 {
		t.Fatalf("expected FailedAttempts=2 preserved on rev2, got err=%v states=%+v", err, rev2States)
	}

	// Tamper with protected file guard.txt while assignment_hash is unchanged -> resume must pause with scope_violation.
	stateDir, _ := config.StateDir()
	wtGuard := filepath.Join(stateDir, "worktrees", pkt.RunID, "guard.txt")
	if err := os.WriteFile(wtGuard, []byte("tampered\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	code, payload = coord.resumeRun(context.Background(), context.Background(), pkt.RunID, "", 0)
	if code != ExitPaused {
		t.Fatalf("expected exit 2 on protected hash tampering, got %d payload=%+v", code, payload)
	}
	tamperPkt, ok := payload.(EscalationPacket)
	if !ok || tamperPkt.PauseReason != "scope_violation" || !strings.Contains(tamperPkt.ErrorTail, "protected_hash_mismatch") {
		t.Fatalf("expected scope_violation protected_hash_mismatch, got %+v", payload)
	}
	// Restore guard.txt so modified-objective test proceeds cleanly.
	if err := os.WriteFile(wtGuard, []byte("untouched\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	// Resume with modified objective -> diff archived, worktree reset to checkpoint, completes exit 0.
	modPlan := renamedPlan
	modPlan.Steps = []plan.Step{renamedPlan.Steps[0]}
	modPlan.Steps[0].Objective = "Write exact string right into work.txt"
	modPath := writePlanFile(t, modPlan)
	code, payload = coord.resumeRun(context.Background(), context.Background(), pkt.RunID, modPath, 0)
	if code != ExitOK {
		t.Fatalf("expected modified-objective resume exit 0, got %d payload=%+v stderr=%s", code, payload, stderr.String())
	}
	runsDir, _ := config.RunsDir()
	archivePath := filepath.Join(runsDir, pkt.RunID, "archives", "rev-3-reset.diff")
	archData, err := os.ReadFile(archivePath)
	if err != nil {
		t.Fatalf("expected reset archive at %s: %v", archivePath, err)
	}
	if strings.Contains(string(archData), secretVal) {
		t.Fatalf("secret leaked in reset archive:\n%s", string(archData))
	}

	// runInspect paginated diff + report retrieval and missing --attempt error.
	var iOut, iErr bytes.Buffer
	code = ExecuteIO([]string{"inspect", pkt.RunID, "--attempt", "1", "--page", "1", "--page-size", "10", "--json"}, &iOut, &iErr)
	if code != ExitOK {
		t.Fatalf("inspect exit=%d stderr=%s stdout=%s", code, iErr.String(), iOut.String())
	}
	if strings.Contains(iOut.String(), secretVal) {
		t.Fatalf("secret leaked in inspect output: %s", iOut.String())
	}
	var insp map[string]any
	if err := jsonv2.Unmarshal(iOut.Bytes(), &insp); err != nil {
		t.Fatalf("inspect invalid JSON: %v", err)
	}
	if insp["diff_excerpt"] == "" || insp["report_excerpt"] == "" {
		t.Fatalf("expected non-empty diff/report excerpts, got: %+v", insp)
	}

	iOut.Reset()
	iErr.Reset()
	code = ExecuteIO([]string{"inspect", pkt.RunID, "--attempt", "99", "--json"}, &iOut, &iErr)
	if code != ExitInvalidPlan {
		t.Fatalf("expected exit 3 for missing attempt, got %d stdout=%s stderr=%s", code, iOut.String(), iErr.String())
	}
}

func TestIntegration_CrashMid2PCRecovery(t *testing.T) {
	setupIsolatedXDG(t, "http://127.0.0.1:1/v1", "")
	stateDir, err := config.StateDir()
	if err != nil {
		t.Fatal(err)
	}
	db, err := store.Open(filepath.Join(stateDir, "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	coord := &coordinator{db: db, redactor: redact.New(nil), stderr: &bytes.Buffer{}}
	ctx := context.Background()

	makeCase := func(runID, repoSuffix string, commitOnWT bool, mismatch bool) (repoDir, baseSHA, headSHA string) {
		t.Helper()
		repoDir, baseSHA = createTestRepo(t, map[string]string{"f.txt": "base\n"}, nil)
		wtPath := filepath.Join(stateDir, "worktrees", runID)
		runGitTest(t, repoDir, "worktree", "add", "-b", "rail/"+runID, wtPath, baseSHA)
		headSHA = baseSHA
		treeSHA := runGitTest(t, wtPath, "rev-parse", "HEAD^{tree}")
		if commitOnWT {
			if err := os.WriteFile(filepath.Join(wtPath, "f.txt"), []byte("step1\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			runGitTest(t, wtPath, "add", "f.txt")
			runGitTest(t, wtPath, "commit", "-m", "step1")
			headSHA = runGitTest(t, wtPath, "rev-parse", "HEAD")
			treeSHA = runGitTest(t, wtPath, "rev-parse", "HEAD^{tree}")
		}
		if mismatch {
			treeSHA = strings.Repeat("f", 40)
		}
		pRaw, _ := jsonv2.Marshal(plan.Plan{
			SchemaVersion: 1, RequestID: "req_" + repoSuffix, BaseCommit: baseSHA, Goal: "g",
			Steps: []plan.Step{{
				ID: "s0", Objective: "o", Interfaces: []string{}, Invariants: []string{},
				WritableGlobs: []string{"f.txt"}, VerifyCmd: []string{"true"},
			}},
		})
		if err := db.CreateRun(ctx, store.Run{
			RunID: runID, RequestID: "req_" + repoSuffix, PlanDigest: "d", RepoRoot: repoDir,
			BranchName: "rail/" + runID, BaseCommit: baseSHA, CurrentCommit: baseSHA, Status: store.RunStatusRunning,
		}); err != nil {
			t.Fatal(err)
		}
		revID, err := db.InsertPlanRevision(ctx, runID, 1, string(pRaw))
		if err != nil {
			t.Fatal(err)
		}
		if err := db.UpsertStepState(ctx, store.StepState{
			StepPK: fmt.Sprintf("%s:%d:0", runID, revID), RunID: runID, RevisionID: revID,
			StepIndex: 0, StepID: "s0", AssignmentHash: "ah", Status: store.StepStatusActive,
		}); err != nil {
			t.Fatal(err)
		}
		if err := db.SetPendingCommit(ctx, runID, store.PendingCommit{
			ExpectedParentSHA: baseSHA, TreeSHA: treeSHA, StepID: "s0", StepIndex: 0, CandidateHash: "ch", ChangedPaths: []string{"f.txt"},
		}); err != nil {
			t.Fatal(err)
		}
		return repoDir, baseSHA, headSHA
	}

	// 1. Committed HEAD triplet matches pending_commit_json -> finalized succeeded.
	repo1, _, head1 := makeCase("run_2pc_finalize", "fin", true, false)
	if err := coord.recoverStartup(ctx, repo1); err != nil {
		t.Fatal(err)
	}
	r1, _ := db.GetRun(ctx, "run_2pc_finalize")
	if r1.Status != store.RunStatusSucceeded || r1.CurrentCommit != head1 || r1.PendingCommitJSON != nil {
		t.Fatalf("expected finalized succeeded run, got %+v", r1)
	}

	// 2. Uncommitted HEAD == parent -> cleared, paused interrupted.
	repo2, base2, _ := makeCase("run_2pc_clear", "clr", false, false)
	if err := coord.recoverStartup(ctx, repo2); err != nil {
		t.Fatal(err)
	}
	r2, _ := db.GetRun(ctx, "run_2pc_clear")
	if r2.Status != store.RunStatusPaused || r2.PendingCommitJSON != nil || r2.CurrentCommit != base2 {
		t.Fatalf("expected cleared pending commit and paused run, got %+v", r2)
	}

	// 3. Mismatched HEAD -> reconciliation_mismatch pause WITHOUT force-reset.
	repo3, _, head3 := makeCase("run_2pc_mismatch", "mis", true, true)
	if err := coord.recoverStartup(ctx, repo3); err != nil {
		t.Fatal(err)
	}
	r3, _ := db.GetRun(ctx, "run_2pc_mismatch")
	if r3.Status != store.RunStatusPaused || r3.PauseReason == nil || *r3.PauseReason != verifier.PauseReconciliationMismatch {
		t.Fatalf("expected %s pause, got %+v", verifier.PauseReconciliationMismatch, r3)
	}
	wt3 := filepath.Join(stateDir, "worktrees", "run_2pc_mismatch")
	if got := runGitTest(t, wt3, "rev-parse", "HEAD"); got != head3 {
		t.Fatalf("recoverStartup must never force-reset worktree: head=%s want=%s", got, head3)
	}
}

func TestIntegration_SubprocessSchemaAndInvalidPlan(t *testing.T) {
	tmp := t.TempDir()
	binPath := filepath.Join(tmp, "rail")
	build := exec.Command("go", "build", "-o", binPath, "../../cmd/rail")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("go build rail failed: %v\n%s", err, string(out))
	}

	env := append(os.Environ(),
		"XDG_CONFIG_HOME="+filepath.Join(tmp, "cfg"),
		"XDG_STATE_HOME="+filepath.Join(tmp, "state"),
		"XDG_CACHE_HOME="+filepath.Join(tmp, "cache"),
	)
	cfgDir := filepath.Join(tmp, "cfg", "rail")
	if err := os.MkdirAll(cfgDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cfgDir, "config.toml"), []byte("schema_version = 1\n[inference]\nbase_url = \"http://127.0.0.1:1/v1\"\nmodel_id = \"m\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	schemaCmd := exec.Command(binPath, "schema")
	schemaCmd.Env = env
	schemaOut, err := schemaCmd.Output()
	if err != nil {
		t.Fatalf("rail schema failed: %v", err)
	}
	if !strings.Contains(string(schemaOut), `"additionalProperties": false`) {
		t.Fatalf("unexpected schema output:\n%s", string(schemaOut))
	}

	badPlan := filepath.Join(tmp, "bad.json")
	if err := os.WriteFile(badPlan, []byte(`{"schema_version": 2}`), 0o600); err != nil {
		t.Fatal(err)
	}
	runCmd := exec.Command(binPath, "run", badPlan, "--json")
	runCmd.Env = env
	out, err := runCmd.Output()
	exitErr, ok := err.(*exec.ExitError)
	if !ok || exitErr.ExitCode() != ExitInvalidPlan {
		t.Fatalf("expected exit 3, got err=%v out=%s", err, string(out))
	}
	var summary RunSummary
	if uerr := jsonv2.Unmarshal(out, &summary); uerr != nil {
		t.Fatalf("invalid JSON from rail run: %v\n%s", uerr, string(out))
	}
	if summary.ExitCode != ExitInvalidPlan || len(summary.Errors) == 0 {
		t.Fatalf("unexpected invalid plan summary: %+v", summary)
	}
}
