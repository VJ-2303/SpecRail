package cli

import (
	"bytes"
	"context"
	jsonv2 "encoding/json/v2"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"unicode/utf8"

	"rail/internal/inference"
	"rail/internal/plan"
	"rail/internal/redact"
	"rail/internal/store"
	"rail/internal/verifier"
	"rail/internal/worker"
)

func TestSchemaCommand(t *testing.T) {
	var out, errBuf bytes.Buffer
	code := ExecuteIO([]string{"schema"}, &out, &errBuf)
	if code != ExitOK {
		t.Fatalf("schema exit=%d stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), `"additionalProperties": false`) {
		t.Fatalf("schema output missing closed object constraint:\n%s", out.String())
	}
}

func TestEscalationPacketBoundedAndRedacted(t *testing.T) {
	red := redact.New([]string{"MY_API_TOKEN=supersecretvalue99"})
	pkt := buildEscalationPacket(
		"run_abc",
		1,
		0,
		plan.Step{
			ID:             "jwt-middleware",
			Objective:      "Implement middleware with supersecretvalue99",
			Interfaces:     []string{"func Auth()"},
			Invariants:     []string{"Reject alg=none"},
			WritableGlobs:  []string{"internal/auth/**"},
			ProtectedGlobs: []string{"**/*_test.go"},
		},
		3,
		"xhigh",
		"max_attempts_exhausted",
		"1 file changed",
		strings.Repeat("+line supersecretvalue99\n", 500),
		[]string{"go", "test"},
		nil,
		"abcdef1234567890",
		strings.Repeat("FAIL supersecretvalue99\n", 500),
		[]worker.AttemptRecord{
			{AttemptNum: 1, Effort: "high", Outcome: "failed", Hypothesis: "try 1", ErrorHash: "abcdef1234567890"},
		},
		nil,
		red,
	)

	raw, err := marshalBoundedJSONWithExit(pkt, ExitPaused, red)
	if err != nil {
		t.Fatalf("marshalBoundedJSONWithExit: %v", err)
	}
	if len(raw) > maxStdoutBytes {
		t.Fatalf("escalation packet exceeded 12KB limit: %d", len(raw))
	}
	if strings.Contains(string(raw), "supersecretvalue99") {
		t.Fatalf("secret leaked into escalation packet: %s", string(raw))
	}
	var decoded EscalationPacket
	if err := jsonv2.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("escalation packet is not valid JSON: %v", err)
	}
	if !strings.HasPrefix(decoded.NextCmd, "rail resume run_abc --plan ") {
		t.Fatalf("unexpected next_cmd: %s", decoded.NextCmd)
	}
}

func TestRecoverStartupMarksInterrupted(t *testing.T) {
	tmp := t.TempDir()
	db, err := store.Open(filepath.Join(tmp, "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()

	if err := db.CreateRun(context.Background(), store.Run{
		RunID:         "run_interrupted",
		RequestID:     "req_1",
		PlanDigest:    "abc",
		RepoRoot:      tmp,
		BranchName:    "rail/run_interrupted",
		BaseCommit:    strings.Repeat("a", 40),
		CurrentCommit: strings.Repeat("a", 40),
		Status:        store.RunStatusRunning,
	}); err != nil {
		t.Fatal(err)
	}

	coord := &coordinator{db: db, redactor: redact.New(nil), stderr: &bytes.Buffer{}}
	if err := coord.recoverStartup(context.Background(), tmp); err != nil {
		t.Fatalf("recoverStartup: %v", err)
	}
	got, err := db.GetRun(context.Background(), "run_interrupted")
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != store.RunStatusPaused || got.PauseReason == nil || *got.PauseReason != store.PauseReasonInterrupted {
		t.Fatalf("expected paused/interrupted, got %+v", got)
	}
}

func TestRunCommand_InvalidPlanExitCode3(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(tmp, "cfg"))
	t.Setenv("XDG_STATE_HOME", filepath.Join(tmp, "state"))
	t.Setenv("XDG_CACHE_HOME", filepath.Join(tmp, "cache"))

	cfgDir := filepath.Join(tmp, "cfg", "rail")
	if err := os.MkdirAll(cfgDir, 0o700); err != nil {
		t.Fatal(err)
	}
	cfgTOML := `
schema_version = 1
[inference]
base_url = "http://127.0.0.1:8000/v1"
model_id = "test-model"
`
	if err := os.WriteFile(filepath.Join(cfgDir, "config.toml"), []byte(cfgTOML), 0o600); err != nil {
		t.Fatal(err)
	}
	badPlan := filepath.Join(tmp, "bad.json")
	if err := os.WriteFile(badPlan, []byte(`{"schema_version":99}`), 0o600); err != nil {
		t.Fatal(err)
	}

	var out, errBuf bytes.Buffer
	code := ExecuteIO([]string{"run", badPlan, "--json"}, &out, &errBuf)
	if code != ExitInvalidPlan {
		t.Fatalf("expected exit 3, got %d stdout=%s stderr=%s", code, out.String(), errBuf.String())
	}
	if !strings.Contains(out.String(), "unsupported_version") {
		t.Fatalf("expected batched validation errors, got: %s", out.String())
	}
}

func TestRecoverStartup_RepoScopedIsolation(t *testing.T) {
	tmp := t.TempDir()
	repoA := filepath.Join(tmp, "repoA")
	repoB := filepath.Join(tmp, "repoB")
	db, err := store.Open(filepath.Join(tmp, "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()

	for _, tc := range []struct{ id, req, repo string }{
		{"run_A", "req_A", repoA},
		{"run_B", "req_B", repoB},
	} {
		if err := db.CreateRun(context.Background(), store.Run{
			RunID:         tc.id,
			RequestID:     tc.req,
			PlanDigest:    "abc",
			RepoRoot:      tc.repo,
			BranchName:    "rail/" + tc.id,
			BaseCommit:    strings.Repeat("a", 40),
			CurrentCommit: strings.Repeat("a", 40),
			Status:        store.RunStatusRunning,
		}); err != nil {
			t.Fatal(err)
		}
	}

	coord := &coordinator{db: db, redactor: redact.New(nil), stderr: &bytes.Buffer{}}
	if err := coord.recoverStartup(context.Background(), repoB); err != nil {
		t.Fatalf("recoverStartup(repoB): %v", err)
	}
	gotA, _ := db.GetRun(context.Background(), "run_A")
	gotB, _ := db.GetRun(context.Background(), "run_B")
	if gotA.Status != store.RunStatusRunning {
		t.Fatalf("expected repoA run to remain running, got %+v", gotA)
	}
	if gotB.Status != store.RunStatusPaused {
		t.Fatalf("expected repoB run to be paused, got %+v", gotB)
	}
}

func TestPlanContainsSecretRejected(t *testing.T) {
	red := redact.New([]string{"CUSTOM_API_KEY=secretvalue12345"})
	raw := []byte(`{"schema_version":1,"goal":"use secretvalue12345"}`)
	has, err := planContainsSecret(raw, red)
	if err != nil || !has {
		t.Fatalf("expected secret detection true, got has=%v err=%v", has, err)
	}
	clean := []byte(`{"schema_version":1,"goal":"add middleware"}`)
	has, err = planContainsSecret(clean, red)
	if err != nil || has {
		t.Fatalf("expected clean plan false, got has=%v err=%v", has, err)
	}
}

func TestClampBytesUTF8SafeAndRedactedFallback(t *testing.T) {
	// Multi-byte UTF-8 rune ("é" = 2 bytes) must not be split mid-rune.
	s := strings.Repeat("é", 40)
	clamped := clampBytes(s, 31)
	if len(clamped) > 31 || !utf8.ValidString(clamped) {
		t.Fatalf("clamped invalid UTF-8 or exceeded maxBytes: len=%d valid=%v value=%q", len(clamped), utf8.ValidString(clamped), clamped)
	}
	if !strings.HasSuffix(clamped, "[truncated]") {
		t.Fatalf("expected truncation marker: %q", clamped)
	}

	red := redact.New([]string{"MY_SECRET=topsecretvalue99"})
	pkt := EscalationPacket{
		RunID:     "run_big",
		StepID:    "s1",
		Diff:      strings.Repeat("x topsecretvalue99 ", 500),
		ErrorTail: strings.Repeat("y topsecretvalue99 ", 500),
	}
	raw, err := marshalBoundedJSONWithExit(pkt, ExitPaused, red)
	if err != nil {
		t.Fatal(err)
	}
	if len(raw) > maxStdoutBytes {
		t.Fatalf("exceeded 12KB limit: %d", len(raw))
	}
	if strings.Contains(string(raw), "topsecretvalue99") {
		t.Fatalf("secret leaked in bounded fallback: %s", string(raw))
	}
}

func TestSeedStepStates_CarriesForwardBudgetsOnSameHash(t *testing.T) {
	tmp := t.TempDir()
	db, err := store.Open(filepath.Join(tmp, "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()

	step := plan.Step{
		ID:            "orig",
		Objective:     "obj",
		Interfaces:    []string{"func A()"},
		Invariants:    []string{"inv"},
		WritableGlobs: []string{"src/a.go"},
		VerifyCmd:     []string{"go", "test"},
	}
	p := &plan.Plan{SchemaVersion: 1, RequestID: "r1", BaseCommit: strings.Repeat("a", 40), Goal: "g", Steps: []plan.Step{step}}
	if err := db.CreateRun(context.Background(), store.Run{
		RunID: "run_carry", RequestID: "r1", PlanDigest: "d", RepoRoot: tmp,
		BranchName: "rail/run_carry", BaseCommit: p.BaseCommit, CurrentCommit: p.BaseCommit, Status: store.RunStatusPaused,
	}); err != nil {
		t.Fatal(err)
	}
	ah, _ := plan.ComputeAssignmentHash(step)
	rev1, _ := db.InsertPlanRevision(context.Background(), "run_carry", 1, "{}")
	coord := &coordinator{db: db, redactor: redact.New(nil), stderr: &bytes.Buffer{}}
	if err := coord.seedStepStates(context.Background(), "run_carry", rev1, p, 0, nil); err != nil {
		t.Fatal(err)
	}
	prevStates, _ := db.ListStepStatesForRevision(context.Background(), "run_carry", rev1)
	if len(prevStates) != 1 {
		t.Fatalf("expected 1 step state, got %d", len(prevStates))
	}
	if err := db.IncrementStepAttemptFailure(context.Background(), prevStates[0].StepPK, "eh1", 12.5); err != nil {
		t.Fatal(err)
	}
	if err := db.ExtendStepBudget(context.Background(), prevStates[0].StepPK, 60); err != nil {
		t.Fatal(err)
	}
	if err := db.SetStepProtectedHashes(context.Background(), prevStates[0].StepPK, `{"a.go":"abc"}`); err != nil {
		t.Fatal(err)
	}
	prevStates, _ = db.ListStepStatesForRevision(context.Background(), "run_carry", rev1)
	carry := map[string]store.StepState{ah: prevStates[0]}

	// Rename step.ID cosmetically -> same assignment_hash -> budgets, error hash, and protected hashes carried forward.
	p.Steps[0].ID = "cosmetic-rename"
	rev2, _ := db.InsertPlanRevision(context.Background(), "run_carry", 2, "{}")
	if err := coord.seedStepStates(context.Background(), "run_carry", rev2, p, 0, carry); err != nil {
		t.Fatal(err)
	}
	nextStates, _ := db.ListStepStatesForRevision(context.Background(), "run_carry", rev2)
	if len(nextStates) != 1 || nextStates[0].FailedAttempts != 1 || nextStates[0].ActiveElapsedS != 12.5 || nextStates[0].BudgetExtensionS != 60 {
		t.Fatalf("expected budgets carried forward on cosmetic rename, got %+v", nextStates)
	}
	if nextStates[0].LastErrorHash == nil || *nextStates[0].LastErrorHash != "eh1" {
		t.Fatalf("expected LastErrorHash carried forward, got %+v", nextStates[0].LastErrorHash)
	}
	if nextStates[0].ProtectedHashesJSON == nil || *nextStates[0].ProtectedHashesJSON != `{"a.go":"abc"}` {
		t.Fatalf("expected ProtectedHashesJSON carried forward, got %+v", nextStates[0].ProtectedHashesJSON)
	}
}

func TestFlagValidationExitCode3(t *testing.T) {
	cases := [][]string{
		{"run", "plan.json", "--wall-budget", "0s", "--json"},
		{"run", "plan.json", "--wall-budget", "-5s", "--json"},
		{"run", "plan.json", "--max-steps", "-1", "--json"},
		{"resume", "run_1", "--wall-budget", "0s", "--json"},
		{"resume", "run_1", "--extend-budget", "-10", "--json"},
		{"inspect", "run_1", "--attempt", "-1", "--json"},
		{"run", "--bogus-flag"},
	}
	for _, args := range cases {
		var out, errBuf bytes.Buffer
		code := ExecuteIO(args, &out, &errBuf)
		if code != ExitInvalidPlan {
			t.Errorf("args=%v got exit=%d want=%d stdout=%s stderr=%s", args, code, ExitInvalidPlan, out.String(), errBuf.String())
		}
	}
}

func TestHelpExitsZero(t *testing.T) {
	for _, args := range [][]string{{"--help"}, {"run", "--help"}, {"resume", "--help"}, {"inspect", "--help"}} {
		var out, errBuf bytes.Buffer
		code := ExecuteIO(args, &out, &errBuf)
		if code != ExitOK {
			t.Errorf("args=%v got exit=%d want=0 stderr=%s", args, code, errBuf.String())
		}
	}
}

func TestEscalationPacketStripsThinkTags(t *testing.T) {
	red := redact.New(nil)
	pkt := buildEscalationPacket(
		"run_t",
		1,
		0,
		plan.Step{ID: "s1", Objective: "obj", Invariants: []string{"inv"}},
		1,
		"high",
		"worker_blocked",
		"",
		"",
		nil,
		nil,
		"",
		"err",
		[]worker.AttemptRecord{
			{AttemptNum: 1, Effort: "high", Outcome: "blocked", Hypothesis: "<think>private chain of thought</think>visible note"},
		},
		&worker.BlockedSignal{
			Reason:    "contradictory_spec",
			Evidence:  "<think>secret scratch</think>spec conflict",
			Attempted: []string{"<think>hidden</think>checked file"},
		},
		red,
	)
	raw, err := marshalBoundedJSONWithExit(pkt, ExitPaused, red)
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	for _, leaked := range []string{"private chain of thought", "secret scratch", "<think>", "</think>"} {
		if strings.Contains(text, leaked) {
			t.Fatalf("reasoning leaked into escalation packet (%q): %s", leaked, text)
		}
	}
	if !strings.Contains(text, "visible note") || !strings.Contains(text, "spec conflict") {
		t.Fatalf("expected non-think content preserved: %s", text)
	}
}

func TestRunCheckEnv_MissingAPIKeyEnvFailsInferenceProbe(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(tmp, "cfg"))
	t.Setenv("XDG_STATE_HOME", filepath.Join(tmp, "state"))
	t.Setenv("XDG_CACHE_HOME", filepath.Join(tmp, "cache"))
	t.Setenv("UNSET_CUSTOM_RAIL_KEY_TEST", "")

	cfgDir := filepath.Join(tmp, "cfg", "rail")
	if err := os.MkdirAll(cfgDir, 0o700); err != nil {
		t.Fatal(err)
	}
	cfgTOML := `
schema_version = 1
[inference]
base_url = "http://127.0.0.1:8000/v1"
api_key_env = "UNSET_CUSTOM_RAIL_KEY_TEST"
model_id = "test-model"
`
	if err := os.WriteFile(filepath.Join(cfgDir, "config.toml"), []byte(cfgTOML), 0o600); err != nil {
		t.Fatal(err)
	}

	var out, errBuf bytes.Buffer
	code := ExecuteIO([]string{"check-env", "--json"}, &out, &errBuf)
	if code != ExitInfra {
		t.Fatalf("expected exit 4, got %d stdout=%s stderr=%s", code, out.String(), errBuf.String())
	}
	if !strings.Contains(out.String(), "inference_probe") || !strings.Contains(out.String(), "UNSET_CUSTOM_RAIL_KEY_TEST") {
		t.Fatalf("expected inference_probe failure mentioning missing env var, got: %s", out.String())
	}
}

func TestRecoverStartup_RootCommitCorruptMissingAndMismatch(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("XDG_STATE_HOME", filepath.Join(tmp, "state"))
	stateDir := filepath.Join(tmp, "state", "rail")
	wtBase := filepath.Join(stateDir, "worktrees")
	if err := os.MkdirAll(wtBase, 0o700); err != nil {
		t.Fatal(err)
	}

	db, err := store.Open(filepath.Join(stateDir, "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	coord := &coordinator{db: db, redactor: redact.New(nil), stderr: &bytes.Buffer{}}
	ctx := context.Background()

	// 1. Root commit (Parent == "") matches PendingCommit{ExpectedParentSHA: ""} -> finalized.
	rootWT := filepath.Join(wtBase, "run_root")
	if err := os.MkdirAll(rootWT, 0o755); err != nil {
		t.Fatal(err)
	}
	gitExec := func(dir string, args ...string) string {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@t",
			"GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@t",
		)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %v (%s)", args, err, string(out))
		}
		return strings.TrimSpace(string(out))
	}
	gitExec(rootWT, "init", "-b", "main")
	if err := os.WriteFile(filepath.Join(rootWT, "a.txt"), []byte("hello\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	gitExec(rootWT, "add", "a.txt")
	gitExec(rootWT, "commit", "-m", "root")
	rootHead := gitExec(rootWT, "rev-parse", "HEAD")
	rootTree := gitExec(rootWT, "rev-parse", "HEAD^{tree}")

	pJSON, _ := jsonv2.Marshal(plan.Plan{
		SchemaVersion: 1,
		RequestID:     "req_root",
		BaseCommit:    strings.Repeat("0", 40),
		Goal:          "root",
		Steps: []plan.Step{{
			ID: "s0", Objective: "o", Interfaces: []string{}, Invariants: []string{},
			WritableGlobs: []string{"a.txt"}, VerifyCmd: []string{"true"},
		}},
	})
	if err := db.CreateRun(ctx, store.Run{
		RunID: "run_root", RequestID: "req_root", PlanDigest: "d", RepoRoot: filepath.Join(tmp, "repoRoot"),
		BranchName: "rail/run_root", BaseCommit: strings.Repeat("0", 40), CurrentCommit: strings.Repeat("0", 40),
		Status: store.RunStatusRunning,
	}); err != nil {
		t.Fatal(err)
	}
	revID, err := db.InsertPlanRevision(ctx, "run_root", 1, string(pJSON))
	if err != nil {
		t.Fatal(err)
	}
	if err := db.UpsertStepState(ctx, store.StepState{
		StepPK: "run_root:" + itoa64(revID) + ":0", RunID: "run_root", RevisionID: revID,
		StepIndex: 0, StepID: "s0", AssignmentHash: "ah", Status: store.StepStatusActive,
	}); err != nil {
		t.Fatal(err)
	}
	if err := db.SetPendingCommit(ctx, "run_root", store.PendingCommit{
		ExpectedParentSHA: "",
		TreeSHA:           rootTree,
		StepID:            "s0",
		StepIndex:         0,
		CandidateHash:     "ch",
		ChangedPaths:      []string{"a.txt"},
	}); err != nil {
		t.Fatal(err)
	}
	if err := coord.recoverStartup(ctx, filepath.Join(tmp, "repoRoot")); err != nil {
		t.Fatalf("recoverStartup(root): %v", err)
	}
	gotRoot, _ := db.GetRun(ctx, "run_root")
	if gotRoot.Status != store.RunStatusSucceeded || gotRoot.CurrentCommit != rootHead || gotRoot.PendingCommitJSON != nil {
		t.Fatalf("expected root commit finalized succeeded, got %+v", gotRoot)
	}

	// 2. Corrupt pending_commit_json -> paused/reconciliation_mismatch.
	corruptJSON := "{not valid json"
	if err := db.CreateRun(ctx, store.Run{
		RunID: "run_corrupt", RequestID: "req_corrupt", PlanDigest: "d", RepoRoot: filepath.Join(tmp, "repoCorrupt"),
		BranchName: "rail/run_corrupt", BaseCommit: rootHead, CurrentCommit: rootHead,
		Status: store.RunStatusRunning, PendingCommitJSON: &corruptJSON,
	}); err != nil {
		t.Fatal(err)
	}
	if err := coord.recoverStartup(ctx, filepath.Join(tmp, "repoCorrupt")); err != nil {
		t.Fatalf("recoverStartup(corrupt): %v", err)
	}
	gotCorrupt, _ := db.GetRun(ctx, "run_corrupt")
	if gotCorrupt.Status != store.RunStatusPaused || gotCorrupt.PauseReason == nil || *gotCorrupt.PauseReason != pauseReasonReconciliationMismatch {
		t.Fatalf("expected %s for corrupt pending_commit_json, got %+v", pauseReasonReconciliationMismatch, gotCorrupt)
	}

	// 3. Missing worktree -> paused/reconciliation_mismatch.
	if err := db.CreateRun(ctx, store.Run{
		RunID: "run_missing_wt", RequestID: "req_missing", PlanDigest: "d", RepoRoot: filepath.Join(tmp, "repoMissing"),
		BranchName: "rail/run_missing_wt", BaseCommit: rootHead, CurrentCommit: rootHead,
		Status: store.RunStatusRunning,
	}); err != nil {
		t.Fatal(err)
	}
	if err := db.SetPendingCommit(ctx, "run_missing_wt", store.PendingCommit{
		ExpectedParentSHA: rootHead, TreeSHA: rootTree, StepID: "s0", StepIndex: 0,
	}); err != nil {
		t.Fatal(err)
	}
	if err := coord.recoverStartup(ctx, filepath.Join(tmp, "repoMissing")); err != nil {
		t.Fatalf("recoverStartup(missing wt): %v", err)
	}
	gotMissing, _ := db.GetRun(ctx, "run_missing_wt")
	if gotMissing.Status != store.RunStatusPaused || gotMissing.PauseReason == nil || *gotMissing.PauseReason != pauseReasonReconciliationMismatch {
		t.Fatalf("expected %s for missing worktree, got %+v", pauseReasonReconciliationMismatch, gotMissing)
	}
}

func TestMarshalBoundedJSONTrimsNewEscalationLists(t *testing.T) {
	red := redact.NewFromEnv()
	makeItems := func(prefix string, n int) []string {
		out := make([]string, n)
		for i := range out {
			out[i] = prefix + strings.Repeat("x", 180)
		}
		return out
	}
	pkt := EscalationPacket{
		RunID:          "run_big",
		StepID:         "s1",
		PauseReason:    "max_attempts_exhausted",
		ExitCode:       ExitPaused,
		Objective:      "obj",
		Interfaces:     makeItems("iface_", 20),
		WritableGlobs:  makeItems("write_", 20),
		ProtectedGlobs: makeItems("prot_", 20),
		OraclePaths:    makeItems("oracle_", 20),
		NextCmd:        "rail resume run_big",
	}
	raw, err := marshalBoundedJSONWithExit(pkt, ExitPaused, red)
	if err != nil {
		t.Fatalf("marshalBoundedJSONWithExit: %v", err)
	}
	if len(raw) > maxStdoutBytes {
		t.Fatalf("output exceeded %d bytes: %d", maxStdoutBytes, len(raw))
	}
	var decoded EscalationPacket
	if err := jsonv2.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("decode shrunk packet: %v", err)
	}
	if decoded.PauseReason != "max_attempts_exhausted" || len(decoded.Interfaces) != 2 || len(decoded.WritableGlobs) != 4 || len(decoded.ProtectedGlobs) != 4 || len(decoded.OraclePaths) != 4 {
		t.Fatalf("expected trimmed escalation packet instead of truncated summary, got pause=%q if=%d w=%d p=%d o=%d raw=%s",
			decoded.PauseReason, len(decoded.Interfaces), len(decoded.WritableGlobs), len(decoded.ProtectedGlobs), len(decoded.OraclePaths), string(raw))
	}
}

func TestBuildEscalationPacketLedgerSingleLineAndNewest(t *testing.T) {
	red := redact.NewFromEnv()
	step := plan.Step{ID: "s1", Objective: "o", WritableGlobs: []string{"a.go"}, VerifyCmd: []string{"true"}}
	attempts := make([]worker.AttemptRecord, 0, 12)
	for i := 1; i <= 12; i++ {
		attempts = append(attempts, worker.AttemptRecord{
			AttemptNum: i,
			Effort:     inference.EffortXHigh,
			Outcome:    verifier.OutcomeFailed,
			Hypothesis: "line1\nline2 " + strings.Repeat("h", 160),
			ErrorHash:  "0123456789abcdef",
		})
	}
	pkt := buildEscalationPacket("run_1", 1, 0, step, 12, "xhigh", "max_attempts_exhausted", "", "", nil, nil, "", "", attempts, nil, red)
	if len(pkt.AttemptLedger) == 0 {
		t.Fatal("expected non-empty AttemptLedger")
	}
	if !strings.HasPrefix(pkt.AttemptLedger[len(pkt.AttemptLedger)-1], "#12 ") {
		t.Fatalf("expected newest attempt #12 retained, got %+v", pkt.AttemptLedger)
	}
	for _, entry := range pkt.AttemptLedger {
		if strings.Contains(entry, "\n") {
			t.Fatalf("attempt ledger entry must be single-line: %q", entry)
		}
	}
}

func TestFilterRelevantFiles_PrioritizesWritableAndCapsProtected(t *testing.T) {
	pe, err := plan.NewPolicyEngine(plan.Step{
		ID:             "s1",
		Objective:      "o",
		WritableGlobs:  []string{"src/parser.py"},
		ProtectedGlobs: []string{"tests/**"},
		VerifyCmd:      []string{"true"},
	})
	if err != nil {
		t.Fatal(err)
	}
	all := []string{"src/parser.py", "docs/note.md"}
	for i := range 60 {
		all = append(all, "tests/fixture_"+itoa64(int64(i))+".toml")
	}
	got := filterRelevantFiles(all, pe, []plan.ContextItem{{Source: "docs/note.md:10", Statement: "s"}})
	if len(got) != 2+maxProtectedFilesInBrief {
		t.Fatalf("len=%d want %d: %v", len(got), 2+maxProtectedFilesInBrief, got)
	}
	if got[0] != "docs/note.md" || got[1] != "src/parser.py" {
		t.Fatalf("expected priority files first, got %v", got[:2])
	}
}

func itoa64(v int64) string {
	return strconv.FormatInt(v, 10)
}
