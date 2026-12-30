package cli

import (
	"bytes"
	"context"
	jsonv2 "encoding/json/v2"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"rail/internal/plan"
	"rail/internal/redact"
	"rail/internal/store"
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
		plan.Step{
			ID:         "jwt-middleware",
			Objective:  "Implement middleware with supersecretvalue99",
			Invariants: []string{"Reject alg=none"},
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

	raw, err := marshalBoundedJSON(pkt, red)
	if err != nil {
		t.Fatalf("marshalBoundedJSON: %v", err)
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
	if len(clamped) > 31 {
		t.Fatalf("clamped exceeded maxBytes: %d", len(clamped))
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
	raw, err := marshalBoundedJSON(pkt, red)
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
	prevStates, _ = db.ListStepStatesForRevision(context.Background(), "run_carry", rev1)
	carry := map[string]store.StepState{ah: prevStates[0]}

	// Rename step.ID cosmetically -> same assignment_hash -> budgets carried forward!
	p.Steps[0].ID = "cosmetic-rename"
	rev2, _ := db.InsertPlanRevision(context.Background(), "run_carry", 2, "{}")
	if err := coord.seedStepStates(context.Background(), "run_carry", rev2, p, 0, carry); err != nil {
		t.Fatal(err)
	}
	nextStates, _ := db.ListStepStatesForRevision(context.Background(), "run_carry", rev2)
	if len(nextStates) != 1 || nextStates[0].FailedAttempts != 1 || nextStates[0].ActiveElapsedS != 12.5 || nextStates[0].BudgetExtensionS != 60 {
		t.Fatalf("expected budgets carried forward on cosmetic rename, got %+v", nextStates)
	}
}
