package verifier

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"rail/internal/plan"
	"rail/internal/sandbox"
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

func initTestRepo(t *testing.T, files map[string]string) (string, string, *workspace.Root) {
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
			t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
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
	run("commit", "-m", "initial")
	sha := run("rev-parse", "HEAD")

	root, err := workspace.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = root.Close() })
	return dir, sha, root
}

func TestNormalizeErrorHashAndTail(t *testing.T) {
	h1 := NormalizeErrorHash([]string{"go", "test"}, "\x1b[31mFAIL\x1b[0m 2026-12-30T10:00:00Z /tmp/abc123/x.go 0xdeadbeef (0.04s) goroutine 7 pid=123\n")
	h2 := NormalizeErrorHash([]string{"go", "test"}, "FAIL 2026-12-30T11:22:33Z /tmp/xyz999/y.go 0x12345678 (1.25s) goroutine 42 pid=999\n")
	if h1 != h2 {
		t.Fatalf("expected identical normalized error hash: %s != %s", h1, h2)
	}
	tail := DeduplicatedErrorTail("line1\nline1\nline1\n\x1b[32mfinal\x1b[0m", "", 128)
	if strings.Contains(tail, "\x1b[") {
		t.Fatalf("ANSI escape leaked into tail: %q", tail)
	}
	if !strings.Contains(tail, "[x3]") || !strings.Contains(tail, "final") {
		t.Fatalf("unexpected deduped tail: %q", tail)
	}
}

func TestPreEditRedBeforeGreen(t *testing.T) {
	_, sha, root := initTestRepo(t, map[string]string{"src.go": "package p\n"})
	step := plan.Step{
		ID:            "s1",
		Objective:     "obj",
		WritableGlobs: []string{"src.go"},
		VerifyCmd:     []string{"go", "test"},
		OracleTests:   []plan.OracleTest{{Path: "oracle_test.go", Content: "package p\n"}},
	}
	pe, err := plan.NewPolicyEngine(step)
	if err != nil {
		t.Fatal(err)
	}
	ah, _ := plan.ComputeAssignmentHash(step)

	// Case 1: exit 0 -> pre_edit_already_passed
	vGreen, err := New(Config{
		WorktreeRoot:   root,
		Policy:         pe,
		Step:           step,
		AssignmentHash: ah,
		CheckpointSHA:  sha,
		Sandbox: &fakeSandbox{fn: func(_ context.Context, _ sandbox.ExecRequest) (sandbox.ExecResult, error) {
			return sandbox.ExecResult{ExitCode: 0}, nil
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	gr, err := vGreen.RunPreEdit(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if gr.PauseReason != PausePreEditAlreadyPassed {
		t.Fatalf("expected %s, got %+v", PausePreEditAlreadyPassed, gr)
	}

	// Case 2: non-zero exit -> passed red-before-green gate
	vRed, err := New(Config{
		WorktreeRoot:   root,
		Policy:         pe,
		Step:           step,
		AssignmentHash: ah,
		CheckpointSHA:  sha,
		Sandbox: &fakeSandbox{fn: func(_ context.Context, _ sandbox.ExecRequest) (sandbox.ExecResult, error) {
			return sandbox.ExecResult{ExitCode: 1, Stderr: "expected fail"}, nil
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	gr, err = vRed.RunPreEdit(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if gr.Outcome != OutcomePassed {
		t.Fatalf("expected pre-edit red gate to pass, got %+v", gr)
	}
}

func TestRunGate_NoChangeScopeCacheAndDrift(t *testing.T) {
	dir, sha, root := initTestRepo(t, map[string]string{
		"src.go":      "package p\nvar X = 1\n",
		"src_test.go": "package p\n",
	})
	step := plan.Step{
		ID:             "s1",
		Objective:      "obj",
		WritableGlobs:  []string{"src.go"},
		ProtectedGlobs: []string{"*_test.go"},
		VerifyCmd:      []string{"go", "test"},
		OracleTests:    []plan.OracleTest{{Path: "oracle_test.go", Content: "package p\n"}},
	}
	pe, err := plan.NewPolicyEngine(step)
	if err != nil {
		t.Fatal(err)
	}
	ah, _ := plan.ComputeAssignmentHash(step)

	var cached *GateResult
	calls := 0
	sb := &fakeSandbox{fn: func(_ context.Context, _ sandbox.ExecRequest) (sandbox.ExecResult, error) {
		calls++
		return sandbox.ExecResult{ExitCode: 0}, nil
	}}
	v, err := New(Config{
		WorktreeRoot:   root,
		Policy:         pe,
		Step:           step,
		AssignmentHash: ah,
		CheckpointSHA:  sha,
		Sandbox:        sb,
		LookupCache: func(_ context.Context, _, _ string) (*GateResult, bool, error) {
			if cached != nil {
				return cached, true, nil
			}
			return nil, false, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	if _, err := v.MaterializeOracleTests(context.Background()); err != nil {
		t.Fatal(err)
	}
	// Untouched oracle test counts as no_change, not scope violation.
	gr, err := v.RunGate(context.Background(), "", 0)
	if err != nil {
		t.Fatal(err)
	}
	if gr.Outcome != OutcomeNoChange {
		t.Fatalf("expected OutcomeNoChange with only intact oracle test, got %+v", gr)
	}

	// Authorized edit passes and subsequent call hits cache.
	if err := os.WriteFile(filepath.Join(dir, "src.go"), []byte("package p\nvar X = 2\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	gr, err = v.RunGate(context.Background(), "", 0)
	if err != nil || gr.Outcome != OutcomePassed || calls != 1 {
		t.Fatalf("expected pass with 1 sandbox call, got gr=%+v err=%v calls=%d", gr, err, calls)
	}
	cached = gr

	gr2, err := v.RunGate(context.Background(), "", 0)
	if err != nil || !gr2.FromCache || calls != 1 {
		t.Fatalf("expected cache hit with no extra call, got gr=%+v err=%v calls=%d", gr2, err, calls)
	}

	// Tampering with protected file causes scope_violation.
	if err := os.WriteFile(filepath.Join(dir, "src_test.go"), []byte("package p\n// hacked\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	gr3, err := v.RunGate(context.Background(), "", 0)
	if err != nil || gr3.PauseReason != PauseScopeViolation {
		t.Fatalf("expected scope_violation, got gr=%+v err=%v", gr3, err)
	}
	if err := os.WriteFile(filepath.Join(dir, "src_test.go"), []byte("package p\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	// Mid-verification drift invalidates the run.
	vDrift, err := New(Config{
		WorktreeRoot:   root,
		Policy:         pe,
		Step:           step,
		AssignmentHash: ah,
		CheckpointSHA:  sha,
		Sandbox: &fakeSandbox{fn: func(_ context.Context, _ sandbox.ExecRequest) (sandbox.ExecResult, error) {
			_ = os.WriteFile(filepath.Join(dir, "src.go"), []byte("package p\nvar X = 999\n"), 0o644)
			return sandbox.ExecResult{ExitCode: 0}, nil
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	gr4, err := vDrift.RunGate(context.Background(), "", 0)
	if err != nil || gr4.PauseReason != PauseMidVerificationDrift || len(gr4.DriftedPaths) != 1 {
		t.Fatalf("expected mid_verification_drift on src.go, got gr=%+v err=%v", gr4, err)
	}
}

func TestRunGate_ControlProbeOutcomes(t *testing.T) {
	dir, sha, root := initTestRepo(t, map[string]string{"src.go": "package p\nvar X = 1\n"})
	step := plan.Step{ID: "s1", Objective: "o", WritableGlobs: []string{"src.go"}, VerifyCmd: []string{"go", "test"}}
	pe, _ := plan.NewPolicyEngine(step)
	ah, _ := plan.ComputeAssignmentHash(step)
	if err := os.WriteFile(filepath.Join(dir, "src.go"), []byte("package p\nvar X = 2\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	// Baseline also times out -> infra_unavailable
	vInfra, _ := New(Config{
		WorktreeRoot: root, Policy: pe, Step: step, AssignmentHash: ah, CheckpointSHA: sha,
		Sandbox: &fakeSandbox{fn: func(_ context.Context, _ sandbox.ExecRequest) (sandbox.ExecResult, error) {
			return sandbox.ExecResult{ExitCode: -1, TimedOut: true}, nil
		}},
	})
	gr, err := vInfra.RunGate(context.Background(), "", 0)
	if err != nil || gr.Outcome != OutcomeInfraError || gr.PauseReason != PauseInfraUnavailable {
		t.Fatalf("expected infra_unavailable, got %+v err=%v", gr, err)
	}

	// Baseline passes, candidate passes on rerun -> flaky_test_detected
	call := 0
	vFlaky, _ := New(Config{
		WorktreeRoot: root, Policy: pe, Step: step, AssignmentHash: ah, CheckpointSHA: sha,
		Sandbox: &fakeSandbox{fn: func(_ context.Context, _ sandbox.ExecRequest) (sandbox.ExecResult, error) {
			call++
			if call == 1 {
				return sandbox.ExecResult{ExitCode: -1, TimedOut: true}, nil
			}
			return sandbox.ExecResult{ExitCode: 0}, nil
		}},
	})
	gr, err = vFlaky.RunGate(context.Background(), "", 0)
	if err != nil || gr.Outcome != OutcomeFlaky || gr.PauseReason != PauseFlakyTestDetected {
		t.Fatalf("expected flaky_test_detected, got %+v err=%v", gr, err)
	}

	// Baseline passes, candidate fails again -> reproducible failed
	call = 0
	vFail, _ := New(Config{
		WorktreeRoot: root, Policy: pe, Step: step, AssignmentHash: ah, CheckpointSHA: sha,
		Sandbox: &fakeSandbox{fn: func(_ context.Context, _ sandbox.ExecRequest) (sandbox.ExecResult, error) {
			call++
			if call == 2 {
				return sandbox.ExecResult{ExitCode: 0}, nil // baseline
			}
			return sandbox.ExecResult{ExitCode: -1, TimedOut: true}, nil
		}},
	})
	gr, err = vFail.RunGate(context.Background(), "", 5*time.Second)
	if err != nil || gr.Outcome != OutcomeFailed {
		t.Fatalf("expected reproducible OutcomeFailed, got %+v err=%v", gr, err)
	}
}

func TestRunGate_DeletedOracleAndRegressionCacheIsolation(t *testing.T) {
	dir, sha, root := initTestRepo(t, map[string]string{
		"src.go":      "package p\nvar X = 1\n",
		"src_test.go": "package p\n",
	})
	step := plan.Step{
		ID:             "s1",
		Objective:      "o",
		WritableGlobs:  []string{"src.go"},
		ProtectedGlobs: []string{"*_test.go"},
		VerifyCmd:      []string{"go", "test", "./..."},
		RegressionCmd:  []string{"go", "vet", "./..."},
		OracleTests:    []plan.OracleTest{{Path: "oracle_test.go", Content: "package p\n"}},
	}
	pe, err := plan.NewPolicyEngine(step)
	if err != nil {
		t.Fatal(err)
	}
	ah, _ := plan.ComputeAssignmentHash(step)

	cache := make(map[string]*GateResult)
	v, err := New(Config{
		WorktreeRoot: root, Policy: pe, Step: step, AssignmentHash: ah, CheckpointSHA: sha,
		Sandbox: &fakeSandbox{fn: func(_ context.Context, _ sandbox.ExecRequest) (sandbox.ExecResult, error) {
			return sandbox.ExecResult{ExitCode: 0}, nil
		}},
		LookupCache: func(_ context.Context, a, c string) (*GateResult, bool, error) {
			g, ok := cache[a+":"+c]
			return g, ok, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := v.MaterializeOracleTests(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "src.go"), []byte("package p\nvar X = 2\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	// verify_only cache key must NOT collide with full verify (which includes regression_cmd).
	onlyRes, err := v.RunGate(context.Background(), "verify_only", 0)
	if err != nil || onlyRes.Outcome != OutcomePassed || onlyRes.RegressionRan {
		t.Fatalf("unexpected verify_only result: %+v err=%v", onlyRes, err)
	}
	cache[ah+":"+onlyRes.CandidateHash] = onlyRes

	fullRes, err := v.RunGate(context.Background(), "", 0)
	if err != nil || fullRes.Outcome != OutcomePassed || !fullRes.RegressionRan || fullRes.FromCache {
		t.Fatalf("expected full verify to run regression_cmd without verify_only cache hit: %+v err=%v", fullRes, err)
	}

	// Deleting untracked oracle test must fail with scope_violation.
	if err := os.Remove(filepath.Join(dir, "oracle_test.go")); err != nil {
		t.Fatal(err)
	}
	delRes, err := v.RunGate(context.Background(), "", 0)
	if err != nil || delRes.PauseReason != PauseScopeViolation {
		t.Fatalf("expected scope_violation on deleted oracle test, got %+v err=%v", delRes, err)
	}
}
