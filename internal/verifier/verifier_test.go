package verifier

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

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
		cmd.Env = workspace.SanitizedGitEnv(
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

func TestDeduplicatedErrorTailUTF8Safe(t *testing.T) {
	input := strings.Repeat("é", 200)
	for maxBytes := 20; maxBytes <= 80; maxBytes++ {
		got := DeduplicatedErrorTail("", input, maxBytes)
		if len(got) > maxBytes {
			t.Fatalf("maxBytes=%d len=%d > limit", maxBytes, len(got))
		}
		if !utf8.ValidString(got) {
			t.Fatalf("maxBytes=%d produced invalid UTF-8: %q", maxBytes, got)
		}
	}
	for maxBytes := 0; maxBytes <= 12; maxBytes++ {
		got := TruncateHeadTailUTF8(input, maxBytes)
		if len(got) > maxBytes || !utf8.ValidString(got) {
			t.Fatalf("TruncateHeadTailUTF8 maxBytes=%d len=%d valid=%v", maxBytes, len(got), utf8.ValidString(got))
		}
	}
}

func TestDeduplicatedErrorTailHeadTail4060(t *testing.T) {
	var b strings.Builder
	b.WriteString("pkg/foo.go:12:5: undefined: rootCauseSymbol\n")
	b.WriteString("pkg/foo.go:14:9: cannot use x (variable of type int) as string\n")
	for i := 0; i < 60; i++ {
		b.WriteString("verbose middle noise line ")
		b.WriteString(strings.Repeat("é", 12))
		b.WriteString(string(rune('a' + (i % 26))))
		b.WriteByte('\n')
	}
	b.WriteString("--- FAIL: TestImportant (0.01s)\n")
	b.WriteString("FAIL\tpkg/foo\t0.123s")

	const limit = 600
	got := DeduplicatedErrorTail(b.String(), "", limit)
	if len(got) > limit {
		t.Fatalf("len=%d > limit=%d", len(got), limit)
	}
	if !utf8.ValidString(got) {
		t.Fatalf("invalid UTF-8: %q", got)
	}
	if !strings.Contains(got, "undefined: rootCauseSymbol") {
		t.Fatalf("expected head root cause preserved, got:\n%s", got)
	}
	if !strings.Contains(got, "lines omitted] ...") {
		t.Fatalf("expected line-omission marker, got:\n%s", got)
	}
	if !strings.Contains(got, "FAIL\tpkg/foo\t0.123s") {
		t.Fatalf("expected tail summary preserved, got:\n%s", got)
	}

	// Huge first line still preserves both head and tail via UTF-8 byte fallback.
	hugeHead := "HEAD_CAUSE_" + strings.Repeat("é", 300) + "\nline2\nline3\nTAIL_SUMMARY"
	fallback := TruncateHeadTailUTF8(hugeHead, 200)
	if len(fallback) > 200 || !utf8.ValidString(fallback) {
		t.Fatalf("fallback len=%d valid=%v", len(fallback), utf8.ValidString(fallback))
	}
	if !strings.Contains(fallback, "HEAD_CAUSE_") || !strings.Contains(fallback, "TAIL_SUMMARY") {
		t.Fatalf("expected fallback to keep head and tail, got:\n%s", fallback)
	}
}

func TestMaterializeOracleTestsConflictsAndIdempotency(t *testing.T) {
	newVerifier := func(t *testing.T, dir string, root *workspace.Root) *Verifier {
		t.Helper()
		step := plan.Step{
			ID:            "s1",
			Objective:     "o",
			WritableGlobs: []string{"src.go"},
			VerifyCmd:     []string{"go", "test"},
			OracleTests:   []plan.OracleTest{{Path: "oracle_test.go", Content: "package p\n// oracle\n"}},
		}
		pe, err := plan.NewPolicyEngine(step)
		if err != nil {
			t.Fatal(err)
		}
		ah, _ := plan.ComputeAssignmentHash(step)
		v, err := New(Config{
			WorktreeRoot:   root,
			Policy:         pe,
			Step:           step,
			AssignmentHash: ah,
			Sandbox: &fakeSandbox{fn: func(context.Context, sandbox.ExecRequest) (sandbox.ExecResult, error) {
				return sandbox.ExecResult{ExitCode: 0}, nil
			}},
		})
		if err != nil {
			t.Fatal(err)
		}
		return v
	}

	t.Run("missing then idempotent", func(t *testing.T) {
		dir, _, root := initTestRepo(t, map[string]string{"src.go": "package p\n"})
		v := newVerifier(t, dir, root)
		for i := 0; i < 2; i++ {
			if _, err := v.MaterializeOracleTests(context.Background()); err != nil {
				t.Fatalf("materialize call %d: %v", i+1, err)
			}
		}
		got, err := os.ReadFile(filepath.Join(dir, "oracle_test.go"))
		if err != nil || string(got) != "package p\n// oracle\n" {
			t.Fatalf("oracle content=%q err=%v", got, err)
		}
	})

	cases := []struct {
		name  string
		setup func(t *testing.T, path string)
	}{
		{
			name: "modified",
			setup: func(t *testing.T, path string) {
				if err := os.WriteFile(path, []byte("package p\n// different\n"), 0o644); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name: "oversized",
			setup: func(t *testing.T, path string) {
				if err := os.WriteFile(path, []byte(strings.Repeat("x", 4096)), 0o644); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name: "directory",
			setup: func(t *testing.T, path string) {
				if err := os.Mkdir(path, 0o755); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name: "symlink",
			setup: func(t *testing.T, path string) {
				target := filepath.Join(t.TempDir(), "target.go")
				if err := os.WriteFile(target, []byte("package p\n// oracle\n"), 0o644); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(target, path); err != nil {
					t.Fatal(err)
				}
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir, _, root := initTestRepo(t, map[string]string{"src.go": "package p\n"})
			v := newVerifier(t, dir, root)
			path := filepath.Join(dir, "oracle_test.go")
			tc.setup(t, path)
			_, err := v.MaterializeOracleTests(context.Background())
			if !errors.Is(err, workspace.ErrOracleOverwrite) {
				t.Fatalf("expected ErrOracleOverwrite, got %v", err)
			}

			gr, preErr := v.RunPreEdit(context.Background())
			if preErr != nil {
				t.Fatalf("RunPreEdit returned error on oracle conflict: %v", preErr)
			}
			if gr == nil || gr.Outcome != OutcomeFailed || gr.PauseReason != PauseOracleConflict {
				t.Fatalf("expected failed oracle_conflict gate, got %+v", gr)
			}
		})
	}
}

func TestPreEditAbnormalExitOutcomes(t *testing.T) {
	_, sha, root := initTestRepo(t, map[string]string{"src.go": "package p\n"})
	step := plan.Step{
		ID:            "s1",
		Objective:     "o",
		WritableGlobs: []string{"src.go"},
		VerifyCmd:     []string{"go", "test"},
		OracleTests:   []plan.OracleTest{{Path: "oracle_test.go", Content: "package p\n"}},
	}
	pe, err := plan.NewPolicyEngine(step)
	if err != nil {
		t.Fatal(err)
	}
	ah, _ := plan.ComputeAssignmentHash(step)

	cases := []struct {
		name string
		res  sandbox.ExecResult
	}{
		{name: "timeout", res: sandbox.ExecResult{ExitCode: -1, TimedOut: true, Stderr: "timeout"}},
		{name: "oom", res: sandbox.ExecResult{ExitCode: -1, OOMKilled: true, Stderr: "oom"}},
		{name: "signal", res: sandbox.ExecResult{ExitCode: -1, Signal: "SIGKILL", Stderr: "killed"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res := tc.res
			v, err := New(Config{
				WorktreeRoot: root, Policy: pe, Step: step, AssignmentHash: ah, CheckpointSHA: sha,
				Sandbox: &fakeSandbox{fn: func(context.Context, sandbox.ExecRequest) (sandbox.ExecResult, error) {
					return res, nil
				}},
			})
			if err != nil {
				t.Fatal(err)
			}
			gr, err := v.RunPreEdit(context.Background())
			if err != nil {
				t.Fatalf("RunPreEdit: %v", err)
			}
			if gr.Outcome != OutcomeInfraError || gr.PauseReason != PauseInfraUnavailable {
				t.Fatalf("unexpected gate: %+v", gr)
			}
			if gr.ErrorTail == "" || gr.ErrorHash == "" {
				t.Fatalf("expected error data, got %+v", gr)
			}
		})
	}
}

func TestRunGate_NewUntrackedFileDrift(t *testing.T) {
	dir, sha, root := initTestRepo(t, map[string]string{"src.go": "package p\nvar X = 1\n"})
	step := plan.Step{
		ID: "s1", Objective: "o", WritableGlobs: []string{"src.go"}, VerifyCmd: []string{"go", "test"},
	}
	pe, _ := plan.NewPolicyEngine(step)
	ah, _ := plan.ComputeAssignmentHash(step)
	if err := os.WriteFile(filepath.Join(dir, "src.go"), []byte("package p\nvar X = 2\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	v, err := New(Config{
		WorktreeRoot: root, Policy: pe, Step: step, AssignmentHash: ah, CheckpointSHA: sha,
		Sandbox: &fakeSandbox{fn: func(context.Context, sandbox.ExecRequest) (sandbox.ExecResult, error) {
			if err := os.WriteFile(filepath.Join(dir, "created_during_verify.txt"), []byte("new"), 0o644); err != nil {
				return sandbox.ExecResult{}, err
			}
			return sandbox.ExecResult{ExitCode: 0}, nil
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	gr, err := v.RunGate(context.Background(), "", 0)
	if err != nil {
		t.Fatal(err)
	}
	if gr.Outcome != OutcomeInfraError || gr.PauseReason != PauseMidVerificationDrift {
		t.Fatalf("expected mid_verification_drift, got %+v", gr)
	}
	if len(gr.DriftedPaths) != 1 || gr.DriftedPaths[0] != "created_during_verify.txt" {
		t.Fatalf("unexpected drifted paths: %v", gr.DriftedPaths)
	}
}

func TestRunGate_CacheAllCommandIDsAndRegressionRan(t *testing.T) {
	dir, sha, root := initTestRepo(t, map[string]string{"src.go": "package p\nvar X = 1\n"})
	step := plan.Step{
		ID: "s1", Objective: "o", WritableGlobs: []string{"src.go"},
		VerifyCmd: []string{"go", "test"}, RegressionCmd: []string{"go", "vet"},
	}
	pe, _ := plan.NewPolicyEngine(step)
	ah, _ := plan.ComputeAssignmentHash(step)
	if err := os.WriteFile(filepath.Join(dir, "src.go"), []byte("package p\nvar X = 2\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		commandID string
		cached    GateResult
		wantReg   bool
	}{
		{"", GateResult{Outcome: OutcomePassed, RegressionRan: true}, true},
		{"verify", GateResult{Outcome: OutcomePassed, RegressionRan: true}, true},
		{"verify_only", GateResult{Outcome: OutcomePassed, RegressionRan: true}, false},
		{"regression", GateResult{Outcome: OutcomePassed, RegressionRan: true}, false},
		{"", GateResult{Outcome: OutcomeFailed, RegressionRan: false}, false},
	}
	for _, tc := range cases {
		t.Run(tc.commandID+"/"+string(tc.cached.Outcome), func(t *testing.T) {
			cached := tc.cached
			lookups := 0
			calls := 0
			v, err := New(Config{
				WorktreeRoot: root, Policy: pe, Step: step, AssignmentHash: ah, CheckpointSHA: sha,
				Sandbox: &fakeSandbox{fn: func(context.Context, sandbox.ExecRequest) (sandbox.ExecResult, error) {
					calls++
					return sandbox.ExecResult{ExitCode: 0}, nil
				}},
				LookupCache: func(context.Context, string, string) (*GateResult, bool, error) {
					lookups++
					cp := cached
					return &cp, true, nil
				},
			})
			if err != nil {
				t.Fatal(err)
			}
			gr, err := v.RunGate(context.Background(), tc.commandID, 0)
			if err != nil {
				t.Fatal(err)
			}
			if lookups != 1 || calls != 0 {
				t.Fatalf("expected cache hit with 0 sandbox calls, lookups=%d calls=%d", lookups, calls)
			}
			if !gr.FromCache || gr.CandidateHash == "" {
				t.Fatalf("unexpected cached gate: %+v", gr)
			}
			if gr.RegressionRan != tc.wantReg {
				t.Fatalf("RegressionRan=%v want %v", gr.RegressionRan, tc.wantReg)
			}
		})
	}
}

func TestControlProbeCancellation(t *testing.T) {
	dir, sha, root := initTestRepo(t, map[string]string{"src.go": "package p\nvar X = 1\n"})
	step := plan.Step{
		ID: "s1", Objective: "o", WritableGlobs: []string{"src.go"}, VerifyCmd: []string{"go", "test"},
	}
	pe, _ := plan.NewPolicyEngine(step)
	ah, _ := plan.ComputeAssignmentHash(step)
	if err := os.WriteFile(filepath.Join(dir, "src.go"), []byte("package p\nvar X = 2\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	calls := 0
	v, err := New(Config{
		WorktreeRoot: root, Policy: pe, Step: step, AssignmentHash: ah, CheckpointSHA: sha,
		Sandbox: &fakeSandbox{fn: func(context.Context, sandbox.ExecRequest) (sandbox.ExecResult, error) {
			calls++
			return sandbox.ExecResult{ExitCode: 0}, nil
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := v.RunControlProbe(canceled, step.VerifyCmd, sandbox.DefaultLimits()); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected canceled control probe error, got %v", err)
	}
	if calls != 0 {
		t.Fatalf("sandbox should not run when control probe context is canceled, calls=%d", calls)
	}

	ctx, cancelRun := context.WithCancel(context.Background())
	vCancel, err := New(Config{
		WorktreeRoot: root, Policy: pe, Step: step, AssignmentHash: ah, CheckpointSHA: sha,
		Sandbox: &fakeSandbox{fn: func(context.Context, sandbox.ExecRequest) (sandbox.ExecResult, error) {
			calls++
			cancelRun()
			return sandbox.ExecResult{ExitCode: -1, TimedOut: true}, nil
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	gr, err := vCancel.RunGate(ctx, "", 0)
	if !errors.Is(err, context.Canceled) || gr == nil || gr.Outcome != OutcomeInterrupted {
		t.Fatalf("expected interrupted gate with context.Canceled, got gr=%+v err=%v", gr, err)
	}
	if calls != 1 {
		t.Fatalf("expected only initial sandbox call before cancel, calls=%d", calls)
	}
}

func TestNormalizeErrorOutputMultiLanguage(t *testing.T) {
	node1 := "not ok 1 - add\n  duration_ms 1.23456\n  expected: 5\n  actual: 0\n"
	node2 := "not ok 1 - add\n  duration_ms 98.76543\n  expected: 5\n  actual: 0\n"
	if h1, h2 := NormalizeErrorHash([]string{"node", "--test"}, node1), NormalizeErrorHash([]string{"node", "--test"}, node2); h1 != h2 {
		t.Fatalf("node duration_ms should normalize identically: %s != %s", h1, h2)
	}

	ruby1 := "Finished in 0.001234s, 810.3728 runs/s, 810.3728 assertions/s.\n1 failures"
	ruby2 := "Finished in 0.008812s, 113.4816 runs/s, 113.4816 assertions/s.\n1 failures"
	if h1, h2 := NormalizeErrorHash([]string{"ruby", "test.rb"}, ruby1), NormalizeErrorHash([]string{"ruby", "test.rb"}, ruby2); h1 != h2 {
		t.Fatalf("ruby minitest rate should normalize identically: %s != %s", h1, h2)
	}

	out1 := strings.Join([]string{
		"==12345==ERROR: AddressSanitizer: heap-use-after-free at src/lib.rs:42:9",
		"clock 09:05:01.123 req=550e8400-e29b-41d4-a716-446655440000",
		"Total Test time (real) = 1.23 sec (2 secs, 5 seconds, 1m23s, 2h3m4s)",
		"thread 'tests::parse' (12345) panicked at src/lib.rs:42:9",
		"java.lang.RuntimeException@1a2b3c4d at Foo.java:17",
	}, "\n")
	out2 := strings.Join([]string{
		"==98765==ERROR: AddressSanitizer: heap-use-after-free at src/lib.rs:42:9",
		"clock 23:59:58 req=123e4567-e89b-12d3-a456-426614174000",
		"Total Test time (real) = 9.87 sec (8 secs, 11 seconds, 4m56s, 1h2m3s)",
		"thread 'tests::parse' (99999) panicked at src/lib.rs:42:9",
		"java.lang.RuntimeException@deadbeef at Foo.java:17",
	}, "\n")
	norm1 := NormalizeErrorOutput(out1)
	norm2 := NormalizeErrorOutput(out2)
	if norm1 != norm2 {
		t.Fatalf("expected identical normalized output:\n--- 1 ---\n%s\n--- 2 ---\n%s", norm1, norm2)
	}
	for _, want := range []string{"==<PID>==", "<TIME>", "<UUID>", "<DUR>", "(<tid>)", "java.lang.RuntimeException@<hex>", "src/lib.rs:42:9", "Foo.java:17"} {
		if !strings.Contains(norm1, want) {
			t.Fatalf("normalized output missing %q:\n%s", want, norm1)
		}
	}
	if NormalizeErrorOutput("pkg/foo.go:12:34: boom") != "pkg/foo.go:12:34: boom" {
		t.Fatalf("file:line:col should be preserved verbatim, got %q", NormalizeErrorOutput("pkg/foo.go:12:34: boom"))
	}
}

func TestTruncateHeadTailUTF8_SignalMiddleAndPauseConst(t *testing.T) {
	if PauseReconciliationMismatch != "reconciliation_mismatch" {
		t.Fatalf("PauseReconciliationMismatch = %q", PauseReconciliationMismatch)
	}

	var b strings.Builder
	b.WriteString("pkg/head.go:1:1: initial build failure\n")
	for i := range 30 {
		if i == 15 {
			b.WriteString("panic: middle root cause boom\n")
			continue
		}
		b.WriteString("middle noise line ")
		b.WriteString(strings.Repeat("é", 12))
		b.WriteByte('\n')
	}
	b.WriteString("FAIL\tpkg/head\t0.123s")

	const limit = 480
	got := TruncateHeadTailUTF8(b.String(), limit)
	if len(got) > limit || !utf8.ValidString(got) {
		t.Fatalf("signal truncation len=%d limit=%d valid=%v", len(got), limit, utf8.ValidString(got))
	}
	for _, want := range []string{"initial build failure", "panic: middle root cause boom", "FAIL\tpkg/head\t0.123s", "lines omitted] ..."} {
		if !strings.Contains(got, want) {
			t.Fatalf("expected %q in signal truncation output, got:\n%s", want, got)
		}
	}
}

func TestRunGate_SetsDisposableSnapshot(t *testing.T) {
	dir, sha, root := initTestRepo(t, map[string]string{"src.go": "package p\nvar X = 1\n"})
	step := plan.Step{ID: "s1", Objective: "o", WritableGlobs: []string{"src.go"}, VerifyCmd: []string{"go", "test"}}
	pe, _ := plan.NewPolicyEngine(step)
	ah, _ := plan.ComputeAssignmentHash(step)
	if err := os.WriteFile(filepath.Join(dir, "src.go"), []byte("package p\nvar X = 2\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	var sawDisposable bool
	v, err := New(Config{
		WorktreeRoot: root, Policy: pe, Step: step, AssignmentHash: ah, CheckpointSHA: sha,
		Sandbox: &fakeSandbox{fn: func(_ context.Context, req sandbox.ExecRequest) (sandbox.ExecResult, error) {
			sawDisposable = req.DisposableSnapshot
			return sandbox.ExecResult{ExitCode: 0}, nil
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := v.RunGate(context.Background(), "", 0); err != nil {
		t.Fatal(err)
	}
	if !sawDisposable {
		t.Fatal("expected ExecIsolated request to set DisposableSnapshot=true")
	}
}
