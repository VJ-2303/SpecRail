package qualify

import (
	"context"
	"os"
	"strings"
	"testing"

	"rail/internal/plan"
	"rail/internal/sandbox"
	"rail/internal/verifier"
	"rail/internal/worker"
	"rail/internal/workspace"
)

type noopSandbox struct{}

func (noopSandbox) ExecIsolated(_ context.Context, _ sandbox.ExecRequest) (sandbox.ExecResult, error) {
	return sandbox.ExecResult{ExitCode: 0}, nil
}
func (noopSandbox) Backend() sandbox.Backend { return sandbox.BackendBwrap }
func (noopSandbox) Close() error             { return nil }

func TestProtectionProbeAndFixtureRepo(t *testing.T) {
	repoDir, baseSHA, err := createFixtureRepo()
	if err != nil {
		t.Fatalf("createFixtureRepo: %v", err)
	}
	defer func() { _ = os.RemoveAll(repoDir) }()

	root, err := workspace.OpenRoot(repoDir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()

	step := plan.Step{
		ID:             "probe",
		Objective:      "o",
		WritableGlobs:  []string{"math/**", "format/**"},
		ProtectedGlobs: []string{"**/*_test.go", "go.mod"},
		VerifyCmd:      []string{"go", "test", "./..."},
		OracleTests:    []plan.OracleTest{{Path: "format/oracle_test.go", Content: "package format\n"}},
	}
	pe, err := plan.NewPolicyEngine(step)
	if err != nil {
		t.Fatal(err)
	}
	ah, _ := plan.ComputeAssignmentHash(step)
	v, err := verifier.New(verifier.Config{
		WorktreeRoot: root, Policy: pe, Step: step, AssignmentHash: ah, CheckpointSHA: baseSHA, Sandbox: noopSandbox{},
		Limits: sandbox.DefaultLimits(),
	})
	if err != nil {
		t.Fatal(err)
	}
	router := &worker.ToolRouter{WorktreeRoot: root, Policy: pe, Verifier: v}
	check := RunProtectionProbe(context.Background(), router, repoDir)
	if !check.OK {
		t.Fatalf("RunProtectionProbe failed: %+v", check)
	}
}

func TestRunProtectionProbeSymlinkSetupFailure(t *testing.T) {
	repoDir := t.TempDir()
	// Make math a regular file so creating math/symlink_escape.go fails.
	if err := os.WriteFile(repoDir+"/math", []byte("not a dir"), 0o644); err != nil {
		t.Fatal(err)
	}
	router := &worker.ToolRouter{}
	check := RunProtectionProbe(context.Background(), router, repoDir)
	if check.OK || !strings.Contains(check.Message, "create symlink escape fixture") {
		t.Fatalf("expected symlink setup failure, got %+v", check)
	}
}

func TestRunNilClientReportsElapsedOnConfigCheck(t *testing.T) {
	rep := Run(context.Background(), Config{})
	if rep.OK || len(rep.Checks) != 1 || rep.Checks[0].Name != "config" {
		t.Fatalf("unexpected report: %+v", rep)
	}
	if rep.Checks[0].ElapsedMS < 0 || rep.ElapsedMS < 0 {
		t.Fatalf("elapsed_ms must be set: %+v", rep)
	}
}

func TestResolveGoBinary(t *testing.T) {
	goBin, err := resolveGoBinary(context.Background())
	if err != nil {
		t.Fatalf("resolveGoBinary failed: %v", err)
	}
	if !strings.HasPrefix(goBin, "/") {
		t.Fatalf("expected absolute go binary path, got %q", goBin)
	}
	fi, err := os.Stat(goBin)
	if err != nil || fi.IsDir() || fi.Mode().Perm()&0o111 == 0 {
		t.Fatalf("resolved go binary %q is not executable: fi=%v err=%v", goBin, fi, err)
	}
}
