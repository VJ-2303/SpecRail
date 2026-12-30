package qualify

import (
	"context"
	"os"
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
