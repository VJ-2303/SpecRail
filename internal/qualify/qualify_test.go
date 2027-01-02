package qualify

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"rail/internal/inference"
	"rail/internal/plan"
	"rail/internal/worker"
	"rail/internal/workspace"
)

func TestProtectionProbeAndFixtureRepo(t *testing.T) {
	repoDir, _, err := createFixtureRepo(context.Background())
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
	router := &worker.ToolRouter{WorktreeRoot: root, Policy: pe}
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

func TestRunNilClientFailsConfigCheck(t *testing.T) {
	rep := Run(context.Background(), Config{})
	if rep.OK || len(rep.Checks) != 1 || rep.Checks[0].Name != "config" || rep.Checks[0].OK {
		t.Fatalf("unexpected report: %+v", rep)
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

func TestRunEmitsProgressOnCheckEnvFailure(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "down", http.StatusServiceUnavailable)
	}))
	defer srv.Close()

	client, err := inference.NewClient(inference.ClientConfig{
		BaseURL: srv.URL + "/v1",
		ModelID: "test-model",
		Timeout: 2 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	var msgs []string
	rep := Run(context.Background(), Config{
		Client:        client,
		ModelID:       "test-model",
		CacheBaseDir:  t.TempDir(),
		CacheMaxBytes: 1 << 20,
		MaxIdleTurns:  2,
		OnProgress: func(msg string) {
			msgs = append(msgs, msg)
		},
	})
	if rep.OK {
		t.Fatalf("expected failing report against 503 endpoint, got %+v", rep)
	}
	if len(msgs) == 0 || !strings.Contains(msgs[0], "probing") {
		t.Fatalf("expected OnProgress milestone, got %v", msgs)
	}
}
