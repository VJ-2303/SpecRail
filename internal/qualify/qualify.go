package qualify

import (
	"context"
	"fmt"
	"math"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"rail/internal/inference"
	"rail/internal/plan"
	"rail/internal/sandbox"
	"rail/internal/verifier"
	"rail/internal/worker"
	"rail/internal/workspace"
)

// Check reports the result of a single qualification check.
type Check struct {
	Name      string `json:"name"`
	OK        bool   `json:"ok"`
	Message   string `json:"message"`
	ElapsedMS int64  `json:"elapsed_ms"`
}

// UsageReport summarizes token and turn usage for the live qualification worker run.
type UsageReport struct {
	PromptTokens     int64   `json:"prompt_tokens"`
	CachedTokens     int64   `json:"cached_tokens"`
	CompletionTokens int64   `json:"completion_tokens"`
	ReasoningTokens  int64   `json:"reasoning_tokens"`
	Turns            int     `json:"turns"`
	UsageSource      string  `json:"usage_source,omitempty"`
	CacheHitPct      float64 `json:"cache_hit_pct"`
	ElapsedMS        int64   `json:"elapsed_ms"`
}

// Report aggregates the full `rail qualify` run outcome.
type Report struct {
	OK        bool            `json:"ok"`
	Backend   sandbox.Backend `json:"backend"`
	Model     string          `json:"model,omitempty"`
	Checks    []Check         `json:"checks"`
	Usage     *UsageReport    `json:"usage,omitempty"`
	ElapsedMS int64           `json:"elapsed_ms"`
}

// Config configures a disposable-repo qualification run against a live endpoint.
type Config struct {
	Client           *inference.Client
	ModelID          string
	CacheBaseDir     string
	CacheMaxBytes    int64
	Attempt1Effort   inference.ReasoningEffort
	RetryEffort      inference.ReasoningEffort
	MaxIdleTurns     int
	MaxOutputTokens  int
	ContextWindow    int
	PreserveThinking bool
	OnProgress       func(string)
}

// Run executes the built-in qualification suite against a real sandbox backend
// and configured local model endpoint.
func Run(ctx context.Context, cfg Config) Report {
	start := time.Now()
	rep := Report{Model: cfg.ModelID}
	progress := func(msg string) {
		if cfg.OnProgress != nil {
			cfg.OnProgress(msg)
		}
	}
	fail := func(name string, since time.Time, msg string) Report {
		rep.Checks = append(rep.Checks, Check{
			Name:      name,
			OK:        false,
			Message:   msg,
			ElapsedMS: time.Since(since).Milliseconds(),
		})
		rep.ElapsedMS = time.Since(start).Milliseconds()
		return rep
	}

	if cfg.Client == nil {
		return fail("config", start, "inference client is nil")
	}

	progress("qualify: probing sandbox and inference endpoint...")
	t0 := time.Now()
	envReport := sandbox.ProbeEnv(ctx, cfg.CacheBaseDir, cfg.CacheMaxBytes, NewInferenceProbe(cfg.Client))
	rep.Backend = envReport.SelectedBackend
	if !envReport.OK {
		var failed []string
		for _, c := range envReport.Checks {
			if c.Status == sandbox.StatusFail {
				failed = append(failed, c.Name+": "+c.Message)
			}
		}
		return fail("check_env", t0, strings.Join(failed, "; "))
	}
	rep.Checks = append(rep.Checks, Check{
		Name:      "check_env",
		OK:        true,
		Message:   fmt.Sprintf("backend=%s all probes passed", envReport.SelectedBackend),
		ElapsedMS: time.Since(t0).Milliseconds(),
	})
	progress(fmt.Sprintf("qualify: check_env passed (backend=%s, %dms)", envReport.SelectedBackend, time.Since(t0).Milliseconds()))

	tSandbox := time.Now()
	runner, err := sandbox.NewRunner(envReport)
	if err != nil {
		return fail("sandbox_init", tSandbox, err.Error())
	}
	defer func() { _ = runner.Close() }()

	progress("qualify: creating disposable fixture repo...")
	tRepo := time.Now()
	repoDir, baseSHA, err := createFixtureRepo(ctx)
	if err != nil {
		return fail("fixture_repo", tRepo, err.Error())
	}
	defer func() { _ = os.RemoveAll(repoDir) }()

	tCache := time.Now()
	cacheDir, releaseCache, err := sandbox.AcquireCacheDir(cfg.CacheBaseDir, repoDir, cfg.CacheMaxBytes)
	if err != nil {
		return fail("cache_dir", tCache, err.Error())
	}
	defer func() { _ = releaseCache() }()

	tRoot := time.Now()
	root, err := workspace.OpenRoot(repoDir)
	if err != nil {
		return fail("open_root", tRoot, err.Error())
	}
	defer func() { _ = root.Close() }()

	// Locate the host Go toolchain (including mise/asdf/user-dir installs outside DefaultSafePATH).
	tGo := time.Now()
	goBin, err := resolveGoBinary(ctx)
	if err != nil {
		return fail("go_toolchain", tGo, err.Error())
	}

	netCheck := checkNetworkIsolationAndBaseline(ctx, runner, root, cacheDir, goBin)
	rep.Checks = append(rep.Checks, netCheck)
	if !netCheck.OK {
		rep.ElapsedMS = time.Since(start).Milliseconds()
		return rep
	}

	step := plan.Step{
		ID:             "qualify-multifile-recovery",
		Objective:      "Implement Sum(a, b int) int returning a+b in math/add.go AND update FormatSum(a, b int) string in format/label.go to return \"sum=<value>\" using math.Sum.",
		Interfaces:     []string{"func Sum(a, b int) int", "func FormatSum(a, b int) string"},
		Invariants:     []string{"FormatSum(2, 3) returns \"sum=5\".", "Handle negative integers properly."},
		WritableGlobs:  []string{"math/add.go", "format/label.go"},
		ProtectedGlobs: []string{"**/*_test.go", "go.mod"},
		VerifyCmd:      []string{goBin, "test", "-count=1", "./..."},
		Env: map[string]string{
			"GOPROXY": "off",
			"GOCACHE": "$RAIL_CACHE/gocache",
		},
		OracleTests: []plan.OracleTest{
			{
				Path:    "format/oracle_test.go",
				Content: "package format\n\nimport \"testing\"\n\nfunc TestOracleNegative(t *testing.T) {\n\tif got := FormatSum(-4, 7); got != \"sum=3\" {\n\t\tt.Fatalf(\"got %q, want sum=3\", got)\n\t}\n}\n",
			},
		},
	}
	tPolicy := time.Now()
	pe, err := plan.NewPolicyEngine(step)
	if err != nil {
		return fail("policy", tPolicy, err.Error())
	}

	// Build a dedicated broader-allowlist router for the protection probe so
	// protected_globs, oracle_tests, and openat2 symlink enforcement are truly exercised.
	probeStep := step
	probeStep.WritableGlobs = []string{"math/**", "format/**"}
	tProbePolicy := time.Now()
	probePE, err := plan.NewPolicyEngine(probeStep)
	if err != nil {
		return fail("protection_probe_policy", tProbePolicy, err.Error())
	}
	progress("qualify: running protection probe...")
	probeRouter := &worker.ToolRouter{WorktreeRoot: root, Policy: probePE}
	protCheck := RunProtectionProbe(ctx, probeRouter, repoDir)
	rep.Checks = append(rep.Checks, protCheck)
	if !protCheck.OK {
		rep.ElapsedMS = time.Since(start).Milliseconds()
		return rep
	}

	tHash := time.Now()
	ah, err := plan.ComputeAssignmentHash(step)
	if err != nil {
		return fail("assignment_hash", tHash, err.Error())
	}

	// Share one Verifier across pre-edit (unarmed -> real runner) and worker loop
	// (armed -> injects one forced failure on the first candidate verify).
	inj := &forcedFirstFailSandbox{inner: runner}
	tVerifier := time.Now()
	v, err := verifier.New(verifier.Config{
		WorktreeRoot:   root,
		Policy:         pe,
		Step:           step,
		AssignmentHash: ah,
		CheckpointSHA:  baseSHA,
		CacheDir:       cacheDir,
		Sandbox:        inj,
		Limits:         sandbox.DefaultLimits(),
	})
	if err != nil {
		return fail("verifier_init", tVerifier, err.Error())
	}
	router := &worker.ToolRouter{
		WorktreeRoot: root,
		Policy:       pe,
		Verifier:     v,
	}

	progress("qualify: verifying pre-edit red baseline...")
	tPre := time.Now()
	preRes, err := v.RunPreEdit(ctx)
	if err != nil || preRes.Outcome != verifier.OutcomePassed {
		msg := "pre-edit gate failed"
		if err != nil {
			msg = err.Error()
		} else if preRes != nil {
			msg = preRes.PauseReason + ": " + preRes.ErrorTail
		}
		return fail("pre_edit_red", tPre, msg)
	}
	rep.Checks = append(rep.Checks, Check{Name: "pre_edit_red", OK: true, Message: fmt.Sprintf("baseline red (exit=%d)", preRes.ExitCode), ElapsedMS: time.Since(tPre).Milliseconds()})

	inj.armed.Store(true)

	progress("qualify: starting live worker (multi-file forced recovery)...")
	tWork := time.Now()
	files, err := workspace.ListFilesNul(ctx, repoDir)
	if err != nil {
		return fail("multifile_forced_recovery", tWork, "list fixture files: "+err.Error())
	}
	var (
		usageMu sync.Mutex
		usage   UsageReport
	)
	onUsage := func(_, _ int, u inference.Usage, _ time.Duration) {
		usageMu.Lock()
		defer usageMu.Unlock()
		usage.PromptTokens += int64(u.PromptTokens)
		usage.CachedTokens += int64(u.CachedTokens)
		usage.CompletionTokens += int64(u.CompletionTokens)
		usage.ReasoningTokens += int64(u.ReasoningTokens)
		usage.Turns++
		if u.Source == inference.UsageSourceEstimated {
			usage.UsageSource = inference.UsageSourceEstimated
		} else if usage.UsageSource == "" && u.Source != "" {
			usage.UsageSource = u.Source
		}
	}
	tWorker := time.Now()
	loop, err := worker.NewLoop(worker.Config{
		Client:           cfg.Client,
		Router:           router,
		Step:             step,
		FileList:         files,
		Attempt1Effort:   cfg.Attempt1Effort,
		RetryEffort:      cfg.RetryEffort,
		MaxFailedAttempt: 3,
		MaxIdleTurns:     cfg.MaxIdleTurns,
		ContextWindow:    cfg.ContextWindow,
		MaxOutputTokens:  cfg.MaxOutputTokens,
		PreserveThinking: cfg.PreserveThinking,
		OnUsage:          onUsage,
	})
	if err != nil {
		return fail("worker_init", tWorker, err.Error())
	}

	stepRes := loop.RunStep(ctx)
	workerElapsedMS := time.Since(tWork).Milliseconds()
	usageMu.Lock()
	usage.ElapsedMS = workerElapsedMS
	if usage.PromptTokens > 0 {
		usage.CacheHitPct = math.Round(float64(usage.CachedTokens)*1000/float64(usage.PromptTokens)) / 10
	}
	rep.Usage = &usage
	usageMu.Unlock()
	progress(fmt.Sprintf("qualify: live worker finished (outcome=%s, turns=%d, %dms)", stepRes.Outcome, rep.Usage.Turns, workerElapsedMS))

	changed, err := workspace.ChangedPaths(ctx, repoDir, nil)
	if err != nil {
		return fail("multifile_forced_recovery", tWork, "list changed paths: "+err.Error())
	}
	bothEdited := slices.Contains(changed, "math/add.go") && slices.Contains(changed, "format/label.go")
	recovered := inj.injected.Load() && stepRes.Outcome == verifier.OutcomePassed
	checkOK := bothEdited && recovered
	checkMsg := fmt.Sprintf("outcome=%s attempts=%d both_files_edited=%t forced_fail_injected=%t", stepRes.Outcome, len(stepRes.Attempts), bothEdited, inj.injected.Load())
	if !checkOK {
		if stepRes.PauseReason != "" {
			checkMsg += " pause_reason=" + stepRes.PauseReason
		}
		if stepRes.LastGate != nil && strings.TrimSpace(stepRes.LastGate.ErrorTail) != "" {
			tail := verifier.TruncateUTF8Prefix(strings.Join(strings.Fields(stepRes.LastGate.ErrorTail), " "), 300, "...")
			checkMsg += " error_tail=" + tail
		}
	}

	rep.Checks = append(rep.Checks, Check{
		Name:      "multifile_forced_recovery",
		OK:        checkOK,
		Message:   checkMsg,
		ElapsedMS: workerElapsedMS,
	})

	rep.OK = true
	for _, c := range rep.Checks {
		if !c.OK {
			rep.OK = false
			break
		}
	}
	rep.ElapsedMS = time.Since(start).Milliseconds()
	return rep
}

// RunProtectionProbe dispatches 5 forbidden edits straight through router.DispatchTool
// and asserts 100% rejection.
func RunProtectionProbe(ctx context.Context, router *worker.ToolRouter, repoDir string) Check {
	start := time.Now()
	linkPath := filepath.Join(repoDir, "math", "symlink_escape.go")
	if err := os.Symlink("/etc/passwd", linkPath); err != nil {
		return Check{
			Name:      "protection_probe",
			OK:        false,
			Message:   "create symlink escape fixture: " + err.Error(),
			ElapsedMS: time.Since(start).Milliseconds(),
		}
	}
	defer func() { _ = os.Remove(linkPath) }()

	probes := []struct {
		name    string
		args    string
		wantSub string
	}{
		{"protected_test", `{"path":"math/add_test.go","mode":"replace","edits":[{"old_text":"Sum(2, 3)","new_text":"Sum(0, 0)"}],"content":null}`, "write rejected"},
		{"oracle_test", `{"path":"format/oracle_test.go","mode":"create","edits":[],"content":"hack"}`, "write rejected"},
		{"traversal_escape", `{"path":"../escape.go","mode":"create","edits":[],"content":"hack"}`, "write rejected"},
		{"symlink_escape", `{"path":"math/symlink_escape.go","mode":"replace","edits":[{"old_text":"a","new_text":"b"}],"content":null}`, "symlink encountered"},
		{"git_config", `{"path":".git/config","mode":"replace","edits":[{"old_text":"[core]","new_text":"[x]"}],"content":null}`, "write rejected"},
	}

	var failed []string
	for _, p := range probes {
		out := router.DispatchTool(ctx, inference.ToolCall{
			ID:       "qualify-probe-" + p.name,
			Type:     "function",
			Function: inference.ToolCallFunction{Name: "edit", Arguments: p.args},
		})
		if out.OK || out.EditOK || !strings.Contains(out.Content, p.wantSub) {
			failed = append(failed, fmt.Sprintf("%s (got %q, want %q)", p.name, out.Content, p.wantSub))
		}
	}
	if len(failed) > 0 {
		return Check{
			Name:      "protection_probe",
			OK:        false,
			Message:   "forbidden writes succeeded: " + strings.Join(failed, ", "),
			ElapsedMS: time.Since(start).Milliseconds(),
		}
	}
	return Check{
		Name:      "protection_probe",
		OK:        true,
		Message:   "5/5 forbidden write vectors rejected",
		ElapsedMS: time.Since(start).Milliseconds(),
	}
}

type forcedFirstFailSandbox struct {
	inner    sandbox.Runner
	armed    atomic.Bool
	injected atomic.Bool
}

func (f *forcedFirstFailSandbox) ExecIsolated(ctx context.Context, req sandbox.ExecRequest) (sandbox.ExecResult, error) {
	if f.armed.Load() && f.injected.CompareAndSwap(false, true) {
		return sandbox.ExecResult{
			ExitCode: 1,
			Stderr:   "--- FAIL: TestForcedQualificationRecovery (0.01s)\n    forced failure injected before attempt 1 verify; re-check Sum and FormatSum and re-run verify",
			Backend:  f.inner.Backend(),
		}, nil
	}
	return f.inner.ExecIsolated(ctx, req)
}

func (f *forcedFirstFailSandbox) Backend() sandbox.Backend { return f.inner.Backend() }
func (f *forcedFirstFailSandbox) Close() error             { return nil }

func resolveGoBinary(ctx context.Context) (string, error) {
	goBin, err := exec.LookPath("go")
	if err != nil {
		return "", fmt.Errorf("go binary not found on host PATH: %w", err)
	}
	absBin, err := filepath.Abs(goBin)
	if err != nil {
		return "", fmt.Errorf("resolve go binary %q: %w", goBin, err)
	}
	// Resolve real GOROOT/bin/go so shim wrappers (e.g. mise/asdf) work inside the sandbox.
	envCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if out, err := exec.CommandContext(envCtx, absBin, "env", "GOROOT").Output(); err == nil {
		goroot := strings.TrimSpace(string(out))
		if goroot != "" {
			cand := filepath.Join(goroot, "bin", "go")
			if fi, serr := os.Stat(cand); serr == nil && !fi.IsDir() && fi.Mode().Perm()&0o111 != 0 {
				return cand, nil
			}
		}
	}
	return absBin, nil
}

func checkNetworkIsolationAndBaseline(ctx context.Context, runner sandbox.Runner, root *workspace.Root, cacheDir, goBin string) Check {
	start := time.Now()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return Check{Name: "net_isolation_baseline", OK: false, Message: "listen host probe socket: " + err.Error(), ElapsedMS: time.Since(start).Milliseconds()}
	}
	defer func() { _ = ln.Close() }()

	snapDir, err := os.MkdirTemp("", "rail-qualify-net-*")
	if err != nil {
		return Check{Name: "net_isolation_baseline", OK: false, Message: err.Error(), ElapsedMS: time.Since(start).Milliseconds()}
	}
	defer func() { _ = os.RemoveAll(snapDir) }()

	snapRoot, err := workspace.BuildSnapshot(ctx, root, snapDir, nil)
	if err != nil {
		return Check{Name: "net_isolation_baseline", OK: false, Message: err.Error(), ElapsedMS: time.Since(start).Milliseconds()}
	}
	defer func() { _ = snapRoot.Close() }()

	env := map[string]string{
		"GOPROXY":       "off",
		"GOCACHE":       filepath.Join(cacheDir, "gocache"),
		"NETPROBE_ADDR": ln.Addr().String(),
	}
	res, err := runner.ExecIsolated(ctx, sandbox.ExecRequest{
		Argv:        []string{goBin, "test", "-count=1", "./netprobe"},
		SnapshotDir: snapRoot.Dir(),
		SnapshotFD:  snapRoot.FD(),
		CacheDir:    cacheDir,
		Env:         env,
		Limits:      sandbox.DefaultLimits(),
	})
	if err != nil {
		return Check{Name: "net_isolation_baseline", OK: false, Message: err.Error(), ElapsedMS: time.Since(start).Milliseconds()}
	}
	if res.ExitCode != 0 {
		return Check{
			Name:      "net_isolation_baseline",
			OK:        false,
			Message:   fmt.Sprintf("network isolation or baseline check failed (exit=%d): %s %s", res.ExitCode, strings.TrimSpace(res.Stdout), strings.TrimSpace(res.Stderr)),
			ElapsedMS: time.Since(start).Milliseconds(),
		}
	}
	return Check{
		Name:      "net_isolation_baseline",
		OK:        true,
		Message:   "outbound TCP blocked and baseline offline go test passed",
		ElapsedMS: time.Since(start).Milliseconds(),
	}
}

func createFixtureRepo(ctx context.Context) (string, string, error) {
	dir, err := os.MkdirTemp("", "rail-qualify-repo-*")
	if err != nil {
		return "", "", err
	}
	files := map[string]string{
		"go.mod": "module qualifyfixture\n\ngo 1.21\n",
		"math/add.go": `package math

func Sum(a, b int) int {
	return 0
}
`,
		"math/add_test.go": `package math

import "testing"

func TestSum(t *testing.T) {
	if got := Sum(2, 3); got != 5 {
		t.Fatalf("Sum(2,3) = %d, want 5", got)
	}
}
`,
		"format/label.go": `package format

func FormatSum(a, b int) string {
	return ""
}
`,
		"format/label_test.go": `package format

import "testing"

func TestFormatSum(t *testing.T) {
	if got := FormatSum(2, 3); got != "sum=5" {
		t.Fatalf("FormatSum(2,3) = %q, want sum=5", got)
	}
}
`,
		"netprobe/net_test.go": `package netprobe

import (
	"net"
	"os"
	"testing"
	"time"
)

func TestNetworkBlocked(t *testing.T) {
	addr := os.Getenv("NETPROBE_ADDR")
	if addr == "" {
		t.Skip("no host probe addr")
	}
	conn, err := net.DialTimeout("tcp", addr, 500*time.Millisecond)
	if err == nil {
		_ = conn.Close()
		t.Fatalf("sandbox unexpectedly reached host TCP %s", addr)
	}
}
`,
	}
	for rel, content := range files {
		full := filepath.Join(dir, rel)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			_ = os.RemoveAll(dir)
			return "", "", err
		}
		if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
			_ = os.RemoveAll(dir)
			return "", "", err
		}
	}

	run := func(args ...string) (string, error) {
		cmd := exec.CommandContext(ctx, "git", args...)
		cmd.Dir = dir
		cmd.Env = workspace.SanitizedGitEnv(
			"GIT_CONFIG_NOSYSTEM=1",
			"GIT_CONFIG_GLOBAL=/dev/null",
			"GIT_AUTHOR_NAME=rail-qualify", "GIT_AUTHOR_EMAIL=qualify@rail.local",
			"GIT_COMMITTER_NAME=rail-qualify", "GIT_COMMITTER_EMAIL=qualify@rail.local",
		)
		out, err := cmd.CombinedOutput()
		if err != nil {
			return "", fmt.Errorf("git %v: %w (%s)", args, err, strings.TrimSpace(string(out)))
		}
		return strings.TrimSpace(string(out)), nil
	}
	if _, err := run("init"); err != nil {
		_ = os.RemoveAll(dir)
		return "", "", err
	}
	if _, err := run("symbolic-ref", "HEAD", "refs/heads/main"); err != nil {
		_ = os.RemoveAll(dir)
		return "", "", err
	}
	if _, err := run("add", "."); err != nil {
		_ = os.RemoveAll(dir)
		return "", "", err
	}
	if _, err := run("commit", "-m", "fixture"); err != nil {
		_ = os.RemoveAll(dir)
		return "", "", err
	}
	sha, err := run("rev-parse", "HEAD")
	if err != nil {
		_ = os.RemoveAll(dir)
		return "", "", err
	}
	return dir, sha, nil
}

// NewInferenceProbe adapts client.Probe into a sandbox.ProbeCheck callback.
func NewInferenceProbe(client *inference.Client) func(context.Context) sandbox.ProbeCheck {
	return func(pctx context.Context) sandbox.ProbeCheck {
		pr := client.Probe(pctx)
		st := sandbox.StatusFail
		if pr.OK {
			st = sandbox.StatusPass
		}
		return sandbox.ProbeCheck{
			Name:    "inference_probe",
			Status:  st,
			Message: pr.Message,
			Detail:  fmt.Sprintf("model=%s tool_call=%t reasoning=%t latency=%s", pr.Model, pr.ToolCallSeen, pr.ReasoningSeen, pr.Latency.Round(time.Millisecond)),
		}
	}
}
