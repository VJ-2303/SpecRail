package verifier

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"os"
	"os/exec"
	"path"
	"slices"
	"strings"
	"time"

	"rail/internal/plan"
	"rail/internal/sandbox"
	"rail/internal/workspace"
)

// Verifier enforces Pre-Edit Red-before-Green, default-deny allowlist checks,
// immutable snapshot execution, mid-verification drift checks, and control probes.
type Verifier struct {
	cfg          Config
	oracleDigest map[string]string
	expandedEnv  map[string]string
}

// New constructs a Verifier for the configured step.
func New(cfg Config) (*Verifier, error) {
	if cfg.WorktreeRoot == nil {
		return nil, errors.New("verifier: WorktreeRoot must not be nil")
	}
	if cfg.Policy == nil {
		return nil, errors.New("verifier: Policy must not be nil")
	}
	if cfg.Sandbox == nil {
		return nil, errors.New("verifier: Sandbox must not be nil")
	}
	if len(cfg.Step.VerifyCmd) == 0 {
		return nil, errors.New("verifier: step verify_cmd must not be empty")
	}

	oracles := make(map[string]string, len(cfg.Step.OracleTests))
	for _, ot := range cfg.Step.OracleTests {
		sum := sha256.Sum256([]byte(ot.Content))
		oracles[path.Clean(ot.Path)] = hex.EncodeToString(sum[:])
	}

	return &Verifier{
		cfg:          cfg,
		oracleDigest: oracles,
		expandedEnv:  plan.ExpandStepEnv(cfg.Step.Env, cfg.CacheDir),
	}, nil
}

// OracleDigests returns expected SHA-256 digests keyed by cleaned relative path.
func (v *Verifier) OracleDigests() map[string]string {
	return maps.Clone(v.oracleDigest)
}

// MaterializeOracleTests writes step.OracleTests into the worktree strictly via
// openat2 after verifying none would overwrite a tracked file or .git path.
// Existing untracked files with matching bytes are accepted idempotently.
func (v *Verifier) MaterializeOracleTests(ctx context.Context) (map[string]string, error) {
	if len(v.cfg.Step.OracleTests) == 0 {
		return map[string]string{}, nil
	}
	paths := v.cfg.Policy.OraclePaths()
	if err := workspace.CheckOraclePathSafety(ctx, v.cfg.WorktreeRoot.Dir(), paths); err != nil {
		return nil, err
	}

	for _, ot := range v.cfg.Step.OracleTests {
		clean := path.Clean(ot.Path)
		wantBytes := []byte(ot.Content)
		wantDigest := v.oracleDigest[clean]

		existing, err := v.cfg.WorktreeRoot.ReadFile(clean, int64(len(wantBytes))+1)
		if err == nil {
			sum := sha256.Sum256(existing)
			if hex.EncodeToString(sum[:]) == wantDigest {
				continue
			}
			return nil, fmt.Errorf("%w: existing untracked file %s conflicts with oracle test", workspace.ErrOracleOverwrite, clean)
		} else if !errors.Is(err, workspace.ErrNotFound) {
			if errors.Is(err, workspace.ErrOutputTooLarge) ||
				errors.Is(err, workspace.ErrIsDir) ||
				errors.Is(err, workspace.ErrSymlinkEncountered) {
				return nil, fmt.Errorf("%w: existing oracle path %s conflicts: %v", workspace.ErrOracleOverwrite, clean, err)
			}
			return nil, fmt.Errorf("inspect oracle path %s: %w", clean, err)
		}

		if err := v.cfg.WorktreeRoot.WriteFileAtomic(clean, wantBytes, 0o644); err != nil {
			return nil, fmt.Errorf("write oracle test %s: %w", clean, err)
		}
	}

	return v.hashProtectedAndOracle(ctx)
}

// RunPreEdit implements the Pre-Edit Red-before-Green gate when oracle_tests exist.
// verify_cmd must exit non-zero on the unmodified tree; exit 0 pauses immediately
// with pre_edit_already_passed at zero worker cost.
func (v *Verifier) RunPreEdit(ctx context.Context) (*GateResult, error) {
	start := time.Now()
	protectedHashes, err := v.MaterializeOracleTests(ctx)
	if err != nil {
		if errors.Is(err, workspace.ErrOracleOverwrite) {
			return &GateResult{
				Outcome:     OutcomeFailed,
				PauseReason: PauseOracleConflict,
				ErrorTail:   err.Error(),
				ErrorHash:   NormalizeErrorHash(v.cfg.Step.VerifyCmd, err.Error()),
				Duration:    time.Since(start),
			}, nil
		}
		return &GateResult{
			Outcome:     OutcomeInfraError,
			PauseReason: PauseInfraUnavailable,
			ErrorTail:   err.Error(),
			Duration:    time.Since(start),
		}, err
	}
	if len(v.cfg.Step.OracleTests) == 0 {
		return &GateResult{
			Outcome:         OutcomePassed,
			ProtectedHashes: protectedHashes,
			Duration:        time.Since(start),
		}, nil
	}

	res, snapErr := v.execInSnapshot(ctx, v.cfg.Step.VerifyCmd, v.cfg.Limits)
	if snapErr != nil {
		return nil, snapErr
	}
	out := &GateResult{
		CommandArgv:     slices.Clone(v.cfg.Step.VerifyCmd),
		ExitCode:        res.ExitCode,
		Stdout:          res.Stdout,
		Stderr:          res.Stderr,
		TimedOut:        res.TimedOut,
		OOMKilled:       res.OOMKilled,
		Signal:          res.Signal,
		ProtectedHashes: protectedHashes,
		Duration:        time.Since(start),
	}
	if res.TimedOut || res.OOMKilled || res.Signal != "" {
		out.Outcome = OutcomeInfraError
		out.PauseReason = PauseInfraUnavailable
		out.ErrorTail = DeduplicatedErrorTail(res.Stdout, res.Stderr, DefaultErrorTailBytes)
		out.ErrorHash = NormalizeErrorHash(v.cfg.Step.VerifyCmd, res.Stdout+"\n"+res.Stderr)
		return out, nil
	}
	if res.ExitCode == 0 {
		out.Outcome = OutcomeFailed
		out.PauseReason = PausePreEditAlreadyPassed
		out.ErrorTail = "pre-edit gate expected non-zero exit code with oracle_tests materialized, but verify_cmd exited 0"
		out.ErrorHash = NormalizeErrorHash(v.cfg.Step.VerifyCmd, "pre_edit_already_passed")
		return out, nil
	}

	out.Outcome = OutcomePassed
	out.ErrorHash = NormalizeErrorHash(v.cfg.Step.VerifyCmd, res.Stdout+"\n"+res.Stderr)
	out.ErrorTail = DeduplicatedErrorTail(res.Stdout, res.Stderr, DefaultErrorTailBytes)
	return out, nil
}

// RunGate executes the universal verification pipeline:
// scope validation -> candidate dedup -> pre/post snapshot hash drift check ->
// sandboxed verify_cmd (and optional regression_cmd) -> control probe on abnormal exit.
//
// commandID may be "", "verify" (verify_cmd + regression_cmd if configured),
// "verify_only" (verify_cmd only), or "regression" (regression_cmd only).
func (v *Verifier) RunGate(ctx context.Context, commandID string, timeoutOverride time.Duration) (*GateResult, error) {
	start := time.Now()
	runRegressionOnly := false
	runRegressionAfter := len(v.cfg.Step.RegressionCmd) > 0

	switch commandID {
	case "", "verify":
	case "verify_only":
		runRegressionAfter = false
	case "regression":
		if len(v.cfg.Step.RegressionCmd) == 0 {
			return nil, errors.New("verifier: step has no regression_cmd configured")
		}
		runRegressionOnly = true
		runRegressionAfter = false
	default:
		return nil, fmt.Errorf("verifier: unknown command_id %q (expected verify, verify_only, or regression)", commandID)
	}

	changed, err := workspace.ChangedPaths(ctx, v.cfg.WorktreeRoot.Dir(), v.cfg.ExcludePaths)
	if err != nil {
		return nil, fmt.Errorf("list changed paths: %w", err)
	}

	if err := v.checkOracleIntegrity(); err != nil {
		return &GateResult{
			Outcome:         OutcomeFailed,
			PauseReason:     PauseScopeViolation,
			ChangedPaths:    changed,
			ScopeViolations: []string{err.Error()},
			ErrorTail:       err.Error(),
			ErrorHash:       NormalizeErrorHash([]string{"scope_violation"}, err.Error()),
			Duration:        time.Since(start),
		}, nil
	}

	// Separate untouched harness-materialized oracle tests from worker edits.
	effectiveChanged := make([]string, 0, len(changed))
	var violations []string
	for _, p := range changed {
		clean := path.Clean(p)
		if wantDigest, isOracle := v.oracleDigest[clean]; isOracle {
			curDigests, err := workspace.HashFiles(v.cfg.WorktreeRoot, []string{clean})
			if err != nil {
				violations = append(violations, fmt.Sprintf("%s: oracle test integrity check failed: %v", clean, err))
				continue
			}
			if curDigests[clean] == wantDigest {
				continue // intact oracle test written by harness
			}
			violations = append(violations, fmt.Sprintf("%s: oracle test was modified", clean))
			continue
		}
		if err := v.cfg.Policy.AuthorizeWrite(clean); err != nil {
			violations = append(violations, fmt.Sprintf("%s: %v", clean, err))
			continue
		}
		effectiveChanged = append(effectiveChanged, clean)
	}

	if len(violations) > 0 {
		return &GateResult{
			Outcome:         OutcomeFailed,
			PauseReason:     PauseScopeViolation,
			ChangedPaths:    changed,
			ScopeViolations: violations,
			ErrorTail:       strings.Join(violations, "\n"),
			ErrorHash:       NormalizeErrorHash([]string{"scope_violation"}, strings.Join(violations, "\n")),
			Duration:        time.Since(start),
		}, nil
	}

	if len(effectiveChanged) == 0 {
		return &GateResult{
			Outcome:      OutcomeNoChange,
			ChangedPaths: effectiveChanged,
			Duration:     time.Since(start),
		}, nil
	}

	fileHashes, err := workspace.HashFiles(v.cfg.WorktreeRoot, effectiveChanged)
	if err != nil {
		return nil, fmt.Errorf("hash changed files: %w", err)
	}
	primaryCmd := v.cfg.Step.VerifyCmd
	cacheCmd := slices.Clone(v.cfg.Step.VerifyCmd)
	if runRegressionOnly {
		primaryCmd = v.cfg.Step.RegressionCmd
		cacheCmd = append([]string{"regression:"}, v.cfg.Step.RegressionCmd...)
	} else if runRegressionAfter {
		cacheCmd = append(cacheCmd, "--rail-regression-sep--")
		cacheCmd = append(cacheCmd, v.cfg.Step.RegressionCmd...)
	} else {
		cacheCmd = append([]string{"verify_only:"}, cacheCmd...)
	}
	candHash, err := plan.ComputeCandidateHash(v.cfg.AssignmentHash, cacheCmd, fileHashes)
	if err != nil {
		return nil, fmt.Errorf("compute candidate hash: %w", err)
	}

	if v.cfg.LookupCache != nil {
		if cached, hit, err := v.cfg.LookupCache(ctx, v.cfg.AssignmentHash, candHash); err != nil {
			return nil, fmt.Errorf("lookup cached attempt: %w", err)
		} else if hit && cached != nil {
			cp := *cached
			cp.FromCache = true
			cp.ChangedPaths = effectiveChanged
			cp.CandidateHash = candHash
			// Only full verify runs regression after verify_cmd. Preserve the cached
			// value for full verify instead of claiming regression ran for failures.
			cp.RegressionRan = cp.RegressionRan && runRegressionAfter
			cp.Duration = time.Since(start)
			return &cp, nil
		}
	}

	// Capture pre-verification digests across source + protected + oracle files.
	trackedBefore, err := v.allMonitoredPaths(ctx, effectiveChanged)
	if err != nil {
		return nil, err
	}
	preHashes, err := workspace.HashMonitoredFiles(v.cfg.WorktreeRoot, trackedBefore)
	if err != nil {
		return nil, fmt.Errorf("hash files before verification: %w", err)
	}

	limits := v.cfg.Limits
	if timeoutOverride > 0 {
		limits.Timeout = timeoutOverride
	}

	snapDir, snapRoot, err := v.buildTempSnapshot(ctx)
	if err != nil {
		return nil, err
	}
	defer func() {
		_ = snapRoot.Close()
		_ = os.RemoveAll(snapDir)
	}()

	gateOut, err := v.runCommandWithControlProbe(ctx, snapRoot, primaryCmd, limits, effectiveChanged, candHash)
	if err != nil {
		if gateOut != nil {
			gateOut.Duration = time.Since(start)
			return gateOut, err
		}
		return nil, err
	}
	gateOut.Duration = time.Since(start)

	if gateOut.Outcome == OutcomePassed && runRegressionAfter {
		gateOut.RegressionRan = true
		regOut, err := v.runCommandWithControlProbe(ctx, snapRoot, v.cfg.Step.RegressionCmd, limits, effectiveChanged, candHash)
		if err != nil {
			if regOut != nil {
				regOut.RegressionRan = true
				regOut.Duration = time.Since(start)
				return regOut, err
			}
			return nil, err
		}
		if regOut.Outcome != OutcomePassed {
			regOut.RegressionRan = true
			regOut.Duration = time.Since(start)
			gateOut = regOut
		}
	}

	// Post-verification drift check on live worktree.
	trackedAfter, err := v.allMonitoredPaths(ctx, effectiveChanged)
	if err != nil {
		return nil, err
	}
	postHashes, err := workspace.HashMonitoredFiles(v.cfg.WorktreeRoot, trackedAfter)
	if err != nil {
		return nil, fmt.Errorf("hash files after verification: %w", err)
	}
	drifted := diffHashMaps(preHashes, postHashes)
	if len(drifted) > 0 {
		gateOut.Outcome = OutcomeInfraError
		gateOut.PauseReason = PauseMidVerificationDrift
		gateOut.DriftedPaths = drifted
		gateOut.ErrorTail = "mid-verification drift detected on: " + strings.Join(drifted, ", ")
		gateOut.ErrorHash = NormalizeErrorHash([]string{"mid_verification_drift"}, strings.Join(drifted, "\n"))
	}

	gateOut.Duration = time.Since(start)
	return gateOut, nil
}

func (v *Verifier) runCommandWithControlProbe(
	ctx context.Context,
	snapRoot *workspace.Root,
	argv []string,
	limits sandbox.Limits,
	changed []string,
	candHash string,
) (*GateResult, error) {
	res, err := v.cfg.Sandbox.ExecIsolated(ctx, sandbox.ExecRequest{
		Argv:            argv,
		SnapshotDir:     snapRoot.Dir(),
		SnapshotFD:      snapRoot.FD(),
		CacheDir:        v.cfg.CacheDir,
		Env:             v.expandedEnv,
		Limits:          limits,
		WritableOverlay: true,
	})
	if err != nil {
		if ctx.Err() != nil {
			return &GateResult{
				Outcome:       OutcomeInterrupted,
				CandidateHash: candHash,
				ChangedPaths:  changed,
				CommandArgv:   slices.Clone(argv),
			}, ctx.Err()
		}
		return &GateResult{
			Outcome:       OutcomeInfraError,
			PauseReason:   PauseInfraUnavailable,
			CandidateHash: candHash,
			ChangedPaths:  changed,
			CommandArgv:   slices.Clone(argv),
			ErrorTail:     err.Error(),
			ErrorHash:     NormalizeErrorHash(argv, err.Error()),
		}, nil
	}

	out := &GateResult{
		CandidateHash: candHash,
		ChangedPaths:  changed,
		CommandArgv:   slices.Clone(argv),
		ExitCode:      res.ExitCode,
		Stdout:        res.Stdout,
		Stderr:        res.Stderr,
		TimedOut:      res.TimedOut,
		OOMKilled:     res.OOMKilled,
		Signal:        res.Signal,
	}

	if res.ExitCode == 0 && !res.TimedOut && !res.OOMKilled && res.Signal == "" {
		out.Outcome = OutcomePassed
		return out, nil
	}

	combined := res.Stdout + "\n" + res.Stderr
	out.ErrorHash = NormalizeErrorHash(argv, combined)
	out.ErrorTail = DeduplicatedErrorTail(res.Stdout, res.Stderr, DefaultErrorTailBytes)

	// Normal non-zero exit (test/compile failure) -> reproducible failed attempt.
	if !res.TimedOut && !res.OOMKilled && res.Signal == "" {
		out.Outcome = OutcomeFailed
		return out, nil
	}

	// Abnormal exit (timeout, OOM, or signal) -> clean baseline control probe.
	if ctx.Err() != nil {
		out.Outcome = OutcomeInterrupted
		return out, ctx.Err()
	}
	if v.cfg.CheckpointSHA == "" {
		out.Outcome = OutcomeFailed
		out.ControlProbeNote = "no checkpoint SHA available for control probe"
		return out, nil
	}
	baseRes, baseErr := v.RunControlProbe(ctx, argv, limits)
	if baseErr != nil {
		if ctx.Err() != nil {
			out.Outcome = OutcomeInterrupted
			return out, ctx.Err()
		}
		out.Outcome = OutcomeInfraError
		out.PauseReason = PauseInfraUnavailable
		out.ControlProbeNote = "baseline control probe error: " + baseErr.Error()
		return out, nil
	}
	if baseRes.TimedOut || baseRes.OOMKilled || baseRes.Signal != "" || baseRes.ExitCode != 0 {
		out.Outcome = OutcomeInfraError
		out.PauseReason = PauseInfraUnavailable
		out.ControlProbeNote = fmt.Sprintf("baseline also failed (exit=%d timed_out=%v oom=%v sig=%s)", baseRes.ExitCode, baseRes.TimedOut, baseRes.OOMKilled, baseRes.Signal)
		return out, nil
	}

	// Baseline passed -> rerun candidate once to detect flakiness.
	rerun, rerunErr := v.cfg.Sandbox.ExecIsolated(ctx, sandbox.ExecRequest{
		Argv:            argv,
		SnapshotDir:     snapRoot.Dir(),
		SnapshotFD:      snapRoot.FD(),
		CacheDir:        v.cfg.CacheDir,
		Env:             v.expandedEnv,
		Limits:          limits,
		WritableOverlay: true,
	})
	if rerunErr == nil && rerun.ExitCode == 0 && !rerun.TimedOut && !rerun.OOMKilled && rerun.Signal == "" {
		out.Outcome = OutcomeFlaky
		out.PauseReason = PauseFlakyTestDetected
		out.ControlProbeNote = "baseline passed and candidate passed on single rerun"
		return out, nil
	}
	out.Outcome = OutcomeFailed
	out.ControlProbeNote = "baseline passed and candidate failed again on rerun"
	return out, nil
}

// RunControlProbe extracts CheckpointSHA into a clean temp directory (via a
// temporary index with read-tree + checkout-index to bypass .gitattributes
// export-ignore/export-subst) and runs argv inside the sandbox.
func (v *Verifier) RunControlProbe(ctx context.Context, argv []string, limits sandbox.Limits) (sandbox.ExecResult, error) {
	baseDir, err := os.MkdirTemp("", "rail-control-probe-*")
	if err != nil {
		return sandbox.ExecResult{}, fmt.Errorf("create control probe dir: %w", err)
	}
	defer func() { _ = os.RemoveAll(baseDir) }()

	if err := extractCommitStrict(ctx, v.cfg.WorktreeRoot.Dir(), v.cfg.CheckpointSHA, baseDir); err != nil {
		return sandbox.ExecResult{}, fmt.Errorf("extract checkpoint %s: %w", v.cfg.CheckpointSHA, err)
	}
	baseRoot, err := workspace.OpenRoot(baseDir)
	if err != nil {
		return sandbox.ExecResult{}, err
	}
	defer func() { _ = baseRoot.Close() }()

	// Materialize oracle_tests into the control-probe tree so verify_cmd referencing
	// an oracle test path accurately evaluates baseline behavior.
	for _, ot := range v.cfg.Step.OracleTests {
		if err := baseRoot.WriteFileAtomic(path.Clean(ot.Path), []byte(ot.Content), 0o644); err != nil {
			return sandbox.ExecResult{}, fmt.Errorf("materialize oracle test %s in control probe: %w", ot.Path, err)
		}
	}

	return v.cfg.Sandbox.ExecIsolated(ctx, sandbox.ExecRequest{
		Argv:            argv,
		SnapshotDir:     baseRoot.Dir(),
		SnapshotFD:      baseRoot.FD(),
		CacheDir:        v.cfg.CacheDir,
		Env:             v.expandedEnv,
		Limits:          limits,
		WritableOverlay: true,
	})
}

func extractCommitStrict(ctx context.Context, repoDir, commitSHA, dstDir string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	// Use a temporary index with read-tree + checkout-index instead of git archive
	// so repository .gitattributes (export-ignore/export-subst) cannot hide or alter baseline files.
	idxFile, err := os.CreateTemp("", "rail-probe-idx-*")
	if err != nil {
		return err
	}
	idxPath := idxFile.Name()
	_ = idxFile.Close()
	_ = os.Remove(idxPath) // git read-tree creates the index file fresh
	defer func() { _ = os.Remove(idxPath) }()

	env := sanitizedProbeGitEnv(idxPath)
	rt := exec.CommandContext(ctx, "git", "-c", "core.fsmonitor=false", "read-tree", commitSHA)
	rt.Dir = repoDir
	rt.Env = env
	if out, err := rt.CombinedOutput(); err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return fmt.Errorf("git read-tree: %w", ctxErr)
		}
		return fmt.Errorf("git read-tree: %w (%s)", err, strings.TrimSpace(string(out)))
	}

	co := exec.CommandContext(ctx, "git", "-c", "core.fsmonitor=false", "-c", "core.symlinks=false", "--work-tree="+dstDir, "checkout-index", "-a", "-f")
	co.Dir = repoDir
	co.Env = env
	if out, err := co.CombinedOutput(); err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return fmt.Errorf("git checkout-index: %w", ctxErr)
		}
		return fmt.Errorf("git checkout-index: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func sanitizedProbeGitEnv(indexPath string) []string {
	blocked := map[string]bool{
		"GIT_DIR":                          true,
		"GIT_WORK_TREE":                    true,
		"GIT_INDEX_FILE":                   true,
		"GIT_OBJECT_DIRECTORY":             true,
		"GIT_ALTERNATE_OBJECT_DIRECTORIES": true,
		"GIT_COMMON_DIR":                   true,
		"GIT_CEILING_DIRECTORIES":          true,
		"GIT_LITERAL_PATHSPECS":            true,
		"GIT_ICASE_PATHSPECS":              true,
		"GIT_GLOB_PATHSPECS":               true,
		"GIT_NOGLOB_PATHSPECS":             true,
		"GIT_EXTERNAL_DIFF":                true,
		"GIT_PREFIX":                       true,
		"GIT_ATTR_SOURCE":                  true,
		"GIT_CONFIG_COUNT":                 true,
		"GIT_CONFIG_PARAMETERS":            true,
		"GIT_TERMINAL_PROMPT":              true,
	}
	env := os.Environ()
	out := make([]string, 0, len(env)+3)
	for _, entry := range env {
		key, _, ok := strings.Cut(entry, "=")
		if !ok || blocked[key] {
			continue
		}
		out = append(out, entry)
	}
	out = append(out, "GIT_TERMINAL_PROMPT=0", "GIT_LITERAL_PATHSPECS=1", "GIT_INDEX_FILE="+indexPath)
	return out
}

func (v *Verifier) buildTempSnapshot(ctx context.Context) (string, *workspace.Root, error) {
	snapDir, err := os.MkdirTemp("", "rail-snapshot-*")
	if err != nil {
		return "", nil, fmt.Errorf("create snapshot temp dir: %w", err)
	}
	snapRoot, err := workspace.BuildSnapshot(ctx, v.cfg.WorktreeRoot, snapDir, v.cfg.ExcludePaths)
	if err != nil {
		_ = os.RemoveAll(snapDir)
		return "", nil, fmt.Errorf("build immutable snapshot: %w", err)
	}
	return snapDir, snapRoot, nil
}

func (v *Verifier) execInSnapshot(ctx context.Context, argv []string, limits sandbox.Limits) (sandbox.ExecResult, error) {
	snapDir, snapRoot, err := v.buildTempSnapshot(ctx)
	if err != nil {
		return sandbox.ExecResult{}, err
	}
	defer func() {
		_ = snapRoot.Close()
		_ = os.RemoveAll(snapDir)
	}()
	return v.cfg.Sandbox.ExecIsolated(ctx, sandbox.ExecRequest{
		Argv:            argv,
		SnapshotDir:     snapRoot.Dir(),
		SnapshotFD:      snapRoot.FD(),
		CacheDir:        v.cfg.CacheDir,
		Env:             v.expandedEnv,
		Limits:          limits,
		WritableOverlay: true,
	})
}

func (v *Verifier) allMonitoredPaths(ctx context.Context, extra []string) ([]string, error) {
	files, err := workspace.ListFilesNul(ctx, v.cfg.WorktreeRoot.Dir())
	if err != nil {
		return nil, err
	}
	seen := make(map[string]struct{}, len(files)+len(extra)+len(v.oracleDigest))
	for _, f := range files {
		clean := path.Clean(f)
		if v.cfg.ExcludePaths[clean] {
			continue
		}
		seen[clean] = struct{}{}
	}
	for _, f := range extra {
		seen[path.Clean(f)] = struct{}{}
	}
	for f := range v.oracleDigest {
		seen[f] = struct{}{}
	}
	out := make([]string, 0, len(seen))
	for f := range seen {
		out = append(out, f)
	}
	slices.Sort(out)
	return out, nil
}

func (v *Verifier) hashProtectedAndOracle(ctx context.Context) (map[string]string, error) {
	files, err := workspace.ListFilesNul(ctx, v.cfg.WorktreeRoot.Dir())
	if err != nil {
		return nil, err
	}
	var targets []string
	for _, f := range files {
		clean := path.Clean(f)
		if v.cfg.ExcludePaths[clean] {
			continue
		}
		if v.cfg.Policy.MatchProtected(clean) || v.cfg.Policy.IsOraclePath(clean) {
			targets = append(targets, clean)
		}
	}
	for op := range v.oracleDigest {
		targets = append(targets, op)
	}
	slices.Sort(targets)
	targets = slices.Compact(targets)
	return workspace.HashMonitoredFiles(v.cfg.WorktreeRoot, targets)
}

func (v *Verifier) checkOracleIntegrity() error {
	for _, clean := range v.cfg.Policy.OraclePaths() {
		wantDigest := v.oracleDigest[clean]
		curDigests, err := workspace.HashFiles(v.cfg.WorktreeRoot, []string{clean})
		if err != nil {
			return fmt.Errorf("%s: oracle test integrity check failed: %w", clean, err)
		}
		if curDigests[clean] == workspace.DeletedDigest {
			return fmt.Errorf("%s: oracle test is missing", clean)
		}
		if curDigests[clean] != wantDigest {
			return fmt.Errorf("%s: oracle test was modified", clean)
		}
	}
	return nil
}

func diffHashMaps(before, after map[string]string) []string {
	keys := make(map[string]struct{}, len(before)+len(after))
	for k := range before {
		keys[k] = struct{}{}
	}
	for k := range after {
		keys[k] = struct{}{}
	}
	var drifted []string
	for k := range keys {
		if before[k] != after[k] {
			drifted = append(drifted, k)
		}
	}
	slices.Sort(drifted)
	return drifted
}
