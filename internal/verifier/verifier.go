package verifier

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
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

	oracles := OracleDigests(cfg.Step.OracleTests)

	return &Verifier{
		cfg:          cfg,
		oracleDigest: oracles,
		expandedEnv:  plan.ExpandStepEnv(cfg.Step.Env, cfg.CacheDir),
	}, nil
}

// OracleDigests returns expected SHA-256 hex digests keyed by cleaned relative path.
func OracleDigests(oracles []plan.OracleTest) map[string]string {
	out := make(map[string]string, len(oracles))
	for _, ot := range oracles {
		sum := sha256.Sum256([]byte(ot.Content))
		out[path.Clean(ot.Path)] = hex.EncodeToString(sum[:])
	}
	return out
}

// MaterializeOracleTests writes step.OracleTests into the worktree strictly via
// openat2 after verifying none would overwrite a tracked file or .git path.
// Existing untracked files with matching bytes are accepted idempotently.
func (v *Verifier) MaterializeOracleTests(ctx context.Context) (map[string]string, error) {
	_, hashes, err := v.materializeOracleTestsWithList(ctx)
	return hashes, err
}

func (v *Verifier) materializeOracleTestsWithList(ctx context.Context) ([]string, map[string]string, error) {
	if len(v.cfg.Step.OracleTests) == 0 {
		return nil, map[string]string{}, nil
	}
	paths := v.cfg.Policy.OraclePaths()
	if err := workspace.CheckOraclePathSafety(ctx, v.cfg.WorktreeRoot.Dir(), paths); err != nil {
		return nil, nil, err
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
			return nil, nil, fmt.Errorf("%w: existing untracked file %s conflicts with oracle test", workspace.ErrOracleOverwrite, clean)
		} else if !errors.Is(err, workspace.ErrNotFound) {
			if errors.Is(err, workspace.ErrOutputTooLarge) ||
				errors.Is(err, workspace.ErrIsDir) ||
				errors.Is(err, workspace.ErrSymlinkEncountered) {
				return nil, nil, fmt.Errorf("%w: existing oracle path %s conflicts: %v", workspace.ErrOracleOverwrite, clean, err)
			}
			return nil, nil, fmt.Errorf("inspect oracle path %s: %w", clean, err)
		}

		if err := v.cfg.WorktreeRoot.WriteFileAtomic(clean, wantBytes, 0o644); err != nil {
			return nil, nil, fmt.Errorf("write oracle test %s: %w", clean, err)
		}
	}

	files, err := workspace.ListFilesNul(ctx, v.cfg.WorktreeRoot.Dir())
	if err != nil {
		return nil, nil, err
	}
	hashes, err := HashProtectedFiles(v.cfg.WorktreeRoot, files, v.cfg.Policy, v.cfg.ExcludePaths, paths)
	if err != nil {
		return nil, nil, err
	}
	return files, hashes, nil
}

// RunPreEdit implements the Pre-Edit Red-before-Green gate when oracle_tests exist.
// verify_cmd must exit non-zero on the unmodified tree; exit 0 pauses immediately
// with pre_edit_already_passed at zero worker cost.
func (v *Verifier) RunPreEdit(ctx context.Context) (*GateResult, error) {
	start := time.Now()
	files, protectedHashes, err := v.materializeOracleTestsWithList(ctx)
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

	snapDir, snapRoot, err := v.buildTempSnapshotFromList(ctx, files)
	if err != nil {
		return nil, err
	}
	defer func() {
		_ = snapRoot.Close()
		_ = os.RemoveAll(snapDir)
	}()
	res, snapErr := v.execInSnapshotRoot(ctx, snapRoot, v.cfg.Step.VerifyCmd, v.cfg.Limits)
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
	if isAbnormalResult(res) {
		out.Outcome = OutcomeInfraError
		out.PauseReason = PauseInfraUnavailable
		out.ErrorTail = DeduplicatedErrorTail(res.Stdout, res.Stderr, MaxVerifyOutputBytes)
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
	out.ErrorTail = DeduplicatedErrorTail(res.Stdout, res.Stderr, MaxVerifyOutputBytes)
	return out, nil
}

func (v *Verifier) validateCommandID(commandID string) (runRegressionOnly, runRegressionAfter bool, err error) {
	runRegressionAfter = len(v.cfg.Step.RegressionCmd) > 0
	switch commandID {
	case "", "verify":
		return false, runRegressionAfter, nil
	case "verify_only":
		return false, false, nil
	case "regression":
		if len(v.cfg.Step.RegressionCmd) == 0 {
			return false, false, errors.New("verifier: step has no regression_cmd configured")
		}
		return true, false, nil
	default:
		return false, false, fmt.Errorf("verifier: unknown command_id %q (expected verify, verify_only, or regression)", commandID)
	}
}

func (v *Verifier) checkScopeAndChanges(ctx context.Context, start time.Time) (effectiveChanged []string, failResult *GateResult, err error) {
	changed, err := workspace.ChangedPaths(ctx, v.cfg.WorktreeRoot.Dir(), v.cfg.ExcludePaths)
	if err != nil {
		return nil, nil, fmt.Errorf("list changed paths: %w", err)
	}
	if err := VerifyOracleIntegrity(v.cfg.WorktreeRoot, v.cfg.Policy.OraclePaths(), v.oracleDigest); err != nil {
		return nil, &GateResult{
			Outcome:         OutcomeFailed,
			PauseReason:     PauseScopeViolation,
			ChangedPaths:    changed,
			ScopeViolations: []string{err.Error()},
			ErrorTail:       err.Error(),
			ErrorHash:       NormalizeErrorHash([]string{"scope_violation"}, err.Error()),
			Duration:        time.Since(start),
		}, nil
	}

	// Separate untouched harness-materialized oracle tests (already verified above) from worker edits.
	effectiveChanged = make([]string, 0, len(changed))
	var violations []string
	for _, p := range changed {
		clean := path.Clean(p)
		if _, isOracle := v.oracleDigest[clean]; isOracle {
			continue
		}
		if err := v.cfg.Policy.AuthorizeWrite(clean); err != nil {
			violations = append(violations, fmt.Sprintf("%s: %v", clean, err))
			continue
		}
		effectiveChanged = append(effectiveChanged, clean)
	}
	if len(violations) > 0 {
		return nil, &GateResult{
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
		return nil, &GateResult{
			Outcome:      OutcomeNoChange,
			ChangedPaths: effectiveChanged,
			Duration:     time.Since(start),
		}, nil
	}
	return effectiveChanged, nil, nil
}

func (v *Verifier) lookupCachedGate(ctx context.Context, candHash string, effectiveChanged []string, runRegressionAfter bool, start time.Time) (*GateResult, bool, error) {
	if v.cfg.LookupCache == nil {
		return nil, false, nil
	}
	cached, hit, err := v.cfg.LookupCache(ctx, v.cfg.AssignmentHash, candHash)
	if err != nil {
		return nil, false, fmt.Errorf("lookup cached attempt: %w", err)
	}
	if !hit || cached == nil {
		return nil, false, nil
	}
	cp := *cached
	cp.FromCache = true
	cp.ChangedPaths = effectiveChanged
	cp.CandidateHash = candHash
	// Only full verify runs regression after verify_cmd. Preserve the cached
	// value for full verify instead of claiming regression ran for failures.
	cp.RegressionRan = cp.RegressionRan && runRegressionAfter
	cp.Duration = time.Since(start)
	return &cp, true, nil
}

func (v *Verifier) verifyDrift(ctx context.Context, effectiveChanged []string, preHashes map[string]string, gateOut *GateResult) error {
	trackedAfter, err := v.allMonitoredPaths(ctx, effectiveChanged)
	if err != nil {
		return err
	}
	postHashes, err := workspace.HashMonitoredFiles(v.cfg.WorktreeRoot, trackedAfter)
	if err != nil {
		return fmt.Errorf("hash files after verification: %w", err)
	}
	drifted := diffHashMaps(preHashes, postHashes)
	if len(drifted) > 0 {
		gateOut.Outcome = OutcomeInfraError
		gateOut.PauseReason = PauseMidVerificationDrift
		gateOut.DriftedPaths = drifted
		gateOut.ErrorTail = "mid-verification drift detected on: " + strings.Join(drifted, ", ")
		gateOut.ErrorHash = NormalizeErrorHash([]string{"mid_verification_drift"}, strings.Join(drifted, "\n"))
	}
	return nil
}

// RunGate executes the universal verification pipeline:
// scope validation -> candidate dedup -> pre/post snapshot hash drift check ->
// sandboxed verify_cmd (and optional regression_cmd) -> control probe on abnormal exit.
//
// commandID may be "", "verify" (verify_cmd + regression_cmd if configured),
// "verify_only" (verify_cmd only), or "regression" (regression_cmd only).
func (v *Verifier) RunGate(ctx context.Context, commandID string, timeoutOverride time.Duration) (*GateResult, error) {
	start := time.Now()
	runRegressionOnly, runRegressionAfter, err := v.validateCommandID(commandID)
	if err != nil {
		return nil, err
	}

	effectiveChanged, earlyRes, err := v.checkScopeAndChanges(ctx, start)
	if err != nil || earlyRes != nil {
		return earlyRes, err
	}

	fileHashes, err := workspace.HashFiles(v.cfg.WorktreeRoot, effectiveChanged)
	if err != nil {
		return nil, fmt.Errorf("hash changed files: %w", err)
	}
	primaryCmd := v.cfg.Step.VerifyCmd
	if runRegressionOnly {
		primaryCmd = v.cfg.Step.RegressionCmd
	}
	cacheCmd := CandidateCacheCmd(v.cfg.Step.VerifyCmd, v.cfg.Step.RegressionCmd, commandID)
	candHash, err := plan.ComputeCandidateHash(v.cfg.AssignmentHash, cacheCmd, fileHashes)
	if err != nil {
		return nil, fmt.Errorf("compute candidate hash: %w", err)
	}

	if cached, hit, err := v.lookupCachedGate(ctx, candHash, effectiveChanged, runRegressionAfter, start); err != nil {
		return nil, err
	} else if hit {
		return cached, nil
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

	snapDir, snapRoot, err := v.buildTempSnapshotFromList(ctx, trackedBefore)
	if err != nil {
		return nil, err
	}
	defer func() {
		_ = snapRoot.Close()
		_ = os.RemoveAll(snapDir)
	}()

	gateOut, err := v.runCommandWithControlProbe(ctx, snapRoot, trackedBefore, !runRegressionOnly, primaryCmd, limits, effectiveChanged, candHash)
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
		regSnapRoot := snapRoot
		if v.cfg.Sandbox.Backend() == sandbox.BackendLandlock {
			// Landlock mounts DisposableSnapshot read-write; rebuild so regression_cmd never sees verify_cmd mutations.
			regDir, rRoot, snapErr := v.buildTempSnapshotFromList(ctx, trackedBefore)
			if snapErr != nil {
				return nil, snapErr
			}
			defer func() {
				_ = rRoot.Close()
				_ = os.RemoveAll(regDir)
			}()
			regSnapRoot = rRoot
		}
		regOut, err := v.runCommandWithControlProbe(ctx, regSnapRoot, trackedBefore, false, v.cfg.Step.RegressionCmd, limits, effectiveChanged, candHash)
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

	if err := v.verifyDrift(ctx, effectiveChanged, preHashes, gateOut); err != nil {
		return nil, err
	}
	gateOut.Duration = time.Since(start)
	return gateOut, nil
}

func (v *Verifier) runCommandWithControlProbe(
	ctx context.Context,
	snapRoot *workspace.Root,
	trackedBefore []string,
	isVerifyCmd bool,
	argv []string,
	limits sandbox.Limits,
	changed []string,
	candHash string,
) (*GateResult, error) {
	res, err := v.execInSnapshotRoot(ctx, snapRoot, argv, limits)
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

	if res.ExitCode == 0 && !isAbnormalResult(res) {
		out.Outcome = OutcomePassed
		return out, nil
	}

	combined := res.Stdout + "\n" + res.Stderr
	out.ErrorHash = NormalizeErrorHash(argv, combined)
	out.ErrorTail = DeduplicatedErrorTail(res.Stdout, res.Stderr, MaxVerifyOutputBytes)

	if !isAbnormalResult(res) {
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
	// With oracle_tests materialized on the baseline tree, verify_cmd is expected
	// to exit non-zero (Red-before-Green); treat only abnormal exits as broken baseline.
	expectBaselineRed := isVerifyCmd && len(v.cfg.Step.OracleTests) > 0
	if isAbnormalResult(baseRes) || (!expectBaselineRed && baseRes.ExitCode != 0) {
		out.Outcome = OutcomeInfraError
		out.PauseReason = PauseInfraUnavailable
		out.ControlProbeNote = fmt.Sprintf("baseline also failed (exit=%d timed_out=%v oom=%v sig=%s)", baseRes.ExitCode, baseRes.TimedOut, baseRes.OOMKilled, baseRes.Signal)
		return out, nil
	}

	// Baseline passed -> rerun candidate once to detect flakiness.
	rerunRoot := snapRoot
	if v.cfg.Sandbox.Backend() == sandbox.BackendLandlock {
		rDir, rRoot, snapErr := v.buildTempSnapshotFromList(ctx, trackedBefore)
		if snapErr != nil {
			if ctx.Err() != nil {
				out.Outcome = OutcomeInterrupted
				return out, ctx.Err()
			}
			out.Outcome = OutcomeInfraError
			out.PauseReason = PauseInfraUnavailable
			out.ControlProbeNote = "candidate rerun snapshot error: " + snapErr.Error()
			return out, nil
		}
		defer func() {
			_ = rRoot.Close()
			_ = os.RemoveAll(rDir)
		}()
		rerunRoot = rRoot
	}
	rerun, rerunErr := v.execInSnapshotRoot(ctx, rerunRoot, argv, limits)
	if rerunErr != nil {
		if ctx.Err() != nil {
			out.Outcome = OutcomeInterrupted
			return out, ctx.Err()
		}
		out.Outcome = OutcomeInfraError
		out.PauseReason = PauseInfraUnavailable
		out.ControlProbeNote = "candidate rerun error: " + rerunErr.Error()
		return out, nil
	}
	if rerun.ExitCode == 0 && !isAbnormalResult(rerun) {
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

	if err := workspace.ExtractCommit(ctx, v.cfg.WorktreeRoot.Dir(), v.cfg.CheckpointSHA, baseDir); err != nil {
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

	return v.execInSnapshotRoot(ctx, baseRoot, argv, limits)
}

func (v *Verifier) execInSnapshotRoot(ctx context.Context, snapRoot *workspace.Root, argv []string, limits sandbox.Limits) (sandbox.ExecResult, error) {
	return v.cfg.Sandbox.ExecIsolated(ctx, sandbox.ExecRequest{
		Argv:               argv,
		SnapshotDir:        snapRoot.Dir(),
		SnapshotFD:         snapRoot.FD(),
		CacheDir:           v.cfg.CacheDir,
		Env:                v.expandedEnv,
		Limits:             limits,
		WritableOverlay:    true,
		DisposableSnapshot: true,
	})
}

func isAbnormalResult(res sandbox.ExecResult) bool {
	return res.TimedOut || res.OOMKilled || res.Signal != ""
}

func (v *Verifier) buildTempSnapshotFromList(ctx context.Context, files []string) (string, *workspace.Root, error) {
	snapDir, err := os.MkdirTemp("", "rail-snapshot-*")
	if err != nil {
		return "", nil, fmt.Errorf("create snapshot temp dir: %w", err)
	}
	snapRoot, err := workspace.BuildSnapshotFromList(ctx, v.cfg.WorktreeRoot, snapDir, files, v.cfg.ExcludePaths)
	if err != nil {
		_ = os.RemoveAll(snapDir)
		return "", nil, fmt.Errorf("build immutable snapshot: %w", err)
	}
	return snapDir, snapRoot, nil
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

// CandidateCacheCmd builds the canonical command slice hashed into candidate_hash
// so verifier caching and 2PC commit verification always share the same key format.
func CandidateCacheCmd(verifyCmd, regressionCmd []string, commandID string) []string {
	switch commandID {
	case "regression":
		return append([]string{"regression:"}, regressionCmd...)
	case "verify_only":
		return append([]string{"verify_only:"}, verifyCmd...)
	default:
		if len(regressionCmd) > 0 {
			cmd := slices.Clone(verifyCmd)
			cmd = append(cmd, "--rail-regression-sep--")
			return append(cmd, regressionCmd...)
		}
		return append([]string{"verify_only:"}, verifyCmd...)
	}
}

// HashProtectedFiles digests every non-excluded, non-.git protected or oracle path
// in allFiles (plus explicit oraclePaths) using workspace.HashMonitoredFiles.
func HashProtectedFiles(root *workspace.Root, allFiles []string, pe *plan.PolicyEngine, excludePaths map[string]bool, oraclePaths []string) (map[string]string, error) {
	var targets []string
	for _, f := range allFiles {
		clean := path.Clean(f)
		if excludePaths[clean] || workspace.IsGitInternalPath(clean) {
			continue
		}
		if pe.MatchProtected(clean) || pe.IsOraclePath(clean) {
			targets = append(targets, clean)
		}
	}
	for _, op := range oraclePaths {
		targets = append(targets, path.Clean(op))
	}
	if len(targets) == 0 {
		return map[string]string{}, nil
	}
	slices.Sort(targets)
	targets = slices.Compact(targets)
	return workspace.HashMonitoredFiles(root, targets)
}

// VerifyOracleIntegrity ensures every oracle path exists as a regular file whose
// SHA-256 digest matches expected.
func VerifyOracleIntegrity(root *workspace.Root, oraclePaths []string, expected map[string]string) error {
	if len(oraclePaths) == 0 {
		return nil
	}
	curDigests, err := workspace.HashFiles(root, oraclePaths)
	if err != nil {
		return fmt.Errorf("oracle test integrity check failed: %w", err)
	}
	for _, clean := range oraclePaths {
		if curDigests[clean] == workspace.DeletedDigest {
			return fmt.Errorf("%s: oracle test is missing", clean)
		}
		if curDigests[clean] != expected[clean] {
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
