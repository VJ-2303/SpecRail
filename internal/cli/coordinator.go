package cli

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/term"

	"rail/internal/config"
	"rail/internal/inference"
	"rail/internal/plan"
	"rail/internal/redact"
	"rail/internal/sandbox"
	"rail/internal/store"
	"rail/internal/verifier"
	"rail/internal/worker"
	"rail/internal/workspace"
)

type coordinator struct {
	cfg      *config.Config
	apiKey   string
	redactor *redact.Redactor
	db       *store.Store
	stderr   io.Writer
	isTTY    bool
}

func newCoordinator(cfg *config.Config, apiKey string, redactor *redact.Redactor, stderr io.Writer) (*coordinator, error) {
	if redactor == nil {
		redactor = redact.NewFromEnv(apiKey)
	}

	dbPath, err := config.StateDBPath()
	if err != nil {
		return nil, err
	}
	db, err := store.Open(dbPath)
	if err != nil {
		return nil, err
	}

	isTTY := false
	if f, ok := stderr.(*os.File); ok {
		isTTY = term.IsTerminal(int(f.Fd()))
	}

	return &coordinator{
		cfg:      cfg,
		apiKey:   apiKey,
		redactor: redactor,
		db:       db,
		stderr:   stderr,
		isTTY:    isTTY,
	}, nil
}

func (c *coordinator) close() error {
	if c.db != nil {
		return c.db.Close()
	}
	return nil
}

func (c *coordinator) milestone(format string, args ...any) {
	msg := c.redactor.RedactString(fmt.Sprintf(format, args...))
	if c.isTTY {
		_, _ = fmt.Fprintf(c.stderr, "\x1b[2m%s\x1b[0m\n", msg)
		return
	}
	_, _ = fmt.Fprintln(c.stderr, msg)
}

func (c *coordinator) warnArtifact(op string, err error) {
	if err != nil {
		c.milestone("warning: artifact %s failed: %v", op, err)
	}
}

func (c *coordinator) warnDB(op string, err error) {
	if err != nil {
		c.milestone("warning: sqlite %s failed: %v", op, err)
	}
}

func newInferenceClient(cfg *config.Config, apiKey string) (*inference.Client, error) {
	return inference.NewClient(inference.ClientConfig{
		BaseURL:                          cfg.Inference.BaseURL,
		APIKey:                           apiKey,
		ModelID:                          cfg.Inference.ModelID,
		Timeout:                          time.Duration(cfg.Inference.TimeoutS) * time.Second,
		Attempt1Effort:                   inference.ReasoningEffort(cfg.Inference.Attempt1ReasoningEffort),
		RetryEffort:                      inference.ReasoningEffort(cfg.Inference.RetryReasoningEffort),
		MirrorEffortInChatTemplateKwargs: cfg.Inference.MirrorEffortInChatTemplateKwargs,
		PreserveThinking:                 cfg.Inference.PreserveThinking,
		CachePrompt:                      true,
		Temperature:                      cfg.Inference.Sampling.Temperature,
		TopP:                             cfg.Inference.Sampling.TopP,
		TopK:                             cfg.Inference.Sampling.TopK,
		MaxOutputTokens:                  cfg.Inference.MaxOutputTokens,
	})
}

func (c *coordinator) validatePlanSecretsAndEnv(rawPlan []byte, p *plan.Plan) []string {
	var errs []string
	// Reject plans containing detectable secrets so plan_revisions.plan_json never
	// stores secrets and resume never corrupts immutable hashes with [REDACTED].
	hasSecret, err := planContainsSecret(rawPlan, c.redactor)
	if err != nil {
		errs = append(errs, fmt.Sprintf("[secret_scan_error] $: failed to scan plan for secrets: %s", err.Error()))
	} else if hasSecret {
		errs = append(errs, "[secret_in_plan] $: plan.json must not contain secret values or credentials; pass secrets only via environment variables")
	}
	for i, step := range p.Steps {
		for _, k := range slices.Sorted(maps.Keys(step.Env)) {
			if err := plan.ValidateEnvKeyWithForbidden(k, c.cfg.Inference.APIKeyEnv); err != nil {
				errs = append(errs, fmt.Sprintf("[forbidden_env_key] $.steps[%d].env.%s: %s", i, k, err.Error()))
			}
		}
	}
	return errs
}

func planContainsSecret(raw []byte, redactor *redact.Redactor) (bool, error) {
	orig := jsontext.Value(slices.Clone(raw))
	if err := orig.Canonicalize(); err != nil {
		return false, err
	}
	redacted, err := redactor.RedactJSON(raw)
	if err != nil {
		return false, err
	}
	red := jsontext.Value(slices.Clone(redacted))
	if err := red.Canonicalize(); err != nil {
		return false, err
	}
	return !bytes.Equal(orig, red), nil
}

func validationIssues(ve *plan.ValidationError) []string {
	errs := make([]string, 0, len(ve.Issues))
	for _, iss := range ve.Issues {
		errs = append(errs, fmt.Sprintf("[%s] %s: %s", iss.Code, iss.Path, iss.Message))
	}
	return errs
}

func infraSummary(runID, reason, msg string) (int, RunSummary) {
	return ExitInfra, RunSummary{
		RunID:       runID,
		Status:      "infra_error",
		ExitCode:    ExitInfra,
		PauseReason: reason,
		Message:     msg,
	}
}

func (c *coordinator) runNew(ctx context.Context, sigCtx context.Context, repoRoot, planPath string, maxSteps int) (int, any) {
	rawPlan, err := os.ReadFile(planPath)
	if err != nil {
		return ExitInvalidPlan, RunSummary{Status: "invalid_plan", ExitCode: ExitInvalidPlan, Errors: []string{err.Error()}}
	}
	p, ve := plan.ParseAndValidate(rawPlan)
	if ve != nil {
		return ExitInvalidPlan, RunSummary{Status: "invalid_plan", ExitCode: ExitInvalidPlan, Errors: validationIssues(ve)}
	}
	if extraErrs := c.validatePlanSecretsAndEnv(rawPlan, p); len(extraErrs) > 0 {
		return ExitInvalidPlan, RunSummary{Status: "invalid_plan", ExitCode: ExitInvalidPlan, Errors: extraErrs}
	}

	if repoRoot == "" {
		cwd, err := os.Getwd()
		if err != nil {
			return infraSummary("", "", err.Error())
		}
		repoRoot, err = workspace.RepoRoot(ctx, cwd)
		if err != nil {
			return infraSummary("", "", "not inside a git repository: "+err.Error())
		}
	}

	// Acquire repo flock BEFORE startup recovery so another repo's active run is never touched.
	lockPath, err := config.LockPath(repoRoot)
	if err != nil {
		return infraSummary("", "", err.Error())
	}
	repoLock, err := workspace.AcquireLock(lockPath)
	if err != nil {
		return infraSummary("", "", err.Error())
	}
	defer func() { _ = repoLock.Release() }()

	if err := c.recoverStartup(ctx, repoRoot); err != nil {
		return infraSummary("", "", err.Error())
	}

	clean, err := workspace.IsCleanCheckout(ctx, repoRoot)
	if err != nil {
		return infraSummary("", "", err.Error())
	}
	if !clean {
		return ExitInfra, RunSummary{Status: "dirty_checkout", ExitCode: ExitInfra, Message: workspace.ErrDirtyCheckout.Error()}
	}

	resolvedBase, err := workspace.ResolveCommit(ctx, repoRoot, p.BaseCommit)
	if err != nil {
		return ExitInvalidPlan, RunSummary{Status: "invalid_plan", ExitCode: ExitInvalidPlan, Errors: []string{"base_commit not found: " + err.Error()}}
	}
	if resolvedBase != p.BaseCommit {
		return ExitInvalidPlan, RunSummary{Status: "invalid_plan", ExitCode: ExitInvalidPlan, Errors: []string{"base_commit must match exact full commit SHA"}}
	}

	// Reject duplicate request_id before creating worktree/branch.
	dup, err := c.db.GetRunByRequestID(ctx, p.RequestID)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return infraSummary("", "", err.Error())
	}
	if dup != nil {
		return ExitInvalidPlan, RunSummary{
			RunID:    dup.RunID,
			Status:   "duplicate_request_id",
			ExitCode: ExitInvalidPlan,
			Errors:   []string{fmt.Sprintf("request_id %q already exists (run_id=%s)", p.RequestID, dup.RunID)},
		}
	}

	existing, err := c.db.GetActiveRunForRepo(ctx, repoRoot)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return infraSummary("", "", err.Error())
	}
	if existing != nil {
		return ExitInfra, RunSummary{
			RunID:    existing.RunID,
			Status:   "active_run_exists",
			ExitCode: ExitInfra,
			Message:  fmt.Sprintf("active run %s already exists for %s (status=%s)", existing.RunID, repoRoot, existing.Status),
			NextCmd:  fmt.Sprintf("rail resume %s --json --wall-budget 100s", existing.RunID),
		}
	}

	digest, err := plan.ComputePlanDigest(p)
	if err != nil {
		return ExitInvalidPlan, RunSummary{Status: "invalid_plan", ExitCode: ExitInvalidPlan, Errors: []string{err.Error()}}
	}

	runID := newID("run_")
	branchName := "rail/" + runID
	stateDir, err := config.StateDir()
	if err != nil {
		return infraSummary("", "", err.Error())
	}
	wtPath := filepath.Join(stateDir, "worktrees", runID)
	wtInfo, err := workspace.CreateWorktree(ctx, repoRoot, wtPath, branchName, p.BaseCommit)
	if err != nil {
		return infraSummary("", "", "create worktree: "+err.Error())
	}

	cleanupWorktree := true
	runRowCreated := false
	defer func() {
		if !cleanupWorktree {
			return
		}
		cleanupCtx := context.Background()
		if runRowCreated {
			reason := "init_failed"
			summary := "run initialization failed before loop started"
			code := ExitInfra
			c.warnDB("mark failed init run stopped", c.db.UpdateRunStatus(cleanupCtx, runID, store.RunStatusStopped, &reason, &summary, &code))
		}
		_ = workspace.RemoveWorktree(cleanupCtx, repoRoot, wtPath)
		delBranch := exec.CommandContext(cleanupCtx, "git", "-c", "core.fsmonitor=false", "branch", "-D", "--", branchName)
		delBranch.Dir = repoRoot
		_ = delBranch.Run()
	}()

	var includedJSON *string
	if len(wtInfo.IncludedPaths) > 0 {
		b, merr := jsonv2.Marshal(wtInfo.IncludedPaths)
		if merr != nil {
			return infraSummary(runID, "", "marshal .worktreeinclude paths: "+merr.Error())
		}
		s := string(b)
		includedJSON = &s
	}

	runRow := store.Run{
		RunID:             runID,
		RequestID:         p.RequestID,
		PlanDigest:        digest,
		RepoRoot:          repoRoot,
		BranchName:        branchName,
		BaseCommit:        p.BaseCommit,
		CurrentCommit:     p.BaseCommit,
		CurrentRevision:   1,
		ActiveStepIndex:   0,
		Status:            store.RunStatusRunning,
		IncludedPathsJSON: includedJSON,
	}
	if err := c.db.CreateRun(ctx, runRow); err != nil {
		return infraSummary(runID, "", "create run row: "+err.Error())
	}
	runRowCreated = true

	redactedPlanJSON := redactJSONBytes(rawPlan, c.redactor)
	revID, err := c.db.InsertPlanRevision(ctx, runID, 1, string(redactedPlanJSON))
	if err != nil {
		return infraSummary(runID, "", "insert plan revision: "+err.Error())
	}

	if err := c.seedStepStates(ctx, runID, revID, p, 0, nil); err != nil {
		return infraSummary(runID, "", err.Error())
	}

	cleanupWorktree = false
	return c.executeLoop(ctx, sigCtx, runRow, revID, p, wtInfo.Path, wtInfo.IncludedPaths, maxSteps)
}

func (c *coordinator) resumeRun(ctx context.Context, sigCtx context.Context, runID, updatedPlanPath string, extendBudgetS float64) (int, any) {
	// Look up target repo before taking flock and running repo-scoped recovery.
	runRow, err := c.db.GetRun(ctx, runID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return ExitInvalidPlan, RunSummary{Status: "not_found", ExitCode: ExitInvalidPlan, Errors: []string{"run not found: " + runID}}
		}
		return infraSummary("", "", err.Error())
	}

	// Re-enforce config-outside-repo against the run's actual RepoRoot.
	if cfgPath, cerr := config.DefaultConfigPath(); cerr == nil {
		if _, lerr := config.Load(cfgPath, runRow.RepoRoot); errors.Is(lerr, config.ErrConfigInsideRepo) {
			return infraSummary(runID, "", lerr.Error())
		}
	}

	lockPath, err := config.LockPath(runRow.RepoRoot)
	if err != nil {
		return infraSummary(runID, "", err.Error())
	}
	repoLock, err := workspace.AcquireLock(lockPath)
	if err != nil {
		return infraSummary(runID, "", err.Error())
	}
	defer func() { _ = repoLock.Release() }()

	if err := c.recoverStartup(ctx, runRow.RepoRoot); err != nil {
		return infraSummary(runID, "", err.Error())
	}

	runRow, err = c.db.GetRun(ctx, runID)
	if err != nil {
		return infraSummary(runID, "", err.Error())
	}
	if runRow.Status == store.RunStatusSucceeded {
		return ExitOK, RunSummary{
			RunID:         runRow.RunID,
			RequestID:     runRow.RequestID,
			Status:        store.RunStatusSucceeded,
			ExitCode:      ExitOK,
			Branch:        runRow.BranchName,
			BaseCommit:    runRow.BaseCommit,
			CurrentCommit: runRow.CurrentCommit,
			Revision:      runRow.CurrentRevision,
		}
	}
	if runRow.Status == store.RunStatusStopped {
		return ExitInvalidPlan, RunSummary{
			RunID:    runRow.RunID,
			Status:   store.RunStatusStopped,
			ExitCode: ExitInvalidPlan,
			Errors:   []string{fmt.Sprintf("run %s is stopped and cannot be resumed", runID)},
		}
	}
	if runRow.PauseReason != nil && *runRow.PauseReason == pauseReasonReconciliationMismatch {
		return ExitPaused, RunSummary{
			RunID:       runRow.RunID,
			Status:      store.RunStatusPaused,
			ExitCode:    ExitPaused,
			PauseReason: pauseReasonReconciliationMismatch,
			Message:     c.redactor.RedactString(derefStr(runRow.PauseSummary)),
		}
	}

	excludePaths := decodeIncludedPaths(runRow.IncludedPathsJSON)

	rev, err := c.db.GetLatestPlanRevision(ctx, runID)
	if err != nil {
		return infraSummary(runID, "", err.Error())
	}
	existingPlan, ve := plan.ParseAndValidate([]byte(rev.PlanJSON))
	if ve != nil {
		return infraSummary(runID, "", "stored plan invalid: "+ve.Error())
	}

	stateDir, err := config.StateDir()
	if err != nil {
		return infraSummary(runID, "", err.Error())
	}
	wtPath := filepath.Join(stateDir, "worktrees", runID)
	runsDir, err := config.RunsDir()
	if err != nil {
		return infraSummary(runID, "", err.Error())
	}
	art, err := newArtifactWriter(runsDir, runID, c.redactor)
	if err != nil {
		return infraSummary(runID, "", err.Error())
	}

	activePlan := existingPlan
	revID := rev.RevisionID
	revNum := rev.RevNum

	// Determine updated plan & whether the active step's assignment_hash changed.
	var (
		mergedPlan        *plan.Plan
		assignmentChanged bool
		carry             map[string]store.StepState
	)
	if updatedPlanPath != "" {
		rawUpd, err := os.ReadFile(updatedPlanPath)
		if err != nil {
			return ExitInvalidPlan, RunSummary{Status: "invalid_plan", ExitCode: ExitInvalidPlan, Errors: []string{err.Error()}}
		}
		updPlan, uve := plan.ParseAndValidate(rawUpd)
		if uve != nil {
			return ExitInvalidPlan, RunSummary{Status: "invalid_plan", ExitCode: ExitInvalidPlan, Errors: validationIssues(uve)}
		}
		if extraErrs := c.validatePlanSecretsAndEnv(rawUpd, updPlan); len(extraErrs) > 0 {
			return ExitInvalidPlan, RunSummary{Status: "invalid_plan", ExitCode: ExitInvalidPlan, Errors: extraErrs}
		}
		merged, mve := plan.ApplyResumePlan(existingPlan, updPlan, runRow.ActiveStepIndex)
		if mve != nil {
			return ExitInvalidPlan, RunSummary{Status: "invalid_plan", ExitCode: ExitInvalidPlan, Errors: validationIssues(mve)}
		}

		prevStates, err := c.db.ListStepStatesForRevision(ctx, runID, revID)
		if err != nil {
			return infraSummary(runID, "", "list previous step states: "+err.Error())
		}
		carry = make(map[string]store.StepState, len(prevStates))
		for _, st := range prevStates {
			if st.Status != store.StepStatusCompleted {
				carry[st.AssignmentHash] = st
			}
		}

		if runRow.ActiveStepIndex < len(existingPlan.Steps) && runRow.ActiveStepIndex < len(merged.Steps) {
			oldHash, err := plan.ComputeAssignmentHash(existingPlan.Steps[runRow.ActiveStepIndex])
			if err != nil {
				return infraSummary(runID, "", err.Error())
			}
			newHash, err := plan.ComputeAssignmentHash(merged.Steps[runRow.ActiveStepIndex])
			if err != nil {
				return infraSummary(runID, "", err.Error())
			}
			assignmentChanged = oldHash != newHash
		}
		mergedPlan = merged
	}

	// Verify protected_hashes_json integrity when resuming an unchanged active step.
	if !assignmentChanged && runRow.ActiveStepIndex < len(existingPlan.Steps) {
		if code, payload, paused := c.checkProtectedHashesOnResume(ctx, *runRow, revID, existingPlan.Steps[runRow.ActiveStepIndex], len(existingPlan.Steps), wtPath, excludePaths, art); paused {
			return code, payload
		}
	}

	if mergedPlan != nil {
		if assignmentChanged {
			diffText, derr := workspace.DiffVsHead(ctx, wtPath, "", false, true)
			if derr != nil {
				return infraSummary(runID, "", "capture diff before reset: "+derr.Error())
			}
			if len(excludePaths) > 0 {
				diffText = workspace.StripExcludedDiffs(diffText, excludePaths)
			}
			if _, werr := art.writeResetArchive(revNum+1, diffText); werr != nil {
				return infraSummary(runID, "", "archive diff before reset: "+werr.Error())
			}
			changed, cerr := workspace.ChangedPaths(ctx, wtPath, excludePaths)
			if cerr != nil {
				return infraSummary(runID, "", "list changed paths before reset: "+cerr.Error())
			}
			if err := workspace.ResetToCommit(ctx, wtPath, runRow.CurrentCommit, changed); err != nil {
				return infraSummary(runID, "", "reset worktree on plan change: "+err.Error())
			}
		}

		rawMerged, merr := jsonv2.Marshal(mergedPlan)
		if merr != nil {
			return infraSummary(runID, "", "marshal merged plan: "+merr.Error())
		}
		safeMerged := redactJSONBytes(rawMerged, c.redactor)
		revNum++
		revID, err = c.db.InsertPlanRevision(ctx, runID, revNum, string(safeMerged))
		if err != nil {
			return infraSummary(runID, "", err.Error())
		}
		if err := c.seedStepStates(ctx, runID, revID, mergedPlan, runRow.ActiveStepIndex, carry); err != nil {
			return infraSummary(runID, "", err.Error())
		}
		if err := c.db.UpdateRunRevisionAndStep(ctx, runID, revNum, runRow.ActiveStepIndex, runRow.CurrentCommit); err != nil {
			return infraSummary(runID, "", err.Error())
		}
		runRow.CurrentRevision = revNum
		activePlan = mergedPlan
	}

	if extendBudgetS > 0 && runRow.ActiveStepIndex < len(activePlan.Steps) {
		stepPK := fmt.Sprintf("%s:%d:%d", runID, revID, runRow.ActiveStepIndex)
		if err := c.db.ExtendStepBudget(ctx, stepPK, extendBudgetS); err != nil {
			return infraSummary(runID, "", err.Error())
		}
	}

	if err := c.db.UpdateRunStatus(ctx, runID, store.RunStatusRunning, nil, nil, nil); err != nil {
		return infraSummary(runID, "", "update run status to running: "+err.Error())
	}
	runRow.Status = store.RunStatusRunning
	return c.executeLoop(ctx, sigCtx, *runRow, revID, activePlan, wtPath, excludePaths, 0)
}

func (c *coordinator) checkProtectedHashesOnResume(
	ctx context.Context,
	runRow store.Run,
	revID int64,
	step plan.Step,
	totalSteps int,
	wtPath string,
	excludePaths map[string]bool,
	art *artifactWriter,
) (int, any, bool) {
	stepPK := fmt.Sprintf("%s:%d:%d", runRow.RunID, revID, runRow.ActiveStepIndex)
	st, err := c.db.GetStepState(ctx, stepPK)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return 0, nil, false
		}
		code, s := infraSummary(runRow.RunID, "", "load step state for protected hash check: "+err.Error())
		return code, s, true
	}
	if st.ProtectedHashesJSON == nil || *st.ProtectedHashesJSON == "" {
		return 0, nil, false
	}

	var expected map[string]string
	if err := jsonv2.Unmarshal([]byte(*st.ProtectedHashesJSON), &expected); err != nil {
		reason := verifier.PauseScopeViolation
		detail := "protected_hash_mismatch: corrupt protected_hashes_json: " + err.Error()
		summary := c.redactor.RedactString(detail)
		code := ExitPaused
		c.warnDB("update run status", c.db.UpdateRunStatus(context.Background(), runRow.RunID, store.RunStatusPaused, &reason, &summary, &code))
		c.warnArtifact("event", art.appendEvent(map[string]any{"event": "protected_hash_mismatch", "step_id": step.ID, "reason": reason}))
		pkt := buildEscalationPacket(runRow.RunID, runRow.CurrentRevision, runRow.ActiveStepIndex, step, st.FailedAttempts, c.cfg.Inference.Attempt1ReasoningEffort, reason, "", "", nil, nil, "", detail, nil, nil, c.redactor)
		return ExitPaused, pkt, true
	}
	if len(expected) == 0 {
		return 0, nil, false
	}

	wtRoot, err := workspace.OpenRoot(wtPath)
	if err != nil {
		code, s := infraSummary(runRow.RunID, "", "open worktree for protected hash check: "+err.Error())
		return code, s, true
	}
	defer func() { _ = wtRoot.Close() }()

	paths := slices.Sorted(maps.Keys(expected))
	var mismatches []string
	for _, rel := range paths {
		if excludePaths[path.Clean(rel)] {
			continue
		}
		actual, herr := workspace.HashMonitoredFiles(wtRoot, []string{rel})
		if herr != nil {
			mismatches = append(mismatches, fmt.Sprintf("%s (integrity error: %v)", rel, herr))
			continue
		}
		if actual[rel] != expected[rel] {
			if actual[rel] == workspace.DeletedDigest {
				mismatches = append(mismatches, fmt.Sprintf("%s (deleted)", rel))
			} else {
				mismatches = append(mismatches, fmt.Sprintf("%s (modified)", rel))
			}
		}
	}
	if len(mismatches) == 0 {
		return 0, nil, false
	}

	reason := verifier.PauseScopeViolation
	detail := "protected_hash_mismatch: " + strings.Join(mismatches, ", ")
	diffText, derr := workspace.DiffVsHead(ctx, wtPath, "", false, true)
	if derr != nil {
		c.warnArtifact("resume diff", derr)
	} else if len(excludePaths) > 0 {
		diffText = workspace.StripExcludedDiffs(diffText, excludePaths)
	}
	diffStat, dserr := workspace.DiffStatVsHead(ctx, wtPath)
	if dserr != nil {
		c.warnArtifact("resume diffstat", dserr)
	}
	effort := c.cfg.Inference.Attempt1ReasoningEffort
	if st.FailedAttempts > 0 {
		effort = c.cfg.Inference.RetryReasoningEffort
	}
	pkt := buildEscalationPacket(runRow.RunID, runRow.CurrentRevision, runRow.ActiveStepIndex, step, st.FailedAttempts, effort, reason, diffStat, diffText, nil, nil, "", detail, nil, nil, c.redactor)
	summary := c.redactor.RedactString(detail)
	code := ExitPaused
	c.warnDB("update run status", c.db.UpdateRunStatus(context.Background(), runRow.RunID, store.RunStatusPaused, &reason, &summary, &code))
	c.warnArtifact("event", art.appendEvent(map[string]any{"event": "protected_hash_mismatch", "step_id": step.ID, "reason": reason, "paths": mismatches}))
	c.milestone("[%d/%d] %s | resume: protected hash mismatch -> pause: %s", runRow.ActiveStepIndex+1, totalSteps, step.ID, reason)
	return ExitPaused, pkt, true
}

func (c *coordinator) seedStepStates(ctx context.Context, runID string, revID int64, p *plan.Plan, startIdx int, carry map[string]store.StepState) error {
	for i := startIdx; i < len(p.Steps); i++ {
		ah, err := plan.ComputeAssignmentHash(p.Steps[i])
		if err != nil {
			return err
		}
		st := store.StepState{
			StepPK:         fmt.Sprintf("%s:%d:%d", runID, revID, i),
			RunID:          runID,
			RevisionID:     revID,
			StepIndex:      i,
			StepID:         p.Steps[i].ID,
			AssignmentHash: ah,
			Status:         store.StepStatusPending,
		}
		if prev, ok := carry[ah]; ok {
			st.FailedAttempts = prev.FailedAttempts
			st.ActiveElapsedS = prev.ActiveElapsedS
			st.BudgetExtensionS = prev.BudgetExtensionS
			st.LastErrorHash = prev.LastErrorHash
			st.ProtectedHashesJSON = prev.ProtectedHashesJSON
		}
		if err := c.db.UpsertStepState(ctx, st); err != nil {
			return err
		}
	}
	return nil
}

func (c *coordinator) executeLoop(
	ctx context.Context,
	sigCtx context.Context,
	runRow store.Run,
	revID int64,
	p *plan.Plan,
	wtPath string,
	excludePaths map[string]bool,
	maxSteps int,
) (int, any) {
	runsDir, err := config.RunsDir()
	if err != nil {
		return infraSummary(runRow.RunID, "", err.Error())
	}
	art, err := newArtifactWriter(runsDir, runRow.RunID, c.redactor)
	if err != nil {
		return infraSummary(runRow.RunID, "", err.Error())
	}

	cacheBase, err := config.CacheBaseDir()
	if err != nil {
		return infraSummary(runRow.RunID, "", err.Error())
	}
	cacheDir, releaseCache, err := sandbox.AcquireCacheDir(cacheBase, runRow.RepoRoot, c.cfg.Budgets.CacheMaxBytes)
	if err != nil {
		return infraSummary(runRow.RunID, "", err.Error())
	}
	defer func() { _ = releaseCache() }()

	envReport := sandbox.ProbeEnv(ctx, cacheBase, c.cfg.Budgets.CacheMaxBytes, nil)
	if !envReport.OK {
		reason := verifier.PauseInfraUnavailable
		summary := c.redactor.RedactString("sandbox environment probe failed")
		code := ExitInfra
		c.warnDB("update run status", c.db.UpdateRunStatus(context.Background(), runRow.RunID, store.RunStatusPaused, &reason, &summary, &code))
		return infraSummary(runRow.RunID, reason, summary)
	}
	runner, err := sandbox.NewRunner(envReport)
	if err != nil {
		return infraSummary(runRow.RunID, "", err.Error())
	}
	defer func() { _ = runner.Close() }()

	client, err := newInferenceClient(c.cfg, c.apiKey)
	if err != nil {
		return infraSummary(runRow.RunID, "", err.Error())
	}

	wtRoot, err := workspace.OpenRoot(wtPath)
	if err != nil {
		return infraSummary(runRow.RunID, "", err.Error())
	}
	defer func() { _ = wtRoot.Close() }()

	var committedSHAs []string
	stepsRan := 0

	for idx := runRow.ActiveStepIndex; idx < len(p.Steps); idx++ {
		if ctx.Err() != nil {
			return c.handleCancellation(sigCtx, runRow, len(p.Steps), committedSHAs)
		}
		if maxSteps > 0 && stepsRan >= maxSteps {
			reason := "max_steps_reached"
			code := ExitBudget
			summary := fmt.Sprintf("reached --max-steps=%d at step %d/%d", maxSteps, idx+1, len(p.Steps))
			c.warnDB("update run status", c.db.UpdateRunStatus(context.Background(), runRow.RunID, store.RunStatusPaused, &reason, &summary, &code))
			return ExitBudget, RunSummary{
				RunID:         runRow.RunID,
				RequestID:     runRow.RequestID,
				Status:        store.RunStatusPaused,
				ExitCode:      ExitBudget,
				Branch:        runRow.BranchName,
				BaseCommit:    runRow.BaseCommit,
				CurrentCommit: runRow.CurrentCommit,
				CommittedSHAs: committedSHAs,
				Revision:      runRow.CurrentRevision,
				ActiveStep:    idx,
				TotalSteps:    len(p.Steps),
				PauseReason:   reason,
				Message:       summary,
				NextCmd:       fmt.Sprintf("rail resume %s --json --wall-budget 100s", runRow.RunID),
			}
		}

		stepStart := time.Now()
		step := p.Steps[idx]
		stepPK := fmt.Sprintf("%s:%d:%d", runRow.RunID, revID, idx)
		pe, err := plan.NewPolicyEngine(step)
		if err != nil {
			return ExitInvalidPlan, RunSummary{RunID: runRow.RunID, Status: "invalid_plan", ExitCode: ExitInvalidPlan, Errors: []string{err.Error()}}
		}
		ah, err := plan.ComputeAssignmentHash(step)
		if err != nil {
			return infraSummary(runRow.RunID, "", err.Error())
		}

		if err := c.db.SetStepStatus(ctx, stepPK, store.StepStatusActive); err != nil {
			return infraSummary(runRow.RunID, "", "mark step active: "+err.Error())
		}
		stepState, err := c.db.GetStepState(ctx, stepPK)
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			return infraSummary(runRow.RunID, "", "get step state: "+err.Error())
		}
		startingFailed := 0
		if stepState != nil {
			startingFailed = stepState.FailedAttempts
		}

		ver, err := verifier.New(verifier.Config{
			WorktreeRoot:   wtRoot,
			Policy:         pe,
			Step:           step,
			AssignmentHash: ah,
			CheckpointSHA:  runRow.CurrentCommit,
			CacheDir:       cacheDir,
			ExcludePaths:   excludePaths,
			Sandbox:        runner,
			Limits:         sandbox.DefaultLimits(),
			LookupCache: func(lctx context.Context, assignmentHash, candidateHash string) (*verifier.GateResult, bool, error) {
				att, err := c.db.FindCachedAttempt(lctx, runRow.RunID, assignmentHash, candidateHash)
				if errors.Is(err, store.ErrNotFound) || att == nil {
					return nil, false, nil
				}
				if err != nil {
					return nil, false, err
				}
				switch att.Outcome {
				case store.OutcomePassed, store.OutcomeFailed, store.OutcomeNoChange:
					var eh, et string
					if att.ErrorHash != nil {
						eh = *att.ErrorHash
					}
					if att.Outcome == store.OutcomeFailed && att.ReportPath != nil && *att.ReportPath != "" {
						_, et = c.readAttemptReport(*att.ReportPath)
					}
					return &verifier.GateResult{
						Outcome:       verifier.Outcome(att.Outcome),
						CandidateHash: candidateHash,
						ErrorHash:     eh,
						ErrorTail:     et,
						RegressionRan: len(step.RegressionCmd) > 0 && att.Outcome == store.OutcomePassed,
					}, true, nil
				default:
					return nil, false, nil
				}
			},
		})
		if err != nil {
			return infraSummary(runRow.RunID, "", err.Error())
		}

		preRes, preErr := ver.RunPreEdit(ctx)
		preLabel := "skip"
		if preErr != nil {
			if ctx.Err() != nil {
				return c.handleCancellation(sigCtx, runRow, len(p.Steps), committedSHAs)
			}
			reason := verifier.PauseInfraUnavailable
			if preRes != nil && preRes.PauseReason != "" {
				reason = preRes.PauseReason
			}
			summary := c.redactor.RedactString(preErr.Error())
			code := ExitInfra
			c.warnDB("update run status", c.db.UpdateRunStatus(context.Background(), runRow.RunID, store.RunStatusPaused, &reason, &summary, &code))
			c.warnArtifact("event", art.appendEvent(map[string]any{"event": "pre_edit_error", "step_id": step.ID, "reason": reason}))
			return infraSummary(runRow.RunID, reason, summary)
		}

		protectedHashes := preRes.ProtectedHashes
		if len(step.OracleTests) > 0 {
			if preRes.Outcome == verifier.OutcomeInfraError {
				reason := preRes.PauseReason
				if reason == "" {
					reason = verifier.PauseInfraUnavailable
				}
				summary := c.redactor.RedactString(preRes.ErrorTail)
				code := ExitInfra
				c.warnDB("update run status", c.db.UpdateRunStatus(context.Background(), runRow.RunID, store.RunStatusPaused, &reason, &summary, &code))
				return infraSummary(runRow.RunID, reason, summary)
			}
			if preRes.Outcome != verifier.OutcomePassed {
				reason := preRes.PauseReason
				if reason == "" {
					reason = verifier.PausePreEditAlreadyPassed
				}
				pkt := buildEscalationPacket(runRow.RunID, runRow.CurrentRevision, idx, step, 0, c.cfg.Inference.Attempt1ReasoningEffort, reason, "", "", step.VerifyCmd, ptrInt(preRes), errHashOf(preRes), preRes.ErrorTail, nil, nil, c.redactor)
				summary := c.redactor.RedactString(preRes.ErrorTail)
				code := ExitPaused
				c.warnDB("update run status", c.db.UpdateRunStatus(context.Background(), runRow.RunID, store.RunStatusPaused, &reason, &summary, &code))
				c.warnArtifact("event", art.appendEvent(map[string]any{"event": "pre_edit_paused", "step_id": step.ID, "reason": reason}))
				c.milestone("[%d/%d] %s | pre-edit: FAIL (%s)", idx+1, len(p.Steps), step.ID, reason)
				return ExitPaused, pkt
			}
			preLabel = "red"
		}

		allFiles, lfErr := workspace.ListFilesNul(ctx, wtPath)
		if lfErr != nil {
			c.warnArtifact("list files", lfErr)
		}
		if len(protectedHashes) == 0 && len(step.ProtectedGlobs) > 0 && lfErr == nil {
			protectedHashes = c.hashProtectedFiles(wtRoot, allFiles, pe, excludePaths)
		}
		if len(protectedHashes) > 0 && (stepState == nil || stepState.ProtectedHashesJSON == nil || *stepState.ProtectedHashesJSON == "") {
			hb, herr := jsonv2.Marshal(protectedHashes)
			if herr != nil {
				return infraSummary(runRow.RunID, "", "marshal protected hashes: "+herr.Error())
			}
			if err := c.db.SetStepProtectedHashes(ctx, stepPK, string(hb)); err != nil {
				return infraSummary(runRow.RunID, "", "persist protected hashes: "+err.Error())
			}
		}

		relevantFiles := filterRelevantFiles(allFiles, pe, p.Context)
		router := &worker.ToolRouter{
			WorktreeRoot: wtRoot,
			Policy:       pe,
			Verifier:     ver,
			ExcludePaths: excludePaths,
		}

		var (
			attMu        sync.Mutex
			curAttemptID = make(map[int]string)
			totalTurns   int
			lastEffort   = c.cfg.Inference.Attempt1ReasoningEffort
		)
		if startingFailed > 0 {
			lastEffort = c.cfg.Inference.RetryReasoningEffort
		}

		stepBudget := time.Duration(c.cfg.Budgets.StepActiveBudgetS) * time.Second
		if stepState != nil && stepState.BudgetExtensionS > 0 {
			stepBudget += time.Duration(stepState.BudgetExtensionS * float64(time.Second))
		}
		if stepState != nil && stepState.ActiveElapsedS > 0 {
			stepBudget -= time.Duration(stepState.ActiveElapsedS * float64(time.Second))
		}
		if stepBudget <= 0 {
			reason := "step_budget_exceeded"
			code := ExitBudget
			summary := fmt.Sprintf("step %s exhausted active budget", step.ID)
			c.warnDB("update run status", c.db.UpdateRunStatus(context.Background(), runRow.RunID, store.RunStatusPaused, &reason, &summary, &code))
			return ExitBudget, RunSummary{
				RunID: runRow.RunID, RequestID: runRow.RequestID, Status: store.RunStatusPaused, ExitCode: ExitBudget,
				Branch: runRow.BranchName, BaseCommit: runRow.BaseCommit, CurrentCommit: runRow.CurrentCommit,
				CommittedSHAs: committedSHAs, Revision: runRow.CurrentRevision,
				ActiveStep: idx, TotalSteps: len(p.Steps), PauseReason: reason, Message: summary,
				NextCmd: fmt.Sprintf("rail resume %s --extend-budget 300 --json --wall-budget 100s", runRow.RunID),
			}
		}
		stepCtx, cancelStep := context.WithTimeout(ctx, stepBudget)

		priorAttemptNum := startingFailed
		priorIdleResets := 0
		priorNoChangeResets := 0
		var priorRecords []worker.AttemptRecord
		initialErrorTail := ""
		if preLabel == "red" && preRes != nil {
			initialErrorTail = c.redactor.RedactString(preRes.ErrorTail)
		}
		if prevAtts, aerr := c.db.ListAttemptsForStep(ctx, stepPK); aerr != nil {
			c.warnDB("list attempts for step", aerr)
		} else {
			for _, a := range prevAtts {
				if a.AttemptNum > priorAttemptNum {
					priorAttemptNum = a.AttemptNum
				}
				switch a.Outcome {
				case store.OutcomeReset:
					priorIdleResets++
				case store.OutcomeNoChange:
					priorNoChangeResets++
				}
				var hyp, et string
				if a.ReportPath != nil && *a.ReportPath != "" {
					hyp, et = c.readAttemptReport(*a.ReportPath)
				}
				if a.Outcome == store.OutcomeFailed && et != "" {
					initialErrorTail = et
				}
				var eh string
				if a.ErrorHash != nil {
					eh = *a.ErrorHash
				}
				priorRecords = append(priorRecords, worker.AttemptRecord{
					AttemptNum: a.AttemptNum,
					Effort:     inference.ReasoningEffort(a.ReasoningEffort),
					Outcome:    verifier.Outcome(a.Outcome),
					Hypothesis: hyp,
					ErrorHash:  eh,
					ErrorTail:  et,
				})
			}
		}

		initialDiff := ""
		if priorAttemptNum > 0 {
			if dt, derr := workspace.DiffVsHead(ctx, wtPath, "", false, true); derr != nil {
				c.warnArtifact("initial resume diff", derr)
			} else if strings.TrimSpace(dt) != "" {
				if len(excludePaths) > 0 {
					dt = workspace.StripExcludedDiffs(dt, excludePaths)
				}
				initialDiff = c.redactor.RedactString(dt)
			}
		}

		loop, err := worker.NewLoop(worker.Config{
			Client:                 client,
			Router:                 router,
			Step:                   step,
			ContextItems:           p.Context,
			FileList:               relevantFiles,
			InitialErrorTail:       initialErrorTail,
			InitialDiff:            initialDiff,
			Redact:                 c.redactor.RedactString,
			Attempt1Effort:         inference.ReasoningEffort(c.cfg.Inference.Attempt1ReasoningEffort),
			RetryEffort:            inference.ReasoningEffort(c.cfg.Inference.RetryReasoningEffort),
			MaxFailedAttempt:       c.cfg.Budgets.MaxFailedAttempts,
			StartingFailed:         startingFailed,
			StartingAttemptNum:     priorAttemptNum,
			StartingIdleResets:     priorIdleResets,
			StartingNoChangeResets: priorNoChangeResets,
			MaxIdleTurns:           c.cfg.Budgets.MaxIdleTurns,
			ContextWindow:          c.cfg.Inference.ContextWindow,
			MaxOutputTokens:        c.cfg.Inference.MaxOutputTokens,
			PreserveThinking:       c.cfg.Inference.PreserveThinking,
			OnAttemptStart: func(attemptNum int, effort inference.ReasoningEffort) {
				aid := newID("att_")
				attMu.Lock()
				lastEffort = string(effort)
				attMu.Unlock()
				if rerr := c.db.RecordAttempt(context.Background(), store.Attempt{
					AttemptID:       aid,
					RunID:           runRow.RunID,
					StepPK:          stepPK,
					AssignmentHash:  ah,
					CandidateHash:   "",
					AttemptNum:      attemptNum,
					ReasoningEffort: string(effort),
					Outcome:         store.OutcomeInterrupted,
					StartedAt:       time.Now().UTC().Format(time.RFC3339Nano),
				}); rerr != nil {
					c.warnDB("record attempt", rerr)
				} else {
					attMu.Lock()
					curAttemptID[attemptNum] = aid
					attMu.Unlock()
				}
				c.warnArtifact("event", art.appendEvent(map[string]any{"event": "attempt_start", "step_id": step.ID, "attempt": attemptNum, "effort": effort}))
			},
			OnUsage: func(attemptNum, turnNum int, usage inference.Usage, latency time.Duration) {
				attMu.Lock()
				aid := curAttemptID[attemptNum]
				totalTurns++
				attMu.Unlock()
				if aid == "" {
					return
				}
				if _, uerr := c.db.RecordUsageEvent(context.Background(), store.UsageEvent{
					RunID:            runRow.RunID,
					AttemptID:        aid,
					TurnNum:          turnNum,
					PromptTokens:     int64(usage.PromptTokens),
					CachedTokens:     int64(usage.CachedTokens),
					CompletionTokens: int64(usage.CompletionTokens),
					ReasoningTokens:  int64(usage.ReasoningTokens),
					UsageSource:      usage.Source,
					LatencyMS:        latency.Milliseconds(),
				}); uerr != nil {
					c.warnDB("record usage event", uerr)
				}
			},
			OnAttemptFinish: func(rec worker.AttemptRecord) {
				attMu.Lock()
				aid := curAttemptID[rec.AttemptNum]
				attMu.Unlock()
				diffText, derr := workspace.DiffVsHead(context.Background(), wtPath, "", false, true)
				if derr != nil {
					c.warnArtifact("attempt diff", derr)
				} else if len(excludePaths) > 0 {
					diffText = workspace.StripExcludedDiffs(diffText, excludePaths)
				}
				dp, rp, werr := art.writeAttemptFiles(idx, runRow.CurrentRevision, rec.AttemptNum, diffText, map[string]any{
					"step_id":    step.ID,
					"attempt":    rec.AttemptNum,
					"effort":     rec.Effort,
					"outcome":    rec.Outcome,
					"hypothesis": rec.Hypothesis,
					"error_hash": rec.ErrorHash,
					"error_tail": rec.ErrorTail,
					"turns_used": rec.TurnsUsed,
				})
				c.warnArtifact("attempt files", werr)
				var eh *string
				if rec.ErrorHash != "" {
					v := rec.ErrorHash
					eh = &v
				}
				var dpPtr, rpPtr *string
				if dp != "" {
					dpPtr = &dp
				}
				if rp != "" {
					rpPtr = &rp
				}
				candHash := ""
				if rec.GateResult != nil {
					candHash = rec.GateResult.CandidateHash
				}
				if aid != "" {
					c.warnDB("finish attempt", c.db.FinishAttempt(context.Background(), aid, string(rec.Outcome), candHash, eh, dpPtr, rpPtr, rec.TurnsUsed))
				}
				elapsedS := rec.FinishedAt.Sub(rec.StartedAt).Seconds()
				if worker.IsChargeableFailure(rec.Outcome, rec.GateResult) {
					c.warnDB("increment step failure", c.db.IncrementStepAttemptFailure(context.Background(), stepPK, rec.ErrorHash, elapsedS))
				} else {
					c.warnDB("add step elapsed", c.db.AddStepElapsed(context.Background(), stepPK, elapsedS))
				}
				c.warnArtifact("event", art.appendEvent(map[string]any{"event": "attempt_finish", "step_id": step.ID, "attempt": rec.AttemptNum, "outcome": rec.Outcome, "error_hash": rec.ErrorHash}))
			},
		})
		if err != nil {
			cancelStep()
			return infraSummary(runRow.RunID, "", err.Error())
		}

		res := loop.RunStep(stepCtx)
		stepCtxErr := stepCtx.Err()
		cancelStep()

		if len(res.Messages) > 0 {
			c.warnArtifact("conversation", art.writeConversation(res.Messages))
		}

		attMu.Lock()
		turns := totalTurns
		effort := lastEffort
		attMu.Unlock()

		if res.Outcome == verifier.OutcomeInterrupted {
			if ctx.Err() != nil {
				return c.handleCancellation(sigCtx, runRow, len(p.Steps), committedSHAs)
			}
			if errors.Is(stepCtxErr, context.DeadlineExceeded) {
				reason := "step_budget_exceeded"
				code := ExitBudget
				summary := fmt.Sprintf("step %s exceeded active budget", step.ID)
				c.warnDB("update run status", c.db.UpdateRunStatus(context.Background(), runRow.RunID, store.RunStatusPaused, &reason, &summary, &code))
				return ExitBudget, RunSummary{
					RunID: runRow.RunID, RequestID: runRow.RequestID, Status: store.RunStatusPaused, ExitCode: ExitBudget,
					Branch: runRow.BranchName, BaseCommit: runRow.BaseCommit, CurrentCommit: runRow.CurrentCommit,
					CommittedSHAs: committedSHAs, Revision: runRow.CurrentRevision,
					ActiveStep: idx, TotalSteps: len(p.Steps), PauseReason: reason, Message: summary,
					NextCmd: fmt.Sprintf("rail resume %s --extend-budget 300 --json --wall-budget 100s", runRow.RunID),
				}
			}
		}

		if res.Outcome != verifier.OutcomePassed {
			reason := res.PauseReason
			if reason == "" {
				reason = string(res.Outcome)
			}
			var cmdArgv []string
			var cmdExit *int
			var errHash, errTail string
			if res.LastGate != nil {
				cmdArgv = res.LastGate.CommandArgv
				if len(cmdArgv) > 0 {
					ec := res.LastGate.ExitCode
					cmdExit = &ec
				}
				errHash = res.LastGate.ErrorHash
				errTail = res.LastGate.ErrorTail
			} else if len(res.Attempts) > 0 {
				last := res.Attempts[len(res.Attempts)-1]
				errHash = last.ErrorHash
				errTail = last.ErrorTail
			}
			if res.Outcome == verifier.OutcomeNoChange && errTail == "" {
				errTail = "no authorized file changes detected relative to checkpoint"
			}

			if res.Outcome == verifier.OutcomeInfraError && reason != verifier.PauseMidVerificationDrift {
				summary := c.redactor.RedactString(errTail)
				code := ExitInfra
				c.warnDB("update run status", c.db.UpdateRunStatus(context.Background(), runRow.RunID, store.RunStatusPaused, &reason, &summary, &code))
				c.milestone("[%d/%d] %s | pre-edit: %s -> worker: %d turns (%s) -> infra_error: %s (%ds)",
					idx+1, len(p.Steps), step.ID, preLabel, turns, effort, reason, int(time.Since(stepStart).Seconds()))
				return infraSummary(runRow.RunID, reason, summary)
			}

			attemptNum := priorAttemptNum
			pktEffort := effort
			if len(res.Attempts) > 0 {
				last := res.Attempts[len(res.Attempts)-1]
				attemptNum = last.AttemptNum
				if last.Effort != "" {
					pktEffort = string(last.Effort)
				}
			}

			diffText, derr := workspace.DiffVsHead(context.Background(), wtPath, "", false, true)
			if derr != nil {
				c.warnArtifact("escalation diff", derr)
			} else if len(excludePaths) > 0 {
				diffText = workspace.StripExcludedDiffs(diffText, excludePaths)
			}
			diffStat, dserr := workspace.DiffStatVsHead(context.Background(), wtPath)
			if dserr != nil {
				c.warnArtifact("escalation diffstat", dserr)
			}

			allAttempts := make([]worker.AttemptRecord, 0, len(priorRecords)+len(res.Attempts))
			allAttempts = append(allAttempts, priorRecords...)
			allAttempts = append(allAttempts, res.Attempts...)
			pkt := buildEscalationPacket(
				runRow.RunID, runRow.CurrentRevision, idx, step, attemptNum, pktEffort,
				reason, diffStat, diffText, cmdArgv, cmdExit, errHash, errTail,
				allAttempts, res.Blocked, c.redactor,
			)
			summary := c.redactor.RedactString(errTail)
			code := ExitPaused
			c.warnDB("update run status", c.db.UpdateRunStatus(context.Background(), runRow.RunID, store.RunStatusPaused, &reason, &summary, &code))
			c.milestone("[%d/%d] %s | pre-edit: %s -> worker: %d turns (%s) -> pause: %s (%ds)",
				idx+1, len(p.Steps), step.ID, preLabel, turns, pktEffort, reason, int(time.Since(stepStart).Seconds()))
			return ExitPaused, pkt
		}

		if ctx.Err() != nil {
			return c.handleCancellation(sigCtx, runRow, len(p.Steps), committedSHAs)
		}

		commitSHA, err := c.commitStep2PC(ctx, &runRow, stepPK, idx, step, len(p.Steps), wtRoot, pe, ah, excludePaths, res.LastGate)
		if err != nil {
			if errors.Is(err, errCommitScopeViolation) {
				reason := verifier.PauseScopeViolation
				summary := c.redactor.RedactString(err.Error())
				code := ExitPaused
				c.warnDB("update run status", c.db.UpdateRunStatus(context.Background(), runRow.RunID, store.RunStatusPaused, &reason, &summary, &code))
				allAttempts := make([]worker.AttemptRecord, 0, len(priorRecords)+len(res.Attempts))
				allAttempts = append(allAttempts, priorRecords...)
				allAttempts = append(allAttempts, res.Attempts...)
				attemptNum := priorAttemptNum
				if len(res.Attempts) > 0 {
					attemptNum = res.Attempts[len(res.Attempts)-1].AttemptNum
				}
				pkt := buildEscalationPacket(runRow.RunID, runRow.CurrentRevision, idx, step, attemptNum, effort, reason, "", "", nil, nil, "", err.Error(), allAttempts, nil, c.redactor)
				return ExitPaused, pkt
			}
			reason := "commit_failed"
			summary := c.redactor.RedactString(err.Error())
			code := ExitInfra
			c.warnDB("update run status", c.db.UpdateRunStatus(context.Background(), runRow.RunID, store.RunStatusPaused, &reason, &summary, &code))
			return infraSummary(runRow.RunID, reason, summary)
		}
		committedSHAs = append(committedSHAs, commitSHA)
		stepsRan++
		c.warnArtifact("event", art.appendEvent(map[string]any{"event": "step_committed", "step_id": step.ID, "commit": commitSHA}))
		c.milestone("[%d/%d] %s | pre-edit: %s -> worker: %d turns (%s) -> verify: pass -> commit %s (%ds)",
			idx+1, len(p.Steps), step.ID, preLabel, turns, effort, commitSHA[:min(len(commitSHA), 7)], int(time.Since(stepStart).Seconds()))
	}

	if runRow.Status != store.RunStatusSucceeded {
		code := ExitOK
		c.warnDB("update run status succeeded", c.db.UpdateRunStatus(context.Background(), runRow.RunID, store.RunStatusSucceeded, nil, nil, &code))
	}

	return ExitOK, RunSummary{
		RunID:         runRow.RunID,
		RequestID:     runRow.RequestID,
		Status:        store.RunStatusSucceeded,
		ExitCode:      ExitOK,
		Branch:        runRow.BranchName,
		BaseCommit:    runRow.BaseCommit,
		CurrentCommit: runRow.CurrentCommit,
		CommittedSHAs: committedSHAs,
		Revision:      runRow.CurrentRevision,
		ActiveStep:    len(p.Steps),
		TotalSteps:    len(p.Steps),
	}
}

func (c *coordinator) hashProtectedFiles(wtRoot *workspace.Root, allFiles []string, pe *plan.PolicyEngine, excludePaths map[string]bool) map[string]string {
	digests, err := verifier.HashProtectedFiles(wtRoot, allFiles, pe, excludePaths, nil)
	if err != nil {
		c.warnArtifact("hash protected files", err)
		return nil
	}
	if len(digests) == 0 {
		return nil
	}
	return digests
}

func (c *coordinator) handleCancellation(sigCtx context.Context, runRow store.Run, totalSteps int, committed []string) (int, RunSummary) {
	if sigCtx.Err() != nil {
		reason := store.PauseReasonInterrupted
		code := ExitInterrupted
		summary := "interrupted by signal; checkpoint preserved"
		c.warnDB("update run status", c.db.UpdateRunStatus(context.Background(), runRow.RunID, store.RunStatusPaused, &reason, &summary, &code))
		return ExitInterrupted, RunSummary{
			RunID:         runRow.RunID,
			RequestID:     runRow.RequestID,
			Status:        store.RunStatusPaused,
			ExitCode:      ExitInterrupted,
			Branch:        runRow.BranchName,
			BaseCommit:    runRow.BaseCommit,
			CurrentCommit: runRow.CurrentCommit,
			CommittedSHAs: committed,
			Revision:      runRow.CurrentRevision,
			ActiveStep:    runRow.ActiveStepIndex,
			TotalSteps:    totalSteps,
			PauseReason:   reason,
			Message:       summary,
		}
	}
	reason := "wall_budget_exceeded"
	code := ExitBudget
	summary := "wall budget reached; progress checkpointed"
	c.warnDB("update run status", c.db.UpdateRunStatus(context.Background(), runRow.RunID, store.RunStatusPaused, &reason, &summary, &code))
	return ExitBudget, RunSummary{
		RunID:         runRow.RunID,
		RequestID:     runRow.RequestID,
		Status:        store.RunStatusPaused,
		ExitCode:      ExitBudget,
		Branch:        runRow.BranchName,
		BaseCommit:    runRow.BaseCommit,
		CurrentCommit: runRow.CurrentCommit,
		CommittedSHAs: committed,
		Revision:      runRow.CurrentRevision,
		ActiveStep:    runRow.ActiveStepIndex,
		TotalSteps:    totalSteps,
		PauseReason:   reason,
		Message:       summary,
		NextCmd:       fmt.Sprintf("rail resume %s --json --wall-budget 100s", runRow.RunID),
	}
}

func decodeIncludedPaths(raw *string) map[string]bool {
	if raw == nil || *raw == "" {
		return nil
	}
	var out map[string]bool
	if err := jsonv2.Unmarshal([]byte(*raw), &out); err != nil {
		return nil
	}
	return out
}

const maxProtectedFilesInBrief = 20

func filterRelevantFiles(allFiles []string, pe *plan.PolicyEngine, ctxItems []plan.ContextItem) []string {
	ctxSources := make(map[string]struct{}, len(ctxItems))
	for _, ci := range ctxItems {
		src := ci.Source
		if i := strings.IndexByte(src, ':'); i > 0 {
			src = src[:i]
		}
		ctxSources[path.Clean(src)] = struct{}{}
	}
	var priority, protectedOnly []string
	for _, f := range allFiles {
		clean := path.Clean(f)
		_, isCtx := ctxSources[clean]
		if pe.MatchWritable(clean) || pe.IsOraclePath(clean) || isCtx {
			priority = append(priority, clean)
		} else if pe.MatchProtected(clean) {
			protectedOnly = append(protectedOnly, clean)
		}
	}
	slices.Sort(priority)
	priority = slices.Compact(priority)
	slices.Sort(protectedOnly)
	protectedOnly = slices.Compact(protectedOnly)
	if len(protectedOnly) > maxProtectedFilesInBrief {
		protectedOnly = protectedOnly[:maxProtectedFilesInBrief]
	}
	return append(priority, protectedOnly...)
}

func (c *coordinator) readAttemptReport(reportPath string) (hypothesis, errorTail string) {
	f, err := os.Open(reportPath)
	if err != nil {
		return "", ""
	}
	defer func() { _ = f.Close() }()
	raw, err := io.ReadAll(io.LimitReader(f, 1<<20))
	if err != nil {
		return "", ""
	}
	var report struct {
		Hypothesis string `json:"hypothesis"`
		ErrorTail  string `json:"error_tail"`
	}
	if err := jsonv2.Unmarshal(raw, &report); err != nil {
		return "", ""
	}
	hyp := c.redactor.RedactString(report.Hypothesis)
	et := verifier.TruncateHeadTailUTF8(c.redactor.RedactString(report.ErrorTail), verifier.DefaultErrorTailBytes)
	return hyp, et
}

func newID(prefix string) string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return prefix + hex.EncodeToString(b[:])
}

func derefStr(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}

func ptrInt(g *verifier.GateResult) *int {
	if g == nil {
		return nil
	}
	ec := g.ExitCode
	return &ec
}

func errHashOf(g *verifier.GateResult) string {
	if g == nil {
		return ""
	}
	return g.ErrorHash
}
