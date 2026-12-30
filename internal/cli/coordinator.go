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
	"math"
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
	cfg        *config.Config
	apiKey     string
	redactor   *redact.Redactor
	db         *store.Store
	stderr     io.Writer
	isTTY      bool
	wallBudget time.Duration
}

func (c *coordinator) wallBudgetDur() time.Duration {
	if c == nil || c.wallBudget <= 0 {
		return 100 * time.Second
	}
	return c.wallBudget
}

func (c *coordinator) wallBudgetStr() string {
	return formatWallBudget(c.wallBudgetDur())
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
	issues, err := c.redactor.FindSecretIssues(rawPlan)
	if err != nil {
		errs = append(errs, fmt.Sprintf("[secret_scan_error] $: failed to scan plan for secrets: %s", err.Error()))
	} else if len(issues) > 0 {
		for _, iss := range issues {
			errs = append(errs, fmt.Sprintf("[secret_in_plan] %s: plan.json must not contain secret values or credentials (%s); pass secrets only via environment variables", c.redactor.RedactString(iss.Path), iss.Rule))
		}
	} else if hasSecret, perr := planContainsSecret(rawPlan, c.redactor); perr != nil {
		errs = append(errs, fmt.Sprintf("[secret_scan_error] $: failed to scan plan for secrets: %s", perr.Error()))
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
	return c.runNewParsed(ctx, sigCtx, repoRoot, rawPlan, p, maxSteps)
}

func (c *coordinator) runNewParsed(ctx context.Context, sigCtx context.Context, repoRoot string, rawPlan []byte, p *plan.Plan, maxSteps int) (int, any) {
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
		msg := workspace.ErrDirtyCheckout.Error()
		if dirtyPaths, derr := workspace.ChangedPaths(ctx, repoRoot, nil); derr == nil && len(dirtyPaths) > 0 {
			const maxDirty = 10
			shown := dirtyPaths
			suffix := ""
			if len(dirtyPaths) > maxDirty {
				shown = dirtyPaths[:maxDirty]
				suffix = fmt.Sprintf(" (+%d more)", len(dirtyPaths)-maxDirty)
			}
			msg = fmt.Sprintf("%s: %s%s", msg, strings.Join(shown, ", "), suffix)
		}
		return ExitInfra, RunSummary{Status: "dirty_checkout", ExitCode: ExitInfra, Message: msg}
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
			NextCmd:  fmt.Sprintf("rail resume %s --json --wall-budget %s", existing.RunID, c.wallBudgetStr()),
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
			reason := verifier.PauseInitFailed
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

	redactedPlanJSON := c.redactor.RedactBytes(rawPlan)
	revID, err := c.db.InsertPlanRevision(ctx, runID, 1, string(redactedPlanJSON))
	if err != nil {
		return infraSummary(runID, "", "insert plan revision: "+err.Error())
	}

	if err := c.seedStepStates(ctx, runID, revID, p, 0, nil); err != nil {
		return infraSummary(runID, "", err.Error())
	}

	cleanupWorktree = false
	return c.executeLoop(ctx, sigCtx, runRow, revID, p, wtInfo.Path, wtInfo.IncludedPaths, maxSteps, nil)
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

	if cfgPath, cerr := config.DefaultConfigPath(); cerr != nil {
		c.warnArtifact("resolve default config path", cerr)
	} else if _, lerr := config.Load(cfgPath, runRow.RepoRoot); errors.Is(lerr, config.ErrConfigInsideRepo) {
		return infraSummary(runID, "", lerr.Error())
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
		committed := committedSHAsForRun(ctx, c.db, *runRow)
		return ExitOK, RunSummary{
			RunID:         runRow.RunID,
			RequestID:     runRow.RequestID,
			Status:        store.RunStatusSucceeded,
			ExitCode:      ExitOK,
			Branch:        runRow.BranchName,
			BaseCommit:    runRow.BaseCommit,
			CurrentCommit: runRow.CurrentCommit,
			CommittedSHAs: committed,
			Revision:      runRow.CurrentRevision,
			ActiveStep:    runRow.ActiveStepIndex,
			TotalSteps:    runRow.ActiveStepIndex,
			Usage:         runUsageSummary(ctx, c.db, runRow.RunID, 0),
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
	if runRow.PauseReason != nil && *runRow.PauseReason == verifier.PauseReconciliationMismatch {
		summary := ""
		if runRow.PauseSummary != nil {
			summary = *runRow.PauseSummary
		}
		return ExitPaused, RunSummary{
			RunID:       runRow.RunID,
			Status:      store.RunStatusPaused,
			ExitCode:    ExitPaused,
			PauseReason: verifier.PauseReconciliationMismatch,
			Message:     c.redactor.RedactString(summary),
		}
	}

	excludePaths, decErr := decodeIncludedPaths(runRow.IncludedPathsJSON)
	if decErr != nil {
		return infraSummary(runID, "", "decode included_paths_json: "+decErr.Error())
	}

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
		safeMerged := c.redactor.RedactBytes(rawMerged)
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
	return c.executeLoop(ctx, sigCtx, *runRow, revID, activePlan, wtPath, excludePaths, 0, art)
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
		effort := c.cfg.Inference.Attempt1ReasoningEffort
		if st.FailedAttempts > 0 {
			effort = c.cfg.Inference.RetryReasoningEffort
		}
		pkt := buildEscalationPacket(runRow.RunID, runRow.CurrentRevision, runRow.ActiveStepIndex, step, st.FailedAttempts, effort, reason, "", "", nil, nil, "", detail, nil, nil, c.wallBudgetDur(), c.redactor)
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
	} else if len(excludePaths) > 0 {
		diffStat = workspace.StripExcludedDiffStat(diffStat, excludePaths)
	}
	effort := c.cfg.Inference.Attempt1ReasoningEffort
	if st.FailedAttempts > 0 {
		effort = c.cfg.Inference.RetryReasoningEffort
	}
	pkt := buildEscalationPacket(runRow.RunID, runRow.CurrentRevision, runRow.ActiveStepIndex, step, st.FailedAttempts, effort, reason, diffStat, diffText, nil, nil, "", detail, nil, nil, c.wallBudgetDur(), c.redactor)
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

type runEnv struct {
	art          *artifactWriter
	releaseCache func() error
	cacheDir     string
	runner       sandbox.Runner
	client       *inference.Client
	wtRoot       *workspace.Root
}

func (e *runEnv) close() {
	if e.wtRoot != nil {
		_ = e.wtRoot.Close()
	}
	if e.runner != nil {
		_ = e.runner.Close()
	}
	if e.releaseCache != nil {
		_ = e.releaseCache()
	}
}

func (c *coordinator) prepareRunEnv(ctx context.Context, runRow store.Run, wtPath string, existingArt *artifactWriter) (*runEnv, int, *RunSummary) {
	art := existingArt
	if art == nil {
		runsDir, err := config.RunsDir()
		if err != nil {
			code, s := infraSummary(runRow.RunID, "", err.Error())
			return nil, code, &s
		}
		art, err = newArtifactWriter(runsDir, runRow.RunID, c.redactor)
		if err != nil {
			code, s := infraSummary(runRow.RunID, "", err.Error())
			return nil, code, &s
		}
	}

	cacheBase, err := config.CacheBaseDir()
	if err != nil {
		code, s := infraSummary(runRow.RunID, "", err.Error())
		return nil, code, &s
	}
	cacheDir, releaseCache, err := sandbox.AcquireCacheDir(cacheBase, runRow.RepoRoot, c.cfg.Budgets.CacheMaxBytes)
	if err != nil {
		code, s := infraSummary(runRow.RunID, "", err.Error())
		return nil, code, &s
	}
	env := &runEnv{art: art, cacheDir: cacheDir, releaseCache: releaseCache}

	envReport := sandbox.ProbeEnv(ctx, cacheBase, c.cfg.Budgets.CacheMaxBytes, nil)
	if !envReport.OK {
		reason := verifier.PauseInfraUnavailable
		summary := c.redactor.RedactString("sandbox environment probe failed")
		code := ExitInfra
		c.warnDB("update run status", c.db.UpdateRunStatus(context.Background(), runRow.RunID, store.RunStatusPaused, &reason, &summary, &code))
		env.close()
		_, s := infraSummary(runRow.RunID, reason, summary)
		return nil, ExitInfra, &s
	}
	runner, err := sandbox.NewRunner(envReport)
	if err != nil {
		env.close()
		code, s := infraSummary(runRow.RunID, "", err.Error())
		return nil, code, &s
	}
	env.runner = runner

	client, err := newInferenceClient(c.cfg, c.apiKey)
	if err != nil {
		env.close()
		code, s := infraSummary(runRow.RunID, "", err.Error())
		return nil, code, &s
	}
	env.client = client

	wtRoot, err := workspace.OpenRoot(wtPath)
	if err != nil {
		env.close()
		code, s := infraSummary(runRow.RunID, "", err.Error())
		return nil, code, &s
	}
	env.wtRoot = wtRoot
	return env, 0, nil
}

type stepHistory struct {
	priorAttemptNum     int
	priorIdleResets     int
	priorNoChangeResets int
	priorRecords        []worker.AttemptRecord
	initialErrorTail    string
	initialDiff         string
}

type attemptReport struct {
	StepID      string                    `json:"step_id"`
	Attempt     int                       `json:"attempt"`
	Effort      inference.ReasoningEffort `json:"effort"`
	Outcome     verifier.Outcome          `json:"outcome"`
	Hypothesis  string                    `json:"hypothesis"`
	ErrorHash   string                    `json:"error_hash"`
	ErrorTail   string                    `json:"error_tail"`
	TurnsUsed   int                       `json:"turns_used"`
	ExitCode    int                       `json:"exit_code,omitempty"`
	CommandArgv []string                  `json:"command_argv,omitempty"`
	Blocked     *worker.BlockedSignal     `json:"blocked,omitempty"`
}

func (c *coordinator) loadStepHistory(
	ctx context.Context,
	runRow store.Run,
	stepIdx int,
	assignmentHash string,
	startingFailed int,
	preLabel string,
	preRes *verifier.GateResult,
	wtPath string,
	excludePaths map[string]bool,
) stepHistory {
	h := stepHistory{priorAttemptNum: startingFailed}
	if preLabel == "red" && preRes != nil {
		h.initialErrorTail = c.redactor.RedactString(preRes.ErrorTail)
	}
	stepSuffix := fmt.Sprintf(":%d", stepIdx)
	// Match by (run_id, step_index, assignment_hash) so cosmetic-rename resumes
	// (new step_pk, same step index and assignment_hash) preserve reset/attempt
	// accounting without colliding across distinct steps or objective changes.
	prevAtts, aerr := c.db.ListAttemptsForRun(ctx, runRow.RunID)
	if aerr != nil {
		c.warnDB("list attempts for run", aerr)
	} else {
		for _, a := range prevAtts {
			if a.AssignmentHash != assignmentHash || !strings.HasSuffix(a.StepPK, stepSuffix) {
				continue
			}
			if a.AttemptNum > h.priorAttemptNum {
				h.priorAttemptNum = a.AttemptNum
			}
			switch a.Outcome {
			case store.OutcomeReset:
				h.priorIdleResets++
			case store.OutcomeNoChange:
				h.priorNoChangeResets++
			}
			var rep attemptReport
			if a.ReportPath != nil && *a.ReportPath != "" {
				rep = c.readAttemptReport(*a.ReportPath)
			}
			if a.Outcome == store.OutcomeFailed && rep.ErrorTail != "" {
				h.initialErrorTail = rep.ErrorTail
			}
			eh := ""
			if a.ErrorHash != nil {
				eh = *a.ErrorHash
			}
			h.priorRecords = append(h.priorRecords, worker.AttemptRecord{
				AttemptNum: a.AttemptNum,
				Effort:     inference.ReasoningEffort(a.ReasoningEffort),
				Outcome:    verifier.Outcome(a.Outcome),
				Hypothesis: rep.Hypothesis,
				ErrorHash:  eh,
				ErrorTail:  rep.ErrorTail,
				TurnsUsed:  a.TurnsUsed,
				Blocked:    rep.Blocked,
			})
		}
	}
	if h.priorAttemptNum > 0 {
		if dt, derr := workspace.DiffVsHead(ctx, wtPath, "", false, true); derr != nil {
			c.warnArtifact("initial resume diff", derr)
		} else if strings.TrimSpace(dt) != "" {
			if len(excludePaths) > 0 {
				dt = workspace.StripExcludedDiffs(dt, excludePaths)
			}
			h.initialDiff = c.redactor.RedactString(dt)
		}
	}
	return h
}

func committedSHAsForRun(ctx context.Context, db *store.Store, runRow store.Run) []string {
	if db == nil || runRow.ActiveStepIndex <= 0 {
		return nil
	}
	byStep := make(map[int]string, runRow.ActiveStepIndex)
	for revNum := 1; revNum <= runRow.CurrentRevision; revNum++ {
		rev, err := db.GetPlanRevision(ctx, runRow.RunID, revNum)
		if err != nil {
			continue
		}
		states, err := db.ListStepStatesForRevision(ctx, runRow.RunID, rev.RevisionID)
		if err != nil {
			continue
		}
		for _, st := range states {
			if st.StepIndex < runRow.ActiveStepIndex && st.Status == store.StepStatusCompleted && st.AcceptedCommit != nil && *st.AcceptedCommit != "" {
				byStep[st.StepIndex] = *st.AcceptedCommit
			}
		}
	}
	if len(byStep) == 0 {
		return nil
	}
	out := make([]string, 0, len(byStep))
	for i := 0; i < runRow.ActiveStepIndex; i++ {
		if sha := byStep[i]; sha != "" {
			out = append(out, sha)
		}
	}
	return out
}

func runUsageSummary(ctx context.Context, db *store.Store, runID string, elapsedMS int64) *RunUsageSummary {
	if db == nil || runID == "" {
		return nil
	}
	totals, err := db.SumUsageForRun(ctx, runID)
	if err != nil {
		return nil
	}
	atts, err := db.ListAttemptsForRun(ctx, runID)
	if err != nil {
		return nil
	}
	turns := 0
	for _, a := range atts {
		turns += a.TurnsUsed
	}
	if totals.EventCount == 0 && turns == 0 && elapsedMS == 0 {
		return nil
	}
	cachePct := 0.0
	if totals.PromptTokens > 0 {
		cachePct = math.Round(float64(totals.CachedTokens)*1000/float64(totals.PromptTokens)) / 10
	}
	if elapsedMS <= 0 && totals.LatencyMS > 0 {
		elapsedMS = totals.LatencyMS
	}
	return &RunUsageSummary{
		PromptTokens:     totals.PromptTokens,
		CachedTokens:     totals.CachedTokens,
		CompletionTokens: totals.CompletionTokens,
		ReasoningTokens:  totals.ReasoningTokens,
		CacheHitPct:      cachePct,
		Turns:            turns,
		ElapsedMS:        elapsedMS,
	}
}

func (c *coordinator) pauseBudget(runRow store.Run, idx, totalSteps int, committedSHAs []string, runStart time.Time, reason, summary, nextCmd string) (int, RunSummary) {
	code := ExitBudget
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
		TotalSteps:    totalSteps,
		PauseReason:   reason,
		Message:       summary,
		Usage:         runUsageSummary(context.Background(), c.db, runRow.RunID, time.Since(runStart).Milliseconds()),
		NextCmd:       nextCmd,
	}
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
	existingArt *artifactWriter,
) (int, any) {
	runStart := time.Now()
	env, errCode, errSummary := c.prepareRunEnv(ctx, runRow, wtPath, existingArt)
	if env == nil {
		return errCode, *errSummary
	}
	defer env.close()

	committedSHAs := committedSHAsForRun(ctx, c.db, runRow)
	stepsRan := 0

	for idx := runRow.ActiveStepIndex; idx < len(p.Steps); idx++ {
		if ctx.Err() != nil {
			return c.handleCancellation(sigCtx, runRow, len(p.Steps), committedSHAs, runStart)
		}
		if maxSteps > 0 && stepsRan >= maxSteps {
			return c.pauseBudget(
				runRow, idx, len(p.Steps), committedSHAs, runStart,
				verifier.PauseMaxStepsReached,
				fmt.Sprintf("reached --max-steps=%d at step %d/%d", maxSteps, idx+1, len(p.Steps)),
				fmt.Sprintf("rail resume %s --json --wall-budget %s", runRow.RunID, c.wallBudgetStr()),
			)
		}

		stepStart := time.Now()
		step := p.Steps[idx]
		c.milestone("[%d/%d] %s | start", idx+1, len(p.Steps), step.ID)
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
			WorktreeRoot:   env.wtRoot,
			Policy:         pe,
			Step:           step,
			AssignmentHash: ah,
			CheckpointSHA:  runRow.CurrentCommit,
			CacheDir:       env.cacheDir,
			ExcludePaths:   excludePaths,
			Sandbox:        env.runner,
			Limits:         sandbox.DefaultLimits(),
			LookupCache:    c.makeCacheLookup(runRow.RunID, step),
		})
		if err != nil {
			return infraSummary(runRow.RunID, "", err.Error())
		}

		preRes, preLabel, earlyCode, earlyPayload := c.runPreEditGate(ctx, sigCtx, env.art, ver, runRow, idx, step, len(p.Steps), committedSHAs, runStart)
		if earlyPayload != nil {
			return earlyCode, earlyPayload
		}

		allFiles, lfErr := workspace.ListFilesNul(ctx, wtPath)
		if lfErr != nil {
			c.warnArtifact("list files", lfErr)
		}
		protectedHashes := preRes.ProtectedHashes
		if len(protectedHashes) == 0 && len(step.ProtectedGlobs) > 0 && lfErr == nil {
			protectedHashes = c.hashProtectedFiles(env.wtRoot, allFiles, pe, excludePaths)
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

		stepBudget := time.Duration(c.cfg.Budgets.StepActiveBudgetS) * time.Second
		if stepState != nil && stepState.BudgetExtensionS > 0 {
			stepBudget += time.Duration(stepState.BudgetExtensionS * float64(time.Second))
		}
		if stepState != nil && stepState.ActiveElapsedS > 0 {
			stepBudget -= time.Duration(stepState.ActiveElapsedS * float64(time.Second))
		}
		if stepBudget <= 0 {
			return c.pauseBudget(
				runRow, idx, len(p.Steps), committedSHAs, runStart,
				verifier.PauseStepBudgetExceeded,
				fmt.Sprintf("step %s exhausted active budget", step.ID),
				fmt.Sprintf("rail resume %s --extend-budget 300 --json --wall-budget %s", runRow.RunID, c.wallBudgetStr()),
			)
		}

		hist := c.loadStepHistory(ctx, runRow, idx, ah, startingFailed, preLabel, preRes, wtPath, excludePaths)
		var (
			attMu        sync.Mutex
			curAttemptID = make(map[int]string)
			totalTurns   int
			lastEffort   = c.cfg.Inference.Attempt1ReasoningEffort
		)
		if startingFailed > 0 {
			lastEffort = c.cfg.Inference.RetryReasoningEffort
		}

		onStart, onUsage, onFinish := c.makeLoopCallbacks(env.art, runRow, stepPK, idx, len(p.Steps), step, ah, wtPath, excludePaths, &attMu, curAttemptID, &totalTurns, &lastEffort)
		loop, err := worker.NewLoop(worker.Config{
			Client:                 env.client,
			Router:                 &worker.ToolRouter{WorktreeRoot: env.wtRoot, Policy: pe, Verifier: ver, ExcludePaths: excludePaths, Redact: c.redactor.RedactString},
			Step:                   step,
			ContextItems:           p.Context,
			FileList:               filterRelevantFiles(allFiles, pe, p.Context),
			InitialErrorTail:       hist.initialErrorTail,
			InitialDiff:            hist.initialDiff,
			Redact:                 c.redactor.RedactString,
			Attempt1Effort:         inference.ReasoningEffort(c.cfg.Inference.Attempt1ReasoningEffort),
			RetryEffort:            inference.ReasoningEffort(c.cfg.Inference.RetryReasoningEffort),
			MaxFailedAttempt:       c.cfg.Budgets.MaxFailedAttempts,
			StartingFailed:         startingFailed,
			StartingAttemptNum:     hist.priorAttemptNum,
			StartingIdleResets:     hist.priorIdleResets,
			StartingNoChangeResets: hist.priorNoChangeResets,
			MaxIdleTurns:           c.cfg.Budgets.MaxIdleTurns,
			ContextWindow:          c.cfg.Inference.ContextWindow,
			MaxOutputTokens:        c.cfg.Inference.MaxOutputTokens,
			PreserveThinking:       c.cfg.Inference.PreserveThinking,
			OnAttemptStart:         onStart,
			OnUsage:                onUsage,
			OnAttemptFinish:        onFinish,
		})
		if err != nil {
			return infraSummary(runRow.RunID, "", err.Error())
		}

		stepCtx, cancelStep := context.WithTimeout(ctx, stepBudget)
		res := loop.RunStep(stepCtx)
		stepCtxErr := stepCtx.Err()
		cancelStep()

		if len(res.Messages) > 0 {
			c.warnArtifact("conversation", env.art.writeConversation(res.Messages))
		}

		attMu.Lock()
		turns := totalTurns
		effort := lastEffort
		attMu.Unlock()

		if res.Outcome == verifier.OutcomeInterrupted {
			if ctx.Err() != nil {
				return c.handleCancellation(sigCtx, runRow, len(p.Steps), committedSHAs, runStart)
			}
			if errors.Is(stepCtxErr, context.DeadlineExceeded) {
				return c.pauseBudget(
					runRow, idx, len(p.Steps), committedSHAs, runStart,
					verifier.PauseStepBudgetExceeded,
					fmt.Sprintf("step %s exceeded active budget", step.ID),
					fmt.Sprintf("rail resume %s --extend-budget 300 --json --wall-budget %s", runRow.RunID, c.wallBudgetStr()),
				)
			}
		}

		if res.Outcome != verifier.OutcomePassed {
			return c.pauseStep(runRow, idx, len(p.Steps), step, preLabel, turns, effort, stepStart, runStart, wtPath, excludePaths, hist, res)
		}

		if ctx.Err() != nil {
			return c.handleCancellation(sigCtx, runRow, len(p.Steps), committedSHAs, runStart)
		}

		commitSHA, err := c.commitStep2PC(ctx, &runRow, stepPK, idx, step, len(p.Steps), env.wtRoot, pe, ah, excludePaths, res.LastGate)
		if err != nil {
			if errors.Is(err, errCommitScopeViolation) {
				reason := verifier.PauseScopeViolation
				summary := c.redactor.RedactString(err.Error())
				code := ExitPaused
				c.warnDB("update run status", c.db.UpdateRunStatus(context.Background(), runRow.RunID, store.RunStatusPaused, &reason, &summary, &code))
				allAttempts := append(slices.Clone(hist.priorRecords), res.Attempts...)
				attemptNum := hist.priorAttemptNum
				if len(res.Attempts) > 0 {
					attemptNum = res.Attempts[len(res.Attempts)-1].AttemptNum
				}
				pkt := buildEscalationPacket(runRow.RunID, runRow.CurrentRevision, idx, step, attemptNum, effort, reason, "", "", nil, nil, "", err.Error(), allAttempts, nil, c.wallBudgetDur(), c.redactor)
				return ExitPaused, pkt
			}
			reason := verifier.PauseCommitFailed
			summary := c.redactor.RedactString(err.Error())
			code := ExitInfra
			c.warnDB("update run status", c.db.UpdateRunStatus(context.Background(), runRow.RunID, store.RunStatusPaused, &reason, &summary, &code))
			code, s := infraSummary(runRow.RunID, reason, summary)
			s.Usage = runUsageSummary(context.Background(), c.db, runRow.RunID, time.Since(runStart).Milliseconds())
			return code, s
		}
		committedSHAs = append(committedSHAs, commitSHA)
		stepsRan++
		c.warnArtifact("event", env.art.appendEvent(map[string]any{"event": "step_committed", "step_id": step.ID, "commit": commitSHA}))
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
		Usage:         runUsageSummary(context.Background(), c.db, runRow.RunID, time.Since(runStart).Milliseconds()),
	}
}

func (c *coordinator) makeCacheLookup(runID string, step plan.Step) verifier.CachedAttemptLookup {
	return func(lctx context.Context, assignmentHash, candidateHash string) (*verifier.GateResult, bool, error) {
		att, err := c.db.FindCachedAttempt(lctx, runID, assignmentHash, candidateHash)
		if errors.Is(err, store.ErrNotFound) || att == nil {
			return nil, false, nil
		}
		if err != nil {
			return nil, false, err
		}
		switch att.Outcome {
		case store.OutcomePassed, store.OutcomeFailed:
			var eh, et string
			var exitCode int
			var cmdArgv []string
			if att.ErrorHash != nil {
				eh = *att.ErrorHash
			}
			if att.Outcome == store.OutcomeFailed && att.ReportPath != nil && *att.ReportPath != "" {
				rep := c.readAttemptReport(*att.ReportPath)
				et = rep.ErrorTail
				exitCode = rep.ExitCode
				cmdArgv = rep.CommandArgv
			}
			return &verifier.GateResult{
				Outcome:       verifier.Outcome(att.Outcome),
				CandidateHash: candidateHash,
				CommandArgv:   cmdArgv,
				ExitCode:      exitCode,
				ErrorHash:     eh,
				ErrorTail:     et,
				RegressionRan: len(step.RegressionCmd) > 0 && att.Outcome == store.OutcomePassed,
			}, true, nil
		default:
			return nil, false, nil
		}
	}
}

func (c *coordinator) runPreEditGate(
	ctx, sigCtx context.Context,
	art *artifactWriter,
	ver *verifier.Verifier,
	runRow store.Run,
	idx int,
	step plan.Step,
	totalSteps int,
	committedSHAs []string,
	runStart time.Time,
) (*verifier.GateResult, string, int, any) {
	preRes, preErr := ver.RunPreEdit(ctx)
	if preErr != nil {
		if ctx.Err() != nil {
			code, s := c.handleCancellation(sigCtx, runRow, totalSteps, committedSHAs, runStart)
			return nil, "", code, s
		}
		reason := verifier.PauseInfraUnavailable
		if preRes != nil && preRes.PauseReason != "" {
			reason = preRes.PauseReason
		}
		summary := c.redactor.RedactString(preErr.Error())
		code := ExitInfra
		c.warnDB("update run status", c.db.UpdateRunStatus(context.Background(), runRow.RunID, store.RunStatusPaused, &reason, &summary, &code))
		c.warnArtifact("event", art.appendEvent(map[string]any{"event": "pre_edit_error", "step_id": step.ID, "reason": reason}))
		code, s := infraSummary(runRow.RunID, reason, summary)
		s.Usage = runUsageSummary(context.Background(), c.db, runRow.RunID, time.Since(runStart).Milliseconds())
		return nil, "", code, s
	}
	if len(step.OracleTests) == 0 {
		return preRes, "skip", 0, nil
	}
	if preRes.Outcome == verifier.OutcomeInfraError {
		reason := preRes.PauseReason
		if reason == "" {
			reason = verifier.PauseInfraUnavailable
		}
		summary := c.redactor.RedactString(preRes.ErrorTail)
		code := ExitInfra
		c.warnDB("update run status", c.db.UpdateRunStatus(context.Background(), runRow.RunID, store.RunStatusPaused, &reason, &summary, &code))
		code, s := infraSummary(runRow.RunID, reason, summary)
		s.Usage = runUsageSummary(context.Background(), c.db, runRow.RunID, time.Since(runStart).Milliseconds())
		return nil, "", code, s
	}
	if preRes.Outcome != verifier.OutcomePassed {
		reason := preRes.PauseReason
		if reason == "" {
			reason = verifier.PausePreEditAlreadyPassed
		}
		var cmdArgv []string
		var cmdExit *int
		if len(preRes.CommandArgv) > 0 {
			cmdArgv = preRes.CommandArgv
			ec := preRes.ExitCode
			cmdExit = &ec
		}
		pkt := buildEscalationPacket(runRow.RunID, runRow.CurrentRevision, idx, step, 0, c.cfg.Inference.Attempt1ReasoningEffort, reason, "", "", cmdArgv, cmdExit, preRes.ErrorHash, preRes.ErrorTail, nil, nil, c.wallBudgetDur(), c.redactor)
		summary := c.redactor.RedactString(preRes.ErrorTail)
		code := ExitPaused
		c.warnDB("update run status", c.db.UpdateRunStatus(context.Background(), runRow.RunID, store.RunStatusPaused, &reason, &summary, &code))
		c.warnArtifact("event", art.appendEvent(map[string]any{"event": "pre_edit_paused", "step_id": step.ID, "reason": reason}))
		c.milestone("[%d/%d] %s | pre-edit: FAIL (%s)", idx+1, totalSteps, step.ID, reason)
		return nil, "", ExitPaused, pkt
	}
	return preRes, "red", 0, nil
}

type attemptUsageAcc struct {
	prompt int64
	cached int64
	comp   int64
}

func (c *coordinator) makeLoopCallbacks(
	art *artifactWriter,
	runRow store.Run,
	stepPK string,
	idx int,
	totalSteps int,
	step plan.Step,
	ah string,
	wtPath string,
	excludePaths map[string]bool,
	attMu *sync.Mutex,
	curAttemptID map[int]string,
	totalTurns *int,
	lastEffort *string,
) (func(int, inference.ReasoningEffort), func(int, int, inference.Usage, time.Duration), func(worker.AttemptRecord)) {
	attUsage := make(map[int]attemptUsageAcc)
	onStart := func(attemptNum int, effort inference.ReasoningEffort) {
		aid := newID("att_")
		attMu.Lock()
		*lastEffort = string(effort)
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
	}
	onUsage := func(attemptNum, turnNum int, usage inference.Usage, latency time.Duration) {
		attMu.Lock()
		aid := curAttemptID[attemptNum]
		*totalTurns++
		u := attUsage[attemptNum]
		u.prompt += int64(usage.PromptTokens)
		u.cached += int64(usage.CachedTokens)
		u.comp += int64(usage.CompletionTokens)
		attUsage[attemptNum] = u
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
	}
	onFinish := func(rec worker.AttemptRecord) {
		attMu.Lock()
		aid := curAttemptID[rec.AttemptNum]
		u := attUsage[rec.AttemptNum]
		attMu.Unlock()
		diffText, derr := workspace.DiffVsHead(context.Background(), wtPath, "", false, true)
		if derr != nil {
			c.warnArtifact("attempt diff", derr)
		} else if len(excludePaths) > 0 {
			diffText = workspace.StripExcludedDiffs(diffText, excludePaths)
		}
		rep := attemptReport{
			StepID:     step.ID,
			Attempt:    rec.AttemptNum,
			Effort:     rec.Effort,
			Outcome:    rec.Outcome,
			Hypothesis: rec.Hypothesis,
			ErrorHash:  rec.ErrorHash,
			ErrorTail:  verifier.TruncateHeadTailUTF8(rec.ErrorTail, verifier.DefaultErrorTailBytes),
			TurnsUsed:  rec.TurnsUsed,
			Blocked:    rec.Blocked,
		}
		if rec.GateResult != nil {
			rep.ExitCode = rec.GateResult.ExitCode
			rep.CommandArgv = rec.GateResult.CommandArgv
		}
		dp, rp, werr := art.writeAttemptFiles(idx, runRow.CurrentRevision, rec.AttemptNum, diffText, rep)
		c.warnArtifact("attempt files", werr)
		var eh, dpPtr, rpPtr *string
		if rec.ErrorHash != "" {
			v := rec.ErrorHash
			eh = &v
		}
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
		tok := u.prompt + u.comp
		cachePct := 0
		if u.prompt > 0 {
			cachePct = int(math.Round(float64(u.cached) * 100 / float64(u.prompt)))
		}
		c.milestone("[%d/%d] %s | attempt %d (%s) -> %s | turns=%d tok=%d cache=%d%%",
			idx+1, totalSteps, step.ID, rec.AttemptNum, rec.Effort, rec.Outcome, rec.TurnsUsed, tok, cachePct)
	}
	return onStart, onUsage, onFinish
}

func (c *coordinator) pauseStep(
	runRow store.Run,
	idx, totalSteps int,
	step plan.Step,
	preLabel string,
	turns int,
	effort string,
	stepStart time.Time,
	runStart time.Time,
	wtPath string,
	excludePaths map[string]bool,
	hist stepHistory,
	res worker.StepResult,
) (int, any) {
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
			idx+1, totalSteps, step.ID, preLabel, turns, effort, reason, int(time.Since(stepStart).Seconds()))
		code, s := infraSummary(runRow.RunID, reason, summary)
		s.Usage = runUsageSummary(context.Background(), c.db, runRow.RunID, time.Since(runStart).Milliseconds())
		return code, s
	}

	attemptNum := hist.priorAttemptNum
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
	} else if len(excludePaths) > 0 {
		diffStat = workspace.StripExcludedDiffStat(diffStat, excludePaths)
	}

	allAttempts := append(slices.Clone(hist.priorRecords), res.Attempts...)
	pkt := buildEscalationPacket(
		runRow.RunID, runRow.CurrentRevision, idx, step, attemptNum, pktEffort,
		reason, diffStat, diffText, cmdArgv, cmdExit, errHash, errTail,
		allAttempts, res.Blocked, c.wallBudgetDur(), c.redactor,
	)
	summary := c.redactor.RedactString(errTail)
	code := ExitPaused
	c.warnDB("update run status", c.db.UpdateRunStatus(context.Background(), runRow.RunID, store.RunStatusPaused, &reason, &summary, &code))
	c.milestone("[%d/%d] %s | pre-edit: %s -> worker: %d turns (%s) -> pause: %s (%ds)",
		idx+1, totalSteps, step.ID, preLabel, turns, pktEffort, reason, int(time.Since(stepStart).Seconds()))
	return ExitPaused, pkt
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

func (c *coordinator) handleCancellation(sigCtx context.Context, runRow store.Run, totalSteps int, committed []string, runStart time.Time) (int, RunSummary) {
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
			Usage:         runUsageSummary(context.Background(), c.db, runRow.RunID, time.Since(runStart).Milliseconds()),
		}
	}
	reason := verifier.PauseWallBudgetExceeded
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
		Usage:         runUsageSummary(context.Background(), c.db, runRow.RunID, time.Since(runStart).Milliseconds()),
		NextCmd:       fmt.Sprintf("rail resume %s --json --wall-budget %s", runRow.RunID, c.wallBudgetStr()),
	}
}

func decodeIncludedPaths(raw *string) (map[string]bool, error) {
	if raw == nil || *raw == "" {
		return nil, nil
	}
	var out map[string]bool
	if err := jsonv2.Unmarshal([]byte(*raw), &out); err != nil {
		return nil, err
	}
	return out, nil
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

func (c *coordinator) readAttemptReport(reportPath string) attemptReport {
	f, err := os.Open(reportPath)
	if err != nil {
		c.warnArtifact("open attempt report", err)
		return attemptReport{}
	}
	defer func() { _ = f.Close() }()
	raw, err := io.ReadAll(io.LimitReader(f, 1<<20))
	if err != nil {
		c.warnArtifact("read attempt report", err)
		return attemptReport{}
	}
	var report attemptReport
	if err := jsonv2.Unmarshal(raw, &report); err != nil {
		c.warnArtifact("parse attempt report", err)
		return attemptReport{}
	}
	report.Hypothesis = c.redactor.RedactString(report.Hypothesis)
	report.ErrorTail = verifier.TruncateHeadTailUTF8(c.redactor.RedactString(report.ErrorTail), verifier.DefaultErrorTailBytes)
	if report.Blocked != nil {
		b := *report.Blocked
		b.Reason = c.redactor.RedactString(b.Reason)
		b.Evidence = c.redactor.RedactString(b.Evidence)
		if len(b.Attempted) > 0 {
			att := make([]string, len(b.Attempted))
			for i, a := range b.Attempted {
				att[i] = c.redactor.RedactString(a)
			}
			b.Attempted = att
		}
		report.Blocked = &b
	}
	return report
}

func newID(prefix string) string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return prefix + hex.EncodeToString(b[:])
}
