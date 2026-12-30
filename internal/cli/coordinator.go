package cli

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"io"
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

func newCoordinator(cfg *config.Config, stderr io.Writer) (*coordinator, error) {
	apiKey, err := cfg.ResolveAPIKey()
	if err != nil {
		return nil, err
	}
	redactor := redact.NewFromEnv(apiKey)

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

func (c *coordinator) newInferenceClient() (*inference.Client, error) {
	return inference.NewClient(inference.ClientConfig{
		BaseURL:                          c.cfg.Inference.BaseURL,
		APIKey:                           c.apiKey,
		ModelID:                          c.cfg.Inference.ModelID,
		Timeout:                          time.Duration(c.cfg.Inference.TimeoutS) * time.Second,
		Attempt1Effort:                   inference.ReasoningEffort(c.cfg.Inference.Attempt1ReasoningEffort),
		RetryEffort:                      inference.ReasoningEffort(c.cfg.Inference.RetryReasoningEffort),
		MirrorEffortInChatTemplateKwargs: c.cfg.Inference.MirrorEffortInChatTemplateKwargs,
		PreserveThinking:                 c.cfg.Inference.PreserveThinking,
		CachePrompt:                      true,
		Temperature:                      c.cfg.Inference.Sampling.Temperature,
		TopP:                             c.cfg.Inference.Sampling.TopP,
		TopK:                             c.cfg.Inference.Sampling.TopK,
		MaxOutputTokens:                  c.cfg.Inference.MaxOutputTokens,
	})
}

// recoverStartup reconciles pending 2PC commits and marks interrupted runs paused
// strictly for repoRoot. Callers MUST hold repoRoot's flock before calling this.
func (c *coordinator) recoverStartup(ctx context.Context, repoRoot string) error {
	runs, err := c.db.ListRunsWithPendingCommitOrActive(ctx, repoRoot)
	if err != nil {
		return err
	}
	stateDir, err := config.StateDir()
	if err != nil {
		return err
	}

	for _, r := range runs {
		if r.PendingCommitJSON == nil || *r.PendingCommitJSON == "" {
			continue
		}
		var pc store.PendingCommit
		if err := jsonv2.Unmarshal([]byte(*r.PendingCommitJSON), &pc); err != nil {
			reason := "reconciliation_mismatch"
			summary := c.redactor.RedactString("corrupt pending_commit_json: " + err.Error())
			code := ExitPaused
			_ = c.db.UpdateRunStatus(ctx, r.RunID, store.RunStatusPaused, &reason, &summary, &code)
			continue
		}
		wtPath := filepath.Join(stateDir, "worktrees", r.RunID)
		trip, err := workspace.InspectHeadTriplet(ctx, wtPath)
		if err != nil {
			reason := "reconciliation_mismatch"
			summary := c.redactor.RedactString("inspect HEAD triplet failed during recovery: " + err.Error())
			code := ExitPaused
			_ = c.db.UpdateRunStatus(ctx, r.RunID, store.RunStatusPaused, &reason, &summary, &code)
			continue
		}

		switch {
		case trip.Tree == pc.TreeSHA && trip.Parent == pc.ExpectedParentSHA:
			rev, rerr := c.db.GetPlanRevision(ctx, r.RunID, r.CurrentRevision)
			if rerr != nil {
				reason := "reconciliation_mismatch"
				summary := c.redactor.RedactString("missing plan revision during recovery: " + rerr.Error())
				code := ExitPaused
				_ = c.db.UpdateRunStatus(ctx, r.RunID, store.RunStatusPaused, &reason, &summary, &code)
				continue
			}
			var p plan.Plan
			if perr := jsonv2.Unmarshal([]byte(rev.PlanJSON), &p); perr != nil {
				reason := "reconciliation_mismatch"
				summary := c.redactor.RedactString("decode plan revision during recovery: " + perr.Error())
				code := ExitPaused
				_ = c.db.UpdateRunStatus(ctx, r.RunID, store.RunStatusPaused, &reason, &summary, &code)
				continue
			}
			stepPK := fmt.Sprintf("%s:%d:%d", r.RunID, rev.RevisionID, pc.StepIndex)
			done := pc.StepIndex+1 >= len(p.Steps)
			if err := c.db.CompleteStepCommit(ctx, r.RunID, stepPK, trip.Head, pc.ExpectedParentSHA, pc.TreeSHA, pc.StepIndex+1, done); err != nil {
				reason := "reconciliation_mismatch"
				summary := c.redactor.RedactString("finalize 2PC commit during recovery: " + err.Error())
				code := ExitPaused
				_ = c.db.UpdateRunStatus(ctx, r.RunID, store.RunStatusPaused, &reason, &summary, &code)
			}
		case trip.Head == pc.ExpectedParentSHA:
			_ = c.db.ClearPendingCommit(ctx, r.RunID)
		default:
			reason := "reconciliation_mismatch"
			summary := c.redactor.RedactString(fmt.Sprintf("HEAD=%s tree=%s parent=%s did not match pending commit parent=%s tree=%s", trip.Head, trip.Tree, trip.Parent, pc.ExpectedParentSHA, pc.TreeSHA))
			code := ExitPaused
			_ = c.db.UpdateRunStatus(ctx, r.RunID, store.RunStatusPaused, &reason, &summary, &code)
		}
	}

	_, err = c.db.MarkInterruptedRunsPaused(ctx, repoRoot)
	return err
}

func (c *coordinator) validatePlanSecretsAndEnv(rawPlan []byte, p *plan.Plan) []string {
	var errs []string
	// Reject plans containing detectable secrets so plan_revisions.plan_json never
	// stores secrets and resume never corrupts immutable hashes with [REDACTED].
	if hasSecret, err := planContainsSecret(rawPlan, c.redactor); err == nil && hasSecret {
		errs = append(errs, "[secret_in_plan] $: plan.json must not contain secret values or credentials; pass secrets only via environment variables")
	}
	for i, step := range p.Steps {
		for _, k := range slices.Sorted(mapKeys(step.Env)) {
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

func (c *coordinator) runNew(ctx context.Context, sigCtx context.Context, repoRoot, planPath string, maxSteps int) (int, any) {
	rawPlan, err := os.ReadFile(planPath)
	if err != nil {
		return ExitInvalidPlan, RunSummary{
			Status:   "invalid_plan",
			ExitCode: ExitInvalidPlan,
			Errors:   []string{err.Error()},
		}
	}
	p, ve := plan.ParseAndValidate(rawPlan)
	if ve != nil {
		errs := make([]string, 0, len(ve.Issues))
		for _, iss := range ve.Issues {
			errs = append(errs, fmt.Sprintf("[%s] %s: %s", iss.Code, iss.Path, iss.Message))
		}
		return ExitInvalidPlan, RunSummary{
			Status:   "invalid_plan",
			ExitCode: ExitInvalidPlan,
			Errors:   errs,
		}
	}
	if extraErrs := c.validatePlanSecretsAndEnv(rawPlan, p); len(extraErrs) > 0 {
		return ExitInvalidPlan, RunSummary{
			Status:   "invalid_plan",
			ExitCode: ExitInvalidPlan,
			Errors:   extraErrs,
		}
	}

	if repoRoot == "" {
		cwd, err := os.Getwd()
		if err != nil {
			return ExitInfra, RunSummary{Status: "infra_error", ExitCode: ExitInfra, Message: err.Error()}
		}
		repoRoot, err = workspace.RepoRoot(ctx, cwd)
		if err != nil {
			return ExitInfra, RunSummary{Status: "infra_error", ExitCode: ExitInfra, Message: "not inside a git repository: " + err.Error()}
		}
	}

	// Acquire repo flock BEFORE startup recovery so another repo's active run is never touched.
	lockPath, err := config.LockPath(repoRoot)
	if err != nil {
		return ExitInfra, RunSummary{Status: "infra_error", ExitCode: ExitInfra, Message: err.Error()}
	}
	repoLock, err := workspace.AcquireLock(lockPath)
	if err != nil {
		return ExitInfra, RunSummary{Status: "infra_error", ExitCode: ExitInfra, Message: err.Error()}
	}
	defer func() { _ = repoLock.Release() }()

	if err := c.recoverStartup(ctx, repoRoot); err != nil {
		return ExitInfra, RunSummary{Status: "infra_error", ExitCode: ExitInfra, Message: err.Error()}
	}

	clean, err := workspace.IsCleanCheckout(ctx, repoRoot)
	if err != nil {
		return ExitInfra, RunSummary{Status: "infra_error", ExitCode: ExitInfra, Message: err.Error()}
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
	if dup, err := c.db.GetRunByRequestID(ctx, p.RequestID); err == nil && dup != nil {
		return ExitInvalidPlan, RunSummary{
			RunID:    dup.RunID,
			Status:   "duplicate_request_id",
			ExitCode: ExitInvalidPlan,
			Errors:   []string{fmt.Sprintf("request_id %q already exists (run_id=%s)", p.RequestID, dup.RunID)},
		}
	}

	if existing, err := c.db.GetActiveRunForRepo(ctx, repoRoot); err == nil && existing != nil {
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
		return ExitInfra, RunSummary{Status: "infra_error", ExitCode: ExitInfra, Message: err.Error()}
	}
	wtPath := filepath.Join(stateDir, "worktrees", runID)
	wtInfo, err := workspace.CreateWorktree(ctx, repoRoot, wtPath, branchName, p.BaseCommit)
	if err != nil {
		return ExitInfra, RunSummary{Status: "infra_error", ExitCode: ExitInfra, Message: "create worktree: " + err.Error()}
	}
	cleanupWorktree := true
	defer func() {
		if cleanupWorktree {
			cleanupCtx := context.Background()
			_ = workspace.RemoveWorktree(cleanupCtx, repoRoot, wtPath)
			delBranch := exec.CommandContext(cleanupCtx, "git", "-c", "core.fsmonitor=false", "branch", "-D", branchName)
			delBranch.Dir = repoRoot
			_ = delBranch.Run()
		}
	}()

	var includedJSON *string
	if len(wtInfo.IncludedPaths) > 0 {
		if b, merr := jsonv2.Marshal(wtInfo.IncludedPaths); merr == nil {
			s := string(b)
			includedJSON = &s
		}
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
		return ExitInfra, RunSummary{Status: "infra_error", ExitCode: ExitInfra, Message: "create run row: " + err.Error()}
	}

	redactedPlanJSON, err := c.redactor.RedactJSON(rawPlan)
	if err != nil {
		redactedPlanJSON = c.redactor.RedactBytes(rawPlan)
	}
	revID, err := c.db.InsertPlanRevision(ctx, runID, 1, string(redactedPlanJSON))
	if err != nil {
		return ExitInfra, RunSummary{Status: "infra_error", ExitCode: ExitInfra, Message: "insert plan revision: " + err.Error()}
	}

	if err := c.seedStepStates(ctx, runID, revID, p, 0, nil); err != nil {
		return ExitInfra, RunSummary{Status: "infra_error", ExitCode: ExitInfra, Message: err.Error()}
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
		return ExitInfra, RunSummary{Status: "infra_error", ExitCode: ExitInfra, Message: err.Error()}
	}

	// Re-enforce config-outside-repo against the run's actual RepoRoot.
	if cfgPath, cerr := config.DefaultConfigPath(); cerr == nil {
		if _, lerr := config.Load(cfgPath, runRow.RepoRoot); errors.Is(lerr, config.ErrConfigInsideRepo) {
			return ExitInfra, RunSummary{Status: "infra_error", ExitCode: ExitInfra, Message: lerr.Error()}
		}
	}

	lockPath, err := config.LockPath(runRow.RepoRoot)
	if err != nil {
		return ExitInfra, RunSummary{Status: "infra_error", ExitCode: ExitInfra, Message: err.Error()}
	}
	repoLock, err := workspace.AcquireLock(lockPath)
	if err != nil {
		return ExitInfra, RunSummary{Status: "infra_error", ExitCode: ExitInfra, Message: err.Error()}
	}
	defer func() { _ = repoLock.Release() }()

	if err := c.recoverStartup(ctx, runRow.RepoRoot); err != nil {
		return ExitInfra, RunSummary{Status: "infra_error", ExitCode: ExitInfra, Message: err.Error()}
	}

	// Re-read run row after recovery.
	runRow, err = c.db.GetRun(ctx, runID)
	if err != nil {
		return ExitInfra, RunSummary{Status: "infra_error", ExitCode: ExitInfra, Message: err.Error()}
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
	if runRow.PauseReason != nil && *runRow.PauseReason == "reconciliation_mismatch" {
		return ExitPaused, RunSummary{
			RunID:       runRow.RunID,
			Status:      store.RunStatusPaused,
			ExitCode:    ExitPaused,
			PauseReason: "reconciliation_mismatch",
			Message:     c.redactor.RedactString(derefStr(runRow.PauseSummary)),
		}
	}

	excludePaths := decodeIncludedPaths(runRow.IncludedPathsJSON)

	rev, err := c.db.GetLatestPlanRevision(ctx, runID)
	if err != nil {
		return ExitInfra, RunSummary{Status: "infra_error", ExitCode: ExitInfra, Message: err.Error()}
	}
	existingPlan, ve := plan.ParseAndValidate([]byte(rev.PlanJSON))
	if ve != nil {
		return ExitInfra, RunSummary{Status: "infra_error", ExitCode: ExitInfra, Message: "stored plan invalid: " + ve.Error()}
	}

	stateDir, err := config.StateDir()
	if err != nil {
		return ExitInfra, RunSummary{Status: "infra_error", ExitCode: ExitInfra, Message: err.Error()}
	}
	wtPath := filepath.Join(stateDir, "worktrees", runID)
	runsDir, _ := config.RunsDir()
	art, err := newArtifactWriter(runsDir, runID, c.redactor)
	if err != nil {
		return ExitInfra, RunSummary{Status: "infra_error", ExitCode: ExitInfra, Message: err.Error()}
	}

	activePlan := existingPlan
	revID := rev.RevisionID
	revNum := rev.RevNum

	if updatedPlanPath != "" {
		rawUpd, err := os.ReadFile(updatedPlanPath)
		if err != nil {
			return ExitInvalidPlan, RunSummary{Status: "invalid_plan", ExitCode: ExitInvalidPlan, Errors: []string{err.Error()}}
		}
		updPlan, uve := plan.ParseAndValidate(rawUpd)
		if uve != nil {
			var errs []string
			for _, iss := range uve.Issues {
				errs = append(errs, fmt.Sprintf("[%s] %s: %s", iss.Code, iss.Path, iss.Message))
			}
			return ExitInvalidPlan, RunSummary{Status: "invalid_plan", ExitCode: ExitInvalidPlan, Errors: errs}
		}
		if extraErrs := c.validatePlanSecretsAndEnv(rawUpd, updPlan); len(extraErrs) > 0 {
			return ExitInvalidPlan, RunSummary{Status: "invalid_plan", ExitCode: ExitInvalidPlan, Errors: extraErrs}
		}
		merged, mve := plan.ApplyResumePlan(existingPlan, updPlan, runRow.ActiveStepIndex)
		if mve != nil {
			var errs []string
			for _, iss := range mve.Issues {
				errs = append(errs, fmt.Sprintf("[%s] %s: %s", iss.Code, iss.Path, iss.Message))
			}
			return ExitInvalidPlan, RunSummary{Status: "invalid_plan", ExitCode: ExitInvalidPlan, Errors: errs}
		}

		// Capture prior step states so cosmetic plan edits (same assignment_hash) carry forward budgets.
		prevStates, _ := c.db.ListStepStatesForRevision(ctx, runID, revID)
		carry := make(map[string]store.StepState, len(prevStates))
		for _, st := range prevStates {
			carry[st.AssignmentHash] = st
		}

		// Reset worktree to checkpoint only if active step's assignment_hash changed.
		if runRow.ActiveStepIndex < len(existingPlan.Steps) && runRow.ActiveStepIndex < len(merged.Steps) {
			oldHash, _ := plan.ComputeAssignmentHash(existingPlan.Steps[runRow.ActiveStepIndex])
			newHash, _ := plan.ComputeAssignmentHash(merged.Steps[runRow.ActiveStepIndex])
			if oldHash != newHash {
				diffText, _ := workspace.DiffVsHead(ctx, wtPath, "", false, true)
				if len(excludePaths) > 0 {
					diffText = stripExcludedDiffs(diffText, excludePaths)
				}
				_, werr := art.writeResetArchive(revNum+1, diffText)
				c.warnArtifact("reset archive", werr)
				changed, _ := workspace.ChangedPaths(ctx, wtPath, excludePaths)
				if err := workspace.ResetToCommit(ctx, wtPath, runRow.CurrentCommit, changed); err != nil {
					return ExitInfra, RunSummary{Status: "infra_error", ExitCode: ExitInfra, Message: "reset worktree on plan change: " + err.Error()}
				}
			}
		}

		rawMerged, _ := jsonv2.Marshal(merged)
		safeMerged, rerr := c.redactor.RedactJSON(rawMerged)
		if rerr != nil {
			safeMerged = c.redactor.RedactBytes(rawMerged)
		}
		revNum++
		revID, err = c.db.InsertPlanRevision(ctx, runID, revNum, string(safeMerged))
		if err != nil {
			return ExitInfra, RunSummary{Status: "infra_error", ExitCode: ExitInfra, Message: err.Error()}
		}
		if err := c.seedStepStates(ctx, runID, revID, merged, runRow.ActiveStepIndex, carry); err != nil {
			return ExitInfra, RunSummary{Status: "infra_error", ExitCode: ExitInfra, Message: err.Error()}
		}
		if err := c.db.UpdateRunRevisionAndStep(ctx, runID, revNum, runRow.ActiveStepIndex, runRow.CurrentCommit); err != nil {
			return ExitInfra, RunSummary{Status: "infra_error", ExitCode: ExitInfra, Message: err.Error()}
		}
		runRow.CurrentRevision = revNum
		activePlan = merged
	}

	if extendBudgetS > 0 && runRow.ActiveStepIndex < len(activePlan.Steps) {
		stepPK := fmt.Sprintf("%s:%d:%d", runID, revID, runRow.ActiveStepIndex)
		if err := c.db.ExtendStepBudget(ctx, stepPK, extendBudgetS); err != nil {
			return ExitInfra, RunSummary{Status: "infra_error", ExitCode: ExitInfra, Message: err.Error()}
		}
	}

	_ = c.db.UpdateRunStatus(ctx, runID, store.RunStatusRunning, nil, nil, nil)
	return c.executeLoop(ctx, sigCtx, *runRow, revID, activePlan, wtPath, excludePaths, 0)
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
		return ExitInfra, RunSummary{Status: "infra_error", ExitCode: ExitInfra, Message: err.Error()}
	}
	art, err := newArtifactWriter(runsDir, runRow.RunID, c.redactor)
	if err != nil {
		return ExitInfra, RunSummary{Status: "infra_error", ExitCode: ExitInfra, Message: err.Error()}
	}

	cacheBase, err := config.CacheBaseDir()
	if err != nil {
		return ExitInfra, RunSummary{Status: "infra_error", ExitCode: ExitInfra, Message: err.Error()}
	}
	cacheDir, releaseCache, err := sandbox.AcquireCacheDir(cacheBase, runRow.RepoRoot, c.cfg.Budgets.CacheMaxBytes)
	if err != nil {
		return ExitInfra, RunSummary{Status: "infra_error", ExitCode: ExitInfra, Message: err.Error()}
	}
	defer func() { _ = releaseCache() }()

	envReport := sandbox.ProbeEnv(ctx, cacheBase, c.cfg.Budgets.CacheMaxBytes, nil)
	if !envReport.OK {
		reason := verifier.PauseInfraUnavailable
		summary := c.redactor.RedactString("sandbox environment probe failed")
		code := ExitInfra
		_ = c.db.UpdateRunStatus(context.Background(), runRow.RunID, store.RunStatusPaused, &reason, &summary, &code)
		return ExitInfra, RunSummary{RunID: runRow.RunID, Status: "infra_error", ExitCode: ExitInfra, PauseReason: reason, Message: summary}
	}
	runner, err := sandbox.NewRunner(envReport)
	if err != nil {
		return ExitInfra, RunSummary{RunID: runRow.RunID, Status: "infra_error", ExitCode: ExitInfra, Message: err.Error()}
	}
	defer func() { _ = runner.Close() }()

	client, err := c.newInferenceClient()
	if err != nil {
		return ExitInfra, RunSummary{RunID: runRow.RunID, Status: "infra_error", ExitCode: ExitInfra, Message: err.Error()}
	}

	wtRoot, err := workspace.OpenRoot(wtPath)
	if err != nil {
		return ExitInfra, RunSummary{RunID: runRow.RunID, Status: "infra_error", ExitCode: ExitInfra, Message: err.Error()}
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
			_ = c.db.UpdateRunStatus(context.Background(), runRow.RunID, store.RunStatusPaused, &reason, &summary, &code)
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
			return ExitInfra, RunSummary{RunID: runRow.RunID, Status: "infra_error", ExitCode: ExitInfra, Message: err.Error()}
		}

		_ = c.db.SetStepStatus(ctx, stepPK, store.StepStatusActive)
		stepState, _ := c.db.GetStepState(ctx, stepPK)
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
					var eh string
					if att.ErrorHash != nil {
						eh = *att.ErrorHash
					}
					return &verifier.GateResult{
						Outcome:       verifier.Outcome(att.Outcome),
						CandidateHash: candidateHash,
						ErrorHash:     eh,
						RegressionRan: len(step.RegressionCmd) > 0 && att.Outcome == store.OutcomePassed,
					}, true, nil
				default:
					return nil, false, nil
				}
			},
		})
		if err != nil {
			return ExitInfra, RunSummary{RunID: runRow.RunID, Status: "infra_error", ExitCode: ExitInfra, Message: err.Error()}
		}

		// Pre-Edit Red-before-Green gate (check errors unconditionally).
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
			_ = c.db.UpdateRunStatus(context.Background(), runRow.RunID, store.RunStatusPaused, &reason, &summary, &code)
			c.warnArtifact("event", art.appendEvent(map[string]any{"event": "pre_edit_error", "step_id": step.ID, "reason": reason}))
			return ExitInfra, RunSummary{RunID: runRow.RunID, Status: "infra_error", ExitCode: ExitInfra, PauseReason: reason, Message: summary}
		}
		if len(step.OracleTests) > 0 {
			if preRes.Outcome == verifier.OutcomeInfraError {
				reason := preRes.PauseReason
				if reason == "" {
					reason = verifier.PauseInfraUnavailable
				}
				summary := c.redactor.RedactString(preRes.ErrorTail)
				code := ExitInfra
				_ = c.db.UpdateRunStatus(context.Background(), runRow.RunID, store.RunStatusPaused, &reason, &summary, &code)
				return ExitInfra, RunSummary{RunID: runRow.RunID, Status: "infra_error", ExitCode: ExitInfra, PauseReason: reason, Message: summary}
			}
			if preRes.Outcome != verifier.OutcomePassed {
				reason := preRes.PauseReason
				if reason == "" {
					reason = verifier.PausePreEditAlreadyPassed
				}
				pkt := buildEscalationPacket(runRow.RunID, runRow.CurrentRevision, step, 0, c.cfg.Inference.Attempt1ReasoningEffort, reason, "", "", step.VerifyCmd, ptrInt(preRes), errHashOf(preRes), preRes.ErrorTail, nil, nil, c.redactor)
				summary := c.redactor.RedactString(preRes.ErrorTail)
				code := ExitPaused
				_ = c.db.UpdateRunStatus(context.Background(), runRow.RunID, store.RunStatusPaused, &reason, &summary, &code)
				c.warnArtifact("event", art.appendEvent(map[string]any{"event": "pre_edit_paused", "step_id": step.ID, "reason": reason}))
				c.milestone("[%d/%d] %s | pre-edit: FAIL (%s)", idx+1, len(p.Steps), step.ID, reason)
				return ExitPaused, pkt
			}
			preLabel = "red"
			if len(preRes.ProtectedHashes) > 0 {
				if hb, herr := jsonv2.Marshal(preRes.ProtectedHashes); herr == nil {
					_ = c.db.SetStepProtectedHashes(ctx, stepPK, string(hb))
				}
			}
		}

		allFiles, _ := workspace.ListFilesNul(ctx, wtPath)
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

		stepBudget := time.Duration(c.cfg.Budgets.StepActiveBudgetS) * time.Second
		if stepState != nil && stepState.BudgetExtensionS > 0 {
			stepBudget += time.Duration(stepState.BudgetExtensionS) * time.Second
		}
		if stepState != nil && stepState.ActiveElapsedS > 0 {
			stepBudget -= time.Duration(stepState.ActiveElapsedS) * time.Second
		}
		if stepBudget <= 0 {
			stepBudget = time.Second
		}
		stepCtx, cancelStep := context.WithTimeout(ctx, stepBudget)

		loop, err := worker.NewLoop(worker.Config{
			Client:           client,
			Router:           router,
			Step:             step,
			ContextItems:     p.Context,
			FileList:         relevantFiles,
			Attempt1Effort:   inference.ReasoningEffort(c.cfg.Inference.Attempt1ReasoningEffort),
			RetryEffort:      inference.ReasoningEffort(c.cfg.Inference.RetryReasoningEffort),
			MaxFailedAttempt: c.cfg.Budgets.MaxFailedAttempts,
			StartingFailed:   startingFailed,
			MaxIdleTurns:     c.cfg.Budgets.MaxIdleTurns,
			ContextWindow:    c.cfg.Inference.ContextWindow,
			MaxOutputTokens:  c.cfg.Inference.MaxOutputTokens,
			PreserveThinking: c.cfg.Inference.PreserveThinking,
			OnAttemptStart: func(attemptNum int, effort inference.ReasoningEffort) {
				aid := newID("att_")
				attMu.Lock()
				curAttemptID[attemptNum] = aid
				lastEffort = string(effort)
				attMu.Unlock()
				_ = c.db.RecordAttempt(context.Background(), store.Attempt{
					AttemptID:       aid,
					RunID:           runRow.RunID,
					StepPK:          stepPK,
					AssignmentHash:  ah,
					CandidateHash:   "",
					AttemptNum:      attemptNum,
					ReasoningEffort: string(effort),
					Outcome:         store.OutcomeInterrupted,
					StartedAt:       time.Now().UTC().Format(time.RFC3339Nano),
				})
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
				_, _ = c.db.RecordUsageEvent(context.Background(), store.UsageEvent{
					RunID:            runRow.RunID,
					AttemptID:        aid,
					TurnNum:          turnNum,
					PromptTokens:     int64(usage.PromptTokens),
					CachedTokens:     int64(usage.CachedTokens),
					CompletionTokens: int64(usage.CompletionTokens),
					ReasoningTokens:  int64(usage.ReasoningTokens),
					UsageSource:      usage.Source,
					LatencyMS:        latency.Milliseconds(),
				})
			},
			OnAttemptFinish: func(rec worker.AttemptRecord) {
				attMu.Lock()
				aid := curAttemptID[rec.AttemptNum]
				attMu.Unlock()
				diffText, _ := workspace.DiffVsHead(context.Background(), wtPath, "", false, true)
				if len(excludePaths) > 0 {
					diffText = stripExcludedDiffs(diffText, excludePaths)
				}
				dp, rp, werr := art.writeAttemptFiles(idx, rec.AttemptNum, diffText, map[string]any{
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
				_ = c.db.FinishAttempt(context.Background(), aid, string(rec.Outcome), candHash, eh, dpPtr, rpPtr, rec.TurnsUsed)
				if rec.Outcome == verifier.OutcomeFailed {
					_ = c.db.IncrementStepAttemptFailure(context.Background(), stepPK, rec.ErrorHash, rec.FinishedAt.Sub(rec.StartedAt).Seconds())
				} else {
					_ = c.db.AddStepElapsed(context.Background(), stepPK, rec.FinishedAt.Sub(rec.StartedAt).Seconds())
				}
				c.warnArtifact("event", art.appendEvent(map[string]any{"event": "attempt_finish", "step_id": step.ID, "attempt": rec.AttemptNum, "outcome": rec.Outcome, "error_hash": rec.ErrorHash}))
			},
		})
		if err != nil {
			cancelStep()
			return ExitInfra, RunSummary{RunID: runRow.RunID, Status: "infra_error", ExitCode: ExitInfra, Message: err.Error()}
		}

		res := loop.RunStep(stepCtx)
		stepCtxErr := stepCtx.Err()
		cancelStep()

		if len(res.Messages) > 0 {
			c.warnArtifact("conversation", art.writeConversation(res.Messages))
		}

		if res.Outcome == verifier.OutcomeInterrupted {
			if ctx.Err() != nil {
				return c.handleCancellation(sigCtx, runRow, len(p.Steps), committedSHAs)
			}
			if errors.Is(stepCtxErr, context.DeadlineExceeded) {
				reason := "step_budget_exceeded"
				code := ExitBudget
				summary := fmt.Sprintf("step %s exceeded active budget", step.ID)
				_ = c.db.UpdateRunStatus(context.Background(), runRow.RunID, store.RunStatusPaused, &reason, &summary, &code)
				return ExitBudget, RunSummary{
					RunID: runRow.RunID, Status: store.RunStatusPaused, ExitCode: ExitBudget,
					Branch: runRow.BranchName, CurrentCommit: runRow.CurrentCommit,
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
			diffText, _ := workspace.DiffVsHead(context.Background(), wtPath, "", false, true)
			if len(excludePaths) > 0 {
				diffText = stripExcludedDiffs(diffText, excludePaths)
			}
			diffStat, _ := workspace.DiffStatVsHead(context.Background(), wtPath)
			var cmdArgv []string
			var cmdExit *int
			var errHash, errTail string
			if res.LastGate != nil {
				cmdArgv = res.LastGate.CommandArgv
				ec := res.LastGate.ExitCode
				cmdExit = &ec
				errHash = res.LastGate.ErrorHash
				errTail = res.LastGate.ErrorTail
			} else if len(res.Attempts) > 0 {
				last := res.Attempts[len(res.Attempts)-1]
				errHash = last.ErrorHash
				errTail = last.ErrorTail
			}
			pkt := buildEscalationPacket(
				runRow.RunID, runRow.CurrentRevision, step, len(res.Attempts), lastEffort,
				reason, diffStat, diffText, cmdArgv, cmdExit, errHash, errTail,
				res.Attempts, res.Blocked, c.redactor,
			)
			summary := c.redactor.RedactString(errTail)
			code := ExitPaused
			_ = c.db.UpdateRunStatus(context.Background(), runRow.RunID, store.RunStatusPaused, &reason, &summary, &code)
			c.milestone("[%d/%d] %s | pre-edit: %s -> worker: %d turns (%s) -> pause: %s (%ds)",
				idx+1, len(p.Steps), step.ID, preLabel, totalTurns, lastEffort, reason, int(time.Since(stepStart).Seconds()))
			return ExitPaused, pkt
		}

		// Step passed -> crash-safe 2PC Git commit.
		commitSHA, err := c.commitStep2PC(ctx, &runRow, stepPK, idx, step, len(p.Steps), wtRoot, pe, ah, excludePaths, res.LastGate)
		if err != nil {
			reason := "commit_failed"
			summary := c.redactor.RedactString(err.Error())
			code := ExitInfra
			_ = c.db.UpdateRunStatus(context.Background(), runRow.RunID, store.RunStatusPaused, &reason, &summary, &code)
			return ExitInfra, RunSummary{RunID: runRow.RunID, Status: "infra_error", ExitCode: ExitInfra, PauseReason: reason, Message: summary}
		}
		committedSHAs = append(committedSHAs, commitSHA)
		stepsRan++
		c.warnArtifact("event", art.appendEvent(map[string]any{"event": "step_committed", "step_id": step.ID, "commit": commitSHA}))
		c.milestone("[%d/%d] %s | pre-edit: %s -> worker: %d turns (%s) -> verify: pass -> commit %s (%ds)",
			idx+1, len(p.Steps), step.ID, preLabel, totalTurns, lastEffort, commitSHA[:min(len(commitSHA), 7)], int(time.Since(stepStart).Seconds()))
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

func (c *coordinator) commitStep2PC(
	ctx context.Context,
	runRow *store.Run,
	stepPK string,
	stepIdx int,
	step plan.Step,
	totalSteps int,
	wtRoot *workspace.Root,
	pe *plan.PolicyEngine,
	assignmentHash string,
	excludePaths map[string]bool,
	gate *verifier.GateResult,
) (string, error) {
	// Enforce regression_cmd actually ran before committing.
	if len(step.RegressionCmd) > 0 && (gate == nil || !gate.RegressionRan) {
		return "", errors.New("refusing to commit: regression_cmd did not run")
	}

	// Verify every oracle test is still present, regular, and unmodified.
	oracleExpected := make(map[string]string, len(step.OracleTests))
	for _, ot := range step.OracleTests {
		clean := path.Clean(ot.Path)
		sum := sha256.Sum256([]byte(ot.Content))
		oracleExpected[clean] = hex.EncodeToString(sum[:])
	}
	for _, op := range pe.OraclePaths() {
		digests, err := workspace.HashFiles(wtRoot, []string{op})
		if err != nil {
			return "", fmt.Errorf("scope_violation: oracle test %s integrity check failed: %w", op, err)
		}
		if digests[op] != oracleExpected[op] {
			return "", fmt.Errorf("scope_violation: oracle test %s missing or modified before commit", op)
		}
	}

	changed, err := workspace.ChangedPaths(ctx, wtRoot.Dir(), excludePaths)
	if err != nil {
		return "", fmt.Errorf("changed paths before 2PC commit: %w", err)
	}
	stagePaths := make([]string, 0, len(changed))
	sourceChanged := make([]string, 0, len(changed))
	for _, p := range changed {
		clean := path.Clean(p)
		if _, isOracle := oracleExpected[clean]; isOracle {
			stagePaths = append(stagePaths, clean)
			continue
		}
		if err := pe.AuthorizeWrite(clean); err != nil {
			return "", fmt.Errorf("refusing to commit unauthorized path %s: %w", clean, err)
		}
		stagePaths = append(stagePaths, clean)
		sourceChanged = append(sourceChanged, clean)
	}
	slices.Sort(stagePaths)
	stagePaths = slices.Compact(stagePaths)

	// Re-verify candidate_hash using the exact same cacheCmd key format as verifier.RunGate.
	hashes, err := workspace.HashFiles(wtRoot, sourceChanged)
	if err != nil {
		return "", fmt.Errorf("re-hash before 2PC commit: %w", err)
	}
	cacheCmd := slices.Clone(step.VerifyCmd)
	if len(step.RegressionCmd) > 0 {
		cacheCmd = append(cacheCmd, "--rail-regression-sep--")
		cacheCmd = append(cacheCmd, step.RegressionCmd...)
	} else {
		cacheCmd = append([]string{"verify_only:"}, cacheCmd...)
	}
	candHash, err := plan.ComputeCandidateHash(assignmentHash, cacheCmd, hashes)
	if err != nil {
		return "", err
	}
	if gate != nil && gate.CandidateHash != "" && candHash != gate.CandidateHash {
		return "", fmt.Errorf("candidate_hash drift before commit (%s != %s)", candHash, gate.CandidateHash)
	}

	// Phase 1: write tree + persist pending_commit_json.
	expectedParent := runRow.CurrentCommit
	treeSHA, err := workspace.WriteTree2PC(ctx, wtRoot.Dir(), stagePaths)
	if err != nil {
		return "", fmt.Errorf("2PC write-tree: %w", err)
	}
	if err := c.db.SetPendingCommit(ctx, runRow.RunID, store.PendingCommit{
		ExpectedParentSHA: expectedParent,
		TreeSHA:           treeSHA,
		StepID:            step.ID,
		StepIndex:         stepIdx,
		CandidateHash:     candHash,
		ChangedPaths:      stagePaths,
	}); err != nil {
		return "", fmt.Errorf("2PC persist pending commit: %w", err)
	}

	// Phase 2: commit --no-verify + verify HEAD triplet + atomic DB finalize.
	msg := fmt.Sprintf("rail(%s): %s\n\nRun-ID: %s\nCandidate-Hash: %s\n", step.ID, step.Objective, runRow.RunID, candHash)
	commitSHA, err := workspace.Commit2PC(ctx, wtRoot.Dir(), msg)
	if err != nil {
		return "", fmt.Errorf("2PC commit: %w", err)
	}
	trip, err := workspace.InspectHeadTriplet(ctx, wtRoot.Dir())
	if err != nil {
		return "", fmt.Errorf("2PC inspect HEAD triplet: %w", err)
	}
	if trip.Head != commitSHA || trip.Tree != treeSHA || trip.Parent != expectedParent {
		return "", fmt.Errorf("2PC HEAD triplet mismatch: head=%s tree=%s parent=%s (want tree=%s parent=%s)", trip.Head, trip.Tree, trip.Parent, treeSHA, expectedParent)
	}

	runDone := stepIdx+1 >= totalSteps
	if err := c.db.CompleteStepCommit(ctx, runRow.RunID, stepPK, commitSHA, expectedParent, treeSHA, stepIdx+1, runDone); err != nil {
		return "", fmt.Errorf("2PC finalize DB: %w", err)
	}
	runRow.CurrentCommit = commitSHA
	runRow.ActiveStepIndex = stepIdx + 1
	if runDone {
		runRow.Status = store.RunStatusSucceeded
	}
	return commitSHA, nil
}

func (c *coordinator) handleCancellation(sigCtx context.Context, runRow store.Run, totalSteps int, committed []string) (int, RunSummary) {
	if sigCtx.Err() != nil {
		reason := store.PauseReasonInterrupted
		code := ExitInterrupted
		summary := "interrupted by signal; checkpoint preserved"
		_ = c.db.UpdateRunStatus(context.Background(), runRow.RunID, store.RunStatusPaused, &reason, &summary, &code)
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
	_ = c.db.UpdateRunStatus(context.Background(), runRow.RunID, store.RunStatusPaused, &reason, &summary, &code)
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

func stripExcludedDiffs(diff string, excluded map[string]bool) string {
	if len(excluded) == 0 || diff == "" {
		return diff
	}
	lines := strings.Split(diff, "\n")
	var out strings.Builder
	skip := false
	for i, line := range lines {
		if strings.HasPrefix(line, "diff --git ") {
			skip = false
			fields := strings.Fields(line)
			if len(fields) >= 4 {
				a := strings.TrimPrefix(fields[2], "a/")
				b := strings.TrimPrefix(fields[3], "b/")
				if excluded[path.Clean(a)] || excluded[path.Clean(b)] {
					skip = true
				}
			}
		}
		if skip {
			continue
		}
		out.WriteString(line)
		if i < len(lines)-1 {
			out.WriteByte('\n')
		}
	}
	return out.String()
}

func filterRelevantFiles(allFiles []string, pe *plan.PolicyEngine, ctxItems []plan.ContextItem) []string {
	ctxSources := make(map[string]struct{}, len(ctxItems))
	for _, ci := range ctxItems {
		src := ci.Source
		if i := strings.IndexByte(src, ':'); i > 0 {
			src = src[:i]
		}
		ctxSources[path.Clean(src)] = struct{}{}
	}
	var out []string
	for _, f := range allFiles {
		clean := path.Clean(f)
		if pe.MatchWritable(clean) || pe.MatchProtected(clean) || pe.IsOraclePath(clean) {
			out = append(out, clean)
			continue
		}
		if _, ok := ctxSources[clean]; ok {
			out = append(out, clean)
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

func mapKeys[V any](m map[string]V) func(func(string) bool) {
	return func(yield func(string) bool) {
		for k := range m {
			if !yield(k) {
				return
			}
		}
	}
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
