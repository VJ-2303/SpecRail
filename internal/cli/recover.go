package cli

import (
	"context"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"path/filepath"

	"rail/internal/config"
	"rail/internal/plan"
	"rail/internal/store"
	"rail/internal/workspace"
)

const pauseReasonReconciliationMismatch = "reconciliation_mismatch"

// recoverStartup reconciles pending 2PC commits and marks interrupted runs paused
// strictly for repoRoot. Callers MUST hold repoRoot's flock before calling this.
// It never force-resets any worktree.
func (c *coordinator) recoverStartup(ctx context.Context, repoRoot string) error {
	runs, err := c.db.ListRunsWithPendingCommitOrActive(ctx, repoRoot)
	if err != nil {
		return err
	}
	stateDir, err := config.StateDir()
	if err != nil {
		return err
	}

	var errs []error
	for _, r := range runs {
		if r.PendingCommitJSON == nil || *r.PendingCommitJSON == "" {
			continue
		}
		if err := c.reconcilePendingCommit(ctx, r, stateDir); err != nil {
			errs = append(errs, err)
		}
	}

	if _, err := c.db.MarkInterruptedRunsPaused(ctx, repoRoot); err != nil {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

func (c *coordinator) reconcilePendingCommit(ctx context.Context, r store.Run, stateDir string) error {
	var pc store.PendingCommit
	if err := jsonv2.Unmarshal([]byte(*r.PendingCommitJSON), &pc); err != nil {
		return c.pauseReconciliationMismatch(ctx, r.RunID, "corrupt pending_commit_json: "+err.Error())
	}
	if pc.TreeSHA == "" {
		return c.pauseReconciliationMismatch(ctx, r.RunID, "corrupt pending_commit_json: missing tree_sha")
	}
	if pc.StepIndex < 0 {
		return c.pauseReconciliationMismatch(ctx, r.RunID, fmt.Sprintf("corrupt pending_commit_json: invalid step_index %d", pc.StepIndex))
	}

	wtPath := filepath.Join(stateDir, "worktrees", r.RunID)
	trip, err := workspace.InspectHeadTriplet(ctx, wtPath)
	if err != nil {
		return c.pauseReconciliationMismatch(ctx, r.RunID, "inspect HEAD triplet failed during recovery: "+err.Error())
	}

	switch {
	case trip.Tree == pc.TreeSHA && trip.Parent == pc.ExpectedParentSHA:
		// Matches Phase 2 commit (including root commits where both Parent and ExpectedParentSHA are "").
		rev, rerr := c.db.GetPlanRevision(ctx, r.RunID, r.CurrentRevision)
		if rerr != nil {
			return c.pauseReconciliationMismatch(ctx, r.RunID, "missing plan revision during recovery: "+rerr.Error())
		}
		var p plan.Plan
		if perr := jsonv2.Unmarshal([]byte(rev.PlanJSON), &p); perr != nil {
			return c.pauseReconciliationMismatch(ctx, r.RunID, "decode plan revision during recovery: "+perr.Error())
		}
		if pc.StepIndex >= len(p.Steps) {
			return c.pauseReconciliationMismatch(ctx, r.RunID, fmt.Sprintf("pending commit step_index %d out of range [0,%d)", pc.StepIndex, len(p.Steps)))
		}
		stepPK := fmt.Sprintf("%s:%d:%d", r.RunID, rev.RevisionID, pc.StepIndex)
		done := pc.StepIndex+1 >= len(p.Steps)
		if err := c.db.CompleteStepCommit(ctx, r.RunID, stepPK, trip.Head, pc.ExpectedParentSHA, pc.TreeSHA, pc.StepIndex+1, done); err != nil {
			return c.pauseReconciliationMismatch(ctx, r.RunID, "finalize 2PC commit during recovery: "+err.Error())
		}
		return nil

	case trip.Head == pc.ExpectedParentSHA:
		if err := c.db.ClearPendingCommit(ctx, r.RunID); err != nil {
			return fmt.Errorf("clear pending commit for %s: %w", r.RunID, err)
		}
		return nil

	default:
		msg := fmt.Sprintf("HEAD=%s tree=%s parent=%s did not match pending commit parent=%s tree=%s",
			trip.Head, trip.Tree, trip.Parent, pc.ExpectedParentSHA, pc.TreeSHA)
		return c.pauseReconciliationMismatch(ctx, r.RunID, msg)
	}
}

func (c *coordinator) pauseReconciliationMismatch(ctx context.Context, runID, detail string) error {
	reason := pauseReasonReconciliationMismatch
	summary := c.redactor.RedactString(detail)
	code := ExitPaused
	if err := c.db.UpdateRunStatus(ctx, runID, store.RunStatusPaused, &reason, &summary, &code); err != nil {
		return fmt.Errorf("persist %s for %s: %w", reason, runID, err)
	}
	return nil
}
