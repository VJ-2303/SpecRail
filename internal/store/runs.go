package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

// Run mirrors a row of the runs table.
type Run struct {
	RunID           string
	RequestID       string
	PlanDigest      string
	RepoRoot        string
	BranchName      string
	BaseCommit      string
	CurrentCommit   string
	CurrentRevision int
	ActiveStepIndex int
	Status          string
	PauseReason     *string
	// PauseSummary MUST be pre-redacted by the caller (docs/plan.md Section 8).
	PauseSummary      *string
	PendingCommitJSON *string
	// IncludedPathsJSON is the JSON-encoded array of .worktreeinclude
	// allowlisted paths prepared for this run; callers own redaction.
	IncludedPathsJSON *string
	ExitCode          *int
	CreatedAt         string
	UpdatedAt         string
}

// PendingCommit is the 2PC intent record stored in runs.pending_commit_json.
// ChangedPaths MUST be pre-redacted (paths only, but callers own redaction of
// any persisted value).
type PendingCommit struct {
	ExpectedParentSHA string   `json:"expected_parent_sha"`
	TreeSHA           string   `json:"tree_sha"`
	StepID            string   `json:"step_id"`
	StepIndex         int      `json:"step_index"`
	CandidateHash     string   `json:"candidate_hash"`
	ChangedPaths      []string `json:"changed_paths"`
}

const runColumns = `run_id, request_id, plan_digest, repo_root, branch_name, base_commit, current_commit,
	current_revision, active_step_index, status, pause_reason, pause_summary, pending_commit_json,
	included_paths_json, exit_code, created_at, updated_at`

type rowScanner interface {
	Scan(dest ...any) error
}

func scanRun(sc rowScanner) (*Run, error) {
	var r Run
	var pauseReason, pauseSummary, pendingCommit, includedPaths sql.NullString
	var exitCode sql.NullInt64
	if err := sc.Scan(
		&r.RunID, &r.RequestID, &r.PlanDigest, &r.RepoRoot, &r.BranchName,
		&r.BaseCommit, &r.CurrentCommit, &r.CurrentRevision, &r.ActiveStepIndex,
		&r.Status, &pauseReason, &pauseSummary, &pendingCommit, &includedPaths, &exitCode,
		&r.CreatedAt, &r.UpdatedAt,
	); err != nil {
		return nil, err
	}
	r.PauseReason = nullStringPtr(pauseReason)
	r.PauseSummary = nullStringPtr(pauseSummary)
	r.PendingCommitJSON = nullStringPtr(pendingCommit)
	r.IncludedPathsJSON = nullStringPtr(includedPaths)
	r.ExitCode = nullIntPtr(exitCode)
	return &r, nil
}

// CreateRun inserts a new run. Empty Status defaults to "preparing", zero
// CurrentRevision defaults to 1, and empty timestamps default to the current
// UTC time in RFC3339Nano format. If another active (preparing, running, or
// paused) run already exists for the same repo_root, CreateRun returns an
// error wrapping ErrActiveRunExists.
func (s *Store) CreateRun(ctx context.Context, run Run) error {
	if run.CurrentRevision == 0 {
		run.CurrentRevision = 1
	}
	if run.Status == "" {
		run.Status = RunStatusPreparing
	}
	now := nowUTC()
	if run.CreatedAt == "" {
		run.CreatedAt = now
	}
	if run.UpdatedAt == "" {
		run.UpdatedAt = run.CreatedAt
	}
	err := s.withImmediateTx(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO runs (
			run_id, request_id, plan_digest, repo_root, branch_name, base_commit, current_commit,
			current_revision, active_step_index, status, pause_reason, pause_summary,
			pending_commit_json, included_paths_json, exit_code, created_at, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			run.RunID, run.RequestID, run.PlanDigest, run.RepoRoot, run.BranchName,
			run.BaseCommit, run.CurrentCommit, run.CurrentRevision, run.ActiveStepIndex,
			run.Status, stringPtrNull(run.PauseReason), stringPtrNull(run.PauseSummary),
			stringPtrNull(run.PendingCommitJSON), stringPtrNull(run.IncludedPathsJSON),
			intPtrNull(run.ExitCode), run.CreatedAt, run.UpdatedAt,
		)
		return err
	})
	if err != nil {
		if isActiveRunConflict(err) {
			return fmt.Errorf("%w: repo %q: %w", ErrActiveRunExists, run.RepoRoot, err)
		}
		return fmt.Errorf("store: create run %q: %w", run.RunID, err)
	}
	return nil
}

func isActiveRunConflict(err error) bool {
	if err == nil {
		return false
	}
	msg := err.Error()
	return strings.Contains(msg, "runs.repo_root") || strings.Contains(msg, "idx_runs_one_active_per_repo")
}

// GetRun returns the run with runID or ErrNotFound.
func (s *Store) GetRun(ctx context.Context, runID string) (*Run, error) {
	run, err := scanRun(s.reader.QueryRowContext(ctx, "SELECT "+runColumns+" FROM runs WHERE run_id = ?", runID))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, fmt.Errorf("store: run %q: %w", runID, ErrNotFound)
	}
	if err != nil {
		return nil, fmt.Errorf("store: get run %q: %w", runID, err)
	}
	return run, nil
}

// GetRunByRequestID returns the run with requestID or ErrNotFound.
func (s *Store) GetRunByRequestID(ctx context.Context, requestID string) (*Run, error) {
	run, err := scanRun(s.reader.QueryRowContext(ctx, "SELECT "+runColumns+" FROM runs WHERE request_id = ?", requestID))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, fmt.Errorf("store: run for request %q: %w", requestID, ErrNotFound)
	}
	if err != nil {
		return nil, fmt.Errorf("store: get run by request_id %q: %w", requestID, err)
	}
	return run, nil
}

// GetActiveRunForRepo returns the active (preparing, running, or paused) run
// for repoRoot or ErrNotFound.
func (s *Store) GetActiveRunForRepo(ctx context.Context, repoRoot string) (*Run, error) {
	run, err := scanRun(s.reader.QueryRowContext(ctx,
		"SELECT "+runColumns+" FROM runs WHERE repo_root = ? AND status IN ('preparing','running','paused')",
		repoRoot,
	))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, fmt.Errorf("store: active run for repo %q: %w", repoRoot, ErrNotFound)
	}
	if err != nil {
		return nil, fmt.Errorf("store: get active run for repo %q: %w", repoRoot, err)
	}
	return run, nil
}

// ListRuns returns runs ordered newest-created first. A limit <= 0 returns all
// runs.
func (s *Store) ListRuns(ctx context.Context, limit int) ([]Run, error) {
	query := "SELECT " + runColumns + " FROM runs ORDER BY created_at DESC, run_id ASC"
	var args []any
	if limit > 0 {
		query += " LIMIT ?"
		args = append(args, limit)
	}
	rows, err := s.reader.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("store: list runs: %w", err)
	}
	defer func() {
		_ = rows.Close()
	}()
	var out []Run
	for rows.Next() {
		run, err := scanRun(rows)
		if err != nil {
			return nil, fmt.Errorf("store: list runs scan: %w", err)
		}
		out = append(out, *run)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: list runs rows: %w", err)
	}
	return out, nil
}

// UpdateRunStatus updates a run's status, pause fields, and exit code.
// pauseSummary MUST already be redacted by the caller.
func (s *Store) UpdateRunStatus(ctx context.Context, runID, status string, pauseReason, pauseSummary *string, exitCode *int) error {
	err := s.withImmediateTx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `UPDATE runs
			SET status = ?, pause_reason = ?, pause_summary = ?, exit_code = ?, updated_at = ?
			WHERE run_id = ?`,
			status, stringPtrNull(pauseReason), stringPtrNull(pauseSummary),
			intPtrNull(exitCode), nowUTC(), runID,
		)
		if err != nil {
			return fmt.Errorf("update: %w", err)
		}
		return checkRowsAffected(res, "update run status")
	})
	if err != nil {
		return fmt.Errorf("store: update run status %q: %w", runID, err)
	}
	return nil
}

// UpdateRunRevisionAndStep updates the run's current revision, active step
// index, and current commit.
func (s *Store) UpdateRunRevisionAndStep(ctx context.Context, runID string, revNum, activeStepIdx int, currentCommit string) error {
	err := s.withImmediateTx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `UPDATE runs
			SET current_revision = ?, active_step_index = ?, current_commit = ?, updated_at = ?
			WHERE run_id = ?`,
			revNum, activeStepIdx, currentCommit, nowUTC(), runID,
		)
		if err != nil {
			return fmt.Errorf("update: %w", err)
		}
		return checkRowsAffected(res, "update run revision")
	})
	if err != nil {
		return fmt.Errorf("store: update run revision %q: %w", runID, err)
	}
	return nil
}

// SetRunIncludedPaths stores included_paths_json for the run.
func (s *Store) SetRunIncludedPaths(ctx context.Context, runID, jsonStr string) error {
	err := s.withImmediateTx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx,
			"UPDATE runs SET included_paths_json = ?, updated_at = ? WHERE run_id = ?",
			jsonStr, nowUTC(), runID,
		)
		if err != nil {
			return fmt.Errorf("update: %w", err)
		}
		return checkRowsAffected(res, "set run included paths")
	})
	if err != nil {
		return fmt.Errorf("store: set run included paths %q: %w", runID, err)
	}
	return nil
}

// SetPendingCommit records the 2PC intent record in pending_commit_json.
func (s *Store) SetPendingCommit(ctx context.Context, runID string, pc PendingCommit) error {
	raw, err := json.Marshal(pc)
	if err != nil {
		return fmt.Errorf("store: marshal pending commit for run %q: %w", runID, err)
	}
	err = s.withImmediateTx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx,
			"UPDATE runs SET pending_commit_json = ?, updated_at = ? WHERE run_id = ?",
			string(raw), nowUTC(), runID,
		)
		if err != nil {
			return fmt.Errorf("update: %w", err)
		}
		return checkRowsAffected(res, "set pending commit")
	})
	if err != nil {
		return fmt.Errorf("store: set pending commit for run %q: %w", runID, err)
	}
	return nil
}

// ClearPendingCommit clears pending_commit_json for runID.
func (s *Store) ClearPendingCommit(ctx context.Context, runID string) error {
	err := s.withImmediateTx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx,
			"UPDATE runs SET pending_commit_json = NULL, updated_at = ? WHERE run_id = ?",
			nowUTC(), runID,
		)
		if err != nil {
			return fmt.Errorf("update: %w", err)
		}
		return checkRowsAffected(res, "clear pending commit")
	})
	if err != nil {
		return fmt.Errorf("store: clear pending commit for run %q: %w", runID, err)
	}
	return nil
}

// CompleteStepCommit atomically finalizes Phase 2 of the 2PC commit. It
// verifies pending_commit_json matches (expectedParentSHA, treeSHA), marks
// stepPK completed with acceptedCommit, advances active_step_index to
// nextStepIndex, updates current_commit, clears pending_commit_json, and, when
// runSucceeded is true, marks the run succeeded with exit_code 0. Any mismatch
// returns ErrPendingCommitMismatch and leaves all rows unchanged.
func (s *Store) CompleteStepCommit(ctx context.Context, runID, stepPK, acceptedCommit, expectedParentSHA, treeSHA string, nextStepIndex int, runSucceeded bool) error {
	err := s.withImmediateTx(ctx, func(tx *sql.Tx) error {
		var pending sql.NullString
		if err := tx.QueryRowContext(ctx, "SELECT pending_commit_json FROM runs WHERE run_id = ?", runID).Scan(&pending); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return fmt.Errorf("run %q: %w", runID, ErrNotFound)
			}
			return fmt.Errorf("read pending commit: %w", err)
		}
		if !pending.Valid || pending.String == "" {
			return fmt.Errorf("run %q has no pending commit: %w", runID, ErrPendingCommitMismatch)
		}
		var pc PendingCommit
		if err := json.Unmarshal([]byte(pending.String), &pc); err != nil {
			return fmt.Errorf("parse pending_commit_json: %w", err)
		}
		if pc.ExpectedParentSHA != expectedParentSHA || pc.TreeSHA != treeSHA {
			return fmt.Errorf("%w: pending parent=%q tree=%q, expected parent=%q tree=%q",
				ErrPendingCommitMismatch, pc.ExpectedParentSHA, pc.TreeSHA, expectedParentSHA, treeSHA)
		}

		var targetStepID string
		var targetStepIndex int
		if err := tx.QueryRowContext(ctx,
			"SELECT step_id, step_index FROM step_states WHERE step_pk = ? AND run_id = ?",
			stepPK, runID,
		).Scan(&targetStepID, &targetStepIndex); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return fmt.Errorf("step %q for run %q: %w", stepPK, runID, ErrNotFound)
			}
			return fmt.Errorf("read step state: %w", err)
		}
		if pc.StepID != targetStepID || pc.StepIndex != targetStepIndex {
			return fmt.Errorf("%w: pending step id=%q index=%d, target step id=%q index=%d",
				ErrPendingCommitMismatch, pc.StepID, pc.StepIndex, targetStepID, targetStepIndex)
		}

		now := nowUTC()
		res, err := tx.ExecContext(ctx,
			`UPDATE step_states SET status = ?, accepted_commit = ?, updated_at = ?
			 WHERE step_pk = ? AND run_id = ?`,
			StepStatusCompleted, acceptedCommit, now, stepPK, runID,
		)
		if err != nil {
			return fmt.Errorf("complete step state: %w", err)
		}
		if err := checkRowsAffected(res, "complete step state"); err != nil {
			return err
		}

		if runSucceeded {
			res, err = tx.ExecContext(ctx, `UPDATE runs
				SET active_step_index = ?, current_commit = ?, pending_commit_json = NULL,
				    status = ?, exit_code = 0, updated_at = ?
				WHERE run_id = ?`,
				nextStepIndex, acceptedCommit, RunStatusSucceeded, now, runID,
			)
		} else {
			res, err = tx.ExecContext(ctx, `UPDATE runs
				SET active_step_index = ?, current_commit = ?, pending_commit_json = NULL, updated_at = ?
				WHERE run_id = ?`,
				nextStepIndex, acceptedCommit, now, runID,
			)
		}
		if err != nil {
			return fmt.Errorf("update run commit state: %w", err)
		}
		return checkRowsAffected(res, "update run commit state")
	})
	if err != nil {
		return fmt.Errorf("store: complete step commit for run %q: %w", runID, err)
	}
	return nil
}

// ListRunsWithPendingCommitOrActive returns runs for repoRoot that either have
// an un-reconciled pending_commit_json or are in an active state (preparing,
// running, paused). It supports startup reconciliation without touching other
// repositories.
func (s *Store) ListRunsWithPendingCommitOrActive(ctx context.Context, repoRoot string) ([]Run, error) {
	rows, err := s.reader.QueryContext(ctx,
		"SELECT "+runColumns+` FROM runs
		 WHERE repo_root = ? AND (pending_commit_json IS NOT NULL OR status IN ('preparing','running','paused'))
		 ORDER BY created_at ASC, run_id ASC`,
		repoRoot,
	)
	if err != nil {
		return nil, fmt.Errorf("store: list reconcile runs: %w", err)
	}
	defer func() {
		_ = rows.Close()
	}()
	var out []Run
	for rows.Next() {
		run, err := scanRun(rows)
		if err != nil {
			return nil, fmt.Errorf("store: list reconcile runs scan: %w", err)
		}
		out = append(out, *run)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: list reconcile runs rows: %w", err)
	}
	return out, nil
}

// MarkInterruptedRunsPaused transitions preparing or running runs for repoRoot
// to paused with pause_reason='interrupted' and exit_code=130.
// pending_commit_json is preserved for reconciliation. Other runs and other
// repositories are untouched. It returns the number of runs transitioned.
func (s *Store) MarkInterruptedRunsPaused(ctx context.Context, repoRoot string) (int64, error) {
	var affected int64
	err := s.withImmediateTx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `UPDATE runs
			SET status = ?, pause_reason = ?, pause_summary = NULL, exit_code = 130, updated_at = ?
			WHERE repo_root = ? AND status IN ('preparing','running')`,
			RunStatusPaused, PauseReasonInterrupted, nowUTC(), repoRoot,
		)
		if err != nil {
			return fmt.Errorf("update: %w", err)
		}
		n, err := res.RowsAffected()
		if err != nil {
			return fmt.Errorf("rows affected: %w", err)
		}
		affected = n
		return nil
	})
	if err != nil {
		return 0, fmt.Errorf("store: mark interrupted runs paused: %w", err)
	}
	return affected, nil
}
