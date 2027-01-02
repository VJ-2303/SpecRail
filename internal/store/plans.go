package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
)

type PlanRevision struct {
	RevisionID int64
	RunID      string
	RevNum     int
	// PlanJSON MUST be pre-redacted by the caller.
	PlanJSON  string
	CreatedAt string
}

const planRevisionColumns = `revision_id, run_id, rev_num, plan_json, created_at`

func scanPlanRevision(sc rowScanner) (*PlanRevision, error) {
	var p PlanRevision
	if err := sc.Scan(&p.RevisionID, &p.RunID, &p.RevNum, &p.PlanJSON, &p.CreatedAt); err != nil {
		return nil, err
	}
	return &p, nil
}

// InsertPlanRevision stores a redacted plan revision and returns its
// revision_id. redactedPlanJSON MUST already have secrets removed by the
// caller.
func (s *Store) InsertPlanRevision(ctx context.Context, runID string, revNum int, redactedPlanJSON string) (int64, error) {
	var id int64
	err := s.withImmediateTx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx,
			"INSERT INTO plan_revisions (run_id, rev_num, plan_json, created_at) VALUES (?, ?, ?, ?)",
			runID, revNum, redactedPlanJSON, nowUTC(),
		)
		if err != nil {
			return fmt.Errorf("insert: %w", err)
		}
		id, err = res.LastInsertId()
		if err != nil {
			return fmt.Errorf("last insert id: %w", err)
		}
		return nil
	})
	if err != nil {
		return 0, fmt.Errorf("store: insert plan revision run %q rev %d: %w", runID, revNum, err)
	}
	return id, nil
}

// CreateRunWithPlan inserts runs, the initial plan_revisions row, and step_states
// in a single immediate transaction so a crash can never leave a run without a
// revision or step rows.
func (s *Store) CreateRunWithPlan(ctx context.Context, run Run, revNum int, redactedPlanJSON string, buildSteps func(revID int64) ([]StepState, error)) (int64, error) {
	if run.CurrentRevision == 0 {
		run.CurrentRevision = revNum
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

	var revID int64
	err := s.withImmediateTx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `INSERT INTO runs (
			run_id, request_id, plan_digest, repo_root, branch_name, base_commit, current_commit,
			current_revision, active_step_index, status, pause_reason, pause_summary,
			pending_commit_json, included_paths_json, exit_code, created_at, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			run.RunID, run.RequestID, run.PlanDigest, run.RepoRoot, run.BranchName,
			run.BaseCommit, run.CurrentCommit, run.CurrentRevision, run.ActiveStepIndex,
			run.Status, stringPtrNull(run.PauseReason), stringPtrNull(run.PauseSummary),
			stringPtrNull(run.PendingCommitJSON), stringPtrNull(run.IncludedPathsJSON),
			intPtrNull(run.ExitCode), run.CreatedAt, run.UpdatedAt,
		); err != nil {
			return err
		}
		res, err := tx.ExecContext(ctx,
			"INSERT INTO plan_revisions (run_id, rev_num, plan_json, created_at) VALUES (?, ?, ?, ?)",
			run.RunID, revNum, redactedPlanJSON, now,
		)
		if err != nil {
			return fmt.Errorf("insert plan revision: %w", err)
		}
		revID, err = res.LastInsertId()
		if err != nil {
			return fmt.Errorf("plan revision last insert id: %w", err)
		}
		steps, err := buildSteps(revID)
		if err != nil {
			return err
		}
		return upsertStepStatesTx(ctx, tx, steps, now)
	})
	if err != nil {
		if isActiveRunConflict(err) {
			return 0, fmt.Errorf("%w: repo %q: %w", ErrActiveRunExists, run.RepoRoot, err)
		}
		return 0, fmt.Errorf("store: create run with plan %q: %w", run.RunID, err)
	}
	return revID, nil
}

// ApplyPlanRevision inserts a new plan revision, seeds its step_states, and
// advances runs.current_revision in a single immediate transaction.
func (s *Store) ApplyPlanRevision(ctx context.Context, runID string, revNum int, redactedPlanJSON string, activeStepIdx int, currentCommit string, buildSteps func(revID int64) ([]StepState, error)) (int64, error) {
	now := nowUTC()
	var revID int64
	err := s.withImmediateTx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx,
			"INSERT INTO plan_revisions (run_id, rev_num, plan_json, created_at) VALUES (?, ?, ?, ?)",
			runID, revNum, redactedPlanJSON, now,
		)
		if err != nil {
			return fmt.Errorf("insert plan revision: %w", err)
		}
		revID, err = res.LastInsertId()
		if err != nil {
			return fmt.Errorf("plan revision last insert id: %w", err)
		}
		steps, err := buildSteps(revID)
		if err != nil {
			return err
		}
		if err := upsertStepStatesTx(ctx, tx, steps, now); err != nil {
			return err
		}
		upd, err := tx.ExecContext(ctx,
			`UPDATE runs SET current_revision = ?, active_step_index = ?, current_commit = ?, updated_at = ?
			 WHERE run_id = ?`,
			revNum, activeStepIdx, currentCommit, now, runID,
		)
		if err != nil {
			return fmt.Errorf("update run revision: %w", err)
		}
		return checkRowsAffected(upd, "update run revision")
	})
	if err != nil {
		return 0, fmt.Errorf("store: apply plan revision run %q rev %d: %w", runID, revNum, err)
	}
	return revID, nil
}

func upsertStepStatesTx(ctx context.Context, tx *sql.Tx, steps []StepState, now string) error {
	for _, st := range steps {
		if st.UpdatedAt == "" {
			st.UpdatedAt = now
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO step_states (
			step_pk, run_id, revision_id, step_index, step_id, assignment_hash, status,
			failed_attempts, active_elapsed_s, budget_extension_s, accepted_commit,
			last_error_hash, protected_hashes_json, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(step_pk) DO UPDATE SET
			run_id = excluded.run_id,
			revision_id = excluded.revision_id,
			step_index = excluded.step_index,
			step_id = excluded.step_id,
			assignment_hash = excluded.assignment_hash,
			status = excluded.status,
			failed_attempts = excluded.failed_attempts,
			active_elapsed_s = excluded.active_elapsed_s,
			budget_extension_s = excluded.budget_extension_s,
			accepted_commit = excluded.accepted_commit,
			last_error_hash = excluded.last_error_hash,
			protected_hashes_json = excluded.protected_hashes_json,
			updated_at = excluded.updated_at`,
			st.StepPK, st.RunID, st.RevisionID, st.StepIndex, st.StepID,
			st.AssignmentHash, st.Status, st.FailedAttempts, st.ActiveElapsedS,
			st.BudgetExtensionS, stringPtrNull(st.AcceptedCommit),
			stringPtrNull(st.LastErrorHash), stringPtrNull(st.ProtectedHashesJSON),
			st.UpdatedAt,
		); err != nil {
			return fmt.Errorf("upsert step state %q: %w", st.StepPK, err)
		}
	}
	return nil
}

func (s *Store) GetLatestPlanRevision(ctx context.Context, runID string) (*PlanRevision, error) {
	rev, err := scanPlanRevision(s.reader.QueryRowContext(ctx,
		"SELECT "+planRevisionColumns+" FROM plan_revisions WHERE run_id = ? ORDER BY rev_num DESC LIMIT 1",
		runID,
	))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, fmt.Errorf("store: latest plan revision for run %q: %w", runID, ErrNotFound)
	}
	if err != nil {
		return nil, fmt.Errorf("store: get latest plan revision for run %q: %w", runID, err)
	}
	return rev, nil
}

func (s *Store) GetPlanRevision(ctx context.Context, runID string, revNum int) (*PlanRevision, error) {
	rev, err := scanPlanRevision(s.reader.QueryRowContext(ctx,
		"SELECT "+planRevisionColumns+" FROM plan_revisions WHERE run_id = ? AND rev_num = ?",
		runID, revNum,
	))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, fmt.Errorf("store: plan revision %d for run %q: %w", revNum, runID, ErrNotFound)
	}
	if err != nil {
		return nil, fmt.Errorf("store: get plan revision %d for run %q: %w", revNum, runID, err)
	}
	return rev, nil
}
