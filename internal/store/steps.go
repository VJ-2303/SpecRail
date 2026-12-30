package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
)

// StepState mirrors a row of the step_states table.
type StepState struct {
	StepPK              string
	RunID               string
	RevisionID          int64
	StepIndex           int
	StepID              string
	AssignmentHash      string
	Status              string
	FailedAttempts      int
	ActiveElapsedS      float64
	BudgetExtensionS    float64
	AcceptedCommit      *string
	LastErrorHash       *string
	ProtectedHashesJSON *string
	UpdatedAt           string
}

const stepStateColumns = `step_pk, run_id, revision_id, step_index, step_id, assignment_hash, status,
	failed_attempts, active_elapsed_s, budget_extension_s, accepted_commit, last_error_hash,
	protected_hashes_json, updated_at`

func scanStepState(sc rowScanner) (*StepState, error) {
	var st StepState
	var accepted, lastErr, protected sql.NullString
	if err := sc.Scan(
		&st.StepPK, &st.RunID, &st.RevisionID, &st.StepIndex, &st.StepID,
		&st.AssignmentHash, &st.Status, &st.FailedAttempts, &st.ActiveElapsedS,
		&st.BudgetExtensionS, &accepted, &lastErr, &protected, &st.UpdatedAt,
	); err != nil {
		return nil, err
	}
	st.AcceptedCommit = nullStringPtr(accepted)
	st.LastErrorHash = nullStringPtr(lastErr)
	st.ProtectedHashesJSON = nullStringPtr(protected)
	return &st, nil
}

// UpsertStepState inserts or fully updates a step_states row. Empty UpdatedAt
// defaults to the current UTC time in RFC3339Nano format.
func (s *Store) UpsertStepState(ctx context.Context, st StepState) error {
	if st.UpdatedAt == "" {
		st.UpdatedAt = nowUTC()
	}
	err := s.withImmediateTx(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO step_states (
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
		)
		return err
	})
	if err != nil {
		return fmt.Errorf("store: upsert step state %q: %w", st.StepPK, err)
	}
	return nil
}

// GetStepState returns the step state with stepPK or ErrNotFound.
func (s *Store) GetStepState(ctx context.Context, stepPK string) (*StepState, error) {
	st, err := scanStepState(s.reader.QueryRowContext(ctx,
		"SELECT "+stepStateColumns+" FROM step_states WHERE step_pk = ?", stepPK,
	))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, fmt.Errorf("store: step state %q: %w", stepPK, ErrNotFound)
	}
	if err != nil {
		return nil, fmt.Errorf("store: get step state %q: %w", stepPK, err)
	}
	return st, nil
}

// ListStepStatesForRevision returns the step states for a run revision ordered
// by step_index ascending.
func (s *Store) ListStepStatesForRevision(ctx context.Context, runID string, revisionID int64) ([]StepState, error) {
	rows, err := s.reader.QueryContext(ctx,
		"SELECT "+stepStateColumns+" FROM step_states WHERE run_id = ? AND revision_id = ? ORDER BY step_index ASC",
		runID, revisionID,
	)
	if err != nil {
		return nil, fmt.Errorf("store: list step states for revision %d: %w", revisionID, err)
	}
	defer func() {
		_ = rows.Close()
	}()
	var out []StepState
	for rows.Next() {
		st, err := scanStepState(rows)
		if err != nil {
			return nil, fmt.Errorf("store: list step states scan: %w", err)
		}
		out = append(out, *st)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: list step states rows: %w", err)
	}
	return out, nil
}

// IncrementStepAttemptFailure atomically increments failed_attempts, adds
// elapsedDeltaS to active_elapsed_s, and updates last_error_hash.
func (s *Store) IncrementStepAttemptFailure(ctx context.Context, stepPK, lastErrorHash string, elapsedDeltaS float64) error {
	return s.updateStep(ctx, "increment step attempt failure", stepPK,
		`UPDATE step_states
		 SET failed_attempts = failed_attempts + 1,
		     active_elapsed_s = active_elapsed_s + ?,
		     last_error_hash = ?,
		     updated_at = ?
		 WHERE step_pk = ?`,
		elapsedDeltaS, lastErrorHash, nowUTC(), stepPK,
	)
}

// AddStepElapsed adds elapsedDeltaS to active_elapsed_s.
func (s *Store) AddStepElapsed(ctx context.Context, stepPK string, elapsedDeltaS float64) error {
	return s.updateStep(ctx, "add step elapsed", stepPK,
		`UPDATE step_states
		 SET active_elapsed_s = active_elapsed_s + ?, updated_at = ?
		 WHERE step_pk = ?`,
		elapsedDeltaS, nowUTC(), stepPK,
	)
}

// ExtendStepBudget adds extendS to budget_extension_s.
func (s *Store) ExtendStepBudget(ctx context.Context, stepPK string, extendS float64) error {
	return s.updateStep(ctx, "extend step budget", stepPK,
		`UPDATE step_states
		 SET budget_extension_s = budget_extension_s + ?, updated_at = ?
		 WHERE step_pk = ?`,
		extendS, nowUTC(), stepPK,
	)
}

// SetStepProtectedHashes stores protected_hashes_json for the step.
func (s *Store) SetStepProtectedHashes(ctx context.Context, stepPK, hashesJSON string) error {
	return s.updateStep(ctx, "set step protected hashes", stepPK,
		`UPDATE step_states
		 SET protected_hashes_json = ?, updated_at = ?
		 WHERE step_pk = ?`,
		hashesJSON, nowUTC(), stepPK,
	)
}

// SetStepStatus updates the step's status (pending, active, or completed).
func (s *Store) SetStepStatus(ctx context.Context, stepPK, status string) error {
	return s.updateStep(ctx, "set step status", stepPK,
		`UPDATE step_states
		 SET status = ?, updated_at = ?
		 WHERE step_pk = ?`,
		status, nowUTC(), stepPK,
	)
}

func (s *Store) updateStep(ctx context.Context, op, stepPK, query string, args ...any) error {
	err := s.withImmediateTx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, query, args...)
		if err != nil {
			return fmt.Errorf("update: %w", err)
		}
		return checkRowsAffected(res, op)
	})
	if err != nil {
		return fmt.Errorf("store: %s %q: %w", op, stepPK, err)
	}
	return nil
}
