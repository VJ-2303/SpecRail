package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
)

// Attempt mirrors a row of the attempts table.
type Attempt struct {
	AttemptID       string
	RunID           string
	StepPK          string
	AssignmentHash  string
	CandidateHash   string
	AttemptNum      int
	ReasoningEffort string
	Outcome         string
	ErrorHash       *string
	DiffPath        *string
	ReportPath      *string
	TurnsUsed       int
	StartedAt       string
	FinishedAt      *string
}

const attemptColumns = `attempt_id, run_id, step_pk, assignment_hash, candidate_hash, attempt_num,
	reasoning_effort, outcome, error_hash, diff_path, report_path, turns_used, started_at, finished_at`

func scanAttempt(sc rowScanner) (*Attempt, error) {
	var a Attempt
	var errHash, diffPath, reportPath, finishedAt sql.NullString
	if err := sc.Scan(
		&a.AttemptID, &a.RunID, &a.StepPK, &a.AssignmentHash, &a.CandidateHash,
		&a.AttemptNum, &a.ReasoningEffort, &a.Outcome, &errHash, &diffPath,
		&reportPath, &a.TurnsUsed, &a.StartedAt, &finishedAt,
	); err != nil {
		return nil, err
	}
	a.ErrorHash = nullStringPtr(errHash)
	a.DiffPath = nullStringPtr(diffPath)
	a.ReportPath = nullStringPtr(reportPath)
	a.FinishedAt = nullStringPtr(finishedAt)
	return &a, nil
}

// RecordAttempt inserts a new attempt. Empty Outcome defaults to
// "interrupted" (an unfinished attempt); empty StartedAt defaults to the
// current UTC time in RFC3339Nano format.
func (s *Store) RecordAttempt(ctx context.Context, a Attempt) error {
	if a.Outcome == "" {
		a.Outcome = OutcomeInterrupted
	}
	if a.StartedAt == "" {
		a.StartedAt = nowUTC()
	}
	err := s.withImmediateTx(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO attempts (
			attempt_id, run_id, step_pk, assignment_hash, candidate_hash, attempt_num,
			reasoning_effort, outcome, error_hash, diff_path, report_path, turns_used,
			started_at, finished_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			a.AttemptID, a.RunID, a.StepPK, a.AssignmentHash, a.CandidateHash,
			a.AttemptNum, a.ReasoningEffort, a.Outcome, stringPtrNull(a.ErrorHash),
			stringPtrNull(a.DiffPath), stringPtrNull(a.ReportPath), a.TurnsUsed,
			a.StartedAt, stringPtrNull(a.FinishedAt),
		)
		return err
	})
	if err != nil {
		return fmt.Errorf("store: record attempt %q: %w", a.AttemptID, err)
	}
	return nil
}

// FinishAttempt sets an attempt's final outcome, artifact pointers, turns_used,
// and finished_at. When candidateHash is non-empty it also updates
// candidate_hash so dedup lookups (run_id, assignment_hash, candidate_hash)
// can hit. diffPath and reportPath MUST be pre-redacted paths as required by
// the caller's sink policy.
func (s *Store) FinishAttempt(ctx context.Context, attemptID, outcome, candidateHash string, errorHash, diffPath, reportPath *string, turnsUsed int) error {
	err := s.withImmediateTx(ctx, func(tx *sql.Tx) error {
		var res sql.Result
		var err error
		if candidateHash != "" {
			res, err = tx.ExecContext(ctx, `UPDATE attempts
				SET outcome = ?, candidate_hash = ?, error_hash = ?, diff_path = ?, report_path = ?,
				    turns_used = ?, finished_at = ?
				WHERE attempt_id = ?`,
				outcome, candidateHash, stringPtrNull(errorHash), stringPtrNull(diffPath),
				stringPtrNull(reportPath), turnsUsed, nowUTC(), attemptID,
			)
		} else {
			res, err = tx.ExecContext(ctx, `UPDATE attempts
				SET outcome = ?, error_hash = ?, diff_path = ?, report_path = ?,
				    turns_used = ?, finished_at = ?
				WHERE attempt_id = ?`,
				outcome, stringPtrNull(errorHash), stringPtrNull(diffPath),
				stringPtrNull(reportPath), turnsUsed, nowUTC(), attemptID,
			)
		}
		if err != nil {
			return fmt.Errorf("update: %w", err)
		}
		return checkRowsAffected(res, "finish attempt")
	})
	if err != nil {
		return fmt.Errorf("store: finish attempt %q: %w", attemptID, err)
	}
	return nil
}

// FindCachedAttempt returns the best cached attempt for the candidate identity
// (run_id, assignment_hash, candidate_hash). Only terminal verified outcomes
// ("passed" or "failed") are cacheable; "passed" is preferred over "failed",
// and the most recently inserted matching row breaks ties. It returns
// ErrNotFound when no cached outcome exists.
func (s *Store) FindCachedAttempt(ctx context.Context, runID, assignmentHash, candidateHash string) (*Attempt, error) {
	a, err := scanAttempt(s.reader.QueryRowContext(ctx,
		"SELECT "+attemptColumns+` FROM attempts
		 WHERE run_id = ? AND assignment_hash = ? AND candidate_hash = ?
		   AND outcome IN ('passed','failed')
		 ORDER BY CASE WHEN outcome = 'passed' THEN 0 ELSE 1 END, rowid DESC
		 LIMIT 1`,
		runID, assignmentHash, candidateHash,
	))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, fmt.Errorf("store: cached attempt run=%q assignment=%q candidate=%q: %w",
			runID, assignmentHash, candidateHash, ErrNotFound)
	}
	if err != nil {
		return nil, fmt.Errorf("store: find cached attempt: %w", err)
	}
	return a, nil
}

// ListAttemptsForStep returns attempts for stepPK ordered by started_at and
// insertion order.
func (s *Store) ListAttemptsForStep(ctx context.Context, stepPK string) ([]Attempt, error) {
	return s.listAttempts(ctx, "step", "SELECT "+attemptColumns+" FROM attempts WHERE step_pk = ? ORDER BY started_at ASC, rowid ASC", stepPK)
}

// ListAttemptsForRun returns attempts for runID ordered by started_at and
// insertion order.
func (s *Store) ListAttemptsForRun(ctx context.Context, runID string) ([]Attempt, error) {
	return s.listAttempts(ctx, "run", "SELECT "+attemptColumns+" FROM attempts WHERE run_id = ? ORDER BY started_at ASC, rowid ASC", runID)
}

func (s *Store) listAttempts(ctx context.Context, scope, query string, arg string) ([]Attempt, error) {
	rows, err := s.reader.QueryContext(ctx, query, arg)
	if err != nil {
		return nil, fmt.Errorf("store: list attempts for %s %q: %w", scope, arg, err)
	}
	defer func() {
		_ = rows.Close()
	}()
	var out []Attempt
	for rows.Next() {
		a, err := scanAttempt(rows)
		if err != nil {
			return nil, fmt.Errorf("store: list attempts scan: %w", err)
		}
		out = append(out, *a)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: list attempts rows: %w", err)
	}
	return out, nil
}
