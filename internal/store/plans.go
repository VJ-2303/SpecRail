package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
)

// PlanRevision mirrors a row of the plan_revisions table.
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

// GetLatestPlanRevision returns the highest rev_num revision for runID or
// ErrNotFound.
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

// GetPlanRevision returns the revision with revNum for runID or ErrNotFound.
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
