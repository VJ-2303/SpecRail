package store

import (
	"context"
	"database/sql"
	"fmt"
)

// UsageEvent mirrors a row of the usage_events table.
type UsageEvent struct {
	EventID          int64
	RunID            string
	AttemptID        string
	TurnNum          int
	PromptTokens     int64
	CachedTokens     int64
	CompletionTokens int64
	ReasoningTokens  int64
	UsageSource      string
	LatencyMS        int64
	CreatedAt        string
}

// UsageTotals aggregates usage_events for a run.
type UsageTotals struct {
	PromptTokens     int64
	CachedTokens     int64
	CompletionTokens int64
	ReasoningTokens  int64
	LatencyMS        int64
	EventCount       int64
}

// TotalTokens returns prompt_tokens + completion_tokens.
func (u UsageTotals) TotalTokens() int64 {
	return u.PromptTokens + u.CompletionTokens
}

// RecordUsageEvent inserts a usage event and returns its auto-generated
// event_id. Empty CreatedAt defaults to the current UTC time in RFC3339Nano
// format.
func (s *Store) RecordUsageEvent(ctx context.Context, ev UsageEvent) (int64, error) {
	if ev.CreatedAt == "" {
		ev.CreatedAt = nowUTC()
	}
	var id int64
	err := s.withImmediateTx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `INSERT INTO usage_events (
			run_id, attempt_id, turn_num, prompt_tokens, cached_tokens,
			completion_tokens, reasoning_tokens, usage_source, latency_ms, created_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			ev.RunID, ev.AttemptID, ev.TurnNum, ev.PromptTokens, ev.CachedTokens,
			ev.CompletionTokens, ev.ReasoningTokens, ev.UsageSource, ev.LatencyMS,
			ev.CreatedAt,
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
		return 0, fmt.Errorf("store: record usage event for run %q: %w", ev.RunID, err)
	}
	return id, nil
}

// SumUsageForRun returns summed token and latency usage for runID. It returns
// zero totals (not ErrNotFound) when the run has no usage events.
func (s *Store) SumUsageForRun(ctx context.Context, runID string) (UsageTotals, error) {
	var t UsageTotals
	err := s.reader.QueryRowContext(ctx, `SELECT
		COALESCE(SUM(prompt_tokens), 0),
		COALESCE(SUM(cached_tokens), 0),
		COALESCE(SUM(completion_tokens), 0),
		COALESCE(SUM(reasoning_tokens), 0),
		COALESCE(SUM(latency_ms), 0),
		COUNT(*)
		FROM usage_events WHERE run_id = ?`, runID).Scan(
		&t.PromptTokens, &t.CachedTokens, &t.CompletionTokens,
		&t.ReasoningTokens, &t.LatencyMS, &t.EventCount,
	)
	if err != nil {
		return UsageTotals{}, fmt.Errorf("store: sum usage for run %q: %w", runID, err)
	}
	return t, nil
}
