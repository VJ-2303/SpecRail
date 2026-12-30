CREATE TABLE IF NOT EXISTS runs (
  run_id               TEXT PRIMARY KEY,
  request_id           TEXT NOT NULL UNIQUE,
  plan_digest          TEXT NOT NULL,
  repo_root            TEXT NOT NULL,
  branch_name          TEXT NOT NULL,
  base_commit          TEXT NOT NULL,
  current_commit       TEXT NOT NULL,
  current_revision     INTEGER NOT NULL DEFAULT 1,
  active_step_index    INTEGER NOT NULL DEFAULT 0,
  status               TEXT NOT NULL CHECK (status IN ('preparing','running','paused','succeeded','stopped')),
  pause_reason         TEXT,
  pause_summary        TEXT,
  pending_commit_json  TEXT,
  included_paths_json  TEXT,           -- JSON object (map[string]bool) of exact .worktreeinclude paths excluded from staging/snapshots
  exit_code            INTEGER,
  created_at           TEXT NOT NULL,
  updated_at           TEXT NOT NULL
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_runs_one_active_per_repo
  ON runs (repo_root)
  WHERE status IN ('preparing','running','paused');

CREATE TABLE IF NOT EXISTS plan_revisions (
  revision_id          INTEGER PRIMARY KEY AUTOINCREMENT,
  run_id               TEXT NOT NULL REFERENCES runs(run_id) ON DELETE CASCADE,
  rev_num              INTEGER NOT NULL,
  plan_json            TEXT NOT NULL,
  created_at           TEXT NOT NULL,
  UNIQUE (run_id, rev_num)
);

CREATE TABLE IF NOT EXISTS step_states (
  step_pk              TEXT PRIMARY KEY,
  run_id               TEXT NOT NULL REFERENCES runs(run_id) ON DELETE CASCADE,
  revision_id          INTEGER NOT NULL REFERENCES plan_revisions(revision_id) ON DELETE CASCADE,
  step_index           INTEGER NOT NULL,
  step_id              TEXT NOT NULL,
  assignment_hash      TEXT NOT NULL,
  status               TEXT NOT NULL CHECK (status IN ('pending','active','completed')),
  failed_attempts      INTEGER NOT NULL DEFAULT 0,
  active_elapsed_s     REAL NOT NULL DEFAULT 0,
  budget_extension_s   REAL NOT NULL DEFAULT 0,
  accepted_commit      TEXT,
  last_error_hash      TEXT,
  protected_hashes_json TEXT,
  updated_at           TEXT NOT NULL,
  UNIQUE (run_id, revision_id, step_index)
);

CREATE TABLE IF NOT EXISTS attempts (
  attempt_id           TEXT PRIMARY KEY,
  run_id               TEXT NOT NULL REFERENCES runs(run_id) ON DELETE CASCADE,
  step_pk              TEXT NOT NULL REFERENCES step_states(step_pk) ON DELETE CASCADE,
  assignment_hash      TEXT NOT NULL,
  candidate_hash       TEXT NOT NULL,
  attempt_num          INTEGER NOT NULL,
  reasoning_effort     TEXT NOT NULL CHECK (reasoning_effort IN ('off','low','high','xhigh')),
  outcome              TEXT NOT NULL CHECK (outcome IN ('passed','failed','no_change','flaky','infra_error','blocked','reset','interrupted')),
  error_hash           TEXT,
  diff_path            TEXT,
  report_path          TEXT,
  turns_used           INTEGER NOT NULL DEFAULT 0,
  started_at           TEXT NOT NULL,
  finished_at          TEXT
);

CREATE INDEX IF NOT EXISTS idx_attempts_dedup ON attempts (run_id, assignment_hash, candidate_hash);

CREATE TABLE IF NOT EXISTS usage_events (
  event_id             INTEGER PRIMARY KEY AUTOINCREMENT,
  run_id               TEXT NOT NULL REFERENCES runs(run_id) ON DELETE CASCADE,
  attempt_id           TEXT NOT NULL REFERENCES attempts(attempt_id) ON DELETE CASCADE,
  turn_num             INTEGER NOT NULL,
  prompt_tokens        INTEGER NOT NULL,
  cached_tokens        INTEGER NOT NULL DEFAULT 0,
  completion_tokens    INTEGER NOT NULL,
  reasoning_tokens     INTEGER NOT NULL DEFAULT 0,
  usage_source         TEXT NOT NULL CHECK (usage_source IN ('server','estimated')),
  latency_ms           INTEGER NOT NULL,
  created_at           TEXT NOT NULL
);
