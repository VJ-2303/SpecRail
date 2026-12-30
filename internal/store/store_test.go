package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"math"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
)

func openTestStore(t *testing.T) *Store {
	t.Helper()
	path := filepath.Join(t.TempDir(), "state.db")
	s, err := Open(path)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() {
		if err := s.Close(); err != nil {
			t.Errorf("Close: %v", err)
		}
	})
	return s
}

func testRun(id, reqID, repo string) Run {
	return Run{
		RunID:         id,
		RequestID:     reqID,
		PlanDigest:    "digest-" + id,
		RepoRoot:      repo,
		BranchName:    "rail/" + id,
		BaseCommit:    strings.Repeat("a", 40),
		CurrentCommit: strings.Repeat("a", 40),
		Status:        RunStatusRunning,
	}
}

func seedRun(t *testing.T, s *Store, id, repo string) {
	t.Helper()
	if err := s.CreateRun(context.Background(), testRun(id, "req-"+id, repo)); err != nil {
		t.Fatalf("CreateRun(%s): %v", id, err)
	}
}

func seedRunRevisionStep(t *testing.T, s *Store, id, repo string) (int64, string) {
	t.Helper()
	ctx := context.Background()
	seedRun(t, s, id, repo)
	revID, err := s.InsertPlanRevision(ctx, id, 1, `{"schema_version":1}`)
	if err != nil {
		t.Fatalf("InsertPlanRevision: %v", err)
	}
	stepPK := "step-" + id
	if err := s.UpsertStepState(ctx, StepState{
		StepPK:         stepPK,
		RunID:          id,
		RevisionID:     revID,
		StepIndex:      0,
		StepID:         "step-1",
		AssignmentHash: "assign-" + id,
		Status:         StepStatusActive,
	}); err != nil {
		t.Fatalf("UpsertStepState: %v", err)
	}
	return revID, stepPK
}

func TestSQLiteVersionFloorParsing(t *testing.T) {
	cases := []struct {
		version string
		ok      bool
	}{
		{"3.51.3", true},
		{"3.51.4", true},
		{"3.52.0", true},
		{"3.100.0", true},
		{"4.0.0", true},
		{"3.51.2", false},
		{"3.50.99", false},
		{"3.9.9", false},
		{"2.99.99", false},
		{"bad", false},
		{"3.51", false},
		{"3.x.3", false},
	}
	for _, tc := range cases {
		err := checkSQLiteVersion(tc.version)
		if tc.ok && err != nil {
			t.Errorf("checkSQLiteVersion(%q) = %v, want nil", tc.version, err)
		}
		if !tc.ok && err == nil {
			t.Errorf("checkSQLiteVersion(%q) = nil, want error", tc.version)
		}
		if !tc.ok && tc.version != "bad" && tc.version != "3.51" && tc.version != "3.x.3" && !errors.Is(err, ErrSQLiteTooOld) {
			t.Errorf("checkSQLiteVersion(%q) error = %v, want ErrSQLiteTooOld", tc.version, err)
		}
	}
}

func TestOpenPragmasMigrationAndReopen(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "nested", "deep", "state.db")
	s, err := Open(dbPath)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	info, err := os.Stat(filepath.Dir(dbPath))
	if err != nil {
		t.Fatalf("stat db dir: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o700 {
		t.Errorf("db dir perm = %o, want 0700", perm)
	}

	version := s.SQLiteVersion()
	if version == "" {
		t.Fatal("SQLiteVersion() is empty")
	}
	t.Logf("modernc.org/sqlite v1.64.0 reports SQLite %s", version)
	var direct string
	if err := s.writer.QueryRow("SELECT sqlite_version()").Scan(&direct); err != nil {
		t.Fatalf("query sqlite_version: %v", err)
	}
	if direct != version {
		t.Errorf("SQLiteVersion() = %q, direct = %q", version, direct)
	}
	if err := checkSQLiteVersion(version); err != nil {
		t.Errorf("running SQLite %s fails floor check: %v", version, err)
	}

	for name, db := range map[string]*sql.DB{"writer": s.writer, "reader": s.reader} {
		var journal string
		if err := db.QueryRow("PRAGMA journal_mode").Scan(&journal); err != nil {
			t.Fatalf("%s journal_mode: %v", name, err)
		}
		if !strings.EqualFold(journal, "wal") {
			t.Errorf("%s journal_mode = %q, want wal", name, journal)
		}
		for pragma, want := range map[string]int{
			"foreign_keys": 1,
			"synchronous":  1,
			"busy_timeout": 5000,
			"temp_store":   2,
		} {
			var got int
			if err := db.QueryRow("PRAGMA " + pragma).Scan(&got); err != nil {
				t.Fatalf("%s pragma %s: %v", name, pragma, err)
			}
			if got != want {
				t.Errorf("%s PRAGMA %s = %d, want %d", name, pragma, got, want)
			}
		}
	}

	var userVersion int
	if err := s.writer.QueryRow("PRAGMA user_version").Scan(&userVersion); err != nil {
		t.Fatalf("user_version: %v", err)
	}
	if userVersion != 1 {
		t.Errorf("user_version = %d, want 1", userVersion)
	}
	wantTables := []string{"runs", "plan_revisions", "step_states", "attempts", "usage_events"}
	for _, table := range wantTables {
		var name string
		if err := s.reader.QueryRow("SELECT name FROM sqlite_master WHERE type='table' AND name=?", table).Scan(&name); err != nil {
			t.Errorf("table %s missing: %v", table, err)
		}
	}
	var idx string
	if err := s.reader.QueryRow("SELECT name FROM sqlite_master WHERE type='index' AND name='idx_attempts_dedup'").Scan(&idx); err != nil {
		t.Errorf("idx_attempts_dedup missing: %v", err)
	}
	if err := s.reader.QueryRow("SELECT name FROM sqlite_master WHERE type='index' AND name='idx_runs_one_active_per_repo'").Scan(&idx); err != nil {
		t.Errorf("idx_runs_one_active_per_repo missing: %v", err)
	}

	// Add data, close, reopen: migration must be idempotent and data intact.
	seedRun(t, s, "run-reopen", "/repos/reopen")
	if err := s.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if err := s.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}

	s2, err := Open(dbPath)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer func() {
		if err := s2.Close(); err != nil {
			t.Errorf("Close reopened: %v", err)
		}
	}()
	var uv2 int
	if err := s2.writer.QueryRow("PRAGMA user_version").Scan(&uv2); err != nil {
		t.Fatalf("user_version after reopen: %v", err)
	}
	if uv2 != 1 {
		t.Errorf("user_version after reopen = %d, want 1", uv2)
	}
	run, err := s2.GetRun(context.Background(), "run-reopen")
	if err != nil {
		t.Fatalf("GetRun after reopen: %v", err)
	}
	if run.RunID != "run-reopen" {
		t.Errorf("run_id = %q", run.RunID)
	}
}

func TestOpenRejectsInvalidPaths(t *testing.T) {
	if _, err := Open(""); err == nil {
		t.Error("Open(empty) error = nil, want error")
	}
	if _, err := Open("   "); err == nil {
		t.Error("Open(whitespace) error = nil, want error")
	}
	if _, err := Open(":memory:"); err == nil {
		t.Error("Open(:memory:) error = nil, want error")
	}
	if _, err := Open("file::memory:?cache=shared"); err == nil {
		t.Error("Open(file::memory:) error = nil, want error")
	}
	// Parent path is a regular file, so MkdirAll must fail.
	dir := t.TempDir()
	file := filepath.Join(dir, "not-a-dir")
	if err := os.WriteFile(file, []byte("x"), 0o600); err != nil {
		t.Fatalf("write file: %v", err)
	}
	if _, err := Open(filepath.Join(file, "state.db")); err == nil {
		t.Error("Open under regular file error = nil, want error")
	}
}

func TestOpenPathWithSpaces(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "dir with spaces", "state #1.db")
	s, err := Open(dbPath)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer func() {
		if err := s.Close(); err != nil {
			t.Errorf("Close: %v", err)
		}
	}()
	if _, err := os.Stat(dbPath); err != nil {
		t.Errorf("db file not created at expected path: %v", err)
	}
}

func TestRunCRUDAndActiveIndex(t *testing.T) {
	ctx := context.Background()
	s := openTestStore(t)

	run := testRun("run-1", "req-1", "/repos/a")
	run.CreatedAt = "2026-01-01T00:00:01Z"
	run.UpdatedAt = "2026-01-01T00:00:01Z"
	if err := s.CreateRun(ctx, run); err != nil {
		t.Fatalf("CreateRun: %v", err)
	}
	got, err := s.GetRun(ctx, "run-1")
	if err != nil {
		t.Fatalf("GetRun: %v", err)
	}
	want := run
	want.CurrentRevision = 1
	if diff := cmp.Diff(&want, got); diff != "" {
		t.Errorf("GetRun mismatch (-want +got):\n%s", diff)
	}
	byReq, err := s.GetRunByRequestID(ctx, "req-1")
	if err != nil || byReq.RunID != "run-1" {
		t.Fatalf("GetRunByRequestID = (%+v, %v)", byReq, err)
	}
	active, err := s.GetActiveRunForRepo(ctx, "/repos/a")
	if err != nil || active.RunID != "run-1" {
		t.Fatalf("GetActiveRunForRepo = (%+v, %v)", active, err)
	}

	if _, err := s.GetRun(ctx, "missing"); !errors.Is(err, ErrNotFound) {
		t.Errorf("GetRun missing error = %v, want ErrNotFound", err)
	}
	if _, err := s.GetRunByRequestID(ctx, "missing"); !errors.Is(err, ErrNotFound) {
		t.Errorf("GetRunByRequestID missing error = %v, want ErrNotFound", err)
	}
	if _, err := s.GetActiveRunForRepo(ctx, "/repos/none"); !errors.Is(err, ErrNotFound) {
		t.Errorf("GetActiveRunForRepo missing error = %v, want ErrNotFound", err)
	}

	// A second active run for the same repo must conflict.
	dup := testRun("run-2", "req-2", "/repos/a")
	if err := s.CreateRun(ctx, dup); !errors.Is(err, ErrActiveRunExists) {
		t.Fatalf("CreateRun active conflict error = %v, want ErrActiveRunExists", err)
	}
	// Same request_id on another repo conflicts on UNIQUE, not ErrActiveRunExists.
	dupReq := testRun("run-2", "req-1", "/repos/b")
	if err := s.CreateRun(ctx, dupReq); err == nil || errors.Is(err, ErrActiveRunExists) {
		t.Fatalf("CreateRun duplicate request_id error = %v, want unique error", err)
	}
	// Same run_id conflicts.
	dupID := testRun("run-1", "req-new", "/repos/c")
	if err := s.CreateRun(ctx, dupID); err == nil {
		t.Fatal("CreateRun duplicate run_id error = nil, want error")
	}

	// Paused counts as active.
	paused := testRun("run-paused", "req-paused", "/repos/paused")
	paused.Status = RunStatusPaused
	if err := s.CreateRun(ctx, paused); err != nil {
		t.Fatalf("CreateRun paused: %v", err)
	}
	if err := s.CreateRun(ctx, testRun("run-paused-2", "req-paused-2", "/repos/paused")); !errors.Is(err, ErrActiveRunExists) {
		t.Fatalf("paused active conflict error = %v, want ErrActiveRunExists", err)
	}
	if _, err := s.GetActiveRunForRepo(ctx, "/repos/paused"); err != nil {
		t.Fatalf("GetActiveRunForRepo paused: %v", err)
	}

	// Succeeded/stopped do not occupy the active slot.
	doneRun := testRun("run-done", "req-done", "/repos/done")
	doneRun.Status = RunStatusSucceeded
	if err := s.CreateRun(ctx, doneRun); err != nil {
		t.Fatalf("CreateRun succeeded: %v", err)
	}
	if _, err := s.GetActiveRunForRepo(ctx, "/repos/done"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("GetActiveRunForRepo succeeded error = %v, want ErrNotFound", err)
	}
	next := testRun("run-next", "req-next", "/repos/done")
	next.Status = RunStatusPreparing
	if err := s.CreateRun(ctx, next); err != nil {
		t.Fatalf("CreateRun after succeeded: %v", err)
	}

	// Defaults: status preparing, revision 1, timestamps populated.
	minimal := Run{
		RunID: "run-min", RequestID: "req-min", PlanDigest: "d",
		RepoRoot: "/repos/min", BranchName: "b", BaseCommit: "base", CurrentCommit: "base",
	}
	if err := s.CreateRun(ctx, minimal); err != nil {
		t.Fatalf("CreateRun minimal: %v", err)
	}
	minGot, err := s.GetRun(ctx, "run-min")
	if err != nil {
		t.Fatalf("GetRun minimal: %v", err)
	}
	if minGot.Status != RunStatusPreparing || minGot.CurrentRevision != 1 {
		t.Errorf("defaults not applied: %+v", minGot)
	}
	for _, ts := range []string{minGot.CreatedAt, minGot.UpdatedAt} {
		if _, err := time.Parse(time.RFC3339Nano, ts); err != nil {
			t.Errorf("timestamp %q not RFC3339Nano: %v", ts, err)
		}
		if !strings.HasSuffix(ts, "Z") {
			t.Errorf("timestamp %q not UTC: %v", ts, err)
		}
	}

	// ListRuns ordering and limit.
	ordered := []Run{
		testRun("list-1", "lreq-1", "/repos/list1"),
		testRun("list-2", "lreq-2", "/repos/list2"),
		testRun("list-3", "lreq-3", "/repos/list3"),
	}
	for i, r := range ordered {
		r.CreatedAt = []string{"2027-01-01T00:00:01Z", "2027-01-01T00:00:02Z", "2027-01-01T00:00:03Z"}[i]
		r.UpdatedAt = r.CreatedAt
		if err := s.CreateRun(ctx, r); err != nil {
			t.Fatalf("CreateRun %s: %v", r.RunID, err)
		}
	}
	all, err := s.ListRuns(ctx, 0)
	if err != nil {
		t.Fatalf("ListRuns: %v", err)
	}
	if len(all) != 8 {
		t.Errorf("ListRuns(0) len = %d, want 8", len(all))
	}
	if all[0].RunID != "list-3" || all[1].RunID != "list-2" || all[2].RunID != "list-1" {
		t.Errorf("ListRuns ordering = %s, %s, %s", all[0].RunID, all[1].RunID, all[2].RunID)
	}
	limited, err := s.ListRuns(ctx, 2)
	if err != nil {
		t.Fatalf("ListRuns(2): %v", err)
	}
	if len(limited) != 2 || limited[0].RunID != "list-3" || limited[1].RunID != "list-2" {
		t.Errorf("ListRuns(2) = %+v", limited)
	}
}

func TestUpdateRunStatusAndStepProgress(t *testing.T) {
	ctx := context.Background()
	s := openTestStore(t)
	seedRun(t, s, "run-u", "/repos/u")

	reason := "needs_input"
	summary := "redacted summary"
	exit := 2
	if err := s.UpdateRunStatus(ctx, "run-u", RunStatusPaused, &reason, &summary, &exit); err != nil {
		t.Fatalf("UpdateRunStatus: %v", err)
	}
	got, err := s.GetRun(ctx, "run-u")
	if err != nil {
		t.Fatalf("GetRun: %v", err)
	}
	if got.Status != RunStatusPaused || got.PauseReason == nil || *got.PauseReason != reason ||
		got.PauseSummary == nil || *got.PauseSummary != summary ||
		got.ExitCode == nil || *got.ExitCode != exit {
		t.Errorf("status fields = %+v", got)
	}

	// Nil pointers clear nullable columns.
	if err := s.UpdateRunStatus(ctx, "run-u", RunStatusRunning, nil, nil, nil); err != nil {
		t.Fatalf("UpdateRunStatus clear: %v", err)
	}
	got, err = s.GetRun(ctx, "run-u")
	if err != nil {
		t.Fatalf("GetRun: %v", err)
	}
	if got.Status != RunStatusRunning || got.PauseReason != nil || got.PauseSummary != nil || got.ExitCode != nil {
		t.Errorf("nullable fields not cleared: %+v", got)
	}

	if err := s.UpdateRunStatus(ctx, "missing", RunStatusRunning, nil, nil, nil); !errors.Is(err, ErrNotFound) {
		t.Errorf("UpdateRunStatus missing error = %v, want ErrNotFound", err)
	}
	if err := s.UpdateRunStatus(ctx, "run-u", "bogus", nil, nil, nil); err == nil {
		t.Error("UpdateRunStatus invalid status error = nil, want CHECK failure")
	}

	if err := s.UpdateRunRevisionAndStep(ctx, "run-u", 2, 3, "commit-xyz"); err != nil {
		t.Fatalf("UpdateRunRevisionAndStep: %v", err)
	}
	got, err = s.GetRun(ctx, "run-u")
	if err != nil {
		t.Fatalf("GetRun: %v", err)
	}
	if got.CurrentRevision != 2 || got.ActiveStepIndex != 3 || got.CurrentCommit != "commit-xyz" {
		t.Errorf("revision/step not updated: %+v", got)
	}
	if err := s.UpdateRunRevisionAndStep(ctx, "missing", 1, 0, "x"); !errors.Is(err, ErrNotFound) {
		t.Errorf("UpdateRunRevisionAndStep missing error = %v, want ErrNotFound", err)
	}
}

func TestPendingCommitSetClear(t *testing.T) {
	ctx := context.Background()
	s := openTestStore(t)
	seedRun(t, s, "run-p", "/repos/p")

	pc := PendingCommit{
		ExpectedParentSHA: "parent-abc",
		TreeSHA:           "tree-def",
		StepID:            "step-1",
		StepIndex:         2,
		CandidateHash:     "candidate-ghi",
		ChangedPaths:      []string{"a.go", "b/c.go"},
	}
	if err := s.SetPendingCommit(ctx, "run-p", pc); err != nil {
		t.Fatalf("SetPendingCommit: %v", err)
	}
	got, err := s.GetRun(ctx, "run-p")
	if err != nil {
		t.Fatalf("GetRun: %v", err)
	}
	if got.PendingCommitJSON == nil {
		t.Fatal("PendingCommitJSON is nil")
	}
	var decoded PendingCommit
	if err := json.Unmarshal([]byte(*got.PendingCommitJSON), &decoded); err != nil {
		t.Fatalf("unmarshal pending json: %v", err)
	}
	if diff := cmp.Diff(pc, decoded); diff != "" {
		t.Errorf("pending commit mismatch (-want +got):\n%s", diff)
	}
	// Verify JSON field names match the plan verbatim.
	for _, key := range []string{`"expected_parent_sha"`, `"tree_sha"`, `"step_id"`, `"step_index"`, `"candidate_hash"`, `"changed_paths"`} {
		if !strings.Contains(*got.PendingCommitJSON, key) {
			t.Errorf("pending_commit_json missing key %s: %s", key, *got.PendingCommitJSON)
		}
	}

	if err := s.ClearPendingCommit(ctx, "run-p"); err != nil {
		t.Fatalf("ClearPendingCommit: %v", err)
	}
	got, err = s.GetRun(ctx, "run-p")
	if err != nil {
		t.Fatalf("GetRun: %v", err)
	}
	if got.PendingCommitJSON != nil {
		t.Errorf("PendingCommitJSON not cleared: %q", *got.PendingCommitJSON)
	}
	if err := s.SetPendingCommit(ctx, "missing", pc); !errors.Is(err, ErrNotFound) {
		t.Errorf("SetPendingCommit missing error = %v, want ErrNotFound", err)
	}
	if err := s.ClearPendingCommit(ctx, "missing"); !errors.Is(err, ErrNotFound) {
		t.Errorf("ClearPendingCommit missing error = %v, want ErrNotFound", err)
	}
}

func TestCompleteStepCommitSuccess(t *testing.T) {
	ctx := context.Background()
	s := openTestStore(t)
	_, stepPK := seedRunRevisionStep(t, s, "run-c", "/repos/c")
	pc := PendingCommit{
		ExpectedParentSHA: "parent-1",
		TreeSHA:           "tree-1",
		StepID:            "step-1",
		StepIndex:         0,
		CandidateHash:     "cand-1",
		ChangedPaths:      []string{"a.go"},
	}
	if err := s.SetPendingCommit(ctx, "run-c", pc); err != nil {
		t.Fatalf("SetPendingCommit: %v", err)
	}

	if err := s.CompleteStepCommit(ctx, "run-c", stepPK, "commit-new", "parent-1", "tree-1", 1, false); err != nil {
		t.Fatalf("CompleteStepCommit: %v", err)
	}
	st, err := s.GetStepState(ctx, stepPK)
	if err != nil {
		t.Fatalf("GetStepState: %v", err)
	}
	if st.Status != StepStatusCompleted || st.AcceptedCommit == nil || *st.AcceptedCommit != "commit-new" {
		t.Errorf("step state after commit = %+v", st)
	}
	run, err := s.GetRun(ctx, "run-c")
	if err != nil {
		t.Fatalf("GetRun: %v", err)
	}
	if run.CurrentCommit != "commit-new" || run.ActiveStepIndex != 1 || run.PendingCommitJSON != nil {
		t.Errorf("run after commit = %+v", run)
	}
	if run.Status != RunStatusRunning || run.ExitCode != nil {
		t.Errorf("run status changed unexpectedly: status=%q exit=%v", run.Status, run.ExitCode)
	}

	// Second run with runSucceeded=true.
	_, stepPK2 := seedRunRevisionStep(t, s, "run-d", "/repos/d")
	if err := s.SetPendingCommit(ctx, "run-d", pc); err != nil {
		t.Fatalf("SetPendingCommit run-d: %v", err)
	}
	if err := s.CompleteStepCommit(ctx, "run-d", stepPK2, "commit-final", "parent-1", "tree-1", 1, true); err != nil {
		t.Fatalf("CompleteStepCommit final: %v", err)
	}
	runD, err := s.GetRun(ctx, "run-d")
	if err != nil {
		t.Fatalf("GetRun run-d: %v", err)
	}
	if runD.Status != RunStatusSucceeded || runD.ExitCode == nil || *runD.ExitCode != 0 ||
		runD.CurrentCommit != "commit-final" || runD.PendingCommitJSON != nil || runD.ActiveStepIndex != 1 {
		t.Errorf("final run state = %+v", runD)
	}
}

func TestCompleteStepCommitMismatchAndRollback(t *testing.T) {
	ctx := context.Background()
	s := openTestStore(t)
	_, stepPK := seedRunRevisionStep(t, s, "run-m", "/repos/m")
	pc := PendingCommit{
		ExpectedParentSHA: "parent-1",
		TreeSHA:           "tree-1",
		StepID:            "step-1",
		StepIndex:         0,
		CandidateHash:     "cand-1",
		ChangedPaths:      []string{"a.go"},
	}
	if err := s.SetPendingCommit(ctx, "run-m", pc); err != nil {
		t.Fatalf("SetPendingCommit: %v", err)
	}

	checkUnchanged := func(t *testing.T) {
		t.Helper()
		run, err := s.GetRun(ctx, "run-m")
		if err != nil {
			t.Fatalf("GetRun: %v", err)
		}
		if run.PendingCommitJSON == nil || run.CurrentCommit != strings.Repeat("a", 40) || run.ActiveStepIndex != 0 {
			t.Errorf("run mutated after failed commit: %+v", run)
		}
		st, err := s.GetStepState(ctx, stepPK)
		if err != nil {
			t.Fatalf("GetStepState: %v", err)
		}
		if st.Status != StepStatusActive || st.AcceptedCommit != nil {
			t.Errorf("step mutated after failed commit: %+v", st)
		}
	}

	t.Run("parent mismatch", func(t *testing.T) {
		err := s.CompleteStepCommit(ctx, "run-m", stepPK, "commit-x", "wrong-parent", "tree-1", 1, false)
		if !errors.Is(err, ErrPendingCommitMismatch) {
			t.Fatalf("error = %v, want ErrPendingCommitMismatch", err)
		}
		checkUnchanged(t)
	})
	t.Run("tree mismatch", func(t *testing.T) {
		err := s.CompleteStepCommit(ctx, "run-m", stepPK, "commit-x", "parent-1", "wrong-tree", 1, false)
		if !errors.Is(err, ErrPendingCommitMismatch) {
			t.Fatalf("error = %v, want ErrPendingCommitMismatch", err)
		}
		checkUnchanged(t)
	})
	t.Run("step id mismatch", func(t *testing.T) {
		bad := pc
		bad.StepID = "other-step"
		if err := s.SetPendingCommit(ctx, "run-m", bad); err != nil {
			t.Fatalf("SetPendingCommit bad id: %v", err)
		}
		err := s.CompleteStepCommit(ctx, "run-m", stepPK, "commit-x", "parent-1", "tree-1", 1, false)
		if !errors.Is(err, ErrPendingCommitMismatch) {
			t.Fatalf("error = %v, want ErrPendingCommitMismatch", err)
		}
		checkUnchanged(t)
		if err := s.SetPendingCommit(ctx, "run-m", pc); err != nil {
			t.Fatalf("restore pending: %v", err)
		}
	})
	t.Run("step index mismatch", func(t *testing.T) {
		bad := pc
		bad.StepIndex = 1
		if err := s.SetPendingCommit(ctx, "run-m", bad); err != nil {
			t.Fatalf("SetPendingCommit bad index: %v", err)
		}
		err := s.CompleteStepCommit(ctx, "run-m", stepPK, "commit-x", "parent-1", "tree-1", 1, false)
		if !errors.Is(err, ErrPendingCommitMismatch) {
			t.Fatalf("error = %v, want ErrPendingCommitMismatch", err)
		}
		checkUnchanged(t)
		if err := s.SetPendingCommit(ctx, "run-m", pc); err != nil {
			t.Fatalf("restore pending: %v", err)
		}
	})
	t.Run("step not found rolls back", func(t *testing.T) {
		err := s.CompleteStepCommit(ctx, "run-m", "missing-step", "commit-x", "parent-1", "tree-1", 1, false)
		if !errors.Is(err, ErrNotFound) {
			t.Fatalf("error = %v, want ErrNotFound", err)
		}
		checkUnchanged(t)
	})
	t.Run("run not found", func(t *testing.T) {
		err := s.CompleteStepCommit(ctx, "missing-run", stepPK, "commit-x", "parent-1", "tree-1", 1, false)
		if !errors.Is(err, ErrNotFound) {
			t.Fatalf("error = %v, want ErrNotFound", err)
		}
	})
	t.Run("no pending commit", func(t *testing.T) {
		_, stepPK2 := seedRunRevisionStep(t, s, "run-nop", "/repos/nop")
		err := s.CompleteStepCommit(ctx, "run-nop", stepPK2, "commit-x", "parent-1", "tree-1", 1, false)
		if !errors.Is(err, ErrPendingCommitMismatch) {
			t.Fatalf("error = %v, want ErrPendingCommitMismatch", err)
		}
	})
	t.Run("corrupt pending json", func(t *testing.T) {
		_, stepPK3 := seedRunRevisionStep(t, s, "run-bad", "/repos/bad")
		if err := s.withImmediateTx(ctx, func(tx *sql.Tx) error {
			_, err := tx.ExecContext(ctx, "UPDATE runs SET pending_commit_json = ? WHERE run_id = ?", "{not-json", "run-bad")
			return err
		}); err != nil {
			t.Fatalf("corrupt pending: %v", err)
		}
		if err := s.CompleteStepCommit(ctx, "run-bad", stepPK3, "commit-x", "parent-1", "tree-1", 1, false); err == nil {
			t.Fatal("corrupt pending JSON accepted, want error")
		}
	})
}

func TestPlanRevisions(t *testing.T) {
	ctx := context.Background()
	s := openTestStore(t)
	seedRun(t, s, "run-r", "/repos/r")

	rev1, err := s.InsertPlanRevision(ctx, "run-r", 1, `{"rev":1}`)
	if err != nil {
		t.Fatalf("InsertPlanRevision 1: %v", err)
	}
	rev2, err := s.InsertPlanRevision(ctx, "run-r", 2, `{"rev":2}`)
	if err != nil {
		t.Fatalf("InsertPlanRevision 2: %v", err)
	}
	if rev2 <= rev1 {
		t.Errorf("revision IDs not increasing: %d, %d", rev1, rev2)
	}
	if _, err := s.InsertPlanRevision(ctx, "run-r", 2, `{"rev":"dup"}`); err == nil {
		t.Error("duplicate (run_id, rev_num) accepted, want error")
	}
	if _, err := s.InsertPlanRevision(ctx, "missing-run", 1, `{}`); err == nil {
		t.Error("plan revision for missing run accepted, want FK error")
	}

	latest, err := s.GetLatestPlanRevision(ctx, "run-r")
	if err != nil {
		t.Fatalf("GetLatestPlanRevision: %v", err)
	}
	if latest.RevisionID != rev2 || latest.RevNum != 2 || latest.PlanJSON != `{"rev":2}` || latest.RunID != "run-r" {
		t.Errorf("latest = %+v", latest)
	}
	if _, err := time.Parse(time.RFC3339Nano, latest.CreatedAt); err != nil {
		t.Errorf("CreatedAt not RFC3339Nano: %q: %v", latest.CreatedAt, err)
	}
	got1, err := s.GetPlanRevision(ctx, "run-r", 1)
	if err != nil {
		t.Fatalf("GetPlanRevision: %v", err)
	}
	if got1.RevisionID != rev1 || got1.PlanJSON != `{"rev":1}` {
		t.Errorf("rev1 = %+v", got1)
	}
	if _, err := s.GetPlanRevision(ctx, "run-r", 9); !errors.Is(err, ErrNotFound) {
		t.Errorf("GetPlanRevision missing error = %v, want ErrNotFound", err)
	}
	if _, err := s.GetLatestPlanRevision(ctx, "run-none"); !errors.Is(err, ErrNotFound) {
		t.Errorf("GetLatestPlanRevision missing error = %v, want ErrNotFound", err)
	}
}

func TestStepStateLifecycle(t *testing.T) {
	ctx := context.Background()
	s := openTestStore(t)
	seedRun(t, s, "run-s", "/repos/s")
	revID, err := s.InsertPlanRevision(ctx, "run-s", 1, `{}`)
	if err != nil {
		t.Fatalf("InsertPlanRevision: %v", err)
	}

	st := StepState{
		StepPK:         "pk-1",
		RunID:          "run-s",
		RevisionID:     revID,
		StepIndex:      0,
		StepID:         "first",
		AssignmentHash: "hash-1",
		Status:         StepStatusPending,
	}
	if err := s.UpsertStepState(ctx, st); err != nil {
		t.Fatalf("UpsertStepState: %v", err)
	}
	got, err := s.GetStepState(ctx, "pk-1")
	if err != nil {
		t.Fatalf("GetStepState: %v", err)
	}
	if got.Status != StepStatusPending || got.FailedAttempts != 0 || got.ActiveElapsedS != 0 ||
		got.AcceptedCommit != nil || got.LastErrorHash != nil || got.ProtectedHashesJSON != nil {
		t.Errorf("initial step state = %+v", got)
	}
	if _, err := time.Parse(time.RFC3339Nano, got.UpdatedAt); err != nil {
		t.Errorf("UpdatedAt not RFC3339Nano: %q", got.UpdatedAt)
	}

	if err := s.SetStepStatus(ctx, "pk-1", StepStatusActive); err != nil {
		t.Fatalf("SetStepStatus: %v", err)
	}
	if err := s.IncrementStepAttemptFailure(ctx, "pk-1", "errhash-1", 1.5); err != nil {
		t.Fatalf("IncrementStepAttemptFailure: %v", err)
	}
	if err := s.IncrementStepAttemptFailure(ctx, "pk-1", "errhash-2", 2.25); err != nil {
		t.Fatalf("IncrementStepAttemptFailure 2: %v", err)
	}
	if err := s.AddStepElapsed(ctx, "pk-1", 10.25); err != nil {
		t.Fatalf("AddStepElapsed: %v", err)
	}
	if err := s.ExtendStepBudget(ctx, "pk-1", 60); err != nil {
		t.Fatalf("ExtendStepBudget: %v", err)
	}
	if err := s.SetStepProtectedHashes(ctx, "pk-1", `{"test/a.go":"deadbeef"}`); err != nil {
		t.Fatalf("SetStepProtectedHashes: %v", err)
	}
	got, err = s.GetStepState(ctx, "pk-1")
	if err != nil {
		t.Fatalf("GetStepState: %v", err)
	}
	if got.Status != StepStatusActive || got.FailedAttempts != 2 ||
		math.Abs(got.ActiveElapsedS-14.0) > 1e-9 ||
		math.Abs(got.BudgetExtensionS-60) > 1e-9 ||
		got.LastErrorHash == nil || *got.LastErrorHash != "errhash-2" ||
		got.ProtectedHashesJSON == nil || *got.ProtectedHashesJSON != `{"test/a.go":"deadbeef"}` {
		t.Errorf("updated step state = %+v", got)
	}

	// Upsert updates the full row, including accepted commit.
	accepted := "commit-abc"
	st.FailedAttempts = 5
	st.ActiveElapsedS = 99.5
	st.AcceptedCommit = &accepted
	st.Status = StepStatusCompleted
	if err := s.UpsertStepState(ctx, st); err != nil {
		t.Fatalf("UpsertStepState update: %v", err)
	}
	got, err = s.GetStepState(ctx, "pk-1")
	if err != nil {
		t.Fatalf("GetStepState: %v", err)
	}
	if got.FailedAttempts != 5 || got.ActiveElapsedS != 99.5 || got.AcceptedCommit == nil || *got.AcceptedCommit != accepted || got.Status != StepStatusCompleted {
		t.Errorf("upsert did not update: %+v", got)
	}

	// Second step for ordering, and a second revision with same step_index allowed.
	st2 := st
	st2.StepPK = "pk-2"
	st2.StepIndex = 1
	st2.StepID = "second"
	st2.AcceptedCommit = nil
	if err := s.UpsertStepState(ctx, st2); err != nil {
		t.Fatalf("UpsertStepState pk-2: %v", err)
	}
	rev2, err := s.InsertPlanRevision(ctx, "run-s", 2, `{}`)
	if err != nil {
		t.Fatalf("InsertPlanRevision rev2: %v", err)
	}
	st3 := st
	st3.StepPK = "pk-3"
	st3.RevisionID = rev2
	st3.StepIndex = 0
	st3.StepID = "first-rev2"
	st3.AcceptedCommit = nil
	if err := s.UpsertStepState(ctx, st3); err != nil {
		t.Fatalf("UpsertStepState pk-3: %v", err)
	}
	// Same (run_id, revision_id, step_index) with different pk violates UNIQUE.
	stDup := st3
	stDup.StepPK = "pk-dup"
	if err := s.UpsertStepState(ctx, stDup); err == nil {
		t.Error("duplicate (run_id, revision_id, step_index) accepted, want error")
	}

	list, err := s.ListStepStatesForRevision(ctx, "run-s", revID)
	if err != nil {
		t.Fatalf("ListStepStatesForRevision: %v", err)
	}
	if len(list) != 2 || list[0].StepPK != "pk-1" || list[1].StepPK != "pk-2" {
		t.Errorf("ListStepStatesForRevision = %+v", list)
	}
	if list, err := s.ListStepStatesForRevision(ctx, "run-s", rev2); err != nil || len(list) != 1 || list[0].StepPK != "pk-3" {
		t.Errorf("ListStepStatesForRevision rev2 = (%+v, %v)", list, err)
	}

	if _, err := s.GetStepState(ctx, "missing"); !errors.Is(err, ErrNotFound) {
		t.Errorf("GetStepState missing error = %v, want ErrNotFound", err)
	}
	for _, fn := range []func() error{
		func() error { return s.IncrementStepAttemptFailure(ctx, "missing", "h", 1) },
		func() error { return s.AddStepElapsed(ctx, "missing", 1) },
		func() error { return s.ExtendStepBudget(ctx, "missing", 1) },
		func() error { return s.SetStepProtectedHashes(ctx, "missing", "{}") },
		func() error { return s.SetStepStatus(ctx, "missing", StepStatusActive) },
	} {
		if err := fn(); !errors.Is(err, ErrNotFound) {
			t.Errorf("step mutator missing error = %v, want ErrNotFound", err)
		}
	}
	if err := s.SetStepStatus(ctx, "pk-1", "bogus"); err == nil {
		t.Error("SetStepStatus invalid status error = nil, want CHECK failure")
	}
}

func TestAttemptsAndDedupCache(t *testing.T) {
	ctx := context.Background()
	s := openTestStore(t)
	_, stepPK := seedRunRevisionStep(t, s, "run-a", "/repos/a")

	att := Attempt{
		AttemptID:       "att-1",
		RunID:           "run-a",
		StepPK:          stepPK,
		AssignmentHash:  "assign-1",
		CandidateHash:   "cand-1",
		AttemptNum:      1,
		ReasoningEffort: ReasoningHigh,
	}
	if err := s.RecordAttempt(ctx, att); err != nil {
		t.Fatalf("RecordAttempt: %v", err)
	}
	atts, err := s.ListAttemptsForStep(ctx, stepPK)
	if err != nil {
		t.Fatalf("ListAttemptsForStep: %v", err)
	}
	if len(atts) != 1 {
		t.Fatalf("attempts len = %d, want 1", len(atts))
	}
	got := atts[0]
	if got.Outcome != OutcomeInterrupted || got.FinishedAt != nil || got.StartedAt == "" {
		t.Errorf("recorded attempt defaults = %+v", got)
	}
	if _, err := time.Parse(time.RFC3339Nano, got.StartedAt); err != nil {
		t.Errorf("StartedAt not RFC3339Nano: %q", got.StartedAt)
	}

	errHash := "err-1"
	diffPath := "attempts/att-1.diff"
	reportPath := "attempts/att-1.json"
	if err := s.FinishAttempt(ctx, "att-1", OutcomePassed, "", &errHash, &diffPath, &reportPath, 6); err != nil {
		t.Fatalf("FinishAttempt: %v", err)
	}
	atts, err = s.ListAttemptsForStep(ctx, stepPK)
	if err != nil {
		t.Fatalf("ListAttemptsForStep: %v", err)
	}
	got = atts[0]
	if got.Outcome != OutcomePassed || got.TurnsUsed != 6 || got.FinishedAt == nil ||
		got.ErrorHash == nil || *got.ErrorHash != errHash ||
		got.DiffPath == nil || *got.DiffPath != diffPath ||
		got.ReportPath == nil || *got.ReportPath != reportPath {
		t.Errorf("finished attempt = %+v", got)
	}

	cached, err := s.FindCachedAttempt(ctx, "run-a", "assign-1", "cand-1")
	if err != nil {
		t.Fatalf("FindCachedAttempt: %v", err)
	}
	if cached.AttemptID != "att-1" || cached.Outcome != OutcomePassed {
		t.Errorf("cached = %+v", cached)
	}
	if _, err := s.FindCachedAttempt(ctx, "run-a", "assign-1", "missing-cand"); !errors.Is(err, ErrNotFound) {
		t.Errorf("FindCachedAttempt missing error = %v, want ErrNotFound", err)
	}

	// Failed attempts are cacheable too; an existing passed attempt is preferred.
	att2 := Attempt{
		AttemptID: "att-2", RunID: "run-a", StepPK: stepPK,
		AssignmentHash: "assign-1", CandidateHash: "cand-1", AttemptNum: 2,
		ReasoningEffort: ReasoningXHigh, Outcome: OutcomeFailed,
	}
	if err := s.RecordAttempt(ctx, att2); err != nil {
		t.Fatalf("RecordAttempt att2: %v", err)
	}
	cached, err = s.FindCachedAttempt(ctx, "run-a", "assign-1", "cand-1")
	if err != nil {
		t.Fatalf("FindCachedAttempt after failed: %v", err)
	}
	if cached.AttemptID != "att-1" {
		t.Errorf("passed attempt should be preferred, got %+v", cached)
	}

	// Only failed exists -> returned; interrupted-only is not cached.
	att3 := Attempt{
		AttemptID: "att-3", RunID: "run-a", StepPK: stepPK,
		AssignmentHash: "assign-1", CandidateHash: "cand-failed", AttemptNum: 3,
		ReasoningEffort: ReasoningHigh, Outcome: OutcomeFailed,
	}
	if err := s.RecordAttempt(ctx, att3); err != nil {
		t.Fatalf("RecordAttempt att3: %v", err)
	}
	cached, err = s.FindCachedAttempt(ctx, "run-a", "assign-1", "cand-failed")
	if err != nil {
		t.Fatalf("FindCachedAttempt failed candidate: %v", err)
	}
	if cached.AttemptID != "att-3" || cached.Outcome != OutcomeFailed {
		t.Errorf("failed cached = %+v", cached)
	}
	att4 := Attempt{
		AttemptID: "att-4", RunID: "run-a", StepPK: stepPK,
		AssignmentHash: "assign-1", CandidateHash: "cand-interrupted", AttemptNum: 4,
		ReasoningEffort: ReasoningHigh,
	}
	if err := s.RecordAttempt(ctx, att4); err != nil {
		t.Fatalf("RecordAttempt att4: %v", err)
	}
	if _, err := s.FindCachedAttempt(ctx, "run-a", "assign-1", "cand-interrupted"); !errors.Is(err, ErrNotFound) {
		t.Errorf("interrupted attempt cached error = %v, want ErrNotFound", err)
	}

	// ListAttemptsForRun returns all attempts in insertion order.
	all, err := s.ListAttemptsForRun(ctx, "run-a")
	if err != nil {
		t.Fatalf("ListAttemptsForRun: %v", err)
	}
	if len(all) != 4 || all[0].AttemptID != "att-1" || all[3].AttemptID != "att-4" {
		t.Errorf("ListAttemptsForRun = %+v", all)
	}

	if err := s.FinishAttempt(ctx, "missing", OutcomePassed, "", nil, nil, nil, 1); !errors.Is(err, ErrNotFound) {
		t.Errorf("FinishAttempt missing error = %v, want ErrNotFound", err)
	}
	attBad := att
	attBad.AttemptID = "att-bad-effort"
	attBad.ReasoningEffort = "medium"
	if err := s.RecordAttempt(ctx, attBad); err == nil {
		t.Error("RecordAttempt with medium effort accepted, want CHECK error")
	}
	attBad = att
	attBad.AttemptID = "att-bad-outcome"
	attBad.Outcome = "exploded"
	if err := s.RecordAttempt(ctx, attBad); err == nil {
		t.Error("RecordAttempt with invalid outcome accepted, want CHECK error")
	}
	attBad = att
	attBad.AttemptID = "att-bad-fk"
	attBad.StepPK = "missing-step"
	if err := s.RecordAttempt(ctx, attBad); err == nil {
		t.Error("RecordAttempt with missing step_pk accepted, want FK error")
	}
	// All valid effort and outcome values are accepted.
	validEfforts := []string{ReasoningOff, ReasoningLow, ReasoningHigh, ReasoningXHigh}
	validOutcomes := []string{OutcomePassed, OutcomeFailed, OutcomeNoChange, OutcomeFlaky, OutcomeInfraError, OutcomeBlocked, OutcomeReset, OutcomeInterrupted}
	for i, effort := range validEfforts {
		a := att
		a.AttemptID = "att-effort-" + effort
		a.ReasoningEffort = effort
		a.CandidateHash = "cand-effort-" + effort
		if i == 0 {
			a.AttemptNum = 10
		}
		if err := s.RecordAttempt(ctx, a); err != nil {
			t.Errorf("effort %q rejected: %v", effort, err)
		}
	}
	for i, outcome := range validOutcomes {
		a := att
		a.AttemptID = "att-outcome-" + outcome
		a.Outcome = outcome
		a.CandidateHash = "cand-outcome-" + outcome
		a.AttemptNum = 20 + i
		if err := s.RecordAttempt(ctx, a); err != nil {
			t.Errorf("outcome %q rejected: %v", outcome, err)
		}
	}
}

func TestFindCachedAttemptOrdering(t *testing.T) {
	ctx := context.Background()
	s := openTestStore(t)
	_, stepPK := seedRunRevisionStep(t, s, "run-order", "/repos/order")
	record := func(id, outcome, candidate, assignment string) {
		t.Helper()
		if err := s.RecordAttempt(ctx, Attempt{
			AttemptID:       id,
			RunID:           "run-order",
			StepPK:          stepPK,
			AssignmentHash:  assignment,
			CandidateHash:   candidate,
			AttemptNum:      1,
			ReasoningEffort: ReasoningHigh,
			Outcome:         outcome,
		}); err != nil {
			t.Fatalf("RecordAttempt(%s): %v", id, err)
		}
	}

	record("fail-old", OutcomeFailed, "cand-1", "assign-1")
	record("fail-new", OutcomeFailed, "cand-1", "assign-1")
	got, err := s.FindCachedAttempt(ctx, "run-order", "assign-1", "cand-1")
	if err != nil {
		t.Fatalf("FindCachedAttempt failed: %v", err)
	}
	if got.AttemptID != "fail-new" {
		t.Errorf("newest failed attempt = %q, want fail-new", got.AttemptID)
	}

	record("pass-old", OutcomePassed, "cand-1", "assign-1")
	got, err = s.FindCachedAttempt(ctx, "run-order", "assign-1", "cand-1")
	if err != nil {
		t.Fatalf("FindCachedAttempt passed: %v", err)
	}
	if got.AttemptID != "pass-old" {
		t.Errorf("passed attempt = %q, want pass-old", got.AttemptID)
	}

	record("pass-new", OutcomePassed, "cand-1", "assign-1")
	got, err = s.FindCachedAttempt(ctx, "run-order", "assign-1", "cand-1")
	if err != nil {
		t.Fatalf("FindCachedAttempt newest passed: %v", err)
	}
	if got.AttemptID != "pass-new" {
		t.Errorf("newest passed attempt = %q, want pass-new", got.AttemptID)
	}

	// Another assignment hash must not match the cached rows.
	if _, err := s.FindCachedAttempt(ctx, "run-order", "assign-other", "cand-1"); !errors.Is(err, ErrNotFound) {
		t.Errorf("wrong assignment error = %v, want ErrNotFound", err)
	}
}

func TestUsageEvents(t *testing.T) {
	ctx := context.Background()
	s := openTestStore(t)
	_, stepPK := seedRunRevisionStep(t, s, "run-u", "/repos/u")
	att := Attempt{
		AttemptID: "att-u", RunID: "run-u", StepPK: stepPK,
		AssignmentHash: "ah", CandidateHash: "ch", AttemptNum: 1,
		ReasoningEffort: ReasoningHigh,
	}
	if err := s.RecordAttempt(ctx, att); err != nil {
		t.Fatalf("RecordAttempt: %v", err)
	}

	empty, err := s.SumUsageForRun(ctx, "run-u")
	if err != nil {
		t.Fatalf("SumUsageForRun empty: %v", err)
	}
	if empty != (UsageTotals{}) {
		t.Errorf("empty totals = %+v, want zero", empty)
	}

	events := []UsageEvent{
		{RunID: "run-u", AttemptID: "att-u", TurnNum: 1, PromptTokens: 100, CachedTokens: 20, CompletionTokens: 30, ReasoningTokens: 5, UsageSource: UsageSourceServer, LatencyMS: 250},
		{RunID: "run-u", AttemptID: "att-u", TurnNum: 2, PromptTokens: 200, CachedTokens: 50, CompletionTokens: 40, ReasoningTokens: 10, UsageSource: UsageSourceEstimated, LatencyMS: 350},
	}
	var prevID int64
	for _, ev := range events {
		id, err := s.RecordUsageEvent(ctx, ev)
		if err != nil {
			t.Fatalf("RecordUsageEvent: %v", err)
		}
		if id <= prevID {
			t.Errorf("event_id %d not increasing after %d", id, prevID)
		}
		prevID = id
	}
	var createdAt string
	if err := s.reader.QueryRow("SELECT created_at FROM usage_events WHERE event_id = ?", prevID).Scan(&createdAt); err != nil {
		t.Fatalf("query created_at: %v", err)
	}
	if _, err := time.Parse(time.RFC3339Nano, createdAt); err != nil {
		t.Errorf("usage created_at not RFC3339Nano: %q", createdAt)
	}

	totals, err := s.SumUsageForRun(ctx, "run-u")
	if err != nil {
		t.Fatalf("SumUsageForRun: %v", err)
	}
	want := UsageTotals{
		PromptTokens: 300, CachedTokens: 70, CompletionTokens: 70,
		ReasoningTokens: 15, LatencyMS: 600, EventCount: 2,
	}
	if totals != want {
		t.Errorf("totals = %+v, want %+v", totals, want)
	}
	if totals.TotalTokens() != 370 {
		t.Errorf("TotalTokens() = %d, want 370", totals.TotalTokens())
	}

	if _, err := s.RecordUsageEvent(ctx, UsageEvent{
		RunID: "run-u", AttemptID: "att-u", TurnNum: 3, PromptTokens: 1, CompletionTokens: 1,
		UsageSource: "bogus", LatencyMS: 1,
	}); err == nil {
		t.Error("invalid usage_source accepted, want CHECK error")
	}
	if _, err := s.RecordUsageEvent(ctx, UsageEvent{
		RunID: "run-u", AttemptID: "missing-attempt", TurnNum: 1, PromptTokens: 1, CompletionTokens: 1,
		UsageSource: UsageSourceServer, LatencyMS: 1,
	}); err == nil {
		t.Error("usage event with missing attempt accepted, want FK error")
	}
}

func TestReconcileAndInterruptedRunsScopeToRepo(t *testing.T) {
	ctx := context.Background()
	s := openTestStore(t)

	prep := testRun("r-prep", "req-prep", "/repos/prep")
	prep.Status = RunStatusPreparing
	prep.CreatedAt = "2026-01-01T00:00:01Z"
	prep.UpdatedAt = prep.CreatedAt
	runr := testRun("r-run", "req-run", "/repos/run")
	runr.Status = RunStatusRunning
	runr.CreatedAt = "2026-01-01T00:00:02Z"
	runr.UpdatedAt = runr.CreatedAt
	paused := testRun("r-paused", "req-paused", "/repos/paused")
	paused.Status = RunStatusPaused
	reason := "needs_input"
	paused.PauseReason = &reason
	paused.CreatedAt = "2026-01-01T00:00:03Z"
	paused.UpdatedAt = paused.CreatedAt
	done := testRun("r-done", "req-done", "/repos/done")
	done.Status = RunStatusSucceeded
	done.CreatedAt = "2026-01-01T00:00:04Z"
	done.UpdatedAt = done.CreatedAt
	stopped := testRun("r-stopped", "req-stopped", "/repos/stopped")
	stopped.Status = RunStatusStopped
	stopped.CreatedAt = "2026-01-01T00:00:05Z"
	stopped.UpdatedAt = stopped.CreatedAt

	for _, r := range []Run{prep, runr, paused, done, stopped} {
		if err := s.CreateRun(ctx, r); err != nil {
			t.Fatalf("CreateRun %s: %v", r.RunID, err)
		}
	}
	pc := PendingCommit{
		ExpectedParentSHA: "p", TreeSHA: "t", StepID: "s", StepIndex: 0,
		CandidateHash: "c", ChangedPaths: []string{"x"},
	}
	if err := s.SetPendingCommit(ctx, "r-prep", pc); err != nil {
		t.Fatalf("SetPendingCommit r-prep: %v", err)
	}
	if err := s.SetPendingCommit(ctx, "r-done", pc); err != nil {
		t.Fatalf("SetPendingCommit r-done: %v", err)
	}

	// Listing is scoped strictly to repo_root.
	prepList, err := s.ListRunsWithPendingCommitOrActive(ctx, "/repos/prep")
	if err != nil {
		t.Fatalf("ListRunsWithPendingCommitOrActive prep: %v", err)
	}
	if len(prepList) != 1 || prepList[0].RunID != "r-prep" {
		t.Errorf("prep reconcile list = %+v, want [r-prep]", prepList)
	}
	doneList, err := s.ListRunsWithPendingCommitOrActive(ctx, "/repos/done")
	if err != nil {
		t.Fatalf("ListRunsWithPendingCommitOrActive done: %v", err)
	}
	if len(doneList) != 1 || doneList[0].RunID != "r-done" {
		t.Errorf("done reconcile list = %+v, want [r-done]", doneList)
	}
	runList, err := s.ListRunsWithPendingCommitOrActive(ctx, "/repos/run")
	if err != nil {
		t.Fatalf("ListRunsWithPendingCommitOrActive run: %v", err)
	}
	if len(runList) != 1 || runList[0].RunID != "r-run" {
		t.Errorf("run reconcile list = %+v, want [r-run]", runList)
	}
	pausedList, err := s.ListRunsWithPendingCommitOrActive(ctx, "/repos/paused")
	if err != nil {
		t.Fatalf("ListRunsWithPendingCommitOrActive paused: %v", err)
	}
	if len(pausedList) != 1 || pausedList[0].RunID != "r-paused" {
		t.Errorf("paused reconcile list = %+v, want [r-paused]", pausedList)
	}
	if stoppedList, err := s.ListRunsWithPendingCommitOrActive(ctx, "/repos/stopped"); err != nil {
		t.Fatalf("ListRunsWithPendingCommitOrActive stopped: %v", err)
	} else if len(stoppedList) != 0 {
		t.Errorf("stopped reconcile list = %+v, want empty", stoppedList)
	}
	if noneList, err := s.ListRunsWithPendingCommitOrActive(ctx, "/repos/none"); err != nil {
		t.Fatalf("ListRunsWithPendingCommitOrActive none: %v", err)
	} else if len(noneList) != 0 {
		t.Errorf("unknown repo reconcile list = %+v, want empty", noneList)
	}

	// Marking interrupted paused in /repos/run must not touch pending runs in
	// other repositories (CRITICAL #1).
	n, err := s.MarkInterruptedRunsPaused(ctx, "/repos/run")
	if err != nil {
		t.Fatalf("MarkInterruptedRunsPaused run: %v", err)
	}
	if n != 1 {
		t.Errorf("MarkInterruptedRunsPaused(/repos/run) = %d, want 1", n)
	}
	runAfter, err := s.GetRun(ctx, "r-run")
	if err != nil {
		t.Fatalf("GetRun r-run: %v", err)
	}
	if runAfter.Status != RunStatusPaused || runAfter.PauseReason == nil || *runAfter.PauseReason != PauseReasonInterrupted ||
		runAfter.ExitCode == nil || *runAfter.ExitCode != 130 {
		t.Errorf("r-run after interrupt = %+v", runAfter)
	}
	prepStillRunning, err := s.GetRun(ctx, "r-prep")
	if err != nil {
		t.Fatalf("GetRun r-prep: %v", err)
	}
	if prepStillRunning.Status != RunStatusPreparing {
		t.Errorf("r-prep in other repo was modified: %+v", prepStillRunning)
	}

	// Recovering /repos/prep only affects that repo and keeps pending commit.
	n, err = s.MarkInterruptedRunsPaused(ctx, "/repos/prep")
	if err != nil {
		t.Fatalf("MarkInterruptedRunsPaused prep: %v", err)
	}
	if n != 1 {
		t.Errorf("MarkInterruptedRunsPaused(/repos/prep) = %d, want 1", n)
	}
	prepAfter, err := s.GetRun(ctx, "r-prep")
	if err != nil {
		t.Fatalf("GetRun r-prep: %v", err)
	}
	if prepAfter.Status != RunStatusPaused || prepAfter.PauseReason == nil || *prepAfter.PauseReason != PauseReasonInterrupted ||
		prepAfter.ExitCode == nil || *prepAfter.ExitCode != 130 {
		t.Errorf("r-prep after interrupt = %+v", prepAfter)
	}
	if prepAfter.PendingCommitJSON == nil {
		t.Error("pending_commit_json was not preserved by MarkInterruptedRunsPaused")
	}
	pausedAfter, err := s.GetRun(ctx, "r-paused")
	if err != nil {
		t.Fatalf("GetRun r-paused: %v", err)
	}
	if pausedAfter.ExitCode != nil || pausedAfter.PauseReason == nil || *pausedAfter.PauseReason != reason {
		t.Errorf("already-paused run was modified: %+v", pausedAfter)
	}
	doneAfter, err := s.GetRun(ctx, "r-done")
	if err != nil {
		t.Fatalf("GetRun r-done: %v", err)
	}
	if doneAfter.Status != RunStatusSucceeded || doneAfter.PendingCommitJSON == nil {
		t.Errorf("succeeded run modified: %+v", doneAfter)
	}
	stoppedAfter, err := s.GetRun(ctx, "r-stopped")
	if err != nil {
		t.Fatalf("GetRun r-stopped: %v", err)
	}
	if stoppedAfter.Status != RunStatusStopped {
		t.Errorf("stopped run modified: %+v", stoppedAfter)
	}

	if n2, err := s.MarkInterruptedRunsPaused(ctx, "/repos/prep"); err != nil {
		t.Fatalf("MarkInterruptedRunsPaused second: %v", err)
	} else if n2 != 0 {
		t.Errorf("second MarkInterruptedRunsPaused = %d, want 0", n2)
	}
	if n3, err := s.MarkInterruptedRunsPaused(ctx, "/repos/none"); err != nil {
		t.Fatalf("MarkInterruptedRunsPaused none: %v", err)
	} else if n3 != 0 {
		t.Errorf("MarkInterruptedRunsPaused unknown repo = %d, want 0", n3)
	}

	// Pending commit on succeeded run remains discoverable in its repo, while
	// stopped runs without pending commits are excluded.
	after, err := s.ListRunsWithPendingCommitOrActive(ctx, "/repos/done")
	if err != nil {
		t.Fatalf("ListRunsWithPendingCommitOrActive done after: %v", err)
	}
	if len(after) != 1 || after[0].RunID != "r-done" {
		t.Errorf("succeeded run with pending commit not isolated/listed: %+v", after)
	}
}

func TestRunIncludedPathsJSONRoundTrip(t *testing.T) {
	ctx := context.Background()
	s := openTestStore(t)

	included := `["internal/auth/**","go.mod"]`
	run := testRun("run-included", "req-included", "/repos/included")
	run.IncludedPathsJSON = &included
	if err := s.CreateRun(ctx, run); err != nil {
		t.Fatalf("CreateRun: %v", err)
	}
	got, err := s.GetRun(ctx, "run-included")
	if err != nil {
		t.Fatalf("GetRun: %v", err)
	}
	if got.IncludedPathsJSON == nil || *got.IncludedPathsJSON != included {
		t.Errorf("IncludedPathsJSON = %v, want %q", got.IncludedPathsJSON, included)
	}

	updated := `["cmd/**"]`
	if err := s.SetRunIncludedPaths(ctx, "run-included", updated); err != nil {
		t.Fatalf("SetRunIncludedPaths: %v", err)
	}
	got, err = s.GetRun(ctx, "run-included")
	if err != nil {
		t.Fatalf("GetRun after set: %v", err)
	}
	if got.IncludedPathsJSON == nil || *got.IncludedPathsJSON != updated {
		t.Errorf("IncludedPathsJSON after set = %v, want %q", got.IncludedPathsJSON, updated)
	}
	if err := s.SetRunIncludedPaths(ctx, "missing", updated); !errors.Is(err, ErrNotFound) {
		t.Errorf("SetRunIncludedPaths missing error = %v, want ErrNotFound", err)
	}

	// Unset column stays nil.
	seedRun(t, s, "run-no-included", "/repos/no-included")
	plain, err := s.GetRun(ctx, "run-no-included")
	if err != nil {
		t.Fatalf("GetRun plain: %v", err)
	}
	if plain.IncludedPathsJSON != nil {
		t.Errorf("IncludedPathsJSON = %q, want nil", *plain.IncludedPathsJSON)
	}
}

func TestFinishAttemptUpdatesCandidateHashForDedup(t *testing.T) {
	ctx := context.Background()
	s := openTestStore(t)
	_, stepPK := seedRunRevisionStep(t, s, "run-ch", "/repos/ch")

	att := Attempt{
		AttemptID:       "att-ch",
		RunID:           "run-ch",
		StepPK:          stepPK,
		AssignmentHash:  "assign-ch",
		CandidateHash:   "",
		AttemptNum:      1,
		ReasoningEffort: ReasoningHigh,
	}
	if err := s.RecordAttempt(ctx, att); err != nil {
		t.Fatalf("RecordAttempt: %v", err)
	}

	if err := s.FinishAttempt(ctx, "att-ch", OutcomePassed, "cand-computed", nil, nil, nil, 3); err != nil {
		t.Fatalf("FinishAttempt: %v", err)
	}
	cached, err := s.FindCachedAttempt(ctx, "run-ch", "assign-ch", "cand-computed")
	if err != nil {
		t.Fatalf("FindCachedAttempt after candidate hash update: %v", err)
	}
	if cached.AttemptID != "att-ch" || cached.CandidateHash != "cand-computed" || cached.Outcome != OutcomePassed {
		t.Errorf("cached attempt = %+v", cached)
	}
	if _, err := s.FindCachedAttempt(ctx, "run-ch", "assign-ch", ""); !errors.Is(err, ErrNotFound) {
		t.Errorf("empty candidate hash still cached: %v", err)
	}

	// Empty candidateHash preserves the stored value.
	att2 := Attempt{
		AttemptID:       "att-keep",
		RunID:           "run-ch",
		StepPK:          stepPK,
		AssignmentHash:  "assign-ch",
		CandidateHash:   "cand-keep",
		AttemptNum:      2,
		ReasoningEffort: ReasoningHigh,
	}
	if err := s.RecordAttempt(ctx, att2); err != nil {
		t.Fatalf("RecordAttempt att2: %v", err)
	}
	if err := s.FinishAttempt(ctx, "att-keep", OutcomeFailed, "", nil, nil, nil, 1); err != nil {
		t.Fatalf("FinishAttempt att2: %v", err)
	}
	cached, err = s.FindCachedAttempt(ctx, "run-ch", "assign-ch", "cand-keep")
	if err != nil {
		t.Fatalf("FindCachedAttempt preserved candidate: %v", err)
	}
	if cached.AttemptID != "att-keep" || cached.CandidateHash != "cand-keep" || cached.Outcome != OutcomeFailed {
		t.Errorf("preserved cached attempt = %+v", cached)
	}
}

func TestForeignKeysAndCascade(t *testing.T) {
	ctx := context.Background()
	s := openTestStore(t)
	_, stepPK := seedRunRevisionStep(t, s, "run-fk", "/repos/fk")
	if err := s.RecordAttempt(ctx, Attempt{
		AttemptID: "att-fk", RunID: "run-fk", StepPK: stepPK,
		AssignmentHash: "ah", CandidateHash: "ch", AttemptNum: 1,
		ReasoningEffort: ReasoningHigh, Outcome: OutcomePassed,
	}); err != nil {
		t.Fatalf("RecordAttempt: %v", err)
	}
	if _, err := s.RecordUsageEvent(ctx, UsageEvent{
		RunID: "run-fk", AttemptID: "att-fk", TurnNum: 1,
		PromptTokens: 10, CompletionTokens: 5, UsageSource: UsageSourceServer, LatencyMS: 5,
	}); err != nil {
		t.Fatalf("RecordUsageEvent: %v", err)
	}

	assertCount := func(table string, want int) {
		t.Helper()
		var got int
		if err := s.reader.QueryRow("SELECT COUNT(*) FROM " + table).Scan(&got); err != nil {
			t.Fatalf("count %s: %v", table, err)
		}
		if got != want {
			t.Errorf("COUNT(%s) = %d, want %d", table, got, want)
		}
	}
	assertCount("runs", 1)
	assertCount("plan_revisions", 1)
	assertCount("step_states", 1)
	assertCount("attempts", 1)
	assertCount("usage_events", 1)

	if err := s.withImmediateTx(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, "DELETE FROM runs WHERE run_id = ?", "run-fk")
		return err
	}); err != nil {
		t.Fatalf("delete run: %v", err)
	}
	for _, table := range []string{"runs", "plan_revisions", "step_states", "attempts", "usage_events"} {
		assertCount(table, 0)
	}
}

func TestCheckConstraintsAndIndexes(t *testing.T) {
	ctx := context.Background()
	s := openTestStore(t)

	badRun := testRun("bad-run", "bad-req", "/repos/bad")
	badRun.Status = "exploded"
	if err := s.CreateRun(ctx, badRun); err == nil {
		t.Error("invalid run status accepted, want CHECK error")
	}

	// FK enforcement on plan_revisions.
	if _, err := s.InsertPlanRevision(ctx, "no-such-run", 1, `{}`); err == nil {
		t.Error("FK violation accepted on plan_revisions, want error")
	}

	// Unique partial index name and SQL present.
	var indexSQL string
	if err := s.reader.QueryRow("SELECT sql FROM sqlite_master WHERE type='index' AND name='idx_runs_one_active_per_repo'").Scan(&indexSQL); err != nil {
		t.Fatalf("query index sql: %v", err)
	}
	norm := strings.ToLower(strings.Join(strings.Fields(indexSQL), " "))
	if !strings.Contains(norm, "unique") || !strings.Contains(norm, "where status in ('preparing','running','paused')") {
		t.Errorf("unexpected partial unique index SQL: %s", indexSQL)
	}
	var dedupSQL string
	if err := s.reader.QueryRow("SELECT sql FROM sqlite_master WHERE type='index' AND name='idx_attempts_dedup'").Scan(&dedupSQL); err != nil {
		t.Fatalf("query dedup index sql: %v", err)
	}
	if !strings.Contains(strings.ToLower(dedupSQL), "(run_id, assignment_hash, candidate_hash)") {
		t.Errorf("unexpected dedup index SQL: %s", dedupSQL)
	}
}

func TestConcurrentWritersAndReaders(t *testing.T) {
	ctx := context.Background()
	s := openTestStore(t)
	_, stepPK := seedRunRevisionStep(t, s, "run-conc", "/repos/conc")
	if err := s.RecordAttempt(ctx, Attempt{
		AttemptID: "att-conc", RunID: "run-conc", StepPK: stepPK,
		AssignmentHash: "ah", CandidateHash: "ch", AttemptNum: 1,
		ReasoningEffort: ReasoningHigh, Outcome: OutcomePassed,
	}); err != nil {
		t.Fatalf("RecordAttempt: %v", err)
	}

	const writers = 8
	const perWriter = 10
	var wg sync.WaitGroup
	errCh := make(chan error, writers*2+writers)
	for w := 0; w < writers; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			for i := 0; i < perWriter; i++ {
				if err := s.IncrementStepAttemptFailure(ctx, stepPK, "err", 0.5); err != nil {
					errCh <- err
					return
				}
				if _, err := s.RecordUsageEvent(ctx, UsageEvent{
					RunID: "run-conc", AttemptID: "att-conc", TurnNum: i,
					PromptTokens: 1, CompletionTokens: 1, UsageSource: UsageSourceServer, LatencyMS: 1,
				}); err != nil {
					errCh <- err
					return
				}
			}
		}(w)
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 50; i++ {
				if _, err := s.GetRun(ctx, "run-conc"); err != nil {
					errCh <- err
					return
				}
				if _, err := s.GetStepState(ctx, stepPK); err != nil {
					errCh <- err
					return
				}
				if _, err := s.SumUsageForRun(ctx, "run-conc"); err != nil {
					errCh <- err
					return
				}
				if _, err := s.ListAttemptsForRun(ctx, "run-conc"); err != nil {
					errCh <- err
					return
				}
			}
		}()
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Errorf("concurrent operation failed: %v", err)
	}

	st, err := s.GetStepState(ctx, stepPK)
	if err != nil {
		t.Fatalf("GetStepState: %v", err)
	}
	if st.FailedAttempts != writers*perWriter {
		t.Errorf("FailedAttempts = %d, want %d", st.FailedAttempts, writers*perWriter)
	}
	if math.Abs(st.ActiveElapsedS-float64(writers*perWriter)*0.5) > 1e-9 {
		t.Errorf("ActiveElapsedS = %v, want %v", st.ActiveElapsedS, float64(writers*perWriter)*0.5)
	}
	totals, err := s.SumUsageForRun(ctx, "run-conc")
	if err != nil {
		t.Fatalf("SumUsageForRun: %v", err)
	}
	if totals.EventCount != writers*perWriter || totals.TotalTokens() != writers*perWriter*2 {
		t.Errorf("usage totals = %+v", totals)
	}
}

func TestConcurrentCreateRunSameRepo(t *testing.T) {
	ctx := context.Background()
	s := openTestStore(t)
	const n = 8
	var wg sync.WaitGroup
	results := make(chan error, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			r := testRun("race-"+string(rune('a'+i)), "race-req-"+string(rune('a'+i)), "/repos/race")
			results <- s.CreateRun(ctx, r)
		}(i)
	}
	wg.Wait()
	close(results)
	var successes, conflicts int
	for err := range results {
		switch {
		case err == nil:
			successes++
		case errors.Is(err, ErrActiveRunExists):
			conflicts++
		default:
			t.Errorf("unexpected CreateRun error: %v", err)
		}
	}
	if successes != 1 || conflicts != n-1 {
		t.Errorf("successes=%d conflicts=%d, want 1 and %d", successes, conflicts, n-1)
	}
}

func TestImmediateTxSerializesAcrossConnections(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "state.db")
	s1, err := Open(dbPath)
	if err != nil {
		t.Fatalf("Open s1: %v", err)
	}
	defer func() {
		if err := s1.Close(); err != nil {
			t.Errorf("Close s1: %v", err)
		}
	}()
	s2, err := Open(dbPath)
	if err != nil {
		t.Fatalf("Open s2: %v", err)
	}
	defer func() {
		if err := s2.Close(); err != nil {
			t.Errorf("Close s2: %v", err)
		}
	}()
	_, stepPK := seedRunRevisionStep(t, s1, "run-rmw", "/repos/rmw")

	inc := func(s *Store) error {
		for i := 0; i < 10; i++ {
			err := s.withImmediateTx(ctx, func(tx *sql.Tx) error {
				var cur int
				if err := tx.QueryRowContext(ctx, "SELECT failed_attempts FROM step_states WHERE step_pk = ?", stepPK).Scan(&cur); err != nil {
					return err
				}
				time.Sleep(time.Millisecond)
				_, err := tx.ExecContext(ctx, "UPDATE step_states SET failed_attempts = ? WHERE step_pk = ?", cur+1, stepPK)
				return err
			})
			if err != nil {
				return err
			}
		}
		return nil
	}

	var wg sync.WaitGroup
	errCh := make(chan error, 2)
	wg.Add(2)
	go func() {
		defer wg.Done()
		errCh <- inc(s1)
	}()
	go func() {
		defer wg.Done()
		errCh <- inc(s2)
	}()
	wg.Wait()
	close(errCh)
	for err := range errCh {
		if err != nil {
			t.Errorf("read-modify-write tx failed: %v", err)
		}
	}
	st, err := s1.GetStepState(ctx, stepPK)
	if err != nil {
		t.Fatalf("GetStepState: %v", err)
	}
	if st.FailedAttempts != 20 {
		t.Errorf("FailedAttempts = %d, want 20 (BEGIN IMMEDIATE serialization)", st.FailedAttempts)
	}
}
