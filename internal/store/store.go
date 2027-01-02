package store

import (
	"context"
	"database/sql"
	"embed"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	sqlite "modernc.org/sqlite"
)

// MinSQLiteVersion is the minimum SQLite version accepted at Open (fixes the
// WAL-reset race per docs/plan.md Section 5).
const MinSQLiteVersion = "3.51.3"

const schemaVersion = 1

// Sentinel errors returned by Store operations.
var (
	ErrNotFound              = errors.New("store: not found")
	ErrActiveRunExists       = errors.New("store: active run already exists for repo")
	ErrSQLiteTooOld          = errors.New("store: sqlite version too old")
	ErrPendingCommitMismatch = errors.New("store: pending commit mismatch")
)

const (
	RunStatusPreparing = "preparing"
	RunStatusRunning   = "running"
	RunStatusPaused    = "paused"
	RunStatusSucceeded = "succeeded"
	RunStatusStopped   = "stopped"
)

const (
	StepStatusPending   = "pending"
	StepStatusActive    = "active"
	StepStatusCompleted = "completed"
)

const (
	ReasoningOff   = "off"
	ReasoningLow   = "low"
	ReasoningHigh  = "high"
	ReasoningXHigh = "xhigh"
)

const (
	OutcomePassed      = "passed"
	OutcomeFailed      = "failed"
	OutcomeNoChange    = "no_change"
	OutcomeFlaky       = "flaky"
	OutcomeInfraError  = "infra_error"
	OutcomeBlocked     = "blocked"
	OutcomeReset       = "reset"
	OutcomeInterrupted = "interrupted"
)

const (
	UsageSourceServer    = "server"
	UsageSourceEstimated = "estimated"
)

const PauseReasonInterrupted = "interrupted"

//go:embed schema/*.sql
var schemaFS embed.FS

var (
	ofdOnce sync.Once
	ofdErr  error
)

// Store is a SQLite WAL state store with a single-connection writer pool
// (BEGIN IMMEDIATE) and a small read pool. It is safe for concurrent use.
type Store struct {
	writer *sql.DB
	reader *sql.DB
	ver    string

	closeOnce sync.Once
	closeErr  error
}

// Open opens or creates the SQLite WAL database at dbPath, ensures its parent
// directory exists with mode 0700, verifies the SQLite version and PRAGMAs,
// and applies the embedded schema migration in a BEGIN IMMEDIATE transaction
// tracked by PRAGMA user_version.
func Open(dbPath string) (*Store, error) {
	if strings.TrimSpace(dbPath) == "" {
		return nil, errors.New("store: database path is empty")
	}
	if dbPath == ":memory:" || strings.HasPrefix(dbPath, "file::memory:") {
		return nil, errors.New("store: in-memory databases are not supported; provide a file path")
	}
	if err := enableOFDLocking(); err != nil {
		return nil, err
	}

	absPath, err := filepath.Abs(dbPath)
	if err != nil {
		return nil, fmt.Errorf("store: resolve database path %q: %w", dbPath, err)
	}
	if err := os.MkdirAll(filepath.Dir(absPath), 0o700); err != nil {
		return nil, fmt.Errorf("store: create database directory: %w", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	writer, err := openPool(buildDSN(absPath), 1)
	if err != nil {
		return nil, fmt.Errorf("store: open writer: %w", err)
	}
	s := &Store{writer: writer}
	ok := false
	defer func() {
		if !ok {
			_ = s.Close()
		}
	}()

	if err := writer.PingContext(ctx); err != nil {
		return nil, fmt.Errorf("store: ping writer: %w", err)
	}
	if err := writer.QueryRowContext(ctx, "SELECT sqlite_version()").Scan(&s.ver); err != nil {
		return nil, fmt.Errorf("store: query sqlite_version: %w", err)
	}
	if err := checkSQLiteVersion(s.ver); err != nil {
		return nil, err
	}
	if err := s.migrate(ctx); err != nil {
		return nil, err
	}
	if err := verifyPragmas(ctx, s.writer, "writer"); err != nil {
		return nil, err
	}

	reader, err := openPool(buildReadOnlyDSN(absPath), 4)
	if err != nil {
		return nil, fmt.Errorf("store: open reader: %w", err)
	}
	s.reader = reader
	if err := reader.PingContext(ctx); err != nil {
		return nil, fmt.Errorf("store: ping reader: %w", err)
	}
	if err := verifyPragmas(ctx, s.reader, "reader"); err != nil {
		return nil, err
	}

	ok = true
	return s, nil
}

// OpenReadOnly opens an existing SQLite database strictly read-only without
// creating directories, modifying WAL mode, or running migrations.
func OpenReadOnly(dbPath string) (*Store, error) {
	if dbPath == ":memory:" || strings.HasPrefix(dbPath, "file::memory:") {
		return nil, errors.New("store: in-memory databases are not supported; provide a file path")
	}
	if err := enableOFDLocking(); err != nil {
		return nil, err
	}
	absPath, err := filepath.Abs(dbPath)
	if err != nil {
		return nil, fmt.Errorf("store: resolve database path %q: %w", dbPath, err)
	}
	reader, err := openPool(buildReadOnlyDSN(absPath), 2)
	if err != nil {
		return nil, fmt.Errorf("store: open read-only: %w", err)
	}
	s := &Store{reader: reader}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if err := reader.PingContext(ctx); err != nil {
		_ = s.Close()
		return nil, fmt.Errorf("store: ping read-only: %w", err)
	}
	if err := reader.QueryRowContext(ctx, "SELECT sqlite_version()").Scan(&s.ver); err != nil {
		_ = s.Close()
		return nil, fmt.Errorf("store: query sqlite_version: %w", err)
	}
	return s, nil
}

// enableOFDLocking switches modernc.org/sqlite to Linux OFD locks once per
// process, before any database file is opened. ErrOFDLockingUnavailable is
// tolerated (POSIX locking remains in effect on unsupported kernels or
// filesystems); any other error is reported.
func enableOFDLocking() error {
	ofdOnce.Do(func() {
		_, err := sqlite.OFDLocking(true)
		switch {
		case err == nil:
		case errors.Is(err, sqlite.ErrOFDLockingUnavailable):
		case errors.Is(err, sqlite.ErrOFDLockingTooLate) && sqlite.OFDLockingEnabled():
		default:
			ofdErr = fmt.Errorf("store: enable OFD locking: %w", err)
		}
	})
	return ofdErr
}

func openPool(dsn string, maxConns int) (*sql.DB, error) {
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(maxConns)
	db.SetMaxIdleConns(maxConns)
	db.SetConnMaxLifetime(0)
	db.SetConnMaxIdleTime(0)
	return db, nil
}

func buildDSN(absPath string) string {
	q := url.Values{}
	q.Add("_pragma", "busy_timeout(5000)")
	q.Add("_pragma", "foreign_keys(ON)")
	q.Add("_pragma", "journal_mode(WAL)")
	q.Add("_pragma", "synchronous(NORMAL)")
	q.Add("_pragma", "temp_store(MEMORY)")
	q.Set("_txlock", "immediate")
	u := url.URL{Scheme: "file", Path: absPath, RawQuery: q.Encode()}
	return u.String()
}

func buildReadOnlyDSN(absPath string) string {
	q := url.Values{}
	q.Set("mode", "ro")
	q.Add("_pragma", "busy_timeout(5000)")
	q.Add("_pragma", "foreign_keys(ON)")
	q.Add("_pragma", "synchronous(NORMAL)")
	q.Add("_pragma", "query_only(ON)")
	q.Add("_pragma", "temp_store(MEMORY)")
	u := url.URL{Scheme: "file", Path: absPath, RawQuery: q.Encode()}
	return u.String()
}

func parseSQLiteVersion(v string) ([3]int, error) {
	var out [3]int
	parts := strings.Split(strings.TrimSpace(v), ".")
	if len(parts) < 3 {
		return out, fmt.Errorf("malformed version %q", v)
	}
	for i := 0; i < 3; i++ {
		n, err := strconv.Atoi(parts[i])
		if err != nil {
			return out, fmt.Errorf("malformed version %q: %w", v, err)
		}
		out[i] = n
	}
	return out, nil
}

func checkSQLiteVersion(v string) error {
	got, err := parseSQLiteVersion(v)
	if err != nil {
		return fmt.Errorf("store: parse sqlite version %q: %w", v, err)
	}
	want, err := parseSQLiteVersion(MinSQLiteVersion)
	if err != nil {
		return fmt.Errorf("store: parse minimum sqlite version: %w", err)
	}
	for i := 0; i < 3; i++ {
		if got[i] > want[i] {
			return nil
		}
		if got[i] < want[i] {
			return fmt.Errorf("%w: got %s, need >= %s", ErrSQLiteTooOld, v, MinSQLiteVersion)
		}
	}
	return nil
}

func verifyPragmas(ctx context.Context, db *sql.DB, label string) error {
	var journal string
	if err := db.QueryRowContext(ctx, "PRAGMA journal_mode").Scan(&journal); err != nil {
		return fmt.Errorf("store: %s PRAGMA journal_mode: %w", label, err)
	}
	if !strings.EqualFold(journal, "wal") {
		return fmt.Errorf("store: %s PRAGMA journal_mode = %q, want \"wal\"", label, journal)
	}
	checks := []struct {
		pragma string
		want   int
	}{
		{"foreign_keys", 1},
		{"synchronous", 1},
		{"busy_timeout", 5000},
		{"temp_store", 2},
	}
	for _, c := range checks {
		var got int
		if err := db.QueryRowContext(ctx, "PRAGMA "+c.pragma).Scan(&got); err != nil {
			return fmt.Errorf("store: %s PRAGMA %s: %w", label, c.pragma, err)
		}
		if got != c.want {
			return fmt.Errorf("store: %s PRAGMA %s = %d, want %d", label, c.pragma, got, c.want)
		}
	}
	return nil
}

func checkSchemaVersion(v int, where string) error {
	if v == schemaVersion {
		return nil
	}
	if v > schemaVersion {
		return fmt.Errorf("store: database schema version %d is newer than supported version %d%s", v, schemaVersion, where)
	}
	if v != 0 {
		return fmt.Errorf("store: unsupported database schema version %d%s", v, where)
	}
	return nil
}

func (s *Store) migrate(ctx context.Context) error {
	schemaSQL, err := schemaFS.ReadFile("schema/001_init.sql")
	if err != nil {
		return fmt.Errorf("store: read embedded schema: %w", err)
	}
	var current int
	if err := s.writer.QueryRowContext(ctx, "PRAGMA user_version").Scan(&current); err != nil {
		return fmt.Errorf("store: read user_version: %w", err)
	}
	if current == schemaVersion {
		return nil
	}
	if err := checkSchemaVersion(current, ""); err != nil {
		return err
	}
	if err := s.withImmediateTx(ctx, func(tx *sql.Tx) error {
		var inside int
		if err := tx.QueryRowContext(ctx, "PRAGMA user_version").Scan(&inside); err != nil {
			return fmt.Errorf("store: re-read user_version inside migration tx: %w", err)
		}
		if inside == schemaVersion {
			return nil
		}
		if err := checkSchemaVersion(inside, " inside migration tx"); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, string(schemaSQL)); err != nil {
			return fmt.Errorf("store: apply schema: %w", err)
		}
		if _, err := tx.ExecContext(ctx, fmt.Sprintf("PRAGMA user_version = %d", schemaVersion)); err != nil {
			return fmt.Errorf("store: set user_version: %w", err)
		}
		return nil
	}); err != nil {
		return fmt.Errorf("store: migrate: %w", err)
	}
	return nil
}

// withImmediateTx runs fn inside a write transaction started with BEGIN
// IMMEDIATE (via the writer DSN's _txlock=immediate). Callers must not perform
// external I/O inside fn.
func (s *Store) withImmediateTx(ctx context.Context, fn func(tx *sql.Tx) error) error {
	tx, err := s.writer.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("store: begin immediate tx: %w", err)
	}
	defer func() {
		_ = tx.Rollback()
	}()
	if err := fn(tx); err != nil {
		if rbErr := tx.Rollback(); rbErr != nil && !errors.Is(rbErr, sql.ErrTxDone) {
			return errors.Join(err, fmt.Errorf("store: rollback tx: %w", rbErr))
		}
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("store: commit tx: %w", err)
	}
	return nil
}

func (s *Store) SQLiteVersion() string {
	if s == nil {
		return ""
	}
	return s.ver
}

func (s *Store) Close() error {
	if s == nil {
		return nil
	}
	s.closeOnce.Do(func() {
		var errs []error
		if s.reader != nil {
			if err := s.reader.Close(); err != nil {
				errs = append(errs, fmt.Errorf("store: close reader: %w", err))
			}
		}
		if s.writer != nil {
			if err := s.writer.Close(); err != nil {
				errs = append(errs, fmt.Errorf("store: close writer: %w", err))
			}
		}
		s.closeErr = errors.Join(errs...)
	})
	return s.closeErr
}

// Fixed-width 9 fractional digits preserve chronological lexicographical ordering in SQLite.
func nowUTC() string {
	return time.Now().UTC().Format("2006-01-02T15:04:05.000000000Z")
}

func checkRowsAffected(res sql.Result, op string) error {
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("store: %s: rows affected: %w", op, err)
	}
	if n == 0 {
		return fmt.Errorf("store: %s: %w", op, ErrNotFound)
	}
	return nil
}

func nullStringPtr(ns sql.NullString) *string {
	if !ns.Valid {
		return nil
	}
	v := ns.String
	return &v
}

func nullIntPtr(ni sql.NullInt64) *int {
	if !ni.Valid {
		return nil
	}
	v := int(ni.Int64)
	return &v
}

func stringPtrNull(p *string) sql.NullString {
	if p == nil {
		return sql.NullString{}
	}
	return sql.NullString{String: *p, Valid: true}
}

func intPtrNull(p *int) sql.NullInt64 {
	if p == nil {
		return sql.NullInt64{}
	}
	return sql.NullInt64{Int64: int64(*p), Valid: true}
}
