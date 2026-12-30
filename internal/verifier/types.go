package verifier

import (
	"context"
	"time"

	"rail/internal/plan"
	"rail/internal/sandbox"
	"rail/internal/workspace"
)

// Outcome matches the attempts.outcome CHECK constraint in SQLite.
type Outcome string

const (
	OutcomePassed      Outcome = "passed"
	OutcomeFailed      Outcome = "failed"
	OutcomeNoChange    Outcome = "no_change"
	OutcomeFlaky       Outcome = "flaky"
	OutcomeInfraError  Outcome = "infra_error"
	OutcomeBlocked     Outcome = "blocked"
	OutcomeReset       Outcome = "reset"
	OutcomeInterrupted Outcome = "interrupted"
)

// Pause reason constants emitted by the verifier, worker, and coordinator.
const (
	PausePreEditAlreadyPassed   = "pre_edit_already_passed"
	PauseScopeViolation         = "scope_violation"
	PauseMidVerificationDrift   = "mid_verification_drift"
	PauseInfraUnavailable       = "infra_unavailable"
	PauseFlakyTestDetected      = "flaky_test_detected"
	PauseOracleConflict         = "oracle_conflict"
	PauseIdleLoop               = "idle_loop"
	PauseNoChangeLoop           = "no_change_loop"
	PauseMaxAttemptsExhausted   = "max_attempts_exhausted"
	PauseWorkerBlocked          = "worker_blocked"
	PauseInterrupted            = "interrupted"
	PauseInitFailed             = "init_failed"
	PauseMaxStepsReached        = "max_steps_reached"
	PauseStepBudgetExceeded     = "step_budget_exceeded"
	PauseCommitFailed           = "commit_failed"
	PauseWallBudgetExceeded     = "wall_budget_exceeded"
	PauseReconciliationMismatch = "reconciliation_mismatch"
)

// Default bounded output and tail sizes.
const (
	DefaultErrorTailBytes = 4096      // <= ~1,200 tokens for persisted reports and escalation packets
	MaxVerifyOutputBytes  = 16 * 1024 // <= 16 KB delivered to the live worker verify tool
)

// GateResult summarizes one pre-edit or verification gate invocation.
type GateResult struct {
	Outcome          Outcome           `json:"outcome"`
	PauseReason      string            `json:"pause_reason,omitempty"`
	CandidateHash    string            `json:"candidate_hash,omitempty"`
	ChangedPaths     []string          `json:"changed_paths,omitempty"`
	CommandArgv      []string          `json:"command_argv,omitempty"`
	ExitCode         int               `json:"exit_code"`
	Stdout           string            `json:"-"`
	Stderr           string            `json:"-"`
	TimedOut         bool              `json:"timed_out,omitempty"`
	OOMKilled        bool              `json:"oom_killed,omitempty"`
	Signal           string            `json:"signal,omitempty"`
	ErrorHash        string            `json:"error_hash,omitempty"`
	ErrorTail        string            `json:"error_tail,omitempty"`
	ScopeViolations  []string          `json:"scope_violations,omitempty"`
	DriftedPaths     []string          `json:"drifted_paths,omitempty"`
	FromCache        bool              `json:"from_cache,omitempty"`
	Duration         time.Duration     `json:"duration"`
	RegressionRan    bool              `json:"regression_ran,omitempty"`
	ProtectedHashes  map[string]string `json:"protected_hashes,omitempty"`
	ControlProbeNote string            `json:"control_probe_note,omitempty"`
}

// CachedAttemptLookup queries persistent storage for an identical
// (assignment_hash, candidate_hash) verification result.
type CachedAttemptLookup func(ctx context.Context, assignmentHash, candidateHash string) (*GateResult, bool, error)

// Config wires a Verifier for a single active step.
type Config struct {
	WorktreeRoot   *workspace.Root
	Policy         *plan.PolicyEngine
	Step           plan.Step
	AssignmentHash string
	CheckpointSHA  string
	CacheDir       string
	ExcludePaths   map[string]bool
	Sandbox        sandbox.Runner
	Limits         sandbox.Limits
	LookupCache    CachedAttemptLookup
}
