package sandbox

import (
	"context"
	"errors"
	"time"
)

var (
	// ErrSandboxUnavailable indicates neither bubblewrap nor Landlock+seccomp is usable.
	ErrSandboxUnavailable = errors.New("no supported Linux sandbox backend available")
	// ErrInvalidRequest indicates an ExecRequest failed validation.
	ErrInvalidRequest = errors.New("invalid sandbox execution request")
	// ErrInvalidEnv indicates a caller-supplied environment variable is forbidden or malformed.
	ErrInvalidEnv = errors.New("invalid sandbox environment variable")
	// ErrSeccompFailed indicates seccomp-bpf filter construction or loading failed.
	ErrSeccompFailed = errors.New("seccomp filter error")
	// ErrLandlockFailed indicates Landlock probing or enforcement failed.
	ErrLandlockFailed = errors.New("landlock enforcement error")
	// ErrBwrapFailed indicates bubblewrap execution setup failed.
	ErrBwrapFailed = errors.New("bubblewrap execution error")
)

const (
	// DefaultCPUQuotaPercent limits sandboxed processes to 200% CPU (2 cores).
	DefaultCPUQuotaPercent = 200
	// DefaultMemoryHighBytes sets the soft cgroup v2 memory throttle at 3 GiB.
	DefaultMemoryHighBytes int64 = 3 << 30
	// DefaultMemoryMaxBytes sets the hard cgroup v2 memory cap at 4 GiB.
	DefaultMemoryMaxBytes int64 = 4 << 30
	// DefaultTasksMax caps concurrent PIDs/threads inside the scope.
	DefaultTasksMax = 256
	// DefaultMaxOutputBytes caps captured stdout and stderr per stream (4 MiB).
	DefaultMaxOutputBytes = 4 << 20
	// DefaultTimeout bounds sandbox execution when no explicit timeout is supplied.
	DefaultTimeout = 120 * time.Second
	// DefaultSafePATH is the minimal POSIX PATH injected into the sandbox.
	DefaultSafePATH = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
)

// Backend identifies the active Linux isolation mechanism.
type Backend string

const (
	BackendNone     Backend = "none"
	BackendBwrap    Backend = "bwrap"
	BackendLandlock Backend = "landlock"
)

// Limits specifies cgroup v2 and wall-clock resource bounds for a sandbox execution.
type Limits struct {
	CPUQuotaPercent int
	MemoryHighBytes int64
	MemoryMaxBytes  int64
	TasksMax        int
	Timeout         time.Duration
}

// DefaultLimits returns the standard resource limits from the architecture spec.
func DefaultLimits() Limits {
	return Limits{
		CPUQuotaPercent: DefaultCPUQuotaPercent,
		MemoryHighBytes: DefaultMemoryHighBytes,
		MemoryMaxBytes:  DefaultMemoryMaxBytes,
		TasksMax:        DefaultTasksMax,
		Timeout:         DefaultTimeout,
	}
}

func (l Limits) withDefaults() Limits {
	d := DefaultLimits()
	if l.CPUQuotaPercent <= 0 {
		l.CPUQuotaPercent = d.CPUQuotaPercent
	}
	if l.MemoryHighBytes <= 0 {
		l.MemoryHighBytes = d.MemoryHighBytes
	}
	if l.MemoryMaxBytes <= 0 {
		l.MemoryMaxBytes = d.MemoryMaxBytes
	}
	if l.MemoryHighBytes > l.MemoryMaxBytes {
		l.MemoryHighBytes = l.MemoryMaxBytes
	}
	if l.TasksMax <= 0 {
		l.TasksMax = d.TasksMax
	}
	if l.Timeout <= 0 {
		l.Timeout = d.Timeout
	}
	return l
}

// ExecRequest describes a single isolated command execution.
// Either SnapshotFD (> 0) or SnapshotDir must be provided.
type ExecRequest struct {
	Argv           []string
	SnapshotDir    string
	SnapshotFD     int
	CacheDir       string
	Env            map[string]string
	Limits         Limits
	MaxOutputBytes int
	// WritableOverlay mounts /workspace as an ephemeral tmpfs-backed overlayfs
	// over the immutable snapshot when supported (bwrap --overlay-src/--tmp-overlay).
	// Snapshot bytes on the host are never modified and all writes are discarded on exit.
	// Defaults to false (strict read-only --ro-bind-fd /workspace).
	WritableOverlay bool
	// DisposableSnapshot indicates the snapshot directory is owned exclusively by
	// this execution and may be mutated directly when WritableOverlay is true on
	// backends without overlayfs (e.g. Landlock), avoiding a full directory clone.
	DisposableSnapshot bool
}

// ExecResult contains the outcome and bounded output streams of an isolated command.
type ExecResult struct {
	ExitCode  int
	Stdout    string
	Stderr    string
	TimedOut  bool
	OOMKilled bool
	Signal    string
	Backend   Backend
	Duration  time.Duration
}

func outcomeToExecResult(outcome execOutcome, backend Backend) ExecResult {
	return ExecResult{
		ExitCode:  outcome.exitCode,
		Stdout:    outcome.stdout,
		Stderr:    outcome.stderr,
		TimedOut:  outcome.timedOut,
		OOMKilled: outcome.oomKilled,
		Signal:    outcome.signal,
		Backend:   backend,
		Duration:  outcome.duration,
	}
}

// ProbeStatus represents the result level of a single environment readiness probe.
type ProbeStatus string

const (
	StatusPass ProbeStatus = "pass"
	StatusWarn ProbeStatus = "warn"
	StatusFail ProbeStatus = "fail"
)

// ProbeCheck reports the outcome of one environment probe in `rail check-env`.
type ProbeCheck struct {
	Name    string      `json:"name"`
	Status  ProbeStatus `json:"status"`
	Message string      `json:"message"`
	Detail  string      `json:"detail,omitempty"`
}

// ProbeReport aggregates all environment readiness checks and the selected backend.
type ProbeReport struct {
	Checks          []ProbeCheck `json:"checks"`
	SelectedBackend Backend      `json:"selected_backend"`
	BwrapVersion    string       `json:"bwrap_version,omitempty"`
	LandlockABI     int          `json:"landlock_abi"`
	HasCgroupV2     bool         `json:"has_cgroup_v2"`
	HasOpenat2      bool         `json:"has_openat2"`
	OK              bool         `json:"ok"`
}

// Runner executes commands inside an isolated Linux sandbox backend.
type Runner interface {
	ExecIsolated(ctx context.Context, req ExecRequest) (ExecResult, error)
	Backend() Backend
	Close() error
}
