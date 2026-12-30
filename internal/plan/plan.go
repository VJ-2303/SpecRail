package plan

import "errors"

// SchemaVersion is the only supported plan.json schema version.
const SchemaVersion = 1

// DefaultMaxOracleBytes caps combined oracle_tests content as a safety bound
// against accidentally embedding full test suites (plan.md recommends 300-800 tokens).
const DefaultMaxOracleBytes = 64 * 1024

// Sentinel errors returned by plan validation and PolicyEngine.
var (
	ErrInvalidPlan         = errors.New("invalid plan")
	ErrProtectedPath       = errors.New("path is protected")
	ErrOutsideAllowlist    = errors.New("path is outside writable_globs")
	ErrInvalidPath         = errors.New("invalid relative path")
	ErrInvalidGlob         = errors.New("invalid glob pattern")
	ErrResumeImmutableStep = errors.New("completed step cannot be modified on resume")
)

// Plan is the strict plan.json contract produced by the Cloud Planner.
type Plan struct {
	SchemaVersion int           `json:"schema_version"`
	RequestID     string        `json:"request_id"`
	BaseCommit    string        `json:"base_commit"`
	Goal          string        `json:"goal"`
	Context       []ContextItem `json:"context,omitempty"`
	Steps         []Step        `json:"steps"`
}

// ContextItem attaches a concise factual claim and its source reference.
type ContextItem struct {
	Statement string `json:"statement"`
	Source    string `json:"source"`
}

// OracleTest defines an optional high-signal test file materialized read-only
// before the Pre-Edit Red-before-Green gate.
type OracleTest struct {
	Path    string `json:"path"`
	Content string `json:"content"`
}

// Step describes a single coarse-grained execution contract for the local worker.
type Step struct {
	ID             string            `json:"id"`
	Objective      string            `json:"objective"`
	Interfaces     []string          `json:"interfaces"`
	Invariants     []string          `json:"invariants"`
	WritableGlobs  []string          `json:"writable_globs"`
	ProtectedGlobs []string          `json:"protected_globs,omitempty"`
	VerifyCmd      []string          `json:"verify_cmd"`
	RegressionCmd  []string          `json:"regression_cmd,omitempty"`
	Env            map[string]string `json:"env,omitempty"`
	OracleTests    []OracleTest      `json:"oracle_tests,omitempty"`
}
