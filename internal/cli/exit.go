package cli

// Semantic exit codes defined by docs/plan.md.
const (
	ExitOK          = 0
	ExitPaused      = 2
	ExitInvalidPlan = 3
	ExitInfra       = 4
	ExitBudget      = 5
	ExitInterrupted = 130

	maxStdoutBytes = 12 * 1024
)

type exitError struct {
	code int
	err  error
}

func (e *exitError) Error() string { return e.err.Error() }
func (e *exitError) Unwrap() error { return e.err }
