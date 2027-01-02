package cli

import (
	"bufio"
	"context"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/alecthomas/kong"

	"rail/internal/config"
	"rail/internal/inference"
	"rail/internal/plan"
	"rail/internal/qualify"
	"rail/internal/redact"
	"rail/internal/sandbox"
	"rail/internal/store"
	"rail/internal/workspace"
)

// Root defines the 6 rail subcommands using kong declarative struct tags.
type Root struct {
	Run      RunCmd      `cmd:"" help:"Run a plan.json contract in an isolated worktree."`
	Resume   ResumeCmd   `cmd:"" help:"Resume a paused or checkpointed run."`
	Inspect  InspectCmd  `cmd:"" help:"Inspect paginated run diffs and attempt logs."`
	CheckEnv CheckEnvCmd `cmd:"" name:"check-env" help:"Run Linux sandbox and inference endpoint readiness probes."`
	Qualify  QualifyCmd  `cmd:"" help:"Run the built-in disposable-repo qualification suite."`
	Schema   SchemaCmd   `cmd:"" help:"Print the canonical JSON Schema for plan.json."`
}

type RunCmd struct {
	Plan       string        `arg:"" help:"Path to plan.json."`
	JSON       bool          `help:"Emit machine-readable JSON summary to stdout."`
	WallBudget time.Duration `name:"wall-budget" default:"100s" help:"Foreground wall-clock budget per slice."`
	MaxSteps   int           `name:"max-steps" default:"0" help:"Maximum steps to execute in this invocation (0 = all)."`
}

type ResumeCmd struct {
	RunID        string        `arg:"" help:"Run ID to resume."`
	Plan         string        `help:"Optional updated plan.json (completed steps are immutable)."`
	ExtendBudget float64       `name:"extend-budget" default:"0" help:"Additional active seconds to grant the active step."`
	WallBudget   time.Duration `name:"wall-budget" default:"100s" help:"Foreground wall-clock budget per slice."`
	JSON         bool          `help:"Emit machine-readable JSON summary to stdout."`
}

type InspectCmd struct {
	RunID    string `arg:"" optional:"" help:"Run ID to inspect (omit to list recent runs)."`
	Page     int    `default:"1" help:"1-indexed page number."`
	PageSize int    `name:"page-size" default:"120" help:"Lines per page."`
	Attempt  int    `default:"0" help:"Attempt number to inspect (0 = latest)."`
	Step     int    `default:"-1" help:"Step index to filter --attempt (-1 = any)."`
	JSON     bool   `help:"Emit machine-readable JSON payload to stdout."`
}

type CheckEnvCmd struct {
	JSON bool `help:"Emit machine-readable JSON report to stdout."`
}

type QualifyCmd struct {
	JSON bool `help:"Emit machine-readable JSON report to stdout."`
}

type SchemaCmd struct{}

// Execute parses args and runs the selected subcommand, returning the semantic exit code.
func Execute(args []string) int {
	return ExecuteIO(args, os.Stdout, os.Stderr)
}

// ExecuteIO parses args using explicit stdout/stderr writers for testability.
func ExecuteIO(args []string, stdout, stderr io.Writer) int {
	var root Root
	var parseExit int
	parser, err := kong.New(&root,
		kong.Name("rail"),
		kong.Description("Deterministic Linux-native hybrid coding harness."),
		kong.Writers(stdout, stderr),
		kong.Exit(func(code int) {
			parseExit = code
			panic(exitError{})
		}),
	)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "rail init error: %v\n", err)
		return ExitInfra
	}

	var kctx *kong.Context
	func() {
		defer func() {
			if r := recover(); r != nil {
				if _, ok := r.(exitError); !ok {
					panic(r)
				}
			}
		}()
		kctx, err = parser.Parse(args)
	}()
	if kctx == nil {
		if parseExit == 0 && err == nil {
			return ExitOK
		}
		if err != nil {
			if wantsJSON(args) {
				return emitResult(true, ExitInvalidPlan, RunSummary{
					Status:   "invalid_args",
					ExitCode: ExitInvalidPlan,
					Errors:   []string{err.Error()},
				}, redact.NewFromEnv(), stdout, stderr)
			}
			_, _ = fmt.Fprintf(stderr, "error: %v\n", err)
			return ExitInvalidPlan
		}
		return parseExit
	}

	sigCtx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	switch kctx.Command() {
	case "schema":
		return runSchema(stdout, stderr)
	case "check-env":
		return runCheckEnv(sigCtx, root.CheckEnv, stdout, stderr)
	case "qualify":
		return runQualify(sigCtx, root.Qualify, stdout, stderr)
	case "inspect", "inspect <run-id>":
		return runInspect(sigCtx, root.Inspect, stdout, stderr)
	case "run <plan>":
		return runPlanCmd(sigCtx, root.Run, stdout, stderr)
	case "resume <run-id>":
		return runResumeCmd(sigCtx, root.Resume, stdout, stderr)
	default:
		_, _ = fmt.Fprintf(stderr, "unknown command: %s\n", kctx.Command())
		return ExitInvalidPlan
	}
}

func wantsJSON(args []string) bool {
	for _, a := range args {
		if a == "--" {
			return false
		}
		if a == "--json" || a == "--json=true" {
			return true
		}
	}
	return false
}

func runSchema(stdout, stderr io.Writer) int {
	raw, err := plan.SchemaJSON()
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "error: %v\n", err)
		return ExitInfra
	}
	_, _ = stdout.Write(raw)
	return ExitOK
}

func loadConfigForRepo(repoRoot string) (*config.Config, error) {
	cfgPath, err := config.DefaultConfigPath()
	if err != nil {
		return nil, err
	}
	return config.Load(cfgPath, repoRoot)
}

func runCheckEnv(ctx context.Context, cmd CheckEnvCmd, stdout, stderr io.Writer) int {
	cfgPath, cfgPathErr := config.DefaultConfigPath()
	var cfg *config.Config
	var cfgErr error
	if cfgPathErr != nil {
		cfgErr = cfgPathErr
	} else {
		cfg, cfgErr = config.Load(cfgPath, "")
	}
	cacheBase, cacheErr := config.CacheBaseDir()
	cacheMax := int64(config.DefaultCacheMaxBytes)
	var apiKey string
	var infProbe func(context.Context) sandbox.ProbeCheck
	if cfgErr == nil && cfg != nil {
		cacheMax = cfg.Budgets.CacheMaxBytes
		var keyErr error
		apiKey, keyErr = cfg.ResolveAPIKey()
		if keyErr != nil {
			infProbe = func(_ context.Context) sandbox.ProbeCheck {
				return sandbox.ProbeCheck{
					Name:    "inference_probe",
					Status:  sandbox.StatusFail,
					Message: keyErr.Error(),
				}
			}
		} else if client, err := newInferenceClient(cfg, apiKey); err != nil {
			infProbe = func(_ context.Context) sandbox.ProbeCheck {
				return sandbox.ProbeCheck{
					Name:    "inference_probe",
					Status:  sandbox.StatusFail,
					Message: "inference client init failed: " + err.Error(),
				}
			}
		} else {
			infProbe = qualify.NewInferenceProbe(client)
		}
	} else {
		infProbe = func(_ context.Context) sandbox.ProbeCheck {
			msg := "config unavailable"
			if cfgErr != nil {
				msg += ": " + cfgErr.Error()
			}
			return sandbox.ProbeCheck{
				Name:    "inference_probe",
				Status:  sandbox.StatusFail,
				Message: msg,
			}
		}
	}

	redactor := redact.NewFromEnv(apiKey)
	if cacheErr != nil {
		return emitResult(cmd.JSON, ExitInfra, RunSummary{Status: "infra_error", ExitCode: ExitInfra, Message: cacheErr.Error()}, redactor, stdout, stderr)
	}

	report := sandbox.ProbeEnv(ctx, cacheBase, cacheMax, infProbe)
	report.Checks = append(report.Checks,
		probeHostTools(),
		probeConfigFile(cfgPath, cfgErr),
		probeSQLiteVersion(),
	)
	report.OK = report.SelectedBackend != sandbox.BackendNone
	for _, ch := range report.Checks {
		if ch.Status == sandbox.StatusFail {
			report.OK = false
			break
		}
	}

	exitCode := ExitOK
	if ctx.Err() != nil {
		exitCode = ExitInterrupted
	} else if !report.OK {
		exitCode = ExitInfra
	}

	if cmd.JSON {
		raw, err := marshalBoundedJSONWithExit(report, exitCode, redactor)
		if err != nil {
			_, _ = fmt.Fprintf(stderr, "error: %s\n", redactor.RedactString(err.Error()))
			return ExitInfra
		}
		_, _ = stdout.Write(raw)
	} else {
		for _, ch := range report.Checks {
			msg := redactor.RedactString(ch.Message)
			if ch.Detail != "" && (ch.Status == sandbox.StatusFail || ch.Status == sandbox.StatusWarn || (ch.Status == sandbox.StatusPass && ch.Name == "inference_probe")) {
				msg += " (" + redactor.RedactString(ch.Detail) + ")"
			}
			_, _ = fmt.Fprintf(stdout, "[%s] %s: %s\n", strings.ToUpper(string(ch.Status)), ch.Name, msg)
		}
		_, _ = fmt.Fprintf(stdout, "selected_backend=%s ok=%t\n", report.SelectedBackend, report.OK)
	}
	return exitCode
}

func probeHostTools() sandbox.ProbeCheck {
	tools := []string{"git", "rg"}
	var found, missing []string
	for _, tool := range tools {
		p, err := exec.LookPath(tool)
		if err != nil {
			missing = append(missing, tool)
		} else {
			found = append(found, tool+"="+p)
		}
	}
	if len(missing) > 0 {
		return sandbox.ProbeCheck{
			Name:    "host_tools",
			Status:  sandbox.StatusFail,
			Message: "missing required host tool(s): " + strings.Join(missing, ", "),
			Detail:  strings.Join(found, ", "),
		}
	}
	// git --end-of-options requires >= 2.24; --pathspec-from-file/--pathspec-file-nul require >= 2.25.
	verOut, err := exec.Command("git", "--version").Output()
	if err != nil {
		return sandbox.ProbeCheck{
			Name:    "host_tools",
			Status:  sandbox.StatusFail,
			Message: "failed to query git version: " + err.Error(),
			Detail:  strings.Join(found, ", "),
		}
	}
	maj, minV, ok := parseGitVersion(string(verOut))
	if !ok || (maj < 2 || (maj == 2 && minV < 25)) {
		return sandbox.ProbeCheck{
			Name:    "host_tools",
			Status:  sandbox.StatusFail,
			Message: fmt.Sprintf("git >= 2.25 required (got %q)", strings.TrimSpace(string(verOut))),
			Detail:  strings.Join(found, ", "),
		}
	}
	return sandbox.ProbeCheck{
		Name:    "host_tools",
		Status:  sandbox.StatusPass,
		Message: fmt.Sprintf("git %d.%d and rg available", maj, minV),
		Detail:  strings.Join(found, ", "),
	}
}

func parseGitVersion(s string) (maj, minV int, ok bool) {
	fields := strings.Fields(s)
	for _, f := range fields {
		if len(f) == 0 || f[0] < '0' || f[0] > '9' {
			continue
		}
		parts := strings.Split(f, ".")
		if len(parts) >= 2 {
			if _, err := fmt.Sscanf(parts[0]+"."+parts[1], "%d.%d", &maj, &minV); err == nil {
				return maj, minV, true
			}
		}
	}
	return 0, 0, false
}

func probeConfigFile(cfgPath string, cfgErr error) sandbox.ProbeCheck {
	if cfgErr != nil {
		return sandbox.ProbeCheck{
			Name:    "config_file",
			Status:  sandbox.StatusFail,
			Message: cfgErr.Error(),
			Detail:  cfgPath,
		}
	}
	return sandbox.ProbeCheck{
		Name:    "config_file",
		Status:  sandbox.StatusPass,
		Message: cfgPath,
	}
}

func probeSQLiteVersion() sandbox.ProbeCheck {
	stateDir, err := config.StateDir()
	if err != nil {
		return sandbox.ProbeCheck{
			Name:    "sqlite_version",
			Status:  sandbox.StatusFail,
			Message: "resolve state dir: " + err.Error(),
		}
	}
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		return sandbox.ProbeCheck{
			Name:    "sqlite_version",
			Status:  sandbox.StatusFail,
			Message: "create state dir: " + err.Error(),
		}
	}
	tmp, err := os.MkdirTemp(stateDir, ".rail-sqlite-probe-*")
	if err != nil {
		return sandbox.ProbeCheck{
			Name:    "sqlite_version",
			Status:  sandbox.StatusFail,
			Message: "create probe dir in state dir: " + err.Error(),
		}
	}
	defer func() { _ = os.RemoveAll(tmp) }()
	if root, rerr := workspace.OpenRoot(tmp); rerr != nil {
		return sandbox.ProbeCheck{
			Name:    "sqlite_version",
			Status:  sandbox.StatusFail,
			Message: "openat2 failed on state dir: " + rerr.Error(),
			Detail:  stateDir,
		}
	} else {
		_ = root.Close()
	}
	db, err := store.Open(filepath.Join(tmp, "probe.db"))
	if err != nil {
		return sandbox.ProbeCheck{
			Name:    "sqlite_version",
			Status:  sandbox.StatusFail,
			Message: err.Error(),
			Detail:  "required >= " + store.MinSQLiteVersion + " (" + stateDir + ")",
		}
	}
	ver := db.SQLiteVersion()
	_ = db.Close()
	return sandbox.ProbeCheck{
		Name:    "sqlite_version",
		Status:  sandbox.StatusPass,
		Message: fmt.Sprintf("sqlite %s (>= %s) + WAL/openat2 ok in state dir", ver, store.MinSQLiteVersion),
	}
}

func runQualify(ctx context.Context, cmd QualifyCmd, stdout, stderr io.Writer) int {
	baseRedactor := redact.NewFromEnv()
	cfg, err := loadConfigForRepo("")
	if err != nil {
		return emitResult(cmd.JSON, ExitInfra, RunSummary{Status: "infra_error", ExitCode: ExitInfra, Message: err.Error()}, baseRedactor, stdout, stderr)
	}
	apiKey, err := cfg.ResolveAPIKey()
	if err != nil {
		return emitResult(cmd.JSON, ExitInfra, RunSummary{Status: "infra_error", ExitCode: ExitInfra, Message: err.Error()}, baseRedactor, stdout, stderr)
	}
	redactor := redact.NewFromEnv(apiKey)
	client, err := newInferenceClient(cfg, apiKey)
	if err != nil {
		return emitResult(cmd.JSON, ExitInfra, RunSummary{Status: "infra_error", ExitCode: ExitInfra, Message: err.Error()}, redactor, stdout, stderr)
	}
	cacheBase, err := config.CacheBaseDir()
	if err != nil {
		return emitResult(cmd.JSON, ExitInfra, RunSummary{Status: "infra_error", ExitCode: ExitInfra, Message: err.Error()}, redactor, stdout, stderr)
	}
	rep := qualify.Run(ctx, qualify.Config{
		Client:           client,
		ModelID:          cfg.Inference.ModelID,
		CacheBaseDir:     cacheBase,
		CacheMaxBytes:    cfg.Budgets.CacheMaxBytes,
		Attempt1Effort:   inference.ReasoningEffort(cfg.Inference.Attempt1ReasoningEffort),
		RetryEffort:      inference.ReasoningEffort(cfg.Inference.RetryReasoningEffort),
		MaxIdleTurns:     cfg.Budgets.MaxIdleTurns,
		MaxOutputTokens:  cfg.Inference.MaxOutputTokens,
		ContextWindow:    cfg.Inference.ContextWindow,
		PreserveThinking: cfg.Inference.PreserveThinking,
		OnProgress: func(msg string) {
			_, _ = fmt.Fprintln(stderr, redactor.RedactString(msg))
		},
	})
	exitCode := ExitOK
	if ctx.Err() != nil {
		exitCode = ExitInterrupted
	} else if !rep.OK {
		exitCode = ExitInfra
	}
	if cmd.JSON {
		raw, err := marshalBoundedJSONWithExit(rep, exitCode, redactor)
		if err != nil {
			_, _ = fmt.Fprintf(stderr, "error: %s\n", redactor.RedactString(err.Error()))
			return ExitInfra
		}
		_, _ = stdout.Write(raw)
	} else {
		for _, ch := range rep.Checks {
			state := "FAIL"
			if ch.OK {
				state = "PASS"
			}
			_, _ = fmt.Fprintf(stdout, "[%s] %s: %s\n", state, ch.Name, redactor.RedactString(ch.Message))
		}
		_, _ = fmt.Fprintf(stdout, "backend=%s model=%s ok=%t elapsed_ms=%d\n",
			rep.Backend, redactor.RedactString(rep.Model), rep.OK, rep.ElapsedMS)
		if rep.Usage != nil {
			_, _ = fmt.Fprintf(stdout, "usage: turns=%d prompt=%d cached=%d (%.1f%%) completion=%d reasoning=%d source=%s elapsed_ms=%d\n",
				rep.Usage.Turns, rep.Usage.PromptTokens, rep.Usage.CachedTokens, rep.Usage.CacheHitPct,
				rep.Usage.CompletionTokens, rep.Usage.ReasoningTokens, rep.Usage.UsageSource, rep.Usage.ElapsedMS)
		}
	}
	return exitCode
}

func openCoordinatorForCWD(sigCtx context.Context, stderr io.Writer) (*coordinator, string, error) {
	cwd, _ := os.Getwd()
	repoRoot, rerr := workspace.RepoRoot(sigCtx, cwd)
	if rerr != nil {
		repoRoot = cwd
	}
	cfg, err := loadConfigForRepo(repoRoot)
	if err != nil {
		return nil, "", err
	}
	apiKey, err := cfg.ResolveAPIKey()
	if err != nil {
		return nil, "", err
	}
	red := redact.NewFromEnv(apiKey)
	coord, err := newCoordinator(cfg, apiKey, red, stderr)
	if err != nil {
		return nil, "", err
	}
	resolvedRepo := ""
	if rerr == nil {
		resolvedRepo = repoRoot
	}
	return coord, resolvedRepo, nil
}

func runPlanCmd(sigCtx context.Context, cmd RunCmd, stdout, stderr io.Writer) int {
	baseRedactor := redact.NewFromEnv()
	if cmd.WallBudget <= 0 {
		return emitResult(cmd.JSON, ExitInvalidPlan, RunSummary{Status: "invalid_plan", ExitCode: ExitInvalidPlan, Errors: []string{"--wall-budget must be > 0"}}, baseRedactor, stdout, stderr)
	}
	if cmd.MaxSteps < 0 {
		return emitResult(cmd.JSON, ExitInvalidPlan, RunSummary{Status: "invalid_plan", ExitCode: ExitInvalidPlan, Errors: []string{"--max-steps must be >= 0"}}, baseRedactor, stdout, stderr)
	}
	// Read and structurally validate plan.json before loading config/DB so
	// missing or invalid plans return exit 3 even on unconfigured hosts.
	rawPlan, err := os.ReadFile(cmd.Plan)
	if err != nil {
		return emitResult(cmd.JSON, ExitInvalidPlan, RunSummary{Status: "invalid_plan", ExitCode: ExitInvalidPlan, Errors: []string{err.Error()}}, baseRedactor, stdout, stderr)
	}
	p, ve := plan.ParseAndValidate(rawPlan)
	if ve != nil {
		return emitResult(cmd.JSON, ExitInvalidPlan, RunSummary{Status: "invalid_plan", ExitCode: ExitInvalidPlan, Errors: validationIssues(ve)}, baseRedactor, stdout, stderr)
	}

	coord, resolvedRepo, err := openCoordinatorForCWD(sigCtx, stderr)
	if err != nil {
		return emitResult(cmd.JSON, ExitInfra, RunSummary{Status: "infra_error", ExitCode: ExitInfra, Message: err.Error()}, baseRedactor, stdout, stderr)
	}
	defer func() { _ = coord.close() }()
	coord.wallBudget = cmd.WallBudget

	wallCtx, cancel := context.WithTimeout(sigCtx, cmd.WallBudget)
	defer cancel()

	code, payload := coord.runNewParsed(wallCtx, sigCtx, resolvedRepo, rawPlan, p, cmd.MaxSteps)
	return emitResult(cmd.JSON, code, payload, coord.redactor, stdout, stderr)
}

func runResumeCmd(sigCtx context.Context, cmd ResumeCmd, stdout, stderr io.Writer) int {
	baseRedactor := redact.NewFromEnv()
	if cmd.WallBudget <= 0 {
		return emitResult(cmd.JSON, ExitInvalidPlan, RunSummary{Status: "invalid_plan", ExitCode: ExitInvalidPlan, Errors: []string{"--wall-budget must be > 0"}}, baseRedactor, stdout, stderr)
	}
	if cmd.ExtendBudget < 0 || math.IsNaN(cmd.ExtendBudget) || math.IsInf(cmd.ExtendBudget, 0) || cmd.ExtendBudget > float64(config.MaxDurationSeconds) {
		return emitResult(cmd.JSON, ExitInvalidPlan, RunSummary{Status: "invalid_plan", ExitCode: ExitInvalidPlan, Errors: []string{fmt.Sprintf("--extend-budget must be a finite number in [0, %d]", config.MaxDurationSeconds)}}, baseRedactor, stdout, stderr)
	}
	coord, _, err := openCoordinatorForCWD(sigCtx, stderr)
	if err != nil {
		return emitResult(cmd.JSON, ExitInfra, RunSummary{Status: "infra_error", ExitCode: ExitInfra, Message: err.Error()}, baseRedactor, stdout, stderr)
	}
	defer func() { _ = coord.close() }()
	coord.wallBudget = cmd.WallBudget

	wallCtx, cancel := context.WithTimeout(sigCtx, cmd.WallBudget)
	defer cancel()

	code, payload := coord.resumeRun(wallCtx, sigCtx, cmd.RunID, cmd.Plan, cmd.ExtendBudget)
	return emitResult(cmd.JSON, code, payload, coord.redactor, stdout, stderr)
}

type inspectRunListItem struct {
	RunID         string `json:"run_id"`
	RequestID     string `json:"request_id"`
	Status        string `json:"status"`
	Branch        string `json:"branch"`
	BaseCommit    string `json:"base_commit"`
	CurrentCommit string `json:"current_commit"`
	Revision      int    `json:"revision"`
	ActiveStep    int    `json:"active_step_index"`
	PauseReason   string `json:"pause_reason,omitempty"`
	ExitCode      *int   `json:"exit_code,omitempty"`
	CreatedAt     string `json:"created_at"`
	UpdatedAt     string `json:"updated_at"`
}

type inspectStepItem struct {
	StepIndex        int     `json:"step_index"`
	StepID           string  `json:"step_id"`
	Status           string  `json:"status"`
	FailedAttempts   int     `json:"failed_attempts"`
	ActiveElapsedS   float64 `json:"active_elapsed_s"`
	BudgetExtensionS float64 `json:"budget_extension_s,omitempty"`
	AcceptedCommit   string  `json:"accepted_commit,omitempty"`
	LastErrorHash    string  `json:"last_error_hash,omitempty"`
}

type inspectAttemptItem struct {
	StepIndex  int    `json:"step_index"`
	AttemptNum int    `json:"attempt_num"`
	Effort     string `json:"effort"`
	Outcome    string `json:"outcome"`
	TurnsUsed  int    `json:"turns_used"`
	ErrorHash  string `json:"error_hash,omitempty"`
}

func stepIndexFromPK(stepPK string) int {
	i := strings.LastIndexByte(stepPK, ':')
	if i < 0 || i+1 >= len(stepPK) {
		return -1
	}
	n, err := strconv.Atoi(stepPK[i+1:])
	if err != nil {
		return -1
	}
	return n
}

func loadInspectSteps(ctx context.Context, db *store.Store, runRow *store.Run) []inspectStepItem {
	byIdx := make(map[int]store.StepState)
	maxIdx := -1
	for revNum := 1; revNum <= runRow.CurrentRevision; revNum++ {
		rev, err := db.GetPlanRevision(ctx, runRow.RunID, revNum)
		if err != nil {
			continue
		}
		states, err := db.ListStepStatesForRevision(ctx, runRow.RunID, rev.RevisionID)
		if err != nil {
			continue
		}
		for _, st := range states {
			byIdx[st.StepIndex] = st
			if st.StepIndex > maxIdx {
				maxIdx = st.StepIndex
			}
		}
	}
	if maxIdx < 0 {
		return nil
	}
	out := make([]inspectStepItem, 0, len(byIdx))
	for i := 0; i <= maxIdx; i++ {
		st, ok := byIdx[i]
		if !ok {
			continue
		}
		item := inspectStepItem{
			StepIndex:        st.StepIndex,
			StepID:           st.StepID,
			Status:           st.Status,
			FailedAttempts:   st.FailedAttempts,
			ActiveElapsedS:   math.Round(st.ActiveElapsedS*10) / 10,
			BudgetExtensionS: st.BudgetExtensionS,
		}
		if st.AcceptedCommit != nil {
			item.AcceptedCommit = *st.AcceptedCommit
		}
		if st.LastErrorHash != nil {
			item.LastErrorHash = *st.LastErrorHash
		}
		out = append(out, item)
	}
	return out
}

func runInspect(ctx context.Context, cmd InspectCmd, stdout, stderr io.Writer) int {
	var apiKey string
	if cfg, err := loadConfigForRepo(""); err == nil && cfg != nil {
		apiKey, _ = cfg.ResolveAPIKey()
	}
	redactor := redact.NewFromEnv(apiKey)

	if cmd.Attempt < 0 {
		return emitResult(cmd.JSON, ExitInvalidPlan, RunSummary{Status: "invalid_plan", ExitCode: ExitInvalidPlan, Errors: []string{"--attempt must be >= 0"}}, redactor, stdout, stderr)
	}
	if cmd.Step < -1 {
		return emitResult(cmd.JSON, ExitInvalidPlan, RunSummary{Status: "invalid_plan", ExitCode: ExitInvalidPlan, Errors: []string{"--step must be >= -1"}}, redactor, stdout, stderr)
	}

	dbPath, err := config.StateDBPath()
	if err != nil {
		return emitResult(cmd.JSON, ExitInfra, RunSummary{Status: "infra_error", ExitCode: ExitInfra, Message: err.Error()}, redactor, stdout, stderr)
	}
	if _, statErr := os.Stat(dbPath); statErr != nil {
		if errors.Is(statErr, os.ErrNotExist) {
			if cmd.RunID == "" {
				if !cmd.JSON {
					_, _ = fmt.Fprintln(stdout, "no runs found")
					return ExitOK
				}
				raw, merr := marshalBoundedInspectJSON(map[string]any{"runs": []inspectRunListItem{}}, redactor)
				if merr != nil {
					_, _ = fmt.Fprintf(stderr, "error: %s\n", redactor.RedactString(merr.Error()))
					return ExitInfra
				}
				_, _ = stdout.Write(raw)
				return ExitOK
			}
			return emitResult(cmd.JSON, ExitInvalidPlan, RunSummary{Status: "not_found", ExitCode: ExitInvalidPlan, Errors: []string{"no state database found at " + dbPath}}, redactor, stdout, stderr)
		}
		return emitResult(cmd.JSON, ExitInfra, RunSummary{Status: "infra_error", ExitCode: ExitInfra, Message: statErr.Error()}, redactor, stdout, stderr)
	}
	db, err := store.OpenReadOnly(dbPath)
	if err != nil {
		return emitResult(cmd.JSON, ExitInfra, RunSummary{Status: "infra_error", ExitCode: ExitInfra, Message: err.Error()}, redactor, stdout, stderr)
	}
	defer func() { _ = db.Close() }()

	if cmd.RunID == "" {
		runs, lerr := db.ListRuns(ctx, 20)
		if lerr != nil {
			return emitResult(cmd.JSON, ExitInfra, RunSummary{Status: "infra_error", ExitCode: ExitInfra, Message: lerr.Error()}, redactor, stdout, stderr)
		}
		items := make([]inspectRunListItem, 0, len(runs))
		for _, r := range runs {
			pr := ""
			if r.PauseReason != nil {
				pr = *r.PauseReason
			}
			items = append(items, inspectRunListItem{
				RunID:         r.RunID,
				RequestID:     r.RequestID,
				Status:        r.Status,
				Branch:        r.BranchName,
				BaseCommit:    r.BaseCommit,
				CurrentCommit: r.CurrentCommit,
				Revision:      r.CurrentRevision,
				ActiveStep:    r.ActiveStepIndex,
				PauseReason:   pr,
				ExitCode:      r.ExitCode,
				CreatedAt:     r.CreatedAt,
				UpdatedAt:     r.UpdatedAt,
			})
		}
		if !cmd.JSON {
			if len(items) == 0 {
				_, _ = fmt.Fprintln(stdout, "no runs found")
				return ExitOK
			}
			for _, it := range items {
				line := fmt.Sprintf("%s status=%s branch=%s step=%d updated=%s",
					redactor.RedactString(it.RunID), it.Status, redactor.RedactString(it.Branch), it.ActiveStep, it.UpdatedAt)
				if it.PauseReason != "" {
					line += " reason=" + redactor.RedactString(it.PauseReason)
				}
				_, _ = fmt.Fprintln(stdout, line)
			}
			return ExitOK
		}
		raw, merr := marshalBoundedInspectJSON(map[string]any{"runs": items}, redactor)
		if merr != nil {
			_, _ = fmt.Fprintf(stderr, "error: %s\n", redactor.RedactString(merr.Error()))
			return ExitInfra
		}
		_, _ = stdout.Write(raw)
		return ExitOK
	}

	runRow, err := db.GetRun(ctx, cmd.RunID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return emitResult(cmd.JSON, ExitInvalidPlan, RunSummary{Status: "not_found", ExitCode: ExitInvalidPlan, Errors: []string{err.Error()}}, redactor, stdout, stderr)
		}
		return emitResult(cmd.JSON, ExitInfra, RunSummary{Status: "infra_error", ExitCode: ExitInfra, Message: err.Error()}, redactor, stdout, stderr)
	}
	attempts, err := db.ListAttemptsForRun(ctx, cmd.RunID)
	if err != nil {
		return emitResult(cmd.JSON, ExitInfra, RunSummary{Status: "infra_error", ExitCode: ExitInfra, Message: err.Error()}, redactor, stdout, stderr)
	}
	steps := loadInspectSteps(ctx, db, runRow)
	usage := runUsageSummary(ctx, db, runRow.RunID, 0)

	var target *store.Attempt
	for i := len(attempts) - 1; i >= 0; i-- {
		a := &attempts[i]
		if cmd.Step >= 0 && stepIndexFromPK(a.StepPK) != cmd.Step {
			continue
		}
		if cmd.Attempt == 0 || a.AttemptNum == cmd.Attempt {
			target = a
			break
		}
	}
	if (cmd.Attempt > 0 || cmd.Step >= 0) && target == nil {
		var msg string
		switch {
		case len(attempts) == 0:
			msg = fmt.Sprintf("attempt %d not found (run %s has no attempts yet)", cmd.Attempt, cmd.RunID)
		case cmd.Step >= 0 && cmd.Attempt > 0:
			msg = fmt.Sprintf("attempt %d not found for step %d in run %s", cmd.Attempt, cmd.Step, cmd.RunID)
		case cmd.Step >= 0:
			msg = fmt.Sprintf("no attempts found for step %d in run %s", cmd.Step, cmd.RunID)
		default:
			msg = fmt.Sprintf("attempt %d not found for run %s", cmd.Attempt, cmd.RunID)
		}
		return emitResult(cmd.JSON, ExitInvalidPlan, RunSummary{
			RunID:    runRow.RunID,
			Status:   "not_found",
			ExitCode: ExitInvalidPlan,
			Errors:   []string{msg},
		}, redactor, stdout, stderr)
	}

	const maxAttemptIndex = 30
	startAtt := 0
	if len(attempts) > maxAttemptIndex {
		startAtt = len(attempts) - maxAttemptIndex
	}
	attemptIdx := make([]inspectAttemptItem, 0, len(attempts)-startAtt)
	for _, a := range attempts[startAtt:] {
		eh := ""
		if a.ErrorHash != nil {
			eh = *a.ErrorHash
			if len(eh) > 12 {
				eh = eh[:12]
			}
		}
		attemptIdx = append(attemptIdx, inspectAttemptItem{
			StepIndex:  stepIndexFromPK(a.StepPK),
			AttemptNum: a.AttemptNum,
			Effort:     a.ReasoningEffort,
			Outcome:    a.Outcome,
			TurnsUsed:  a.TurnsUsed,
			ErrorHash:  eh,
		})
	}

	pauseReason := ""
	if runRow.PauseReason != nil {
		pauseReason = *runRow.PauseReason
	}
	pauseSummary := ""
	if runRow.PauseSummary != nil {
		pauseSummary = clampBytes(redactor.RedactString(*runRow.PauseSummary), 1024)
	}

	page := max(cmd.Page, 1)
	pageSize := min(max(cmd.PageSize, 10), 400)
	var contentLines []string
	var totalLines int
	var totalPages int
	var reportExcerpt string
	var diffErrMsg, reportErrMsg string
	var selectedAttempt int
	var selectedOutcome string
	if target != nil {
		selectedAttempt = target.AttemptNum
		selectedOutcome = target.Outcome
		if target.DiffPath != nil && *target.DiffPath != "" {
			if pageLines, tot, rerr := readDiffPage(*target.DiffPath, page, pageSize); rerr == nil {
				totalLines = tot
				totalPages = (totalLines + pageSize - 1) / pageSize
				for i, line := range pageLines {
					pageLines[i] = redactor.RedactString(line)
				}
				contentLines = pageLines
			} else {
				diffErrMsg = redactor.RedactString(rerr.Error())
			}
		}
		if target.ReportPath != nil && *target.ReportPath != "" {
			if f, rerr := os.Open(*target.ReportPath); rerr == nil {
				raw, err := io.ReadAll(io.LimitReader(f, 64*1024))
				_ = f.Close()
				if err == nil {
					reportExcerpt = clampBytes(redactor.RedactString(string(raw)), 2048)
				} else {
					reportErrMsg = redactor.RedactString(err.Error())
				}
			} else {
				reportErrMsg = redactor.RedactString(rerr.Error())
			}
		}
	}

	diffExcerpt := strings.Join(contentLines, "\n")
	excerptTruncated := false
	if len(diffExcerpt) > 6000 {
		diffExcerpt = clampBytes(diffExcerpt, 6000)
		excerptTruncated = true
	}

	if !cmd.JSON {
		_, _ = fmt.Fprintf(stdout, "run_id=%s status=%s branch=%s base=%s current=%s rev=%d active_step=%d attempts=%d\n",
			redactor.RedactString(runRow.RunID), runRow.Status, redactor.RedactString(runRow.BranchName),
			shortSHA(runRow.BaseCommit), shortSHA(runRow.CurrentCommit),
			runRow.CurrentRevision, runRow.ActiveStepIndex, len(attempts))
		if pauseReason != "" || pauseSummary != "" {
			_, _ = fmt.Fprintf(stdout, "pause_reason=%s", redactor.RedactString(pauseReason))
			if pauseSummary != "" {
				_, _ = fmt.Fprintf(stdout, " pause_summary=%s", pauseSummary)
			}
			_, _ = fmt.Fprintln(stdout)
		}
		if usage != nil {
			_, _ = fmt.Fprintf(stdout, "usage: turns=%d prompt=%d cached=%d (%.1f%%) completion=%d reasoning=%d elapsed_ms=%d\n",
				usage.Turns, usage.PromptTokens, usage.CachedTokens, usage.CacheHitPct,
				usage.CompletionTokens, usage.ReasoningTokens, usage.ElapsedMS)
		}
		for _, st := range steps {
			line := fmt.Sprintf("  step[%d] %s status=%s failed=%d elapsed=%.1fs",
				st.StepIndex, redactor.RedactString(st.StepID), st.Status, st.FailedAttempts, st.ActiveElapsedS)
			if st.AcceptedCommit != "" {
				line += " commit=" + shortSHA(st.AcceptedCommit)
			}
			if st.LastErrorHash != "" {
				line += " err=" + st.LastErrorHash[:min(len(st.LastErrorHash), 12)]
			}
			_, _ = fmt.Fprintln(stdout, line)
		}
		for _, a := range attemptIdx {
			line := fmt.Sprintf("  attempt step=%d #%d (%s) -> %s turns=%d",
				a.StepIndex, a.AttemptNum, a.Effort, a.Outcome, a.TurnsUsed)
			if a.ErrorHash != "" {
				line += " err=" + a.ErrorHash
			}
			_, _ = fmt.Fprintln(stdout, line)
		}
		if target != nil {
			_, _ = fmt.Fprintf(stdout, "selected_attempt=%d outcome=%s page=%d/%d page_size=%d lines=%d\n",
				selectedAttempt, selectedOutcome, page, max(totalPages, 1), pageSize, totalLines)
		}
		if diffErrMsg != "" {
			_, _ = fmt.Fprintf(stdout, "diff_error: %s\n", diffErrMsg)
		}
		if reportErrMsg != "" {
			_, _ = fmt.Fprintf(stdout, "report_error: %s\n", reportErrMsg)
		}
		if diffExcerpt != "" {
			_, _ = fmt.Fprintln(stdout, diffExcerpt)
			if excerptTruncated {
				_, _ = fmt.Fprintln(stdout, "(diff excerpt truncated at 6000 bytes; narrow with --page-size)")
			}
		}
		if reportExcerpt != "" {
			_, _ = fmt.Fprintf(stdout, "report:\n%s\n", reportExcerpt)
		}
		return ExitOK
	}

	payload := map[string]any{
		"run_id":         runRow.RunID,
		"status":         runRow.Status,
		"branch":         runRow.BranchName,
		"base_commit":    runRow.BaseCommit,
		"current_commit": runRow.CurrentCommit,
		"revision":       runRow.CurrentRevision,
		"active_step":    runRow.ActiveStepIndex,
		"attempt_cnt":    len(attempts),
		"attempt_num":    selectedAttempt,
		"outcome":        selectedOutcome,
		"page":           page,
		"page_size":      pageSize,
		"total_lines":    totalLines,
		"total_pages":    totalPages,
		"diff_excerpt":   diffExcerpt,
		"report_excerpt": reportExcerpt,
	}
	if pauseReason != "" {
		payload["pause_reason"] = pauseReason
	}
	if pauseSummary != "" {
		payload["pause_summary"] = pauseSummary
	}
	if len(steps) > 0 {
		payload["steps"] = steps
	}
	if len(attemptIdx) > 0 {
		payload["attempts"] = attemptIdx
	}
	if usage != nil {
		payload["usage"] = usage
	}
	if excerptTruncated {
		payload["truncated"] = true
	}
	if diffErrMsg != "" {
		payload["diff_error"] = diffErrMsg
	}
	if reportErrMsg != "" {
		payload["report_error"] = reportErrMsg
	}
	raw, err := marshalBoundedInspectJSON(payload, redactor)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "error: %s\n", redactor.RedactString(err.Error()))
		return ExitInfra
	}
	_, _ = stdout.Write(raw)
	return ExitOK
}

// marshalBoundedInspectJSON keeps `rail inspect --json` strictly <= maxStdoutBytes
// by compacting and trimming bulky excerpts/lists instead of emitting a truncated
// RunSummary telling the caller to run `rail inspect`.
func marshalBoundedInspectJSON(payload map[string]any, redactor *redact.Redactor) ([]byte, error) {
	if redactor == nil {
		redactor = redact.NewFromEnv()
	}
	tryMarshal := func(multiline bool) ([]byte, bool, error) {
		var (
			raw []byte
			err error
		)
		if multiline {
			raw, err = jsonv2.Marshal(payload, jsontext.Multiline(true), jsontext.WithIndent("  "))
		} else {
			raw, err = jsonv2.Marshal(payload)
		}
		if err != nil {
			return nil, false, err
		}
		if len(raw)+1 <= maxStdoutBytes {
			red := redactor.RedactBytes(raw)
			if len(red)+1 <= maxStdoutBytes {
				return append(red, '\n'), true, nil
			}
		}
		return nil, false, nil
	}
	if out, ok, err := tryMarshal(true); err != nil || ok {
		return out, err
	}
	if out, ok, err := tryMarshal(false); err != nil || ok {
		return out, err
	}
	payload["truncated"] = true
	for _, limit := range []int{3000, 1500, 500, 0} {
		if d, ok := payload["diff_excerpt"].(string); ok {
			payload["diff_excerpt"] = clampBytes(d, limit)
		}
		if r, ok := payload["report_excerpt"].(string); ok {
			payload["report_excerpt"] = clampBytes(r, min(limit, 1000))
		}
		if p, ok := payload["pause_summary"].(string); ok && limit <= 500 {
			payload["pause_summary"] = clampBytes(p, max(limit, 200))
		}
		if out, ok, err := tryMarshal(false); err != nil || ok {
			return out, err
		}
	}
	if atts, ok := payload["attempts"].([]inspectAttemptItem); ok {
		for n := min(len(atts), 10); n >= 0; n /= 2 {
			if n == 0 {
				delete(payload, "attempts")
			} else {
				payload["attempts"] = atts[len(atts)-n:]
			}
			if out, ok, err := tryMarshal(false); err != nil || ok {
				return out, err
			}
			if n == 0 {
				break
			}
		}
	}
	if steps, ok := payload["steps"].([]inspectStepItem); ok {
		for n := min(len(steps), 10); n >= 0; n /= 2 {
			if n == 0 {
				delete(payload, "steps")
			} else {
				payload["steps"] = steps[:n]
			}
			if out, ok, err := tryMarshal(false); err != nil || ok {
				return out, err
			}
			if n == 0 {
				break
			}
		}
	}
	if runs, ok := payload["runs"].([]inspectRunListItem); ok {
		for n := len(runs) / 2; n >= 0; n /= 2 {
			payload["runs"] = runs[:n]
			if out, ok, err := tryMarshal(false); err != nil || ok {
				return out, err
			}
			if n == 0 {
				break
			}
		}
	}
	delete(payload, "diff_excerpt")
	delete(payload, "report_excerpt")
	delete(payload, "pause_summary")
	if out, ok, err := tryMarshal(false); err != nil || ok {
		return out, err
	}
	minimal, err := jsonv2.Marshal(RunSummary{
		Status:   "truncated",
		ExitCode: ExitOK,
		Message:  "inspect output exceeded 12KB stdout ceiling; narrow with --page-size or --step/--attempt",
	})
	if err != nil {
		return nil, err
	}
	return append(redactor.RedactBytes(minimal), '\n'), nil
}

// readDiffPage streams a diff file so inspect never allocates or redacts the entire
// file just to render one page.
func readDiffPage(diffPath string, page, pageSize int) ([]string, int, error) {
	const maxScanBytes = 8 << 20
	f, err := os.Open(diffPath)
	if err != nil {
		return nil, 0, err
	}
	defer func() { _ = f.Close() }()

	start := (page - 1) * pageSize
	end := start + pageSize
	var (
		lines      []string
		lineIdx    int
		totalLines int
		sawAny     bool
		endedNL    bool
	)
	br := bufio.NewReaderSize(io.LimitReader(f, maxScanBytes), 32*1024)
	for {
		line, rerr := br.ReadString('\n')
		if len(line) > 0 {
			sawAny = true
			endedNL = strings.HasSuffix(line, "\n")
			trimmed := strings.TrimSuffix(line, "\n")
			if lineIdx >= start && lineIdx < end {
				lines = append(lines, trimmed)
			}
			lineIdx++
			totalLines = lineIdx
		}
		if rerr != nil {
			if errors.Is(rerr, io.EOF) {
				break
			}
			return nil, 0, rerr
		}
	}
	if !sawAny {
		return []string{""}, 1, nil
	}
	if endedNL {
		totalLines++
		if lineIdx >= start && lineIdx < end {
			lines = append(lines, "")
		}
	}
	return lines, totalLines, nil
}

func shortSHA(sha string) string {
	return sha[:min(len(sha), 7)]
}

func emitResult(asJSON bool, exitCode int, payload any, redactor *redact.Redactor, stdout, stderr io.Writer) int {
	if redactor == nil {
		redactor = redact.NewFromEnv()
	}
	if asJSON {
		raw, err := marshalBoundedJSONWithExit(payload, exitCode, redactor)
		if err != nil {
			_, _ = fmt.Fprintf(stderr, "error: %s\n", redactor.RedactString(err.Error()))
			return ExitInfra
		}
		_, _ = stdout.Write(raw)
		return exitCode
	}
	switch v := payload.(type) {
	case RunSummary:
		_, _ = fmt.Fprintf(stdout, "status=%s exit_code=%d", v.Status, v.ExitCode)
		if v.RunID != "" {
			_, _ = fmt.Fprintf(stdout, " run_id=%s", redactor.RedactString(v.RunID))
		}
		if v.Branch != "" {
			_, _ = fmt.Fprintf(stdout, " branch=%s", redactor.RedactString(v.Branch))
		}
		if v.CurrentCommit != "" {
			_, _ = fmt.Fprintf(stdout, " commit=%s", shortSHA(v.CurrentCommit))
		}
		if v.TotalSteps > 0 {
			_, _ = fmt.Fprintf(stdout, " steps=%d/%d", v.ActiveStep, v.TotalSteps)
		}
		if v.PauseReason != "" {
			_, _ = fmt.Fprintf(stdout, " reason=%s", redactor.RedactString(v.PauseReason))
		}
		_, _ = fmt.Fprintln(stdout)
		if len(v.CommittedSHAs) > 0 {
			short := make([]string, len(v.CommittedSHAs))
			for i, sha := range v.CommittedSHAs {
				short[i] = shortSHA(sha)
			}
			_, _ = fmt.Fprintf(stdout, "commits=%d (%s)\n", len(v.CommittedSHAs), strings.Join(short, ","))
		}
		if v.Usage != nil {
			_, _ = fmt.Fprintf(stdout, "usage: turns=%d prompt=%d cached=%d (%.1f%%) completion=%d reasoning=%d elapsed_ms=%d\n",
				v.Usage.Turns, v.Usage.PromptTokens, v.Usage.CachedTokens, v.Usage.CacheHitPct,
				v.Usage.CompletionTokens, v.Usage.ReasoningTokens, v.Usage.ElapsedMS)
		}
		if v.Message != "" {
			_, _ = fmt.Fprintln(stdout, redactor.RedactString(v.Message))
		}
		for _, e := range v.Errors {
			_, _ = fmt.Fprintln(stdout, "  -", redactor.RedactString(e))
		}
		if v.NextCmd != "" {
			_, _ = fmt.Fprintf(stdout, "next=%s\n", redactor.RedactString(v.NextCmd))
		}
	case EscalationPacket:
		_, _ = fmt.Fprintf(stdout, "status=paused run_id=%s step=%s attempt=%d effort=%s reason=%s next=%s\n",
			redactor.RedactString(v.RunID), redactor.RedactString(v.StepID), v.AttemptNum, v.ReasoningEffort,
			redactor.RedactString(v.PauseReason), redactor.RedactString(v.NextCmd))
		if v.DiffStat != "" {
			_, _ = fmt.Fprintln(stdout, redactor.RedactString(v.DiffStat))
		}
		if v.Blocked != nil {
			_, _ = fmt.Fprintf(stdout, "blocked=%s: %s\n", redactor.RedactString(v.Blocked.Reason), redactor.RedactString(v.Blocked.Evidence))
		}
		if v.ErrorTail != "" {
			_, _ = fmt.Fprintln(stdout, redactor.RedactString(v.ErrorTail))
		}
	default:
		raw, err := marshalBoundedJSONWithExit(payload, exitCode, redactor)
		if err != nil {
			_, _ = fmt.Fprintf(stderr, "error: %s\n", redactor.RedactString(err.Error()))
			return ExitInfra
		}
		_, _ = stdout.Write(raw)
	}
	return exitCode
}
