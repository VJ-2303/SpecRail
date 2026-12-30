package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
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

// RunCmd executes `rail run`.
type RunCmd struct {
	Plan       string        `arg:"" help:"Path to plan.json."`
	JSON       bool          `help:"Emit machine-readable JSON summary to stdout."`
	WallBudget time.Duration `name:"wall-budget" default:"100s" help:"Foreground wall-clock budget per slice."`
	MaxSteps   int           `name:"max-steps" default:"0" help:"Maximum steps to execute in this invocation (0 = all)."`
}

// ResumeCmd executes `rail resume`.
type ResumeCmd struct {
	RunID        string        `arg:"" help:"Run ID to resume."`
	Plan         string        `help:"Optional updated plan.json (completed steps are immutable)."`
	ExtendBudget float64       `name:"extend-budget" default:"0" help:"Additional active seconds to grant the active step."`
	WallBudget   time.Duration `name:"wall-budget" default:"100s" help:"Foreground wall-clock budget per slice."`
	JSON         bool          `help:"Emit machine-readable JSON summary to stdout."`
}

// InspectCmd executes `rail inspect`.
type InspectCmd struct {
	RunID    string `arg:"" help:"Run ID to inspect."`
	Page     int    `default:"1" help:"1-indexed page number."`
	PageSize int    `name:"page-size" default:"120" help:"Lines per page."`
	Attempt  int    `default:"0" help:"Attempt number to inspect (0 = latest)."`
	JSON     bool   `help:"Emit machine-readable JSON payload to stdout."`
}

// CheckEnvCmd executes `rail check-env`.
type CheckEnvCmd struct {
	JSON bool `help:"Emit machine-readable JSON report to stdout."`
}

// QualifyCmd executes `rail qualify`.
type QualifyCmd struct {
	JSON bool `help:"Emit machine-readable JSON report to stdout."`
}

// SchemaCmd executes `rail schema`.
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
			panic(exitError{code: code})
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
	case "inspect <run-id>":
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
	cfg, cfgErr := loadConfigForRepo("")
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
		} else if client, err := inference.NewClient(inference.ClientConfig{
			BaseURL:        cfg.Inference.BaseURL,
			APIKey:         apiKey,
			ModelID:        cfg.Inference.ModelID,
			Timeout:        time.Duration(cfg.Inference.TimeoutS) * time.Second,
			Attempt1Effort: inference.ReasoningEffort(cfg.Inference.Attempt1ReasoningEffort),
			RetryEffort:    inference.ReasoningEffort(cfg.Inference.RetryReasoningEffort),
		}); err != nil {
			infProbe = func(_ context.Context) sandbox.ProbeCheck {
				return sandbox.ProbeCheck{
					Name:    "inference_probe",
					Status:  sandbox.StatusFail,
					Message: "inference client init failed: " + err.Error(),
				}
			}
		} else {
			infProbe = func(pctx context.Context) sandbox.ProbeCheck {
				pr := client.Probe(pctx)
				st := sandbox.StatusFail
				if pr.OK {
					st = sandbox.StatusPass
				}
				return sandbox.ProbeCheck{
					Name:    "inference_probe",
					Status:  st,
					Message: pr.Message,
					Detail:  fmt.Sprintf("model=%s tool_call=%t reasoning=%t latency=%s", pr.Model, pr.ToolCallSeen, pr.ReasoningSeen, pr.Latency.Round(time.Millisecond)),
				}
			}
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
			if ch.Status == sandbox.StatusFail && ch.Detail != "" {
				msg += " (" + redactor.RedactString(ch.Detail) + ")"
			}
			_, _ = fmt.Fprintf(stdout, "[%s] %s: %s\n", strings.ToUpper(string(ch.Status)), ch.Name, msg)
		}
		_, _ = fmt.Fprintf(stdout, "selected_backend=%s ok=%t\n", report.SelectedBackend, report.OK)
	}
	return exitCode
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
	client, err := inference.NewClient(inference.ClientConfig{
		BaseURL:                          cfg.Inference.BaseURL,
		APIKey:                           apiKey,
		ModelID:                          cfg.Inference.ModelID,
		Timeout:                          time.Duration(cfg.Inference.TimeoutS) * time.Second,
		Attempt1Effort:                   inference.ReasoningEffort(cfg.Inference.Attempt1ReasoningEffort),
		RetryEffort:                      inference.ReasoningEffort(cfg.Inference.RetryReasoningEffort),
		MirrorEffortInChatTemplateKwargs: cfg.Inference.MirrorEffortInChatTemplateKwargs,
		PreserveThinking:                 cfg.Inference.PreserveThinking,
		CachePrompt:                      true,
		Temperature:                      cfg.Inference.Sampling.Temperature,
		TopP:                             cfg.Inference.Sampling.TopP,
		TopK:                             cfg.Inference.Sampling.TopK,
		MaxOutputTokens:                  cfg.Inference.MaxOutputTokens,
	})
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
		MaxOutputTokens:  cfg.Inference.MaxOutputTokens,
		ContextWindow:    cfg.Inference.ContextWindow,
		PreserveThinking: cfg.Inference.PreserveThinking,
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
	}
	return exitCode
}

func runPlanCmd(sigCtx context.Context, cmd RunCmd, stdout, stderr io.Writer) int {
	baseRedactor := redact.NewFromEnv()
	if cmd.WallBudget <= 0 {
		return emitResult(cmd.JSON, ExitInvalidPlan, RunSummary{Status: "invalid_plan", ExitCode: ExitInvalidPlan, Errors: []string{"--wall-budget must be > 0"}}, baseRedactor, stdout, stderr)
	}
	if cmd.MaxSteps < 0 {
		return emitResult(cmd.JSON, ExitInvalidPlan, RunSummary{Status: "invalid_plan", ExitCode: ExitInvalidPlan, Errors: []string{"--max-steps must be >= 0"}}, baseRedactor, stdout, stderr)
	}
	cwd, _ := os.Getwd()
	repoRoot, rerr := workspace.RepoRoot(sigCtx, cwd)
	if rerr != nil {
		repoRoot = cwd
	}
	cfg, err := loadConfigForRepo(repoRoot)
	if err != nil {
		return emitResult(cmd.JSON, ExitInfra, RunSummary{Status: "infra_error", ExitCode: ExitInfra, Message: err.Error()}, baseRedactor, stdout, stderr)
	}
	if apiKey, kerr := cfg.ResolveAPIKey(); kerr == nil && apiKey != "" {
		baseRedactor = redact.NewFromEnv(apiKey)
	}
	coord, err := newCoordinator(cfg, stderr)
	if err != nil {
		return emitResult(cmd.JSON, ExitInfra, RunSummary{Status: "infra_error", ExitCode: ExitInfra, Message: err.Error()}, baseRedactor, stdout, stderr)
	}
	defer func() { _ = coord.close() }()

	wallCtx, cancel := context.WithTimeout(sigCtx, cmd.WallBudget)
	defer cancel()

	resolvedRepo := ""
	if rerr == nil {
		resolvedRepo = repoRoot
	}
	code, payload := coord.runNew(wallCtx, sigCtx, resolvedRepo, cmd.Plan, cmd.MaxSteps)
	return emitResult(cmd.JSON, code, payload, coord.redactor, stdout, stderr)
}

func runResumeCmd(sigCtx context.Context, cmd ResumeCmd, stdout, stderr io.Writer) int {
	baseRedactor := redact.NewFromEnv()
	if cmd.WallBudget <= 0 {
		return emitResult(cmd.JSON, ExitInvalidPlan, RunSummary{Status: "invalid_plan", ExitCode: ExitInvalidPlan, Errors: []string{"--wall-budget must be > 0"}}, baseRedactor, stdout, stderr)
	}
	if cmd.ExtendBudget < 0 {
		return emitResult(cmd.JSON, ExitInvalidPlan, RunSummary{Status: "invalid_plan", ExitCode: ExitInvalidPlan, Errors: []string{"--extend-budget must be >= 0"}}, baseRedactor, stdout, stderr)
	}
	cwd, _ := os.Getwd()
	repoRoot, rerr := workspace.RepoRoot(sigCtx, cwd)
	if rerr != nil {
		repoRoot = cwd
	}
	cfg, err := loadConfigForRepo(repoRoot)
	if err != nil {
		return emitResult(cmd.JSON, ExitInfra, RunSummary{Status: "infra_error", ExitCode: ExitInfra, Message: err.Error()}, baseRedactor, stdout, stderr)
	}
	if apiKey, kerr := cfg.ResolveAPIKey(); kerr == nil && apiKey != "" {
		baseRedactor = redact.NewFromEnv(apiKey)
	}
	coord, err := newCoordinator(cfg, stderr)
	if err != nil {
		return emitResult(cmd.JSON, ExitInfra, RunSummary{Status: "infra_error", ExitCode: ExitInfra, Message: err.Error()}, baseRedactor, stdout, stderr)
	}
	defer func() { _ = coord.close() }()

	wallCtx, cancel := context.WithTimeout(sigCtx, cmd.WallBudget)
	defer cancel()

	code, payload := coord.resumeRun(wallCtx, sigCtx, cmd.RunID, cmd.Plan, cmd.ExtendBudget)
	return emitResult(cmd.JSON, code, payload, coord.redactor, stdout, stderr)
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

	dbPath, err := config.StateDBPath()
	if err != nil {
		return emitResult(cmd.JSON, ExitInfra, RunSummary{Status: "infra_error", ExitCode: ExitInfra, Message: err.Error()}, redactor, stdout, stderr)
	}
	db, err := store.Open(dbPath)
	if err != nil {
		return emitResult(cmd.JSON, ExitInfra, RunSummary{Status: "infra_error", ExitCode: ExitInfra, Message: err.Error()}, redactor, stdout, stderr)
	}
	defer func() { _ = db.Close() }()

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

	var target *store.Attempt
	for i := len(attempts) - 1; i >= 0; i-- {
		if cmd.Attempt == 0 || attempts[i].AttemptNum == cmd.Attempt {
			target = &attempts[i]
			break
		}
	}
	if cmd.Attempt > 0 && target == nil {
		msg := fmt.Sprintf("attempt %d not found for run %s", cmd.Attempt, cmd.RunID)
		if len(attempts) == 0 {
			msg = fmt.Sprintf("attempt %d not found (run %s has no attempts yet)", cmd.Attempt, cmd.RunID)
		}
		return emitResult(cmd.JSON, ExitInvalidPlan, RunSummary{
			RunID:    runRow.RunID,
			Status:   "not_found",
			ExitCode: ExitInvalidPlan,
			Errors:   []string{msg},
		}, redactor, stdout, stderr)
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
			if raw, rerr := os.ReadFile(*target.DiffPath); rerr == nil {
				all := strings.Split(redactor.RedactString(string(raw)), "\n")
				totalLines = len(all)
				totalPages = (totalLines + pageSize - 1) / pageSize
				start := (page - 1) * pageSize
				if start < len(all) {
					end := min(start+pageSize, len(all))
					contentLines = all[start:end]
				}
			} else {
				diffErrMsg = redactor.RedactString(rerr.Error())
			}
		}
		if target.ReportPath != nil && *target.ReportPath != "" {
			if raw, rerr := os.ReadFile(*target.ReportPath); rerr == nil {
				reportExcerpt = clampBytes(redactor.RedactString(string(raw)), 2048)
			} else {
				reportErrMsg = redactor.RedactString(rerr.Error())
			}
		}
	}

	diffExcerpt := strings.Join(contentLines, "\n")
	excerptTruncated := false
	if len(diffExcerpt) > 7000 {
		diffExcerpt = clampBytes(diffExcerpt, 7000)
		excerptTruncated = true
	}

	if !cmd.JSON {
		_, _ = fmt.Fprintf(stdout, "run_id=%s status=%s branch=%s rev=%d active_step=%d attempts=%d\n",
			redactor.RedactString(runRow.RunID), runRow.Status, redactor.RedactString(runRow.BranchName),
			runRow.CurrentRevision, runRow.ActiveStepIndex, len(attempts))
		if target != nil {
			_, _ = fmt.Fprintf(stdout, "attempt=%d outcome=%s page=%d/%d page_size=%d lines=%d\n",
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
	if excerptTruncated {
		payload["truncated"] = true
	}
	if diffErrMsg != "" {
		payload["diff_error"] = diffErrMsg
	}
	if reportErrMsg != "" {
		payload["report_error"] = reportErrMsg
	}
	raw, err := marshalBoundedJSONWithExit(payload, ExitOK, redactor)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "error: %s\n", redactor.RedactString(err.Error()))
		return ExitInfra
	}
	_, _ = stdout.Write(raw)
	return ExitOK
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
			_, _ = fmt.Fprintf(stdout, " commit=%s", v.CurrentCommit[:min(len(v.CurrentCommit), 7)])
		}
		if v.PauseReason != "" {
			_, _ = fmt.Fprintf(stdout, " reason=%s", redactor.RedactString(v.PauseReason))
		}
		_, _ = fmt.Fprintln(stdout)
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
