package config

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/pelletier/go-toml/v2"
)

// SchemaVersion is the only supported config.toml schema version.
const SchemaVersion = 1

// Default values matching docs/plan.md Section 5.
const (
	DefaultContextWindow   = 131072
	DefaultMaxOutputTokens = 8192
	DefaultTimeoutS        = 120
	DefaultAttempt1Effort  = "high"
	DefaultRetryEffort     = "xhigh"
	DefaultTemperature     = 1.0
	DefaultTopP            = 0.95
	DefaultTopK            = 64
	DefaultMaxFailed       = 3
	DefaultStepBudgetS     = 900
	DefaultMaxIdleTurns    = 3
	DefaultCacheMaxBytes   = int64(10737418240)
)

// ErrConfigInsideRepo is returned when a config path resolves inside a target
// repository.
var ErrConfigInsideRepo = errors.New("config: path resolves inside target repository")

// Config mirrors the TOML schema in ~/.config/rail/config.toml.
type Config struct {
	SchemaVersion int             `toml:"schema_version"`
	Inference     InferenceConfig `toml:"inference"`
	Budgets       BudgetsConfig   `toml:"budgets"`
}

// InferenceConfig configures the local OpenAI-compatible inference endpoint.
type InferenceConfig struct {
	BaseURL                          string         `toml:"base_url"`
	APIKeyEnv                        string         `toml:"api_key_env"`
	ModelID                          string         `toml:"model_id"`
	ContextWindow                    int            `toml:"context_window"`
	MaxOutputTokens                  int            `toml:"max_output_tokens"`
	TimeoutS                         int            `toml:"timeout_s"`
	Attempt1ReasoningEffort          string         `toml:"attempt1_reasoning_effort"`
	RetryReasoningEffort             string         `toml:"retry_reasoning_effort"`
	MirrorEffortInChatTemplateKwargs bool           `toml:"mirror_effort_in_chat_template_kwargs"`
	PreserveThinking                 bool           `toml:"preserve_thinking"`
	Sampling                         SamplingConfig `toml:"sampling"`
}

// SamplingConfig configures decoding parameters sent to the local endpoint.
type SamplingConfig struct {
	Temperature float64 `toml:"temperature"`
	TopP        float64 `toml:"top_p"`
	TopK        int     `toml:"top_k"`
}

// BudgetsConfig configures attempt, time, and cache limits.
type BudgetsConfig struct {
	MaxFailedAttempts int   `toml:"max_failed_attempts"`
	StepActiveBudgetS int   `toml:"step_active_budget_s"`
	MaxIdleTurns      int   `toml:"max_idle_turns"`
	CacheMaxBytes     int64 `toml:"cache_max_bytes"`
}

// ValidationError aggregates every validation failure found in a Config.
type ValidationError struct {
	Errors []string
}

// Error implements error.
func (e *ValidationError) Error() string {
	if e == nil || len(e.Errors) == 0 {
		return "config: invalid configuration"
	}
	var b strings.Builder
	b.WriteString("config validation failed:")
	for _, msg := range e.Errors {
		b.WriteString("\n  - ")
		b.WriteString(msg)
	}
	return b.String()
}

// Default returns a Config populated with the documented defaults. Required
// fields without safe defaults (base_url, model_id) remain empty and fail
// validation until supplied by the user's config file.
func Default() *Config {
	return &Config{
		SchemaVersion: SchemaVersion,
		Inference: InferenceConfig{
			ContextWindow:           DefaultContextWindow,
			MaxOutputTokens:         DefaultMaxOutputTokens,
			TimeoutS:                DefaultTimeoutS,
			Attempt1ReasoningEffort: DefaultAttempt1Effort,
			RetryReasoningEffort:    DefaultRetryEffort,
			PreserveThinking:        true,
			Sampling: SamplingConfig{
				Temperature: DefaultTemperature,
				TopP:        DefaultTopP,
				TopK:        DefaultTopK,
			},
		},
		Budgets: BudgetsConfig{
			MaxFailedAttempts: DefaultMaxFailed,
			StepActiveBudgetS: DefaultStepBudgetS,
			MaxIdleTurns:      DefaultMaxIdleTurns,
			CacheMaxBytes:     DefaultCacheMaxBytes,
		},
	}
}

// Load reads, strictly decodes, and validates config.toml at path. When
// repoRoot is non-empty, Load resolves symlinks on both paths and refuses any
// config that resolves inside the target repository with ErrConfigInsideRepo.
func Load(path, repoRoot string) (*Config, error) {
	if strings.TrimSpace(path) == "" {
		return nil, errors.New("config: path is empty")
	}
	if repoRoot != "" {
		resolvedConfig, err := resolvePath(path)
		if err != nil {
			return nil, fmt.Errorf("config: resolve path %q: %w", path, err)
		}
		resolvedRepo, err := resolvePath(repoRoot)
		if err != nil {
			return nil, fmt.Errorf("config: resolve repo root %q: %w", repoRoot, err)
		}
		if isInside(resolvedRepo, resolvedConfig) {
			return nil, fmt.Errorf("%w: %q resolves to %q inside %q", ErrConfigInsideRepo, path, resolvedConfig, resolvedRepo)
		}
	}

	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("config: read %q: %w", path, err)
	}
	if len(bytes.TrimSpace(data)) == 0 {
		return nil, fmt.Errorf("config: %q is empty", path)
	}

	cfg := Default()
	dec := toml.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(cfg); err != nil {
		return nil, formatDecodeError(path, err)
	}
	if err := cfg.Validate(); err != nil {
		return nil, fmt.Errorf("config: %q: %w", path, err)
	}
	return cfg, nil
}

func formatDecodeError(path string, err error) error {
	var strict *toml.StrictMissingError
	if errors.As(err, &strict) {
		details := make([]string, 0, len(strict.Errors))
		for i := range strict.Errors {
			de := &strict.Errors[i]
			line, col := de.Position()
			key := strings.Join(de.Key(), ".")
			details = append(details, fmt.Sprintf("line %d, column %d: %s: %s", line, col, key, de.Error()))
		}
		return fmt.Errorf("config: decode %q: %w: %s", path, strict, strings.Join(details, "; "))
	}
	var derr *toml.DecodeError
	if errors.As(err, &derr) {
		line, col := derr.Position()
		return fmt.Errorf("config: decode %q at line %d, column %d: %w", path, line, col, derr)
	}
	return fmt.Errorf("config: decode %q: %w", path, err)
}

// Validate checks every field of Config and returns a *ValidationError
// containing all failures at once.
func (c *Config) Validate() error {
	if c == nil {
		return &ValidationError{Errors: []string{"config is nil"}}
	}
	var errs []string
	if c.SchemaVersion != SchemaVersion {
		errs = append(errs, fmt.Sprintf("schema_version: must be %d, got %d", SchemaVersion, c.SchemaVersion))
	}

	inf := c.Inference
	if err := validateBaseURL(inf.BaseURL); err != "" {
		errs = append(errs, "inference.base_url: "+err)
	}
	if strings.TrimSpace(inf.ModelID) == "" {
		errs = append(errs, "inference.model_id: must be non-empty")
	}
	if inf.ContextWindow <= 0 {
		errs = append(errs, fmt.Sprintf("inference.context_window: must be > 0, got %d", inf.ContextWindow))
	}
	if inf.MaxOutputTokens <= 0 {
		errs = append(errs, fmt.Sprintf("inference.max_output_tokens: must be > 0, got %d", inf.MaxOutputTokens))
	}
	if inf.ContextWindow > 0 && inf.MaxOutputTokens > 0 && inf.MaxOutputTokens >= inf.ContextWindow {
		errs = append(errs, fmt.Sprintf("inference.max_output_tokens: must be < context_window (%d), got %d", inf.ContextWindow, inf.MaxOutputTokens))
	}
	if inf.TimeoutS <= 0 {
		errs = append(errs, fmt.Sprintf("inference.timeout_s: must be > 0, got %d", inf.TimeoutS))
	}
	if msg := validateEffort("inference.attempt1_reasoning_effort", inf.Attempt1ReasoningEffort); msg != "" {
		errs = append(errs, msg)
	}
	if msg := validateEffort("inference.retry_reasoning_effort", inf.RetryReasoningEffort); msg != "" {
		errs = append(errs, msg)
	}
	if !(inf.Sampling.Temperature >= 0 && inf.Sampling.Temperature <= 2) {
		errs = append(errs, fmt.Sprintf("inference.sampling.temperature: must be in [0, 2], got %v", inf.Sampling.Temperature))
	}
	if !(inf.Sampling.TopP > 0 && inf.Sampling.TopP <= 1) {
		errs = append(errs, fmt.Sprintf("inference.sampling.top_p: must be in (0, 1], got %v", inf.Sampling.TopP))
	}
	if inf.Sampling.TopK < 0 {
		errs = append(errs, fmt.Sprintf("inference.sampling.top_k: must be >= 0, got %d", inf.Sampling.TopK))
	}

	b := c.Budgets
	if b.MaxFailedAttempts < 1 {
		errs = append(errs, fmt.Sprintf("budgets.max_failed_attempts: must be >= 1, got %d", b.MaxFailedAttempts))
	}
	if b.StepActiveBudgetS < 1 {
		errs = append(errs, fmt.Sprintf("budgets.step_active_budget_s: must be >= 1, got %d", b.StepActiveBudgetS))
	}
	if b.MaxIdleTurns < 1 {
		errs = append(errs, fmt.Sprintf("budgets.max_idle_turns: must be >= 1, got %d", b.MaxIdleTurns))
	}
	if b.CacheMaxBytes <= 0 {
		errs = append(errs, fmt.Sprintf("budgets.cache_max_bytes: must be > 0, got %d", b.CacheMaxBytes))
	}

	if len(errs) > 0 {
		return &ValidationError{Errors: errs}
	}
	return nil
}

func validateBaseURL(raw string) string {
	if strings.TrimSpace(raw) == "" {
		return "must be a non-empty http or https URL with a host"
	}
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Sprintf("invalid URL %q: %v", raw, err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return fmt.Sprintf("scheme must be http or https, got %q", u.Scheme)
	}
	if u.Host == "" || u.Hostname() == "" {
		return fmt.Sprintf("URL %q must include a non-empty host", raw)
	}
	if u.User != nil {
		return fmt.Sprintf("URL %q must not include embedded credentials", raw)
	}
	if u.ForceQuery || u.RawQuery != "" {
		return fmt.Sprintf("URL %q must not include a query string", raw)
	}
	if u.Fragment != "" || strings.Contains(raw, "#") {
		return fmt.Sprintf("URL %q must not include a fragment", raw)
	}
	return ""
}

func validateEffort(field, value string) string {
	switch value {
	case "off", "low", "high", "xhigh":
		return ""
	case "medium":
		return fmt.Sprintf("%s: %q is rejected by target local models (HTTP 400); allowed values: off, low, high, xhigh", field, value)
	case "none", "max":
		return fmt.Sprintf("%s: %q is not supported by target local models; allowed values: off, low, high, xhigh", field, value)
	default:
		return fmt.Sprintf("%s: invalid reasoning effort %q; allowed values: off, low, high, xhigh", field, value)
	}
}

// ResolveAPIKey reads the API key from the environment variable named by
// inference.api_key_env. It returns ("", nil) when api_key_env is empty and an
// error when the named variable is unset or empty. The key is never logged or
// persisted.
func (c *Config) ResolveAPIKey() (string, error) {
	if c == nil {
		return "", errors.New("config: nil config")
	}
	name := c.Inference.APIKeyEnv
	if name == "" {
		return "", nil
	}
	val := os.Getenv(name)
	if val == "" {
		return "", fmt.Errorf("config: API key environment variable %q is unset or empty", name)
	}
	return val, nil
}

// resolvePath makes p absolute and resolves symlinks along every existing path
// component while preserving components that do not yet exist. Components are
// walked left-to-right so that ".." is applied after any preceding symlink is
// expanded, matching kernel path resolution (for example "link/.." resolves
// relative to the symlink target, not the lexical parent directory).
func resolvePath(p string) (string, error) {
	if p == "" {
		return "", errors.New("config: path is empty")
	}
	raw := p
	if !filepath.IsAbs(raw) {
		wd, err := os.Getwd()
		if err != nil {
			return "", err
		}
		raw = wd + string(filepath.Separator) + raw
	}

	sep := string(filepath.Separator)
	var resolved []string
	queue := strings.Split(raw, sep)
	symlinks := 0
	const maxSymlinks = 255
	for len(queue) > 0 {
		comp := queue[0]
		queue = queue[1:]
		switch comp {
		case "", ".":
			continue
		case "..":
			if len(resolved) > 0 {
				resolved = resolved[:len(resolved)-1]
			}
			continue
		}

		parts := append(append([]string(nil), resolved...), comp)
		candidate := sep + strings.Join(parts, sep)
		info, err := os.Lstat(candidate)
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ENOTDIR) {
				resolved = append(resolved, comp)
				continue
			}
			return "", err
		}
		if info.Mode()&os.ModeSymlink == 0 {
			resolved = append(resolved, comp)
			continue
		}

		symlinks++
		if symlinks > maxSymlinks {
			return "", fmt.Errorf("config: too many symlinks resolving %q", p)
		}
		target, err := os.Readlink(candidate)
		if err != nil {
			return "", err
		}
		if filepath.IsAbs(target) {
			resolved = resolved[:0]
		}
		targetParts := strings.Split(target, sep)
		queue = append(targetParts, queue...)
	}

	if len(resolved) == 0 {
		return sep, nil
	}
	return sep + strings.Join(resolved, sep), nil
}

func isInside(root, target string) bool {
	rel, err := filepath.Rel(root, target)
	if err != nil {
		return false
	}
	if rel == "." {
		return true
	}
	return rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}
