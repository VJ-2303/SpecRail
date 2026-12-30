package config

import (
	"errors"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pelletier/go-toml/v2"
)

const validConfigTOML = `schema_version = 1

[inference]
base_url = "http://127.0.0.1:8000/v1"
api_key_env = "RAIL_LLM_API_KEY"
model_id = "Muse-Glimmer-1.5-30B"
context_window = 131072
max_output_tokens = 8192
timeout_s = 120
attempt1_reasoning_effort = "high"
retry_reasoning_effort = "xhigh"
mirror_effort_in_chat_template_kwargs = true
preserve_thinking = true

[inference.sampling]
temperature = 0.7
top_p = 0.9
top_k = 20

[budgets]
max_failed_attempts = 4
step_active_budget_s = 600
max_idle_turns = 2
cache_max_bytes = 1048576
`

func writeConfig(t *testing.T, dir, name, content string) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	return path
}

func TestDefault(t *testing.T) {
	cfg := Default()
	if cfg.SchemaVersion != 1 {
		t.Fatalf("SchemaVersion = %d, want 1", cfg.SchemaVersion)
	}
	want := InferenceConfig{
		ContextWindow:           131072,
		MaxOutputTokens:         8192,
		TimeoutS:                120,
		Attempt1ReasoningEffort: "high",
		RetryReasoningEffort:    "xhigh",
		PreserveThinking:        true,
		Sampling: SamplingConfig{
			Temperature: 1.0,
			TopP:        0.95,
			TopK:        64,
		},
	}
	if cfg.Inference != want {
		t.Fatalf("Inference = %+v, want %+v", cfg.Inference, want)
	}
	wantBudgets := BudgetsConfig{
		MaxFailedAttempts: 3,
		StepActiveBudgetS: 900,
		MaxIdleTurns:      3,
		CacheMaxBytes:     10737418240,
	}
	if cfg.Budgets != wantBudgets {
		t.Fatalf("Budgets = %+v, want %+v", cfg.Budgets, wantBudgets)
	}

	// Defaults alone are missing required endpoint fields.
	err := cfg.Validate()
	var ve *ValidationError
	if !errors.As(err, &ve) {
		t.Fatalf("Validate() error = %v, want *ValidationError", err)
	}
	if len(ve.Errors) != 2 {
		t.Fatalf("got %d validation errors, want 2: %v", len(ve.Errors), ve.Errors)
	}
	cfg.Inference.BaseURL = "http://127.0.0.1:8000/v1"
	cfg.Inference.ModelID = "test-model"
	if err := cfg.Validate(); err != nil {
		t.Fatalf("Validate() with required fields = %v, want nil", err)
	}
}

func TestLoadValidFull(t *testing.T) {
	dir := t.TempDir()
	path := writeConfig(t, dir, "config.toml", validConfigTOML)
	cfg, err := Load(path, "")
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if cfg.SchemaVersion != 1 {
		t.Errorf("SchemaVersion = %d, want 1", cfg.SchemaVersion)
	}
	if cfg.Inference.BaseURL != "http://127.0.0.1:8000/v1" {
		t.Errorf("BaseURL = %q", cfg.Inference.BaseURL)
	}
	if cfg.Inference.APIKeyEnv != "RAIL_LLM_API_KEY" {
		t.Errorf("APIKeyEnv = %q", cfg.Inference.APIKeyEnv)
	}
	if cfg.Inference.ModelID != "Muse-Glimmer-1.5-30B" {
		t.Errorf("ModelID = %q", cfg.Inference.ModelID)
	}
	if cfg.Inference.ContextWindow != 131072 || cfg.Inference.MaxOutputTokens != 8192 || cfg.Inference.TimeoutS != 120 {
		t.Errorf("unexpected limits: %+v", cfg.Inference)
	}
	if cfg.Inference.Attempt1ReasoningEffort != "high" || cfg.Inference.RetryReasoningEffort != "xhigh" {
		t.Errorf("unexpected efforts: %+v", cfg.Inference)
	}
	if !cfg.Inference.MirrorEffortInChatTemplateKwargs || !cfg.Inference.PreserveThinking {
		t.Errorf("unexpected booleans: %+v", cfg.Inference)
	}
	if cfg.Inference.Sampling.Temperature != 0.7 || cfg.Inference.Sampling.TopP != 0.9 || cfg.Inference.Sampling.TopK != 20 {
		t.Errorf("unexpected sampling: %+v", cfg.Inference.Sampling)
	}
	if cfg.Budgets.MaxFailedAttempts != 4 || cfg.Budgets.StepActiveBudgetS != 600 || cfg.Budgets.MaxIdleTurns != 2 || cfg.Budgets.CacheMaxBytes != 1048576 {
		t.Errorf("unexpected budgets: %+v", cfg.Budgets)
	}
}

func TestLoadAppliesDefaultsForOmittedFields(t *testing.T) {
	dir := t.TempDir()
	path := writeConfig(t, dir, "config.toml", `schema_version = 1
[inference]
base_url = "https://localhost:9000/v1"
model_id = "m"
`)
	cfg, err := Load(path, "")
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if cfg.Inference.ContextWindow != DefaultContextWindow ||
		cfg.Inference.MaxOutputTokens != DefaultMaxOutputTokens ||
		cfg.Inference.TimeoutS != DefaultTimeoutS ||
		cfg.Inference.Attempt1ReasoningEffort != DefaultAttempt1Effort ||
		cfg.Inference.RetryReasoningEffort != DefaultRetryEffort ||
		!cfg.Inference.PreserveThinking ||
		cfg.Inference.Sampling.Temperature != DefaultTemperature ||
		cfg.Inference.Sampling.TopP != DefaultTopP ||
		cfg.Inference.Sampling.TopK != DefaultTopK ||
		cfg.Budgets.MaxFailedAttempts != DefaultMaxFailed ||
		cfg.Budgets.StepActiveBudgetS != DefaultStepBudgetS ||
		cfg.Budgets.MaxIdleTurns != DefaultMaxIdleTurns ||
		cfg.Budgets.CacheMaxBytes != DefaultCacheMaxBytes {
		t.Fatalf("defaults not applied: %+v", cfg)
	}
}

func TestLoadPartialNestedSamplingKeepsDefaults(t *testing.T) {
	dir := t.TempDir()
	path := writeConfig(t, dir, "config.toml", `schema_version = 1
[inference]
base_url = "http://127.0.0.1:8000/v1"
model_id = "m"
[inference.sampling]
temperature = 0.2
`)
	cfg, err := Load(path, "")
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if cfg.Inference.Sampling.Temperature != 0.2 {
		t.Errorf("Temperature = %v, want 0.2", cfg.Inference.Sampling.Temperature)
	}
	if cfg.Inference.Sampling.TopP != DefaultTopP || cfg.Inference.Sampling.TopK != DefaultTopK {
		t.Errorf("omitted sampling fields lost defaults: %+v", cfg.Inference.Sampling)
	}
}

func TestLoadRejectsUnknownFieldWithPosition(t *testing.T) {
	dir := t.TempDir()
	path := writeConfig(t, dir, "config.toml", `schema_version = 1
[inference]
base_url = "http://127.0.0.1:8000/v1"
model_id = "m"
bogus_field = 1
`)
	_, err := Load(path, "")
	if err == nil {
		t.Fatal("Load() error = nil, want strict decode error")
	}
	var strict *toml.StrictMissingError
	if !errors.As(err, &strict) {
		t.Fatalf("error %v (%T) does not wrap *toml.StrictMissingError", err, err)
	}
	if len(strict.Errors) != 1 {
		t.Fatalf("strict.Errors = %d, want 1", len(strict.Errors))
	}
	line, col := strict.Errors[0].Position()
	if line != 5 || col <= 0 {
		t.Fatalf("unknown field position = (%d, %d), want line 5 col > 0", line, col)
	}
	key := strings.Join(strict.Errors[0].Key(), ".")
	if !strings.Contains(key, "bogus_field") {
		t.Errorf("unknown field key = %q, want bogus_field", key)
	}
	if !strings.Contains(err.Error(), "line 5") {
		t.Errorf("error text does not include line number: %v", err)
	}
}

func TestLoadRejectsUnknownTopLevelField(t *testing.T) {
	dir := t.TempDir()
	path := writeConfig(t, dir, "config.toml", `schema_version = 1
extra = true
[inference]
base_url = "http://127.0.0.1:8000/v1"
model_id = "m"
`)
	_, err := Load(path, "")
	var strict *toml.StrictMissingError
	if !errors.As(err, &strict) {
		t.Fatalf("error = %v, want *toml.StrictMissingError", err)
	}
	if line, _ := strict.Errors[0].Position(); line != 2 {
		t.Errorf("line = %d, want 2", line)
	}
}

func TestLoadRejectsSyntaxErrorWithPosition(t *testing.T) {
	dir := t.TempDir()
	path := writeConfig(t, dir, "config.toml", "schema_version = 1\n[inference\nbase_url = \"x\"\n")
	_, err := Load(path, "")
	if err == nil {
		t.Fatal("Load() error = nil, want syntax error")
	}
	var derr *toml.DecodeError
	if !errors.As(err, &derr) {
		t.Fatalf("error %v does not wrap *toml.DecodeError", err)
	}
	if line, col := derr.Position(); line <= 0 || col <= 0 {
		t.Errorf("position = (%d, %d), want positive", line, col)
	}
}

func TestLoadRejectsTrailingGarbage(t *testing.T) {
	dir := t.TempDir()
	path := writeConfig(t, dir, "config.toml", `schema_version = 1
[inference]
base_url = "http://127.0.0.1:8000/v1"
model_id = "m"
garbage === not toml
`)
	_, err := Load(path, "")
	if err == nil {
		t.Fatal("Load() error = nil, want trailing garbage rejection")
	}
}

func TestLoadRejectsEmptyAndWhitespace(t *testing.T) {
	for name, content := range map[string]string{
		"empty":      "",
		"whitespace": "  \n\t\n",
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			path := writeConfig(t, dir, "config.toml", content)
			if _, err := Load(path, ""); err == nil {
				t.Fatal("Load() error = nil, want empty file rejection")
			}
		})
	}
}

func TestLoadMissingFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "missing.toml")
	if _, err := Load(path, ""); err == nil {
		t.Fatal("Load() error = nil, want missing file error")
	}
}

func TestLoadRejectsConfigInsideRepo(t *testing.T) {
	repo := t.TempDir()
	path := writeConfig(t, repo, "config.toml", validConfigTOML)
	_, err := Load(path, repo)
	if !errors.Is(err, ErrConfigInsideRepo) {
		t.Fatalf("Load() error = %v, want ErrConfigInsideRepo", err)
	}
}

func TestLoadRejectsConfigAtRepoRootPath(t *testing.T) {
	repo := t.TempDir()
	_, err := Load(repo, repo)
	if !errors.Is(err, ErrConfigInsideRepo) {
		t.Fatalf("Load() error = %v, want ErrConfigInsideRepo", err)
	}
}

func TestLoadRejectsNonExistentConfigInsideRepo(t *testing.T) {
	repo := t.TempDir()
	path := filepath.Join(repo, "does", "not", "exist", "config.toml")
	_, err := Load(path, repo)
	if !errors.Is(err, ErrConfigInsideRepo) {
		t.Fatalf("Load() error = %v, want ErrConfigInsideRepo", err)
	}
}

func TestLoadRejectsSymlinkedConfigInsideRepo(t *testing.T) {
	outside := t.TempDir()
	repo := t.TempDir()
	realPath := writeConfig(t, repo, "config.toml", validConfigTOML)
	link := filepath.Join(outside, "config.toml")
	if err := os.Symlink(realPath, link); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	_, err := Load(link, repo)
	if !errors.Is(err, ErrConfigInsideRepo) {
		t.Fatalf("Load() error = %v, want ErrConfigInsideRepo", err)
	}
}

func TestLoadRejectsSymlinkedParentDirInsideRepo(t *testing.T) {
	repo := t.TempDir()
	sub := filepath.Join(repo, "cfg")
	if err := os.MkdirAll(sub, 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	writeConfig(t, sub, "config.toml", validConfigTOML)
	outside := t.TempDir()
	dirLink := filepath.Join(outside, "cfg-link")
	if err := os.Symlink(sub, dirLink); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	_, err := Load(filepath.Join(dirLink, "config.toml"), repo)
	if !errors.Is(err, ErrConfigInsideRepo) {
		t.Fatalf("Load() error = %v, want ErrConfigInsideRepo", err)
	}
}

func TestLoadAllowsConfigSymlinkInsideRepoPointingOutside(t *testing.T) {
	repo := t.TempDir()
	outside := t.TempDir()
	realPath := writeConfig(t, outside, "config.toml", validConfigTOML)
	link := filepath.Join(repo, "config.toml")
	if err := os.Symlink(realPath, link); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	if _, err := Load(link, repo); err != nil {
		t.Fatalf("Load() error = %v, want success (resolved path is outside repo)", err)
	}
}

func TestLoadRejectsSymlinkedRepoRoot(t *testing.T) {
	parent := t.TempDir()
	repo := filepath.Join(parent, "real-repo")
	if err := os.MkdirAll(repo, 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	path := writeConfig(t, repo, "config.toml", validConfigTOML)
	repoLink := filepath.Join(parent, "repo-link")
	if err := os.Symlink(repo, repoLink); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	_, err := Load(path, repoLink)
	if !errors.Is(err, ErrConfigInsideRepo) {
		t.Fatalf("Load() error = %v, want ErrConfigInsideRepo", err)
	}
}

func TestLoadRejectsSymlinkDotDotInsideRepo(t *testing.T) {
	repo := t.TempDir()
	sub := filepath.Join(repo, "sub")
	if err := os.MkdirAll(sub, 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	writeConfig(t, repo, "config.toml", validConfigTOML)
	outside := t.TempDir()
	linkDir := filepath.Join(outside, "link")
	if err := os.Symlink(sub, linkDir); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	// Kernel resolution expands link -> repo/sub before applying "..", so the
	// raw path actually opens repo/config.toml. Pre-cleaning would instead
	// produce outside/config.toml and bypass the containment check.
	rawPath := linkDir + string(filepath.Separator) + ".." + string(filepath.Separator) + "config.toml"
	if _, err := os.Stat(rawPath); err != nil {
		t.Fatalf("raw path does not resolve to repo config: %v", err)
	}
	_, err := Load(rawPath, repo)
	if !errors.Is(err, ErrConfigInsideRepo) {
		t.Fatalf("Load() error = %v, want ErrConfigInsideRepo", err)
	}
}

func TestLoadRejectsDanglingSymlinkTargetInsideRepo(t *testing.T) {
	repo := t.TempDir()
	missing := filepath.Join(repo, "missing.toml")
	link := filepath.Join(t.TempDir(), "dangling.toml")
	if err := os.Symlink(missing, link); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	_, err := Load(link, repo)
	if !errors.Is(err, ErrConfigInsideRepo) {
		t.Fatalf("Load() error = %v, want ErrConfigInsideRepo", err)
	}
}

func TestLoadCommentsOnlyFailsValidation(t *testing.T) {
	dir := t.TempDir()
	path := writeConfig(t, dir, "config.toml", "# only comments\n")
	_, err := Load(path, "")
	if err == nil {
		t.Fatal("Load() error = nil, want validation failure for missing required fields")
	}
	var ve *ValidationError
	if !errors.As(err, &ve) {
		t.Fatalf("Load() error = %v, want *ValidationError", err)
	}
}

func TestLoadRejectsSymlinkLoop(t *testing.T) {
	dir := t.TempDir()
	a := filepath.Join(dir, "a")
	b := filepath.Join(dir, "b")
	if err := os.Symlink(a, b); err != nil {
		t.Fatalf("symlink b: %v", err)
	}
	if err := os.Symlink(b, a); err != nil {
		t.Fatalf("symlink a: %v", err)
	}
	if _, err := Load(a, dir); err == nil {
		t.Fatal("Load() error = nil, want symlink loop error")
	}
}

func TestValidateAggregatesAllErrors(t *testing.T) {
	cfg := &Config{
		SchemaVersion: 2,
		Inference: InferenceConfig{
			BaseURL:                 "ftp://example.com",
			ModelID:                 "   ",
			ContextWindow:           0,
			MaxOutputTokens:         -1,
			TimeoutS:                0,
			Attempt1ReasoningEffort: "medium",
			RetryReasoningEffort:    "none",
			Sampling:                SamplingConfig{Temperature: 2.5, TopP: 0, TopK: -1},
		},
		Budgets: BudgetsConfig{
			MaxFailedAttempts: 0,
			StepActiveBudgetS: 0,
			MaxIdleTurns:      0,
			CacheMaxBytes:     0,
		},
	}
	err := cfg.Validate()
	var ve *ValidationError
	if !errors.As(err, &ve) {
		t.Fatalf("Validate() error = %v, want *ValidationError", err)
	}
	// Every invalid field above should be reported in the same batch:
	// schema_version, base_url, model_id, context_window, max_output_tokens,
	// timeout_s, attempt1 effort, retry effort, temperature, top_p, top_k,
	// max_failed_attempts, step_active_budget_s, max_idle_turns, cache_max_bytes = 15.
	if len(ve.Errors) != 15 {
		t.Fatalf("got %d errors, want 15:\n%s", len(ve.Errors), strings.Join(ve.Errors, "\n"))
	}
	joined := strings.Join(ve.Errors, "\n")
	for _, want := range []string{
		"schema_version",
		"inference.base_url",
		"inference.model_id",
		"inference.context_window",
		"inference.max_output_tokens",
		"inference.timeout_s",
		"inference.attempt1_reasoning_effort",
		"inference.retry_reasoning_effort",
		"inference.sampling.temperature",
		"inference.sampling.top_p",
		"inference.sampling.top_k",
		"budgets.max_failed_attempts",
		"budgets.step_active_budget_s",
		"budgets.max_idle_turns",
		"budgets.cache_max_bytes",
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("missing validation error for %s", want)
		}
	}
	if !strings.Contains(joined, "medium") || !strings.Contains(joined, "HTTP 400") {
		t.Errorf("medium effort error not explicit: %s", joined)
	}
	if !strings.Contains(joined, "none") {
		t.Errorf("none effort error missing: %s", joined)
	}
	if !strings.Contains(err.Error(), "config validation failed") {
		t.Errorf("Error() text missing header: %v", err)
	}
}

func TestValidateEffortValues(t *testing.T) {
	for _, valid := range []string{"off", "low", "high", "xhigh"} {
		cfg := Default()
		cfg.Inference.BaseURL = "http://localhost:8000/v1"
		cfg.Inference.ModelID = "m"
		cfg.Inference.Attempt1ReasoningEffort = valid
		cfg.Inference.RetryReasoningEffort = valid
		if err := cfg.Validate(); err != nil {
			t.Errorf("effort %q rejected: %v", valid, err)
		}
	}
	for _, invalid := range []string{"medium", "none", "max", "HIGH", "minimal", ""} {
		cfg := Default()
		cfg.Inference.BaseURL = "http://localhost:8000/v1"
		cfg.Inference.ModelID = "m"
		cfg.Inference.Attempt1ReasoningEffort = invalid
		err := cfg.Validate()
		if err == nil {
			t.Errorf("effort %q accepted, want rejection", invalid)
			continue
		}
		if !strings.Contains(err.Error(), "allowed values: off, low, high, xhigh") {
			t.Errorf("effort %q error not clear: %v", invalid, err)
		}
	}
}

func TestValidateBaseURL(t *testing.T) {
	cases := []struct {
		url  string
		pass bool
	}{
		{"http://127.0.0.1:8000/v1", true},
		{"https://inference.example.com/v1", true},
		{"http://localhost", true},
		{"", false},
		{"localhost:8000", false},
		{"ftp://example.com", false},
		{"http://", false},
		{"http:///path", false},
		{"://bad", false},
		{"http://exa mple.com", false},
		{"http://user:pass@localhost:8000/v1", false},
		{"http://user@localhost:8000/v1", false},
		{"http://localhost:8000/v1?api_key=x", false},
		{"http://localhost:8000/v1?", false},
		{"http://localhost:8000/v1#frag", false},
		{"https://example.com/v1#", false},
	}
	for _, tc := range cases {
		cfg := Default()
		cfg.Inference.ModelID = "m"
		cfg.Inference.BaseURL = tc.url
		err := cfg.Validate()
		if tc.pass && err != nil {
			t.Errorf("base_url %q rejected: %v", tc.url, err)
		}
		if !tc.pass && err == nil {
			t.Errorf("base_url %q accepted, want rejection", tc.url)
		}
	}
}

func TestValidateBoundaries(t *testing.T) {
	base := func() *Config {
		cfg := Default()
		cfg.Inference.BaseURL = "http://localhost:8000/v1"
		cfg.Inference.ModelID = "m"
		return cfg
	}

	cfg := base()
	cfg.Inference.MaxOutputTokens = cfg.Inference.ContextWindow
	if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "max_output_tokens") {
		t.Errorf("max_output_tokens == context_window: err = %v, want rejection", err)
	}

	cfg = base()
	cfg.Inference.Sampling.TopK = 0
	if err := cfg.Validate(); err != nil {
		t.Errorf("top_k = 0 rejected: %v", err)
	}

	cfg = base()
	cfg.Inference.Sampling.Temperature = 2.0
	cfg.Inference.Sampling.TopP = 1.0
	if err := cfg.Validate(); err != nil {
		t.Errorf("upper sampling bounds rejected: %v", err)
	}

	cfg = base()
	cfg.Inference.Sampling.Temperature = math.NaN()
	if err := cfg.Validate(); err == nil {
		t.Error("NaN temperature accepted, want rejection")
	}
	cfg = base()
	cfg.Inference.Sampling.Temperature = math.Inf(1)
	if err := cfg.Validate(); err == nil {
		t.Error("+Inf temperature accepted, want rejection")
	}
}

func TestResolveAPIKey(t *testing.T) {
	t.Run("empty env name", func(t *testing.T) {
		cfg := Default()
		key, err := cfg.ResolveAPIKey()
		if err != nil || key != "" {
			t.Fatalf("ResolveAPIKey() = (%q, %v), want (\"\", nil)", key, err)
		}
	})
	t.Run("set env", func(t *testing.T) {
		t.Setenv("RAIL_TEST_API_KEY", "super-secret-value")
		cfg := Default()
		cfg.Inference.APIKeyEnv = "RAIL_TEST_API_KEY"
		key, err := cfg.ResolveAPIKey()
		if err != nil || key != "super-secret-value" {
			t.Fatalf("ResolveAPIKey() = (%q, %v)", key, err)
		}
	})
	t.Run("unset env", func(t *testing.T) {
		t.Setenv("RAIL_TEST_MISSING_KEY", "")
		cfg := Default()
		cfg.Inference.APIKeyEnv = "RAIL_TEST_MISSING_KEY"
		key, err := cfg.ResolveAPIKey()
		if err == nil || key != "" {
			t.Fatalf("ResolveAPIKey() = (%q, %v), want error", key, err)
		}
		if !strings.Contains(err.Error(), "RAIL_TEST_MISSING_KEY") {
			t.Errorf("error does not name env var: %v", err)
		}
	})
	t.Run("nil config", func(t *testing.T) {
		var cfg *Config
		if _, err := cfg.ResolveAPIKey(); err == nil {
			t.Fatal("nil config ResolveAPIKey() error = nil, want error")
		}
	})
	t.Run("does not expose key via String", func(t *testing.T) {
		cfg := Default()
		cfg.Inference.APIKeyEnv = "RAIL_TEST_API_KEY"
		if _, ok := any(cfg).(interface{ String() string }); ok {
			t.Fatal("Config must not implement String()")
		}
	})
}

func TestValidateNilConfig(t *testing.T) {
	var cfg *Config
	err := cfg.Validate()
	var ve *ValidationError
	if !errors.As(err, &ve) || len(ve.Errors) != 1 {
		t.Fatalf("nil Validate() error = %v, want one validation error", err)
	}
}
