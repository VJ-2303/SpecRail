package plan

import (
	jsonv2 "encoding/json/v2"
	"errors"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
)

const testBaseSHA = "0123456789abcdef0123456789abcdef01234567"

func validPlanJSON() string {
	return `{
  "schema_version": 1,
  "request_id": "req_20261230_auth_01",
  "base_commit": "` + testBaseSHA + `",
  "goal": "Add JWT bearer middleware with 30s clock-skew tolerance.",
  "context": [
    { "statement": "Router mounts middleware in internal/http/server.go:42", "source": "internal/http/server.go:42" }
  ],
  "steps": [
    {
      "id": "jwt-middleware",
      "objective": "Implement Bearer JWT verification middleware.",
      "interfaces": ["func NewAuthMiddleware() func(http.Handler) http.Handler"],
      "invariants": ["Reject alg=none with HTTP 401."],
      "writable_globs": ["internal/auth/**", "internal/http/server.go"],
      "protected_globs": ["**/*_test.go"],
      "verify_cmd": ["go", "test", "-count=1", "./internal/auth/..."],
      "regression_cmd": ["go", "test", "-count=1", "./..."],
      "env": { "GOPROXY": "off", "GOCACHE": "$RAIL_CACHE/gocache" },
      "oracle_tests": [
        { "path": "internal/auth/skew_oracle_test.go", "content": "package auth\nfunc TestSkew() {}\n" }
      ]
    }
  ]
}`
}

func TestSchemaJSON(t *testing.T) {
	raw, err := SchemaJSON()
	if err != nil {
		t.Fatalf("SchemaJSON() error = %v", err)
	}
	var doc map[string]any
	if err := jsonv2.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("unmarshal schema JSON: %v", err)
	}
	if doc["$schema"] != schemaDraft202012 {
		t.Fatalf("unexpected $schema: %v", doc["$schema"])
	}
	if ap, ok := doc["additionalProperties"].(bool); !ok || ap {
		t.Fatalf("expected root additionalProperties=false, got %#v", doc["additionalProperties"])
	}
	if strings.Contains(string(raw), `"null"`) {
		t.Fatalf("schema unexpectedly contains null type:\n%s", string(raw))
	}
	if !strings.Contains(string(raw), `"base_commit"`) || !strings.Contains(string(raw), `"writable_globs"`) {
		t.Fatalf("schema missing expected properties:\n%s", string(raw))
	}
}

func TestParseAndValidate_Valid(t *testing.T) {
	p, ve := ParseAndValidate([]byte(validPlanJSON()))
	if ve != nil {
		t.Fatalf("expected valid plan, got: %v", ve)
	}
	if p.SchemaVersion != 1 || p.BaseCommit != testBaseSHA || len(p.Steps) != 1 {
		t.Fatalf("unexpected parsed plan: %+v", p)
	}
}

func TestParseAndValidate_CollectsAllErrors(t *testing.T) {
	bad := `{
  "schema_version": 2,
  "request_id": "-bad id",
  "base_commit": "deadbeef",
  "goal": "   ",
  "extra_root": true,
  "steps": [
    {
      "id": "dup-step",
      "objective": "Do work",
      "interfaces": [""],
      "invariants": ["ok"],
      "writable_globs": ["**/*", ".git/config", "../escape/**"],
      "protected_globs": ["\\bad\\path"],
      "verify_cmd": ["sh", "-c", "go test ./..."],
      "regression_cmd": [],
      "env": { "LD_PRELOAD": "/tmp/evil.so", "1BAD": "x", "_RAIL_X": "y" },
      "oracle_tests": [
        { "path": "internal/auth/*_test.go", "content": "pkg" },
        { "path": "internal/auth/a.go", "content": " " }
      ],
      "unknown_step_key": 123
    },
    {
      "id": "dup-step",
      "objective": "Second",
      "interfaces": ["x"],
      "invariants": ["y"],
      "writable_globs": ["src/a.go"],
      "verify_cmd": ["go", "test"]
    }
  ]
}`
	_, ve := ParseAndValidate([]byte(bad))
	if ve == nil {
		t.Fatal("expected ValidationError, got nil")
	}
	if !errors.Is(ve, ErrInvalidPlan) {
		t.Fatalf("expected errors.Is(ErrInvalidPlan), got %v", ve)
	}

	wantPaths := map[string]bool{
		"$.extra_root":                       false,
		"$.schema_version":                   false,
		"$.request_id":                       false,
		"$.base_commit":                      false,
		"$.goal":                             false,
		"$.steps[0].unknown_step_key":        false,
		"$.steps[0].interfaces[0]":           false,
		"$.steps[0].writable_globs[0]":       false,
		"$.steps[0].writable_globs[1]":       false,
		"$.steps[0].writable_globs[2]":       false,
		"$.steps[0].protected_globs[0]":      false,
		"$.steps[0].verify_cmd":              false,
		"$.steps[0].regression_cmd":          false,
		"$.steps[0].env.LD_PRELOAD":          false,
		"$.steps[0].env.1BAD":                false,
		"$.steps[0].env._RAIL_X":             false,
		"$.steps[0].oracle_tests[0].path":    false,
		"$.steps[0].oracle_tests[1].content": false,
		"$.steps[1].id":                      false,
	}
	for _, iss := range ve.Issues {
		if _, ok := wantPaths[iss.Path]; ok {
			wantPaths[iss.Path] = true
		}
	}
	for p, seen := range wantPaths {
		if !seen {
			t.Errorf("missing expected validation issue at %s; got:\n%v", p, ve)
		}
	}
}

func TestParseAndValidate_DuplicateJSONKeysAndTypes(t *testing.T) {
	dup := `{"schema_version":1,"schema_version":1}`
	if _, ve := ParseAndValidate([]byte(dup)); ve == nil {
		t.Fatal("expected duplicate JSON key to fail")
	}
	floatVer := `{"schema_version":1.0,"request_id":"r","base_commit":"` + testBaseSHA + `","goal":"g","steps":[]}`
	if _, ve := ParseAndValidate([]byte(floatVer)); ve == nil {
		t.Fatal("expected float schema_version and empty steps to fail")
	}
}

func TestParseAndValidate_AllowsBashScriptFile(t *testing.T) {
	raw := strings.Replace(validPlanJSON(), `["go", "test", "-count=1", "./internal/auth/..."]`, `["bash", "scripts/verify.sh"]`, 1)
	if _, ve := ParseAndValidate([]byte(raw)); ve != nil {
		t.Fatalf("expected direct script invocation to pass, got: %v", ve)
	}
}

func TestPolicyEngine_Precedence(t *testing.T) {
	pe, err := NewPolicyEngine(Step{
		ID:             "s1",
		Objective:      "obj",
		WritableGlobs:  []string{"internal/**"},
		ProtectedGlobs: []string{"internal/**/*_test.go", "internal/auth/locked.go"},
		VerifyCmd:      []string{"go", "test"},
		OracleTests:    []OracleTest{{Path: "internal/auth/oracle.go", Content: "package auth"}},
	})
	if err != nil {
		t.Fatalf("NewPolicyEngine: %v", err)
	}

	cases := []struct {
		path    string
		wantErr error
	}{
		{"internal/auth/jwt.go", nil},
		{"internal/auth/jwt_test.go", ErrProtectedPath},
		{"internal/auth/locked.go", ErrProtectedPath},
		{"internal/auth/oracle.go", ErrProtectedPath},
		{".git/config", ErrProtectedPath},
		{"cmd/main.go", ErrOutsideAllowlist},
		{"../outside.go", ErrInvalidPath},
		{"-flag.go", ErrInvalidPath},
		{"internal/*/x.go", ErrInvalidPath},
	}
	for _, tc := range cases {
		err := pe.AuthorizeWrite(tc.path)
		if tc.wantErr == nil && err != nil {
			t.Errorf("AuthorizeWrite(%q) unexpected error: %v", tc.path, err)
		}
		if tc.wantErr != nil && !errors.Is(err, tc.wantErr) {
			t.Errorf("AuthorizeWrite(%q) = %v, want %v", tc.path, err, tc.wantErr)
		}
	}
}

func TestComputeAssignmentHash_Invariance(t *testing.T) {
	a := Step{
		ID:             "step-one",
		Objective:      "Implement auth",
		Interfaces:     []string{"func A()", "func B()"},
		Invariants:     []string{"inv1", "inv2"},
		WritableGlobs:  []string{"a/**", "b.go"},
		ProtectedGlobs: []string{"**/*_test.go", "go.mod"},
		VerifyCmd:      []string{"go", "test", "./..."},
		RegressionCmd:  []string{"go", "vet", "./..."},
		Env:            map[string]string{"A": "1", "B": "2"},
		OracleTests: []OracleTest{
			{Path: "t1_test.go", Content: "1"},
			{Path: "t2_test.go", Content: "2"},
		},
	}
	b := Step{
		ID:             "renamed-cosmetically",
		Objective:      "Implement auth",
		Interfaces:     []string{"func B()", "func A()"},
		Invariants:     []string{"inv2", "inv1"},
		WritableGlobs:  []string{"./b.go", "a/**"},
		ProtectedGlobs: []string{"go.mod", "**/*_test.go"},
		VerifyCmd:      []string{"go", "test", "./..."},
		RegressionCmd:  []string{"go", "vet", "./..."},
		Env:            map[string]string{"B": "2", "A": "1"},
		OracleTests: []OracleTest{
			{Path: "./t2_test.go", Content: "2"},
			{Path: "t1_test.go", Content: "1"},
		},
	}
	ha, err := ComputeAssignmentHash(a)
	if err != nil {
		t.Fatalf("hash a: %v", err)
	}
	hb, err := ComputeAssignmentHash(b)
	if err != nil {
		t.Fatalf("hash b: %v", err)
	}
	if ha != hb {
		t.Fatalf("expected identical assignment_hash after cosmetic reorder/rename: %s != %s", ha, hb)
	}

	b.Objective = "Implement auth differently"
	hc, err := ComputeAssignmentHash(b)
	if err != nil {
		t.Fatalf("hash c: %v", err)
	}
	if hc == ha {
		t.Fatal("expected objective change to alter assignment_hash")
	}

	b.Objective = a.Objective
	b.VerifyCmd = []string{"./...", "go", "test"}
	hd, err := ComputeAssignmentHash(b)
	if err != nil {
		t.Fatalf("hash d: %v", err)
	}
	if hd == ha {
		t.Fatal("expected verify_cmd argv reorder to alter assignment_hash")
	}
}

func TestComputeCandidateHash_Deterministic(t *testing.T) {
	h1, err := ComputeCandidateHash("ah", []string{"go", "test"}, map[string]string{"b.go": "222", "a.go": "111"})
	if err != nil {
		t.Fatal(err)
	}
	h2, err := ComputeCandidateHash("ah", []string{"go", "test"}, map[string]string{"./a.go": "111", "b.go": "222"})
	if err != nil {
		t.Fatal(err)
	}
	if h1 != h2 {
		t.Fatalf("expected identical candidate hash: %s != %s", h1, h2)
	}
	// Sorting raw keys before cleaning made "./b.go" sort before "a.go" and
	// produced a different order than {"a.go", "b.go"}.
	hOrder, err := ComputeCandidateHash("ah", []string{"go", "test"}, map[string]string{"a.go": "111", "./b.go": "222"})
	if err != nil {
		t.Fatal(err)
	}
	if h1 != hOrder {
		t.Fatalf("cleaned-key ordering changed candidate hash: %s != %s", h1, hOrder)
	}
	hDedup, err := ComputeCandidateHash("ah", []string{"go", "test"}, map[string]string{"a.go": "111", "./a.go": "111", "b.go": "222"})
	if err != nil {
		t.Fatal(err)
	}
	if h1 != hDedup {
		t.Fatalf("duplicate normalized entries changed candidate hash: %s != %s", h1, hDedup)
	}
	hCollide, err := ComputeCandidateHash("ah", []string{"go", "test"}, map[string]string{"a.go": "111", "./a.go": "222", "b.go": "222"})
	if err != nil {
		t.Fatal(err)
	}
	if h1 == hCollide {
		t.Fatal("conflicting normalized entries must change candidate hash")
	}
	hCollide2, err := ComputeCandidateHash("ah", []string{"go", "test"}, map[string]string{"a.go": "222", "b.go": "222"})
	if err != nil {
		t.Fatal(err)
	}
	if hCollide == hCollide2 {
		t.Fatal("candidate hash must retain both values for normalized-key collisions")
	}
	h3, err := ComputeCandidateHash("ah", []string{"go", "test"}, map[string]string{"a.go": "111", "b.go": "<deleted>"})
	if err != nil {
		t.Fatal(err)
	}
	if h1 == h3 {
		t.Fatal("expected deleted marker to change candidate hash")
	}
}

func TestApplyResumePlan_Immutability(t *testing.T) {
	existing, ve := ParseAndValidate([]byte(validPlanJSON()))
	if ve != nil {
		t.Fatal(ve)
	}
	existing.Steps = append(existing.Steps, Step{
		ID:            "second",
		Objective:     "Old step 2",
		Interfaces:    []string{"func Two()"},
		Invariants:    []string{"ok"},
		WritableGlobs: []string{"internal/two/**"},
		VerifyCmd:     []string{"go", "test", "./internal/two/..."},
	})

	updated := *existing
	updated.Steps = append([]Step(nil), existing.Steps...)
	updated.Steps[1].Objective = "Refined step 2"
	merged, ve := ApplyResumePlan(existing, &updated, 1)
	if ve != nil {
		t.Fatalf("expected valid resume merge, got: %v", ve)
	}
	if merged.Steps[1].Objective != "Refined step 2" {
		t.Fatalf("unexpected merged objective: %s", merged.Steps[1].Objective)
	}

	tampered := *existing
	tampered.Steps = append([]Step(nil), existing.Steps...)
	tampered.Steps[0].Objective = "Changed completed step"
	if _, ve := ApplyResumePlan(existing, &tampered, 1); ve == nil {
		t.Fatal("expected completed step modification to be rejected")
	}
}

func TestExpandStepEnv(t *testing.T) {
	got := ExpandStepEnv(map[string]string{
		"GOCACHE":     "$RAIL_CACHE/go",
		"CARGO_HOME":  "${RAIL_CACHE}/cargo",
		"GOPROXY":     "off",
		"OTHER_BARE":  "$RAIL_CACHE_FOO/go",
		"OTHER_BRACE": "${RAIL_CACHE_FOO}/go",
		"UNRELATED":   "$HOME/x",
	}, "/tmp/rc")
	want := map[string]string{
		"GOCACHE":     "/tmp/rc/go",
		"CARGO_HOME":  "/tmp/rc/cargo",
		"GOPROXY":     "off",
		"OTHER_BARE":  "$RAIL_CACHE_FOO/go",
		"OTHER_BRACE": "${RAIL_CACHE_FOO}/go",
		"UNRELATED":   "$HOME/x",
	}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Fatalf("ExpandStepEnv mismatch (-want +got):\n%s", diff)
	}
}

func validPlanStruct() *Plan {
	return &Plan{
		SchemaVersion: 1,
		RequestID:     "req_1",
		BaseCommit:    testBaseSHA,
		Goal:          "goal",
		Context:       []ContextItem{{Statement: "fact", Source: "file.go:1"}},
		Steps: []Step{{
			ID:            "step-1",
			Objective:     "do work",
			Interfaces:    []string{"func A()"},
			Invariants:    []string{"inv"},
			WritableGlobs: []string{"src/**"},
			VerifyCmd:     []string{"go", "test", "./..."},
			OracleTests:   []OracleTest{{Path: "src/oracle_test.go", Content: "package src"}},
		}},
	}
}

func TestValidateRequiredFields(t *testing.T) {
	ve := Validate(&Plan{})
	if ve == nil {
		t.Fatal("Validate(&Plan{}) = nil, want required-field errors")
	}
	wantPaths := []string{
		"$.schema_version",
		"$.request_id",
		"$.base_commit",
		"$.goal",
		"$.steps",
	}
	got := map[string]bool{}
	for _, iss := range ve.Issues {
		got[iss.Path] = true
	}
	for _, p := range wantPaths {
		if !got[p] {
			t.Errorf("Validate(&Plan{}) missing required-field issue at %s; got:\n%v", p, ve)
		}
	}

	ve = Validate(&Plan{
		SchemaVersion: 1,
		RequestID:     "req_1",
		BaseCommit:    testBaseSHA,
		Goal:          "goal",
		Context:       []ContextItem{{}},
		Steps: []Step{{
			OracleTests: []OracleTest{{}},
		}},
	})
	if ve == nil {
		t.Fatal("Validate(struct with missing step/context/oracle fields) = nil, want errors")
	}
	wantStepPaths := []string{
		"$.context[0].statement",
		"$.context[0].source",
		"$.steps[0].id",
		"$.steps[0].objective",
		"$.steps[0].interfaces",
		"$.steps[0].invariants",
		"$.steps[0].writable_globs",
		"$.steps[0].verify_cmd",
		"$.steps[0].oracle_tests[0].path",
		"$.steps[0].oracle_tests[0].content",
	}
	got = map[string]bool{}
	for _, iss := range ve.Issues {
		got[iss.Path] = true
	}
	for _, p := range wantStepPaths {
		if !got[p] {
			t.Errorf("Validate missing nested required-field issue at %s; got:\n%v", p, ve)
		}
	}

	if ve := Validate(validPlanStruct()); ve != nil {
		t.Fatalf("Validate(valid plan) = %v, want nil", ve)
	}

	// ParseAndValidate should not emit duplicate missing_required issues for a
	// single missing JSON property.
	_, parseVE := ParseAndValidate([]byte(`{"goal":"x","steps":[]}`))
	if parseVE == nil {
		t.Fatal("ParseAndValidate with missing fields = nil, want error")
	}
	for _, iss := range parseVE.Issues {
		if iss.Code != "missing_required" {
			continue
		}
		count := 0
		for _, other := range parseVE.Issues {
			if other.Path == iss.Path && other.Code == "missing_required" {
				count++
			}
		}
		if count > 1 {
			t.Errorf("duplicate missing_required issue at %s: %v", iss.Path, parseVE)
		}
	}
}

func TestValidateResumePlanRejectsDroppingActiveStep(t *testing.T) {
	existing := validPlanStruct()
	existing.Steps = append(existing.Steps, Step{
		ID:            "step-2",
		Objective:     "second",
		Interfaces:    []string{"func B()"},
		Invariants:    []string{"inv2"},
		WritableGlobs: []string{"other/**"},
		VerifyCmd:     []string{"go", "test", "./other/..."},
	})
	updated := *existing
	updated.Steps = append([]Step(nil), existing.Steps[:1]...)

	ve := ValidateResumePlan(existing, &updated, 1)
	if ve == nil {
		t.Fatal("expected dropping active step to be rejected")
	}
	found := false
	for _, iss := range ve.Issues {
		if iss.Path == "$.steps" {
			found = true
		}
	}
	if !found {
		t.Errorf("missing $.steps issue for dropped active step: %v", ve)
	}
	if _, ve := ApplyResumePlan(existing, &updated, 1); ve == nil {
		t.Fatal("ApplyResumePlan accepted plan that drops active step")
	}

	// Dropping the active step while also mutating a completed step must report
	// both violations, not stop after the first one.
	updated2 := *existing
	updated2.Steps = append([]Step(nil), existing.Steps[:1]...)
	updated2.Steps[0].Objective = "Changed completed step"
	ve = ValidateResumePlan(existing, &updated2, 1)
	if ve == nil {
		t.Fatal("expected dropped active + modified completed step to be rejected")
	}
	var sawMissingActive, sawImmutable bool
	for _, iss := range ve.Issues {
		switch iss.Code {
		case "missing_active_step":
			sawMissingActive = true
		case "immutable_step":
			sawImmutable = true
		}
	}
	if !sawMissingActive || !sawImmutable {
		t.Errorf("missing combined resume issues: missing_active_step=%v immutable_step=%v; got %v", sawMissingActive, sawImmutable, ve)
	}
}

func TestValidateArgvShellHardening(t *testing.T) {
	forbidden := [][]string{
		{"sh", "-c", "echo hi"},
		{"sh", "-xc", "echo hi"},
		{"bash", "-uc", "echo hi"},
		{"zsh", "-lce", "echo hi"},
		{"dash", "--command", "echo hi"},
		{"bash", "--command=echo hi"},
		{"bash", "-o", "pipefail", "-c", "echo hi"},
		{"bash", "-O", "extglob", "-c", "echo hi"},
		{"bash", "--rcfile", "/tmp/rc", "-c", "echo hi"},
		{"bash", "--rcfile=/tmp/rc", "-c", "echo hi"},
		{"ash", "-c", "echo hi"},
		{"mksh", "-c", "echo hi"},
		{"csh", "-c", "echo hi"},
		{"tcsh", "-c", "echo hi"},
		{"yash", "-c", "echo hi"},
		{"env", "-i", "FOO=bar", "sh", "-c", "echo hi"},
		{"/usr/bin/env", "-u", "HOME", "bash", "-c", "echo hi"},
		{"env", "sh", "-c", "echo hi"},
		{"env", "-S", "echo hi"},
		{"env", "--split-string", "echo hi"},
		{"env", "--split-string=echo hi"},
		{"env", "--split", "echo hi"},
		{"env", "-iS", "echo hi"},
		{"env", "-Sfoo"},
		{"env", "-", "sh", "-c", "echo hi"},
		{"env", "A-B=x", "sh", "-c", "echo hi"},
		{"env", "-a", "fake", "sh", "-c", "echo hi"},
		{"env", "--argv0", "fake", "sh", "-c", "echo hi"},
		{"env", "--argv0=fake", "sh", "-c", "echo hi"},
		{"env", "-u", "HOME", "sh", "-c", "echo hi"},
		{"env", "-C", "/tmp", "sh", "-c", "echo hi"},
		{"busybox", "sh", "-c", "echo hi"},
		{"/bin/busybox", "bash", "-c", "echo hi"},
		{"env", "FOO=1", "busybox", "sh", "-c", "echo hi"},
	}
	for _, argv := range forbidden {
		ve := &ValidationError{}
		validateArgv(argv, "$.steps[0].verify_cmd", ve)
		if ve.empty() {
			t.Errorf("validateArgv(%q) accepted, want shell_string_forbidden", argv)
		}
	}

	allowed := [][]string{
		{"go", "test", "-count=1", "./..."},
		{"bash", "scripts/verify.sh"},
		{"bash", "scripts/test.sh", "-c", "x"},
		{"bash", "--", "-c", "x"},
		{"bash", "-o", "pipefail", "scripts/verify.sh"},
		{"bash", "-O", "extglob", "scripts/verify.sh"},
		{"bash", "--rcfile=/tmp/rc", "scripts/verify.sh"},
		{"env", "FOO=bar", "go", "test", "./..."},
		{"env", "-u", "HOME", "go", "test", "./..."},
		{"env", "-C", "/tmp", "go", "test", "./..."},
		{"env", "-a", "fake", "go", "test", "./..."},
		{"env", "--", "bash", "scripts/verify.sh"},
		{"env", "A-B=x", "go", "test", "./..."},
		{"busybox", "grep", "-c", "foo", "bar"},
	}
	for _, argv := range allowed {
		ve := &ValidationError{}
		validateArgv(argv, "$.steps[0].verify_cmd", ve)
		if !ve.empty() {
			t.Errorf("validateArgv(%q) rejected: %v", argv, ve)
		}
	}

	for _, argv := range [][]string{{}, {"go", ""}, {"", "test"}} {
		ve := &ValidationError{}
		validateArgv(argv, "$.steps[0].verify_cmd", ve)
		if ve.empty() {
			t.Errorf("validateArgv(%q) accepted empty executable/argument", argv)
		}
	}
}

func TestForbiddenEnvKeysAndValidateEnvKey(t *testing.T) {
	for _, key := range []string{
		"LD_PRELOAD", "LD_LIBRARY_PATH", "LD_NEW", "RAIL_CACHE", "RAIL_LLM_API_KEY",
		"RAIL_API_KEY", "RAIL_ANYTHING", "_RAIL_INTERNAL", "BWRAP_FOO",
		"XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_STATE_HOME", "XDG_RUNTIME_DIR",
		"XDG_CACHE_HOME", "XDG_FOO", "BASH_ENV", "ENV", "GLIBC_TUNABLES", "GCONV_PATH",
		"HOME", "PATH", "TMPDIR",
		"ld_preload", "xdg_foo", "rail_cache", "bash_env",
	} {
		if !isForbiddenEnvKey(key) {
			t.Errorf("isForbiddenEnvKey(%q) = false, want true", key)
		}
		if err := ValidateEnvKeyWithForbidden(key); err == nil {
			t.Errorf("ValidateEnvKeyWithForbidden(%q) = nil, want error", key)
		}
	}
	for _, key := range []string{
		"GOPROXY", "GOCACHE", "CGO_ENABLED", "MY_KEY",
		"CARGO_HOME", "PYTHONPATH", "NPM_CONFIG_CACHE",
	} {
		if isForbiddenEnvKey(key) {
			t.Errorf("isForbiddenEnvKey(%q) = true, want false", key)
		}
		if err := ValidateEnvKeyWithForbidden(key); err != nil {
			t.Errorf("ValidateEnvKeyWithForbidden(%q) = %v, want nil", key, err)
		}
	}
	if err := ValidateEnvKeyWithForbidden("MY_SECRET_KEY", "MY_SECRET_KEY"); err == nil {
		t.Error("ValidateEnvKeyWithForbidden extraForbidden exact key was accepted")
	}
	if err := ValidateEnvKeyWithForbidden("MY_SECRET_KEY", "OTHER_KEY"); err != nil {
		t.Errorf("ValidateEnvKeyWithForbidden unrelated extraForbidden rejected: %v", err)
	}
	if err := ValidateEnvKeyWithForbidden("1BAD"); err == nil {
		t.Error("ValidateEnvKeyWithForbidden invalid key name accepted")
	}

	// ParseAndValidate must enforce forbidden env prefixes/keys too.
	raw := strings.Replace(validPlanJSON(),
		`"env": { "GOPROXY": "off", "GOCACHE": "$RAIL_CACHE/gocache" }`,
		`"env": { "LD_FOO": "x", "RAIL_FOO": "y", "BASH_ENV": "z", "XDG_CONFIG_HOME": "/tmp" }`, 1)
	if _, ve := ParseAndValidate([]byte(raw)); ve == nil {
		t.Fatal("ParseAndValidate accepted forbidden env keys")
	}
}

func TestValidateGlobPatternBroadPatterns(t *testing.T) {
	for _, pattern := range []string{
		"*", "**", "***", "****", "**/*", "***/*", "**/**", "**/**/**", "*/**",
		".*", ".*/**", "**/.*", "**/.*/**",
		"{**/*}", "{**/*,cmd/**}", "{*,src/**}", "{**/**,src/**}", "{a/**,**/*}",
		"{**,x}/*", "{a,**/*}/**",
	} {
		if err := ValidateGlobPattern(pattern, true); err == nil {
			t.Errorf("ValidateGlobPattern(%q, true) = nil, want rejection", pattern)
		}
	}
	for _, pattern := range []string{
		"**/.git/**", "foo/.git/config", "{a,.git}/**", "?git", ".git/**",
	} {
		err := ValidateGlobPattern(pattern, true)
		if !errors.Is(err, ErrProtectedPath) {
			t.Errorf("ValidateGlobPattern(%q, true) = %v, want ErrProtectedPath", pattern, err)
		}
	}
	for _, pattern := range []string{
		"internal/**", "internal/auth/*.go", "{cmd/**,docs/**}", "src/a.go",
		"src/**/*.ts", ".github/**",
	} {
		if err := ValidateGlobPattern(pattern, true); err != nil {
			t.Errorf("ValidateGlobPattern(%q, true) = %v, want nil", pattern, err)
		}
	}
	// Broad patterns remain allowed for protected_globs (non-writable).
	for _, pattern := range []string{"**/*", ".*", "**/.git/**"} {
		if err := ValidateGlobPattern(pattern, false); err != nil {
			t.Errorf("ValidateGlobPattern(%q, false) = %v, want nil", pattern, err)
		}
	}

	for _, rel := range []string{"foo/.git/config", ".git", "foo/.git"} {
		if err := ValidateConcretePath(rel); !errors.Is(err, ErrProtectedPath) {
			t.Errorf("ValidateConcretePath(%q) = %v, want ErrProtectedPath", rel, err)
		}
	}
	pe, err := NewPolicyEngine(Step{
		ID:            "s1",
		WritableGlobs: []string{"foo/**"},
	})
	if err != nil {
		t.Fatalf("NewPolicyEngine: %v", err)
	}
	if err := pe.AuthorizeWrite("foo/.git/config"); !errors.Is(err, ErrProtectedPath) {
		t.Errorf("AuthorizeWrite(foo/.git/config) = %v, want ErrProtectedPath", err)
	}
}

func TestParseAndValidateRejectsTrailingTokens(t *testing.T) {
	for _, raw := range []string{
		validPlanJSON() + " trailing",
		validPlanJSON() + " {}",
		validPlanJSON() + " null",
	} {
		if _, ve := ParseAndValidate([]byte(raw)); ve == nil {
			t.Errorf("ParseAndValidate accepted trailing tokens after plan JSON")
		}
	}
	dup := strings.Replace(validPlanJSON(), `"goal":`, `"goal": "duplicate", "goal":`, 1)
	if _, ve := ParseAndValidate([]byte(dup)); ve == nil {
		t.Error("ParseAndValidate accepted duplicate goal key in full plan")
	}
}
