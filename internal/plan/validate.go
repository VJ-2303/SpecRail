package plan

import (
	"bytes"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"fmt"
	"path"
	"regexp"
	"slices"
	"strings"
)

var (
	requestIDRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)
	stepIDRe    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
	commitSHARe = regexp.MustCompile(`^[0-9a-f]{40}$`)
	envKeyRe    = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)
)

// forbiddenEnvKeys lists exact environment variable names plans may never override.
var forbiddenEnvKeys = map[string]struct{}{
	"RAIL_CACHE":       {},
	"RAIL_LLM_API_KEY": {},
	"RAIL_API_KEY":     {},
	"HOME":             {},
	"TMPDIR":           {},
	"XDG_CACHE_HOME":   {},
	"XDG_CONFIG_HOME":  {},
	"XDG_DATA_HOME":    {},
	"XDG_STATE_HOME":   {},
	"XDG_RUNTIME_DIR":  {},
	"BASH_ENV":         {},
	"ENV":              {},
	"GLIBC_TUNABLES":   {},
	"GCONV_PATH":       {},
	"PATH":             {},
}

// forbiddenEnvPrefixes lists environment variable prefixes plans may never
// override (loader injection, Rail internals, sandbox internals).
var forbiddenEnvPrefixes = []string{
	"LD_",
	"RAIL_",
	"_RAIL_",
	"BWRAP_",
	"XDG_",
}

var shellBinaries = map[string]struct{}{
	"sh":   {},
	"bash": {},
	"dash": {},
	"zsh":  {},
	"fish": {},
	"ksh":  {},
	"ash":  {},
	"mksh": {},
	"csh":  {},
	"tcsh": {},
	"yash": {},
}

// Issue is a single validation diagnostic collected during ParseAndValidate.
type Issue struct {
	Path    string `json:"path"`
	Code    string `json:"code"`
	Message string `json:"message"`
}

// ValidationError collects every structural and semantic error in one batch.
type ValidationError struct {
	Issues []Issue `json:"issues"`
}

func (e *ValidationError) Error() string {
	if e == nil || len(e.Issues) == 0 {
		return ErrInvalidPlan.Error()
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%s (%d issues):", ErrInvalidPlan.Error(), len(e.Issues))
	for _, iss := range e.Issues {
		fmt.Fprintf(&b, "\n  - [%s] %s: %s", iss.Code, iss.Path, iss.Message)
	}
	return b.String()
}

func (e *ValidationError) Unwrap() error { return ErrInvalidPlan }

func (e *ValidationError) add(p, code, msg string) {
	e.Issues = append(e.Issues, Issue{Path: p, Code: code, Message: msg})
}

func (e *ValidationError) empty() bool { return len(e.Issues) == 0 }

// ParseAndValidate strictly decodes raw plan.json bytes and collects every
// schema, path, glob, command, env, and oracle validation error in one pass.
func ParseAndValidate(raw []byte) (*Plan, *ValidationError) {
	ve := &ValidationError{}
	if len(bytes.TrimSpace(raw)) == 0 {
		ve.add("$", "empty", "plan JSON is empty")
		return nil, ve
	}

	// jsontext syntax check enforces RFC 8259 validity, single top-level value,
	// and rejects duplicate object keys in Go 1.27's encoding/json/v2.
	var top jsontext.Value
	if err := jsonv2.Unmarshal(raw, &top); err != nil {
		ve.add("$", "invalid_json", err.Error())
		return nil, ve
	}

	obj, err := decodeObject(top)
	if err != nil {
		ve.add("$", "invalid_type", "plan root must be a JSON object")
		return nil, ve
	}

	p := &Plan{}
	validatePlanObject(obj, p, ve)
	if !ve.empty() {
		return nil, ve
	}
	return p, nil
}

// Validate checks an already-constructed Plan struct for all semantic rules,
// including required fields.
func Validate(p *Plan) *ValidationError {
	ve := &ValidationError{}
	if p == nil {
		ve.add("$", "nil_plan", "plan must not be nil")
		return ve
	}
	validatePlanSemantics(p, ve, true)
	if !ve.empty() {
		return ve
	}
	return nil
}

var planAllowedKeys = map[string]struct{}{
	"schema_version": {},
	"request_id":     {},
	"base_commit":    {},
	"goal":           {},
	"context":        {},
	"steps":          {},
}

var contextAllowedKeys = map[string]struct{}{
	"statement": {},
	"source":    {},
}

var stepAllowedKeys = map[string]struct{}{
	"id":              {},
	"objective":       {},
	"interfaces":      {},
	"invariants":      {},
	"writable_globs":  {},
	"protected_globs": {},
	"verify_cmd":      {},
	"regression_cmd":  {},
	"env":             {},
	"oracle_tests":    {},
}

var oracleAllowedKeys = map[string]struct{}{
	"path":    {},
	"content": {},
}

func validatePlanObject(obj map[string]jsontext.Value, p *Plan, ve *ValidationError) {
	checkUnknownKeys(obj, "$", planAllowedKeys, ve)

	if v, ok := requireField(obj, "$", "schema_version", ve); ok {
		if n, ok := decodeExactInt(v); ok {
			p.SchemaVersion = n
			if n == 0 {
				ve.add("$.schema_version", "unsupported_version", fmt.Sprintf("expected %d, got 0", SchemaVersion))
			}
		} else {
			ve.add("$.schema_version", "invalid_type", "must be an integer")
		}
	}
	if v, ok := requireField(obj, "$", "request_id", ve); ok {
		if s, ok := decodeString(v); ok {
			p.RequestID = s
			if s == "" {
				ve.add("$.request_id", "missing_required", "request_id must not be empty")
			}
		} else {
			ve.add("$.request_id", "invalid_type", "must be a string")
		}
	}
	if v, ok := requireField(obj, "$", "base_commit", ve); ok {
		if s, ok := decodeString(v); ok {
			p.BaseCommit = s
			if s == "" {
				ve.add("$.base_commit", "missing_required", "base_commit must not be empty")
			}
		} else {
			ve.add("$.base_commit", "invalid_type", "must be a string")
		}
	}
	if v, ok := requireField(obj, "$", "goal", ve); ok {
		if s, ok := decodeString(v); ok {
			p.Goal = s
			if s == "" {
				ve.add("$.goal", "missing_required", "goal must not be empty")
			}
		} else {
			ve.add("$.goal", "invalid_type", "must be a string")
		}
	}
	if v, ok := obj["context"]; ok {
		arr, ok := decodeArray(v)
		if !ok {
			ve.add("$.context", "invalid_type", "must be an array")
		} else {
			p.Context = make([]ContextItem, 0, len(arr))
			for i, elem := range arr {
				ep := fmt.Sprintf("$.context[%d]", i)
				cObj, err := decodeObject(elem)
				if err != nil {
					ve.add(ep, "invalid_type", "must be an object")
					continue
				}
				checkUnknownKeys(cObj, ep, contextAllowedKeys, ve)
				var item ContextItem
				if sv, ok := requireField(cObj, ep, "statement", ve); ok {
					if s, ok := decodeString(sv); ok {
						item.Statement = s
						if s == "" {
							ve.add(ep+".statement", "missing_required", "statement must not be empty")
						}
					} else {
						ve.add(ep+".statement", "invalid_type", "must be a string")
					}
				}
				if sv, ok := requireField(cObj, ep, "source", ve); ok {
					if s, ok := decodeString(sv); ok {
						item.Source = s
						if s == "" {
							ve.add(ep+".source", "missing_required", "source must not be empty")
						}
					} else {
						ve.add(ep+".source", "invalid_type", "must be a string")
					}
				}
				p.Context = append(p.Context, item)
			}
		}
	}
	if v, ok := requireField(obj, "$", "steps", ve); ok {
		arr, ok := decodeArray(v)
		if !ok {
			ve.add("$.steps", "invalid_type", "must be an array")
		} else {
			p.Steps = make([]Step, 0, len(arr))
			for i, elem := range arr {
				sp := fmt.Sprintf("$.steps[%d]", i)
				sObj, err := decodeObject(elem)
				if err != nil {
					ve.add(sp, "invalid_type", "must be an object")
					continue
				}
				step := decodeStepObject(sObj, sp, ve)
				p.Steps = append(p.Steps, step)
			}
		}
	}

	// Required JSON properties were already enforced by requireField; skip
	// duplicate missing-field diagnostics here.
	validatePlanSemantics(p, ve, false)
}

func decodeStepObject(obj map[string]jsontext.Value, sp string, ve *ValidationError) Step {
	checkUnknownKeys(obj, sp, stepAllowedKeys, ve)
	var step Step

	if v, ok := requireField(obj, sp, "id", ve); ok {
		if s, ok := decodeString(v); ok {
			step.ID = s
			if s == "" {
				ve.add(sp+".id", "missing_required", "id must not be empty")
			}
		} else {
			ve.add(sp+".id", "invalid_type", "must be a string")
		}
	}
	if v, ok := requireField(obj, sp, "objective", ve); ok {
		if s, ok := decodeString(v); ok {
			step.Objective = s
			if s == "" {
				ve.add(sp+".objective", "missing_required", "objective must not be empty")
			}
		} else {
			ve.add(sp+".objective", "invalid_type", "must be a string")
		}
	}
	if v, ok := requireField(obj, sp, "interfaces", ve); ok {
		step.Interfaces = decodeStringSlice(v, sp+".interfaces", ve)
	}
	if v, ok := requireField(obj, sp, "invariants", ve); ok {
		step.Invariants = decodeStringSlice(v, sp+".invariants", ve)
	}
	if v, ok := requireField(obj, sp, "writable_globs", ve); ok {
		step.WritableGlobs = decodeStringSlice(v, sp+".writable_globs", ve)
	}
	if v, ok := obj["protected_globs"]; ok {
		step.ProtectedGlobs = decodeStringSlice(v, sp+".protected_globs", ve)
	}
	if v, ok := requireField(obj, sp, "verify_cmd", ve); ok {
		step.VerifyCmd = decodeStringSlice(v, sp+".verify_cmd", ve)
	}
	if v, ok := obj["regression_cmd"]; ok {
		step.RegressionCmd = decodeStringSlice(v, sp+".regression_cmd", ve)
	}
	if v, ok := obj["env"]; ok {
		eObj, err := decodeObject(v)
		if err != nil {
			ve.add(sp+".env", "invalid_type", "must be an object mapping string keys to string values")
		} else {
			step.Env = make(map[string]string, len(eObj))
			for k, rawVal := range eObj {
				if s, ok := decodeString(rawVal); ok {
					step.Env[k] = s
				} else {
					ve.add(sp+".env."+k, "invalid_type", "value must be a string")
				}
			}
		}
	}
	if v, ok := obj["oracle_tests"]; ok {
		arr, ok := decodeArray(v)
		if !ok {
			ve.add(sp+".oracle_tests", "invalid_type", "must be an array")
		} else {
			step.OracleTests = make([]OracleTest, 0, len(arr))
			for i, elem := range arr {
				op := fmt.Sprintf("%s.oracle_tests[%d]", sp, i)
				oObj, err := decodeObject(elem)
				if err != nil {
					ve.add(op, "invalid_type", "must be an object")
					continue
				}
				checkUnknownKeys(oObj, op, oracleAllowedKeys, ve)
				var ot OracleTest
				if pv, ok := requireField(oObj, op, "path", ve); ok {
					if s, ok := decodeString(pv); ok {
						ot.Path = s
						if s == "" {
							ve.add(op+".path", "missing_required", "path must not be empty")
						}
					} else {
						ve.add(op+".path", "invalid_type", "must be a string")
					}
				}
				if cv, ok := requireField(oObj, op, "content", ve); ok {
					if s, ok := decodeString(cv); ok {
						ot.Content = s
						if s == "" {
							ve.add(op+".content", "missing_required", "content must not be empty")
						}
					} else {
						ve.add(op+".content", "invalid_type", "must be a string")
					}
				}
				step.OracleTests = append(step.OracleTests, ot)
			}
		}
	}
	return step
}

func validatePlanSemantics(p *Plan, ve *ValidationError, checkRequired bool) {
	if p.SchemaVersion == 0 {
		if checkRequired {
			ve.add("$.schema_version", "missing_required", fmt.Sprintf("schema_version is required (must be %d)", SchemaVersion))
		}
	} else if p.SchemaVersion != SchemaVersion {
		ve.add("$.schema_version", "unsupported_version", fmt.Sprintf("expected %d, got %d", SchemaVersion, p.SchemaVersion))
	}
	if p.RequestID == "" {
		if checkRequired {
			ve.add("$.request_id", "missing_required", "request_id is required")
		}
	} else if !requestIDRe.MatchString(p.RequestID) {
		ve.add("$.request_id", "invalid_format", "must match ^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
	}
	if p.BaseCommit == "" {
		if checkRequired {
			ve.add("$.base_commit", "missing_required", "base_commit is required")
		}
	} else if !commitSHARe.MatchString(p.BaseCommit) {
		ve.add("$.base_commit", "invalid_format", "must be a 40-character lowercase hex Git commit SHA")
	}
	if p.Goal == "" {
		if checkRequired {
			ve.add("$.goal", "missing_required", "goal is required")
		}
	} else if strings.TrimSpace(p.Goal) == "" {
		ve.add("$.goal", "blank", "must not be blank")
	}
	for i, ctx := range p.Context {
		cp := fmt.Sprintf("$.context[%d]", i)
		if ctx.Statement == "" {
			if checkRequired {
				ve.add(cp+".statement", "missing_required", "statement is required")
			}
		} else if strings.TrimSpace(ctx.Statement) == "" {
			ve.add(cp+".statement", "blank", "must not be blank")
		}
		if ctx.Source == "" {
			if checkRequired {
				ve.add(cp+".source", "missing_required", "source is required")
			}
		} else if strings.TrimSpace(ctx.Source) == "" {
			ve.add(cp+".source", "blank", "must not be blank")
		}
	}
	if p.Steps == nil {
		if checkRequired {
			ve.add("$.steps", "missing_required", "steps is required")
		}
	} else if len(p.Steps) == 0 {
		ve.add("$.steps", "empty", "must contain at least one step")
	}

	seenIDs := make(map[string]struct{}, len(p.Steps))
	for i, step := range p.Steps {
		sp := fmt.Sprintf("$.steps[%d]", i)
		if step.ID == "" {
			if checkRequired {
				ve.add(sp+".id", "missing_required", "id is required")
			}
		} else if !stepIDRe.MatchString(step.ID) {
			ve.add(sp+".id", "invalid_format", "must match ^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
		} else if _, dup := seenIDs[step.ID]; dup {
			ve.add(sp+".id", "duplicate", fmt.Sprintf("duplicate step id %q", step.ID))
		} else {
			seenIDs[step.ID] = struct{}{}
		}
		if step.Objective == "" {
			if checkRequired {
				ve.add(sp+".objective", "missing_required", "objective is required")
			}
		} else if strings.TrimSpace(step.Objective) == "" {
			ve.add(sp+".objective", "blank", "must not be blank")
		}
		if step.Interfaces == nil && checkRequired {
			ve.add(sp+".interfaces", "missing_required", "interfaces is required")
		}
		for j, s := range step.Interfaces {
			if strings.TrimSpace(s) == "" {
				ve.add(fmt.Sprintf("%s.interfaces[%d]", sp, j), "blank", "must not be blank")
			}
		}
		if step.Invariants == nil && checkRequired {
			ve.add(sp+".invariants", "missing_required", "invariants is required")
		}
		for j, s := range step.Invariants {
			if strings.TrimSpace(s) == "" {
				ve.add(fmt.Sprintf("%s.invariants[%d]", sp, j), "blank", "must not be blank")
			}
		}
		if step.WritableGlobs == nil {
			if checkRequired {
				ve.add(sp+".writable_globs", "missing_required", "writable_globs is required")
			}
		} else if len(step.WritableGlobs) == 0 {
			ve.add(sp+".writable_globs", "empty", "must contain at least one glob pattern")
		}
		seenW := make(map[string]struct{}, len(step.WritableGlobs))
		for j, g := range step.WritableGlobs {
			gp := fmt.Sprintf("%s.writable_globs[%d]", sp, j)
			if err := ValidateGlobPattern(g, true); err != nil {
				ve.add(gp, "invalid_glob", err.Error())
				continue
			}
			clean := path.Clean(g)
			if _, dup := seenW[clean]; dup {
				ve.add(gp, "duplicate", fmt.Sprintf("duplicate writable glob %q", clean))
			}
			seenW[clean] = struct{}{}
		}
		seenP := make(map[string]struct{}, len(step.ProtectedGlobs))
		for j, g := range step.ProtectedGlobs {
			gp := fmt.Sprintf("%s.protected_globs[%d]", sp, j)
			if err := ValidateGlobPattern(g, false); err != nil {
				ve.add(gp, "invalid_glob", err.Error())
				continue
			}
			clean := path.Clean(g)
			if _, dup := seenP[clean]; dup {
				ve.add(gp, "duplicate", fmt.Sprintf("duplicate protected glob %q", clean))
			}
			seenP[clean] = struct{}{}
		}
		if step.VerifyCmd == nil {
			if checkRequired {
				ve.add(sp+".verify_cmd", "missing_required", "verify_cmd is required")
			}
		} else {
			validateArgv(step.VerifyCmd, sp+".verify_cmd", ve)
		}
		if step.RegressionCmd != nil {
			validateArgv(step.RegressionCmd, sp+".regression_cmd", ve)
		}
		for _, k := range slices.Sorted(mapsKeys(step.Env)) {
			ep := sp + ".env." + k
			if !envKeyRe.MatchString(k) {
				ve.add(ep, "invalid_env_key", fmt.Sprintf("invalid env key %q", k))
			} else if isForbiddenEnvKey(k) {
				ve.add(ep, "forbidden_env_key", fmt.Sprintf("env key %q is forbidden", k))
			}
			if strings.ContainsRune(step.Env[k], 0) {
				ve.add(ep, "invalid_env_value", "must not contain NUL byte")
			}
		}
		seenOracles := make(map[string]struct{}, len(step.OracleTests))
		totalOracleBytes := 0
		for j, ot := range step.OracleTests {
			op := fmt.Sprintf("%s.oracle_tests[%d]", sp, j)
			if ot.Path == "" {
				if checkRequired {
					ve.add(op+".path", "missing_required", "path is required")
				}
			} else if err := ValidateConcretePath(ot.Path); err != nil {
				ve.add(op+".path", "invalid_path", err.Error())
			} else {
				clean := path.Clean(ot.Path)
				if _, dup := seenOracles[clean]; dup {
					ve.add(op+".path", "duplicate", fmt.Sprintf("duplicate oracle path %q", clean))
				}
				seenOracles[clean] = struct{}{}
			}
			if ot.Content == "" {
				if checkRequired {
					ve.add(op+".content", "missing_required", "content is required")
				}
			} else if strings.TrimSpace(ot.Content) == "" {
				ve.add(op+".content", "blank", "must not be blank")
			}
			totalOracleBytes += len(ot.Content)
		}
		if totalOracleBytes > DefaultMaxOracleBytes {
			ve.add(sp+".oracle_tests", "size_limit", fmt.Sprintf("combined oracle_tests size %d exceeds limit %d bytes", totalOracleBytes, DefaultMaxOracleBytes))
		}
	}
}

func validateArgv(argv []string, fieldPath string, ve *ValidationError) {
	if len(argv) == 0 {
		ve.add(fieldPath, "empty", "command argv must not be empty")
		return
	}
	for i, arg := range argv {
		ap := fmt.Sprintf("%s[%d]", fieldPath, i)
		if strings.ContainsRune(arg, 0) {
			ve.add(ap, "invalid_arg", "must not contain NUL byte")
		}
		if i == 0 && strings.TrimSpace(arg) == "" {
			ve.add(ap, "blank", "executable must not be empty")
		} else if i > 0 && arg == "" {
			ve.add(ap, "blank", "argument must not be empty")
		}
	}
	base, rest, envSplit := resolveInvokedBinary(argv)
	if envSplit {
		ve.add(fieldPath, "shell_string_forbidden", "env -S/--split-string command strings are forbidden; pass executable argv directly")
		return
	}
	if _, isShell := shellBinaries[base]; isShell && shellHasCommandString(rest) {
		ve.add(fieldPath, "shell_string_forbidden", "shell -c string commands are forbidden; pass executable argv directly")
	}
}

// shellHasCommandString reports whether shell argv (rest[0] is the shell
// binary) requests command-string execution via -c/--command. Only shell
// options before the first script/operand are inspected, and "--" ends option
// parsing.
func shellHasCommandString(rest []string) bool {
	if len(rest) < 2 {
		return false
	}
	args := rest[1:]
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			return false
		}
		if arg == "-" || !strings.HasPrefix(arg, "-") {
			return false
		}
		if strings.HasPrefix(arg, "--") {
			if isShellCommandFlag(arg) {
				return true
			}
			name, _, hasValue := strings.Cut(arg[2:], "=")
			if !hasValue && (name == "rcfile" || name == "init-file") {
				i++ // option consumes the next argv element
			}
			continue
		}
		cluster := arg[1:]
		for j := 0; j < len(cluster); j++ {
			switch cluster[j] {
			case 'c':
				return true
			case 'o', 'O':
				if j == len(cluster)-1 {
					i++ // option name is supplied as the next argv element
				}
				j = len(cluster)
			}
		}
	}
	return false
}

// isShellCommandFlag reports whether arg asks a shell to execute a command
// string, including combined short flags such as -xc, -lce, or --command.
func isShellCommandFlag(arg string) bool {
	if arg == "--command" || strings.HasPrefix(arg, "--command=") {
		return true
	}
	if len(arg) < 2 || arg[0] != '-' || arg[1] == '-' {
		return false
	}
	return strings.ContainsRune(arg[1:], 'c')
}

// resolveInvokedBinary unwraps env (with its options and KEY=VALUE
// assignments) and busybox wrappers to find the actual invoked binary and the
// argv slice starting at that binary. The third return value reports whether
// env -S/--split-string was encountered.
func resolveInvokedBinary(argv []string) (string, []string, bool) {
	i := 0
	for i < len(argv) {
		switch path.Base(argv[i]) {
		case "env":
			i++
			for i < len(argv) {
				arg := argv[i]
				if arg == "--" {
					i++
					break
				}
				if strings.HasPrefix(arg, "-") {
					takesArg, splitString := envOption(arg)
					if splitString {
						return "", nil, true
					}
					if takesArg && i+1 < len(argv) {
						i += 2
					} else {
						i++
					}
					continue
				}
				// env(1) treats any operand containing '=' as a variable
				// assignment, regardless of whether the name is a valid shell
				// identifier.
				if strings.Contains(arg, "=") {
					i++
					continue
				}
				goto next
			}
		case "busybox":
			i++
			for i < len(argv) && argv[i] == "--" {
				i++
			}
		default:
			return path.Base(argv[i]), argv[i:], false
		}
	next:
	}
	return "", nil, false
}

// envOption classifies an env(1) wrapper option. It returns whether the option
// consumes the next argv element and whether it is -S/--split-string.
func envOption(arg string) (takesArg, splitString bool) {
	if strings.HasPrefix(arg, "--") {
		name, _, hasValue := strings.Cut(arg[2:], "=")
		if name != "" && longOptionMatches(name, "split-string") {
			return false, true
		}
		if name != "" && (longOptionMatches(name, "argv0") ||
			longOptionMatches(name, "env0-from") ||
			longOptionMatches(name, "unset") ||
			longOptionMatches(name, "chdir")) {
			return !hasValue, false
		}
		return false, false
	}
	for i := 1; i < len(arg); i++ {
		switch arg[i] {
		case 'S':
			return false, true
		case 'a', 'u', 'C':
			if i == len(arg)-1 {
				return true, false
			}
			return false, false
		}
	}
	return false, false
}

func longOptionMatches(abbrev, full string) bool {
	return strings.HasPrefix(full, abbrev)
}

func isForbiddenEnvKey(k string) bool {
	upper := strings.ToUpper(k)
	if _, bad := forbiddenEnvKeys[upper]; bad {
		return true
	}
	for _, prefix := range forbiddenEnvPrefixes {
		if strings.HasPrefix(upper, prefix) {
			return true
		}
	}
	return false
}

// ValidateEnvKeyWithForbidden validates that key is a well-formed environment
// variable name that is not forbidden by plan policy or extraForbidden (for
// example the user's configured inference API key variable).
func ValidateEnvKeyWithForbidden(key string, extraForbidden ...string) error {
	if !envKeyRe.MatchString(key) {
		return fmt.Errorf("%w: invalid env key %q", ErrInvalidPlan, key)
	}
	if isForbiddenEnvKey(key) {
		return fmt.Errorf("%w: env key %q is forbidden", ErrInvalidPlan, key)
	}
	for _, extra := range extraForbidden {
		if extra != "" && key == extra {
			return fmt.Errorf("%w: env key %q is forbidden", ErrInvalidPlan, key)
		}
	}
	return nil
}

// ValidateResumePlan enforces that completed steps (index < activeStepIndex)
// remain immutable when resuming with an updated plan.json.
func ValidateResumePlan(existing, updated *Plan, activeStepIndex int) *ValidationError {
	ve := &ValidationError{}
	if existing == nil || updated == nil {
		ve.add("$", "nil_plan", "existing and updated plans must not be nil")
		return ve
	}
	if activeStepIndex < 0 || activeStepIndex > len(existing.Steps) {
		ve.add("$.active_step_index", "out_of_range", fmt.Sprintf("active step index %d out of range [0,%d]", activeStepIndex, len(existing.Steps)))
		return ve
	}
	if updated.BaseCommit != existing.BaseCommit {
		ve.add("$.base_commit", "immutable", fmt.Sprintf("cannot change base_commit on resume (%s -> %s)", existing.BaseCommit, updated.BaseCommit))
	}
	if len(updated.Steps) < activeStepIndex {
		ve.add("$.steps", "missing_completed_steps", fmt.Sprintf("updated plan has %d steps; expected at least %d immutable completed steps", len(updated.Steps), activeStepIndex))
		return ve
	}
	if activeStepIndex < len(existing.Steps) && len(updated.Steps) <= activeStepIndex {
		ve.add("$.steps", "missing_active_step", fmt.Sprintf("updated plan has %d steps; cannot drop active step at index %d", len(updated.Steps), activeStepIndex))
	}
	for i := range activeStepIndex {
		sp := fmt.Sprintf("$.steps[%d]", i)
		oldHash, err := ComputeAssignmentHash(existing.Steps[i])
		if err != nil {
			ve.add(sp, "hash_error", err.Error())
			continue
		}
		newHash, err := ComputeAssignmentHash(updated.Steps[i])
		if err != nil {
			ve.add(sp, "hash_error", err.Error())
			continue
		}
		if updated.Steps[i].ID != existing.Steps[i].ID || newHash != oldHash {
			ve.add(sp, "immutable_step", fmt.Sprintf("%s: completed step %q cannot be modified on resume", ErrResumeImmutableStep.Error(), existing.Steps[i].ID))
		}
	}
	if !ve.empty() {
		return ve
	}
	return nil
}

// ApplyResumePlan merges immutable completed steps from existing with the active
// and future steps from updated after validating immutability.
func ApplyResumePlan(existing, updated *Plan, activeStepIndex int) (*Plan, *ValidationError) {
	if ve := ValidateResumePlan(existing, updated, activeStepIndex); ve != nil {
		return nil, ve
	}
	merged := *existing
	merged.Goal = updated.Goal
	merged.Context = slices.Clone(updated.Context)
	merged.Steps = make([]Step, 0, len(updated.Steps))
	merged.Steps = append(merged.Steps, existing.Steps[:activeStepIndex]...)
	merged.Steps = append(merged.Steps, updated.Steps[activeStepIndex:]...)
	if ve := Validate(&merged); ve != nil {
		return nil, ve
	}
	return &merged, nil
}

func checkUnknownKeys(obj map[string]jsontext.Value, objPath string, allowed map[string]struct{}, ve *ValidationError) {
	for _, k := range slices.Sorted(mapsKeys(obj)) {
		if _, ok := allowed[k]; !ok {
			ve.add(objPath+"."+k, "unknown_field", fmt.Sprintf("unexpected property %q", k))
		}
	}
}

func requireField(obj map[string]jsontext.Value, objPath, key string, ve *ValidationError) (jsontext.Value, bool) {
	v, ok := obj[key]
	if !ok {
		ve.add(objPath+"."+key, "missing_required", fmt.Sprintf("required property %q is missing", key))
		return nil, false
	}
	return v, true
}

func decodeObject(raw jsontext.Value) (map[string]jsontext.Value, error) {
	var m map[string]jsontext.Value
	if err := jsonv2.Unmarshal(raw, &m); err != nil {
		return nil, err
	}
	if m == nil {
		return nil, fmt.Errorf("expected object, got null")
	}
	return m, nil
}

func decodeArray(raw jsontext.Value) ([]jsontext.Value, bool) {
	var arr []jsontext.Value
	if err := jsonv2.Unmarshal(raw, &arr); err != nil || arr == nil {
		return nil, false
	}
	return arr, true
}

func decodeString(raw jsontext.Value) (string, bool) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '"' {
		return "", false
	}
	var s string
	if err := jsonv2.Unmarshal(raw, &s); err != nil {
		return "", false
	}
	return s, true
}

func decodeExactInt(raw jsontext.Value) (int, bool) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.ContainsAny(trimmed, ".eE") {
		return 0, false
	}
	if trimmed[0] != '-' && (trimmed[0] < '0' || trimmed[0] > '9') {
		return 0, false
	}
	var n int
	if err := jsonv2.Unmarshal(raw, &n); err != nil {
		return 0, false
	}
	return n, true
}

func decodeStringSlice(raw jsontext.Value, fieldPath string, ve *ValidationError) []string {
	arr, ok := decodeArray(raw)
	if !ok {
		ve.add(fieldPath, "invalid_type", "must be an array of strings")
		return nil
	}
	out := make([]string, 0, len(arr))
	for i, elem := range arr {
		if s, ok := decodeString(elem); ok {
			out = append(out, s)
		} else {
			ve.add(fmt.Sprintf("%s[%d]", fieldPath, i), "invalid_type", "must be a string")
		}
	}
	return out
}

func mapsKeys[V any](m map[string]V) func(func(string) bool) {
	return func(yield func(string) bool) {
		for k := range m {
			if !yield(k) {
				return
			}
		}
	}
}
