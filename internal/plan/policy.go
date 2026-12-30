package plan

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"fmt"
	"maps"
	"path"
	"slices"
	"strings"

	"github.com/bmatcuk/doublestar/v4"
)

// PolicyEngine enforces default-deny allowlist authorization and computes
// anti-gaming canonical digests for a single step.
type PolicyEngine struct {
	step           Step
	writableGlobs  []string
	protectedGlobs []string
	oraclePaths    map[string]struct{}
	oracleSorted   []string
}

// NewPolicyEngine validates a step's path/glob sets and builds a PolicyEngine.
func NewPolicyEngine(step Step) (*PolicyEngine, error) {
	writable := make([]string, 0, len(step.WritableGlobs))
	for _, g := range step.WritableGlobs {
		if err := ValidateGlobPattern(g, true); err != nil {
			return nil, fmt.Errorf("writable_globs %q: %w", g, err)
		}
		writable = append(writable, path.Clean(g))
	}
	if len(writable) == 0 {
		return nil, fmt.Errorf("%w: writable_globs must not be empty", ErrInvalidGlob)
	}

	protected := make([]string, 0, len(step.ProtectedGlobs))
	for _, g := range step.ProtectedGlobs {
		if err := ValidateGlobPattern(g, false); err != nil {
			return nil, fmt.Errorf("protected_globs %q: %w", g, err)
		}
		protected = append(protected, path.Clean(g))
	}

	oracles := make(map[string]struct{}, len(step.OracleTests))
	oracleSorted := make([]string, 0, len(step.OracleTests))
	for _, ot := range step.OracleTests {
		if err := ValidateConcretePath(ot.Path); err != nil {
			return nil, fmt.Errorf("oracle_tests %q: %w", ot.Path, err)
		}
		clean := path.Clean(ot.Path)
		if _, dup := oracles[clean]; dup {
			return nil, fmt.Errorf("%w: duplicate oracle path %q", ErrInvalidPath, clean)
		}
		oracles[clean] = struct{}{}
		oracleSorted = append(oracleSorted, clean)
	}
	slices.Sort(oracleSorted)

	return &PolicyEngine{
		step:           step,
		writableGlobs:  writable,
		protectedGlobs: protected,
		oraclePaths:    oracles,
		oracleSorted:   oracleSorted,
	}, nil
}

// AuthorizeWrite enforces precedence:
// .git/** > oracle_tests > protected_globs > writable_globs > default-deny.
func (p *PolicyEngine) AuthorizeWrite(relPath string) error {
	if err := ValidateConcretePath(relPath); err != nil {
		return err
	}
	clean := path.Clean(relPath)

	if isGitPath(clean) {
		return fmt.Errorf("%w: %s (.git is immutable)", ErrProtectedPath, clean)
	}
	if p.IsOraclePath(clean) {
		return fmt.Errorf("%w: %s (oracle test is read-only)", ErrProtectedPath, clean)
	}
	if p.MatchProtected(clean) {
		return fmt.Errorf("%w: %s (matches protected_globs)", ErrProtectedPath, clean)
	}
	if !p.MatchWritable(clean) {
		return fmt.Errorf("%w: %s", ErrOutsideAllowlist, clean)
	}
	return nil
}

// MatchWritable reports whether a cleaned relative path matches writable_globs.
func (p *PolicyEngine) MatchWritable(relPath string) bool {
	return matchAnyGlob(p.writableGlobs, path.Clean(relPath))
}

// MatchProtected reports whether a cleaned relative path matches protected_globs.
func (p *PolicyEngine) MatchProtected(relPath string) bool {
	clean := path.Clean(relPath)
	return isGitPath(clean) || matchAnyGlob(p.protectedGlobs, clean)
}

// IsOraclePath reports whether relPath is one of the step's oracle test files.
func (p *PolicyEngine) IsOraclePath(relPath string) bool {
	_, ok := p.oraclePaths[path.Clean(relPath)]
	return ok
}

// OraclePaths returns a sorted copy of oracle test relative paths.
func (p *PolicyEngine) OraclePaths() []string {
	return slices.Clone(p.oracleSorted)
}

// WritableGlobs returns a copy of normalized writable globs.
func (p *PolicyEngine) WritableGlobs() []string {
	return slices.Clone(p.writableGlobs)
}

// ProtectedGlobs returns a copy of normalized protected globs.
func (p *PolicyEngine) ProtectedGlobs() []string {
	return slices.Clone(p.protectedGlobs)
}

func matchAnyGlob(globs []string, cleanPath string) bool {
	for _, g := range globs {
		if ok, err := doublestar.Match(g, cleanPath); err == nil && ok {
			return true
		}
	}
	return false
}

func isGitPath(cleanPath string) bool {
	for seg := range strings.SplitSeq(cleanPath, "/") {
		if seg == ".git" {
			return true
		}
	}
	return false
}

// ValidateConcretePath rejects empty, absolute, traversal, leading -/@,
// backslash, NUL, and wildcard paths.
func ValidateConcretePath(rel string) error {
	if rel == "" {
		return fmt.Errorf("%w: path is empty", ErrInvalidPath)
	}
	if strings.ContainsRune(rel, 0) {
		return fmt.Errorf("%w: path contains NUL byte", ErrInvalidPath)
	}
	if strings.ContainsRune(rel, '\\') {
		return fmt.Errorf("%w: path contains backslash", ErrInvalidPath)
	}
	if strings.HasPrefix(rel, "/") {
		return fmt.Errorf("%w: path must be relative", ErrInvalidPath)
	}
	if strings.HasPrefix(rel, "-") || strings.HasPrefix(rel, "@") {
		return fmt.Errorf("%w: path must not start with '-' or '@'", ErrInvalidPath)
	}
	if strings.ContainsAny(rel, "*?[]") {
		return fmt.Errorf("%w: concrete path must not contain glob wildcards", ErrInvalidPath)
	}
	if hasDotDotSegment(rel) {
		return fmt.Errorf("%w: path must not contain '..' segment", ErrInvalidPath)
	}
	clean := path.Clean(rel)
	if clean == "." || clean == ".." || strings.HasPrefix(clean, "../") {
		return fmt.Errorf("%w: path resolves outside workspace root", ErrInvalidPath)
	}
	if isGitPath(clean) {
		return fmt.Errorf("%w: .git paths are forbidden", ErrProtectedPath)
	}
	return nil
}

// ValidateGlobPattern checks glob syntax and path safety rules. When isWritable
// is true it additionally blocks overly broad repo-wide patterns and .git globs.
func ValidateGlobPattern(pattern string, isWritable bool) error {
	if pattern == "" {
		return fmt.Errorf("%w: glob is empty", ErrInvalidGlob)
	}
	if strings.ContainsRune(pattern, 0) {
		return fmt.Errorf("%w: glob contains NUL byte", ErrInvalidGlob)
	}
	if strings.ContainsRune(pattern, '\\') {
		return fmt.Errorf("%w: glob contains backslash", ErrInvalidGlob)
	}
	if strings.HasPrefix(pattern, "/") {
		return fmt.Errorf("%w: glob must be relative", ErrInvalidGlob)
	}
	if strings.HasPrefix(pattern, "-") || strings.HasPrefix(pattern, "@") {
		return fmt.Errorf("%w: glob must not start with '-' or '@'", ErrInvalidGlob)
	}
	if hasDotDotSegment(pattern) {
		return fmt.Errorf("%w: glob must not contain '..' segment", ErrInvalidGlob)
	}
	if !doublestar.ValidatePattern(pattern) {
		return fmt.Errorf("%w: invalid glob syntax", ErrInvalidGlob)
	}

	alternatives, ok := expandBraceAlternatives(pattern, maxGlobBraceAlternatives)
	if !ok {
		return fmt.Errorf("%w: glob brace expansion exceeds %d alternatives or is malformed", ErrInvalidGlob, maxGlobBraceAlternatives)
	}
	for _, alt := range alternatives {
		if strings.HasPrefix(alt, "/") {
			return fmt.Errorf("%w: glob must be relative", ErrInvalidGlob)
		}
		if strings.HasPrefix(alt, "-") || strings.HasPrefix(alt, "@") {
			return fmt.Errorf("%w: glob must not start with '-' or '@'", ErrInvalidGlob)
		}
		if hasDotDotSegment(alt) {
			return fmt.Errorf("%w: glob must not contain '..' segment", ErrInvalidGlob)
		}
		if !doublestar.ValidatePattern(alt) {
			return fmt.Errorf("%w: invalid glob syntax", ErrInvalidGlob)
		}
	}

	if isWritable {
		if isOverlyBroadWritableGlob(pattern) {
			return fmt.Errorf("%w: overly broad writable glob %q is forbidden", ErrInvalidGlob, pattern)
		}
		for _, alt := range alternatives {
			if isGitGlobPath(path.Clean(alt)) {
				return fmt.Errorf("%w: writable glob must not target .git", ErrProtectedPath)
			}
		}
	}
	return nil
}

const maxGlobBraceAlternatives = 256

// expandBraceAlternatives expands doublestar brace groups (including nested
// groups and groups with prefix/suffix text) while bounding the total number
// of alternatives. It returns false on malformed input or when the limit would
// be exceeded.
func expandBraceAlternatives(s string, limit int) ([]string, bool) {
	if limit <= 0 {
		return nil, false
	}
	open := -1
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '[':
			i = skipGlobClass(s, i)
		case '{':
			open = i
		}
		if open >= 0 {
			break
		}
	}
	if open < 0 {
		return []string{s}, true
	}

	depth := 0
	start := open + 1
	var alts []string
	var closeIdx int
	for i := open; i < len(s); i++ {
		switch s[i] {
		case '[':
			i = skipGlobClass(s, i)
		case '{':
			depth++
		case '}':
			depth--
			if depth == 0 {
				alts = append(alts, s[start:i])
				closeIdx = i
				goto matched
			}
		case ',':
			if depth == 1 {
				alts = append(alts, s[start:i])
				start = i + 1
			}
		}
	}
	return nil, false

matched:
	prefix := s[:open]
	suffixExp, ok := expandBraceAlternatives(s[closeIdx+1:], limit)
	if !ok {
		return nil, false
	}
	var out []string
	for _, alt := range alts {
		altExp, ok := expandBraceAlternatives(alt, limit)
		if !ok {
			return nil, false
		}
		for _, ae := range altExp {
			for _, se := range suffixExp {
				if len(out) >= limit {
					return nil, false
				}
				out = append(out, prefix+ae+se)
			}
		}
	}
	return out, true
}

// skipGlobClass returns the index of the closing ']' for the character class
// starting at start, or len(s)-1 if there is no closing bracket.
func skipGlobClass(s string, start int) int {
	j := start + 1
	if j < len(s) && (s[j] == '^' || s[j] == '!') {
		j++
	}
	if j < len(s) && s[j] == ']' {
		j++
	}
	for j < len(s) {
		if s[j] == ']' {
			return j
		}
		j++
	}
	return len(s) - 1
}

// isOverlyBroadWritableGlob reports whether any brace-expanded alternative of
// pattern is a root-wide wildcard or a broad dotfile pattern.
func isOverlyBroadWritableGlob(pattern string) bool {
	alts, ok := expandBraceAlternatives(pattern, maxGlobBraceAlternatives)
	if !ok {
		return true
	}
	for _, alt := range alts {
		clean := path.Clean(alt)
		if isOverlyBroadCleanGlob(clean) || isBroadDotfileGlob(clean) {
			return true
		}
	}
	return false
}

func isOverlyBroadCleanGlob(clean string) bool {
	if clean == "" || clean == "." || clean == "/" {
		return true
	}
	for _, seg := range strings.Split(clean, "/") {
		if !isWildcardOnlySegment(seg) {
			return false
		}
	}
	return true
}

func isWildcardOnlySegment(seg string) bool {
	if seg == "" {
		return false
	}
	for i := 0; i < len(seg); i++ {
		if seg[i] != '*' {
			return false
		}
	}
	return true
}

// isBroadDotfileGlob rejects writable patterns that broadly blanket hidden
// files/directories such as "*", ".*", or "**/.*/**".
func isBroadDotfileGlob(clean string) bool {
	for _, seg := range strings.Split(clean, "/") {
		if len(seg) >= 2 && seg[0] == '.' && strings.ContainsAny(seg[1:2], "*?[") {
			return true
		}
	}
	return false
}

// isGitGlobPath reports whether a writable glob explicitly targets a .git
// directory segment (for example ".git/**", "**/.git/**", or ".git*").
func isGitGlobPath(clean string) bool {
	for _, seg := range strings.Split(clean, "/") {
		if seg == ".git" {
			return true
		}
		if strings.ContainsAny(seg, "*?[") && !isWildcardOnlySegment(seg) {
			if ok, err := doublestar.Match(seg, ".git"); err == nil && ok {
				return true
			}
		}
	}
	return false
}

func hasDotDotSegment(p string) bool {
	for seg := range strings.SplitSeq(p, "/") {
		if seg == ".." {
			return true
		}
	}
	return false
}

// ExpandStepEnv returns a cloned env map with $RAIL_CACHE and ${RAIL_CACHE}
// replaced by railCache. Expansion is boundary-aware: names such as
// $RAIL_CACHE_FOO are left untouched.
func ExpandStepEnv(env map[string]string, railCache string) map[string]string {
	if len(env) == 0 {
		return nil
	}
	out := make(map[string]string, len(env))
	for k, v := range env {
		out[k] = expandRailCache(v, railCache)
	}
	return out
}

// expandRailCache expands only exact $RAIL_CACHE and ${RAIL_CACHE} references,
// preserving all other $ references (including $RAIL_CACHE_FOO) verbatim.
func expandRailCache(s, railCache string) string {
	var b strings.Builder
	for i := 0; i < len(s); {
		if s[i] != '$' {
			b.WriteByte(s[i])
			i++
			continue
		}
		if strings.HasPrefix(s[i:], "${RAIL_CACHE}") {
			b.WriteString(railCache)
			i += len("${RAIL_CACHE}")
			continue
		}
		const bare = "$RAIL_CACHE"
		if strings.HasPrefix(s[i:], bare) {
			next := i + len(bare)
			if next == len(s) || !isEnvNameChar(s[next]) {
				b.WriteString(railCache)
				i = next
				continue
			}
		}
		b.WriteByte('$')
		i++
	}
	return b.String()
}

func isEnvNameChar(c byte) bool {
	return c == '_' || (c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')
}

type canonicalEnvEntry struct {
	Key   string `json:"key"`
	Value string `json:"value"`
}

type canonicalOracleEntry struct {
	Path    string `json:"path"`
	Content string `json:"content"`
}

type canonicalAssignment struct {
	Objective      string                 `json:"objective"`
	Interfaces     []string               `json:"interfaces"`
	Invariants     []string               `json:"invariants"`
	WritableGlobs  []string               `json:"writable_globs"`
	ProtectedGlobs []string               `json:"protected_globs"`
	VerifyCmd      []string               `json:"verify_cmd"`
	RegressionCmd  []string               `json:"regression_cmd"`
	Env            []canonicalEnvEntry    `json:"env"`
	OracleTests    []canonicalOracleEntry `json:"oracle_tests"`
}

// ComputeAssignmentHash returns the SHA-256 hex digest of the RFC 8785 canonical
// JSON representation of a step's contract, excluding id and list ordering for
// interfaces, invariants, writable_globs, protected_globs, env, and oracle_tests.
func ComputeAssignmentHash(step Step) (string, error) {
	ifaces := sortedNonNilCopy(step.Interfaces)
	invs := sortedNonNilCopy(step.Invariants)
	writable := sortedCleanGlobs(step.WritableGlobs)
	protected := sortedCleanGlobs(step.ProtectedGlobs)

	verifyCmd := slices.Clone(step.VerifyCmd)
	if verifyCmd == nil {
		verifyCmd = []string{}
	}
	regressionCmd := slices.Clone(step.RegressionCmd)
	if regressionCmd == nil {
		regressionCmd = []string{}
	}

	envEntries := make([]canonicalEnvEntry, 0, len(step.Env))
	for _, k := range slices.Sorted(maps.Keys(step.Env)) {
		envEntries = append(envEntries, canonicalEnvEntry{Key: k, Value: step.Env[k]})
	}

	oracleEntries := make([]canonicalOracleEntry, 0, len(step.OracleTests))
	for _, ot := range step.OracleTests {
		oracleEntries = append(oracleEntries, canonicalOracleEntry{
			Path:    path.Clean(ot.Path),
			Content: ot.Content,
		})
	}
	slices.SortFunc(oracleEntries, func(a, b canonicalOracleEntry) int {
		if c := strings.Compare(a.Path, b.Path); c != 0 {
			return c
		}
		return strings.Compare(a.Content, b.Content)
	})

	payload := canonicalAssignment{
		Objective:      step.Objective,
		Interfaces:     ifaces,
		Invariants:     invs,
		WritableGlobs:  writable,
		ProtectedGlobs: protected,
		VerifyCmd:      verifyCmd,
		RegressionCmd:  regressionCmd,
		Env:            envEntries,
		OracleTests:    oracleEntries,
	}
	return canonicalSHA256(payload)
}

// ComputePlanDigest returns the SHA-256 hex digest of the RFC 8785 canonical
// JSON representation of the full plan.
func ComputePlanDigest(p *Plan) (string, error) {
	return canonicalSHA256(p)
}

type canonicalCandidate struct {
	AssignmentHash string              `json:"assignment_hash"`
	VerifyCmd      []string            `json:"verify_cmd"`
	Files          []canonicalEnvEntry `json:"files"`
}

// ComputeCandidateHash returns the deterministic SHA-256 hex digest of sorted
// (rel_path, digest) pairs combined with assignmentHash and verifyCmd.
func ComputeCandidateHash(assignmentHash string, verifyCmd []string, fileDigests map[string]string) (string, error) {
	vc := slices.Clone(verifyCmd)
	if vc == nil {
		vc = []string{}
	}
	files := make([]canonicalEnvEntry, 0, len(fileDigests))
	for k, v := range fileDigests {
		files = append(files, canonicalEnvEntry{Key: path.Clean(k), Value: v})
	}
	slices.SortFunc(files, func(a, b canonicalEnvEntry) int {
		if c := strings.Compare(a.Key, b.Key); c != 0 {
			return c
		}
		return strings.Compare(a.Value, b.Value)
	})
	// Deduplicate identical entries that arose from raw keys such as "a.go"
	// and "./a.go" normalizing to the same cleaned path.
	if len(files) > 1 {
		deduped := files[:1]
		for _, f := range files[1:] {
			last := deduped[len(deduped)-1]
			if f.Key == last.Key && f.Value == last.Value {
				continue
			}
			deduped = append(deduped, f)
		}
		files = deduped
	}
	return canonicalSHA256(canonicalCandidate{
		AssignmentHash: assignmentHash,
		VerifyCmd:      vc,
		Files:          files,
	})
}

func canonicalSHA256(v any) (string, error) {
	raw, err := jsonv2.Marshal(v)
	if err != nil {
		return "", fmt.Errorf("marshal canonical payload: %w", err)
	}
	jv := jsontext.Value(raw)
	if err := jv.Canonicalize(); err != nil {
		return "", fmt.Errorf("canonicalize JSON (RFC 8785): %w", err)
	}
	sum := sha256.Sum256(jv)
	return hex.EncodeToString(sum[:]), nil
}

func sortedNonNilCopy(in []string) []string {
	out := slices.Clone(in)
	if out == nil {
		return []string{}
	}
	slices.Sort(out)
	return out
}

func sortedCleanGlobs(in []string) []string {
	out := make([]string, 0, len(in))
	for _, g := range in {
		out = append(out, path.Clean(g))
	}
	slices.Sort(out)
	return out
}
