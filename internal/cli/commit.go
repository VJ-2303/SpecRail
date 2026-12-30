package cli

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"path"
	"slices"
	"strconv"
	"strings"

	"rail/internal/plan"
	"rail/internal/store"
	"rail/internal/verifier"
	"rail/internal/workspace"
)

var errCommitScopeViolation = errors.New("commit scope violation")

func (c *coordinator) commitStep2PC(
	ctx context.Context,
	runRow *store.Run,
	stepPK string,
	stepIdx int,
	step plan.Step,
	totalSteps int,
	wtRoot *workspace.Root,
	pe *plan.PolicyEngine,
	assignmentHash string,
	excludePaths map[string]bool,
	gate *verifier.GateResult,
) (string, error) {
	// Enforce regression_cmd actually ran before committing.
	if len(step.RegressionCmd) > 0 && (gate == nil || !gate.RegressionRan) {
		return "", errors.New("refusing to commit: regression_cmd did not run")
	}

	// Verify every oracle test is still present, regular, and unmodified.
	oracleExpected := make(map[string]string, len(step.OracleTests))
	for _, ot := range step.OracleTests {
		clean := path.Clean(ot.Path)
		sum := sha256.Sum256([]byte(ot.Content))
		oracleExpected[clean] = hex.EncodeToString(sum[:])
	}
	for _, op := range pe.OraclePaths() {
		digests, err := workspace.HashFiles(wtRoot, []string{op})
		if err != nil {
			return "", fmt.Errorf("%w: oracle test %s integrity check failed: %w", errCommitScopeViolation, op, err)
		}
		if digests[op] != oracleExpected[op] {
			return "", fmt.Errorf("%w: oracle test %s missing or modified before commit", errCommitScopeViolation, op)
		}
	}

	changed, err := workspace.ChangedPaths(ctx, wtRoot.Dir(), excludePaths)
	if err != nil {
		return "", fmt.Errorf("changed paths before 2PC commit: %w", err)
	}
	stagePaths := make([]string, 0, len(changed))
	sourceChanged := make([]string, 0, len(changed))
	for _, p := range changed {
		clean := path.Clean(p)
		if excludePaths[clean] {
			continue
		}
		if _, isOracle := oracleExpected[clean]; isOracle {
			stagePaths = append(stagePaths, clean)
			continue
		}
		if err := pe.AuthorizeWrite(clean); err != nil {
			return "", fmt.Errorf("%w: refusing to commit unauthorized path %s: %w", errCommitScopeViolation, clean, err)
		}
		stagePaths = append(stagePaths, clean)
		sourceChanged = append(sourceChanged, clean)
	}
	if len(sourceChanged) == 0 {
		return "", fmt.Errorf("%w: refusing to commit with no authorized source changes", errCommitScopeViolation)
	}
	slices.Sort(stagePaths)
	stagePaths = slices.Compact(stagePaths)

	// Re-verify candidate_hash using the exact same cacheCmd key format as verifier.RunGate.
	hashes, err := workspace.HashFiles(wtRoot, sourceChanged)
	if err != nil {
		return "", fmt.Errorf("re-hash before 2PC commit: %w", err)
	}
	cacheCmd := slices.Clone(step.VerifyCmd)
	if len(step.RegressionCmd) > 0 {
		cacheCmd = append(cacheCmd, "--rail-regression-sep--")
		cacheCmd = append(cacheCmd, step.RegressionCmd...)
	} else {
		cacheCmd = append([]string{"verify_only:"}, cacheCmd...)
	}
	candHash, err := plan.ComputeCandidateHash(assignmentHash, cacheCmd, hashes)
	if err != nil {
		return "", err
	}
	if gate != nil && gate.CandidateHash != "" && candHash != gate.CandidateHash {
		return "", fmt.Errorf("candidate_hash drift before commit (%s != %s)", candHash, gate.CandidateHash)
	}

	// Phase 1: write tree + persist pending_commit_json.
	expectedParent := runRow.CurrentCommit
	treeSHA, err := workspace.WriteTree2PC(ctx, wtRoot.Dir(), stagePaths)
	if err != nil {
		return "", fmt.Errorf("2PC write-tree: %w", err)
	}
	if err := c.db.SetPendingCommit(ctx, runRow.RunID, store.PendingCommit{
		ExpectedParentSHA: expectedParent,
		TreeSHA:           treeSHA,
		StepID:            step.ID,
		StepIndex:         stepIdx,
		CandidateHash:     candHash,
		ChangedPaths:      stagePaths,
	}); err != nil {
		return "", fmt.Errorf("2PC persist pending commit: %w", err)
	}

	// Phase 2: commit --no-verify + verify HEAD triplet + atomic DB finalize.
	msg := fmt.Sprintf("rail(%s): %s\n\nRun-ID: %s\nCandidate-Hash: %s\n", step.ID, step.Objective, runRow.RunID, candHash)
	commitSHA, err := workspace.Commit2PC(ctx, wtRoot.Dir(), msg)
	if err != nil {
		return "", fmt.Errorf("2PC commit: %w", err)
	}
	trip, err := workspace.InspectHeadTriplet(ctx, wtRoot.Dir())
	if err != nil {
		return "", fmt.Errorf("2PC inspect HEAD triplet: %w", err)
	}
	if trip.Head != commitSHA || trip.Tree != treeSHA || trip.Parent != expectedParent {
		return "", fmt.Errorf("2PC HEAD triplet mismatch: head=%s tree=%s parent=%s (want tree=%s parent=%s)",
			trip.Head, trip.Tree, trip.Parent, treeSHA, expectedParent)
	}

	runDone := stepIdx+1 >= totalSteps
	if err := c.db.CompleteStepCommit(ctx, runRow.RunID, stepPK, commitSHA, expectedParent, treeSHA, stepIdx+1, runDone); err != nil {
		return "", fmt.Errorf("2PC finalize DB: %w", err)
	}
	runRow.CurrentCommit = commitSHA
	runRow.ActiveStepIndex = stepIdx + 1
	if runDone {
		runRow.Status = store.RunStatusSucceeded
	}
	return commitSHA, nil
}

// stripExcludedDiffs removes unified diff sections whose source or destination
// path is in excluded (such as .worktreeinclude copies). It handles quoted
// paths, escaped bytes, paths with spaces, deletions, and /dev/null untracked headers.
func stripExcludedDiffs(diff string, excluded map[string]bool) string {
	if len(excluded) == 0 || diff == "" {
		return diff
	}
	// Split into sections starting at each "diff --git " header.
	lines := strings.Split(diff, "\n")
	var out strings.Builder
	var section []string
	hasContent := false

	flush := func() {
		if len(section) == 0 {
			return
		}
		if !diffSectionExcluded(section, excluded) {
			if hasContent {
				out.WriteByte('\n')
			}
			out.WriteString(strings.Join(section, "\n"))
			hasContent = true
		}
		section = section[:0]
	}

	for _, line := range lines {
		if strings.HasPrefix(line, "diff --git ") {
			flush()
		}
		section = append(section, line)
	}
	flush()
	return out.String()
}

func diffSectionExcluded(section []string, excluded map[string]bool) bool {
	if len(section) == 0 || !strings.HasPrefix(section[0], "diff --git ") {
		return false
	}
	a, b, ok := parseDiffGitPaths(section[0])
	if ok {
		if isExcludedDiffPath(a, "a/", excluded) || isExcludedDiffPath(b, "b/", excluded) {
			return true
		}
	}
	// Fallback: inspect "--- " and "+++ " headers in case an unquoted rename or path
	// containing " b/" made the "diff --git " header ambiguous.
	for _, line := range section[1:] {
		if strings.HasPrefix(line, "@@ ") {
			break
		}
		if rest, found := strings.CutPrefix(line, "--- "); found {
			if p, ok := parseSingleGitDiffPath(rest); ok && isExcludedDiffPath(p, "a/", excluded) {
				return true
			}
		} else if rest, found := strings.CutPrefix(line, "+++ "); found {
			if p, ok := parseSingleGitDiffPath(rest); ok && isExcludedDiffPath(p, "b/", excluded) {
				return true
			}
		}
	}
	return false
}

func isExcludedDiffPath(raw, prefix string, excluded map[string]bool) bool {
	if raw == "" || raw == "/dev/null" || raw == "a/dev/null" || raw == "b/dev/null" {
		return false
	}
	stripped := strings.TrimPrefix(raw, prefix)
	return excluded[path.Clean(stripped)]
}

func parseDiffGitPaths(header string) (a, b string, ok bool) {
	rest, found := strings.CutPrefix(header, "diff --git ")
	if !found || rest == "" {
		return "", "", false
	}

	// Quoted first token (or both quoted).
	if rest[0] == '"' {
		tokA, tail, err := unquoteGitPath(rest)
		if err != nil {
			return "", "", false
		}
		tail = strings.TrimLeft(tail, " ")
		if tail == "" {
			return "", "", false
		}
		var tokB string
		if tail[0] == '"' {
			tokB, _, err = unquoteGitPath(tail)
			if err != nil {
				return "", "", false
			}
		} else {
			tokB = tail
		}
		return tokA, tokB, true
	}

	// Untracked diff from `git diff --no-index -- /dev/null <rel>`.
	if after, found := strings.CutPrefix(rest, "a/dev/null b/"); found {
		tokB, err := maybeUnquoteGitPath(after)
		if err != nil {
			tokB = after
		}
		return "a/dev/null", "b/" + strings.TrimPrefix(tokB, "b/"), true
	}
	if strings.HasSuffix(rest, " b/dev/null") {
		before := strings.TrimSuffix(rest, " b/dev/null")
		return before, "b/dev/null", true
	}

	// Unquoted pair: handle paths with spaces when both sides match ("a/X b/X").
	if strings.HasPrefix(rest, "a/") {
		if idx := strings.Index(rest, " b/"); idx > 0 {
			candA := rest[:idx]
			candB := rest[idx+1:]
			// Walk all " b/" occurrences so a filename containing " b/" still matches a/X == b/X.
			searchFrom := 0
			for {
				pos := strings.Index(rest[searchFrom:], " b/")
				if pos < 0 {
					break
				}
				pos += searchFrom
				la := rest[:pos]
				lb := rest[pos+1:]
				if strings.TrimPrefix(la, "a/") == strings.TrimPrefix(lb, "b/") {
					return la, lb, true
				}
				if strings.HasPrefix(lb, `b/"`) || (len(lb) > 2 && lb[2] == '"') {
					break
				}
				searchFrom = pos + 3
			}
			// If b is quoted right after a/, parse b cleanly.
			if strings.Contains(rest, ` "b/`) {
				pos := strings.Index(rest, ` "b/`)
				tokB, _, err := unquoteGitPath(rest[pos+1:])
				if err == nil {
					return rest[:pos], tokB, true
				}
			}
			return candA, candB, true
		}
	}

	// Last resort: two whitespace-separated tokens.
	fields := strings.Fields(rest)
	if len(fields) == 2 {
		return fields[0], fields[1], true
	}
	return "", "", false
}

func parseSingleGitDiffPath(rest string) (string, bool) {
	rest = strings.TrimRight(rest, "\r")
	if rest == "" || rest == "/dev/null" {
		return "", false
	}
	if rest[0] == '"' {
		p, _, err := unquoteGitPath(rest)
		if err != nil {
			return "", false
		}
		return p, true
	}
	// Strip optional trailing tab metadata (rare in unified diff headers).
	if i := strings.IndexByte(rest, '\t'); i >= 0 {
		rest = rest[:i]
	}
	return rest, true
}

func maybeUnquoteGitPath(s string) (string, error) {
	if strings.HasPrefix(s, `"`) {
		p, _, err := unquoteGitPath(s)
		return p, err
	}
	return s, nil
}

// unquoteGitPath decodes one leading Git C-quoted string ("...") including
// standard escapes and \OOO octal byte sequences.
func unquoteGitPath(s string) (unquoted, tail string, err error) {
	if len(s) < 2 || s[0] != '"' {
		return "", s, errors.New("expected leading quote")
	}
	var b strings.Builder
	for i := 1; i < len(s); i++ {
		ch := s[i]
		if ch == '"' {
			return b.String(), s[i+1:], nil
		}
		if ch != '\\' {
			b.WriteByte(ch)
			continue
		}
		i++
		if i >= len(s) {
			return "", s, errors.New("unterminated escape in quoted git path")
		}
		switch s[i] {
		case 'a':
			b.WriteByte('\a')
		case 'b':
			b.WriteByte('\b')
		case 'f':
			b.WriteByte('\f')
		case 'n':
			b.WriteByte('\n')
		case 'r':
			b.WriteByte('\r')
		case 't':
			b.WriteByte('\t')
		case 'v':
			b.WriteByte('\v')
		case '\\', '"':
			b.WriteByte(s[i])
		case '0', '1', '2', '3':
			if i+2 >= len(s) {
				return "", s, errors.New("truncated octal escape in quoted git path")
			}
			val, perr := strconv.ParseUint(s[i:i+3], 8, 8)
			if perr != nil {
				return "", s, perr
			}
			b.WriteByte(byte(val))
			i += 2
		default:
			b.WriteByte(s[i])
		}
	}
	return "", s, errors.New("unterminated quoted git path")
}
