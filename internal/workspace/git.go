package workspace

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"unicode/utf8"
)

const (
	maxGitStderrBytes          = 8192
	maxUntrackedDiffBytes      = 4 * 1024 * 1024
	maxUntrackedDiffFiles      = 200
	maxUntrackedLineCountBytes = 16 * 1024 * 1024
)

// HeadTriplet records the commit, tree, and parent SHAs of HEAD for 2PC verification.
type HeadTriplet struct {
	Head   string
	Tree   string
	Parent string // Empty string for a root commit.
}

// WorktreeInfo describes a newly created isolated worktree and files copied via .worktreeinclude.
type WorktreeInfo struct {
	Path          string
	Branch        string
	BaseCommit    string
	IncludedPaths map[string]bool
}

var blockedGitEnv = map[string]bool{
	"GIT_DIR":                          true,
	"GIT_WORK_TREE":                    true,
	"GIT_INDEX_FILE":                   true,
	"GIT_OBJECT_DIRECTORY":             true,
	"GIT_ALTERNATE_OBJECT_DIRECTORIES": true,
	"GIT_COMMON_DIR":                   true,
	"GIT_CEILING_DIRECTORIES":          true,
	"GIT_LITERAL_PATHSPECS":            true,
	"GIT_ICASE_PATHSPECS":              true,
	"GIT_GLOB_PATHSPECS":               true,
	"GIT_NOGLOB_PATHSPECS":             true,
	"GIT_EXTERNAL_DIFF":                true,
	"GIT_PREFIX":                       true,
	"GIT_ATTR_SOURCE":                  true,
	"GIT_CONFIG_COUNT":                 true,
	"GIT_CONFIG_PARAMETERS":            true,
	"GIT_CONFIG_GLOBAL":                true,
	"GIT_CONFIG_SYSTEM":                true,
	"GIT_CONFIG_NOSYSTEM":              true,
	"GIT_ASKPASS":                      true,
	"GIT_PAGER":                        true,
	"GIT_SSH_COMMAND":                  true,
	"GIT_TERMINAL_PROMPT":              true,
}

func buildNulStdin(paths []string) []byte {
	var buf bytes.Buffer
	for _, p := range paths {
		buf.WriteString(p)
		buf.WriteByte(0)
	}
	return buf.Bytes()
}

// SanitizedGitEnv returns os.Environ() with hostile GIT_* overrides stripped,
// GIT_TERMINAL_PROMPT=0 and GIT_LITERAL_PATHSPECS=1 forced, plus any extra entries.
func SanitizedGitEnv(extra ...string) []string {
	env := os.Environ()
	out := make([]string, 0, len(env)+3+len(extra))
	for _, entry := range env {
		key, _, ok := strings.Cut(entry, "=")
		if !ok || blockedGitEnv[key] || key == "LC_ALL" || key == "LC_MESSAGES" {
			continue
		}
		out = append(out, entry)
	}
	// Pin LC_MESSAGES=C so git diff --stat summaries stay parseable across locales while preserving UTF-8 LC_CTYPE.
	out = append(out, "GIT_TERMINAL_PROMPT=0", "GIT_LITERAL_PATHSPECS=1", "LC_MESSAGES=C")
	out = append(out, extra...)
	return out
}

func runGit(ctx context.Context, dir string, stdin []byte, args ...string) (stdout, stderr []byte, exitCode int, err error) {
	return runGitWithEnv(ctx, dir, stdin, nil, args...)
}

func runGitWithEnv(ctx context.Context, dir string, stdin []byte, extraEnv []string, args ...string) (stdout, stderr []byte, exitCode int, err error) {
	fullArgs := make([]string, 0, len(args)+8)
	fullArgs = append(fullArgs, "-c", "core.quotepath=false", "-c", "core.fsmonitor=false", "-c", "diff.noprefix=false", "-c", "diff.mnemonicPrefix=false")
	fullArgs = append(fullArgs, args...)

	cmd := exec.CommandContext(ctx, "git", fullArgs...)
	if dir != "" {
		cmd.Dir = dir
	}
	cmd.Env = SanitizedGitEnv(extraEnv...)
	if stdin != nil {
		cmd.Stdin = bytes.NewReader(stdin)
	}
	var outBuf, errBuf bytes.Buffer
	cmd.Stdout = &outBuf
	cmd.Stderr = &errBuf

	runErr := cmd.Run()
	if runErr != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return outBuf.Bytes(), errBuf.Bytes(), -1, fmt.Errorf("%w: git %s: %w", ErrGitCommand, firstArg(args), ctxErr)
		}
		var exitErr *exec.ExitError
		if errors.As(runErr, &exitErr) {
			exitCode = exitErr.ExitCode()
		} else {
			exitCode = -1
		}
		errText := strings.TrimSpace(truncateString(errBuf.String(), maxGitStderrBytes))
		return outBuf.Bytes(), errBuf.Bytes(), exitCode, fmt.Errorf("%w: git %s (exit %d): %s: %w", ErrGitCommand, firstArg(args), exitCode, errText, runErr)
	}
	return outBuf.Bytes(), errBuf.Bytes(), 0, nil
}

func firstArg(args []string) string {
	if len(args) == 0 {
		return ""
	}
	return args[0]
}

func truncateString(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	return s[:maxBytes] + "..."
}

func splitNul(data []byte) []string {
	if len(data) == 0 {
		return nil
	}
	parts := bytes.Split(data, []byte{0})
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if len(p) == 0 {
			continue
		}
		out = append(out, string(p))
	}
	return out
}

func isHexSHA(s string) bool {
	if len(s) != 40 {
		return false
	}
	for i := range s {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') && (c < 'A' || c > 'F') {
			return false
		}
	}
	return true
}

// IsGitInternalPath reports whether any path segment of rel is ".git".
func IsGitInternalPath(rel string) bool {
	for seg := range strings.SplitSeq(rel, "/") {
		if seg == ".git" {
			return true
		}
	}
	return false
}

func RepoRoot(ctx context.Context, dir string) (string, error) {
	out, _, _, err := runGit(ctx, dir, nil, "rev-parse", "--show-toplevel")
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(out)), nil
}

// ResolveCommit resolves rev to a full 40-character commit SHA.
func ResolveCommit(ctx context.Context, dir, rev string) (string, error) {
	if rev == "" || strings.HasPrefix(rev, "-") || strings.ContainsRune(rev, '\x00') {
		return "", fmt.Errorf("%w: invalid revision %q", ErrInvalidPath, rev)
	}
	out, _, _, err := runGit(ctx, dir, nil, "rev-parse", "--verify", "--end-of-options", rev+"^{commit}")
	if err != nil {
		return "", err
	}
	sha := strings.TrimSpace(string(out))
	if !isHexSHA(sha) {
		return "", fmt.Errorf("%w: unexpected commit SHA %q", ErrGitCommand, sha)
	}
	return sha, nil
}

// IsCleanCheckout reports whether dir has no tracked or untracked changes.
func IsCleanCheckout(ctx context.Context, dir string) (bool, error) {
	out, _, _, err := runGit(ctx, dir, nil, "status", "--porcelain=v1", "-z", "--untracked-files=normal")
	if err != nil {
		return false, err
	}
	return len(out) == 0, nil
}

// ListFilesNul lists tracked and non-ignored untracked repository paths using NUL delimiters.
func ListFilesNul(ctx context.Context, dir string) ([]string, error) {
	out, _, _, err := runGit(ctx, dir, nil, "ls-files", "-z", "--cached", "--others", "--exclude-standard")
	if err != nil {
		return nil, err
	}
	return splitNul(out), nil
}

// CreateWorktree creates branchName at baseCommit, checks it out into worktreePath,
// and copies gitignored files allowlisted by repoRoot/.worktreeinclude using openat2
// on both source and destination (never symlinking; skipping symlinks and dirs).
func CreateWorktree(ctx context.Context, repoRoot, worktreePath, branchName, baseCommit string) (*WorktreeInfo, error) {
	if branchName == "" || strings.HasPrefix(branchName, "-") || strings.ContainsRune(branchName, '\x00') {
		return nil, fmt.Errorf("%w: invalid branch name %q", ErrInvalidPath, branchName)
	}
	sha, err := ResolveCommit(ctx, repoRoot, baseCommit)
	if err != nil {
		return nil, err
	}
	absWT, err := filepath.Abs(worktreePath)
	if err != nil {
		return nil, fmt.Errorf("resolve worktree path %q: %w", worktreePath, err)
	}
	if err := os.MkdirAll(filepath.Dir(absWT), 0o700); err != nil {
		return nil, fmt.Errorf("create worktree parent directory: %w", err)
	}

	if _, _, _, err := runGit(ctx, repoRoot, nil, "worktree", "add", "-b", branchName, absWT, sha); err != nil {
		return nil, err
	}

	info := &WorktreeInfo{
		Path:          absWT,
		Branch:        branchName,
		BaseCommit:    sha,
		IncludedPaths: make(map[string]bool),
	}

	if err := copyWorktreeIncludes(ctx, repoRoot, absWT, info.IncludedPaths); err != nil {
		_ = RemoveWorktree(context.WithoutCancel(ctx), repoRoot, absWT)
		_, _, _, _ = runGit(context.WithoutCancel(ctx), repoRoot, nil, "branch", "-D", "--", branchName)
		return nil, err
	}
	return info, nil
}

func copyWorktreeIncludes(ctx context.Context, repoRoot, worktreePath string, recorded map[string]bool) error {
	srcRoot, err := OpenRoot(repoRoot)
	if err != nil {
		return err
	}
	defer func() { _ = srcRoot.Close() }()

	incInfo, err := srcRoot.StatFile(".worktreeinclude")
	if err != nil {
		if errors.Is(err, ErrNotFound) || errors.Is(err, ErrSymlinkEncountered) {
			return nil
		}
		return fmt.Errorf("stat .worktreeinclude: %w", err)
	}
	if !incInfo.IsRegular {
		return nil
	}

	out, _, _, err := runGit(ctx, repoRoot, nil, "ls-files", "-z", "--others", "--ignored", "--exclude-from=.worktreeinclude")
	if err != nil {
		return fmt.Errorf("list .worktreeinclude matches: %w", err)
	}
	candidates := splitNul(out)
	if len(candidates) == 0 {
		return nil
	}

	// Intersect .worktreeinclude matches with actually gitignored files so
	// non-ignored untracked files are never copied as worktree includes.
	// Use `git check-ignore -z --stdin` so large ignored trees (e.g. node_modules)
	// are not crawled unnecessarily.
	ignoredOut, _, exitCode, err := runGit(ctx, repoRoot, buildNulStdin(candidates), "--no-literal-pathspecs", "check-ignore", "-z", "--stdin")
	if err != nil {
		if exitCode == 1 && ctx.Err() == nil {
			// Exit code 1 means none of the candidate paths are gitignored.
			return nil
		}
		return fmt.Errorf("check gitignored .worktreeinclude files: %w", err)
	}
	ignoredFiles := splitNul(ignoredOut)
	if len(ignoredFiles) == 0 {
		return nil
	}
	ignoredSet := make(map[string]bool, len(ignoredFiles))
	for _, p := range ignoredFiles {
		ignoredSet[p] = true
	}

	var matches []string
	for _, p := range candidates {
		if ignoredSet[p] {
			matches = append(matches, p)
		}
	}
	if len(matches) == 0 {
		return nil
	}

	dstRoot, err := OpenRoot(worktreePath)
	if err != nil {
		return err
	}
	defer func() { _ = dstRoot.Close() }()

	for _, rel := range matches {
		if IsGitInternalPath(rel) {
			continue
		}
		if err := ValidateRelPath(rel); err != nil {
			continue
		}
		err := srcRoot.CopyInto(dstRoot, rel)
		if err != nil {
			if errors.Is(err, ErrSymlinkEncountered) || errors.Is(err, ErrIsDir) || errors.Is(err, ErrPathEscape) || errors.Is(err, ErrNotFound) {
				continue
			}
			// Skip non-regular files (e.g. sockets/FIFOs) without aborting worktree setup.
			if errors.Is(err, ErrNotRegular) {
				continue
			}
			return fmt.Errorf("copy .worktreeinclude file %q: %w", rel, err)
		}
		recorded[rel] = true
	}
	return nil
}

// RemoveWorktree forcefully removes worktreePath from repoRoot and prunes stale metadata.
func RemoveWorktree(ctx context.Context, repoRoot, worktreePath string) error {
	absWT, err := filepath.Abs(worktreePath)
	if err != nil {
		return fmt.Errorf("resolve worktree path %q: %w", worktreePath, err)
	}
	_, _, _, rmErr := runGit(ctx, repoRoot, nil, "worktree", "remove", "--force", absWT)
	_, _, _, _ = runGit(ctx, repoRoot, nil, "worktree", "prune")
	if rmErr != nil {
		return rmErr
	}
	return nil
}

// ChangedPaths returns sorted unique paths that are modified, added, deleted, or untracked
// in worktreeDir, excluding any paths in excludePaths (e.g., .worktreeinclude copies).
// Renames are reported as separate delete + add entries for allowlist safety.
func ChangedPaths(ctx context.Context, worktreeDir string, excludePaths map[string]bool) ([]string, error) {
	out, _, _, err := runGit(ctx, worktreeDir, nil, "status", "--porcelain=v1", "-z", "-uall", "--no-renames")
	if err != nil {
		return nil, err
	}
	seen := make(map[string]bool)
	for _, entry := range splitNul(out) {
		if len(entry) < 4 || entry[2] != ' ' {
			continue
		}
		rel := entry[3:]
		if excludePaths[rel] || IsGitInternalPath(rel) {
			continue
		}
		seen[rel] = true
	}
	paths := make([]string, 0, len(seen))
	for p := range seen {
		paths = append(paths, p)
	}
	slices.Sort(paths)
	return paths, nil
}

// DiffVsHead returns a unified diff (-U3) against HEAD (or the index when staged is true).
// When includeUntracked is true and staged is false, regular untracked files are appended
// as diffs from /dev/null.
func DiffVsHead(ctx context.Context, worktreeDir, relPath string, staged, includeUntracked bool) (string, error) {
	return DiffVsHeadFiltered(ctx, worktreeDir, relPath, staged, includeUntracked, nil)
}

// DiffVsHeadFiltered returns a unified diff (-U3) against HEAD (or the index when staged is true).
// When includeUntracked is true and staged is false, regular untracked files passing drop are
// appended as diffs from /dev/null, capped at maxUntrackedDiffBytes and maxUntrackedDiffFiles.
func DiffVsHeadFiltered(ctx context.Context, worktreeDir, relPath string, staged, includeUntracked bool, drop func(string) bool) (string, error) {
	if relPath != "" {
		if err := ValidateRelPath(relPath); err != nil {
			return "", err
		}
	}

	args := []string{"--literal-pathspecs", "diff", "--no-ext-diff", "--no-textconv", "--no-color", "-U3"}
	if staged {
		args = append(args, "--cached")
	} else {
		args = append(args, "HEAD")
	}
	if relPath != "" {
		args = append(args, "--", relPath)
	}

	out, _, _, err := runGit(ctx, worktreeDir, nil, args...)
	if err != nil {
		return "", err
	}
	tracked := string(out)
	if drop != nil && tracked != "" {
		tracked = StripExcludedDiffsFunc(tracked, drop)
	}
	var builder strings.Builder
	builder.WriteString(tracked)

	if includeUntracked && !staged {
		untracked, err := untrackedDiffs(ctx, worktreeDir, relPath, drop)
		if err != nil {
			return "", err
		}
		builder.WriteString(untracked)
	}
	return builder.String(), nil
}

func untrackedDiffs(ctx context.Context, worktreeDir, filterPath string, drop func(string) bool) (string, error) {
	lsArgs := []string{"ls-files", "-z", "--others", "--exclude-standard"}
	if filterPath != "" {
		lsArgs = append(lsArgs, "--", filterPath)
	}
	out, _, _, err := runGit(ctx, worktreeDir, nil, lsArgs...)
	if err != nil {
		return "", err
	}
	files := splitNul(out)
	if len(files) == 0 {
		return "", nil
	}
	root, err := OpenRoot(worktreeDir)
	if err != nil {
		return "", err
	}
	defer func() { _ = root.Close() }()

	var (
		builder    strings.Builder
		totalBytes int
		fileCount  int
	)
	for _, rel := range files {
		if fileCount >= maxUntrackedDiffFiles || totalBytes >= maxUntrackedDiffBytes {
			break
		}
		if filterPath != "" && rel != filterPath {
			continue
		}
		if IsGitInternalPath(rel) || (drop != nil && drop(rel)) {
			continue
		}
		if err := ValidateRelPath(rel); err != nil {
			continue
		}
		info, err := root.StatFile(rel)
		if err != nil || !info.IsRegular {
			continue
		}
		rem := maxUntrackedDiffBytes - totalBytes
		if info.Size > int64(rem) {
			continue
		}
		fileCount++
		diffOut, _, exitCode, diffErr := runGit(ctx, worktreeDir, nil, "--literal-pathspecs", "diff", "--no-index", "--no-ext-diff", "--no-textconv", "--no-color", "-U3", "--", "/dev/null", rel)
		if diffErr != nil && exitCode != 1 {
			return "", diffErr
		}
		if len(diffOut) > rem {
			if nl := bytes.LastIndexByte(diffOut[:rem], '\n'); nl >= 0 {
				builder.Write(diffOut[:nl+1])
			} else if rem > 0 {
				cut := rem
				for cut > 0 && !utf8.RuneStart(diffOut[cut]) {
					cut--
				}
				builder.Write(diffOut[:cut])
			}
			break
		}
		builder.Write(diffOut)
		totalBytes += len(diffOut)
	}
	return builder.String(), nil
}

// DiffStatVsHead returns a wide, non-renamed `git diff --stat` against HEAD
// so excluded paths are never truncated or rewritten as `old => new`.
func DiffStatVsHead(ctx context.Context, worktreeDir string) (string, error) {
	out, _, _, err := runGit(ctx, worktreeDir, nil, "diff", "--stat", "--stat-name-width=1000", "--no-renames", "--no-ext-diff", "--no-textconv", "--no-color", "HEAD")
	if err != nil {
		return "", err
	}
	return string(out), nil
}

// DiffStatVsHeadWithUntracked runs DiffStatVsHead, optionally removes entries
// matched by drop, and appends synthetic `<path> | <N> + (new file)` entries for
// untracked regular files (skipping .git paths and drop matches).
func DiffStatVsHeadWithUntracked(ctx context.Context, worktreeDir string, drop func(string) bool) (string, error) {
	stat, err := DiffStatVsHead(ctx, worktreeDir)
	if err != nil {
		return "", err
	}
	if drop != nil {
		stat = StripExcludedDiffStatFunc(stat, drop)
	}
	out, _, _, err := runGit(ctx, worktreeDir, nil, "ls-files", "-z", "--others", "--exclude-standard")
	if err != nil {
		return "", err
	}
	files := splitNul(out)
	if len(files) == 0 {
		return stat, nil
	}
	root, err := OpenRoot(worktreeDir)
	if err != nil {
		return "", err
	}
	defer func() { _ = root.Close() }()

	var extra strings.Builder
	for _, rel := range files {
		if IsGitInternalPath(rel) || (drop != nil && drop(rel)) {
			continue
		}
		if err := ValidateRelPath(rel); err != nil {
			continue
		}
		info, err := root.StatFile(rel)
		if err != nil || !info.IsRegular {
			continue
		}
		lines, err := countFileLines(root, rel)
		if err != nil {
			continue
		}
		fmt.Fprintf(&extra, " %s | %d + (new file)\n", rel, lines)
	}
	if extra.Len() == 0 {
		return stat, nil
	}
	if stat != "" && !strings.HasSuffix(stat, "\n") {
		return stat + "\n" + extra.String(), nil
	}
	return stat + extra.String(), nil
}

func countFileLines(root *Root, rel string) (int, error) {
	f, err := root.OpenRead(rel)
	if err != nil {
		return 0, err
	}
	defer func() { _ = f.Close() }()

	r := io.LimitReader(f, maxUntrackedLineCountBytes)
	buf := make([]byte, 32*1024)
	var (
		lines    int
		hasBytes bool
		lastByte byte
	)
	for {
		n, readErr := r.Read(buf)
		if n > 0 {
			hasBytes = true
			lastByte = buf[n-1]
			lines += bytes.Count(buf[:n], []byte{'\n'})
		}
		if readErr != nil {
			if errors.Is(readErr, io.EOF) {
				break
			}
			return 0, readErr
		}
	}
	if hasBytes && lastByte != '\n' {
		lines++
	}
	return lines, nil
}

// WriteTree2PC implements Phase 1 of crash-safe 2PC Git commits:
// it stages strictly stagePaths using NUL-delimited pathspecs (handling deletions and
// leading-dash names safely) and runs `git write-tree`.
func WriteTree2PC(ctx context.Context, worktreeDir string, stagePaths []string) (string, error) {
	unique := make([]string, 0, len(stagePaths))
	seen := make(map[string]bool, len(stagePaths))
	for _, p := range stagePaths {
		if IsGitInternalPath(p) {
			return "", fmt.Errorf("%w: refusing to stage .git path %q", ErrInvalidPath, p)
		}
		if err := ValidateRelPath(p); err != nil {
			return "", err
		}
		if seen[p] {
			continue
		}
		seen[p] = true
		unique = append(unique, p)
	}
	slices.Sort(unique)

	// Clear any stale staged entries from the index without modifying the working tree.
	if _, _, _, err := runGit(ctx, worktreeDir, nil, "reset", "--mixed", "-q", "HEAD"); err != nil {
		return "", err
	}

	if len(unique) > 0 {
		if _, _, _, err := runGit(ctx, worktreeDir, buildNulStdin(unique), "--literal-pathspecs", "add", "-A", "--pathspec-from-file=-", "--pathspec-file-nul"); err != nil {
			return "", err
		}
	}

	out, _, _, err := runGit(ctx, worktreeDir, nil, "write-tree")
	if err != nil {
		return "", err
	}
	treeSHA := strings.TrimSpace(string(out))
	if !isHexSHA(treeSHA) {
		return "", fmt.Errorf("%w: unexpected tree SHA %q", ErrGitCommand, treeSHA)
	}
	return treeSHA, nil
}

// Commit2PC implements Phase 2 of crash-safe 2PC Git commits using --no-verify.
func Commit2PC(ctx context.Context, worktreeDir, message string) (string, error) {
	if strings.TrimSpace(message) == "" {
		return "", fmt.Errorf("%w: empty commit message", ErrInvalidPath)
	}
	if _, _, _, err := runGit(ctx, worktreeDir, nil, "commit", "--no-verify", "-m", message); err != nil {
		return "", err
	}
	return ResolveCommit(ctx, worktreeDir, "HEAD")
}

// InspectHeadTriplet returns the current HEAD commit, tree, and parent SHAs.
// Parent is empty when HEAD is a root commit.
func InspectHeadTriplet(ctx context.Context, worktreeDir string) (HeadTriplet, error) {
	out, _, _, err := runGit(ctx, worktreeDir, nil, "rev-parse", "HEAD", "HEAD^{tree}")
	if err != nil {
		return HeadTriplet{}, err
	}
	lines := strings.Fields(strings.TrimSpace(string(out)))
	if len(lines) != 2 || !isHexSHA(lines[0]) || !isHexSHA(lines[1]) {
		return HeadTriplet{}, fmt.Errorf("%w: unexpected HEAD triplet output %q", ErrGitCommand, string(out))
	}
	triplet := HeadTriplet{
		Head: lines[0],
		Tree: lines[1],
	}

	parentOut, _, exitCode, parentErr := runGit(ctx, worktreeDir, nil, "rev-parse", "--verify", "--quiet", "HEAD^")
	if parentErr != nil {
		if exitCode != 1 || ctx.Err() != nil {
			return HeadTriplet{}, parentErr
		}
		// Exit code 1 with a live context indicates HEAD is a root commit.
	} else {
		p := strings.TrimSpace(string(parentOut))
		if !isHexSHA(p) {
			return HeadTriplet{}, fmt.Errorf("%w: unexpected parent SHA %q", ErrGitCommand, p)
		}
		triplet.Parent = p
	}
	return triplet, nil
}

// ExtractCommit materializes commitSHA into dstDir using a temporary index with
// read-tree + checkout-index (core.symlinks=false) so repository .gitattributes
// (export-ignore/export-subst) cannot hide or alter baseline files. Safe relative
// symlinks (mode 120000) are then materialized via openat2; unsafe or escaping
// targets retain their non-symlink placeholder file.
func ExtractCommit(ctx context.Context, repoDir, commitSHA, dstDir string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	absDst, err := filepath.Abs(dstDir)
	if err != nil {
		return fmt.Errorf("resolve extract dir %q: %w", dstDir, err)
	}
	idxDir, err := os.MkdirTemp("", "rail-extract-idx-*")
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(idxDir) }()
	idxPath := filepath.Join(idxDir, "index")

	extraEnv := []string{"GIT_INDEX_FILE=" + idxPath}
	if _, _, _, err := runGitWithEnv(ctx, repoDir, nil, extraEnv, "read-tree", commitSHA); err != nil {
		return err
	}
	if _, _, _, err := runGitWithEnv(ctx, repoDir, nil, extraEnv, "-c", "core.symlinks=false", "--work-tree="+absDst, "checkout-index", "-a", "-f"); err != nil {
		return err
	}
	lsOut, _, _, err := runGitWithEnv(ctx, repoDir, nil, extraEnv, "ls-files", "-s", "-z")
	if err != nil {
		return err
	}
	var dstRoot *Root
	defer func() {
		if dstRoot != nil {
			_ = dstRoot.Close()
		}
	}()
	for _, entry := range splitNul(lsOut) {
		if err := ctx.Err(); err != nil {
			return err
		}
		meta, rel, ok := strings.Cut(entry, "\t")
		if !ok {
			continue
		}
		fields := strings.Fields(meta)
		if len(fields) < 3 || fields[0] != "120000" {
			continue
		}
		if IsGitInternalPath(rel) || ValidateRelPath(rel) != nil {
			continue
		}
		if dstRoot == nil {
			dstRoot, err = OpenRoot(dstDir)
			if err != nil {
				return err
			}
		}
		targetBytes, rerr := dstRoot.ReadFile(rel, 4096)
		if rerr != nil {
			continue
		}
		target := string(targetBytes)
		if !IsSafeRelativeSymlinkTarget(rel, target) {
			continue
		}
		if err := dstRoot.RemoveFile(rel); err != nil {
			return fmt.Errorf("remove placeholder symlink %q: %w", rel, err)
		}
		if err := dstRoot.CreateSymlinkRel(rel, target); err != nil {
			return fmt.Errorf("materialize symlink %q: %w", rel, err)
		}
	}
	return nil
}

// ResetToCommit hard-resets worktreeDir to commitSHA and safely removes cleanUntracked paths
// via openat2. Intended strictly for explicit planner assignment_hash changes after diff archiving.
func ResetToCommit(ctx context.Context, worktreeDir, commitSHA string, cleanUntracked []string) error {
	sha, err := ResolveCommit(ctx, worktreeDir, commitSHA)
	if err != nil {
		return err
	}
	if _, _, _, err := runGit(ctx, worktreeDir, nil, "reset", "--hard", sha); err != nil {
		return err
	}
	if len(cleanUntracked) == 0 {
		return nil
	}
	// Restrict removal strictly to files that remain untracked after hard reset
	// so passing ChangedPaths never deletes tracked files restored by reset.
	stdout, _, _, err := runGit(ctx, worktreeDir, nil, "ls-files", "-z", "--others", "--exclude-standard")
	if err != nil {
		return fmt.Errorf("list untracked after reset: %w", err)
	}
	untrackedSet := make(map[string]bool)
	for _, p := range splitNul(stdout) {
		untrackedSet[p] = true
	}
	if len(untrackedSet) == 0 {
		return nil
	}
	root, err := OpenRoot(worktreeDir)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()

	for _, rel := range cleanUntracked {
		if IsGitInternalPath(rel) || !untrackedSet[rel] {
			continue
		}
		if err := root.RemoveFile(rel); err != nil && !errors.Is(err, ErrNotFound) {
			return fmt.Errorf("clean untracked %q: %w", rel, err)
		}
	}
	return nil
}

// BuildSnapshot copies tracked and non-ignored untracked files from worktreeRoot into a clean
// snapshot directory dstDir using openat2 on both sides, skipping .git/**, excludePaths,
// submodule directories, and escaping/absolute symlinks while preserving safe relative symlinks.
func BuildSnapshot(ctx context.Context, worktreeRoot *Root, dstDir string, excludePaths map[string]bool) (*Root, error) {
	if worktreeRoot == nil {
		return nil, fmt.Errorf("%w: nil worktree root", ErrInvalidPath)
	}
	files, err := ListFilesNul(ctx, worktreeRoot.Dir())
	if err != nil {
		return nil, err
	}
	return BuildSnapshotFromList(ctx, worktreeRoot, dstDir, files, excludePaths)
}

// BuildSnapshotFromList copies the given relative paths from worktreeRoot into a clean
// snapshot directory dstDir using CopyIntoNoSync (skipping per-file and directory fsyncs),
// skipping .git/**, excludePaths, submodule directories, and escaping/absolute symlinks
// while preserving safe relative symlinks.
func BuildSnapshotFromList(ctx context.Context, worktreeRoot *Root, dstDir string, files []string, excludePaths map[string]bool) (*Root, error) {
	if worktreeRoot == nil {
		return nil, fmt.Errorf("%w: nil worktree root", ErrInvalidPath)
	}
	if err := os.MkdirAll(dstDir, 0o700); err != nil {
		return nil, fmt.Errorf("create snapshot directory %q: %w", dstDir, err)
	}
	dstRoot, err := OpenRoot(dstDir)
	if err != nil {
		return nil, err
	}

	for _, rel := range files {
		if ctxErr := ctx.Err(); ctxErr != nil {
			_ = dstRoot.Close()
			return nil, ctxErr
		}
		if IsGitInternalPath(rel) || excludePaths[rel] {
			continue
		}
		if err := worktreeRoot.CopyIntoNoSync(dstRoot, rel); err != nil {
			if errors.Is(err, ErrNotFound) || errors.Is(err, ErrIsDir) || errors.Is(err, ErrNotRegular) {
				// Deleted file, git submodule directory, or non-regular file (FIFO/socket).
				continue
			}
			if errors.Is(err, ErrSymlinkEncountered) {
				target, lerr := worktreeRoot.ReadlinkRel(rel)
				if lerr != nil {
					if errors.Is(lerr, ErrNotFound) || errors.Is(lerr, ErrInvalidPath) {
						continue
					}
					_ = dstRoot.Close()
					return nil, fmt.Errorf("snapshot readlink %q: %w", rel, lerr)
				}
				if serr := dstRoot.CreateSymlinkRel(rel, target); serr != nil &&
					!errors.Is(serr, ErrPathEscape) &&
					!errors.Is(serr, ErrSymlinkEncountered) &&
					!errors.Is(serr, ErrIsDir) &&
					!errors.Is(serr, ErrInvalidPath) {
					_ = dstRoot.Close()
					return nil, fmt.Errorf("snapshot symlink %q: %w", rel, serr)
				}
				continue
			}
			_ = dstRoot.Close()
			return nil, fmt.Errorf("snapshot copy %q: %w", rel, err)
		}
	}
	return dstRoot, nil
}

// CheckOraclePathSafety ensures none of relPaths would overwrite a tracked file or touch .git/.
func CheckOraclePathSafety(ctx context.Context, worktreeDir string, relPaths []string) error {
	if len(relPaths) == 0 {
		return nil
	}
	for _, rel := range relPaths {
		if IsGitInternalPath(rel) {
			return fmt.Errorf("%w: %s", ErrOracleOverwrite, rel)
		}
		if err := ValidateRelPath(rel); err != nil {
			return err
		}
	}
	args := make([]string, 0, len(relPaths)+5)
	args = append(args, "--literal-pathspecs", "ls-files", "-z", "--cached", "--")
	args = append(args, relPaths...)
	out, _, _, err := runGit(ctx, worktreeDir, nil, args...)
	if err != nil {
		return err
	}
	tracked := splitNul(out)
	if len(tracked) > 0 {
		return fmt.Errorf("%w: %s", ErrOracleOverwrite, strings.Join(tracked, ", "))
	}
	return nil
}
