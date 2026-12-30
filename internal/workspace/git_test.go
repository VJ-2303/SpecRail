package workspace

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
)

func initTestRepo(t *testing.T) (repoDir, baseCommit string) {
	t.Helper()
	repoDir = t.TempDir()
	run := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = repoDir
		cmd.Env = SanitizedGitEnv(
			"GIT_AUTHOR_NAME=Rail Test",
			"GIT_AUTHOR_EMAIL=test@rail.local",
			"GIT_COMMITTER_NAME=Rail Test",
			"GIT_COMMITTER_EMAIL=test@rail.local",
		)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, out)
		}
	}

	run("init", "-b", "main")
	writeFile(t, filepath.Join(repoDir, "README.md"), "hello\n", 0o644)
	writeFile(t, filepath.Join(repoDir, "script.sh"), "#!/bin/sh\necho ok\n", 0o755)
	writeFile(t, filepath.Join(repoDir, "win.txt"), "one\r\ntwo\r\n", 0o644)
	writeFile(t, filepath.Join(repoDir, "to_delete.txt"), "bye\n", 0o644)
	writeFile(t, filepath.Join(repoDir, ".gitignore"), ".env\n.env.secret\nlink.env\n", 0o644)
	writeFile(t, filepath.Join(repoDir, ".worktreeinclude"), ".env\nlink.env\nnotignored.txt\n", 0o644)

	run("add", ".")
	run("commit", "-m", "initial")

	// Gitignored files: one regular file and one symlink (symlink must be skipped).
	writeFile(t, filepath.Join(repoDir, ".env"), "TOKEN=local-dev\n", 0o600)
	if err := os.Symlink("/etc/hosts", filepath.Join(repoDir, "link.env")); err != nil {
		t.Fatal(err)
	}
	// Non-gitignored untracked file matching .worktreeinclude must NOT be copied.
	writeFile(t, filepath.Join(repoDir, "notignored.txt"), "do not copy\n", 0o644)

	sha, err := ResolveCommit(context.Background(), repoDir, "HEAD")
	if err != nil {
		t.Fatalf("ResolveCommit HEAD: %v", err)
	}
	return repoDir, sha
}

func writeFile(t *testing.T, path, content string, perm os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), perm); err != nil {
		t.Fatal(err)
	}
}

func TestGitWorktreeIncludeSnapshotAnd2PC(t *testing.T) {
	ctx := context.Background()
	repoDir, baseCommit := initTestRepo(t)

	root, err := RepoRoot(ctx, repoDir)
	if err != nil {
		t.Fatalf("RepoRoot: %v", err)
	}
	if root != repoDir {
		t.Fatalf("RepoRoot = %q, want %q", root, repoDir)
	}

	clean, err := IsCleanCheckout(ctx, repoDir)
	if err != nil || clean {
		t.Fatalf("IsCleanCheckout = (%v, %v), want (false, nil) due to notignored.txt", clean, err)
	}

	// Inspect initial root commit triplet (empty parent).
	initTriplet, err := InspectHeadTriplet(ctx, repoDir)
	if err != nil {
		t.Fatalf("InspectHeadTriplet root: %v", err)
	}
	if initTriplet.Head != baseCommit || initTriplet.Parent != "" || len(initTriplet.Tree) != 40 {
		t.Fatalf("unexpected initial triplet: %+v", initTriplet)
	}

	files, err := ListFilesNul(ctx, repoDir)
	if err != nil {
		t.Fatalf("ListFilesNul: %v", err)
	}
	if !slices.Contains(files, "README.md") || slices.Contains(files, ".env") {
		t.Fatalf("unexpected ListFilesNul: %v", files)
	}

	// CreateWorktree honoring .worktreeinclude (copy regular .env, skip symlink link.env).
	wtDir := filepath.Join(t.TempDir(), "wt")
	wt, err := CreateWorktree(ctx, repoDir, wtDir, "rail/test-step", baseCommit)
	if err != nil {
		t.Fatalf("CreateWorktree: %v", err)
	}
	defer func() { _ = RemoveWorktree(ctx, repoDir, wtDir) }()

	if !wt.IncludedPaths[".env"] {
		t.Fatalf("expected .env in IncludedPaths, got %+v", wt.IncludedPaths)
	}
	if wt.IncludedPaths["link.env"] {
		t.Fatalf("symlink link.env must NOT be copied into worktree")
	}
	if wt.IncludedPaths["notignored.txt"] {
		t.Fatalf("non-gitignored notignored.txt must NOT be copied via .worktreeinclude")
	}
	if _, err := os.Lstat(filepath.Join(wtDir, "notignored.txt")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("notignored.txt should not exist in worktree, err=%v", err)
	}
	envStat, err := os.Lstat(filepath.Join(wtDir, ".env"))
	if err != nil {
		t.Fatalf("stat worktree .env: %v", err)
	}
	if !envStat.Mode().IsRegular() || envStat.Mode().Perm() != 0o600 {
		t.Fatalf("worktree .env must be regular file 0600, got %v", envStat.Mode())
	}
	if _, err := os.Lstat(filepath.Join(wtDir, "link.env")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("link.env should not exist in worktree, err=%v", err)
	}

	// Oracle path safety.
	if err := CheckOraclePathSafety(ctx, wtDir, []string{"README.md"}); !errors.Is(err, ErrOracleOverwrite) {
		t.Fatalf("CheckOraclePathSafety tracked err = %v, want ErrOracleOverwrite", err)
	}
	if err := CheckOraclePathSafety(ctx, wtDir, []string{".git/config"}); !errors.Is(err, ErrOracleOverwrite) {
		t.Fatalf("CheckOraclePathSafety .git err = %v, want ErrOracleOverwrite", err)
	}
	if err := CheckOraclePathSafety(ctx, wtDir, []string{"oracle_new_test.go"}); err != nil {
		t.Fatalf("CheckOraclePathSafety new file unexpected err: %v", err)
	}

	// Mutate worktree: modify README.md, delete to_delete.txt, add new.txt.
	writeFile(t, filepath.Join(wtDir, "README.md"), "updated\n", 0o644)
	if err := os.Remove(filepath.Join(wtDir, "to_delete.txt")); err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(wtDir, "new.txt"), "brand new\n", 0o644)

	changed, err := ChangedPaths(ctx, wtDir, wt.IncludedPaths)
	if err != nil {
		t.Fatalf("ChangedPaths: %v", err)
	}
	wantChanged := []string{"README.md", "new.txt", "to_delete.txt"}
	if diff := cmp.Diff(wantChanged, changed); diff != "" {
		t.Fatalf("ChangedPaths mismatch (-want +got):\n%s", diff)
	}

	diffText, err := DiffVsHead(ctx, wtDir, "", false, true)
	if err != nil {
		t.Fatalf("DiffVsHead: %v", err)
	}
	if !strings.Contains(diffText, "+updated") || !strings.Contains(diffText, "+brand new") {
		t.Fatalf("DiffVsHead missing expected hunks:\n%s", diffText)
	}
	statText, err := DiffStatVsHead(ctx, wtDir)
	if err != nil {
		t.Fatalf("DiffStatVsHead: %v", err)
	}
	if !strings.Contains(statText, "README.md") {
		t.Fatalf("DiffStatVsHead missing README.md:\n%s", statText)
	}

	// BuildSnapshot excludes .git/** and .env (.worktreeinclude copy), preserves script.sh exec bit.
	wtRoot, err := OpenRoot(wtDir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = wtRoot.Close() }()
	snapDir := t.TempDir()
	snapRoot, err := BuildSnapshot(ctx, wtRoot, snapDir, wt.IncludedPaths)
	if err != nil {
		t.Fatalf("BuildSnapshot: %v", err)
	}
	defer func() { _ = snapRoot.Close() }()

	if _, err := snapRoot.StatFile(".env"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("snapshot should exclude .env, err=%v", err)
	}
	if _, err := snapRoot.StatFile(".git/HEAD"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("snapshot should exclude .git, err=%v", err)
	}
	if _, err := snapRoot.StatFile("to_delete.txt"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("snapshot should omit deleted file, err=%v", err)
	}
	snapScript, err := snapRoot.StatFile("script.sh")
	if err != nil || snapScript.Mode.Perm() != 0o755 {
		t.Fatalf("snapshot script.sh info=%+v err=%v", snapScript, err)
	}

	// Phase 1 & Phase 2 commit (including deleted file and new file).
	if _, err := WriteTree2PC(ctx, wtDir, []string{".git/config"}); !errors.Is(err, ErrInvalidPath) {
		t.Fatalf("WriteTree2PC(.git/config) err = %v, want ErrInvalidPath", err)
	}
	if _, err := WriteTree2PC(ctx, wtDir, []string{"-evil"}); !errors.Is(err, ErrInvalidPath) {
		t.Fatalf("WriteTree2PC(-evil) err = %v, want ErrInvalidPath", err)
	}
	// WriteTree2PC must unstage stale entries outside stagePaths without touching working tree.
	writeFile(t, filepath.Join(wtDir, "stale_staged.txt"), "stale\n", 0o644)
	stageCmd := exec.Command("git", "add", "stale_staged.txt")
	stageCmd.Dir = wtDir
	if out, err := stageCmd.CombinedOutput(); err != nil {
		t.Fatalf("git add stale_staged.txt: %v %s", err, out)
	}
	treeSHA, err := WriteTree2PC(ctx, wtDir, changed)
	if err != nil {
		t.Fatalf("WriteTree2PC: %v", err)
	}
	lsTreeCmd := exec.Command("git", "ls-tree", "--name-only", treeSHA)
	lsTreeCmd.Dir = wtDir
	lsTreeOut, err := lsTreeCmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git ls-tree: %v %s", err, lsTreeOut)
	}
	if strings.Contains(string(lsTreeOut), "stale_staged.txt") {
		t.Fatalf("WriteTree2PC must not include stale_staged.txt in tree:\n%s", lsTreeOut)
	}
	if _, err := os.Stat(filepath.Join(wtDir, "stale_staged.txt")); err != nil {
		t.Fatalf("WriteTree2PC must leave stale_staged.txt in working tree: %v", err)
	}
	// Configure local git identity for commit inside test repo.
	for _, kv := range [][2]string{{"user.name", "Rail Test"}, {"user.email", "test@rail.local"}} {
		cmd := exec.Command("git", "config", kv[0], kv[1])
		cmd.Dir = wtDir
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git config: %v %s", err, out)
		}
	}
	commitSHA, err := Commit2PC(ctx, wtDir, "rail: step test")
	if err != nil {
		t.Fatalf("Commit2PC: %v", err)
	}
	triplet, err := InspectHeadTriplet(ctx, wtDir)
	if err != nil {
		t.Fatalf("InspectHeadTriplet: %v", err)
	}
	if triplet.Head != commitSHA || triplet.Tree != treeSHA || triplet.Parent != baseCommit {
		t.Fatalf("triplet mismatch: got %+v, want head=%s tree=%s parent=%s", triplet, commitSHA, treeSHA, baseCommit)
	}

	archDir := t.TempDir()
	if err := ExtractCommit(ctx, repoDir, commitSHA, archDir); err != nil {
		t.Fatalf("ExtractCommit: %v", err)
	}
	archScript, err := os.Stat(filepath.Join(archDir, "script.sh"))
	if err != nil || archScript.Mode().Perm() != 0o755 {
		t.Fatalf("extracted script.sh perm mismatch: %v %v", archScript, err)
	}
	if _, err := os.Stat(filepath.Join(archDir, "to_delete.txt")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("deleted file should not exist in extracted commit")
	}

	// ResetToCommit reverts modifications and removes untracked files cleanly.
	writeFile(t, filepath.Join(wtDir, "README.md"), "dirty again\n", 0o644)
	writeFile(t, filepath.Join(wtDir, "extra.tmp"), "junk\n", 0o644)
	if err := ResetToCommit(ctx, wtDir, baseCommit, []string{"extra.tmp"}); err != nil {
		t.Fatalf("ResetToCommit: %v", err)
	}
	gotReadme, err := os.ReadFile(filepath.Join(wtDir, "README.md"))
	if err != nil || string(gotReadme) != "hello\n" {
		t.Fatalf("README after reset = %q (err=%v)", gotReadme, err)
	}
	if err := os.Remove(filepath.Join(wtDir, "stale_staged.txt")); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(wtDir, "extra.tmp")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("extra.tmp should be deleted after ResetToCommit")
	}

	// Cancelled context in InspectHeadTriplet must propagate rather than look like root commit.
	cancelCtx, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := InspectHeadTriplet(cancelCtx, wtDir); !errors.Is(err, context.Canceled) {
		t.Fatalf("InspectHeadTriplet(canceled) err = %v, want context.Canceled", err)
	}
}

func TestListFilesNulEmptyRepo(t *testing.T) {
	emptyRepo := t.TempDir()
	initCmd := exec.Command("git", "init", "-b", "main")
	initCmd.Dir = emptyRepo
	if out, err := initCmd.CombinedOutput(); err != nil {
		t.Fatalf("git init: %v %s", err, out)
	}
	if files, err := ListFilesNul(context.Background(), emptyRepo); err != nil || len(files) != 0 {
		t.Fatalf("empty ListFilesNul = (%v, %v)", files, err)
	}
}

func TestCreateWorktreeFailureRollback(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("permission denial rollback test requires non-root user")
	}
	ctx := context.Background()
	repoDir, baseCommit := initTestRepo(t)
	incPath := filepath.Join(repoDir, ".worktreeinclude")
	if err := os.Chmod(incPath, 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(incPath, 0o644) })

	wtDir := filepath.Join(t.TempDir(), "wt-fail")
	branch := "rail/rollback-test"
	if _, err := CreateWorktree(ctx, repoDir, wtDir, branch, baseCommit); err == nil {
		t.Fatalf("expected CreateWorktree to fail with unreadable .worktreeinclude")
	}
	if _, err := os.Lstat(wtDir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("failed worktree dir %q was not cleaned up: err=%v", wtDir, err)
	}
	if _, err := ResolveCommit(ctx, repoDir, branch); err == nil {
		t.Fatalf("branch %q created by failed CreateWorktree was not rolled back", branch)
	}
}

func TestGitSpecialPathsRenamesNestedIncludeAndSanitizedEnv(t *testing.T) {
	ctx := context.Background()
	repoDir, baseCommit := initTestRepo(t)

	// Nested gitignored directory matched by .worktreeinclude must be copied;
	// sibling gitignored file not matched must NOT be copied.
	writeFile(t, filepath.Join(repoDir, ".gitignore"), ".env\n.env.secret\nlink.env\nignored_dir/\n", 0o644)
	writeFile(t, filepath.Join(repoDir, ".worktreeinclude"), ".env\nlink.env\nnotignored.txt\nignored_dir/app.env\n", 0o644)
	writeFile(t, filepath.Join(repoDir, "ignored_dir", "app.env"), "APP=1\n", 0o600)
	writeFile(t, filepath.Join(repoDir, "ignored_dir", "other.env"), "OTHER=1\n", 0o600)

	wtDir := filepath.Join(t.TempDir(), "wt-special")
	wt, err := CreateWorktree(ctx, repoDir, wtDir, "rail/special", baseCommit)
	if err != nil {
		t.Fatalf("CreateWorktree: %v", err)
	}
	defer func() { _ = RemoveWorktree(ctx, repoDir, wtDir) }()

	if !wt.IncludedPaths["ignored_dir/app.env"] {
		t.Fatalf("expected ignored_dir/app.env copied, got %+v", wt.IncludedPaths)
	}
	if wt.IncludedPaths["ignored_dir/other.env"] {
		t.Fatalf("ignored_dir/other.env must NOT be copied, got %+v", wt.IncludedPaths)
	}

	// Rename README.md -> renamed.txt must appear as delete + add.
	if err := os.Rename(filepath.Join(wtDir, "README.md"), filepath.Join(wtDir, "renamed.txt")); err != nil {
		t.Fatal(err)
	}
	specialFiles := map[string]string{
		"space name.txt":  "space\n",
		"café.txt":        "unicode\n",
		"\"quoted\".txt":  "quoted\n",
		":colon-spec.txt": "colon\n",
	}
	for name, content := range specialFiles {
		writeFile(t, filepath.Join(wtDir, name), content, 0o644)
	}

	changed, err := ChangedPaths(ctx, wtDir, wt.IncludedPaths)
	if err != nil {
		t.Fatalf("ChangedPaths: %v", err)
	}
	for _, want := range []string{"README.md", "renamed.txt", "space name.txt", "café.txt", "\"quoted\".txt", ":colon-spec.txt"} {
		if !slices.Contains(changed, want) {
			t.Errorf("ChangedPaths missing %q: %v", want, changed)
		}
	}
	for name, content := range specialFiles {
		diffText, err := DiffVsHead(ctx, wtDir, name, false, true)
		if err != nil {
			t.Fatalf("DiffVsHead(%q): %v", name, err)
		}
		if !strings.Contains(diffText, "+"+strings.TrimSpace(content)) {
			t.Errorf("DiffVsHead(%q) missing content:\n%s", name, diffText)
		}
	}

	// Empty stagePaths in WriteTree2PC clears stale staged entries and returns HEAD^{tree}.
	initTriplet, err := InspectHeadTriplet(ctx, wtDir)
	if err != nil {
		t.Fatal(err)
	}
	stageCmd := exec.Command("git", "add", "renamed.txt")
	stageCmd.Dir = wtDir
	if out, err := stageCmd.CombinedOutput(); err != nil {
		t.Fatalf("git add renamed.txt: %v %s", err, out)
	}
	treeSHA, err := WriteTree2PC(ctx, wtDir, nil)
	if err != nil {
		t.Fatalf("WriteTree2PC(nil): %v", err)
	}
	if treeSHA != initTriplet.Tree {
		t.Fatalf("WriteTree2PC(nil) = %s, want HEAD tree %s", treeSHA, initTriplet.Tree)
	}

	// SanitizedGitEnv strips dangerous Git override variables and forces safe flags.
	for _, k := range []string{
		"GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE", "GIT_OBJECT_DIRECTORY",
		"GIT_ICASE_PATHSPECS", "GIT_GLOB_PATHSPECS", "GIT_NOGLOB_PATHSPECS",
		"GIT_EXTERNAL_DIFF", "GIT_PREFIX", "GIT_ATTR_SOURCE",
		"GIT_CONFIG_COUNT", "GIT_CONFIG_PARAMETERS",
	} {
		t.Setenv(k, "poison")
	}
	envMap := make(map[string]string)
	for _, entry := range SanitizedGitEnv() {
		k, v, ok := strings.Cut(entry, "=")
		if ok {
			envMap[k] = v
		}
	}
	for _, k := range []string{
		"GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE", "GIT_OBJECT_DIRECTORY",
		"GIT_ICASE_PATHSPECS", "GIT_GLOB_PATHSPECS", "GIT_NOGLOB_PATHSPECS",
		"GIT_EXTERNAL_DIFF", "GIT_PREFIX", "GIT_ATTR_SOURCE",
		"GIT_CONFIG_COUNT", "GIT_CONFIG_PARAMETERS",
	} {
		if _, exists := envMap[k]; exists {
			t.Errorf("SanitizedGitEnv leaked %s=%q", k, envMap[k])
		}
	}
	if envMap["GIT_TERMINAL_PROMPT"] != "0" || envMap["GIT_LITERAL_PATHSPECS"] != "1" {
		t.Errorf("SanitizedGitEnv missing safe flags: prompt=%q literal=%q", envMap["GIT_TERMINAL_PROMPT"], envMap["GIT_LITERAL_PATHSPECS"])
	}
}

func TestExtractCommitSanitizesEnvAndHonorsContext(t *testing.T) {
	dir, sha := initTestRepo(t)
	dst := t.TempDir()
	t.Setenv("GIT_DIR", filepath.Join(dir, "nonexistent-git-dir"))
	t.Setenv("GIT_WORK_TREE", filepath.Join(dir, "nonexistent-work-tree"))
	t.Setenv("GIT_INDEX_FILE", filepath.Join(dir, "nonexistent-index"))

	if err := ExtractCommit(context.Background(), dir, sha, dst); err != nil {
		t.Fatalf("ExtractCommit with hostile env: %v", err)
	}
	got, err := os.ReadFile(filepath.Join(dst, "README.md"))
	if err != nil || string(got) != "hello\n" {
		t.Fatalf("extracted content=%q err=%v", got, err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := ExtractCommit(ctx, dir, sha, t.TempDir()); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}
}

func TestCopyIntoNoSyncAndBuildSnapshotFromList(t *testing.T) {
	ctx := context.Background()
	repoDir := t.TempDir()
	writeFile(t, filepath.Join(repoDir, "keep.sh"), "#!/bin/sh\necho ok\n", 0o755)
	writeFile(t, filepath.Join(repoDir, "skip.txt"), "skip\n", 0o644)
	writeFile(t, filepath.Join(repoDir, "excluded.txt"), "secret\n", 0o644)
	writeFile(t, filepath.Join(repoDir, ".git", "config"), "bad\n", 0o644)
	if err := os.Symlink("keep.sh", filepath.Join(repoDir, "safe_link")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/etc/passwd", filepath.Join(repoDir, "abs_link")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../outside", filepath.Join(repoDir, "esc_link")); err != nil {
		t.Fatal(err)
	}

	srcRoot, err := OpenRoot(repoDir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = srcRoot.Close() }()

	// Direct CopyIntoNoSync preserves content and executable bit.
	noSyncDst, err := OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = noSyncDst.Close() }()
	if err := srcRoot.CopyIntoNoSync(noSyncDst, "keep.sh"); err != nil {
		t.Fatalf("CopyIntoNoSync: %v", err)
	}
	fi, err := noSyncDst.StatFile("keep.sh")
	if err != nil || fi.Mode.Perm() != 0o755 {
		t.Fatalf("CopyIntoNoSync stat = (%+v, %v), want perm 0755", fi, err)
	}
	if data, err := noSyncDst.ReadFile("keep.sh", 1024); err != nil || string(data) != "#!/bin/sh\necho ok\n" {
		t.Fatalf("CopyIntoNoSync content = (%q, %v)", data, err)
	}

	// BuildSnapshotFromList copies only listed, non-excluded, non-.git entries.
	snapDir := filepath.Join(t.TempDir(), "snap")
	snapRoot, err := BuildSnapshotFromList(
		ctx,
		srcRoot,
		snapDir,
		[]string{"keep.sh", "excluded.txt", ".git/config", "safe_link", "abs_link", "esc_link", "missing.txt"},
		map[string]bool{"excluded.txt": true},
	)
	if err != nil {
		t.Fatalf("BuildSnapshotFromList: %v", err)
	}
	defer func() { _ = snapRoot.Close() }()

	if _, err := snapRoot.StatFile("keep.sh"); err != nil {
		t.Fatalf("snapshot missing keep.sh: %v", err)
	}
	if target, err := snapRoot.ReadlinkRel("safe_link"); err != nil || target != "keep.sh" {
		t.Fatalf("snapshot safe_link = (%q, %v)", target, err)
	}
	for _, absent := range []string{"skip.txt", "excluded.txt", ".git/config", "abs_link", "esc_link"} {
		if _, err := os.Lstat(filepath.Join(snapDir, absent)); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("snapshot should omit %q (err=%v)", absent, err)
		}
	}
}

func TestExtractCommitMaterializesSafeSymlinksOnly(t *testing.T) {
	ctx := context.Background()
	repoDir := t.TempDir()
	run := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = repoDir
		cmd.Env = SanitizedGitEnv(
			"GIT_AUTHOR_NAME=Rail Test",
			"GIT_AUTHOR_EMAIL=test@rail.local",
			"GIT_COMMITTER_NAME=Rail Test",
			"GIT_COMMITTER_EMAIL=test@rail.local",
		)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	run("init", "-b", "main")
	writeFile(t, filepath.Join(repoDir, "dir", "target.txt"), "hello symlink\n", 0o644)
	if err := os.MkdirAll(filepath.Join(repoDir, "links"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../dir/target.txt", filepath.Join(repoDir, "links", "safe")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/etc/passwd", filepath.Join(repoDir, "links", "abs")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../../outside", filepath.Join(repoDir, "links", "escape")); err != nil {
		t.Fatal(err)
	}
	run("add", ".")
	run("commit", "-m", "symlinks")

	sha, err := ResolveCommit(ctx, repoDir, "HEAD")
	if err != nil {
		t.Fatal(err)
	}
	dst := t.TempDir()
	if err := ExtractCommit(ctx, repoDir, sha, dst); err != nil {
		t.Fatalf("ExtractCommit: %v", err)
	}

	// Safe relative symlink must be materialized as an actual symlink.
	safePath := filepath.Join(dst, "links", "safe")
	fi, err := os.Lstat(safePath)
	if err != nil || fi.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("expected links/safe to be symlink, fi=%v err=%v", fi, err)
	}
	target, err := os.Readlink(safePath)
	if err != nil || target != "../dir/target.txt" {
		t.Fatalf("links/safe target = (%q, %v)", target, err)
	}

	// Unsafe/escaping symlinks must stay non-symlink placeholder files.
	for _, name := range []string{"abs", "escape"} {
		p := filepath.Join(dst, "links", name)
		lfi, err := os.Lstat(p)
		if err != nil {
			t.Fatalf("stat %s: %v", name, err)
		}
		if lfi.Mode()&os.ModeSymlink != 0 {
			t.Fatalf("unsafe symlink links/%s must NOT be materialized as symlink", name)
		}
		if !lfi.Mode().IsRegular() {
			t.Fatalf("unsafe symlink links/%s expected regular placeholder, got %v", name, lfi.Mode())
		}
	}
}

func TestDiffStatVsHeadWithUntracked(t *testing.T) {
	ctx := context.Background()
	repoDir, _ := initTestRepo(t)
	writeFile(t, filepath.Join(repoDir, "README.md"), "changed\n", 0o644)
	writeFile(t, filepath.Join(repoDir, "win.txt"), "dropped tracked\n", 0o644)
	writeFile(t, filepath.Join(repoDir, "new_lf.txt"), "a\nb\n", 0o644)
	writeFile(t, filepath.Join(repoDir, "new_nonl.txt"), "a\nb", 0o644)
	writeFile(t, filepath.Join(repoDir, "new_empty.txt"), "", 0o644)
	writeFile(t, filepath.Join(repoDir, "new_drop.txt"), "secret\n", 0o644)
	if err := os.Symlink("README.md", filepath.Join(repoDir, "new_link")); err != nil {
		t.Fatal(err)
	}

	drop := func(p string) bool {
		return p == "win.txt" || p == "new_drop.txt"
	}
	stat, err := DiffStatVsHeadWithUntracked(ctx, repoDir, drop)
	if err != nil {
		t.Fatalf("DiffStatVsHeadWithUntracked: %v", err)
	}
	for _, want := range []string{
		"README.md",
		"new_lf.txt | 2 + (new file)",
		"new_nonl.txt | 2 + (new file)",
		"new_empty.txt | 0 + (new file)",
	} {
		if !strings.Contains(stat, want) {
			t.Errorf("stat missing %q:\n%s", want, stat)
		}
	}
	for _, forbid := range []string{"win.txt", "new_drop.txt", "new_link"} {
		if strings.Contains(stat, forbid) {
			t.Errorf("stat unexpectedly contained %q:\n%s", forbid, stat)
		}
	}
}

func TestDiffVsHeadFiltered_DropAndCaps(t *testing.T) {
	ctx := context.Background()
	repoDir, _ := initTestRepo(t)

	// 1. Pre-filter drops untracked secret file before diffing.
	writeFile(t, filepath.Join(repoDir, "keep_u.txt"), "keep-me\n", 0o644)
	writeFile(t, filepath.Join(repoDir, "drop_u.txt"), "drop-me\n", 0o644)
	out, err := DiffVsHeadFiltered(ctx, repoDir, "", false, true, func(p string) bool {
		return p == "drop_u.txt"
	})
	if err != nil {
		t.Fatalf("DiffVsHeadFiltered drop: %v", err)
	}
	if !strings.Contains(out, "+keep-me") || strings.Contains(out, "drop-me") {
		t.Fatalf("unexpected filtered diff:\n%s", out)
	}

	// 2. Cap untracked file count at maxUntrackedDiffFiles (200).
	manyDir := filepath.Join(repoDir, "many")
	for i := 0; i < 210; i++ {
		writeFile(t, filepath.Join(manyDir, "f"+strings.Repeat("0", 3-len(itoa(i)))+itoa(i)+".txt"), "x\n", 0o644)
	}
	manyOut, err := DiffVsHeadFiltered(ctx, repoDir, "", false, true, func(p string) bool {
		return !strings.HasPrefix(p, "many/")
	})
	if err != nil {
		t.Fatalf("DiffVsHeadFiltered file cap: %v", err)
	}
	if got := strings.Count(manyOut, "diff --git "); got != maxUntrackedDiffFiles {
		t.Fatalf("untracked diff file count = %d, want %d", got, maxUntrackedDiffFiles)
	}

	// 3. Cap untracked diff bytes at maxUntrackedDiffBytes (4 MiB).
	bigPayload := strings.Repeat("A", 1024*1024)
	for i := 0; i < 5; i++ {
		writeFile(t, filepath.Join(repoDir, "big", "b"+itoa(i)+".txt"), bigPayload, 0o644)
	}
	bigOut, err := DiffVsHeadFiltered(ctx, repoDir, "", false, true, func(p string) bool {
		return !strings.HasPrefix(p, "big/")
	})
	if err != nil {
		t.Fatalf("DiffVsHeadFiltered byte cap: %v", err)
	}
	if len(bigOut) > maxUntrackedDiffBytes {
		t.Fatalf("untracked diff bytes = %d, exceeds cap %d", len(bigOut), maxUntrackedDiffBytes)
	}
	if got := strings.Count(bigOut, "diff --git "); got == 0 || got >= 5 {
		t.Fatalf("expected between 1 and 4 big files diffed, got %d", got)
	}
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var buf [12]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	return string(buf[i:])
}
