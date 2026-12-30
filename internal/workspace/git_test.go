package workspace

import (
	"archive/tar"
	"bytes"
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
		cmd.Env = append(os.Environ(),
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

	// ListFilesNul & ListFilesEOL.
	files, err := ListFilesNul(ctx, repoDir)
	if err != nil {
		t.Fatalf("ListFilesNul: %v", err)
	}
	if !slices.Contains(files, "README.md") || slices.Contains(files, ".env") {
		t.Fatalf("unexpected ListFilesNul: %v", files)
	}
	eols, err := ListFilesEOL(ctx, repoDir)
	if err != nil {
		t.Fatalf("ListFilesEOL: %v", err)
	}
	if eols["win.txt"].Worktree != "crlf" {
		t.Fatalf("expected win.txt w/crlf, got %+v", eols["win.txt"])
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
	// Leading ':' filenames must be treated literally (no pathspec magic).
	colonFile := ":literal.txt"
	writeFile(t, filepath.Join(wtDir, colonFile), "colon content\n", 0o644)
	if err := CheckOraclePathSafety(ctx, wtDir, []string{colonFile}); err != nil {
		t.Fatalf("CheckOraclePathSafety(%q) unexpected err: %v", colonFile, err)
	}
	if diffColon, err := DiffVsHead(ctx, wtDir, colonFile, false, true); err != nil || !strings.Contains(diffColon, "+colon content") {
		t.Fatalf("DiffVsHead(%q) = %q, err=%v", colonFile, diffColon, err)
	}
	if err := os.Remove(filepath.Join(wtDir, colonFile)); err != nil {
		t.Fatal(err)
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

	// ArchiveCheckpoint extracts clean tree preserving exec bit.
	archDir := t.TempDir()
	if err := ArchiveCheckpoint(ctx, repoDir, commitSHA, archDir); err != nil {
		t.Fatalf("ArchiveCheckpoint: %v", err)
	}
	archScript, err := os.Stat(filepath.Join(archDir, "script.sh"))
	if err != nil || archScript.Mode().Perm() != 0o755 {
		t.Fatalf("archived script.sh perm mismatch: %v %v", archScript, err)
	}
	if _, err := os.Stat(filepath.Join(archDir, "to_delete.txt")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("deleted file should not exist in archive")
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

func TestExtractTarSafeRejectsTraversalAndSymlinks(t *testing.T) {
	makeTar := func(hdr *tar.Header, body string) []byte {
		var buf bytes.Buffer
		tw := tar.NewWriter(&buf)
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatal(err)
		}
		if body != "" {
			if _, err := tw.Write([]byte(body)); err != nil {
				t.Fatal(err)
			}
		}
		if err := tw.Close(); err != nil {
			t.Fatal(err)
		}
		return buf.Bytes()
	}

	cases := []struct {
		name string
		hdr  *tar.Header
		body string
	}{
		{"traversal", &tar.Header{Name: "../escape.txt", Mode: 0o644, Size: 2, Typeflag: tar.TypeReg}, "hi"},
		{"absolute", &tar.Header{Name: "/etc/evil", Mode: 0o644, Size: 2, Typeflag: tar.TypeReg}, "hi"},
		{"git_dir", &tar.Header{Name: ".git/config", Mode: 0o644, Size: 2, Typeflag: tar.TypeReg}, "hi"},
		{"symlink", &tar.Header{Name: "lnk", Mode: 0o777, Typeflag: tar.TypeSymlink, Linkname: "/etc/passwd"}, ""},
		{"hardlink", &tar.Header{Name: "hl", Mode: 0o644, Typeflag: tar.TypeLink, Linkname: "a"}, ""},
		{"fifo", &tar.Header{Name: "pipe", Mode: 0o644, Typeflag: tar.TypeFifo}, ""},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dst := t.TempDir()
			root, err := OpenRoot(dst)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = root.Close() }()

			raw := makeTar(tc.hdr, tc.body)
			if err := extractTarSafe(root, bytes.NewReader(raw)); !errors.Is(err, ErrInvalidArchive) {
				t.Fatalf("extractTarSafe(%s) err = %v, want ErrInvalidArchive", tc.name, err)
			}
		})
	}
}
