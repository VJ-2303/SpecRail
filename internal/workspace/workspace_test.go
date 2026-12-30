package workspace

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
)

func TestAcquireLockMutualExclusionAndRelease(t *testing.T) {
	stateDir := t.TempDir()
	lockPath := LockPathForRepo(stateDir, "/tmp/example-repo")

	lock1, err := AcquireLock(lockPath)
	if err != nil {
		t.Fatalf("first AcquireLock failed: %v", err)
	}
	if lock1.Path() != lockPath {
		t.Fatalf("Path() = %q, want %q", lock1.Path(), lockPath)
	}

	fi, err := os.Stat(filepath.Dir(lockPath))
	if err != nil {
		t.Fatalf("stat lock parent: %v", err)
	}
	if fi.Mode().Perm() != 0o700 {
		t.Fatalf("lock parent perm = %o, want 0700", fi.Mode().Perm())
	}

	lockFileInfo, err := os.Stat(lockPath)
	if err != nil {
		t.Fatalf("stat lock file: %v", err)
	}
	if lockFileInfo.Mode().Perm() != 0o600 {
		t.Fatalf("lock file perm = %o, want 0600", lockFileInfo.Mode().Perm())
	}

	// Second acquisition on the same lock path must fail immediately with ErrLockHeld.
	lock2, err := AcquireLock(lockPath)
	if !errors.Is(err, ErrLockHeld) {
		if lock2 != nil {
			_ = lock2.Release()
		}
		t.Fatalf("second AcquireLock err = %v, want ErrLockHeld", err)
	}

	// Symlinked repo paths resolve to the same lock path.
	realRepo := t.TempDir()
	linkRepo := filepath.Join(t.TempDir(), "repo-link")
	if err := os.Symlink(realRepo, linkRepo); err != nil {
		t.Fatal(err)
	}
	if got, want := LockPathForRepo(stateDir, linkRepo), LockPathForRepo(stateDir, realRepo); got != want {
		t.Fatalf("LockPathForRepo symlink mismatch: got %q, want %q", got, want)
	}

	// Release must be idempotent.
	if err := lock1.Release(); err != nil {
		t.Fatalf("first Release failed: %v", err)
	}
	if err := lock1.Release(); err != nil {
		t.Fatalf("second Release failed: %v", err)
	}

	// Re-acquire after release succeeds.
	lock3, err := AcquireLock(lockPath)
	if err != nil {
		t.Fatalf("third AcquireLock after Release failed: %v", err)
	}
	if err := lock3.Release(); err != nil {
		t.Fatalf("third Release failed: %v", err)
	}
}

func TestValidateRelPath(t *testing.T) {
	valid := []string{
		"a.go",
		"internal/auth/jwt.go",
		".env",
		".github/workflows/ci.yml",
		"dir/file_name-1.0.txt",
	}
	for _, p := range valid {
		if err := ValidateRelPath(p); err != nil {
			t.Errorf("ValidateRelPath(%q) unexpected error: %v", p, err)
		}
	}

	invalid := []string{
		"",
		"/etc/passwd",
		"../secret",
		"a/../../secret",
		"a/./b",
		".",
		"..",
		"-rf",
		"--output=x",
		"@HEAD",
		"dir\\file.go",
		"a\x00b",
		"a//b",
		"dir/",
		"internal/*.go",
		"foo?.txt",
		"pages/[id].tsx",
	}
	for _, p := range invalid {
		if err := ValidateRelPath(p); !errors.Is(err, ErrInvalidPath) {
			t.Errorf("ValidateRelPath(%q) err = %v, want ErrInvalidPath", p, err)
		}
	}
}

func TestOpenat2SecurityAndIO(t *testing.T) {
	base := t.TempDir()
	outside := t.TempDir()
	secretPath := filepath.Join(outside, "secret.txt")
	if err := os.WriteFile(secretPath, []byte("topsecret"), 0o600); err != nil {
		t.Fatal(err)
	}

	if err := ProbeOpenat2(base); err != nil {
		t.Fatalf("ProbeOpenat2(%q) failed: %v", base, err)
	}

	root, err := OpenRoot(base)
	if err != nil {
		t.Fatalf("OpenRoot failed: %v", err)
	}
	defer func() { _ = root.Close() }()

	if root.FD() <= 0 {
		t.Fatalf("expected positive root FD, got %d", root.FD())
	}

	// Create symlink component and final symlink inside root.
	if err := os.Symlink(outside, filepath.Join(base, "linkdir")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(secretPath, filepath.Join(base, "linkfile")); err != nil {
		t.Fatal(err)
	}

	// Symlink traversal at intermediate component must fail with ErrSymlinkEncountered.
	if _, err := root.OpenRead("linkdir/secret.txt"); !errors.Is(err, ErrSymlinkEncountered) {
		t.Fatalf("OpenRead through symlink dir err = %v, want ErrSymlinkEncountered", err)
	}
	// Final symlink must fail with ErrSymlinkEncountered.
	if _, err := root.OpenRead("linkfile"); !errors.Is(err, ErrSymlinkEncountered) {
		t.Fatalf("OpenRead final symlink err = %v, want ErrSymlinkEncountered", err)
	}
	// WriteFileAtomic must refuse symlink target and symlink parent.
	if err := root.WriteFileAtomic("linkfile", []byte("pwn"), 0o644); !errors.Is(err, ErrSymlinkEncountered) {
		t.Fatalf("WriteFileAtomic final symlink err = %v, want ErrSymlinkEncountered", err)
	}
	if err := root.WriteFileAtomic("linkdir/evil.txt", []byte("pwn"), 0o644); !errors.Is(err, ErrSymlinkEncountered) {
		t.Fatalf("WriteFileAtomic symlink parent err = %v, want ErrSymlinkEncountered", err)
	}
	// RemoveFile must refuse final symlink.
	if err := root.RemoveFile("linkfile"); !errors.Is(err, ErrSymlinkEncountered) {
		t.Fatalf("RemoveFile symlink err = %v, want ErrSymlinkEncountered", err)
	}

	// Path escape via ../ rejected by ValidateRelPath before syscall.
	if _, err := root.ReadFile("../secret.txt", 1024); !errors.Is(err, ErrInvalidPath) {
		t.Fatalf("ReadFile traversal err = %v, want ErrInvalidPath", err)
	}
	// Leading dash rejected.
	if _, err := root.ReadFile("-flag", 1024); !errors.Is(err, ErrInvalidPath) {
		t.Fatalf("ReadFile leading dash err = %v, want ErrInvalidPath", err)
	}

	// Atomic write creates missing parents and preserves exec permissions.
	script := []byte("#!/bin/sh\necho hi\n")
	if err := root.WriteFileAtomic("a/b/run.sh", script, 0o755); err != nil {
		t.Fatalf("WriteFileAtomic failed: %v", err)
	}
	info, err := root.StatFile("a/b/run.sh")
	if err != nil {
		t.Fatalf("StatFile failed: %v", err)
	}
	if !info.IsRegular || info.Mode.Perm() != 0o755 || info.Size != int64(len(script)) {
		t.Fatalf("unexpected StatFile info: %+v", info)
	}

	// Bounded ReadFile returns ErrOutputTooLarge.
	if _, err := root.ReadFile("a/b/run.sh", 4); !errors.Is(err, ErrOutputTooLarge) {
		t.Fatalf("ReadFile over maxBytes err = %v, want ErrOutputTooLarge", err)
	}
	got, err := root.ReadFile("a/b/run.sh", 1024)
	if err != nil || !bytes.Equal(got, script) {
		t.Fatalf("ReadFile got %q (err=%v), want %q", got, err, script)
	}

	// CopyInto preserves bytes and exec bit.
	dstDir := t.TempDir()
	dstRoot, err := OpenRoot(dstDir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = dstRoot.Close() }()
	if err := root.CopyInto(dstRoot, "a/b/run.sh"); err != nil {
		t.Fatalf("CopyInto failed: %v", err)
	}
	dstInfo, err := dstRoot.StatFile("a/b/run.sh")
	if err != nil {
		t.Fatalf("dst StatFile failed: %v", err)
	}
	if dstInfo.Mode.Perm() != 0o755 {
		t.Fatalf("dst perm = %o, want 0755", dstInfo.Mode.Perm())
	}

	// CRLF preservation with ReadLines and NormalizeLineEndings.
	crlfContent := []byte("line1\r\nline2\r\nline3\r\n")
	if err := root.WriteFileAtomic("win.txt", crlfContent, 0o644); err != nil {
		t.Fatal(err)
	}
	res, err := root.ReadLines("win.txt", 2, 3, 100, 1024)
	if err != nil {
		t.Fatalf("ReadLines failed: %v", err)
	}
	if res.LineEnding != LineEndingCRLF || !res.EOFNewline || res.TotalLines != 3 || res.StartLine != 2 || res.EndLine != 3 || res.Truncated {
		t.Fatalf("unexpected ReadLines result: %+v", res)
	}
	if res.Content != "line2\r\nline3\r\n" {
		t.Fatalf("ReadLines content = %q", res.Content)
	}
	normalized := NormalizeLineEndings([]byte("alpha\nbeta\r\ngamma\n"), LineEndingCRLF)
	if string(normalized) != "alpha\r\nbeta\r\ngamma\r\n" {
		t.Fatalf("NormalizeLineEndings CRLF = %q", normalized)
	}
	if string(NormalizeLineEndings(normalized, LineEndingLF)) != "alpha\nbeta\ngamma\n" {
		t.Fatalf("NormalizeLineEndings LF failed")
	}

	// RemoveFile removes regular file cleanly.
	if err := root.RemoveFile("win.txt"); err != nil {
		t.Fatalf("RemoveFile failed: %v", err)
	}
	if _, err := root.StatFile("win.txt"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("StatFile after remove err = %v, want ErrNotFound", err)
	}

	// ReadLines respects maxBytes on a long line.
	longLine := strings.Repeat("x", 100) + "\n"
	if err := root.WriteFileAtomic("long.txt", []byte(longLine), 0o644); err != nil {
		t.Fatal(err)
	}
	truncRes, err := root.ReadLines("long.txt", 1, 1, 10, 20)
	if err != nil {
		t.Fatal(err)
	}
	if !truncRes.Truncated || len(truncRes.Content) != 20 {
		t.Fatalf("expected truncated 20 bytes, got truncated=%v len=%d", truncRes.Truncated, len(truncRes.Content))
	}

	// Close is idempotent.
	if err := root.Close(); err != nil {
		t.Fatalf("first Close failed: %v", err)
	}
	if err := root.Close(); err != nil {
		t.Fatalf("second Close failed: %v", err)
	}
	if root.FD() != -1 {
		t.Fatalf("expected FD -1 after Close, got %d", root.FD())
	}
}

func TestDetectEOLAndHashes(t *testing.T) {
	tests := []struct {
		name    string
		data    string
		wantEOL LineEnding
		wantEOF bool
	}{
		{"empty", "", LineEndingNone, false},
		{"no_nl", "hello", LineEndingNone, false},
		{"lf", "a\nb\n", LineEndingLF, true},
		{"lf_no_eof", "a\nb", LineEndingLF, false},
		{"crlf", "a\r\nb\r\n", LineEndingCRLF, true},
		{"mixed", "a\nb\r\nc", LineEndingMixed, false},
	}
	for _, tc := range tests {
		gotEOL, gotEOF := DetectEOL([]byte(tc.data))
		if gotEOL != tc.wantEOL || gotEOF != tc.wantEOF {
			t.Errorf("%s: got (%v, %v), want (%v, %v)", tc.name, gotEOL, gotEOF, tc.wantEOL, tc.wantEOF)
		}
	}

	dir := t.TempDir()
	root, err := OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()
	if err := root.WriteFileAtomic("a.txt", []byte("alpha"), 0o644); err != nil {
		t.Fatal(err)
	}

	hashes, err := HashFiles(root, []string{"a.txt", "missing.txt", "a.txt"})
	if err != nil {
		t.Fatalf("HashFiles failed: %v", err)
	}
	if hashes["missing.txt"] != DeletedDigest {
		t.Fatalf("missing digest = %q, want %q", hashes["missing.txt"], DeletedDigest)
	}
	if len(hashes["a.txt"]) != 64 {
		t.Fatalf("expected 64-char sha256 digest, got %q", hashes["a.txt"])
	}

	h1 := ComputeCandidateHash("assign1", []string{"go", "test"}, map[string]string{"a.txt": "1", "b.txt": "2"})
	h2 := ComputeCandidateHash("assign1", []string{"go", "test"}, map[string]string{"b.txt": "2", "./a.txt": "1"})
	h3 := ComputeCandidateHash("assign2", []string{"go", "test"}, map[string]string{"a.txt": "1", "b.txt": "2"})
	if diff := cmp.Diff(h1, h2); diff != "" {
		t.Fatalf("candidate hash not order-independent:\n%s", diff)
	}
	if h1 == h3 {
		t.Fatalf("expected different hash for different assignmentHash")
	}
}

func TestReadLinesEdgeCases(t *testing.T) {
	root, err := OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()

	// Empty file.
	if err := root.WriteFileAtomic("empty.txt", nil, 0o644); err != nil {
		t.Fatal(err)
	}
	res, err := root.ReadLines("empty.txt", 1, 0, 10, 100)
	if err != nil {
		t.Fatal(err)
	}
	if res.Content != "" || res.TotalLines != 0 || res.EndLine != 0 || res.EOFNewline || res.LineEnding != LineEndingNone || res.Truncated {
		t.Fatalf("empty ReadLines = %+v", res)
	}

	// Single line without trailing newline.
	if err := root.WriteFileAtomic("single.txt", []byte("only"), 0o644); err != nil {
		t.Fatal(err)
	}
	res, err = root.ReadLines("single.txt", 1, 0, 10, 100)
	if err != nil {
		t.Fatal(err)
	}
	if res.Content != "only" || res.TotalLines != 1 || res.EndLine != 1 || res.EOFNewline || res.LineEnding != LineEndingNone {
		t.Fatalf("single ReadLines = %+v", res)
	}

	// startLine > TotalLines.
	res, err = root.ReadLines("single.txt", 5, 0, 10, 100)
	if err != nil {
		t.Fatal(err)
	}
	if res.Content != "" || res.TotalLines != 1 || res.StartLine != 5 || res.EndLine != 0 || res.Truncated {
		t.Fatalf("past-EOF ReadLines = %+v", res)
	}

	// endLine < startLine rejected.
	if _, err := root.ReadLines("single.txt", 3, 2, 10, 100); !errors.Is(err, ErrInvalidPath) {
		t.Fatalf("endLine < startLine err = %v, want ErrInvalidPath", err)
	}

	// maxBytes truncates at clean line boundary across multiple lines.
	if err := root.WriteFileAtomic("multi.txt", []byte("123456\n123456\n123456\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	res, err = root.ReadLines("multi.txt", 1, 0, 10, 10)
	if err != nil {
		t.Fatal(err)
	}
	if !res.Truncated || res.Content != "123456\n" || res.EndLine != 1 || res.TotalLines != 3 {
		t.Fatalf("clean-boundary ReadLines = %+v", res)
	}

	// maxLines truncation.
	res, err = root.ReadLines("multi.txt", 1, 0, 2, 1000)
	if err != nil {
		t.Fatal(err)
	}
	if !res.Truncated || res.Content != "123456\n123456\n" || res.EndLine != 2 || res.TotalLines != 3 {
		t.Fatalf("maxLines ReadLines = %+v", res)
	}

	// MIXED line endings and binary NUL byte.
	if err := root.WriteFileAtomic("mixed.bin", []byte("a\x00b\nc\r\nd"), 0o644); err != nil {
		t.Fatal(err)
	}
	res, err = root.ReadLines("mixed.bin", 1, 0, 10, 100)
	if err != nil {
		t.Fatal(err)
	}
	if res.LineEnding != LineEndingMixed || res.EOFNewline || res.TotalLines != 3 || res.Content != "a\x00b\nc\r\nd" {
		t.Fatalf("mixed binary ReadLines = %+v", res)
	}
}

func TestRootSymlinkAndErrorHardening(t *testing.T) {
	base := t.TempDir()
	outside := t.TempDir()
	outsideFile := filepath.Join(outside, "ext.txt")
	if err := os.WriteFile(outsideFile, []byte("ext"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(base, "dirlink")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outsideFile, filepath.Join(base, "filelink")); err != nil {
		t.Fatal(err)
	}

	root, err := OpenRoot(base)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()

	// MkdirAll refuses intermediate symlink.
	if err := root.MkdirAll("dirlink/sub/deep", 0o755); !errors.Is(err, ErrSymlinkEncountered) {
		t.Fatalf("MkdirAll through symlink err = %v, want ErrSymlinkEncountered", err)
	}

	// WriteFileAtomic updates file mode cleanly and leaves no temp files on failure.
	if err := root.WriteFileAtomic("m.sh", []byte("a"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := root.WriteFileAtomic("m.sh", []byte("b"), 0o755); err != nil {
		t.Fatal(err)
	}
	fi, err := root.StatFile("m.sh")
	if err != nil || fi.Mode.Perm() != 0o755 {
		t.Fatalf("updated mode got %+v err=%v, want 0755", fi, err)
	}
	if err := root.MkdirAll("adir", 0o755); err != nil {
		t.Fatal(err)
	}
	if err := root.WriteFileAtomic("adir", []byte("x"), 0o644); !errors.Is(err, ErrIsDir) {
		t.Fatalf("WriteFileAtomic onto dir err = %v, want ErrIsDir", err)
	}
	entries, err := os.ReadDir(base)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".rail-tmp-") {
			t.Fatalf("leftover temp file %q after failed WriteFileAtomic", e.Name())
		}
	}

	// CopyInto refuses symlink source and symlink destination parent.
	dstRoot, err := OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = dstRoot.Close() }()
	if err := os.Symlink(outside, filepath.Join(dstRoot.Dir(), "dstlink")); err != nil {
		t.Fatal(err)
	}
	if err := root.CopyInto(dstRoot, "filelink"); !errors.Is(err, ErrSymlinkEncountered) {
		t.Fatalf("CopyInto symlink source err = %v, want ErrSymlinkEncountered", err)
	}
	if err := root.WriteFileAtomic("okdir/f.txt", []byte("ok"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(dstRoot.Dir(), "okdir")); err != nil {
		t.Fatal(err)
	}
	if err := root.CopyInto(dstRoot, "okdir/f.txt"); !errors.Is(err, ErrSymlinkEncountered) {
		t.Fatalf("CopyInto symlink dst parent err = %v, want ErrSymlinkEncountered", err)
	}

	// HashFiles rejects symlinks and directories.
	if _, err := HashFiles(root, []string{"filelink"}); !errors.Is(err, ErrSymlinkEncountered) {
		t.Fatalf("HashFiles symlink err = %v, want ErrSymlinkEncountered", err)
	}
	if _, err := HashFiles(root, []string{"adir"}); !errors.Is(err, ErrIsDir) {
		t.Fatalf("HashFiles dir err = %v, want ErrIsDir", err)
	}

	// DetectEOL and NormalizeLineEndings edge cases.
	if eol, eof := DetectEOL([]byte("\r\n")); eol != LineEndingCRLF || !eof {
		t.Fatalf("single CRLF got (%v, %v)", eol, eof)
	}
	if eol, eof := DetectEOL([]byte("a\rb")); eol != LineEndingNone || eof {
		t.Fatalf("lone CR got (%v, %v)", eol, eof)
	}
	mixed := []byte("a\nb\r\nc")
	if got := NormalizeLineEndings(mixed, LineEndingMixed); !bytes.Equal(got, mixed) {
		t.Fatalf("NormalizeLineEndings mixed modified input: %q", got)
	}
	if got := NormalizeLineEndings([]byte("a\r\r\nb"), LineEndingCRLF); string(got) != "a\r\r\nb" {
		t.Fatalf("NormalizeLineEndings CRLF altered CRCRLF: %q", got)
	}

	// AcquireLock refuses symlink at lockPath and empty path.
	if _, err := AcquireLock(""); !errors.Is(err, ErrInvalidPath) {
		t.Fatalf("AcquireLock empty err = %v, want ErrInvalidPath", err)
	}
	lockLink := filepath.Join(t.TempDir(), "repo.lock")
	if err := os.Symlink(outsideFile, lockLink); err != nil {
		t.Fatal(err)
	}
	if l, err := AcquireLock(lockLink); err == nil {
		_ = l.Release()
		t.Fatalf("expected AcquireLock to refuse symlink lockPath")
	}
}

func TestSymlinkAndHashMonitoredFiles(t *testing.T) {
	ctx := context.Background()
	repoDir := t.TempDir()
	runGitCmd := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = repoDir
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@t",
			"GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@t",
		)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v (%s)", args, err, out)
		}
	}
	runGitCmd("init", "-b", "main")

	if err := os.MkdirAll(filepath.Join(repoDir, ".agents", "skills", "s1"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(repoDir, ".claude", "skills"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(repoDir, "submod"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repoDir, ".agents", "skills", "s1", "SKILL.md"), []byte("hello"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../../.agents/skills/s1", filepath.Join(repoDir, ".claude", "skills", "s1")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/etc/passwd", filepath.Join(repoDir, "abs_link")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../../outside", filepath.Join(repoDir, ".claude", "esc_link")); err != nil {
		t.Fatal(err)
	}
	runGitCmd("add", ".agents", ".claude", "abs_link")
	runGitCmd("commit", "-m", "symlinks")

	root, err := OpenRoot(repoDir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()

	// ReadlinkRel reads target without traversing.
	gotTarget, err := root.ReadlinkRel(".claude/skills/s1")
	if err != nil || gotTarget != "../../.agents/skills/s1" {
		t.Fatalf("ReadlinkRel got (%q, %v), want ../../.agents/skills/s1", gotTarget, err)
	}

	// CreateSymlinkRel accepts safe relative target and rejects escaping/absolute/.git targets.
	if err := root.CreateSymlinkRel("ok/link", "../.agents/skills/s1"); err != nil {
		t.Fatalf("CreateSymlinkRel safe failed: %v", err)
	}
	for _, tc := range []struct {
		rel, target string
	}{
		{"bad1", "/etc/passwd"},
		{"a/bad2", "../../etc/passwd"},
		{"a/bad3", "../.git/config"},
	} {
		if err := root.CreateSymlinkRel(tc.rel, tc.target); !errors.Is(err, ErrPathEscape) {
			t.Fatalf("CreateSymlinkRel(%q, %q) err = %v, want ErrPathEscape", tc.rel, tc.target, err)
		}
	}

	// HashMonitoredFiles handles regular files, symlinks, dirs, and missing files.
	mon, err := HashMonitoredFiles(root, []string{".agents/skills/s1/SKILL.md", ".claude/skills/s1", "submod", "missing.txt"})
	if err != nil {
		t.Fatalf("HashMonitoredFiles failed: %v", err)
	}
	strict, err := HashFiles(root, []string{".agents/skills/s1/SKILL.md"})
	if err != nil {
		t.Fatal(err)
	}
	if mon[".agents/skills/s1/SKILL.md"] != strict[".agents/skills/s1/SKILL.md"] {
		t.Fatalf("regular file digest mismatch: mon=%q strict=%q", mon[".agents/skills/s1/SKILL.md"], strict[".agents/skills/s1/SKILL.md"])
	}
	if !strings.HasPrefix(mon[".claude/skills/s1"], "symlink:") || mon["submod"] != DirDigest || mon["missing.txt"] != DeletedDigest {
		t.Fatalf("unexpected monitored digests: %+v", mon)
	}

	// BuildSnapshot preserves safe relative symlink and skips abs/escaping symlinks.
	snapDir := t.TempDir()
	snapRoot, err := BuildSnapshot(ctx, root, snapDir, nil)
	if err != nil {
		t.Fatalf("BuildSnapshot failed on repo with symlinks: %v", err)
	}
	defer func() { _ = snapRoot.Close() }()

	if st, err := snapRoot.ReadlinkRel(".claude/skills/s1"); err != nil || st != "../../.agents/skills/s1" {
		t.Fatalf("snapshot missing safe symlink: (%q, %v)", st, err)
	}
	if _, err := os.Lstat(filepath.Join(snapDir, "abs_link")); !os.IsNotExist(err) {
		t.Fatalf("snapshot must skip absolute symlink abs_link (err=%v)", err)
	}
	if _, err := os.Lstat(filepath.Join(snapDir, ".claude", "esc_link")); !os.IsNotExist(err) {
		t.Fatalf("snapshot must skip escaping symlink esc_link (err=%v)", err)
	}
}
