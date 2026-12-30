package config

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestXDGPathsWithOverrides(t *testing.T) {
	cfgHome := t.TempDir()
	stateHome := t.TempDir()
	cacheHome := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", cfgHome)
	t.Setenv("XDG_STATE_HOME", stateHome)
	t.Setenv("XDG_CACHE_HOME", cacheHome)
	t.Setenv("HOME", t.TempDir())

	check := func(name, got, want string) {
		t.Helper()
		if got != want {
			t.Errorf("%s = %q, want %q", name, got, want)
		}
	}

	p, err := DefaultConfigPath()
	if err != nil {
		t.Fatalf("DefaultConfigPath: %v", err)
	}
	check("DefaultConfigPath", p, filepath.Join(cfgHome, "rail", "config.toml"))

	p, err = StateDir()
	if err != nil {
		t.Fatalf("StateDir: %v", err)
	}
	check("StateDir", p, filepath.Join(stateHome, "rail"))

	p, err = StateDBPath()
	if err != nil {
		t.Fatalf("StateDBPath: %v", err)
	}
	check("StateDBPath", p, filepath.Join(stateHome, "rail", "state.db"))

	p, err = RunsDir()
	if err != nil {
		t.Fatalf("RunsDir: %v", err)
	}
	check("RunsDir", p, filepath.Join(stateHome, "rail", "runs"))

	p, err = LocksDir()
	if err != nil {
		t.Fatalf("LocksDir: %v", err)
	}
	check("LocksDir", p, filepath.Join(stateHome, "rail", "locks"))

	p, err = CacheBaseDir()
	if err != nil {
		t.Fatalf("CacheBaseDir: %v", err)
	}
	check("CacheBaseDir", p, filepath.Join(cacheHome, "rail"))
}

func TestXDGPathsFallbackToHome(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", "")
	t.Setenv("XDG_STATE_HOME", "")
	t.Setenv("XDG_CACHE_HOME", "")

	check := func(name, got, want string) {
		t.Helper()
		if got != want {
			t.Errorf("%s = %q, want %q", name, got, want)
		}
	}

	p, err := DefaultConfigPath()
	if err != nil {
		t.Fatalf("DefaultConfigPath: %v", err)
	}
	check("DefaultConfigPath", p, filepath.Join(home, ".config", "rail", "config.toml"))

	p, err = StateDir()
	if err != nil {
		t.Fatalf("StateDir: %v", err)
	}
	check("StateDir", p, filepath.Join(home, ".local", "state", "rail"))

	p, err = StateDBPath()
	if err != nil {
		t.Fatalf("StateDBPath: %v", err)
	}
	check("StateDBPath", p, filepath.Join(home, ".local", "state", "rail", "state.db"))

	p, err = RunsDir()
	if err != nil {
		t.Fatalf("RunsDir: %v", err)
	}
	check("RunsDir", p, filepath.Join(home, ".local", "state", "rail", "runs"))

	p, err = LocksDir()
	if err != nil {
		t.Fatalf("LocksDir: %v", err)
	}
	check("LocksDir", p, filepath.Join(home, ".local", "state", "rail", "locks"))

	p, err = CacheBaseDir()
	if err != nil {
		t.Fatalf("CacheBaseDir: %v", err)
	}
	check("CacheBaseDir", p, filepath.Join(home, ".cache", "rail"))
}

func TestXDGRelativePathsIgnored(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", "relative/config")
	t.Setenv("XDG_STATE_HOME", "relative/state")
	t.Setenv("XDG_CACHE_HOME", "relative/cache")

	check := func(name, got, want string) {
		t.Helper()
		if got != want {
			t.Errorf("%s = %q, want %q", name, got, want)
		}
	}

	p, err := DefaultConfigPath()
	if err != nil {
		t.Fatalf("DefaultConfigPath: %v", err)
	}
	check("DefaultConfigPath", p, filepath.Join(home, ".config", "rail", "config.toml"))

	p, err = StateDir()
	if err != nil {
		t.Fatalf("StateDir: %v", err)
	}
	check("StateDir", p, filepath.Join(home, ".local", "state", "rail"))

	p, err = CacheBaseDir()
	if err != nil {
		t.Fatalf("CacheBaseDir: %v", err)
	}
	check("CacheBaseDir", p, filepath.Join(home, ".cache", "rail"))
}

func TestLockPath(t *testing.T) {
	stateHome := t.TempDir()
	t.Setenv("XDG_STATE_HOME", stateHome)

	repo := t.TempDir()
	lock, err := LockPath(repo)
	if err != nil {
		t.Fatalf("LockPath: %v", err)
	}
	canonical, err := filepath.EvalSymlinks(repo)
	if err != nil {
		t.Fatalf("EvalSymlinks: %v", err)
	}
	sum := sha256.Sum256([]byte(canonical))
	wantName := hex.EncodeToString(sum[:]) + ".lock"
	want := filepath.Join(stateHome, "rail", "locks", wantName)
	if lock != want {
		t.Fatalf("LockPath = %q, want %q", lock, want)
	}

	// Symlinked repo root resolves to the same lock path.
	linkParent := t.TempDir()
	link := filepath.Join(linkParent, "repo-link")
	if err := os.Symlink(repo, link); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	linkedLock, err := LockPath(link)
	if err != nil {
		t.Fatalf("LockPath(link): %v", err)
	}
	if linkedLock != lock {
		t.Errorf("LockPath(symlink) = %q, want %q", linkedLock, lock)
	}
}

func TestLockPathRelativeAndNonExistent(t *testing.T) {
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("Getwd: %v", err)
	}
	defer func() {
		if err := os.Chdir(wd); err != nil {
			t.Fatalf("Chdir restore: %v", err)
		}
	}()
	tmp := t.TempDir()
	if err := os.Chdir(tmp); err != nil {
		t.Fatalf("Chdir: %v", err)
	}
	lock, err := LockPath(filepath.Join("future", "repo"))
	if err != nil {
		t.Fatalf("LockPath: %v", err)
	}
	abs, err := filepath.Abs(filepath.Join(tmp, "future", "repo"))
	if err != nil {
		t.Fatalf("Abs: %v", err)
	}
	sum := sha256.Sum256([]byte(abs))
	if !strings.HasSuffix(lock, hex.EncodeToString(sum[:])+".lock") {
		t.Fatalf("LockPath = %q, want hash of %q", lock, abs)
	}
}

func TestLockPathEmptyRepoRoot(t *testing.T) {
	if _, err := LockPath(""); err == nil {
		t.Fatal("LockPath(\"\") error = nil, want error")
	}
	if _, err := LockPath("   "); err == nil {
		t.Fatal("LockPath(whitespace) error = nil, want error")
	}
}
