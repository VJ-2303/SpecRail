package config

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"rail/internal/workspace"
)

// DefaultConfigPath returns $XDG_CONFIG_HOME/rail/config.toml, falling back to
// ~/.config/rail/config.toml.
func DefaultConfigPath() (string, error) {
	base, err := xdgBase("XDG_CONFIG_HOME", ".config")
	if err != nil {
		return "", err
	}
	return filepath.Join(base, "rail", "config.toml"), nil
}

// StateDir returns $XDG_STATE_HOME/rail, falling back to
// ~/.local/state/rail.
func StateDir() (string, error) {
	base, err := xdgBase("XDG_STATE_HOME", filepath.Join(".local", "state"))
	if err != nil {
		return "", err
	}
	return filepath.Join(base, "rail"), nil
}

// StateDBPath returns $XDG_STATE_HOME/rail/state.db.
func StateDBPath() (string, error) {
	dir, err := StateDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "state.db"), nil
}

// RunsDir returns $XDG_STATE_HOME/rail/runs.
func RunsDir() (string, error) {
	dir, err := StateDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "runs"), nil
}

// LocksDir returns $XDG_STATE_HOME/rail/locks.
func LocksDir() (string, error) {
	dir, err := StateDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "locks"), nil
}

// LockPath returns $XDG_STATE_HOME/rail/locks/<sha256(canonical_repo_root)>.lock
// where canonical_repo_root is repoRoot made absolute with symlinks resolved.
func LockPath(repoRoot string) (string, error) {
	if strings.TrimSpace(repoRoot) == "" {
		return "", errors.New("config: repo root is empty")
	}
	canonical, err := workspace.ResolveCanonicalPath(repoRoot)
	if err != nil {
		return "", fmt.Errorf("config: resolve repo root %q: %w", repoRoot, err)
	}
	dir, err := LocksDir()
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256([]byte(canonical))
	return filepath.Join(dir, hex.EncodeToString(sum[:])+".lock"), nil
}

// CacheBaseDir returns $XDG_CACHE_HOME/rail, falling back to ~/.cache/rail.
func CacheBaseDir() (string, error) {
	base, err := xdgBase("XDG_CACHE_HOME", ".cache")
	if err != nil {
		return "", err
	}
	return filepath.Join(base, "rail"), nil
}

func xdgBase(envVar, homeFallback string) (string, error) {
	// Per the XDG Base Directory spec, relative paths in XDG_* variables are
	// invalid and must be ignored.
	if v := os.Getenv(envVar); v != "" && filepath.IsAbs(v) {
		return v, nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("config: resolve home directory: %w", err)
	}
	if home == "" {
		return "", errors.New("config: resolve home directory: empty path")
	}
	return filepath.Join(home, homeFallback), nil
}
