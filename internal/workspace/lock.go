package workspace

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"

	"golang.org/x/sys/unix"
)

// RepoLock represents an exclusive, non-blocking flock held on a repository lock file.
// The kernel automatically releases the lock if the owning process crashes.
type RepoLock struct {
	mu       sync.Mutex
	fd       int
	path     string
	released bool
}

// LockPathForRepo returns the deterministic per-repository lock file path under stateDir.
// Symlinks in repoRoot are resolved (matching config.LockPath) before hashing.
func LockPathForRepo(stateDir, repoRoot string) string {
	sum := sha256.Sum256([]byte(canonicalRepoPath(repoRoot)))
	return filepath.Join(stateDir, "locks", hex.EncodeToString(sum[:])+".lock")
}

func canonicalRepoPath(repoRoot string) string {
	abs, err := filepath.Abs(repoRoot)
	if err != nil {
		return filepath.Clean(repoRoot)
	}
	cur := filepath.Clean(abs)
	var tail []string
	for {
		if resolved, err := filepath.EvalSymlinks(cur); err == nil {
			for i := len(tail) - 1; i >= 0; i-- {
				resolved = filepath.Join(resolved, tail[i])
			}
			return filepath.Clean(resolved)
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return filepath.Clean(abs)
		}
		tail = append(tail, filepath.Base(cur))
		cur = parent
	}
}

// AcquireLock creates the parent directory (0o700), opens lockPath (0o600), and acquires
// an exclusive non-blocking flock. Returns ErrLockHeld if another process holds the lock.
func AcquireLock(lockPath string) (*RepoLock, error) {
	if lockPath == "" {
		return nil, fmt.Errorf("%w: empty lock path", ErrInvalidPath)
	}
	parent := filepath.Dir(lockPath)
	if err := os.MkdirAll(parent, 0o700); err != nil {
		return nil, fmt.Errorf("create lock directory %q: %w", parent, err)
	}

	fd, err := unix.Open(lockPath, unix.O_CREAT|unix.O_RDWR|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open lock file %q: %w", lockPath, err)
	}

	for {
		if err := unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB); err != nil {
			if errors.Is(err, unix.EINTR) {
				continue
			}
			_ = unix.Close(fd)
			if errors.Is(err, unix.EWOULDBLOCK) || errors.Is(err, unix.EAGAIN) {
				return nil, fmt.Errorf("%w: %s", ErrLockHeld, lockPath)
			}
			return nil, fmt.Errorf("acquire flock on %q: %w", lockPath, err)
		}
		break
	}

	return &RepoLock{
		fd:   fd,
		path: lockPath,
	}, nil
}

// Path returns the path of the lock file.
func (l *RepoLock) Path() string {
	if l == nil {
		return ""
	}
	return l.path
}

// Release unlocks and closes the lock file. It is safe to call multiple times.
func (l *RepoLock) Release() error {
	if l == nil {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.released {
		return nil
	}
	l.released = true

	unlockErr := unix.Flock(l.fd, unix.LOCK_UN)
	closeErr := unix.Close(l.fd)
	l.fd = -1

	if unlockErr != nil {
		return fmt.Errorf("unlock %q: %w", l.path, unlockErr)
	}
	if closeErr != nil {
		return fmt.Errorf("close lock file %q: %w", l.path, closeErr)
	}
	return nil
}
