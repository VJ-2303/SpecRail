package workspace

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"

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

// ResolveCanonicalPath resolves symlinks component-by-component left-to-right so
// "link/.." follows kernel resolution instead of lexical path cleaning.
// Non-existent trailing components are preserved.
func ResolveCanonicalPath(p string) (string, error) {
	if p == "" {
		return "", errors.New("workspace: path is empty")
	}
	raw := p
	if !filepath.IsAbs(raw) {
		wd, err := os.Getwd()
		if err != nil {
			return "", err
		}
		raw = wd + string(filepath.Separator) + raw
	}
	sep := string(filepath.Separator)
	var resolved []string
	queue := strings.Split(raw, sep)
	symlinks := 0
	const maxSymlinks = 255
	for len(queue) > 0 {
		comp := queue[0]
		queue = queue[1:]
		switch comp {
		case "", ".":
			continue
		case "..":
			if len(resolved) > 0 {
				resolved = resolved[:len(resolved)-1]
			}
			continue
		}
		candidate := sep + strings.Join(append(append([]string(nil), resolved...), comp), sep)
		info, err := os.Lstat(candidate)
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ENOTDIR) {
				resolved = append(resolved, comp)
				continue
			}
			return "", err
		}
		if info.Mode()&os.ModeSymlink == 0 {
			resolved = append(resolved, comp)
			continue
		}
		symlinks++
		if symlinks > maxSymlinks {
			return "", fmt.Errorf("workspace: too many symlinks resolving %q", p)
		}
		target, err := os.Readlink(candidate)
		if err != nil {
			return "", err
		}
		if filepath.IsAbs(target) {
			resolved = resolved[:0]
		}
		queue = append(strings.Split(target, sep), queue...)
	}
	if len(resolved) == 0 {
		return sep, nil
	}
	return sep + strings.Join(resolved, sep), nil
}

// CanonicalPath returns ResolveCanonicalPath(p), falling back to filepath.Clean(p) on error.
func CanonicalPath(p string) string {
	if p == "" {
		return ""
	}
	resolved, err := ResolveCanonicalPath(p)
	if err != nil {
		return filepath.Clean(p)
	}
	return resolved
}

// FlockRetryEINTR calls flock(2), retrying if interrupted by a signal.
func FlockRetryEINTR(fd, how int) error {
	for {
		err := unix.Flock(fd, how)
		if !errors.Is(err, unix.EINTR) {
			return err
		}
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

	if err := FlockRetryEINTR(fd, unix.LOCK_EX|unix.LOCK_NB); err != nil {
		_ = unix.Close(fd)
		if errors.Is(err, unix.EWOULDBLOCK) || errors.Is(err, unix.EAGAIN) {
			return nil, fmt.Errorf("%w: %s", ErrLockHeld, lockPath)
		}
		return nil, fmt.Errorf("acquire flock on %q: %w", lockPath, err)
	}

	return &RepoLock{
		fd:   fd,
		path: lockPath,
	}, nil
}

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
