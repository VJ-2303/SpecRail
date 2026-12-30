package sandbox

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

const (
	minWarnAvailableBytes int64 = 1 << 30 // 1 GiB
	cacheLockFileName           = ".rail-cache.lock"
)

// RepoCacheDir returns the deterministic writable scratch cache directory for repoRoot,
// resolving symlinks before hashing.
func RepoCacheDir(baseCacheDir, repoRoot string) string {
	sum := sha256.Sum256([]byte(canonicalPath(repoRoot)))
	return filepath.Join(baseCacheDir, "scratch", hex.EncodeToString(sum[:8]))
}

// AcquireCacheDir creates the per-repo scratch cache directory under baseCacheDir,
// holds a shared LOCK_SH flock on <cacheDir>/.rail-cache.lock, runs LRU eviction if
// maxBytes > 0, and returns an idempotent release function that unlocks and closes the lock.
func AcquireCacheDir(baseCacheDir, repoRoot string, maxBytes int64) (cacheDir string, release func() error, err error) {
	if baseCacheDir == "" || repoRoot == "" {
		return "", nil, fmt.Errorf("%w: empty cache base or repo root", ErrInvalidRequest)
	}
	dir := RepoCacheDir(baseCacheDir, repoRoot)
	lockPath := filepath.Join(dir, cacheLockFileName)
	var fd int
	for attempt := range 3 {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return "", nil, fmt.Errorf("create repo cache dir %q: %w", dir, err)
		}
		var err error
		fd, err = unix.Open(lockPath, unix.O_CREAT|unix.O_RDWR|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0o600)
		if err != nil {
			return "", nil, fmt.Errorf("open cache lock %q: %w", lockPath, err)
		}
		if err := flockRetryEINTR(fd, unix.LOCK_SH); err != nil {
			_ = unix.Close(fd)
			return "", nil, fmt.Errorf("acquire shared cache lock %q: %w", lockPath, err)
		}
		// Verify the locked inode is still linked at lockPath (guards against a
		// racing EvictCacheLRU removing dir right before we acquired LOCK_SH).
		var fdStat, pathStat unix.Stat_t
		fErr := unix.Fstat(fd, &fdStat)
		pErr := unix.Lstat(lockPath, &pathStat)
		if fErr == nil && pErr == nil && fdStat.Dev == pathStat.Dev && fdStat.Ino == pathStat.Ino {
			break
		}
		_ = unix.Flock(fd, unix.LOCK_UN)
		_ = unix.Close(fd)
		if attempt == 2 {
			return "", nil, fmt.Errorf("acquire stable cache lock %q after retries", lockPath)
		}
	}

	var once sync.Once
	var relErr error
	release = func() error {
		once.Do(func() {
			uErr := unix.Flock(fd, unix.LOCK_UN)
			cErr := unix.Close(fd)
			if uErr != nil {
				relErr = fmt.Errorf("unlock cache lock %q: %w", lockPath, uErr)
			} else if cErr != nil {
				relErr = fmt.Errorf("close cache lock %q: %w", lockPath, cErr)
			}
		})
		return relErr
	}

	now := time.Now()
	_ = os.Chtimes(dir, now, now)

	if maxBytes > 0 {
		if _, err := EvictCacheLRU(baseCacheDir, maxBytes); err != nil {
			_ = release()
			return "", nil, err
		}
	}
	return dir, release, nil
}

// EnsureCacheDir creates the per-repo scratch cache directory under baseCacheDir and
// triggers LRU eviction if total scratch cache size exceeds maxBytes.
func EnsureCacheDir(baseCacheDir, repoRoot string, maxBytes int64) (string, error) {
	dir, release, err := AcquireCacheDir(baseCacheDir, repoRoot, maxBytes)
	if err != nil {
		return "", err
	}
	if err := release(); err != nil {
		return "", err
	}
	return dir, nil
}

type cacheEntry struct {
	path     string
	size     int64
	lastUsed time.Time
}

// EvictCacheLRU removes the least-recently-used scratch subdirectories under
// <baseCacheDir>/scratch until total disk usage is at or below maxBytes.
// Subdirectories holding an active .rail-cache.lock flock are skipped.
func EvictCacheLRU(baseCacheDir string, maxBytes int64) (int64, error) {
	if maxBytes <= 0 {
		return 0, nil
	}
	scratchDir := filepath.Join(baseCacheDir, "scratch")
	entries, err := os.ReadDir(scratchDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return 0, nil
		}
		return 0, fmt.Errorf("read scratch cache dir %q: %w", scratchDir, err)
	}

	var (
		items []cacheEntry
		total int64
	)
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		full := filepath.Join(scratchDir, entry.Name())
		size, lastUsed := dirUsageAndLastAccess(full)
		items = append(items, cacheEntry{
			path:     full,
			size:     size,
			lastUsed: lastUsed,
		})
		total += size
	}

	if total <= maxBytes {
		return 0, nil
	}

	slices.SortFunc(items, func(a, b cacheEntry) int {
		return a.lastUsed.Compare(b.lastUsed)
	})

	var freed int64
	for _, item := range items {
		if total <= maxBytes {
			break
		}
		evicted, err := evictCacheDirIfUnlocked(item.path)
		if err != nil {
			return freed, err
		}
		if !evicted {
			continue
		}
		total -= item.size
		freed += item.size
	}
	return freed, nil
}

func dirUsageAndLastAccess(dir string) (size int64, lastUsed time.Time) {
	_ = filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		var st unix.Stat_t
		if lErr := unix.Lstat(path, &st); lErr != nil {
			return nil
		}
		if st.Mode&unix.S_IFMT == unix.S_IFREG {
			size += st.Size
		}
		atim := time.Unix(st.Atim.Sec, st.Atim.Nsec)
		mtim := time.Unix(st.Mtim.Sec, st.Mtim.Nsec)
		ts := mtim
		if atim.After(ts) {
			ts = atim
		}
		if ts.After(lastUsed) {
			lastUsed = ts
		}
		return nil
	})
	return size, lastUsed
}

func flockRetryEINTR(fd, how int) error {
	for {
		err := unix.Flock(fd, how)
		if !errors.Is(err, unix.EINTR) {
			return err
		}
	}
}

// evictCacheDirIfUnlocked holds LOCK_EX|LOCK_NB on <dir>/.rail-cache.lock across
// os.RemoveAll(dir) so no concurrent AcquireCacheDir can start writing mid-eviction.
func evictCacheDirIfUnlocked(dir string) (bool, error) {
	lockPath := filepath.Join(dir, cacheLockFileName)
	fd, err := unix.Open(lockPath, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		if errors.Is(err, unix.ENOENT) || errors.Is(err, unix.ELOOP) {
			if rmErr := os.RemoveAll(dir); rmErr != nil {
				return false, fmt.Errorf("evict cache dir %q: %w", dir, rmErr)
			}
			return true, nil
		}
		return false, nil
	}
	defer func() { _ = unix.Close(fd) }()

	if err := flockRetryEINTR(fd, unix.LOCK_EX|unix.LOCK_NB); err != nil {
		if errors.Is(err, unix.EWOULDBLOCK) || errors.Is(err, unix.EAGAIN) {
			return false, nil
		}
		return false, nil
	}
	defer func() { _ = unix.Flock(fd, unix.LOCK_UN) }()

	if rmErr := os.RemoveAll(dir); rmErr != nil {
		return false, fmt.Errorf("evict cache dir %q: %w", dir, rmErr)
	}
	return true, nil
}

// CheckCacheHeadroom verifies cacheDir is writable and reports available filesystem space.
func CheckCacheHeadroom(cacheDir string, maxBytes int64) ProbeCheck {
	if cacheDir == "" {
		return ProbeCheck{
			Name:    "cache_headroom",
			Status:  StatusFail,
			Message: "cache directory path is empty",
		}
	}
	if err := os.MkdirAll(cacheDir, 0o700); err != nil {
		return ProbeCheck{
			Name:    "cache_headroom",
			Status:  StatusFail,
			Message: "cannot create cache directory",
			Detail:  err.Error(),
		}
	}
	probe, err := os.CreateTemp(cacheDir, ".rail-probe-*")
	if err != nil {
		return ProbeCheck{
			Name:    "cache_headroom",
			Status:  StatusFail,
			Message: "cache directory is not writable",
			Detail:  err.Error(),
		}
	}
	probePath := probe.Name()
	_, wErr := probe.WriteString("ok")
	cErr := probe.Close()
	_ = os.Remove(probePath)
	if wErr != nil || cErr != nil {
		return ProbeCheck{
			Name:    "cache_headroom",
			Status:  StatusFail,
			Message: "cache directory write probe failed",
			Detail:  fmt.Sprintf("write=%v close=%v", wErr, cErr),
		}
	}

	var st unix.Statfs_t
	if err := unix.Statfs(cacheDir, &st); err != nil {
		return ProbeCheck{
			Name:    "cache_headroom",
			Status:  StatusWarn,
			Message: "cache writable, but statfs failed",
			Detail:  err.Error(),
		}
	}
	var avail int64
	if st.Bsize > 0 {
		bsize := uint64(st.Bsize)
		if st.Bavail > math.MaxInt64/bsize {
			avail = math.MaxInt64
		} else {
			avail = int64(st.Bavail * bsize)
		}
	}
	threshold := maxBytes
	if threshold <= 0 {
		threshold = minWarnAvailableBytes
	}
	if avail < threshold {
		return ProbeCheck{
			Name:    "cache_headroom",
			Status:  StatusWarn,
			Message: fmt.Sprintf("cache writable, low free space (%d MiB available, cap %d MiB)", avail>>20, threshold>>20),
		}
	}
	return ProbeCheck{
		Name:    "cache_headroom",
		Status:  StatusPass,
		Message: fmt.Sprintf("cache writable (%d MiB available)", avail>>20),
	}
}
