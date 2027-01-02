package sandbox

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/landlock-lsm/go-landlock/landlock"
	"golang.org/x/sys/unix"

	"rail/internal/workspace"
)

const (
	landlockChildEnvKey   = "_RAIL_LANDLOCK_CHILD"
	landlockCfgFDEnvKey   = "_RAIL_LANDLOCK_CFG_FD"
	landlockCreateVersion = 1 // LANDLOCK_CREATE_RULESET_VERSION
)

type landlockChildConfig struct {
	ExpectedPPID     int      `json:"expected_ppid"`
	Argv             []string `json:"argv"`
	SnapshotDir      string   `json:"snapshot_dir"`
	WritableSnapshot bool     `json:"writable_snapshot"`
	CacheDir         string   `json:"cache_dir"`
	TempDir          string   `json:"temp_dir"`
	HomeDir          string   `json:"home_dir"`
	MaskedPaths      []string `json:"masked_paths,omitempty"`
	Env              []string `json:"env"`
	PATH             string   `json:"path"`
}

// ProbeLandlockABI queries the kernel's supported Landlock ABI version.
// Returns 0 and an error if Landlock is unavailable or disabled.
func ProbeLandlockABI() (int, error) {
	r1, _, errno := unix.Syscall6(unix.SYS_LANDLOCK_CREATE_RULESET, 0, 0, landlockCreateVersion, 0, 0, 0)
	if errno != 0 {
		return 0, fmt.Errorf("%w: probe ABI: %w", ErrLandlockFailed, errno)
	}
	return int(r1), nil
}

func landlockConfigForABI(abi int) (landlock.Config, error) {
	switch {
	case abi >= 11:
		return landlock.V11, nil
	case abi == 10:
		return landlock.V10, nil
	case abi == 9:
		return landlock.V9, nil
	case abi == 8:
		return landlock.V8, nil
	case abi == 7:
		return landlock.V7, nil
	case abi == 6:
		return landlock.V6, nil
	case abi == 5:
		return landlock.V5, nil
	case abi == 4:
		return landlock.V4, nil
	case abi == 3:
		return landlock.V3, nil
	case abi == 2:
		return landlock.V2, nil
	case abi == 1:
		return landlock.V1, nil
	default:
		return landlock.Config{}, fmt.Errorf("%w: unsupported ABI %d", ErrLandlockFailed, abi)
	}
}

// MaybeRunLandlockChild executes the Landlock+seccomp self-reexec child trampoline when
// invoked with _RAIL_LANDLOCK_CHILD=1. cmd/rail/main.go must call this before spawning
// any goroutines. Returns (false, 0) for normal CLI invocations.
func MaybeRunLandlockChild() (handled bool, exitCode int) {
	if os.Getenv(landlockChildEnvKey) != "1" {
		return false, 0
	}
	if err := runLandlockChild(); err != nil {
		_, _ = fmt.Fprintf(os.Stderr, "rail landlock child: %v\n", err)
		return true, 125
	}
	return true, 0
}

func runLandlockChild() error {
	runtime.LockOSThread()

	fdNum := 3
	if raw := os.Getenv(landlockCfgFDEnvKey); raw != "" {
		parsed, err := strconv.Atoi(raw)
		if err != nil || parsed < 3 {
			return fmt.Errorf("invalid config fd %q", raw)
		}
		fdNum = parsed
	}
	cfgFile := os.NewFile(uintptr(fdNum), "rail-landlock-cfg")
	rawCfg, err := io.ReadAll(io.LimitReader(cfgFile, 1<<20))
	_ = cfgFile.Close()
	if err != nil {
		return fmt.Errorf("read config fd: %w", err)
	}

	var cfg landlockChildConfig
	if err := json.Unmarshal(rawCfg, &cfg); err != nil {
		return fmt.Errorf("decode config: %w", err)
	}
	if len(cfg.Argv) == 0 || cfg.Argv[0] == "" || cfg.SnapshotDir == "" || cfg.ExpectedPPID <= 0 {
		return fmt.Errorf("%w: incomplete child config", ErrLandlockFailed)
	}

	// Refuse to run if orphaned before applying restrictions.
	if os.Getppid() != cfg.ExpectedPPID {
		return fmt.Errorf("%w: parent mismatch (got %d, want %d)", ErrLandlockFailed, os.Getppid(), cfg.ExpectedPPID)
	}

	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		return fmt.Errorf("%w: PR_SET_NO_NEW_PRIVS: %w", ErrLandlockFailed, err)
	}

	abi, err := ProbeLandlockABI()
	if err != nil {
		return err
	}
	llCfg, err := landlockConfigForABI(abi)
	if err != nil {
		return err
	}

	rules := buildLandlockRules(cfg, abi)
	if err := llCfg.Restrict(rules...); err != nil {
		return fmt.Errorf("%w: restrict (ABI v%d): %w", ErrLandlockFailed, abi, err)
	}

	// Always block IPv4/IPv6 sockets via seccomp as well: Landlock network rules
	// only cover TCP/UDP and leave MPTCP, RAW, ICMP, and SCTP unrestricted.
	filter, err := BuildSeccompFilter(true)
	if err != nil {
		return err
	}
	if err := filter.Load(); err != nil {
		filter.Release()
		return fmt.Errorf("%w: load filter: %w", ErrSeccompFailed, err)
	}
	filter.Release()

	if err := unix.Chdir(cfg.SnapshotDir); err != nil {
		return fmt.Errorf("chdir %q: %w", cfg.SnapshotDir, err)
	}

	binary, err := lookPathInPATH(cfg.Argv[0], cfg.PATH)
	if err != nil {
		return fmt.Errorf("resolve executable %q: %w", cfg.Argv[0], err)
	}

	if err := unix.Exec(binary, cfg.Argv, cfg.Env); err != nil {
		return fmt.Errorf("exec %q: %w", binary, err)
	}
	return nil
}

func buildLandlockRules(cfg landlockChildConfig, abi int) []landlock.Rule {
	roDirSet := make(map[string]bool)
	roFileSet := make(map[string]bool)

	addRODir := func(p string) {
		resolved, err := filepath.EvalSymlinks(p)
		if err != nil {
			return
		}
		if fi, err := os.Stat(resolved); err == nil && fi.IsDir() {
			roDirSet[resolved] = true
		}
	}

	addROFile := func(p string) {
		resolved, err := filepath.EvalSymlinks(p)
		if err != nil {
			return
		}
		if fi, err := os.Stat(resolved); err == nil && fi.Mode().IsRegular() {
			roFileSet[resolved] = true
		}
	}

	maskedPaths := cfg.MaskedPaths
	if maskedPaths == nil {
		maskedPaths = sensitiveHostPaths(cfg.HomeDir)
	}
	safeHome := isSafeHomeDir(cfg.HomeDir)

	for _, sysDir := range []string{"/usr", "/etc"} {
		addRODir(sysDir)
	}
	for _, sysDir := range splitSysMountDirs {
		addRODir(sysDir)
	}
	for _, extraDir := range extraROSystemDirs() {
		// Landlock cannot subtract denied subtrees beneath an allowed parent.
		if safeHome && isPathWithin(extraDir, cfg.HomeDir) {
			continue
		}
		containsMasked := false
		for _, m := range maskedPaths {
			if m != "" && isPathWithin(extraDir, m) {
				containsMasked = true
				break
			}
		}
		if containsMasked {
			continue
		}
		addRODir(extraDir)
	}
	if len(cfg.Argv) > 0 {
		if tcDir := execToolchainRODir(cfg.Argv[0], cfg.PATH, cfg.HomeDir, []string{cfg.SnapshotDir, cfg.CacheDir, cfg.TempDir}, maskedPaths); tcDir != "" {
			addRODir(tcDir)
		}
	}
	// Expose only minimal non-PID /proc entries plus /proc/self (resolved to the
	// child's own PID) so sibling/parent /proc/<pid>/environ remain inaccessible.
	addRODir("/proc/self")
	addRODir("/proc/sys/kernel/random")
	for _, procFile := range []string{
		"/proc/cpuinfo",
		"/proc/meminfo",
		"/proc/stat",
		"/proc/version",
		"/proc/filesystems",
		"/proc/loadavg",
		"/proc/sys/kernel/osrelease",
		"/proc/sys/kernel/ngroups_max",
		"/proc/sys/kernel/pid_max",
		"/proc/sys/kernel/hostname",
		"/proc/sys/vm/overcommit_memory",
	} {
		addROFile(procFile)
	}
	if !cfg.WritableSnapshot {
		addRODir(cfg.SnapshotDir)
	}

	if safeHome {
		homeDirs, homeFiles := homeSafeEntriesWithMasked(cfg.HomeDir, maskedPaths)
		for _, d := range homeDirs {
			roDirSet[d] = true
		}
		for _, f := range homeFiles {
			roFileSet[f] = true
		}
	}

	roDirs := slices.Sorted(maps.Keys(roDirSet))
	roFiles := slices.Sorted(maps.Keys(roFileSet))

	var rules []landlock.Rule
	if len(roDirs) > 0 {
		rules = append(rules, landlock.RODirs(roDirs...))
	}
	if len(roFiles) > 0 {
		rules = append(rules, landlock.ROFiles(roFiles...))
	}

	rwCandidates := []string{cfg.TempDir, cfg.CacheDir}
	if cfg.WritableSnapshot {
		rwCandidates = append(rwCandidates, cfg.SnapshotDir)
	}
	rwDirSet := make(map[string]bool, len(rwCandidates))
	for _, d := range rwCandidates {
		if d == "" {
			continue
		}
		if resolved, err := filepath.EvalSymlinks(d); err == nil {
			rwDirSet[resolved] = true
		}
	}
	if len(rwDirSet) > 0 {
		rwRule := landlock.RWDirs(slices.Sorted(maps.Keys(rwDirSet))...)
		if abi >= 2 {
			// Allow renaming files across subdirectories within writable dirs
			// (e.g. TMPDIR <-> RAIL_CACHE) without granting refer on read-only paths.
			rwRule = rwRule.WithRefer()
		}
		rules = append(rules, rwRule)
	}

	var devFiles []string
	for _, df := range []string{"/dev/null", "/dev/zero", "/dev/full", "/dev/random", "/dev/urandom"} {
		if _, err := os.Stat(df); err == nil {
			devFiles = append(devFiles, df)
		}
	}
	if len(devFiles) > 0 {
		rules = append(rules, landlock.RWFiles(devFiles...))
	}

	return rules
}

// homeSafeEntries enumerates safe read-only entries under home, omitting all masked
// credential/XDG paths and any symlink targets they resolve into. Directories that
// contain masked descendants (e.g. ~/.local, ~/.config, or ~/dotfiles when ~/.config
// symlinks into ~/dotfiles/.config) are traversed recursively rather than granted broadly.
func homeSafeEntries(home string) (roDirs, roFiles []string) {
	return homeSafeEntriesWithMasked(home, sensitiveHostPaths(home))
}

func homeSafeEntriesWithMasked(home string, maskedPaths []string) (roDirs, roFiles []string) {
	if !isSafeHomeDir(home) {
		return nil, nil
	}
	resolvedHome := workspace.CanonicalPath(home)
	sep := string(filepath.Separator)

	isMasked := func(p string) bool {
		clean := filepath.Clean(p)
		for _, m := range maskedPaths {
			if clean == m || strings.HasPrefix(clean, m+sep) {
				return true
			}
		}
		return false
	}

	isAncestorOfMasked := func(p string) bool {
		prefix := filepath.Clean(p) + sep
		for _, m := range maskedPaths {
			if strings.HasPrefix(m, prefix) {
				return true
			}
		}
		return false
	}

	roDirSet := make(map[string]bool)
	roFileSet := make(map[string]bool)
	visited := make(map[string]bool)

	var scanDir func(dir string)
	scanDir = func(dir string) {
		entries, err := os.ReadDir(dir)
		if err != nil {
			return
		}
		for _, entry := range entries {
			full := filepath.Join(dir, entry.Name())
			resolved, err := filepath.EvalSymlinks(full)
			if err != nil {
				continue
			}
			if isMasked(full) || isMasked(resolved) {
				continue
			}
			fi, err := os.Stat(resolved)
			if err != nil {
				continue
			}
			if fi.IsDir() {
				if isAncestorOfMasked(full) || isAncestorOfMasked(resolved) {
					if !visited[resolved] {
						visited[resolved] = true
						scanDir(resolved)
					}
					continue
				}
				roDirSet[resolved] = true
			} else if fi.Mode().IsRegular() {
				roFileSet[resolved] = true
			}
		}
	}

	visited[resolvedHome] = true
	scanDir(resolvedHome)

	return slices.Sorted(maps.Keys(roDirSet)), slices.Sorted(maps.Keys(roFileSet))
}

type landlockRunner struct {
	selfExe string
	reaper  *reaper
}

// NewLandlockRunner constructs a Runner that enforces Landlock + seccomp-bpf via
// self-reexec of os.Executable().
func NewLandlockRunner() (Runner, error) {
	abi, err := ProbeLandlockABI()
	if err != nil {
		return nil, err
	}
	if _, err := landlockConfigForABI(abi); err != nil {
		return nil, err
	}
	// Verify seccomp filter compiles cleanly on this host.
	f, err := BuildSeccompFilter(abi < 10)
	if err != nil {
		return nil, err
	}
	f.Release()

	selfExe, err := os.Executable()
	if err != nil {
		return nil, fmt.Errorf("%w: locate executable: %w", ErrLandlockFailed, err)
	}
	return &landlockRunner{
		selfExe: selfExe,
		reaper:  newReaper(defaultKillGrace),
	}, nil
}

func (r *landlockRunner) Backend() Backend {
	return BackendLandlock
}

func (r *landlockRunner) Close() error {
	return r.reaper.Close()
}

func (r *landlockRunner) ExecIsolated(ctx context.Context, req ExecRequest) (ExecResult, error) {
	if len(req.Argv) == 0 || req.Argv[0] == "" {
		return ExecResult{}, fmt.Errorf("%w: empty argv", ErrInvalidRequest)
	}
	if req.CacheDir == "" {
		return ExecResult{}, fmt.Errorf("%w: empty cache dir", ErrInvalidRequest)
	}
	snapshotDir := req.SnapshotDir
	if snapshotDir == "" && req.SnapshotFD > 0 {
		resolved, err := os.Readlink(fmt.Sprintf("/proc/self/fd/%d", req.SnapshotFD))
		if err != nil {
			return ExecResult{}, fmt.Errorf("%w: resolve snapshot fd: %w", ErrInvalidRequest, err)
		}
		snapshotDir = resolved
	}
	if snapshotDir == "" {
		return ExecResult{}, fmt.Errorf("%w: missing snapshot directory", ErrInvalidRequest)
	}
	absSnapshot, err := filepath.Abs(snapshotDir)
	if err != nil {
		return ExecResult{}, fmt.Errorf("resolve snapshot dir %q: %w", snapshotDir, err)
	}
	absCache, err := filepath.Abs(req.CacheDir)
	if err != nil {
		return ExecResult{}, fmt.Errorf("resolve cache dir %q: %w", req.CacheDir, err)
	}
	if err := os.MkdirAll(absCache, 0o700); err != nil {
		return ExecResult{}, fmt.Errorf("create cache dir %q: %w", absCache, err)
	}

	envMap, err := validateSandboxEnv(req.Env, absCache)
	if err != nil {
		return ExecResult{}, err
	}

	tempDir, err := os.MkdirTemp("", "rail-ll-tmp-*")
	if err != nil {
		return ExecResult{}, fmt.Errorf("create landlock temp dir: %w", err)
	}
	defer func() { _ = os.RemoveAll(tempDir) }()

	execSnapshot := absSnapshot
	writableSnapshot := false
	if req.WritableOverlay {
		writableSnapshot = true
		if !req.DisposableSnapshot {
			wsDir, err := os.MkdirTemp("", "rail-ll-ws-*")
			if err != nil {
				return ExecResult{}, fmt.Errorf("create landlock writable snapshot dir: %w", err)
			}
			defer func() { _ = os.RemoveAll(wsDir) }()
			if err := copyDirTreeSafe(absSnapshot, wsDir); err != nil {
				return ExecResult{}, fmt.Errorf("copy landlock writable snapshot: %w", err)
			}
			execSnapshot = wsDir
		}
	}

	homeDir, _ := os.UserHomeDir()
	maskedPaths := sensitiveHostPaths(homeDir)
	argv, safePATH := resolveArgvAndPATH(req.Argv, DefaultSafePATH, absSnapshot, absCache, homeDir)
	envSlice := buildSandboxEnvSlice(homeDir, tempDir, absCache, safePATH, envMap)

	cfgBytes, err := json.Marshal(landlockChildConfig{
		ExpectedPPID:     os.Getpid(),
		Argv:             argv,
		SnapshotDir:      execSnapshot,
		WritableSnapshot: writableSnapshot,
		CacheDir:         absCache,
		TempDir:          tempDir,
		HomeDir:          homeDir,
		MaskedPaths:      maskedPaths,
		Env:              envSlice,
		PATH:             safePATH,
	})
	if err != nil {
		return ExecResult{}, fmt.Errorf("marshal landlock config: %w", err)
	}
	if len(cfgBytes) > 1<<20 {
		return ExecResult{}, fmt.Errorf("%w: landlock config exceeds 1 MiB limit", ErrInvalidRequest)
	}

	pr, pw, err := os.Pipe()
	if err != nil {
		return ExecResult{}, fmt.Errorf("create config pipe: %w", err)
	}
	var closePROnce sync.Once
	closePR := func() { closePROnce.Do(func() { _ = pr.Close() }) }

	writeDone := make(chan error, 1)
	go func() {
		_, wErr := pw.Write(cfgBytes)
		cErr := pw.Close()
		if wErr != nil {
			writeDone <- wErr
			return
		}
		writeDone <- cErr
	}()

	cmd := exec.Command(r.selfExe)
	cmd.Env = []string{
		landlockChildEnvKey + "=1",
		landlockCfgFDEnvKey + "=3",
	}
	cmd.ExtraFiles = []*os.File{pr}

	limits := req.Limits.withDefaults()
	maxOut := req.MaxOutputBytes
	if maxOut <= 0 {
		maxOut = DefaultMaxOutputBytes
	}

	outcome, runErr := r.reaper.run(ctx, cmd, limits.Timeout, maxOut, closePR)
	// Ensure pr is closed before waiting so the writer goroutine can never block
	// even if reaper.run returned early before spawning the child.
	closePR()
	writeErr := <-writeDone
	if runErr != nil {
		return outcomeToExecResult(outcome, BackendLandlock), runErr
	}
	if writeErr != nil && (outcome.exitCode == 0 || outcome.exitCode == 125) {
		return outcomeToExecResult(outcome, BackendLandlock), fmt.Errorf("write landlock config pipe (exit %d): %w", outcome.exitCode, writeErr)
	}
	return outcomeToExecResult(outcome, BackendLandlock), nil
}

func buildSandboxEnvSlice(homeDir, tmpDir, cacheDir, safePATH string, extra map[string]string) []string {
	pairs := buildStandardEnvPairs(homeDir, tmpDir, cacheDir, safePATH, extra)
	out := make([]string, len(pairs))
	for i, kv := range pairs {
		out[i] = kv[0] + "=" + kv[1]
	}
	return out
}

// copyDirTreeSafe clones src into dst so Landlock WritableOverlay executions can
// write build artifacts (Cargo.lock, target/, *.class, *.o, .pytest_cache) without
// touching the caller's snapshot or live worktree. Escaping/absolute symlinks and
// special files are skipped safely.
func copyDirTreeSafe(src, dst string) error {
	return filepath.WalkDir(src, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(src, p)
		if err != nil {
			return err
		}
		if rel == "." {
			return nil
		}
		target := filepath.Join(dst, rel)
		typ := d.Type()
		if typ.IsDir() {
			info, ierr := d.Info()
			perm := os.FileMode(0o755)
			if ierr == nil {
				perm = info.Mode().Perm() | 0o700
			}
			return os.MkdirAll(target, perm)
		}
		if typ&os.ModeSymlink != 0 {
			linkTarget, lerr := os.Readlink(p)
			if lerr != nil || !workspace.IsSafeRelativeSymlinkTarget(filepath.ToSlash(rel), linkTarget) {
				return nil
			}
			if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
				return err
			}
			return os.Symlink(linkTarget, target)
		}
		if !typ.IsRegular() {
			return nil
		}
		info, ierr := d.Info()
		if ierr != nil {
			return ierr
		}
		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
			return err
		}
		in, oerr := os.Open(p)
		if oerr != nil {
			return oerr
		}
		out, cerr := os.OpenFile(target, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, info.Mode().Perm())
		if cerr != nil {
			_ = in.Close()
			return cerr
		}
		_, copyErr := io.Copy(out, in)
		inErr := in.Close()
		outErr := out.Close()
		if copyErr != nil {
			return copyErr
		}
		if outErr != nil {
			return outErr
		}
		return inErr
	})
}
