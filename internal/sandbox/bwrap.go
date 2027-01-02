package sandbox

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/unix"

	"rail/internal/workspace"
)

var bwrapVersionRe = regexp.MustCompile(`(\d+)\.(\d+)\.(\d+)`)

func parseBwrapVersion(output string) (major, minor, patch int, ok bool) {
	m := bwrapVersionRe.FindStringSubmatch(output)
	if len(m) != 4 {
		return 0, 0, 0, false
	}
	maj, err1 := strconv.Atoi(m[1])
	minV, err2 := strconv.Atoi(m[2])
	pat, err3 := strconv.Atoi(m[3])
	if err1 != nil || err2 != nil || err3 != nil {
		return 0, 0, 0, false
	}
	return maj, minV, pat, true
}

func isAppArmorUsernsError(exitCode int, stderr string) bool {
	return exitCode != 0 && strings.Contains(stderr, "setting up uid map: Permission denied")
}

type bwrapRunner struct {
	bwrapPath      string
	systemdRunPath string
	useCgroup      bool
	reaper         *reaper
	overlayMu      sync.Mutex
	overlayByDev   map[uint64]bool
}

// NewBwrapRunner constructs a bubblewrap + seccomp-bpf Runner, optionally wrapped in
// `systemd-run --user --scope` for rootless cgroup v2 limits when useCgroup is true.
func NewBwrapRunner(useCgroup bool) (Runner, error) {
	bwrapPath, err := exec.LookPath("bwrap")
	if err != nil {
		return nil, fmt.Errorf("%w: bwrap not found: %w", ErrBwrapFailed, err)
	}
	var systemdRunPath string
	if useCgroup {
		p, err := exec.LookPath("systemd-run")
		if err != nil {
			return nil, fmt.Errorf("%w: systemd-run not found: %w", ErrBwrapFailed, err)
		}
		systemdRunPath = p
	}
	return &bwrapRunner{
		bwrapPath:      bwrapPath,
		systemdRunPath: systemdRunPath,
		useCgroup:      useCgroup,
		reaper:         newReaper(defaultKillGrace),
	}, nil
}

func (r *bwrapRunner) Backend() Backend {
	return BackendBwrap
}

func (r *bwrapRunner) Close() error {
	return r.reaper.Close()
}

func (r *bwrapRunner) ExecIsolated(ctx context.Context, req ExecRequest) (ExecResult, error) {
	if len(req.Argv) == 0 || req.Argv[0] == "" {
		return ExecResult{}, fmt.Errorf("%w: empty argv", ErrInvalidRequest)
	}
	if req.CacheDir == "" {
		return ExecResult{}, fmt.Errorf("%w: empty cache dir", ErrInvalidRequest)
	}
	if req.SnapshotFD <= 0 && req.SnapshotDir == "" {
		return ExecResult{}, fmt.Errorf("%w: missing snapshot dir or fd", ErrInvalidRequest)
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

	snapPath := req.SnapshotDir
	if snapPath == "" && req.SnapshotFD > 0 {
		resolved, rerr := os.Readlink(fmt.Sprintf("/proc/self/fd/%d", req.SnapshotFD))
		if rerr != nil {
			return ExecResult{}, fmt.Errorf("%w: resolve snapshot fd: %w", ErrInvalidRequest, rerr)
		}
		snapPath = resolved
	} else if snapPath != "" {
		absSnap, aerr := filepath.Abs(snapPath)
		if aerr != nil {
			return ExecResult{}, fmt.Errorf("resolve snapshot dir %q: %w", snapPath, aerr)
		}
		snapPath = absSnap
	}
	useOverlay := false
	if req.WritableOverlay && snapPath != "" && !strings.ContainsRune(snapPath, ':') {
		if fi, serr := os.Stat(snapPath); serr == nil && fi.IsDir() && r.supportsTmpOverlay(snapPath) {
			useOverlay = true
		}
	}

	var (
		snapFile       *os.File
		closeSnap      = func() {}
		extraFiles     []*os.File
		snapshotFDArg  = -1
		seccompFDArg   = 3
		overlaySrcPath string
	)

	// bwrap isolates networking via --unshare-net (keeping loopback functional for local tests),
	// so do not block AF_INET/AF_INET6 inside the seccomp filter here.
	seccompFile, err := newSeccompMemFD()
	if err != nil {
		return ExecResult{}, err
	}
	var closeSeccompOnce sync.Once
	closeSeccomp := func() { closeSeccompOnce.Do(func() { _ = seccompFile.Close() }) }
	defer closeSeccomp()

	if useOverlay {
		overlaySrcPath = snapPath
		extraFiles = []*os.File{seccompFile}
	} else {
		// Acquire an owned duplicate of SnapshotFD so we never close a caller-owned fd.
		var snapFD int
		if req.SnapshotFD > 0 {
			dupFD, err := unix.FcntlInt(uintptr(req.SnapshotFD), unix.F_DUPFD_CLOEXEC, 0)
			if err != nil {
				return ExecResult{}, fmt.Errorf("%w: dup snapshot fd: %w", ErrInvalidRequest, err)
			}
			snapFD = dupFD
		} else {
			absSnap, err := filepath.Abs(req.SnapshotDir)
			if err != nil {
				return ExecResult{}, fmt.Errorf("resolve snapshot dir %q: %w", req.SnapshotDir, err)
			}
			fd, err := unix.Open(absSnap, unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
			if err != nil {
				return ExecResult{}, fmt.Errorf("%w: open snapshot dir %q: %w", ErrInvalidRequest, absSnap, err)
			}
			snapFD = fd
		}
		snapFile = os.NewFile(uintptr(snapFD), "rail-snapshot")
		var closeSnapOnce sync.Once
		closeSnap = func() { closeSnapOnce.Do(func() { _ = snapFile.Close() }) }
		defer closeSnap()
		snapshotFDArg = 3
		seccompFDArg = 4
		extraFiles = []*os.File{snapFile, seccompFile}
	}

	limits := req.Limits.withDefaults()
	homeDir, _ := os.UserHomeDir()
	maskedPaths := sensitiveHostPaths(homeDir)
	argv, safePATH := resolveArgvAndPATH(req.Argv, DefaultSafePATH, snapPath, absCache, homeDir)
	extraToolchainDir := execToolchainRODir(argv[0], safePATH, homeDir, []string{snapPath, absCache}, maskedPaths)
	bwrapArgs := buildBwrapArgs(homeDir, absCache, snapshotFDArg, overlaySrcPath, seccompFDArg, safePATH, extraToolchainDir, envMap, argv)

	var cmd *exec.Cmd
	if r.useCgroup {
		props := []string{
			fmt.Sprintf("CPUQuota=%d%%", limits.CPUQuotaPercent),
			fmt.Sprintf("MemoryHigh=%d", limits.MemoryHighBytes),
			fmt.Sprintf("MemoryMax=%d", limits.MemoryMaxBytes),
			"MemorySwapMax=0",
			fmt.Sprintf("TasksMax=%d", limits.TasksMax),
		}
		args := systemdScopeArgs(props, append([]string{r.bwrapPath}, bwrapArgs...)...)
		cmd = exec.Command(r.systemdRunPath, args...)
	} else {
		cmd = exec.Command(r.bwrapPath, bwrapArgs...)
	}
	cmd.ExtraFiles = extraFiles

	maxOut := req.MaxOutputBytes
	if maxOut <= 0 {
		maxOut = DefaultMaxOutputBytes
	}

	outcome, runErr := r.reaper.run(ctx, cmd, limits.Timeout, maxOut, func() {
		closeSnap()
		closeSeccomp()
	})
	return outcomeToExecResult(outcome, BackendBwrap), runErr
}

func (r *bwrapRunner) supportsTmpOverlay(snapPath string) bool {
	probeParent := filepath.Dir(snapPath)
	var st unix.Stat_t
	if err := unix.Stat(probeParent, &st); err != nil {
		probeParent = ""
	}
	dev := st.Dev

	r.overlayMu.Lock()
	if r.overlayByDev != nil {
		if ok, cached := r.overlayByDev[dev]; cached {
			r.overlayMu.Unlock()
			return ok
		}
	}
	r.overlayMu.Unlock()

	ok := false
	dir, err := os.MkdirTemp(probeParent, "rail-ov-probe-*")
	if err == nil {
		defer func() { _ = os.RemoveAll(dir) }()
		pctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		args := append(bwrapNamespaceFlags(),
			"--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp",
		)
		args = appendSysMountArgs(args)
		args = append(args,
			"--ro-bind", "/etc", "/etc",
			"--overlay-src", dir,
			"--tmp-overlay", "/workspace",
			"--chdir", "/workspace",
			"--", "/bin/sh", "-c", "touch .rail_ov_ok",
		)
		if err := exec.CommandContext(pctx, r.bwrapPath, args...).Run(); err == nil {
			if _, err := os.Lstat(filepath.Join(dir, ".rail_ov_ok")); os.IsNotExist(err) {
				ok = true
			}
		}
	}

	r.overlayMu.Lock()
	if r.overlayByDev == nil {
		r.overlayByDev = make(map[uint64]bool)
	}
	r.overlayByDev[dev] = ok
	r.overlayMu.Unlock()
	return ok
}

func buildBwrapArgs(homeDir, cacheDir string, snapshotFD int, overlaySrcPath string, seccompFD int, safePATH string, extraToolchainDir string, env map[string]string, argv []string) []string {
	args := append(bwrapNamespaceFlags(),
		"--proc", "/proc",
		"--dev", "/dev",
		"--tmpfs", "/tmp",
		"--clearenv",
		"--die-with-parent",
		"--new-session",
		"--as-pid-1",
		"--add-seccomp-fd", strconv.Itoa(seccompFD),
	)
	args = appendSysMountArgs(args)
	if extraToolchainDir != "" {
		args = append(args, "--ro-bind", extraToolchainDir, extraToolchainDir)
	}
	args = append(args, "--ro-bind", "/etc", "/etc")

	if isSafeHomeDir(homeDir) {
		if fi, err := os.Stat(homeDir); err == nil && fi.IsDir() {
			args = append(args, "--ro-bind", homeDir, homeDir)
			args = append(args, credentialMaskArgs(homeDir)...)
		}
	}

	args = append(args, "--bind", cacheDir, cacheDir)
	if overlaySrcPath != "" {
		args = append(args,
			"--overlay-src", overlaySrcPath,
			"--tmp-overlay", "/workspace",
		)
	} else {
		args = append(args, "--ro-bind-fd", strconv.Itoa(snapshotFD), "/workspace")
	}
	args = append(args, "--chdir", "/workspace")
	for _, kv := range buildStandardEnvPairs(homeDir, "/tmp", cacheDir, safePATH, env) {
		args = append(args, "--setenv", kv[0], kv[1])
	}

	args = append(args, "--")
	args = append(args, argv...)
	return args
}

func credentialMaskArgs(homeDir string) []string {
	absHome, err := filepath.Abs(homeDir)
	if err != nil {
		return nil
	}
	resolvedHome := workspace.CanonicalPath(absHome)
	homePrefix := resolvedHome + string(filepath.Separator)

	seen := make(map[string]bool)
	var args []string

	for _, p := range sensitiveHostPaths(absHome) {
		if _, err := os.Lstat(p); err != nil {
			continue
		}
		resolved, err := filepath.EvalSymlinks(p)
		if err != nil {
			continue
		}
		if !strings.HasPrefix(resolved, homePrefix) {
			continue
		}
		// Map symlink-resolved targets back onto absHome so masks land inside
		// the `--ro-bind homeDir homeDir` mount even when homeDir itself is a symlink.
		rel, err := filepath.Rel(resolvedHome, resolved)
		if err != nil {
			continue
		}
		mountTarget := filepath.Join(absHome, rel)
		if seen[mountTarget] {
			continue
		}
		fi, err := os.Stat(resolved)
		if err != nil {
			continue
		}
		seen[mountTarget] = true
		if fi.IsDir() {
			args = append(args, "--tmpfs", mountTarget)
		} else if fi.Mode().IsRegular() {
			args = append(args, "--ro-bind", "/dev/null", mountTarget)
		}
	}
	return args
}
