package sandbox

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

var bwrapVersionRe = regexp.MustCompile(`(\d+)\.(\d+)\.(\d+)`)

var forbiddenEnvKeys = map[string]bool{
	"TMPDIR":         true,
	"HOME":           true,
	"PATH":           true,
	"BASH_ENV":       true,
	"ENV":            true,
	"GLIBC_TUNABLES": true,
	"GCONV_PATH":     true,
}

var forbiddenEnvPrefixes = []string{
	"LD_",
	"RAIL_",
	"_RAIL_",
	"BWRAP_",
	"XDG_",
}

// ParseBwrapVersion extracts major.minor.patch from `bwrap --version` output.
func ParseBwrapVersion(output string) (major, minor, patch int, ok bool) {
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

// IsAppArmorUsernsError detects Ubuntu 24.04/25.04 AppArmor unprivileged userns denial.
func IsAppArmorUsernsError(exitCode int, stderr string) bool {
	return exitCode != 0 && strings.Contains(stderr, "setting up uid map: Permission denied")
}

func versionAtLeast(maj, minV, pat, wantMaj, wantMin, wantPat int) bool {
	if maj != wantMaj {
		return maj > wantMaj
	}
	if minV != wantMin {
		return minV > wantMin
	}
	return pat >= wantPat
}

func validateSandboxEnv(env map[string]string, cacheDir string) (map[string]string, error) {
	if len(env) == 0 {
		return nil, nil
	}
	out := make(map[string]string, len(env))
	for k, v := range env {
		if k == "" || strings.ContainsAny(k, "=\x00") || strings.ContainsRune(v, '\x00') {
			return nil, fmt.Errorf("%w: malformed entry %q", ErrInvalidEnv, k)
		}
		upper := strings.ToUpper(k)
		if forbiddenEnvKeys[upper] {
			return nil, fmt.Errorf("%w: forbidden override %q", ErrInvalidEnv, k)
		}
		for _, prefix := range forbiddenEnvPrefixes {
			if strings.HasPrefix(upper, prefix) {
				return nil, fmt.Errorf("%w: forbidden override %q", ErrInvalidEnv, k)
			}
		}
		out[k] = expandRailCache(v, cacheDir)
	}
	return out, nil
}

func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

func isShellIdentChar(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '_'
}

// expandRailCache replaces strictly $RAIL_CACHE and ${RAIL_CACHE} with cacheDir,
// leaving $$ escapes and all other $VAR/${VAR} references byte-for-byte unchanged.
func expandRailCache(val, cacheDir string) string {
	if !strings.Contains(val, "RAIL_CACHE") {
		return val
	}
	const varName = "RAIL_CACHE"
	var b strings.Builder
	b.Grow(len(val))
	for i := 0; i < len(val); {
		if val[i] != '$' {
			b.WriteByte(val[i])
			i++
			continue
		}
		// Preserve literal "$$" sequences without expanding a following RAIL_CACHE.
		if i+1 < len(val) && val[i+1] == '$' {
			b.WriteString("$$")
			i += 2
			continue
		}
		rest := val[i+1:]
		if strings.HasPrefix(rest, "{"+varName+"}") {
			b.WriteString(cacheDir)
			i += 1 + len(varName) + 2
			continue
		}
		if strings.HasPrefix(rest, varName) && (len(rest) == len(varName) || !isShellIdentChar(rest[len(varName)])) {
			b.WriteString(cacheDir)
			i += 1 + len(varName)
			continue
		}
		b.WriteByte('$')
		i++
	}
	return b.String()
}

type bwrapRunner struct {
	bwrapPath      string
	systemdRunPath string
	useCgroup      bool
	reaper         *reaper
	overlayOnce    sync.Once
	overlayOK      bool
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

	// Determine whether to mount /workspace via ephemeral tmpfs overlayfs.
	snapPath := req.SnapshotDir
	if snapPath == "" && req.SnapshotFD > 0 {
		snapPath, _ = os.Readlink(fmt.Sprintf("/proc/self/fd/%d", req.SnapshotFD))
	}
	useOverlay := false
	if req.WritableOverlay && snapPath != "" && !strings.ContainsRune(snapPath, ':') {
		if fi, serr := os.Stat(snapPath); serr == nil && fi.IsDir() && r.supportsTmpOverlay() {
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
	seccompFilter, err := BuildSeccompFilter(false)
	if err != nil {
		return ExecResult{}, err
	}
	seccompFile, err := ExportSeccompMemFD(seccompFilter)
	seccompFilter.Release()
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
	argv, safePATH := resolveArgvAndPATH(req.Argv, DefaultSafePATH, snapPath, absCache, homeDir)
	bwrapArgs := buildBwrapArgs(homeDir, absCache, snapshotFDArg, overlaySrcPath, seccompFDArg, safePATH, envMap, argv)

	var cmd *exec.Cmd
	if r.useCgroup {
		args := []string{
			"--user", "--scope", "-q",
			"-p", fmt.Sprintf("CPUQuota=%d%%", limits.CPUQuotaPercent),
			"-p", fmt.Sprintf("MemoryHigh=%d", limits.MemoryHighBytes),
			"-p", fmt.Sprintf("MemoryMax=%d", limits.MemoryMaxBytes),
			"-p", "MemorySwapMax=0",
			"-p", fmt.Sprintf("TasksMax=%d", limits.TasksMax),
			"--",
			r.bwrapPath,
		}
		args = append(args, bwrapArgs...)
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

func (r *bwrapRunner) supportsTmpOverlay() bool {
	r.overlayOnce.Do(func() {
		dir, err := os.MkdirTemp("", "rail-ov-probe-*")
		if err != nil {
			return
		}
		defer func() { _ = os.RemoveAll(dir) }()
		pctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		args := []string{
			"--unshare-user", "--unshare-ipc", "--unshare-pid", "--unshare-net", "--unshare-uts", "--unshare-cgroup-try",
			"--disable-userns", "--cap-drop", "ALL",
			"--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp",
		}
		args = appendSysMountArgs(args)
		args = append(args,
			"--ro-bind", "/etc", "/etc",
			"--overlay-src", dir,
			"--tmp-overlay", "/workspace",
			"--chdir", "/workspace",
			"--", "/bin/sh", "-c", "touch .rail_ov_ok",
		)
		if err := exec.CommandContext(pctx, r.bwrapPath, args...).Run(); err != nil {
			return
		}
		if _, err := os.Lstat(filepath.Join(dir, ".rail_ov_ok")); os.IsNotExist(err) {
			r.overlayOK = true
		}
	})
	return r.overlayOK
}

func buildBwrapArgs(homeDir, cacheDir string, snapshotFD int, overlaySrcPath string, seccompFD int, safePATH string, env map[string]string, argv []string) []string {
	if safePATH == "" {
		safePATH = DefaultSafePATH
	}
	args := []string{
		"--unshare-user",
		"--unshare-ipc",
		"--unshare-pid",
		"--unshare-net",
		"--unshare-uts",
		"--unshare-cgroup-try",
		"--disable-userns",
		"--cap-drop", "ALL",
		"--proc", "/proc",
		"--dev", "/dev",
		"--tmpfs", "/tmp",
		"--clearenv",
		"--die-with-parent",
		"--new-session",
		"--as-pid-1",
		"--add-seccomp-fd", strconv.Itoa(seccompFD),
	}
	args = appendSysMountArgs(args)
	args = append(args, "--ro-bind", "/etc", "/etc")

	if homeDir != "" {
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
	args = append(args,
		"--chdir", "/workspace",
		"--setenv", "PATH", safePATH,
		"--setenv", "HOME", homeDir,
		"--setenv", "TMPDIR", "/tmp",
		"--setenv", "XDG_CACHE_HOME", cacheDir,
		"--setenv", "RAIL_CACHE", cacheDir,
	)

	for _, k := range sortedKeys(env) {
		args = append(args, "--setenv", k, env[k])
	}

	args = append(args, "--")
	args = append(args, argv...)
	return args
}

// trustedHomeToolchainMarkers identifies well-known user toolchain directories
// under $HOME (e.g., mise, asdf, cargo/rustup, nvm, pyenv, rbenv, java, go, uv).
// Directories are appended AFTER DefaultSafePATH so system binaries always win.
var trustedHomeToolchainMarkers = []string{
	".local/share/mise",
	".local/bin",
	".asdf",
	".cargo/bin",
	".rustup",
	".nvm",
	".volta",
	".fnm",
	".bun/bin",
	".deno/bin",
	".pyenv",
	".rbenv",
	".sdkman",
	".jenv",
	".go/bin",
	"go/bin",
	".dotnet",
	".ghcup/bin",
	".opam",
	".nix-profile/bin",
	".juliaup/bin",
	".zig",
}

// resolveArgvAndPATH keeps basePATH first as the security boundary while appending
// trusted host toolchain directories under $HOME (so wrappers like `make`, `npm`,
// `cargo`, and `gradle` find mise/asdf/rustup/nvm/java/go tools) and allowing bare
// argv[0] executables outside snapshotDir, cacheDir, os.TempDir(), and /tmp.
func resolveArgvAndPATH(argv []string, basePATH, snapshotDir, cacheDir, homeDir string) ([]string, string) {
	blocked := []string{snapshotDir, cacheDir, os.TempDir(), "/tmp"}
	safePATH := buildSafePATH(basePATH, os.Getenv("PATH"), homeDir, blocked)
	return resolveArgvAndPATHWithBlocked(argv, safePATH, blocked)
}

func buildSafePATH(basePATH, hostPATH, homeDir string, blockedDirs []string) string {
	if basePATH == "" {
		basePATH = DefaultSafePATH
	}
	parts := filepath.SplitList(basePATH)
	seen := make(map[string]bool, len(parts))
	for _, p := range parts {
		if p != "" {
			seen[p] = true
		}
	}
	if homeDir == "" || hostPATH == "" {
		return basePATH
	}
	resolvedHome := canonicalPath(homeDir)
	sensitive := sensitiveHostPaths(homeDir)
	blocked := append(slices.Clone(blockedDirs), sensitive...)

	for _, dir := range filepath.SplitList(hostPATH) {
		if dir == "" || !filepath.IsAbs(dir) || strings.ContainsAny(dir, ":\x00") || seen[dir] {
			continue
		}
		if !isTrustedHomeToolchainDir(resolvedHome, dir) {
			continue
		}
		if isDirBlocked(dir, blocked) {
			continue
		}
		fi, err := os.Stat(dir)
		if err != nil || !fi.IsDir() || fi.Mode().Perm()&0o002 != 0 {
			continue
		}
		seen[dir] = true
		parts = append(parts, dir)
	}
	return strings.Join(parts, ":")
}

func isTrustedHomeToolchainDir(resolvedHome, dir string) bool {
	if resolvedHome == "" || dir == "" {
		return false
	}
	canon := canonicalPath(dir)
	rel, err := filepath.Rel(resolvedHome, canon)
	if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return false
	}
	relSlash := filepath.ToSlash(rel)
	for _, marker := range trustedHomeToolchainMarkers {
		if relSlash == marker || strings.HasPrefix(relSlash, marker+"/") {
			return true
		}
	}
	return false
}

func isDirBlocked(dir string, blockedDirs []string) bool {
	canon := canonicalPath(dir)
	for _, b := range blockedDirs {
		if b == "" {
			continue
		}
		if isPathWithin(b, dir) || isPathWithin(b, canon) {
			return true
		}
	}
	return false
}

func resolveArgvAndPATHWithBlocked(argv []string, basePATH string, blockedDirs []string) ([]string, string) {
	if basePATH == "" {
		basePATH = DefaultSafePATH
	}
	if len(argv) == 0 || argv[0] == "" || strings.ContainsRune(argv[0], '/') {
		return argv, basePATH
	}
	if _, err := lookPathInPATH(argv[0], basePATH); err == nil {
		return argv, basePATH
	}
	found, err := exec.LookPath(argv[0])
	if err != nil {
		return argv, basePATH
	}
	abs, err := filepath.Abs(found)
	if err != nil || !filepath.IsAbs(abs) {
		return argv, basePATH
	}
	if isDirBlocked(abs, blockedDirs) {
		return argv, basePATH
	}
	fi, err := os.Stat(abs)
	if err != nil || fi.IsDir() || fi.Mode().Perm()&0o111 == 0 {
		return argv, basePATH
	}
	outArgv := slices.Clone(argv)
	outArgv[0] = abs
	extraDir := filepath.Dir(abs)
	if strings.ContainsAny(extraDir, ":\x00") || slices.Contains(filepath.SplitList(basePATH), extraDir) {
		return outArgv, basePATH
	}
	return outArgv, basePATH + ":" + extraDir
}

func isPathWithin(dir, target string) bool {
	if dir == "" || target == "" {
		return false
	}
	canonDir := canonicalPath(dir)
	canonTarget := canonicalPath(target)
	rel, err := filepath.Rel(canonDir, canonTarget)
	if err != nil {
		return false
	}
	return rel == "." || (rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)))
}

func appendSysMountArgs(args []string) []string {
	args = append(args, "--ro-bind", "/usr", "/usr")
	// Preserve symlink topology on merged-/usr distros (e.g. Arch/Omarchy, Debian)
	// while still supporting split-/usr layouts cleanly.
	for _, sysPath := range []string{"/bin", "/lib", "/lib64"} {
		fi, err := os.Lstat(sysPath)
		if err != nil {
			continue
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			if target, err := os.Readlink(sysPath); err == nil {
				args = append(args, "--symlink", target, sysPath)
				continue
			}
		}
		if fi.IsDir() {
			args = append(args, "--ro-bind", sysPath, sysPath)
		}
	}
	return args
}

func canonicalPath(p string) string {
	abs, err := filepath.Abs(p)
	if err != nil {
		return filepath.Clean(p)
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

// sensitiveHostPaths returns both raw and symlink-resolved paths for XDG state/config/data
// Rail/keyring directories and known credential directories/files.
func sensitiveHostPaths(homeDir string) []string {
	seen := make(map[string]bool)
	var out []string
	add := func(p string) {
		if p == "" {
			return
		}
		raw := filepath.Clean(p)
		if abs, err := filepath.Abs(raw); err == nil {
			raw = filepath.Clean(abs)
		}
		if !seen[raw] {
			seen[raw] = true
			out = append(out, raw)
		}
		resolved := canonicalPath(raw)
		if !seen[resolved] {
			seen[resolved] = true
			out = append(out, resolved)
		}
	}

	if xdgState := os.Getenv("XDG_STATE_HOME"); xdgState != "" {
		add(filepath.Join(xdgState, "rail"))
	}
	if xdgConfig := os.Getenv("XDG_CONFIG_HOME"); xdgConfig != "" {
		for _, c := range maskedConfigDirs {
			add(filepath.Join(xdgConfig, c))
		}
	}
	if xdgData := os.Getenv("XDG_DATA_HOME"); xdgData != "" {
		add(filepath.Join(xdgData, "keyrings"))
	}

	if homeDir == "" {
		return out
	}
	absHome, err := filepath.Abs(homeDir)
	if err != nil {
		return out
	}

	add(filepath.Join(absHome, ".local", "state", "rail"))
	add(filepath.Join(absHome, ".local", "share", "keyrings"))
	for _, d := range maskedHomeDirs {
		add(filepath.Join(absHome, d))
	}
	for _, c := range maskedConfigDirs {
		add(filepath.Join(absHome, ".config", c))
	}
	for _, f := range maskedHomeFiles {
		add(filepath.Join(absHome, f))
	}
	return out
}

func credentialMaskArgs(homeDir string) []string {
	absHome, err := filepath.Abs(homeDir)
	if err != nil {
		return nil
	}
	resolvedHome := canonicalPath(absHome)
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
