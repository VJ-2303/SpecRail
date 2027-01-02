package sandbox

import (
	"fmt"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"

	"golang.org/x/sys/unix"

	"rail/internal/plan"
	"rail/internal/workspace"
)

// Credential directories and dotfiles masked from both bwrap and Landlock sandboxes.
var maskedHomeDirs = []string{
	".ssh",
	".aws",
	".gnupg",
	".kube",
	".docker",
	".azure",
}

var maskedHomeFiles = []string{
	".netrc",
	".npmrc",
	".pypirc",
	".git-credentials",
	".pgpass",
	".my.cnf",
	".vault-token",
	".boto",
}

var maskedConfigDirs = []string{
	"rail",
	"gcloud",
	"gh",
	"op",
	"1Password",
	"configstore",
	"helm",
	"rclone",
	"hub",
	"sops",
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
		if strings.ContainsRune(v, '\x00') {
			return nil, fmt.Errorf("%w: malformed entry %q", ErrInvalidEnv, k)
		}
		if err := plan.ValidateEnvKeyWithForbidden(k); err != nil {
			return nil, fmt.Errorf("%w: %v", ErrInvalidEnv, err)
		}
		out[k] = plan.ExpandRailCache(v, cacheDir)
	}
	return out, nil
}

func bwrapNamespaceFlags() []string {
	return []string{
		"--unshare-user",
		"--unshare-ipc",
		"--unshare-pid",
		"--unshare-net",
		"--unshare-uts",
		"--unshare-cgroup-try",
		"--disable-userns",
		"--cap-drop", "ALL",
	}
}

// extraROSystemDirs returns optional host toolchain roots (/nix/store, /opt)
// that should be exposed read-only when present. /opt is skipped if world-writable.
func extraROSystemDirs() []string {
	return extraROSystemDirsFrom("/nix/store", "/opt")
}

func extraROSystemDirsFrom(nixStore, opt string) []string {
	var dirs []string
	if fi, err := os.Stat(nixStore); err == nil && fi.IsDir() {
		dirs = append(dirs, nixStore)
	}
	if fi, err := os.Stat(opt); err == nil && fi.IsDir() && fi.Mode().Perm()&0o002 == 0 {
		dirs = append(dirs, opt)
	}
	return dirs
}

// execToolchainRODir returns a narrow read-only toolchain root for the resolved
// argv[0] executable when it lives outside already-mounted system roots (for
// example, /opt/hostedtoolcache/go/<ver>/x64 when /opt is world-writable or
// skipped, or a symlinked toolchain outside /usr). It never exposes /, top-level
// directories, world-writable directories, $HOME, sensitive XDG/credential paths,
// or mutable sandbox directories.
var splitSysMountDirs = []string{"/bin", "/sbin", "/lib", "/lib64", "/lib32", "/libx32"}

func baseROSystemDirs() []string {
	dirs := make([]string, 0, len(splitSysMountDirs)+2)
	dirs = append(dirs, "/usr", "/etc")
	dirs = append(dirs, splitSysMountDirs...)
	return append(dirs, extraROSystemDirs()...)
}

func execToolchainRODir(argv0, safePATH, homeDir string, blockedDirs, maskedPaths []string) string {
	baseRO := baseROSystemDirs()
	blocked := append(slices.Clone(blockedDirs), os.TempDir(), "/tmp", "/dev/shm")
	return execToolchainRODirWithBase(argv0, safePATH, homeDir, blocked, baseRO, maskedPaths)
}

func execToolchainRODirWithBase(argv0, safePATH, homeDir string, blockedDirs, baseRODirs, maskedPaths []string) string {
	if argv0 == "" {
		return ""
	}
	binPath, err := lookPathInPATH(argv0, safePATH)
	if err != nil {
		return ""
	}
	resolved, err := filepath.EvalSymlinks(binPath)
	if err != nil || !filepath.IsAbs(resolved) {
		return ""
	}
	fi, err := os.Stat(resolved)
	if err != nil || !fi.Mode().IsRegular() || unix.Access(resolved, unix.X_OK) != nil {
		return ""
	}

	binDir := filepath.Clean(filepath.Dir(resolved))
	var candidates []string
	if filepath.Base(binDir) == "bin" {
		parent := filepath.Clean(filepath.Dir(binDir))
		if parent != "/" && filepath.Dir(parent) != "/" {
			candidates = append(candidates, parent)
		}
	}
	if binDir != "/" && filepath.Dir(binDir) != "/" {
		candidates = append(candidates, binDir)
	}

	if maskedPaths == nil {
		maskedPaths = sensitiveHostPaths(homeDir)
	}
	disallowed := make([]string, 0, len(blockedDirs)+len(maskedPaths)+6)
	for _, b := range blockedDirs {
		if b != "" {
			disallowed = append(disallowed, b)
		}
	}
	if homeDir != "" && workspace.CanonicalPath(homeDir) != "/" {
		disallowed = append(disallowed, homeDir)
	}
	disallowed = append(disallowed, maskedPaths...)
	disallowed = append(disallowed, "/etc", "/proc", "/sys", "/dev", "/run")

	for _, cand := range candidates {
		// Already covered by an existing read-only system mount or Landlock rule.
		covered := false
		for _, base := range baseRODirs {
			if base != "" && isPathWithin(base, cand) {
				covered = true
				break
			}
		}
		if covered {
			return ""
		}

		// Refuse any overlap (either direction) with home, credentials, or mutable dirs.
		bad := false
		for _, d := range disallowed {
			if d != "" && (isPathWithin(d, cand) || isPathWithin(cand, d)) {
				bad = true
				break
			}
		}
		if bad {
			continue
		}

		cfi, err := os.Stat(cand)
		if err != nil || !cfi.IsDir() || cfi.Mode().Perm()&0o002 != 0 {
			continue
		}
		return cand
	}
	return ""
}

func appendSysMountArgs(args []string) []string {
	args = append(args, "--ro-bind", "/usr", "/usr")
	// Preserve symlink topology on merged-/usr distros (e.g. Arch/Omarchy, Debian)
	// while still supporting split-/usr layouts cleanly.
	for _, sysPath := range splitSysMountDirs {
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
	for _, extraDir := range extraROSystemDirs() {
		args = append(args, "--ro-bind", extraDir, extraDir)
	}
	return args
}

func systemdScopeArgs(props []string, cmdArgv ...string) []string {
	args := []string{"--user", "--scope", "-q"}
	for _, p := range props {
		args = append(args, "-p", p)
	}
	args = append(args, "--")
	args = append(args, cmdArgv...)
	return args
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
	resolvedHome := workspace.CanonicalPath(homeDir)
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
	canon := workspace.CanonicalPath(dir)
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
	for _, b := range blockedDirs {
		if b != "" && isPathWithin(b, dir) {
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
	canonDir := workspace.CanonicalPath(dir)
	canonTarget := workspace.CanonicalPath(target)
	rel, err := filepath.Rel(canonDir, canonTarget)
	if err != nil {
		return false
	}
	return rel == "." || (rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)))
}

func isSafeHomeDir(homeDir string) bool {
	return homeDir != "" && workspace.CanonicalPath(homeDir) != "/"
}

func lookPathInPATH(name, pathEnv string) (string, error) {
	if strings.ContainsRune(name, '/') {
		fi, err := os.Stat(name)
		if err != nil {
			return "", err
		}
		if fi.IsDir() || unix.Access(name, unix.X_OK) != nil {
			return "", fmt.Errorf("%q is not executable", name)
		}
		return filepath.Abs(name)
	}
	for _, dir := range filepath.SplitList(pathEnv) {
		if dir == "" {
			continue
		}
		candidate := filepath.Join(dir, name)
		fi, err := os.Stat(candidate)
		if err == nil && !fi.IsDir() && unix.Access(candidate, unix.X_OK) == nil {
			return candidate, nil
		}
	}
	return "", fmt.Errorf("%q not found in PATH", name)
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
		resolved := workspace.CanonicalPath(raw)
		if !seen[resolved] {
			seen[resolved] = true
			out = append(out, resolved)
		}
	}

	// Per the XDG Base Directory spec, relative paths in XDG_* are invalid and ignored.
	if xdgState := os.Getenv("XDG_STATE_HOME"); xdgState != "" && filepath.IsAbs(xdgState) {
		add(filepath.Join(xdgState, "rail"))
	}
	if xdgConfig := os.Getenv("XDG_CONFIG_HOME"); xdgConfig != "" && filepath.IsAbs(xdgConfig) {
		for _, c := range maskedConfigDirs {
			add(filepath.Join(xdgConfig, c))
		}
	}
	if xdgData := os.Getenv("XDG_DATA_HOME"); xdgData != "" && filepath.IsAbs(xdgData) {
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

func newSeccompMemFD() (*os.File, error) {
	filter, err := BuildSeccompFilter(false)
	if err != nil {
		return nil, err
	}
	f, err := ExportSeccompMemFD(filter)
	filter.Release()
	return f, err
}

func buildStandardEnvPairs(homeDir, tmpDir, cacheDir, safePATH string, extra map[string]string) [][2]string {
	pairs := [][2]string{
		{"PATH", safePATH},
		{"HOME", homeDir},
		{"TMPDIR", tmpDir},
		{"XDG_CACHE_HOME", cacheDir},
		{"RAIL_CACHE", cacheDir},
	}
	if len(extra) == 0 {
		return pairs
	}
	for _, k := range slices.Sorted(maps.Keys(extra)) {
		pairs = append(pairs, [2]string{k, extra[k]})
	}
	return pairs
}
