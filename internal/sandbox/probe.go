package sandbox

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"math"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"

	"rail/internal/workspace"
)

const minWarnAvailableBytes int64 = 1 << 30

var kernelVersionRe = regexp.MustCompile(`^(\d+)\.(\d+)`)

// ProbeEnv runs readiness probes 1-7 from the specification (plus optional inferenceProbe
// as probe 8) and selects the best available isolation backend.
func ProbeEnv(ctx context.Context, cacheDir string, cacheMaxBytes int64, inferenceProbe func(context.Context) ProbeCheck) ProbeReport {
	var report ProbeReport
	report.SelectedBackend = BackendNone

	// 1. kernel_version
	kCheck := probeKernelVersion()
	report.Checks = append(report.Checks, kCheck)

	// 2. bwrap_version_flags
	bwrapVerCheck, bwrapVerStr, bwrapPath, bwrapVerOK := probeBwrapVersionFlags(ctx)
	report.BwrapVersion = bwrapVerStr
	report.Checks = append(report.Checks, bwrapVerCheck)

	// 3. bwrap_live_probe
	bwrapLiveCheck, bwrapLiveOK, appArmorBlocked := probeBwrapLive(ctx, bwrapPath, bwrapVerOK)
	report.Checks = append(report.Checks, bwrapLiveCheck)

	// 4. landlock_abi_seccomp
	llCheck, abi, llOK := probeLandlockAndSeccomp(bwrapLiveOK, appArmorBlocked)
	report.LandlockABI = abi
	report.Checks = append(report.Checks, llCheck)

	// 5. openat2_probe
	openat2Check, openat2OK := probeOpenat2(cacheDir)
	report.HasOpenat2 = openat2OK
	report.Checks = append(report.Checks, openat2Check)

	// 6. cgroup_v2_delegation
	cgCheck, cgOK := probeCgroupV2(ctx)
	report.HasCgroupV2 = cgOK
	report.Checks = append(report.Checks, cgCheck)

	// 7. cache_headroom
	report.Checks = append(report.Checks, CheckCacheHeadroom(cacheDir, cacheMaxBytes))

	// 8. optional inference_probe
	if inferenceProbe != nil {
		report.Checks = append(report.Checks, inferenceProbe(ctx))
	}

	switch {
	case bwrapVerOK && bwrapLiveOK:
		report.SelectedBackend = BackendBwrap
	case llOK:
		report.SelectedBackend = BackendLandlock
	default:
		report.SelectedBackend = BackendNone
	}

	ok := report.SelectedBackend != BackendNone
	for _, c := range report.Checks {
		if c.Status == StatusFail {
			ok = false
			break
		}
	}
	report.OK = ok
	return report
}

// NewRunner creates a Runner matching report.SelectedBackend. Fails closed with
// ErrSandboxUnavailable if no isolation backend passed probing.
func NewRunner(report ProbeReport) (Runner, error) {
	switch report.SelectedBackend {
	case BackendBwrap:
		return NewBwrapRunner(report.HasCgroupV2)
	case BackendLandlock:
		return NewLandlockRunner()
	default:
		return nil, ErrSandboxUnavailable
	}
}

func probeKernelVersion() ProbeCheck {
	var uts unix.Utsname
	if err := unix.Uname(&uts); err != nil {
		return ProbeCheck{
			Name:    "kernel_version",
			Status:  StatusFail,
			Message: "uname syscall failed",
			Detail:  err.Error(),
		}
	}
	rel := unix.ByteSliceToString(uts.Release[:])
	maj, minV, ok := parseKernelMajorMinor(rel)
	if !ok {
		return ProbeCheck{
			Name:    "kernel_version",
			Status:  StatusFail,
			Message: fmt.Sprintf("unrecognized kernel version %q", rel),
		}
	}
	switch {
	case versionAtLeast(maj, minV, 0, 5, 12, 0):
		return ProbeCheck{
			Name:    "kernel_version",
			Status:  StatusPass,
			Message: fmt.Sprintf("Linux %s (>= 5.12)", rel),
		}
	case versionAtLeast(maj, minV, 0, 5, 6, 0):
		return ProbeCheck{
			Name:    "kernel_version",
			Status:  StatusWarn,
			Message: fmt.Sprintf("Linux %s (meets 5.6 floor; >= 5.12 recommended)", rel),
		}
	default:
		return ProbeCheck{
			Name:    "kernel_version",
			Status:  StatusFail,
			Message: fmt.Sprintf("Linux %s is below required 5.6 floor", rel),
		}
	}
}

func parseKernelMajorMinor(release string) (int, int, bool) {
	m := kernelVersionRe.FindStringSubmatch(release)
	if len(m) != 3 {
		return 0, 0, false
	}
	maj, err1 := strconv.Atoi(m[1])
	minV, err2 := strconv.Atoi(m[2])
	if err1 != nil || err2 != nil {
		return 0, 0, false
	}
	return maj, minV, true
}

func probeBwrapVersionFlags(ctx context.Context) (check ProbeCheck, ver string, bwrapPath string, ok bool) {
	var err error
	bwrapPath, err = exec.LookPath("bwrap")
	if err != nil {
		return ProbeCheck{
			Name:    "bwrap_version_flags",
			Status:  StatusWarn,
			Message: "bubblewrap not installed (Landlock fallback required)",
			Detail:  err.Error(),
		}, "", "", false
	}
	verOut, err := exec.CommandContext(ctx, bwrapPath, "--version").CombinedOutput()
	if err != nil {
		return ProbeCheck{
			Name:    "bwrap_version_flags",
			Status:  StatusWarn,
			Message: "failed to query bwrap --version",
			Detail:  strings.TrimSpace(string(verOut)),
		}, "", "", false
	}
	ver = strings.TrimSpace(string(verOut))
	maj, minV, pat, parsed := parseBwrapVersion(ver)
	if !parsed {
		return ProbeCheck{
			Name:    "bwrap_version_flags",
			Status:  StatusWarn,
			Message: fmt.Sprintf("could not parse bwrap version %q", ver),
		}, ver, bwrapPath, false
	}
	if !versionAtLeast(maj, minV, pat, 0, 12, 0) {
		return ProbeCheck{
			Name:    "bwrap_version_flags",
			Status:  StatusWarn,
			Message: fmt.Sprintf("bwrap %d.%d.%d below 0.12.0 floor (Landlock fallback required)", maj, minV, pat),
		}, ver, bwrapPath, false
	}

	helpOut, err := exec.CommandContext(ctx, bwrapPath, "--help").CombinedOutput()
	if err != nil {
		return ProbeCheck{
			Name:    "bwrap_version_flags",
			Status:  StatusWarn,
			Message: "failed to query bwrap --help flags",
			Detail:  strings.TrimSpace(string(helpOut)),
		}, ver, bwrapPath, false
	}
	help := string(helpOut)
	var missing []string
	for _, flag := range []string{"--ro-bind-fd", "--add-seccomp-fd", "--disable-userns"} {
		if !strings.Contains(help, flag) {
			missing = append(missing, flag)
		}
	}
	if len(missing) > 0 {
		return ProbeCheck{
			Name:    "bwrap_version_flags",
			Status:  StatusWarn,
			Message: fmt.Sprintf("bwrap %d.%d.%d missing required flags: %s", maj, minV, pat, strings.Join(missing, ", ")),
		}, ver, bwrapPath, false
	}

	if !versionAtLeast(maj, minV, pat, 0, 13, 1) {
		return ProbeCheck{
			Name:    "bwrap_version_flags",
			Status:  StatusWarn,
			Message: fmt.Sprintf("bwrap %d.%d.%d meets 0.12.0 floor (>= 0.13.1 recommended)", maj, minV, pat),
		}, ver, bwrapPath, true
	}
	return ProbeCheck{
		Name:    "bwrap_version_flags",
		Status:  StatusPass,
		Message: fmt.Sprintf("bwrap %d.%d.%d with required security flags", maj, minV, pat),
	}, ver, bwrapPath, true
}

func probeBwrapLive(ctx context.Context, bwrapPath string, versionOK bool) (check ProbeCheck, ok bool, appArmorBlocked bool) {
	if !versionOK {
		return ProbeCheck{
			Name:    "bwrap_live_probe",
			Status:  StatusWarn,
			Message: "skipped because bwrap version/flags check did not pass",
		}, false, false
	}
	probeCmd := []string{"/bin/true"}
	if _, err := os.Stat(probeCmd[0]); err != nil {
		if _, err := os.Stat("/usr/bin/true"); err == nil {
			probeCmd = []string{"/usr/bin/true"}
		} else {
			probeCmd = []string{"/bin/sh", "-c", ":"}
		}
	}

	probeDir, err := os.MkdirTemp("", "rail-bwrap-probe-*")
	if err != nil {
		return ProbeCheck{
			Name:    "bwrap_live_probe",
			Status:  StatusWarn,
			Message: "failed to create temp dir for bwrap live probe",
			Detail:  err.Error(),
		}, false, false
	}
	defer func() { _ = os.RemoveAll(probeDir) }()

	probeFD, err := unix.Open(probeDir, unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return ProbeCheck{
			Name:    "bwrap_live_probe",
			Status:  StatusWarn,
			Message: "failed to open temp dir FD for bwrap --ro-bind-fd probe",
			Detail:  err.Error(),
		}, false, false
	}
	probeFile := os.NewFile(uintptr(probeFD), "rail-bwrap-probe")
	defer func() { _ = probeFile.Close() }()

	seccompFile, err := newSeccompMemFD()
	if err != nil {
		return ProbeCheck{
			Name:    "bwrap_live_probe",
			Status:  StatusWarn,
			Message: "failed to prepare seccomp memfd for bwrap --add-seccomp-fd probe",
			Detail:  err.Error(),
		}, false, false
	}
	defer func() { _ = seccompFile.Close() }()

	args := appendSysMountArgs(bwrapNamespaceFlags())
	args = append(args,
		"--ro-bind-fd", "3", "/workspace",
		"--add-seccomp-fd", "4",
	)
	args = append(args, probeCmd...)

	cmd := exec.CommandContext(ctx, bwrapPath, args...)
	cmd.Env = append(os.Environ(), "LC_ALL=C")
	cmd.ExtraFiles = []*os.File{probeFile, seccompFile}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	err = cmd.Run()
	if err == nil {
		return ProbeCheck{
			Name:    "bwrap_live_probe",
			Status:  StatusPass,
			Message: "bwrap user+net namespaces, --disable-userns, --ro-bind-fd, and --add-seccomp-fd verified",
		}, true, false
	}
	exitCode := -1
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		exitCode = ee.ExitCode()
	}
	errStr := strings.TrimSpace(stderr.String())
	if isAppArmorUsernsError(exitCode, errStr) {
		return ProbeCheck{
			Name:    "bwrap_live_probe",
			Status:  StatusWarn,
			Message: "unprivileged userns restricted by AppArmor; will fall back to Landlock+seccomp",
			Detail:  errStr,
		}, false, true
	}
	return ProbeCheck{
		Name:    "bwrap_live_probe",
		Status:  StatusWarn,
		Message: "bwrap live probe failed; will check Landlock+seccomp fallback",
		Detail:  errStr,
	}, false, false
}

func probeLandlockAndSeccomp(bwrapOK, appArmorBlocked bool) (check ProbeCheck, abi int, ok bool) {
	abi, abiErr := ProbeLandlockABI()
	var seccompErr error
	if f, err := BuildSeccompFilter(true); err != nil {
		seccompErr = err
	} else {
		f.Release()
	}

	if abiErr == nil && seccompErr == nil && abi >= 1 {
		msg := fmt.Sprintf("Landlock ABI v%d + seccomp-bpf available", abi)
		if appArmorBlocked {
			msg = fmt.Sprintf("AppArmor fallback active: Landlock ABI v%d + seccomp-bpf", abi)
		}
		return ProbeCheck{
			Name:    "landlock_abi_seccomp",
			Status:  StatusPass,
			Message: msg,
		}, abi, true
	}

	detail := fmt.Sprintf("landlock=%v seccomp=%v", abiErr, seccompErr)
	if bwrapOK && seccompErr == nil {
		// bwrap requires seccomp, which succeeded; only Landlock fallback is unavailable.
		return ProbeCheck{
			Name:    "landlock_abi_seccomp",
			Status:  StatusWarn,
			Message: "seccomp-bpf available; Landlock fallback unavailable",
			Detail:  detail,
		}, abi, false
	}
	return ProbeCheck{
		Name:    "landlock_abi_seccomp",
		Status:  StatusFail,
		Message: "no usable sandbox backend (bwrap and Landlock+seccomp both unavailable)",
		Detail:  detail,
	}, abi, false
}

func probeOpenat2(cacheDir string) (ProbeCheck, bool) {
	dir := cacheDir
	if dir != "" {
		if fi, err := os.Stat(dir); err != nil || !fi.IsDir() {
			dir = ""
		}
	}
	if dir == "" {
		tmp, err := os.MkdirTemp("", "rail-openat2-probe-*")
		if err != nil {
			return ProbeCheck{
				Name:    "openat2_probe",
				Status:  StatusFail,
				Message: "failed to create temp dir for openat2 probe",
				Detail:  err.Error(),
			}, false
		}
		defer func() { _ = os.RemoveAll(tmp) }()
		dir = tmp
	}
	r, err := workspace.OpenRoot(dir)
	if err != nil {
		return ProbeCheck{
			Name:    "openat2_probe",
			Status:  StatusFail,
			Message: "openat2(RESOLVE_BENEATH|RESOLVE_NO_SYMLINKS) failed",
			Detail:  err.Error(),
		}, false
	}
	_ = r.Close()
	return ProbeCheck{
		Name:    "openat2_probe",
		Status:  StatusPass,
		Message: "openat2(RESOLVE_BENEATH|RESOLVE_NO_SYMLINKS) supported",
	}, true
}

func probeCgroupV2(ctx context.Context) (ProbeCheck, bool) {
	if _, err := os.Stat("/sys/fs/cgroup/cgroup.controllers"); err != nil {
		return ProbeCheck{
			Name:    "cgroup_v2_delegation",
			Status:  StatusWarn,
			Message: "unified cgroup2fs not detected",
			Detail:  err.Error(),
		}, false
	}

	uid := os.Geteuid()
	controllerCandidates := []string{
		fmt.Sprintf("/sys/fs/cgroup/user.slice/user-%d.slice/user@%d.service/cgroup.controllers", uid, uid),
		fmt.Sprintf("/sys/fs/cgroup/user.slice/user-%d.slice/cgroup.controllers", uid),
	}
	for _, path := range controllerCandidates {
		data, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		available := make(map[string]bool)
		for _, ctrl := range strings.Fields(string(data)) {
			available[ctrl] = true
		}
		var missing []string
		for _, req := range []string{"cpu", "memory", "pids"} {
			if !available[req] {
				missing = append(missing, req)
			}
		}
		if len(missing) > 0 {
			return ProbeCheck{
				Name:    "cgroup_v2_delegation",
				Status:  StatusWarn,
				Message: fmt.Sprintf("user slice missing delegated cgroup v2 controllers: %s", strings.Join(missing, ", ")),
				Detail:  fmt.Sprintf("%s: %s", path, strings.TrimSpace(string(data))),
			}, false
		}
		break
	}

	systemdRun, err := exec.LookPath("systemd-run")
	if err != nil {
		return ProbeCheck{
			Name:    "cgroup_v2_delegation",
			Status:  StatusWarn,
			Message: "systemd-run not found; cgroup v2 scope limits unavailable",
		}, false
	}
	args := systemdScopeArgs([]string{"CPUQuota=100%", "MemoryHigh=192M", "MemoryMax=256M", "MemorySwapMax=0", "TasksMax=64"}, "true")
	out, err := exec.CommandContext(ctx, systemdRun, args...).CombinedOutput()
	if err != nil {
		return ProbeCheck{
			Name:    "cgroup_v2_delegation",
			Status:  StatusWarn,
			Message: "systemd-run --user --scope resource limit probe failed",
			Detail:  strings.TrimSpace(string(out)),
		}, false
	}
	return ProbeCheck{
		Name:    "cgroup_v2_delegation",
		Status:  StatusPass,
		Message: "cgroup v2 unified hierarchy + delegated cpu/memory/pids + systemd-run limits available",
	}, true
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
