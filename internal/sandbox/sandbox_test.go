package sandbox

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestMain(m *testing.M) {
	if handled, code := MaybeRunLandlockChild(); handled {
		os.Exit(code)
	}
	os.Exit(m.Run())
}

func TestParseBwrapVersionAndAppArmor(t *testing.T) {
	maj, minV, pat, ok := parseBwrapVersion("bubblewrap 0.13.1\n")
	if !ok || maj != 0 || minV != 13 || pat != 1 {
		t.Fatalf("parseBwrapVersion got (%d,%d,%d,%v)", maj, minV, pat, ok)
	}
	if _, _, _, ok := parseBwrapVersion("garbage"); ok {
		t.Fatalf("expected invalid version parse to fail")
	}
	if !isAppArmorUsernsError(1, "bwrap: setting up uid map: Permission denied") {
		t.Fatalf("expected AppArmor error detection")
	}
	if isAppArmorUsernsError(0, "setting up uid map: Permission denied") {
		t.Fatalf("exit 0 should not trigger AppArmor fallback")
	}
}

func TestValidateEnv(t *testing.T) {
	got, err := validateSandboxEnv(map[string]string{
		"GOCACHE":       "$RAIL_CACHE/go",
		"CARGO_HOME":    "${RAIL_CACHE}/cargo",
		"UNTOUCHED_1":   "$RAIL_CACHE_FOO",
		"UNTOUCHED_2":   "${RAIL_CACHE_FOO}/bar",
		"GOPROXY":       "off",
		"NETPROBE_ADDR": "127.0.0.1:12345",
	}, "/tmp/cache")
	if err != nil {
		t.Fatalf("validateSandboxEnv unexpected error: %v", err)
	}
	if got["GOCACHE"] != "/tmp/cache/go" || got["CARGO_HOME"] != "/tmp/cache/cargo" || got["GOPROXY"] != "off" || got["NETPROBE_ADDR"] != "127.0.0.1:12345" {
		t.Fatalf("unexpected expanded env: %+v", got)
	}
	if _, err := validateSandboxEnv(map[string]string{"RAIL_PROBE_ADDR": "127.0.0.1:12345"}, "/tmp/cache"); err == nil {
		t.Fatal("expected RAIL_PROBE_ADDR to be rejected after removing allowlist exception")
	}
	if strings.Contains(got["UNTOUCHED_1"], "/tmp/cache") || strings.Contains(got["UNTOUCHED_2"], "/tmp/cache") {
		t.Fatalf("$RAIL_CACHE_FOO must not be rewritten: %+v", got)
	}
	// Verify unrelated $VAR and $$ escapes remain byte-for-byte intact.
	preserved, err := validateSandboxEnv(map[string]string{
		"MIXED_1": "$FOO:$RAIL_CACHE/a:${BAR}",
		"MIXED_2": "$$RAIL_CACHE:$RAIL_CACHE",
		"MIXED_3": "${RAIL_CACHE}:$$:${RAIL_CACHE}",
	}, "/tmp/cache")
	if err != nil {
		t.Fatalf("validateSandboxEnv preserved unexpected error: %v", err)
	}
	if preserved["MIXED_1"] != "$FOO:/tmp/cache/a:${BAR}" {
		t.Fatalf("MIXED_1 = %q, want %q", preserved["MIXED_1"], "$FOO:/tmp/cache/a:${BAR}")
	}
	if preserved["MIXED_2"] != "$$RAIL_CACHE:/tmp/cache" {
		t.Fatalf("MIXED_2 = %q, want %q", preserved["MIXED_2"], "$$RAIL_CACHE:/tmp/cache")
	}
	if preserved["MIXED_3"] != "/tmp/cache:$$:/tmp/cache" {
		t.Fatalf("MIXED_3 = %q, want %q", preserved["MIXED_3"], "/tmp/cache:$$:/tmp/cache")
	}
	for _, badKey := range []string{
		"LD_PRELOAD", "LD_LIBRARY_PATH", "LD_AUDIT", "LD_CUSTOM",
		"BWRAP_FOO",
		"_RAIL_LANDLOCK_CHILD", "_RAIL_OTHER",
		"RAIL_CACHE", "RAIL_LLM_API_KEY", "RAIL_API_KEY", "RAIL_CUSTOM", "rail_probe_addr",
		"BASH_ENV", "ENV", "GLIBC_TUNABLES", "GCONV_PATH",
		"XDG_CACHE_HOME", "XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_STATE_HOME", "XDG_RUNTIME_DIR", "XDG_CONFIG_DIRS",
		"PATH", "HOME", "TMPDIR",
	} {
		if _, err := validateSandboxEnv(map[string]string{badKey: "x"}, "/tmp/cache"); !errors.Is(err, ErrInvalidEnv) {
			t.Errorf("validateSandboxEnv(%q) err = %v, want ErrInvalidEnv", badKey, err)
		}
	}
}

func TestSeccompBuildAndExport(t *testing.T) {
	for _, blockNet := range []bool{false, true} {
		filter, err := BuildSeccompFilter(blockNet)
		if err != nil {
			t.Fatalf("BuildSeccompFilter(%v): %v", blockNet, err)
		}
		memfd, err := ExportSeccompMemFD(filter)
		filter.Release()
		if err != nil {
			t.Fatalf("ExportSeccompMemFD(%v): %v", blockNet, err)
		}
		fi, err := memfd.Stat()
		_ = memfd.Close()
		if err != nil || fi.Size() == 0 {
			t.Fatalf("expected non-empty seccomp BPF memfd, size=%v err=%v", fi.Size(), err)
		}
	}
}

func TestProbeEnv(t *testing.T) {
	ctx := context.Background()
	cacheDir := filepath.Join(t.TempDir(), "cache")
	report := ProbeEnv(ctx, cacheDir, 1<<20, nil)

	wantNames := []string{
		"kernel_version",
		"bwrap_version_flags",
		"bwrap_live_probe",
		"landlock_abi_seccomp",
		"openat2_probe",
		"cgroup_v2_delegation",
		"cache_headroom",
	}
	if len(report.Checks) != len(wantNames) {
		t.Fatalf("got %d checks, want %d: %+v", len(report.Checks), len(wantNames), report.Checks)
	}
	for i, name := range wantNames {
		if report.Checks[i].Name != name {
			t.Errorf("check[%d].Name = %q, want %q", i, report.Checks[i].Name, name)
		}
	}
	if !report.OK {
		t.Fatalf("ProbeEnv reported not OK: %+v", report)
	}
	if !report.HasOpenat2 {
		t.Fatalf("expected HasOpenat2=true on this Linux host")
	}
	if report.SelectedBackend != BackendBwrap && report.SelectedBackend != BackendLandlock {
		t.Fatalf("unexpected backend: %q", report.SelectedBackend)
	}

	// Optional probe 8 callback is appended.
	reportWithInf := ProbeEnv(ctx, cacheDir, 1<<20, func(context.Context) ProbeCheck {
		return ProbeCheck{Name: "inference_probe", Status: StatusPass, Message: "mock ok"}
	})
	if len(reportWithInf.Checks) != 8 || reportWithInf.Checks[7].Name != "inference_probe" {
		t.Fatalf("expected probe 8 inference_probe, got %+v", reportWithInf.Checks)
	}

	// NewRunner fails closed on BackendNone.
	if _, err := NewRunner(ProbeReport{SelectedBackend: BackendNone}); !errors.Is(err, ErrSandboxUnavailable) {
		t.Fatalf("NewRunner(BackendNone) err = %v, want ErrSandboxUnavailable", err)
	}
}

func TestBwrapIsolationSecurityAndTimeout(t *testing.T) {
	ctx := context.Background()
	cacheDir := filepath.Join(t.TempDir(), "cache")
	report := ProbeEnv(ctx, cacheDir, 1<<20, nil)
	if report.SelectedBackend != BackendBwrap {
		t.Skipf("bwrap backend unavailable (selected=%s); skipping bwrap tests", report.SelectedBackend)
	}

	runner, err := NewBwrapRunner(report.HasCgroupV2)
	if err != nil {
		t.Fatalf("NewBwrapRunner: %v", err)
	}
	defer func() { _ = runner.Close() }()

	snapDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(snapDir, "hello.txt"), []byte("sandbox-ok\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	// 1. Basic exec + read snapshot + write cache.
	res, err := runner.ExecIsolated(ctx, ExecRequest{
		Argv:        []string{"sh", "-c", "cat /workspace/hello.txt && echo cached > \"$RAIL_CACHE/out.txt\" && cat \"$RAIL_CACHE/out.txt\" && echo \"ENV=$MY_VAR\""},
		SnapshotDir: snapDir,
		CacheDir:    cacheDir,
		Env:         map[string]string{"MY_VAR": "$RAIL_CACHE/sub"},
	})
	if err != nil {
		t.Fatalf("basic bwrap ExecIsolated error: %v", err)
	}
	if res.ExitCode != 0 {
		t.Fatalf("basic bwrap exit=%d stdout=%q stderr=%q", res.ExitCode, res.Stdout, res.Stderr)
	}
	if !strings.Contains(res.Stdout, "sandbox-ok") || !strings.Contains(res.Stdout, "cached") || !strings.Contains(res.Stdout, "ENV="+cacheDir+"/sub") {
		t.Fatalf("unexpected stdout: %q", res.Stdout)
	}
	// Note: --unshare-cgroup-try places the child at cgroup namespace root "0::/",
	// hiding the host systemd-run .scope path from inside the sandbox.

	// 2. Read-only /workspace write denial.
	res, err = runner.ExecIsolated(ctx, ExecRequest{
		Argv:        []string{"sh", "-c", "touch /workspace/should-fail"},
		SnapshotDir: snapDir,
		CacheDir:    cacheDir,
	})
	if err != nil {
		t.Fatalf("ro-workspace ExecIsolated error: %v", err)
	}
	if res.ExitCode == 0 {
		t.Fatalf("expected write to /workspace to fail")
	}

	// 3. Credential masking (~/.ssh empty/masked if present on host).
	homeDir, err := os.UserHomeDir()
	if err == nil {
		sshDir := filepath.Join(homeDir, ".ssh")
		if fi, statErr := os.Stat(sshDir); statErr == nil && fi.IsDir() {
			res, err = runner.ExecIsolated(ctx, ExecRequest{
				Argv:        []string{"sh", "-c", fmt.Sprintf("ls -A %q", sshDir)},
				SnapshotDir: snapDir,
				CacheDir:    cacheDir,
			})
			if err != nil {
				t.Fatalf("credential mask ExecIsolated error: %v", err)
			}
			if strings.TrimSpace(res.Stdout) != "" {
				t.Fatalf("expected masked ~/.ssh to be empty, got %q", res.Stdout)
			}
		}
	}

	// 4. --unshare-net blocks outbound TCP connection to host listener.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	res, err = runner.ExecIsolated(ctx, ExecRequest{
		Argv:        []string{"python3", "-c", fmt.Sprintf("import socket; s=socket.socket(); s.settimeout(1); s.connect(('127.0.0.1', %d))", ln.Addr().(*net.TCPAddr).Port)},
		SnapshotDir: snapDir,
		CacheDir:    cacheDir,
	})
	if err != nil {
		t.Fatalf("unshare-net ExecIsolated error: %v", err)
	}
	if res.ExitCode == 0 {
		t.Fatalf("expected outbound TCP to host listener to fail under --unshare-net")
	}

	// 5. seccomp blocks unshare(CLONE_NEWUSER) and ptrace inside bwrap.
	res, err = runner.ExecIsolated(ctx, ExecRequest{
		Argv: []string{"python3", "-c", `
import ctypes, errno, sys
libc = ctypes.CDLL("libc.so.6", use_errno=True)
r1 = libc.unshare(0x10000000)
e1 = ctypes.get_errno()
r2 = libc.ptrace(0, 1, 0, 0)
e2 = ctypes.get_errno()
print(f"unshare={r1}:{e1} ptrace={r2}:{e2}")
sys.exit(0 if r1 == -1 and e1 == errno.EPERM and r2 == -1 and e2 == errno.EPERM else 2)
`},
		SnapshotDir: snapDir,
		CacheDir:    cacheDir,
	})
	if err != nil {
		t.Fatalf("seccomp ExecIsolated error: %v", err)
	}
	if res.ExitCode != 0 {
		t.Fatalf("seccomp check failed exit=%d stdout=%q stderr=%q", res.ExitCode, res.Stdout, res.Stderr)
	}

	// 6. Timeout tears down process group including background grandchild `sleep 60`.
	pidFile := filepath.Join(cacheDir, "grandchild.pid")
	res, err = runner.ExecIsolated(ctx, ExecRequest{
		Argv:        []string{"sh", "-c", fmt.Sprintf("sleep 60 & echo $! > %q; wait", pidFile)},
		SnapshotDir: snapDir,
		CacheDir:    cacheDir,
		Limits:      Limits{Timeout: 300 * time.Millisecond},
	})
	if err != nil {
		t.Fatalf("timeout ExecIsolated error: %v", err)
	}
	if !res.TimedOut {
		t.Fatalf("expected TimedOut=true, got %+v", res)
	}
	time.Sleep(150 * time.Millisecond)
	if rawPID, readErr := os.ReadFile(pidFile); readErr == nil {
		if gpid, parseErr := strconv.Atoi(strings.TrimSpace(string(rawPID))); parseErr == nil && gpid > 0 {
			// Inside PID namespace PID 2 may not match host PID; if it existed on host, verify dead.
			// In addition verify via reaper child process test directly below!
			if killErr := unix.Kill(gpid, 0); killErr == nil {
				t.Logf("note: PID %d inside PID namespace matches an unrelated host process", gpid)
			}
		}
	}

	// 7. Output truncation bound.
	res, err = runner.ExecIsolated(ctx, ExecRequest{
		Argv:           []string{"python3", "-c", "print('A' * 5000)"},
		SnapshotDir:    snapDir,
		CacheDir:       cacheDir,
		MaxOutputBytes: 128,
	})
	if err != nil {
		t.Fatalf("truncation ExecIsolated error: %v", err)
	}
	if !strings.Contains(res.Stdout, "[output truncated]") || len(res.Stdout) > 200 {
		t.Fatalf("expected truncated stdout <= 200 bytes, got len=%d %q", len(res.Stdout), res.Stdout)
	}

	// 8. Caller-owned SnapshotFD is not closed by ExecIsolated.
	snapFD, err := unix.Open(snapDir, unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = unix.Close(snapFD) }()
	res, err = runner.ExecIsolated(ctx, ExecRequest{
		Argv:       []string{"cat", "/workspace/hello.txt"},
		SnapshotFD: snapFD,
		CacheDir:   cacheDir,
	})
	if err != nil || res.ExitCode != 0 || !strings.Contains(res.Stdout, "sandbox-ok") {
		t.Fatalf("SnapshotFD exec failed: res=%+v err=%v", res, err)
	}
	var st unix.Stat_t
	if err := unix.Fstat(snapFD, &st); err != nil {
		t.Fatalf("caller SnapshotFD was closed or corrupted: %v", err)
	}
}

func TestLandlockRunnerEndToEnd(t *testing.T) {
	abi, err := ProbeLandlockABI()
	if err != nil {
		t.Skipf("Landlock unavailable: %v", err)
	}
	t.Logf("testing Landlock ABI v%d", abi)

	runner, err := NewLandlockRunner()
	if err != nil {
		t.Fatalf("NewLandlockRunner: %v", err)
	}
	defer func() { _ = runner.Close() }()

	snapDir := t.TempDir()
	cacheDir := filepath.Join(t.TempDir(), "cache")
	outsideDir := t.TempDir()
	outsideFile := filepath.Join(outsideDir, "secret.txt")
	if err := os.WriteFile(outsideFile, []byte("forbidden"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(snapDir, "data.txt"), []byte("ll-ok\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	ctx := context.Background()
	// Allowed: read snapshot, write cache.
	res, err := runner.ExecIsolated(ctx, ExecRequest{
		Argv:        []string{"sh", "-c", "cat data.txt && echo ok > \"$RAIL_CACHE/w.txt\" && cat \"$RAIL_CACHE/w.txt\""},
		SnapshotDir: snapDir,
		CacheDir:    cacheDir,
	})
	if err != nil || res.ExitCode != 0 || !strings.Contains(res.Stdout, "ll-ok") || !strings.Contains(res.Stdout, "ok") {
		t.Fatalf("Landlock allowed op failed: res=%+v err=%v", res, err)
	}

	// Denied: write into snapshot dir.
	res, err = runner.ExecIsolated(ctx, ExecRequest{
		Argv:        []string{"sh", "-c", "echo bad > data.txt"},
		SnapshotDir: snapDir,
		CacheDir:    cacheDir,
	})
	if err != nil || res.ExitCode == 0 {
		t.Fatalf("expected Landlock snapshot write denial, res=%+v err=%v", res, err)
	}

	// Denied: read outside dir not in allowlist.
	res, err = runner.ExecIsolated(ctx, ExecRequest{
		Argv:        []string{"cat", outsideFile},
		SnapshotDir: snapDir,
		CacheDir:    cacheDir,
	})
	if err != nil || res.ExitCode == 0 {
		t.Fatalf("expected Landlock outside read denial, res=%+v err=%v", res, err)
	}

	// Denied: seccomp blocks unshare/ptrace.
	res, err = runner.ExecIsolated(ctx, ExecRequest{
		Argv: []string{"python3", "-c", `
import ctypes, errno, sys
libc = ctypes.CDLL("libc.so.6", use_errno=True)
r = libc.unshare(0x10000000)
e = ctypes.get_errno()
sys.exit(0 if r == -1 and e == errno.EPERM else 2)
`},
		SnapshotDir: snapDir,
		CacheDir:    cacheDir,
	})
	if err != nil || res.ExitCode != 0 {
		t.Fatalf("expected seccomp unshare denial inside Landlock, res=%+v err=%v", res, err)
	}

	// Denied: read parent process environ (/proc/<ppid>/environ) must fail with EACCES.
	ppid := os.Getpid()
	res, err = runner.ExecIsolated(ctx, ExecRequest{
		Argv: []string{"python3", "-c", fmt.Sprintf(`
import errno, sys
try:
    open("/proc/%d/environ", "rb").read()
    sys.exit(2)
except PermissionError as e:
    sys.exit(0 if e.errno == errno.EACCES else 3)
`, ppid)},
		SnapshotDir: snapDir,
		CacheDir:    cacheDir,
	})
	if err != nil || res.ExitCode != 0 {
		t.Fatalf("expected EACCES reading /proc/%d/environ under Landlock, res=%+v err=%v", ppid, res, err)
	}

	// Allowed: /bin/true, /bin/sh, and `go test` on a minimal package.
	res, err = runner.ExecIsolated(ctx, ExecRequest{
		Argv:        []string{"/bin/true"},
		SnapshotDir: snapDir,
		CacheDir:    cacheDir,
	})
	if err != nil || res.ExitCode != 0 {
		t.Fatalf("/bin/true failed under Landlock: res=%+v err=%v", res, err)
	}
	if goBin, lookErr := exec.LookPath("go"); lookErr == nil {
		if err := os.WriteFile(filepath.Join(snapDir, "go.mod"), []byte("module lltest\n\ngo 1.24\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(snapDir, "ll_test.go"), []byte("package lltest\nimport \"testing\"\nfunc TestOK(t *testing.T) {}\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		res, err = runner.ExecIsolated(ctx, ExecRequest{
			Argv:        []string{goBin, "test", "."},
			SnapshotDir: snapDir,
			CacheDir:    cacheDir,
			Env:         map[string]string{"GOCACHE": "$RAIL_CACHE/gocache", "GOPATH": "$RAIL_CACHE/gopath", "GOPROXY": "off"},
		})
		if err != nil || res.ExitCode != 0 {
			t.Fatalf("go test failed under Landlock: res=%+v err=%v", res, err)
		}
	}

	// Denied: TCP connect to host listener (blocked by Landlock ABI v4+ or seccomp < v10).
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	res, err = runner.ExecIsolated(ctx, ExecRequest{
		Argv:        []string{"python3", "-c", fmt.Sprintf("import socket; s=socket.socket(); s.settimeout(1); s.connect(('127.0.0.1', %d))", ln.Addr().(*net.TCPAddr).Port)},
		SnapshotDir: snapDir,
		CacheDir:    cacheDir,
	})
	if err != nil || res.ExitCode == 0 {
		t.Fatalf("expected Landlock outbound TCP denial, res=%+v err=%v", res, err)
	}
}

func TestReaperKillsGrandchildProcessGroup(t *testing.T) {
	r := newReaper(300 * time.Millisecond)
	defer func() { _ = r.Close() }()

	tmp := t.TempDir()
	pidFile := filepath.Join(tmp, "grandchild.pid")
	cmd := exec.Command("sh", "-c", fmt.Sprintf("sleep 60 & echo $! > %q; wait", pidFile))
	outcome, err := r.run(context.Background(), cmd, 250*time.Millisecond, 4096, nil)
	if err != nil {
		t.Fatalf("reaper.run error: %v", err)
	}
	if !outcome.timedOut {
		t.Fatalf("expected timedOut=true, got %+v", outcome)
	}
	rawPID, err := os.ReadFile(pidFile)
	if err != nil {
		t.Fatalf("read grandchild pid: %v", err)
	}
	gpid, err := strconv.Atoi(strings.TrimSpace(string(rawPID)))
	if err != nil {
		t.Fatalf("parse grandchild pid %q: %v", rawPID, err)
	}
	// Grandchild must be dead (ESRCH) once process group teardown completes.
	deadline := time.Now().Add(2 * time.Second)
	for {
		err := unix.Kill(gpid, 0)
		if errors.Is(err, syscall.ESRCH) {
			break
		}
		if time.Now().After(deadline) {
			_ = unix.Kill(gpid, unix.SIGKILL)
			t.Fatalf("grandchild pid %d still alive after timeout: err=%v", gpid, err)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestReaperDetachedGrandchildHoldingStdio(t *testing.T) {
	r := newReaper(150 * time.Millisecond)
	defer func() { _ = r.Close() }()

	tmp := t.TempDir()
	pidFile := filepath.Join(tmp, "detached.pid")
	cmd := exec.Command("python3", "-c", fmt.Sprintf(`
import subprocess, sys
p = subprocess.Popen(["sleep", "60"], start_new_session=True, stdout=sys.stdout, stderr=sys.stderr)
open(%q, "w").write(str(p.pid))
subprocess.Popen(["sleep", "60"]).wait()
`, pidFile))

	t.Cleanup(func() {
		if raw, err := os.ReadFile(pidFile); err == nil {
			if pid, err := strconv.Atoi(strings.TrimSpace(string(raw))); err == nil && pid > 0 {
				_ = unix.Kill(-pid, unix.SIGKILL)
				_ = unix.Kill(pid, unix.SIGKILL)
			}
		}
	})

	start := time.Now()
	outcome, err := r.run(context.Background(), cmd, 200*time.Millisecond, 4096, nil)
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("reaper.run error: %v (elapsed=%v)", err, elapsed)
	}
	if !outcome.timedOut {
		t.Fatalf("expected timedOut=true, got %+v", outcome)
	}
	if elapsed > 10*time.Second {
		t.Fatalf("reaper.run hung waiting on detached grandchild stdio: elapsed=%v", elapsed)
	}
}

func TestHomeSafeEntriesSymlinkedConfigAndXDG(t *testing.T) {
	home := t.TempDir()
	mustMkdir := func(rel string) string {
		p := filepath.Join(home, rel)
		if err := os.MkdirAll(p, 0o700); err != nil {
			t.Fatal(err)
		}
		return p
	}
	mustWrite := func(rel string) string {
		p := filepath.Join(home, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("secret"), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}

	// ~/.config is a symlink into ~/dotfiles/.config containing sensitive rail/gh dirs.
	mustWrite("dotfiles/.config/rail/config.toml")
	mustWrite("dotfiles/.config/gh/hosts.yml")
	mustWrite("dotfiles/.config/nvim/init.lua")
	mustWrite("dotfiles/bashrc")
	if err := os.Symlink(filepath.Join(home, "dotfiles", ".config"), filepath.Join(home, ".config")); err != nil {
		t.Fatal(err)
	}

	// Default XDG state & keyrings plus safe sibling.
	mustWrite(".local/state/rail/state.db")
	mustWrite(".local/share/keyrings/login.keyring")
	mustWrite(".local/bin/tool")

	// Custom XDG overrides inside home.
	altState := mustMkdir("alt-state")
	altConfig := mustMkdir("alt-cfg")
	mustWrite("alt-state/rail/state.db")
	mustWrite("alt-cfg/rail/config.toml")
	mustWrite("alt-cfg/safeapp/settings.json")
	t.Setenv("XDG_STATE_HOME", altState)
	t.Setenv("XDG_CONFIG_HOME", altConfig)
	t.Setenv("XDG_DATA_HOME", "")

	roDirs, roFiles := homeSafeEntries(home)
	allExposed := append(append([]string{}, roDirs...), roFiles...)

	mustNotExposeExact := []string{
		filepath.Join(home, "dotfiles"),
		filepath.Join(home, "dotfiles", ".config"),
		filepath.Join(home, ".config"),
		filepath.Join(home, ".local"),
		filepath.Join(home, ".local", "state"),
		filepath.Join(home, ".local", "share"),
		filepath.Join(home, "alt-state"),
		filepath.Join(home, "alt-cfg"),
	}
	mustNotExposeSubtree := []string{
		filepath.Join(home, "dotfiles", ".config", "rail"),
		filepath.Join(home, "dotfiles", ".config", "gh"),
		filepath.Join(home, ".local", "state", "rail"),
		filepath.Join(home, ".local", "share", "keyrings"),
		filepath.Join(home, "alt-state", "rail"),
		filepath.Join(home, "alt-cfg", "rail"),
	}
	for _, exposed := range allExposed {
		for _, forbidden := range mustNotExposeExact {
			if exposed == forbidden {
				t.Errorf("homeSafeEntries exposed forbidden ancestor dir %q", exposed)
			}
		}
		for _, forbidden := range mustNotExposeSubtree {
			if exposed == forbidden || strings.HasPrefix(exposed, forbidden+string(filepath.Separator)) {
				t.Errorf("homeSafeEntries exposed forbidden path %q (under %q)", exposed, forbidden)
			}
		}
		if strings.Contains(exposed, "/rail") || strings.Contains(exposed, "/gh") || strings.Contains(exposed, "/keyrings") {
			t.Errorf("homeSafeEntries exposed sensitive path %q", exposed)
		}
	}

	contains := func(list []string, target string) bool {
		for _, item := range list {
			if item == target {
				return true
			}
		}
		return false
	}
	for _, wantDir := range []string{
		filepath.Join(home, "dotfiles", ".config", "nvim"),
		filepath.Join(home, ".local", "bin"),
		filepath.Join(home, "alt-cfg", "safeapp"),
	} {
		if !contains(roDirs, wantDir) {
			t.Errorf("expected safe dir %q in roDirs %v", wantDir, roDirs)
		}
	}
	if !contains(roFiles, filepath.Join(home, "dotfiles", "bashrc")) {
		t.Errorf("expected safe file dotfiles/bashrc in roFiles %v", roFiles)
	}

	maskArgs := strings.Join(credentialMaskArgs(home), " ")
	for _, wantMasked := range []string{
		filepath.Join(home, "dotfiles", ".config", "rail"),
		filepath.Join(home, "dotfiles", ".config", "gh"),
		filepath.Join(home, ".local", "state", "rail"),
		filepath.Join(home, ".local", "share", "keyrings"),
		filepath.Join(home, "alt-state", "rail"),
		filepath.Join(home, "alt-cfg", "rail"),
	} {
		if !strings.Contains(maskArgs, wantMasked) {
			t.Errorf("expected %q in bwrap credentialMaskArgs: %s", wantMasked, maskArgs)
		}
	}
}

func TestEvictCacheLRUAndHeadroom(t *testing.T) {
	base := t.TempDir()
	oldDir := filepath.Join(base, "scratch", "old")
	midDir := filepath.Join(base, "scratch", "mid")
	newDir := filepath.Join(base, "scratch", "new")
	for _, d := range []string{oldDir, midDir, newDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
		f := filepath.Join(d, "blob.bin")
		if err := os.WriteFile(f, make([]byte, 1000), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	now := time.Now()
	setTime := func(dir string, ts time.Time) {
		_ = os.Chtimes(filepath.Join(dir, "blob.bin"), ts, ts)
		_ = os.Chtimes(dir, ts, ts)
	}
	setTime(oldDir, now.Add(-3*time.Hour))
	setTime(midDir, now.Add(-2*time.Hour))
	setTime(newDir, now.Add(-1*time.Hour))

	// Lock oldDir so eviction must skip it and evict midDir instead.
	lockPath := filepath.Join(oldDir, cacheLockFileName)
	fd, err := unix.Open(lockPath, unix.O_CREAT|unix.O_RDWR|unix.O_CLOEXEC, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if err := unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB); err != nil {
		_ = unix.Close(fd)
		t.Fatal(err)
	}
	defer func() { _ = unix.Flock(fd, unix.LOCK_UN); _ = unix.Close(fd) }()
	setTime(oldDir, now.Add(-3*time.Hour))
	_ = os.Chtimes(lockPath, now.Add(-3*time.Hour), now.Add(-3*time.Hour))

	freed, err := EvictCacheLRU(base, 2000)
	if err != nil {
		t.Fatalf("EvictCacheLRU: %v", err)
	}
	if freed < 1000 {
		t.Fatalf("expected freed >= 1000, got %d", freed)
	}
	if _, err := os.Stat(oldDir); err != nil {
		t.Fatalf("locked oldDir should have been preserved: %v", err)
	}
	if _, err := os.Stat(midDir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("midDir should have been evicted: %v", err)
	}
	if _, err := os.Stat(newDir); err != nil {
		t.Fatalf("newDir should have been preserved: %v", err)
	}

	cacheDir, rel, err := AcquireCacheDir(base, "/some/repo", 10<<20)
	if err != nil {
		t.Fatalf("AcquireCacheDir: %v", err)
	}
	if err := rel(); err != nil {
		t.Fatalf("release cache dir: %v", err)
	}
	check := CheckCacheHeadroom(cacheDir, 1<<20)
	if check.Status != StatusPass {
		t.Fatalf("expected cache headroom pass, got %+v", check)
	}
}

func TestAcquireCacheDirLockingAndSymlink(t *testing.T) {
	base := t.TempDir()
	realRepo := t.TempDir()
	linkRepo := filepath.Join(t.TempDir(), "repo-link")
	if err := os.Symlink(realRepo, linkRepo); err != nil {
		t.Fatal(err)
	}

	dir1, rel1, err := AcquireCacheDir(base, realRepo, 0)
	if err != nil {
		t.Fatalf("AcquireCacheDir realRepo: %v", err)
	}
	dir2, rel2, err := AcquireCacheDir(base, linkRepo, 0)
	if err != nil {
		_ = rel1()
		t.Fatalf("AcquireCacheDir linkRepo: %v", err)
	}
	if dir1 != dir2 {
		_ = rel1()
		_ = rel2()
		t.Fatalf("symlinked repo resolved to different cache dirs: %q vs %q", dir1, dir2)
	}

	blob := filepath.Join(dir1, "big.bin")
	if err := os.WriteFile(blob, make([]byte, 2000), 0o600); err != nil {
		_ = rel1()
		_ = rel2()
		t.Fatal(err)
	}
	old := time.Now().Add(-5 * time.Hour)
	_ = os.Chtimes(blob, old, old)
	_ = os.Chtimes(dir1, old, old)

	// Held LOCK_SH prevents eviction.
	freed, err := EvictCacheLRU(base, 100)
	if err != nil {
		_ = rel1()
		_ = rel2()
		t.Fatalf("EvictCacheLRU while locked: %v", err)
	}
	if freed != 0 {
		t.Fatalf("expected locked cache dir to be skipped, freed=%d", freed)
	}
	if _, err := os.Stat(dir1); err != nil {
		t.Fatalf("locked cache dir disappeared: %v", err)
	}

	// Still locked after only one of the two shared holders releases.
	if err := rel1(); err != nil {
		t.Fatalf("rel1: %v", err)
	}
	if err := rel1(); err != nil {
		t.Fatalf("rel1 second call (idempotent): %v", err)
	}
	if freed, err := EvictCacheLRU(base, 100); err != nil || freed != 0 {
		t.Fatalf("expected cache dir to stay locked with one holder remaining, freed=%d err=%v", freed, err)
	}

	// Evictable once all holders release.
	if err := rel2(); err != nil {
		t.Fatalf("rel2: %v", err)
	}
	if freed, err := EvictCacheLRU(base, 100); err != nil || freed < 2000 {
		t.Fatalf("expected unlocked cache dir to be evicted, freed=%d err=%v", freed, err)
	}
	if _, err := os.Stat(dir1); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("unlocked cache dir should have been removed, err=%v", err)
	}
}

func TestProbeEnvAppArmorFallbackAndVersionThresholds(t *testing.T) {
	if _, err := ProbeLandlockABI(); err != nil {
		t.Skipf("Landlock unavailable: %v", err)
	}

	writeFakeBwrap := func(t *testing.T, verLine, liveStderr string, liveExit int) string {
		t.Helper()
		binDir := t.TempDir()
		script := fmt.Sprintf(`#!/bin/sh
case "$1" in
  --version)
    echo %q
    exit 0
    ;;
  --help)
    echo "Usage: bwrap [OPTION...] --ro-bind-fd FD DEST --add-seccomp-fd FD --disable-userns"
    exit 0
    ;;
  *)
    echo %q >&2
    exit %d
    ;;
esac
`, verLine, liveStderr, liveExit)
		path := filepath.Join(binDir, "bwrap")
		if err := os.WriteFile(path, []byte(script), 0o755); err != nil {
			t.Fatal(err)
		}
		return binDir
	}

	origPATH := os.Getenv("PATH")
	cacheDir := filepath.Join(t.TempDir(), "cache")
	ctx := context.Background()

	t.Run("apparmor_fallback_selects_landlock", func(t *testing.T) {
		fakeBin := writeFakeBwrap(t, "bubblewrap 0.13.1", "bwrap: setting up uid map: Permission denied", 1)
		t.Setenv("PATH", fakeBin+string(filepath.ListSeparator)+origPATH)

		report := ProbeEnv(ctx, cacheDir, 1<<20, nil)
		if report.SelectedBackend != BackendLandlock {
			t.Fatalf("SelectedBackend = %q, want %q (report=%+v)", report.SelectedBackend, BackendLandlock, report)
		}
		if !report.OK {
			t.Fatalf("expected ProbeEnv OK=true with Landlock fallback, got %+v", report)
		}
		var sawLiveWarn, sawFallbackPass bool
		for _, c := range report.Checks {
			if c.Name == "bwrap_live_probe" && c.Status == StatusWarn && strings.Contains(strings.ToLower(c.Message), "apparmor") {
				sawLiveWarn = true
			}
			if c.Name == "landlock_abi_seccomp" && c.Status == StatusPass && strings.Contains(c.Message, "AppArmor fallback active") {
				sawFallbackPass = true
			}
		}
		if !sawLiveWarn || !sawFallbackPass {
			t.Fatalf("missing AppArmor warning/fallback messages in checks: %+v", report.Checks)
		}
	})

	t.Run("version_below_floor_falls_back_to_landlock", func(t *testing.T) {
		fakeBin := writeFakeBwrap(t, "bubblewrap 0.11.9", "", 0)
		t.Setenv("PATH", fakeBin+string(filepath.ListSeparator)+origPATH)

		report := ProbeEnv(ctx, cacheDir, 1<<20, nil)
		if report.SelectedBackend != BackendLandlock {
			t.Fatalf("SelectedBackend = %q, want %q", report.SelectedBackend, BackendLandlock)
		}
		if c := findProbeCheck(report.Checks, "bwrap_version_flags"); c == nil || c.Status != StatusWarn || !strings.Contains(c.Message, "0.12.0") {
			t.Fatalf("unexpected bwrap_version_flags check: %+v", c)
		}
	})

	t.Run("version_between_floor_and_recommended_warns", func(t *testing.T) {
		fakeBin := writeFakeBwrap(t, "bubblewrap 0.12.5", "", 0)
		t.Setenv("PATH", fakeBin+string(filepath.ListSeparator)+origPATH)

		report := ProbeEnv(ctx, cacheDir, 1<<20, nil)
		if report.SelectedBackend != BackendBwrap {
			t.Fatalf("SelectedBackend = %q, want %q", report.SelectedBackend, BackendBwrap)
		}
		if c := findProbeCheck(report.Checks, "bwrap_version_flags"); c == nil || c.Status != StatusWarn || !strings.Contains(c.Message, "0.13.1") {
			t.Fatalf("unexpected bwrap_version_flags check: %+v", c)
		}
	})
}

func findProbeCheck(checks []ProbeCheck, name string) *ProbeCheck {
	for i := range checks {
		if checks[i].Name == name {
			return &checks[i]
		}
	}
	return nil
}

func TestCredentialMaskArgsSymlinkedHomeAndDotfiles(t *testing.T) {
	realHome := t.TempDir()
	homeLink := filepath.Join(t.TempDir(), "home-link")
	if err := os.Symlink(realHome, homeLink); err != nil {
		t.Fatal(err)
	}

	mustWrite := func(rel string) {
		p := filepath.Join(realHome, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("top-secret\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	mustWrite("dotfiles/.netrc")
	mustWrite("dotfiles/.ssh/id_ed25519")
	if err := os.Symlink("dotfiles/.netrc", filepath.Join(realHome, ".netrc")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("dotfiles/.ssh", filepath.Join(realHome, ".ssh")); err != nil {
		t.Fatal(err)
	}
	t.Setenv("XDG_STATE_HOME", "")
	t.Setenv("XDG_CONFIG_HOME", "")
	t.Setenv("XDG_DATA_HOME", "")

	maskArgs := strings.Join(credentialMaskArgs(homeLink), " ")
	wantNetrc := "--ro-bind /dev/null " + filepath.Join(homeLink, "dotfiles", ".netrc")
	wantSSH := "--tmpfs " + filepath.Join(homeLink, "dotfiles", ".ssh")
	if !strings.Contains(maskArgs, wantNetrc) {
		t.Fatalf("expected %q in credentialMaskArgs(homeLink): %s", wantNetrc, maskArgs)
	}
	if !strings.Contains(maskArgs, wantSSH) {
		t.Fatalf("expected %q in credentialMaskArgs(homeLink): %s", wantSSH, maskArgs)
	}

	// Verify live bwrap masks symlinked dotfiles when bwrap is available.
	ctx := context.Background()
	cacheDir := filepath.Join(t.TempDir(), "cache")
	report := ProbeEnv(ctx, cacheDir, 1<<20, nil)
	if report.SelectedBackend != BackendBwrap {
		t.Skip("bwrap unavailable; skipping live symlinked dotfile test")
	}
	t.Setenv("HOME", homeLink)
	runner, err := NewBwrapRunner(report.HasCgroupV2)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = runner.Close() }()
	snapDir := t.TempDir()
	res, err := runner.ExecIsolated(ctx, ExecRequest{
		// Note: bwrap applies MS_NODEV to --ro-bind /dev/null, so reading a masked
		// dotfile fails closed with EACCES rather than exposing secret contents.
		Argv:        []string{"sh", "-c", fmt.Sprintf("if cat %q 2>/dev/null; then echo READ_OK; fi; echo '---'; ls -A %q", filepath.Join(homeLink, ".netrc"), filepath.Join(homeLink, ".ssh")+string(filepath.Separator))},
		SnapshotDir: snapDir,
		CacheDir:    cacheDir,
	})
	if err != nil || res.ExitCode != 0 {
		t.Fatalf("bwrap symlinked dotfile check failed: res=%+v err=%v", res, err)
	}
	if strings.Contains(res.Stdout, "top-secret") || strings.Contains(res.Stdout, "id_ed25519") || strings.Contains(res.Stdout, "READ_OK") {
		t.Fatalf("expected symlinked .netrc and .ssh to be masked, got stdout=%q stderr=%q", res.Stdout, res.Stderr)
	}
}

func TestReaperNoGoroutineLeakAndOOMDetection(t *testing.T) {
	baseGoroutines := runtime.NumGoroutine()
	r := newReaper(200 * time.Millisecond)

	// 1. Normal exit.
	if out, err := r.run(context.Background(), exec.Command("true"), 5*time.Second, 1024, nil); err != nil || out.exitCode != 0 {
		t.Fatalf("true failed: out=%+v err=%v", out, err)
	}

	// 2. Start error still invokes onStarted callback.
	var called int
	if _, err := r.run(context.Background(), exec.Command("/nonexistent-rail-binary"), 5*time.Second, 1024, func() { called++ }); err == nil || called != 1 {
		t.Fatalf("start error expected err!=nil and called=1, got err=%v called=%d", err, called)
	}

	// 3. OOMKilled detection strictly via SIGKILL or exit 137; stderr text alone must not false-positive.
	for _, tc := range []struct {
		name   string
		script string
		want   bool
	}{
		{"sigkill", "kill -9 $$", true},
		{"exit_137", "exit 137", true},
		{"stderr_oom_kill", "echo 'cgroup oom-kill invoked' >&2; exit 1", false},
		{"stderr_out_of_memory", "echo 'fatal: out of memory' >&2; exit 1", false},
	} {
		out, err := r.run(context.Background(), exec.Command("sh", "-c", tc.script), 5*time.Second, 1024, nil)
		if err != nil {
			t.Fatalf("%s error: %v", tc.name, err)
		}
		if out.oomKilled != tc.want {
			t.Fatalf("%s oomKilled=%v, want %v (out=%+v)", tc.name, out.oomKilled, tc.want, out)
		}
	}

	// 4. Close reaper; subsequent run must fail closed AND invoke cleanup callback.
	if err := r.Close(); err != nil {
		t.Fatalf("reaper.Close: %v", err)
	}
	called = 0
	if _, err := r.run(context.Background(), exec.Command("true"), 5*time.Second, 1024, func() { called++ }); !errors.Is(err, ErrSandboxUnavailable) || called != 1 {
		t.Fatalf("closed reaper expected ErrSandboxUnavailable and called=1, got err=%v called=%d", err, called)
	}

	// Allow scheduler to retire the exited reaper goroutine.
	deadline := time.Now().Add(2 * time.Second)
	for runtime.NumGoroutine() > baseGoroutines && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if got := runtime.NumGoroutine(); got > baseGoroutines {
		t.Fatalf("goroutine leak detected: before=%d after=%d", baseGoroutines, got)
	}
}

func TestLandlockCrossDirRenameAndClosedReaper(t *testing.T) {
	abi, err := ProbeLandlockABI()
	if err != nil {
		t.Skipf("Landlock unavailable: %v", err)
	}
	runner, err := NewLandlockRunner()
	if err != nil {
		t.Fatal(err)
	}
	snapDir := t.TempDir()
	cacheDir := filepath.Join(t.TempDir(), "cache")

	if abi >= 2 {
		res, err := runner.ExecIsolated(context.Background(), ExecRequest{
			Argv:        []string{"sh", "-c", "mkdir -p \"$RAIL_CACHE/a\" \"$RAIL_CACHE/b\" && echo hi > \"$TMPDIR/f\" && mv \"$TMPDIR/f\" \"$RAIL_CACHE/a/f\" && mv \"$RAIL_CACHE/a/f\" \"$RAIL_CACHE/b/f\" && cat \"$RAIL_CACHE/b/f\""},
			SnapshotDir: snapDir,
			CacheDir:    cacheDir,
		})
		if err != nil || res.ExitCode != 0 || strings.TrimSpace(res.Stdout) != "hi" {
			_ = runner.Close()
			t.Fatalf("cross-dir rename under Landlock ABI v%d failed: res=%+v err=%v", abi, res, err)
		}
	}

	if err := runner.Close(); err != nil {
		t.Fatal(err)
	}
	// Calling ExecIsolated on a closed runner must return promptly without hanging writer goroutine.
	if _, err := runner.ExecIsolated(context.Background(), ExecRequest{
		Argv:        []string{"true"},
		SnapshotDir: snapDir,
		CacheDir:    cacheDir,
	}); !errors.Is(err, ErrSandboxUnavailable) {
		t.Fatalf("closed Landlock runner err = %v, want ErrSandboxUnavailable", err)
	}
}

func TestEvictCacheLRUEdgeCasesAndHeadroomErrors(t *testing.T) {
	// Missing scratch dir returns (0, nil).
	emptyBase := t.TempDir()
	if freed, err := EvictCacheLRU(emptyBase, 100); err != nil || freed != 0 {
		t.Fatalf("missing scratch dir: freed=%d err=%v", freed, err)
	}
	// Empty scratch dir returns (0, nil).
	if err := os.MkdirAll(filepath.Join(emptyBase, "scratch"), 0o700); err != nil {
		t.Fatal(err)
	}
	if freed, err := EvictCacheLRU(emptyBase, 100); err != nil || freed != 0 {
		t.Fatalf("empty scratch dir: freed=%d err=%v", freed, err)
	}
	// Empty cache dir path fails headroom probe.
	if c := CheckCacheHeadroom("", 100); c.Status != StatusFail {
		t.Fatalf("empty cacheDir headroom = %+v, want fail", c)
	}
	// Regular file at cacheDir path fails headroom probe.
	filePath := filepath.Join(t.TempDir(), "not-a-dir")
	if err := os.WriteFile(filePath, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if c := CheckCacheHeadroom(filePath, 100); c.Status != StatusFail {
		t.Fatalf("file cacheDir headroom = %+v, want fail", c)
	}
}

func TestResolveArgvAndPATH(t *testing.T) {
	baseDir := t.TempDir()
	toolDir := t.TempDir()
	blockedDir := t.TempDir()

	writeExec := func(dir, name string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		return p
	}

	writeExec(baseDir, "sysbin")
	customBin := writeExec(toolDir, "customtool")
	writeExec(blockedDir, "blockedtool")
	if err := os.Symlink(filepath.Join(blockedDir, "blockedtool"), filepath.Join(toolDir, "symblocked")); err != nil {
		t.Fatal(err)
	}

	t.Setenv("PATH", toolDir+":"+blockedDir+":"+baseDir)

	// Already in basePATH: untouched.
	argv, gotPATH := resolveArgvAndPATHWithBlocked([]string{"sysbin", "-v"}, baseDir, []string{blockedDir})
	if argv[0] != "sysbin" || gotPATH != baseDir {
		t.Fatalf("sysbin: got argv=%v path=%q, want unchanged", argv, gotPATH)
	}

	// Explicit path containing '/': untouched.
	explicit := "/usr/bin/env"
	argv, gotPATH = resolveArgvAndPATHWithBlocked([]string{explicit, "true"}, baseDir, []string{blockedDir})
	if argv[0] != explicit || gotPATH != baseDir {
		t.Fatalf("explicit: got argv=%v path=%q, want unchanged", argv, gotPATH)
	}

	// Resolved outside basePATH and outside blockedDirs: rewritten to abs path, dir appended AFTER basePATH.
	argv, gotPATH = resolveArgvAndPATHWithBlocked([]string{"customtool", "arg1"}, baseDir, []string{blockedDir})
	if argv[0] != customBin || gotPATH != baseDir+":"+toolDir {
		t.Fatalf("customtool: got argv=%v path=%q, want %q / %q", argv, gotPATH, customBin, baseDir+":"+toolDir)
	}

	// Resolved inside blockedDirs: refused.
	argv, gotPATH = resolveArgvAndPATHWithBlocked([]string{"blockedtool"}, baseDir, []string{blockedDir})
	if argv[0] != "blockedtool" || gotPATH != baseDir {
		t.Fatalf("blockedtool: got argv=%v path=%q, want refused", argv, gotPATH)
	}

	// Symlink pointing into blockedDirs: refused.
	argv, gotPATH = resolveArgvAndPATHWithBlocked([]string{"symblocked"}, baseDir, []string{blockedDir})
	if argv[0] != "symblocked" || gotPATH != baseDir {
		t.Fatalf("symblocked: got argv=%v path=%q, want refused", argv, gotPATH)
	}
}

func TestBuildSafePATHAndTmpOverlay(t *testing.T) {
	home := t.TempDir()
	miseJava := filepath.Join(home, ".local", "share", "mise", "installs", "java", "17", "bin")
	cargoBin := filepath.Join(home, ".cargo", "bin")
	untrusted := filepath.Join(home, ".t3", "bin")
	sshBin := filepath.Join(home, ".ssh", "bin")
	worldWritable := filepath.Join(home, ".local", "bin")
	blockedDir := filepath.Join(home, ".nvm", "v22", "bin")

	for _, d := range []string{miseJava, cargoBin, untrusted, sshBin, worldWritable, blockedDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Chmod(worldWritable, 0o777); err != nil {
		t.Fatal(err)
	}

	hostPATH := strings.Join([]string{untrusted, sshBin, worldWritable, blockedDir, miseJava, cargoBin}, ":")
	got := buildSafePATH(DefaultSafePATH, hostPATH, home, []string{blockedDir})
	if !strings.HasPrefix(got, DefaultSafePATH) {
		t.Fatalf("safePATH must keep DefaultSafePATH first, got %q", got)
	}
	for _, want := range []string{miseJava, cargoBin} {
		if !strings.Contains(got, want) {
			t.Fatalf("safePATH missing trusted toolchain dir %q: %q", want, got)
		}
	}
	for _, forbid := range []string{untrusted, sshBin, worldWritable, blockedDir} {
		if strings.Contains(got, forbid) {
			t.Fatalf("safePATH must exclude %q: %q", forbid, got)
		}
	}

	// Live bwrap check for WritableOverlay keeping snapshot untouched.
	rep := ProbeEnv(context.Background(), t.TempDir(), 1<<30, nil)
	if rep.SelectedBackend != BackendBwrap {
		t.Skip("bwrap backend unavailable for tmp-overlay live test")
	}
	runner, err := NewBwrapRunner(rep.HasCgroupV2)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = runner.Close() }()

	snapDir := t.TempDir()
	cacheDir := t.TempDir()
	origFile := filepath.Join(snapDir, "src.txt")
	if err := os.WriteFile(origFile, []byte("orig\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	res, err := runner.ExecIsolated(context.Background(), ExecRequest{
		Argv:            []string{"sh", "-c", "echo edited > /workspace/src.txt && echo art > /workspace/build.out && cat /workspace/src.txt && cat /workspace/build.out"},
		SnapshotDir:     snapDir,
		CacheDir:        cacheDir,
		WritableOverlay: true,
	})
	if err != nil {
		t.Fatalf("WritableOverlay ExecIsolated error: %v", err)
	}
	if res.ExitCode != 0 || !strings.Contains(res.Stdout, "edited") || !strings.Contains(res.Stdout, "art") {
		t.Fatalf("unexpected WritableOverlay result: %+v", res)
	}
	if data, _ := os.ReadFile(origFile); string(data) != "orig\n" {
		t.Fatalf("host snapshot file was mutated: %q", string(data))
	}
	if _, err := os.Lstat(filepath.Join(snapDir, "build.out")); !os.IsNotExist(err) {
		t.Fatalf("host snapshot gained overlay artifact build.out (err=%v)", err)
	}
}

func TestLandlockWritableOverlayIsolatesSnapshot(t *testing.T) {
	if _, err := ProbeLandlockABI(); err != nil {
		t.Skip("landlock unavailable")
	}
	snapDir := t.TempDir()
	origFile := filepath.Join(snapDir, "src.txt")
	if err := os.WriteFile(origFile, []byte("orig\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("src.txt", filepath.Join(snapDir, "link.txt")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/etc/passwd", filepath.Join(snapDir, "abs_escape")); err != nil {
		t.Fatal(err)
	}

	wsDir := t.TempDir()
	if err := copyDirTreeSafe(snapDir, wsDir); err != nil {
		t.Fatalf("copyDirTreeSafe: %v", err)
	}
	if got, err := os.Readlink(filepath.Join(wsDir, "link.txt")); err != nil || got != "src.txt" {
		t.Fatalf("expected relative symlink preserved, got (%q, %v)", got, err)
	}
	if _, err := os.Lstat(filepath.Join(wsDir, "abs_escape")); !os.IsNotExist(err) {
		t.Fatalf("expected abs_escape skipped (err=%v)", err)
	}
	if err := os.WriteFile(filepath.Join(wsDir, "build.out"), []byte("ok"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(filepath.Join(snapDir, "build.out")); !os.IsNotExist(err) {
		t.Fatalf("host snapshot mutated: build.out exists")
	}
	if data, _ := os.ReadFile(origFile); string(data) != "orig\n" {
		t.Fatalf("host snapshot mutated: %q", string(data))
	}
}

func TestLimitedBufferHeadTail(t *testing.T) {
	// Exact fit: no truncation marker.
	lb := newLimitedBuffer(10)
	_, _ = lb.Write([]byte("0123456789"))
	if got := lb.String(); got != "0123456789" {
		t.Fatalf("exact fit = %q, want 0123456789", got)
	}

	// Overflow by 1 byte: 25% head (2 bytes) + marker + 75% tail (8 bytes).
	_, _ = lb.Write([]byte("A"))
	want := "01" + truncMarker + "3456789A"
	if got := lb.String(); got != want {
		t.Fatalf("overflow+1 = %q, want %q", got, want)
	}

	// Single write larger than limit with wraparound.
	lb2 := newLimitedBuffer(12) // head=3, tail=9
	_, _ = lb2.Write([]byte("ABCDEFGHIJKLMNOPQRST"))
	want2 := "ABC" + truncMarker + "LMNOPQRST"
	if got := lb2.String(); got != want2 {
		t.Fatalf("single big write = %q, want %q", got, want2)
	}

	// Multi-chunk ring wraparound.
	lb3 := newLimitedBuffer(10) // head=2, tail=8
	for _, chunk := range []string{"12", "345", "67890", "XY", "Z"} {
		_, _ = lb3.Write([]byte(chunk))
	}
	want3 := "12" + truncMarker + "67890XYZ"
	if got := lb3.String(); got != want3 {
		t.Fatalf("multi-chunk wrap = %q, want %q", got, want3)
	}

	// Write >= tailLimit after already truncated.
	_, _ = lb3.Write([]byte("abcdefghijkl"))
	want3b := "12" + truncMarker + "efghijkl"
	if got := lb3.String(); got != want3b {
		t.Fatalf("overwrite >= tailLimit = %q, want %q", got, want3b)
	}

	// Tiny limits.
	lbTiny := newLimitedBuffer(1) // head=0, tail=1
	_, _ = lbTiny.Write([]byte("abc"))
	if got := lbTiny.String(); got != truncMarker+"c" {
		t.Fatalf("limit=1 = %q, want %q", got, truncMarker+"c")
	}
	lbThree := newLimitedBuffer(3) // head=0, tail=3
	_, _ = lbThree.Write([]byte("abcdef"))
	if got := lbThree.String(); got != truncMarker+"def" {
		t.Fatalf("limit=3 = %q, want %q", got, truncMarker+"def")
	}
	lbFour := newLimitedBuffer(4) // head=1, tail=3
	_, _ = lbFour.Write([]byte("abcdef"))
	if got := lbFour.String(); got != "a"+truncMarker+"def" {
		t.Fatalf("limit=4 = %q, want %q", got, "a"+truncMarker+"def")
	}
}

func TestExtraROSystemDirsAndBwrapMounts(t *testing.T) {
	base := t.TempDir()
	nixStore := filepath.Join(base, "nix", "store")
	optSafe := filepath.Join(base, "opt-safe")
	optWorld := filepath.Join(base, "opt-world")
	missing := filepath.Join(base, "missing")

	for _, d := range []string{nixStore, optSafe, optWorld} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Chmod(optWorld, 0o777); err != nil {
		t.Fatal(err)
	}

	got := extraROSystemDirsFrom(nixStore, optSafe)
	if len(got) != 2 || got[0] != nixStore || got[1] != optSafe {
		t.Fatalf("extraROSystemDirsFrom(safe) = %v, want [%s %s]", got, nixStore, optSafe)
	}
	gotNoOpt := extraROSystemDirsFrom(nixStore, optWorld)
	if len(gotNoOpt) != 1 || gotNoOpt[0] != nixStore {
		t.Fatalf("world-writable /opt must be excluded, got %v", gotNoOpt)
	}
	gotNone := extraROSystemDirsFrom(missing, missing)
	if len(gotNone) != 0 {
		t.Fatalf("missing dirs must be excluded, got %v", gotNone)
	}

	// Verify buildBwrapArgs mirrors extraROSystemDirs() and extraToolchainDir as --ro-bind entries.
	args := strings.Join(buildBwrapArgs("", t.TempDir(), 3, "", 4, DefaultSafePATH, "/opt/custom-go", nil, []string{"true"}), " ")
	const wantToolchain = "--ro-bind /opt/custom-go /opt/custom-go"
	if !strings.Contains(args, wantToolchain) {
		t.Fatalf("buildBwrapArgs missing %q: %s", wantToolchain, args)
	}
	for _, d := range extraROSystemDirs() {
		want := "--ro-bind " + d + " " + d
		if !strings.Contains(args, want) {
			t.Fatalf("buildBwrapArgs missing %q: %s", want, args)
		}
	}
	// Verify Landlock rules include extraROSystemDirs() and never expose host /dev/shm.
	if _, err := ProbeLandlockABI(); err == nil {
		rules := fmt.Sprint(buildLandlockRules(landlockChildConfig{
			SnapshotDir: t.TempDir(),
			CacheDir:    t.TempDir(),
			TempDir:     t.TempDir(),
		}, 1))
		if strings.Contains(rules, "/dev/shm") {
			t.Fatalf("Landlock rules must not expose host /dev/shm: %s", rules)
		}
	}
}

func TestLandlockDisposableSnapshot(t *testing.T) {
	if _, err := ProbeLandlockABI(); err != nil {
		t.Skipf("Landlock unavailable: %v", err)
	}
	runner, err := NewLandlockRunner()
	if err != nil {
		t.Fatalf("NewLandlockRunner: %v", err)
	}
	defer func() { _ = runner.Close() }()

	cacheDir := filepath.Join(t.TempDir(), "cache")

	// When DisposableSnapshot is false, WritableOverlay clones and leaves SnapshotDir untouched.
	clonedSnap := t.TempDir()
	res, err := runner.ExecIsolated(context.Background(), ExecRequest{
		Argv:               []string{"sh", "-c", "echo cloned > marker.txt"},
		SnapshotDir:        clonedSnap,
		CacheDir:           cacheDir,
		WritableOverlay:    true,
		DisposableSnapshot: false,
	})
	if err != nil || res.ExitCode != 0 {
		t.Fatalf("cloned writable overlay failed: res=%+v err=%v", res, err)
	}
	if _, err := os.Stat(filepath.Join(clonedSnap, "marker.txt")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("non-disposable snapshot was mutated (err=%v)", err)
	}

	// When DisposableSnapshot is true, WritableOverlay reuses SnapshotDir directly.
	dispSnap := t.TempDir()
	res, err = runner.ExecIsolated(context.Background(), ExecRequest{
		Argv:               []string{"sh", "-c", "echo direct > marker.txt"},
		SnapshotDir:        dispSnap,
		CacheDir:           cacheDir,
		WritableOverlay:    true,
		DisposableSnapshot: true,
	})
	if err != nil || res.ExitCode != 0 {
		t.Fatalf("disposable writable overlay failed: res=%+v err=%v", res, err)
	}
	data, err := os.ReadFile(filepath.Join(dispSnap, "marker.txt"))
	if err != nil || strings.TrimSpace(string(data)) != "direct" {
		t.Fatalf("expected disposable snapshot to be mutated directly, got %q err=%v", data, err)
	}
}

func TestExecToolchainRODir(t *testing.T) {
	base := t.TempDir()
	// Simulate a world-writable /opt containing a non-world-writable hostedtoolcache Go install.
	optDir := filepath.Join(base, "opt")
	tcRoot := filepath.Join(optDir, "hostedtoolcache", "go", "1.27.5", "x64")
	tcBin := filepath.Join(tcRoot, "bin")
	if err := os.MkdirAll(tcBin, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(optDir, 0o777); err != nil {
		t.Fatal(err)
	}
	goExe := filepath.Join(tcBin, "go")
	if err := os.WriteFile(goExe, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}

	// Symlink inside a covered system dir pointing into the skipped /opt toolchain.
	sysUsrBin := filepath.Join(base, "usr", "bin")
	if err := os.MkdirAll(sysUsrBin, 0o755); err != nil {
		t.Fatal(err)
	}
	linkGo := filepath.Join(sysUsrBin, "go")
	if err := os.Symlink(goExe, linkGo); err != nil {
		t.Fatal(err)
	}

	// Covered system binary inside /usr.
	coveredExe := filepath.Join(sysUsrBin, "covered")
	if err := os.WriteFile(coveredExe, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}

	// World-writable toolchain root falls back to safe non-world-writable bin/.
	wwRoot := filepath.Join(optDir, "ww-tc")
	wwBin := filepath.Join(wwRoot, "bin")
	if err := os.MkdirAll(wwBin, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(wwRoot, 0o777); err != nil {
		t.Fatal(err)
	}
	wwExe := filepath.Join(wwBin, "tool")
	if err := os.WriteFile(wwExe, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}

	// Binary inside $HOME or blocked mutable dirs must never produce an extra mount.
	homeDir := filepath.Join(base, "home")
	homeBin := filepath.Join(homeDir, "tc", "bin")
	if err := os.MkdirAll(homeBin, 0o755); err != nil {
		t.Fatal(err)
	}
	homeExe := filepath.Join(homeBin, "tool")
	if err := os.WriteFile(homeExe, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}

	snapDir := filepath.Join(base, "snap")
	snapBin := filepath.Join(snapDir, "bin")
	if err := os.MkdirAll(snapBin, 0o755); err != nil {
		t.Fatal(err)
	}
	snapExe := filepath.Join(snapBin, "run")
	if err := os.WriteFile(snapExe, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}

	baseRO := []string{filepath.Join(base, "usr")}
	blocked := []string{snapDir}

	if got := execToolchainRODirWithBase(goExe, DefaultSafePATH, homeDir, blocked, baseRO, nil); got != tcRoot {
		t.Fatalf("direct toolchain exe: got %q, want %q", got, tcRoot)
	}
	if got := execToolchainRODirWithBase(linkGo, DefaultSafePATH, homeDir, blocked, baseRO, nil); got != tcRoot {
		t.Fatalf("symlinked toolchain exe: got %q, want %q", got, tcRoot)
	}
	if got := execToolchainRODirWithBase(coveredExe, DefaultSafePATH, homeDir, blocked, baseRO, nil); got != "" {
		t.Fatalf("covered system exe: got %q, want empty", got)
	}
	if got := execToolchainRODirWithBase(wwExe, DefaultSafePATH, homeDir, blocked, baseRO, nil); got != wwBin {
		t.Fatalf("world-writable toolchain root: got %q, want safe bin %q", got, wwBin)
	}
	if got := execToolchainRODirWithBase(homeExe, DefaultSafePATH, homeDir, blocked, baseRO, nil); got != "" {
		t.Fatalf("home exe: got %q, want empty", got)
	}
	if got := execToolchainRODirWithBase(snapExe, DefaultSafePATH, homeDir, blocked, baseRO, nil); got != "" {
		t.Fatalf("snapshot exe: got %q, want empty", got)
	}
	if got := execToolchainRODirWithBase("go", tcBin, homeDir, blocked, baseRO, nil); got != tcRoot {
		t.Fatalf("bare name in safePATH: got %q, want %q", got, tcRoot)
	}
	// Never expose an ancestor of a sensitive/home/blocked directory; narrow to bin/ when disjoint, else return empty.
	nestedHome := filepath.Join(tcRoot, "nested-home")
	if err := os.MkdirAll(nestedHome, 0o700); err != nil {
		t.Fatal(err)
	}
	if got := execToolchainRODirWithBase(goExe, DefaultSafePATH, nestedHome, blocked, baseRO, nil); got != tcBin {
		t.Fatalf("toolchain root ancestor of home: got %q, want disjoint %q", got, tcBin)
	}
	nestedBinHome := filepath.Join(tcBin, "nested-home")
	if err := os.MkdirAll(nestedBinHome, 0o700); err != nil {
		t.Fatal(err)
	}
	if got := execToolchainRODirWithBase(goExe, DefaultSafePATH, nestedBinHome, blocked, baseRO, nil); got != "" {
		t.Fatalf("toolchain bin ancestor of home: got %q, want empty", got)
	}
	// HOME=/ must never expose host root or disable masking.
	if bwrapArgs := strings.Join(buildBwrapArgs("/", t.TempDir(), 3, "", 4, DefaultSafePATH, "", nil, []string{"true"}), " "); strings.Contains(bwrapArgs, "--ro-bind / /") {
		t.Fatalf("buildBwrapArgs exposed / for HOME=/: %s", bwrapArgs)
	}
	if dirs, files := homeSafeEntriesWithMasked("/", nil); len(dirs) != 0 || len(files) != 0 {
		t.Fatalf("homeSafeEntriesWithMasked(/) returned %v %v, want empty", dirs, files)
	}
	// Precomputed MaskedPaths must be respected even when XDG_* env vars are absent (as in Landlock child).
	customSecret := filepath.Join(homeDir, "custom-xdg", "rail")
	if err := os.MkdirAll(customSecret, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("XDG_CONFIG_HOME", "")
	dirs, _ := homeSafeEntriesWithMasked(homeDir, []string{customSecret})
	for _, d := range dirs {
		if d == filepath.Join(homeDir, "custom-xdg") || d == customSecret {
			t.Fatalf("homeSafeEntriesWithMasked leaked custom masked path %q", d)
		}
	}
}
