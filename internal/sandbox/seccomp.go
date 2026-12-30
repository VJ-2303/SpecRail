package sandbox

import (
	"errors"
	"fmt"
	"io"
	"os"

	seccomp "github.com/seccomp/libseccomp-golang"
	"golang.org/x/sys/unix"
)

// Linux namespace flags rejected inside sandboxed clone(2) calls.
var blockedCloneNamespaceFlags = []uint64{
	unix.CLONE_NEWNS,
	unix.CLONE_NEWUTS,
	unix.CLONE_NEWIPC,
	unix.CLONE_NEWUSER,
	unix.CLONE_NEWPID,
	unix.CLONE_NEWNET,
	unix.CLONE_NEWCGROUP,
	unix.CLONE_NEWTIME,
}

var blockedEpermSyscalls = []string{
	"ptrace",
	"mount",
	"umount2",
	"unshare",
	"setns",
	"pivot_root",
	"kexec_load",
	"kexec_file_load",
	"bpf",
}

// BuildSeccompFilter constructs a denylist seccomp-bpf filter blocking privilege-escalation,
// mount, namespace-creation, and debugging syscalls. When blockInetSockets is true
// (used by Landlock fallback on kernels below ABI v10), IPv4/IPv6 socket(2) calls are also denied.
func BuildSeccompFilter(blockInetSockets bool) (*seccomp.ScmpFilter, error) {
	filter, err := seccomp.NewFilter(seccomp.ActAllow)
	if err != nil {
		return nil, fmt.Errorf("%w: create filter: %w", ErrSeccompFailed, err)
	}
	keep := false
	defer func() {
		if !keep {
			filter.Release()
		}
	}()

	if err := filter.SetNoNewPrivsBit(true); err != nil {
		return nil, fmt.Errorf("%w: set no_new_privs: %w", ErrSeccompFailed, err)
	}

	actEperm := seccomp.ActErrno.SetReturnCode(int16(unix.EPERM))
	actEnosys := seccomp.ActErrno.SetReturnCode(int16(unix.ENOSYS))

	for _, name := range blockedEpermSyscalls {
		sc, err := seccomp.GetSyscallFromName(name)
		if err != nil {
			if errors.Is(err, seccomp.ErrSyscallDoesNotExist) {
				continue
			}
			return nil, fmt.Errorf("%w: resolve syscall %q: %w", ErrSeccompFailed, name, err)
		}
		if err := filter.AddRule(sc, actEperm); err != nil {
			return nil, fmt.Errorf("%w: block syscall %q: %w", ErrSeccompFailed, name, err)
		}
	}

	// Return ENOSYS for clone3 so glibc/runtimes fall back to clone(), where cBPF can
	// inspect the flags bitmask in arg0.
	if clone3, err := seccomp.GetSyscallFromName("clone3"); err == nil {
		if err := filter.AddRule(clone3, actEnosys); err != nil {
			return nil, fmt.Errorf("%w: block clone3: %w", ErrSeccompFailed, err)
		}
	} else if !errors.Is(err, seccomp.ErrSyscallDoesNotExist) {
		return nil, fmt.Errorf("%w: resolve clone3: %w", ErrSeccompFailed, err)
	}

	// On both linux/amd64 and linux/arm64, clone(2) takes flags in arg0.
	// Add one masked-equality rule per namespace bit so setting ANY CLONE_NEW* flag fails.
	cloneSC, err := seccomp.GetSyscallFromName("clone")
	if err != nil && !errors.Is(err, seccomp.ErrSyscallDoesNotExist) {
		return nil, fmt.Errorf("%w: resolve clone: %w", ErrSeccompFailed, err)
	}
	if err == nil {
		for _, flag := range blockedCloneNamespaceFlags {
			cond, err := seccomp.MakeCondition(0, seccomp.CompareMaskedEqual, flag, flag)
			if err != nil {
				return nil, fmt.Errorf("%w: clone condition %#x: %w", ErrSeccompFailed, flag, err)
			}
			if err := filter.AddRuleConditional(cloneSC, actEperm, []seccomp.ScmpCondition{cond}); err != nil {
				return nil, fmt.Errorf("%w: block clone flag %#x: %w", ErrSeccompFailed, flag, err)
			}
		}
	}

	if blockInetSockets {
		socketSC, err := seccomp.GetSyscallFromName("socket")
		if err != nil {
			return nil, fmt.Errorf("%w: resolve socket: %w", ErrSeccompFailed, err)
		}
		for _, domain := range []uint64{unix.AF_INET, unix.AF_INET6} {
			cond, err := seccomp.MakeCondition(0, seccomp.CompareEqual, domain)
			if err != nil {
				return nil, fmt.Errorf("%w: socket condition %d: %w", ErrSeccompFailed, domain, err)
			}
			if err := filter.AddRuleConditional(socketSC, actEperm, []seccomp.ScmpCondition{cond}); err != nil {
				return nil, fmt.Errorf("%w: block socket domain %d: %w", ErrSeccompFailed, domain, err)
			}
		}
	}

	keep = true
	return filter, nil
}

// ExportSeccompMemFD exports filter's compiled BPF program into an anonymous memfd
// positioned at offset 0 for passing to `bwrap --add-seccomp-fd`.
func ExportSeccompMemFD(filter *seccomp.ScmpFilter) (*os.File, error) {
	if filter == nil {
		return nil, fmt.Errorf("%w: nil seccomp filter", ErrSeccompFailed)
	}
	fd, err := unix.MemfdCreate("rail-seccomp", unix.MFD_CLOEXEC)
	if err != nil {
		return nil, fmt.Errorf("%w: memfd_create: %w", ErrSeccompFailed, err)
	}
	f := os.NewFile(uintptr(fd), "rail-seccomp")
	if err := filter.ExportBPF(f); err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("%w: export BPF: %w", ErrSeccompFailed, err)
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("%w: rewind memfd: %w", ErrSeccompFailed, err)
	}
	return f, nil
}
