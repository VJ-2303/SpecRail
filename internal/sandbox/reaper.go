package sandbox

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

const (
	defaultKillGrace    = 2 * time.Second
	postKillWaitTimeout = 2 * time.Second
	postCloseWaitGrace  = 500 * time.Millisecond
	truncMarker         = "\n... [output truncated] ...\n"
)

type limitedBuffer struct {
	mu        sync.Mutex
	head      []byte
	headLimit int
	tail      []byte
	tailLimit int
	tailPos   int
	tailLen   int
	truncated bool
}

func newLimitedBuffer(limit int) *limitedBuffer {
	if limit <= 0 {
		limit = DefaultMaxOutputBytes
	}
	headLimit := limit / 4
	tailLimit := limit - headLimit
	return &limitedBuffer{
		headLimit: headLimit,
		tailLimit: tailLimit,
	}
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()

	origLen := len(p)
	if len(p) == 0 {
		return 0, nil
	}
	if rem := b.headLimit - len(b.head); rem > 0 {
		take := min(rem, len(p))
		b.head = append(b.head, p[:take]...)
		p = p[take:]
	}
	if len(p) == 0 {
		return origLen, nil
	}
	if b.tailLimit <= 0 {
		b.truncated = true
		return origLen, nil
	}
	if len(b.tail) < b.tailLimit {
		rem := b.tailLimit - len(b.tail)
		take := min(rem, len(p))
		b.tail = append(b.tail, p[:take]...)
		b.tailLen = len(b.tail)
		p = p[take:]
		if len(p) == 0 {
			return origLen, nil
		}
		b.tailPos = 0
	}
	b.truncated = true
	if len(p) >= b.tailLimit {
		copy(b.tail, p[len(p)-b.tailLimit:])
		b.tailPos = 0
		b.tailLen = b.tailLimit
		return origLen, nil
	}
	first := min(b.tailLimit-b.tailPos, len(p))
	copy(b.tail[b.tailPos:], p[:first])
	if first < len(p) {
		copy(b.tail, p[first:])
	}
	b.tailPos = (b.tailPos + len(p)) % b.tailLimit
	return origLen, nil
}

func (b *limitedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()

	var out strings.Builder
	out.Grow(len(b.head) + b.tailLen + len(truncMarker))
	out.Write(b.head)
	if b.truncated {
		out.WriteString(truncMarker)
	}
	if b.tailLen > 0 {
		if !b.truncated || b.tailPos == 0 {
			out.Write(b.tail[:b.tailLen])
		} else {
			out.Write(b.tail[b.tailPos:])
			out.Write(b.tail[:b.tailPos])
		}
	}
	return out.String()
}

type startRequest struct {
	cmd  *exec.Cmd
	resp chan error
}

type execOutcome struct {
	exitCode  int
	stdout    string
	stderr    string
	timedOut  bool
	oomKilled bool
	signal    string
	duration  time.Duration
	err       error
}

// reaper owns a single permanently-pinned OS thread used to spawn all sandboxed
// child processes so PR_SET_PDEATHSIG(SIGKILL) only fires when the reaper/parent
// dies, never when an ephemeral Go worker-pool thread exits.
type reaper struct {
	startCh   chan startRequest
	wg        sync.WaitGroup
	closeOnce sync.Once
	doneCh    chan struct{}
	killGrace time.Duration
	mu        sync.Mutex
	closed    bool
}

func newReaper(killGrace time.Duration) *reaper {
	if killGrace <= 0 {
		killGrace = defaultKillGrace
	}
	r := &reaper{
		startCh:   make(chan startRequest),
		doneCh:    make(chan struct{}),
		killGrace: killGrace,
	}
	go r.loop()
	return r
}

func (r *reaper) loop() {
	// Deliberately never call runtime.UnlockOSThread: on return, Go terminates this
	// thread rather than reusing it, keeping Pdeathsig semantics exact for all children.
	runtime.LockOSThread()
	defer close(r.doneCh)

	for req := range r.startCh {
		req.resp <- req.cmd.Start()
	}
}

func (r *reaper) Close() error {
	r.closeOnce.Do(func() {
		r.mu.Lock()
		r.closed = true
		r.mu.Unlock()
		// Wait for all active children to finish/be reaped before shutting down the
		// pinned OS thread so exiting the thread never triggers a premature Pdeathsig.
		r.wg.Wait()
		close(r.startCh)
		<-r.doneCh
	})
	return nil
}

func (r *reaper) run(ctx context.Context, cmd *exec.Cmd, timeout time.Duration, maxOutputBytes int, onStarted func()) (execOutcome, error) {
	cleanupStarted := func() {
		if onStarted != nil {
			fn := onStarted
			onStarted = nil
			fn()
		}
	}
	defer cleanupStarted()

	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return execOutcome{exitCode: -1}, fmt.Errorf("%w: sandbox reaper is closed", ErrSandboxUnavailable)
	}
	r.wg.Add(1)
	r.mu.Unlock()
	defer r.wg.Done()

	if err := ctx.Err(); err != nil {
		return execOutcome{exitCode: -1, err: err}, err
	}

	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{}
	}
	cmd.SysProcAttr.Setpgid = true
	cmd.SysProcAttr.Pdeathsig = unix.SIGKILL

	stdoutPipe, err := cmd.StdoutPipe()
	if err != nil {
		return execOutcome{exitCode: -1}, fmt.Errorf("create stdout pipe: %w", err)
	}
	stderrPipe, err := cmd.StderrPipe()
	if err != nil {
		_ = stdoutPipe.Close()
		return execOutcome{exitCode: -1}, fmt.Errorf("create stderr pipe: %w", err)
	}

	outBuf := newLimitedBuffer(maxOutputBytes)
	errBuf := newLimitedBuffer(maxOutputBytes)

	runCtx := ctx
	var cancel context.CancelFunc
	timedOut := false
	if timeout > 0 {
		runCtx, cancel = context.WithTimeout(ctx, timeout)
		defer cancel()
	}

	startTime := time.Now()
	respCh := make(chan error, 1)
	r.startCh <- startRequest{cmd: cmd, resp: respCh}
	startErr := <-respCh
	cleanupStarted()
	if startErr != nil {
		_ = stdoutPipe.Close()
		_ = stderrPipe.Close()
		return execOutcome{exitCode: -1}, fmt.Errorf("start process: %w", startErr)
	}

	pgid := cmd.Process.Pid

	var copyWG sync.WaitGroup
	copyWG.Add(2)
	go func() {
		defer copyWG.Done()
		_, _ = io.Copy(outBuf, stdoutPipe)
	}()
	go func() {
		defer copyWG.Done()
		_, _ = io.Copy(errBuf, stderrPipe)
	}()

	waitCh := make(chan error, 1)
	go func() {
		copyWG.Wait()
		waitCh <- cmd.Wait()
	}()

	var waitErr error
	select {
	case waitErr = <-waitCh:
		// Child exited and all pipe output drained.
	case <-runCtx.Done():
		if errors.Is(runCtx.Err(), context.DeadlineExceeded) && ctx.Err() == nil {
			timedOut = true
		}
		// Graceful process-group termination: SIGTERM -> grace -> SIGKILL -> reap.
		killProcessGroup(pgid, unix.SIGTERM)
		var done bool
		if waitErr, done = waitOrTimeout(waitCh, r.killGrace); !done {
			killProcessGroup(pgid, unix.SIGKILL)
			if waitErr, done = waitOrTimeout(waitCh, postKillWaitTimeout); !done {
				// A detached grandchild may still hold stdout/stderr open; close the
				// read ends so copy goroutines unblock and cmd.Wait() can reap the child.
				_ = stdoutPipe.Close()
				_ = stderrPipe.Close()
				if waitErr, done = waitOrTimeout(waitCh, postCloseWaitGrace); !done {
					waitErr = fmt.Errorf("process group %d did not exit within %v after SIGKILL", pgid, postKillWaitTimeout+postCloseWaitGrace)
				}
			}
		}
	}

	duration := time.Since(startTime)
	outcome := execOutcome{
		stdout:   outBuf.String(),
		stderr:   errBuf.String(),
		timedOut: timedOut,
		duration: duration,
	}

	if waitErr == nil {
		outcome.exitCode = 0
		return outcome, nil
	}

	var exitErr *exec.ExitError
	if errors.As(waitErr, &exitErr) {
		outcome.exitCode = exitErr.ExitCode()
		if ws, ok := exitErr.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
			sig := ws.Signal()
			outcome.signal = sig.String()
			if outcome.exitCode < 0 {
				outcome.exitCode = 128 + int(sig)
			}
			if sig == unix.SIGKILL && !timedOut && ctx.Err() == nil {
				outcome.oomKilled = true
			}
		} else if outcome.exitCode == 137 && !timedOut && ctx.Err() == nil {
			outcome.oomKilled = true
		}
		return outcome, nil
	}

	outcome.exitCode = -1
	outcome.err = waitErr
	return outcome, waitErr
}

func waitOrTimeout(ch <-chan error, d time.Duration) (error, bool) {
	t := time.NewTimer(d)
	select {
	case err := <-ch:
		if !t.Stop() {
			<-t.C
		}
		return err, true
	case <-t.C:
		return nil, false
	}
}

func killProcessGroup(pgid int, sig syscall.Signal) {
	if pgid <= 0 {
		return
	}
	_ = unix.Kill(-pgid, sig)
}
