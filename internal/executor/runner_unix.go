//go:build unix

package executor

import (
	"errors"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"syscall"

	"golang.org/x/sys/unix"
)

// prepareProcessTree isolates the child in its own process group and kills the group on cancellation.
func prepareProcessTree(cmd *exec.Cmd, in io.Reader) func() {
	attr := &syscall.SysProcAttr{Setpgid: true}
	restoreTTY := func() {}

	if f, ok := in.(*os.File); ok {
		if info, err := f.Stat(); err == nil && (info.Mode()&os.ModeCharDevice) != 0 {
			fd := int(f.Fd())
			nlshPgid := syscall.Getpgrp()
			if fgPgid, err := unix.IoctlGetInt(fd, unix.TIOCGPGRP); err == nil && fgPgid == nlshPgid {
				attr.Foreground = true
				attr.Ctty = fd
				restoreTTY = func() {
					// Ignore SIGTTOU while restoring nlsh as the foreground terminal process group.
					signal.Ignore(syscall.SIGTTOU)
					_ = unix.IoctlSetPointerInt(fd, unix.TIOCSPGRP, nlshPgid) // Best-effort TTY restoration on exit.
					signal.Reset(syscall.SIGTTOU)
				}
			}
		}
	}

	cmd.SysProcAttr = attr
	cmd.Cancel = func() error {
		if cmd.Process == nil {
			return nil
		}
		// Negative PID signals every process in the child's process group, including grandchildren.
		if err := syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL); err != nil && !errors.Is(err, syscall.ESRCH) {
			return cmd.Process.Kill()
		}
		return nil
	}
	return restoreTTY
}

// exitCodeFromError maps a child exit error to a POSIX status code (128+signal on signal termination).
func exitCodeFromError(exitErr *exec.ExitError) int {
	if code := exitErr.ExitCode(); code >= 0 {
		return code
	}
	if status, ok := exitErr.Sys().(syscall.WaitStatus); ok && status.Signaled() {
		return 128 + int(status.Signal())
	}
	return 1
}
