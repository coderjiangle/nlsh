//go:build windows

package executor

import (
	"io"
	"os/exec"
	"strconv"
)

// prepareProcessTree configures cancellation to terminate the entire child process tree on Windows.
func prepareProcessTree(cmd *exec.Cmd, _ io.Reader) func() {
	cmd.Cancel = func() error {
		if cmd.Process == nil {
			return nil
		}
		if err := exec.Command("taskkill", "/T", "/F", "/PID", strconv.Itoa(cmd.Process.Pid)).Run(); err != nil {
			return cmd.Process.Kill()
		}
		return nil
	}
	return func() {}
}

// exitCodeFromError returns a non-negative exit status derived from exitErr.
func exitCodeFromError(exitErr *exec.ExitError) int {
	if code := exitErr.ExitCode(); code >= 0 {
		return code
	}
	return 1
}
