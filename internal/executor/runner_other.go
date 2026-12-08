//go:build !unix && !windows

package executor

import (
	"io"
	"os/exec"
)

// prepareProcessTree is a no-op fallback on platforms without custom process-group isolation.
func prepareProcessTree(_ *exec.Cmd, _ io.Reader) func() {
	return func() {}
}

// exitCodeFromError returns a non-negative exit status derived from exitErr.
func exitCodeFromError(exitErr *exec.ExitError) int {
	if code := exitErr.ExitCode(); code >= 0 {
		return code
	}
	return 1
}
