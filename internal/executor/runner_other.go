//go:build !unix && !windows

package executor

import (
	"io"
	"os/exec"
)

func prepareProcessTree(_ *exec.Cmd, _ io.Reader) func() {
	return func() {}
}
