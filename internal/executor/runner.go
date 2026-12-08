package executor

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"time"
)

const defaultWaitDelay = 2 * time.Second

// ExitError wraps a non-zero exit status returned by an executed child process.
type ExitError struct {
	Code int
	Err  error
}

// Error returns a human-readable description including the process exit code.
func (e *ExitError) Error() string {
	return fmt.Sprintf("command exited with status %d: %v", e.Code, e.Err)
}

// Unwrap returns the underlying execution error for errors.Is/As inspection.
func (e *ExitError) Unwrap() error {
	return e.Err
}

// OSRunner executes confirmed commands in a shell subprocess with stdio passthrough and cancellation.
type OSRunner struct {
	Shell     string
	WaitDelay time.Duration
	In        io.Reader
	Out       io.Writer
	ErrOut    io.Writer
	makeCmd   func(ctx context.Context, shell, commandText string) *exec.Cmd
}

// NewOSRunner creates an OSRunner wired to the provided standard streams.
func NewOSRunner(in io.Reader, out, errOut io.Writer) *OSRunner {
	return &OSRunner{
		WaitDelay: defaultWaitDelay,
		In:        in,
		Out:       out,
		ErrOut:    errOut,
	}
}

// Execute implements cli.Executor using the runner's configured streams.
func (r *OSRunner) Execute(ctx context.Context, commandText string) error {
	return r.Run(ctx, commandText, r.In, r.Out, r.ErrOut)
}

// Run executes commandText in the user's shell, passing through streams, exit codes, and cancellation.
func (r *OSRunner) Run(ctx context.Context, commandText string, in io.Reader, out, errOut io.Writer) error {
	if ctx == nil {
		return errors.New("command execution requires non-nil context")
	}
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("command execution cancelled: %w", err)
	}
	if strings.TrimSpace(commandText) == "" {
		return errors.New("cannot execute empty command")
	}

	shell := strings.TrimSpace(r.Shell)
	if shell == "" {
		shell = strings.TrimSpace(os.Getenv("SHELL"))
	}
	if shell == "" {
		shell = "/bin/sh"
	}

	var cmd *exec.Cmd
	if r.makeCmd != nil {
		cmd = r.makeCmd(ctx, shell, commandText)
	} else {
		cmd = exec.CommandContext(ctx, shell, "-c", commandText)
	}

	cmd.Stdin = in
	cmd.Stdout = out
	cmd.Stderr = errOut

	waitDelay := r.WaitDelay
	if waitDelay <= 0 {
		waitDelay = defaultWaitDelay
	}
	cmd.WaitDelay = waitDelay

	cleanup := prepareProcessTree(cmd, in)
	defer cleanup()

	if err := cmd.Run(); err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return fmt.Errorf("command execution cancelled: %w", ctxErr)
		}
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			return &ExitError{Code: exitCodeFromError(exitErr), Err: err}
		}
		return fmt.Errorf("execute command: %w", err)
	}
	return nil
}
