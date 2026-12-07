package executor

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// TestHelperProcess runs inside a re-execed test binary to simulate subprocess stdio, exit codes, and cancellation.
func TestHelperProcess(t *testing.T) {
	if os.Getenv("GO_WANT_HELPER_PROCESS") != "1" {
		return
	}

	mode := os.Getenv("NLSH_TEST_MODE")
	switch mode {
	case "echo":
		inBytes, _ := io.ReadAll(os.Stdin)
		fmt.Printf("stdout:%s", strings.TrimSpace(string(inBytes)))
		fmt.Fprint(os.Stderr, "stderr:ok")
		os.Exit(0)
	case "exit42":
		os.Exit(42)
	case "sleep":
		time.Sleep(10 * time.Second)
		os.Exit(0)
	default:
		os.Exit(1)
	}
}

func helperCmdFactory(mode string) func(ctx context.Context, shell, commandText string) *exec.Cmd {
	return func(ctx context.Context, _, _ string) *exec.Cmd {
		cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestHelperProcess$")
		cmd.Env = append(os.Environ(), "GO_WANT_HELPER_PROCESS=1", "NLSH_TEST_MODE="+mode)
		return cmd
	}
}

// TestOSRunner verifies stdio passthrough, exit code propagation, and cancellation termination.
func TestOSRunner(t *testing.T) {
	t.Run("passes through stdin, stdout, and stderr", func(t *testing.T) {
		var out, errOut bytes.Buffer
		runner := NewOSRunner(strings.NewReader("hello\n"), &out, &errOut)
		runner.makeCmd = helperCmdFactory("echo")

		if err := runner.Execute(context.Background(), "simulated"); err != nil {
			t.Fatalf("Execute() error = %v", err)
		}
		if out.String() != "stdout:hello" {
			t.Fatalf("stdout = %q, want %q", out.String(), "stdout:hello")
		}
		if errOut.String() != "stderr:ok" {
			t.Fatalf("stderr = %q, want %q", errOut.String(), "stderr:ok")
		}
	})

	t.Run("propagates non-zero exit status via ExitError", func(t *testing.T) {
		runner := NewOSRunner(strings.NewReader(""), io.Discard, io.Discard)
		runner.makeCmd = helperCmdFactory("exit42")

		err := runner.Execute(context.Background(), "simulated")
		var exitErr *ExitError
		if !errors.As(err, &exitErr) {
			t.Fatalf("Execute() error = %v, want *ExitError", err)
		}
		if exitErr.Code != 42 {
			t.Fatalf("ExitError.Code = %d, want 42", exitErr.Code)
		}
	})

	t.Run("cancellation terminates subprocess promptly", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Millisecond)
		defer cancel()

		runner := NewOSRunner(strings.NewReader(""), io.Discard, io.Discard)
		runner.makeCmd = helperCmdFactory("sleep")

		start := time.Now()
		err := runner.Execute(ctx, "simulated")
		elapsed := time.Since(start)

		if err == nil || !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("Execute() error = %v, want DeadlineExceeded", err)
		}
		if elapsed > 3*time.Second {
			t.Fatalf("cancellation took too long: %v", elapsed)
		}
	})
}
