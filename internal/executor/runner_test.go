package executor

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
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
	case "exit0":
		os.Exit(0)
	case "echo_one_line":
		line, _ := bufio.NewReader(os.Stdin).ReadString('\n')
		fmt.Printf("got:%s", strings.TrimSpace(line))
		os.Exit(0)
	case "exit42":
		os.Exit(42)
	case "sleep":
		time.Sleep(10 * time.Second)
		os.Exit(0)
	case "spawn_tree":
		child := exec.Command(os.Args[0], "-test.run=^TestHelperProcess$")
		child.Env = append(os.Environ(), "GO_WANT_HELPER_PROCESS=1", "NLSH_TEST_MODE=grandchild_sleep")
		childOut, err := child.StdoutPipe()
		if err != nil {
			os.Exit(2)
		}
		if err := child.Start(); err != nil {
			os.Exit(3)
		}
		addrLine, err := bufio.NewReader(childOut).ReadString('\n')
		if err != nil {
			os.Exit(4)
		}
		fmt.Print(addrLine)
		_ = child.Wait()
		os.Exit(0)
	case "grandchild_sleep":
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			os.Exit(5)
		}
		fmt.Println(ln.Addr().String())
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			_ = conn.Close()
		}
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

// TestOSRunnerKillsProcessTree verifies cancelling a command kills spawned grandchild processes too.
func TestOSRunnerKillsProcessTree(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	pr, pw := io.Pipe()
	defer func() {
		_ = pr.Close()
		_ = pw.Close()
	}()

	runner := NewOSRunner(strings.NewReader(""), pw, io.Discard)
	runner.makeCmd = helperCmdFactory("spawn_tree")

	runDone := make(chan error, 1)
	go func() {
		err := runner.Execute(ctx, "simulated")
		_ = pw.Close()
		runDone <- err
	}()

	addrLine, err := bufio.NewReader(pr).ReadString('\n')
	if err != nil {
		t.Fatalf("failed reading grandchild address: %v", err)
	}
	addr := strings.TrimSpace(addrLine)

	// Confirm grandchild is actively listening before cancellation.
	conn, err := net.DialTimeout("tcp", addr, time.Second)
	if err != nil {
		t.Fatalf("grandchild listener %s not reachable before cancel: %v", addr, err)
	}
	_ = conn.Close()

	cancel()

	select {
	case runErr := <-runDone:
		if !errors.Is(runErr, context.Canceled) {
			t.Fatalf("Execute() error = %v, want context.Canceled", runErr)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Execute() did not return promptly after cancellation")
	}

	// Verify the grandchild listener closed (meaning the grandchild process itself was terminated).
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		c, dialErr := net.DialTimeout("tcp", addr, 100*time.Millisecond)
		if dialErr != nil {
			return
		}
		_ = c.Close()
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("grandchild process remained alive at %s after parent cancellation", addr)
}
