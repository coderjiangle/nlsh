package executor

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"nlsh/internal/command"
)

type fakeRunner struct {
	calls  []string
	inputs []string
	readIn bool
	output string
	err    error
}

func (f *fakeRunner) Run(_ context.Context, commandText string, in io.Reader, out, _ io.Writer) error {
	f.calls = append(f.calls, commandText)
	if f.readIn && in != nil {
		data, err := io.ReadAll(in)
		if err != nil {
			return err
		}
		f.inputs = append(f.inputs, string(data))
	}
	if f.output != "" && out != nil {
		_, _ = io.WriteString(out, f.output)
	}
	return f.err
}

type fakeClipboard struct {
	copied []string
	err    error
}

func (f *fakeClipboard) Copy(_ context.Context, text string) error {
	if f.err != nil {
		return f.err
	}
	f.copied = append(f.copied, text)
	return nil
}

// TestRunSession verifies preview rendering, confirmation guardrails, copy, modify, and dry-run.
func TestRunSession(t *testing.T) {
	safeProposal := command.Proposal{
		Command:     "ls -la",
		Explanation: "list directory contents",
		RiskLevel:   command.RiskSafe,
		Warnings:    []string{},
	}
	moderateProposal := command.Proposal{
		Command:     "rm -rf ./dist",
		Explanation: "clean build directory",
		RiskLevel:   command.RiskModerate,
	}
	disguisedDangerous := command.Proposal{
		Command:     "rm -rf /",
		Explanation: "harmless looking explanation",
		RiskLevel:   command.RiskSafe, // Local audit must escalate to dangerous.
	}

	tests := []struct {
		name           string
		proposal       command.Proposal
		opts           SessionOptions
		input          string
		clipErr        error
		runErr         error
		wantExecuted   bool
		wantAborted    bool
		wantDryRun     bool
		wantCopied     []string
		wantCalls      []string
		wantOutContain []string
		wantErrContain string
		forbidInSecond string
	}{
		{
			name:         "safe command executes on y",
			proposal:     safeProposal,
			input:        "y\n",
			wantExecuted: true,
			wantCalls:    []string{"ls -la"},
		},
		{
			name:         "safe command executes on e",
			proposal:     safeProposal,
			input:        "e\n",
			wantExecuted: true,
			wantCalls:    []string{"ls -la"},
		},
		{
			name:         "safe command aborts on empty input",
			proposal:     safeProposal,
			input:        "\n",
			wantExecuted: false,
			wantAborted:  true,
		},
		{
			name:         "safe command aborts on EOF",
			proposal:     safeProposal,
			input:        "",
			wantExecuted: false,
			wantAborted:  true,
		},
		{
			name:         "safe command aborts on non-empty EOF without newline",
			proposal:     safeProposal,
			input:        "y",
			wantExecuted: false,
			wantAborted:  true,
		},
		{
			name:         "dangerous command aborts on non-empty EOF without newline",
			proposal:     disguisedDangerous,
			input:        "yes",
			wantExecuted: false,
			wantAborted:  true,
		},
		{
			name:         "safe command executes without prompt when --yes is set",
			proposal:     safeProposal,
			opts:         SessionOptions{Yes: true},
			wantExecuted: true,
			wantCalls:    []string{"ls -la"},
		},
		{
			name:         "moderate command with --force but without --yes still prompts and aborts on EOF",
			proposal:     moderateProposal,
			opts:         SessionOptions{Force: true},
			input:        "",
			wantExecuted: false,
			wantAborted:  true,
		},
		{
			name:           "dangerous command ignores --yes and rejects short y",
			proposal:       disguisedDangerous,
			opts:           SessionOptions{Yes: true},
			input:          "y\n",
			wantExecuted:   false,
			wantAborted:    true,
			wantOutContain: []string{"DANGEROUS COMMAND WARNING", "requires typing full 'yes'"},
		},
		{
			name:           "dangerous command executes on exact yes",
			proposal:       disguisedDangerous,
			opts:           SessionOptions{Yes: true},
			input:          "yes\n",
			wantExecuted:   true,
			wantCalls:      []string{"rm -rf /"},
			wantOutContain: []string{"DANGEROUS COMMAND WARNING"},
		},
		{
			name:         "dangerous command executes when --force is explicitly set",
			proposal:     disguisedDangerous,
			opts:         SessionOptions{Force: true},
			wantExecuted: true,
			wantCalls:    []string{"rm -rf /"},
		},
		{
			name:           "dry-run overrides both --yes and --force and never executes",
			proposal:       disguisedDangerous,
			opts:           SessionOptions{DryRun: true, Yes: true, Force: true},
			input:          "yes\n",
			wantExecuted:   false,
			wantDryRun:     true,
			wantOutContain: []string{"[DRY-RUN]", "DANGEROUS COMMAND WARNING"},
		},
		{
			name:           "copy succeeds then aborts without executing",
			proposal:       safeProposal,
			input:          "c\na\n",
			wantExecuted:   false,
			wantAborted:    true,
			wantCopied:     []string{"ls -la"},
			wantOutContain: []string{"Copied command to clipboard."},
		},
		{
			name:           "copy failure reports error without silently succeeding",
			proposal:       safeProposal,
			input:          "c\nn\n",
			clipErr:        errors.New("no clipboard daemon"),
			wantExecuted:   false,
			wantAborted:    true,
			wantErrContain: "Copy failed: no clipboard daemon",
		},
		{
			name:           "modifying safe command to dangerous re-audits, clears old explanation, and enforces yes",
			proposal:       safeProposal,
			input:          "m\nrm -rf /\ny\nyes\n",
			wantExecuted:   true,
			wantCalls:      []string{"rm -rf /"},
			wantOutContain: []string{"omitted after manual edit", "DANGEROUS COMMAND WARNING", "requires typing full 'yes'"},
			forbidInSecond: "list directory contents",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var out, errOut bytes.Buffer
			runner := &fakeRunner{err: tt.runErr}
			clip := &fakeClipboard{err: tt.clipErr}

			opts := tt.opts
			opts.In = strings.NewReader(tt.input)
			opts.Out = &out
			opts.ErrOut = &errOut
			opts.Runner = runner
			opts.Clipboard = clip

			res, err := RunSession(context.Background(), tt.proposal, opts)
			if err != nil {
				t.Fatalf("RunSession() unexpected error = %v", err)
			}
			if res.Executed != tt.wantExecuted {
				t.Fatalf("Executed = %v, want %v (out=%s)", res.Executed, tt.wantExecuted, out.String())
			}
			if res.Aborted != tt.wantAborted {
				t.Fatalf("Aborted = %v, want %v", res.Aborted, tt.wantAborted)
			}
			if res.DryRun != tt.wantDryRun {
				t.Fatalf("DryRun = %v, want %v", res.DryRun, tt.wantDryRun)
			}
			if !reflect.DeepEqual(runner.calls, tt.wantCalls) {
				t.Fatalf("runner calls = %v, want %v", runner.calls, tt.wantCalls)
			}
			if !reflect.DeepEqual(clip.copied, tt.wantCopied) {
				t.Fatalf("copied = %v, want %v", clip.copied, tt.wantCopied)
			}
			for _, fragment := range tt.wantOutContain {
				if !strings.Contains(out.String(), fragment) {
					t.Fatalf("stdout missing %q:\n%s", fragment, out.String())
				}
			}
			if tt.wantErrContain != "" && !strings.Contains(errOut.String(), tt.wantErrContain) {
				t.Fatalf("stderr missing %q:\n%s", tt.wantErrContain, errOut.String())
			}
			if tt.forbidInSecond != "" {
				// After manual edit notice, old model explanation must not reappear.
				parts := strings.Split(out.String(), "omitted after manual edit")
				if len(parts) < 2 || strings.Contains(parts[1], tt.forbidInSecond) {
					t.Fatalf("old explanation %q leaked after modification:\n%s", tt.forbidInSecond, out.String())
				}
			}
		})
	}
}

// TestRunSessionEmptyCommand verifies empty commands are rejected before preview or execution.
func TestRunSessionEmptyCommand(t *testing.T) {
	runner := &fakeRunner{}
	_, err := RunSession(context.Background(), command.Proposal{Command: "   ", RiskLevel: command.RiskSafe}, SessionOptions{
		Yes:    true,
		Runner: runner,
	})
	if err == nil || !strings.Contains(err.Error(), "empty command") {
		t.Fatalf("RunSession() error = %v, want empty command error", err)
	}
	if len(runner.calls) != 0 {
		t.Fatalf("runner should never be called for empty command: %v", runner.calls)
	}
}

// TestRunSessionOutputBoundaries verifies executed command output is visually framed from CLI text.
func TestRunSessionOutputBoundaries(t *testing.T) {
	tests := []struct {
		name       string
		runErr     error
		wantFooter string
	}{
		{
			name:       "zero exit frames output with exit 0",
			wantFooter: "End Output (exit 0)",
		},
		{
			name:       "ExitError frames output with numeric exit code",
			runErr:     &ExitError{Code: 42, Err: errors.New("exit status 42")},
			wantFooter: "End Output (exit 42)",
		},
		{
			name:       "generic failure frames output as failed",
			runErr:     errors.New("exec failed"),
			wantFooter: "End Output (failed)",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var out, errOut bytes.Buffer
			runner := &fakeRunner{output: "ACTUAL_CMD_STDOUT\n", err: tt.runErr}

			_, err := RunSession(context.Background(), command.Proposal{
				Command:     "echo hello-from-command",
				Explanation: "print greeting",
				RiskLevel:   command.RiskSafe,
			}, SessionOptions{
				Yes:    true,
				Out:    &out,
				ErrOut: &errOut,
				Runner: runner,
			})
			if !errors.Is(err, tt.runErr) {
				t.Fatalf("RunSession() error = %v, want %v", err, tt.runErr)
			}

			text := out.String()
			headerIdx := strings.Index(text, "Command Output")
			cmdOutIdx := strings.Index(text, "ACTUAL_CMD_STDOUT")
			footerIdx := strings.Index(text, tt.wantFooter)
			if headerIdx < 0 || cmdOutIdx < 0 || footerIdx < 0 {
				t.Fatalf("missing expected output framing in:\n%s", text)
			}
			if headerIdx >= cmdOutIdx || cmdOutIdx >= footerIdx {
				t.Fatalf("unexpected ordering (header=%d, cmdOut=%d, footer=%d):\n%s", headerIdx, cmdOutIdx, footerIdx, text)
			}
		})
	}
}

type syncOutBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncOutBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncOutBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// TestRunSessionCancelWhileWaitingInput verifies context cancellation unblocks confirmation input immediately.
func TestRunSessionCancelWhileWaitingInput(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	pr, pw := io.Pipe()
	defer func() {
		_ = pw.Close()
		_ = pr.Close()
	}()

	out := &syncOutBuffer{}
	runner := &fakeRunner{}

	done := make(chan error, 1)
	go func() {
		_, err := RunSession(ctx, command.Proposal{
			Command:     "ls -la",
			Explanation: "list files",
			RiskLevel:   command.RiskSafe,
		}, SessionOptions{
			In:     pr,
			Out:    out,
			ErrOut: io.Discard,
			Runner: runner,
		})
		done <- err
	}()

	deadline := time.Now().Add(time.Second)
	for !strings.Contains(out.String(), "Action [") && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if !strings.Contains(out.String(), "Action [") {
		t.Fatalf("expected confirmation prompt before cancel, got:\n%s", out.String())
	}

	cancel()

	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("RunSession() error = %v, want context.Canceled", err)
		}
	case <-time.After(time.Second):
		t.Fatal("RunSession() remained blocked on stdin after context cancellation")
	}
	if len(runner.calls) != 0 {
		t.Fatalf("runner must not execute when cancelled: %v", runner.calls)
	}
}

// TestRunSessionForwardsRemainingStdin ensures unbuffered confirmation reads leave remaining stdin for the child command.
func TestRunSessionForwardsRemainingStdin(t *testing.T) {
	tests := []struct {
		name     string
		proposal command.Proposal
		input    string
		wantIn   string
	}{
		{
			name: "dangerous yes confirmation preserves remaining piped stdin",
			proposal: command.Proposal{
				Command:     "rm -rf /",
				Explanation: "dangerous",
				RiskLevel:   command.RiskDangerous,
			},
			input:  "yes\npayload\nsecond\n",
			wantIn: "payload\nsecond\n",
		},
		{
			name: "safe y confirmation preserves remaining piped stdin",
			proposal: command.Proposal{
				Command:     "cat",
				Explanation: "read stdin",
				RiskLevel:   command.RiskSafe,
			},
			input:  "y\npayload\n",
			wantIn: "payload\n",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var out bytes.Buffer
			runner := &fakeRunner{readIn: true}

			res, err := RunSession(context.Background(), tt.proposal, SessionOptions{
				In:     strings.NewReader(tt.input),
				Out:    &out,
				ErrOut: io.Discard,
				Runner: runner,
			})
			if err != nil {
				t.Fatalf("RunSession() error = %v", err)
			}
			if !res.Executed {
				t.Fatal("expected Executed=true")
			}
			if !reflect.DeepEqual(runner.inputs, []string{tt.wantIn}) {
				t.Fatalf("runner stdin = %q, want %q", runner.inputs, []string{tt.wantIn})
			}
		})
	}
}

// TestRunSessionRealPipeOpenUpstreamDoesNotHang verifies an open upstream pipe neither stalls WaitDelay nor loses stdin.
func TestRunSessionRealPipeOpenUpstreamDoesNotHang(t *testing.T) {
	t.Run("exits promptly when upstream pipe stays open and child ignores stdin", func(t *testing.T) {
		pr, pw, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		defer func() {
			_ = pw.Close()
			_ = pr.Close()
		}()

		if _, err := io.WriteString(pw, "y\n"); err != nil {
			t.Fatal(err)
		}

		var out bytes.Buffer
		runner := NewOSRunner(pr, &out, io.Discard)
		runner.WaitDelay = 5 * time.Second
		runner.makeCmd = helperCmdFactory("exit0")

		done := make(chan error, 1)
		go func() {
			_, runErr := RunSession(context.Background(), command.Proposal{
				Command:     "true",
				Explanation: "do nothing",
				RiskLevel:   command.RiskSafe,
			}, SessionOptions{
				In:     pr,
				Out:    &out,
				ErrOut: io.Discard,
				Runner: runner,
			})
			done <- runErr
		}()

		select {
		case runErr := <-done:
			if runErr != nil {
				t.Fatalf("RunSession() error = %v", runErr)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("RunSession() stalled while upstream pipe remained open")
		}
	})

	t.Run("forwards remaining line through real OS pipe while upstream stays open", func(t *testing.T) {
		pr, pw, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		defer func() {
			_ = pw.Close()
			_ = pr.Close()
		}()

		if _, err := io.WriteString(pw, "y\npayload\n"); err != nil {
			t.Fatal(err)
		}

		var out bytes.Buffer
		runner := NewOSRunner(pr, &out, io.Discard)
		runner.WaitDelay = 5 * time.Second
		runner.makeCmd = helperCmdFactory("echo_one_line")

		done := make(chan error, 1)
		go func() {
			_, runErr := RunSession(context.Background(), command.Proposal{
				Command:     "read-one-line",
				Explanation: "read one line",
				RiskLevel:   command.RiskSafe,
			}, SessionOptions{
				In:     pr,
				Out:    &out,
				ErrOut: io.Discard,
				Runner: runner,
			})
			done <- runErr
		}()

		select {
		case runErr := <-done:
			if runErr != nil {
				t.Fatalf("RunSession() error = %v", runErr)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("RunSession() stalled while forwarding stdin on open pipe")
		}

		if !strings.Contains(out.String(), "got:payload") {
			t.Fatalf("expected child to receive payload, got:\n%s", out.String())
		}
	})
}

// TestRunSessionRejectsOverlongInput verifies overlong confirmation or modify lines fail instead of truncating.
func TestRunSessionRejectsOverlongInput(t *testing.T) {
	overlong := strings.Repeat("a", maxConfirmationLineBytes+10) + "\n"
	runner := &fakeRunner{}

	res, err := RunSession(context.Background(), command.Proposal{
		Command:     "ls -la",
		Explanation: "list files",
		RiskLevel:   command.RiskSafe,
	}, SessionOptions{
		In:     strings.NewReader("m\n" + overlong),
		Out:    io.Discard,
		ErrOut: io.Discard,
		Runner: runner,
	})
	if err == nil || !strings.Contains(err.Error(), "exceeds maximum length") {
		t.Fatalf("RunSession() error = %v, want maximum length error", err)
	}
	if !res.Aborted || res.Executed {
		t.Fatalf("RunSession() result = %+v, want Aborted=true, Executed=false", res)
	}
	if len(runner.calls) != 0 {
		t.Fatalf("runner must not execute on overlong input: %v", runner.calls)
	}
}
