package executor

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"

	"nlsh/internal/command"
	"nlsh/internal/safety"
)

const maxConfirmationLineBytes = 64 * 1024

// ShellRunner executes an approved shell command with attached standard streams.
type ShellRunner interface {
	Run(ctx context.Context, commandText string, in io.Reader, out, errOut io.Writer) error
}

// ClipboardWriter copies a command string to the host clipboard.
type ClipboardWriter interface {
	Copy(ctx context.Context, text string) error
}

// SessionOptions configures preview, confirmation guardrails, and execution dependencies.
type SessionOptions struct {
	Yes       bool
	Force     bool
	DryRun    bool
	In        io.Reader
	Out       io.Writer
	ErrOut    io.Writer
	Runner    ShellRunner
	Clipboard ClipboardWriter
}

// SessionResult summarizes the outcome of a preview and confirmation session.
type SessionResult struct {
	Proposal command.Proposal
	Executed bool
	Aborted  bool
	DryRun   bool
	Copied   bool
	Modified bool
}

// RunSession audits, previews, confirms, and optionally executes a proposed command.
func RunSession(ctx context.Context, proposal command.Proposal, opts SessionOptions) (SessionResult, error) {
	if ctx == nil {
		return SessionResult{}, errors.New("execution session requires non-nil context")
	}
	if err := ctx.Err(); err != nil {
		return SessionResult{}, fmt.Errorf("execution session aborted: %w", err)
	}

	in := opts.In
	if in == nil {
		in = strings.NewReader("")
	}
	out := opts.Out
	if out == nil {
		out = io.Discard
	}
	errOut := opts.ErrOut
	if errOut == nil {
		errOut = io.Discard
	}

	// Re-run static auditing as a defense-in-depth gate before any preview or execution.
	audited, _ := safety.AuditProposal(proposal)
	if strings.TrimSpace(audited.Command) == "" {
		return SessionResult{}, errors.New("cannot preview or execute an empty command")
	}

	if err := RenderPreview(out, PreviewData{Proposal: audited, DryRun: opts.DryRun}); err != nil {
		return SessionResult{}, err
	}

	if opts.DryRun {
		return SessionResult{
			Proposal: audited,
			DryRun:   true,
		}, nil
	}

	if canAutoExecute(audited.RiskLevel, opts.Yes, opts.Force) {
		if err := runApprovedCommand(ctx, opts.Runner, audited.Command, in, out, errOut); err != nil {
			return SessionResult{Proposal: audited, Executed: true}, err
		}
		return SessionResult{Proposal: audited, Executed: true}, nil
	}

	var copied, modified bool

	for {
		if err := ctx.Err(); err != nil {
			return SessionResult{Proposal: audited, Aborted: true, Copied: copied, Modified: modified}, fmt.Errorf("confirmation aborted: %w", err)
		}

		if err := writeActionPrompt(out, audited.RiskLevel); err != nil {
			return SessionResult{}, err
		}

		line, eof, err := readLine(ctx, in)
		if err != nil {
			return SessionResult{Proposal: audited, Aborted: true, Copied: copied, Modified: modified}, err
		}
		if eof {
			if err := writeLine(out, "Aborted (EOF)."); err != nil {
				return SessionResult{}, err
			}
			return SessionResult{Proposal: audited, Aborted: true, Copied: copied, Modified: modified}, nil
		}

		choice := strings.TrimSpace(line)
		if choice == "" {
			if err := writeLine(out, "Aborted."); err != nil {
				return SessionResult{}, err
			}
			return SessionResult{Proposal: audited, Aborted: true, Copied: copied, Modified: modified}, nil
		}

		lower := strings.ToLower(choice)
		switch lower {
		case "a", "abort", "n", "no", "q", "quit":
			if err := writeLine(out, "Aborted."); err != nil {
				return SessionResult{}, err
			}
			return SessionResult{Proposal: audited, Aborted: true, Copied: copied, Modified: modified}, nil

		case "c", "copy":
			if opts.Clipboard == nil {
				if err := writeLine(errOut, "Copy unavailable: clipboard is not configured."); err != nil {
					return SessionResult{}, err
				}
				continue
			}
			if err := opts.Clipboard.Copy(ctx, audited.Command); err != nil {
				if writeErr := writeLine(errOut, fmt.Sprintf("Copy failed: %v", err)); writeErr != nil {
					return SessionResult{}, writeErr
				}
				continue
			}
			copied = true
			if err := writeLine(out, "Copied command to clipboard."); err != nil {
				return SessionResult{}, err
			}
			continue

		case "m", "modify":
			if _, err := io.WriteString(out, "New command: "); err != nil {
				return SessionResult{}, fmt.Errorf("write modify prompt: %w", err)
			}
			newLine, editEOF, err := readLine(ctx, in)
			if err != nil {
				return SessionResult{Proposal: audited, Aborted: true, Copied: copied, Modified: modified}, err
			}
			if editEOF {
				if err := writeLine(out, "Aborted (EOF)."); err != nil {
					return SessionResult{}, err
				}
				return SessionResult{Proposal: audited, Aborted: true, Copied: copied, Modified: modified}, nil
			}
			edited := strings.TrimSpace(newLine)
			if edited == "" {
				if err := writeLine(errOut, "Modified command cannot be empty."); err != nil {
					return SessionResult{}, err
				}
				continue
			}

			// Discard the original model explanation and re-audit the edited command from scratch.
			audited, _ = safety.AuditProposal(command.Proposal{
				Command:   edited,
				RiskLevel: command.RiskSafe,
			})
			modified = true
			if err := RenderPreview(out, PreviewData{Proposal: audited, Modified: true}); err != nil {
				return SessionResult{}, err
			}
			continue
		}

		if audited.RiskLevel == command.RiskDangerous {
			if choice == "yes" {
				if err := runApprovedCommand(ctx, opts.Runner, audited.Command, in, out, errOut); err != nil {
					return SessionResult{Proposal: audited, Executed: true, Copied: copied, Modified: modified}, err
				}
				return SessionResult{Proposal: audited, Executed: true, Copied: copied, Modified: modified}, nil
			}
			if err := writeLine(out, "Dangerous command requires typing full 'yes' to execute."); err != nil {
				return SessionResult{}, err
			}
			continue
		}

		if lower == "y" || lower == "yes" || lower == "e" || lower == "exec" || lower == "execute" {
			if err := runApprovedCommand(ctx, opts.Runner, audited.Command, in, out, errOut); err != nil {
				return SessionResult{Proposal: audited, Executed: true, Copied: copied, Modified: modified}, err
			}
			return SessionResult{Proposal: audited, Executed: true, Copied: copied, Modified: modified}, nil
		}

		if err := writeLine(out, "Unrecognized input. Use Y/e to execute, c to copy, m to modify, or n/a to abort."); err != nil {
			return SessionResult{}, err
		}
	}
}

// canAutoExecute reports whether confirmation can be bypassed for the given risk and flags.
func canAutoExecute(risk command.RiskLevel, yes, force bool) bool {
	switch risk {
	case command.RiskSafe, command.RiskModerate:
		// --force does not bypass normal confirmation when --yes is not set.
		return yes
	case command.RiskDangerous:
		// --yes is ignored for dangerous commands; only --force bypasses interactive confirmation.
		return force
	default:
		return false
	}
}

// runApprovedCommand frames command output with dividers and runs the approved shell command.
func runApprovedCommand(ctx context.Context, runner ShellRunner, commandText string, in io.Reader, out, errOut io.Writer) error {
	if runner == nil {
		return errors.New("shell runner is not configured")
	}
	if err := RenderOutputHeader(out); err != nil {
		return err
	}
	runErr := runner.Run(ctx, commandText, in, out, errOut)
	if footerErr := RenderOutputFooter(out, runErr); footerErr != nil && runErr == nil {
		return footerErr
	}
	return runErr
}

// writeActionPrompt writes the risk-appropriate interactive confirmation prompt to out.
func writeActionPrompt(out io.Writer, risk command.RiskLevel) error {
	var prompt string
	if risk == command.RiskDangerous {
		prompt = "Action [type 'yes' to execute / (C)opy / (M)odify / (A)bort]: "
	} else {
		prompt = "Action [Y/n | (E)xecute / (C)opy / (M)odify / (A)bort]: "
	}
	if _, err := io.WriteString(out, prompt); err != nil {
		return fmt.Errorf("write confirmation prompt: %w", err)
	}
	return nil
}

// writeLine writes msg followed by a newline to out.
func writeLine(out io.Writer, msg string) error {
	if _, err := io.WriteString(out, msg+"\n"); err != nil {
		return fmt.Errorf("write message: %w", err)
	}
	return nil
}

// readLineResult carries the outcome of an asynchronous single-line stdin read.
type readLineResult struct {
	line string
	eof  bool
	err  error
}

// readLine reads one newline-terminated line without buffering ahead, aborting on EOF, overflow, or cancel.
// If ctx is cancelled while in.Read is blocked on an uncloseable stream (such as process stdin),
// readLine returns promptly and leaves the reader goroutine to unwind when the stream closes or exits.
func readLine(ctx context.Context, in io.Reader) (string, bool, error) {
	if err := ctx.Err(); err != nil {
		return "", false, fmt.Errorf("read input aborted: %w", err)
	}

	ch := make(chan readLineResult, 1)
	go func() {
		var lineBuf strings.Builder
		var buf [1]byte

		for {
			n, err := in.Read(buf[:])
			if n > 0 {
				if buf[0] == '\n' {
					ch <- readLineResult{line: strings.TrimRight(lineBuf.String(), "\r")}
					return
				}
				if lineBuf.Len() >= maxConfirmationLineBytes {
					ch <- readLineResult{
						err: fmt.Errorf("confirmation input exceeds maximum length of %d bytes", maxConfirmationLineBytes),
					}
					return
				}
				lineBuf.WriteByte(buf[0])
			}
			if err != nil {
				if errors.Is(err, io.EOF) {
					// Truncated input without a completing newline is treated as EOF and never executes.
					ch <- readLineResult{eof: true}
					return
				}
				ch <- readLineResult{err: fmt.Errorf("read confirmation input: %w", err)}
				return
			}
		}
	}()

	select {
	case <-ctx.Done():
		return "", false, fmt.Errorf("read input aborted: %w", ctx.Err())
	case res := <-ch:
		return res.line, res.eof, res.err
	}
}
