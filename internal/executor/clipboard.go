package executor

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strings"
)

// clipboardCandidate describes a platform clipboard CLI binary and its invocation arguments.
type clipboardCandidate struct {
	bin  string
	args []string
}

// OSClipboard copies text via platform clipboard utilities resolved lazily on demand.
type OSClipboard struct {
	goos     string
	getenv   func(string) string
	lookPath func(string) (string, error)
	runCopy  func(ctx context.Context, bin string, args []string, text string) error
}

// NewOSClipboard constructs a clipboard writer with lazy OS utility lookup.
func NewOSClipboard() *OSClipboard {
	return &OSClipboard{
		goos:     runtime.GOOS,
		getenv:   os.Getenv,
		lookPath: exec.LookPath,
		runCopy:  runClipboardCommand,
	}
}

// Copy writes text to the host clipboard or returns an actionable error when unavailable.
func (c *OSClipboard) Copy(ctx context.Context, text string) error {
	if ctx == nil {
		return errors.New("clipboard copy requires non-nil context")
	}
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("clipboard copy cancelled: %w", err)
	}

	candidates, err := c.candidatesForOS()
	if err != nil {
		return err
	}

	names := make([]string, 0, len(candidates))
	for _, cand := range candidates {
		names = append(names, cand.bin)
		if _, err := c.lookPath(cand.bin); err != nil {
			continue
		}
		if err := c.runCopy(ctx, cand.bin, cand.args, text); err != nil {
			return fmt.Errorf("clipboard copy failed (%s): %w", cand.bin, err)
		}
		return nil
	}

	return fmt.Errorf("clipboard unavailable: none of [%s] found in PATH", strings.Join(names, ", "))
}

// candidatesForOS returns ordered clipboard utilities available for the active OS and display session.
func (c *OSClipboard) candidatesForOS() ([]clipboardCandidate, error) {
	switch c.goos {
	case "linux":
		wayland := strings.TrimSpace(c.getenv("WAYLAND_DISPLAY")) != ""
		x11 := strings.TrimSpace(c.getenv("DISPLAY")) != ""
		var candidates []clipboardCandidate
		if wayland {
			candidates = append(candidates, clipboardCandidate{bin: "wl-copy"})
		}
		if x11 {
			candidates = append(candidates,
				clipboardCandidate{bin: "xclip", args: []string{"-selection", "clipboard"}},
				clipboardCandidate{bin: "xsel", args: []string{"--clipboard", "--input"}},
			)
		}
		if len(candidates) == 0 {
			return nil, errors.New("clipboard unavailable: neither WAYLAND_DISPLAY nor DISPLAY is set")
		}
		return candidates, nil
	case "darwin":
		return []clipboardCandidate{{bin: "pbcopy"}}, nil
	case "windows":
		return []clipboardCandidate{{bin: "clip"}}, nil
	default:
		return nil, fmt.Errorf("clipboard unavailable on unsupported OS %q", c.goos)
	}
}

// runClipboardCommand executes a host clipboard binary with text passed on stdin.
func runClipboardCommand(ctx context.Context, bin string, args []string, text string) error {
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Stdin = strings.NewReader(text)
	var errBuf bytes.Buffer
	cmd.Stderr = &errBuf
	if err := cmd.Run(); err != nil {
		if msg := strings.TrimSpace(errBuf.String()); msg != "" {
			return fmt.Errorf("%w: %s", err, msg)
		}
		return err
	}
	return nil
}
