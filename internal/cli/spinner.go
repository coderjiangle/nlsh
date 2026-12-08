package cli

import (
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"time"
)

const defaultSpinnerInterval = 90 * time.Millisecond

var spinnerFrames = []string{"⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"}

// spinner renders an animated progress indicator on TTY streams and plain status on non-TTY writers.
type spinner struct {
	out      io.Writer
	tty      bool
	interval time.Duration

	mu          sync.Mutex
	label       string
	started     bool
	plainNotice bool
	stopOnce    sync.Once
	stopCh      chan struct{}
	doneCh      chan struct{}
}

// newSpinner creates a spinner tailored to whether out is an interactive terminal.
func newSpinner(out io.Writer) *spinner {
	return newSpinnerWithTTY(out, isTerminalWriter(out), defaultSpinnerInterval)
}

// newSpinnerWithTTY constructs a spinner with explicit TTY mode and frame interval (used in tests).
func newSpinnerWithTTY(out io.Writer, tty bool, interval time.Duration) *spinner {
	if interval <= 0 {
		interval = defaultSpinnerInterval
	}
	return &spinner{
		out:      out,
		tty:      tty,
		interval: interval,
		stopCh:   make(chan struct{}),
		doneCh:   make(chan struct{}),
	}
}

// Start begins displaying the spinner with an initial status label.
func (s *spinner) Start(initialLabel string) {
	if s.out == nil {
		return
	}

	s.mu.Lock()
	if s.started {
		s.mu.Unlock()
		return
	}
	s.started = true
	s.label = initialLabel
	s.mu.Unlock()

	if !s.tty {
		return
	}

	go s.loop()
}

// SetLabel updates the active status text; on non-TTY writers it emits a single plain status line.
func (s *spinner) SetLabel(label string) {
	if s.out == nil {
		return
	}

	s.mu.Lock()
	s.label = label
	shouldEmitPlain := !s.tty && !s.plainNotice && strings.TrimSpace(label) != ""
	if shouldEmitPlain {
		s.plainNotice = true
	}
	s.mu.Unlock()

	if shouldEmitPlain {
		_, _ = io.WriteString(s.out, label+"\n") // Progress notice write failure is non-fatal.
	}
}

// Stop halts the animation, clears the terminal line if needed, and waits for cleanup.
func (s *spinner) Stop() {
	if s.out == nil {
		return
	}

	s.mu.Lock()
	started := s.started
	s.mu.Unlock()
	if !started {
		return
	}

	s.stopOnce.Do(func() {
		close(s.stopCh)
	})

	if s.tty {
		<-s.doneCh
	}
}

// loop advances spinner frames on a ticker until Stop closes stopCh, then clears the line.
func (s *spinner) loop() {
	defer close(s.doneCh)

	ticker := time.NewTicker(s.interval)
	defer ticker.Stop()

	frameIdx := 0
	s.renderFrame(spinnerFrames[frameIdx])

	for {
		select {
		case <-s.stopCh:
			_, _ = io.WriteString(s.out, "\r\033[K") // Best-effort line clear before preview or error output.
			return
		case <-ticker.C:
			frameIdx = (frameIdx + 1) % len(spinnerFrames)
			s.renderFrame(spinnerFrames[frameIdx])
		}
	}
}

// renderFrame redraws the current spinner frame and status label in place on the terminal.
func (s *spinner) renderFrame(frame string) {
	s.mu.Lock()
	label := s.label
	s.mu.Unlock()

	_, _ = fmt.Fprintf(s.out, "\r\033[K%s %s", frame, label) // Progress rendering failure is non-fatal.
}

// isTerminalWriter reports whether w is an interactive character-device terminal supporting ANSI escapes.
func isTerminalWriter(w io.Writer) bool {
	if strings.EqualFold(strings.TrimSpace(os.Getenv("TERM")), "dumb") {
		return false
	}
	f, ok := w.(*os.File)
	if !ok {
		return false
	}
	info, err := f.Stat()
	if err != nil {
		return false
	}
	return (info.Mode() & os.ModeCharDevice) != 0
}
