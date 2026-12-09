package cli

import (
	"bytes"
	"strings"
	"sync"
	"testing"
	"time"
)

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// TestSpinnerTTY verifies frame animation, label transitions, and clean ANSI line clearing.
func TestSpinnerTTY(t *testing.T) {
	out := &syncBuffer{}
	spin := newSpinnerWithTTY(out, true, 5*time.Millisecond)

	spin.Start("Analyzing...")
	deadline := time.Now().Add(500 * time.Millisecond)
	for !strings.Contains(out.String(), "Analyzing...") && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}

	spin.SetLabel("Generating command...")
	deadline = time.Now().Add(500 * time.Millisecond)
	for !strings.Contains(out.String(), "Generating command...") && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}

	spin.Stop()
	// Stop must be safe to call more than once.
	spin.Stop()

	got := out.String()
	if !strings.Contains(got, "Analyzing...") {
		t.Fatalf("expected initial label in spinner output, got %q", got)
	}
	if !strings.Contains(got, "Generating command...") {
		t.Fatalf("expected updated label in spinner output, got %q", got)
	}
	if !strings.HasSuffix(got, "\r\033[K") {
		t.Fatalf("expected spinner output to end with clear sequence, got %q", got)
	}
}

// TestSpinnerNonTTY verifies non-TTY streams emit plain status once without ANSI control codes.
func TestSpinnerNonTTY(t *testing.T) {
	var out bytes.Buffer
	spin := newSpinnerWithTTY(&out, false, 5*time.Millisecond)

	spin.Start("Analyzing...")
	spin.SetLabel("Generating command...")
	spin.SetLabel("Generating command...")
	spin.Stop()

	got := out.String()
	if got != "Generating command...\n" {
		t.Fatalf("non-TTY output = %q, want %q", got, "Generating command...\n")
	}
}
