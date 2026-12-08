package executor

import (
	"bytes"
	"strings"
	"testing"

	"nlsh/internal/command"
)

// TestRenderPreviewSanitizesTerminalControls verifies ANSI/C1/control sequences cannot spoof previews.
func TestRenderPreviewSanitizesTerminalControls(t *testing.T) {
	tests := []struct {
		name     string
		proposal command.Proposal
		want     []string
		forbid   []string
	}{
		{
			name: "strips CSI clear-screen, cursor movement, OSC, CR, and C1 sequences from explanation and warnings",
			proposal: command.Proposal{
				Command:     "echo safe\x1b[2J\x1b[H\rspoof",
				Explanation: "\x1b[2J\x1b[Hfake\u009b31m explanation\x1b]0;spoofed-title\x07\r\nCommand: ls",
				RiskLevel:   command.RiskModerate,
				Warnings: []string{
					"\x1b[1A\x1b[2Khidden\b\x00 warning",
				},
			},
			want: []string{
				"echo safespoof",
				"fake explanation Command: ls",
				"hidden warning",
			},
			forbid: []string{
				"\x1b",
				"\r",
				"\b",
				"\x00",
				"\x07",
				"\u009b",
				"spoofed-title",
			},
		},
		{
			name: "preserves legitimate multiline commands inside border box",
			proposal: command.Proposal{
				Command:     "if true; then\n\techo ok\nfi",
				Explanation: "print ok",
				RiskLevel:   command.RiskSafe,
			},
			want: []string{
				"if true; then",
				"echo ok",
				"fi",
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var out bytes.Buffer
			if err := RenderPreview(&out, PreviewData{Proposal: tt.proposal}); err != nil {
				t.Fatalf("RenderPreview() error = %v", err)
			}

			got := out.String()
			for _, w := range tt.want {
				if !strings.Contains(got, w) {
					t.Fatalf("preview missing %q:\n%q", w, got)
				}
			}
			for _, f := range tt.forbid {
				if strings.Contains(got, f) {
					t.Fatalf("preview leaked forbidden control sequence %q:\n%q", f, got)
				}
			}
		})
	}
}
