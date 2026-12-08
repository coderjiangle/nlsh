package executor

import (
	"bytes"
	"strings"
	"testing"

	"nlsh/internal/command"
)

// TestRenderPreviewSanitizesTerminalControls verifies command visible escaping and explanation sanitization.
func TestRenderPreviewSanitizesTerminalControls(t *testing.T) {
	tests := []struct {
		name     string
		proposal command.Proposal
		want     []string
		forbid   []string
	}{
		{
			name: "visibly escapes control sequences in command and strips them from explanation/warnings",
			proposal: command.Proposal{
				Command:     "echo safe\x1b[2J\x1b[H\rspoof",
				Explanation: "\x1b[2J\x1b[Hfake\u009b31m explanation\x1b]0;spoofed-title\x07\r\nCommand: ls",
				RiskLevel:   command.RiskModerate,
				Warnings: []string{
					"\x1b[1A\x1b[2Khidden\b\x00 warning",
				},
			},
			want: []string{
				`echo safe\x1b[2J\x1b[H\rspoof`,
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
			name: "renders literal tab visibly instead of converting it to a space",
			proposal: command.Proposal{
				Command:     "printf 'a\tb'\n",
				Explanation: "print tab-separated pair",
				RiskLevel:   command.RiskSafe,
			},
			want: []string{
				`printf 'a\tb'`,
			},
			forbid: []string{
				"printf 'a b'",
				"\t",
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
				`\techo ok`,
				"fi",
			},
		},
		{
			name: "doubles literal backslashes when control characters are escaped",
			proposal: command.Proposal{
				Command:     "touch \"a\tb\" 'c\\td'",
				Explanation: "create two files",
				RiskLevel:   command.RiskSafe,
			},
			want: []string{
				`touch "a\tb" 'c\\td'`,
				"literal backslashes shown as",
			},
			forbid: []string{
				"\t",
			},
		},
		{
			name: "shows plain backslash commands verbatim without escape notice",
			proposal: command.Proposal{
				Command:     `find . -name \*.log -exec rm {} \;`,
				Explanation: "delete log files",
				RiskLevel:   command.RiskModerate,
			},
			want: []string{
				`find . -name \*.log -exec rm {} \;`,
			},
			forbid: []string{
				`\\`,
				"literal backslashes shown as",
			},
		},
		{
			name: "sanitizes ANSI escapes inside unrecognized risk level labels",
			proposal: command.Proposal{
				Command:     "ls",
				Explanation: "list files",
				RiskLevel:   command.RiskLevel("custom\x1b[31m-risk"),
			},
			want: []string{
				"CUSTOM-RISK",
			},
			forbid: []string{
				"\x1b[31m",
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
