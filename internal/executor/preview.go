// Package executor handles command preview rendering, interactive confirmation, and subprocess execution.
package executor

import (
	"errors"
	"fmt"
	"io"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/charmbracelet/lipgloss"

	"nlsh/internal/command"
)

// PreviewData holds the audited proposal and presentation flags for terminal rendering.
type PreviewData struct {
	Proposal command.Proposal
	Modified bool
	DryRun   bool
}

// RenderPreview writes a styled command preview, explanation, risk level, and warnings to out.
func RenderPreview(out io.Writer, data PreviewData) error {
	renderer := lipgloss.NewRenderer(out)

	titleStyle := renderer.NewStyle().Bold(true)
	cmdBoxStyle := renderer.NewStyle().
		Border(lipgloss.RoundedBorder()).
		Padding(0, 1)
	safeStyle := renderer.NewStyle().Bold(true).Foreground(lipgloss.Color("2"))
	moderateStyle := renderer.NewStyle().Bold(true).Foreground(lipgloss.Color("3"))
	dangerousBannerStyle := renderer.NewStyle().
		Bold(true).
		Foreground(lipgloss.Color("15")).
		Background(lipgloss.Color("1")).
		Padding(0, 1)
	warnStyle := renderer.NewStyle().Foreground(lipgloss.Color("1"))
	mutedStyle := renderer.NewStyle().Foreground(lipgloss.Color("8"))

	var b strings.Builder

	// Always render an explicit text banner for dangerous commands so non-color terminals still show it.
	if data.Proposal.RiskLevel == command.RiskDangerous {
		b.WriteString(dangerousBannerStyle.Render("DANGEROUS COMMAND WARNING: HIGH RISK - REVIEW CAREFULLY BEFORE EXECUTION"))
		b.WriteByte('\n')
	}

	if data.DryRun {
		b.WriteString(mutedStyle.Render("[DRY-RUN] Preview only; command will not be executed."))
		b.WriteByte('\n')
	}

	safeCommand, escaped := formatCommandPreview(data.Proposal.Command)
	safeExplanation := sanitizeTerminalText(data.Proposal.Explanation, false)

	b.WriteString(titleStyle.Render("Command:"))
	b.WriteByte('\n')
	b.WriteString(cmdBoxStyle.Render(safeCommand))
	b.WriteByte('\n')
	// Announce escaped mode so readers know \\ is a literal backslash and \t, \r, \xNN are raw characters.
	if escaped {
		b.WriteString(mutedStyle.Render(`(contains control characters: shown as escapes such as \t; literal backslashes shown as \\)`))
		b.WriteByte('\n')
	}

	b.WriteString(titleStyle.Render("Explanation: "))
	if data.Modified || strings.TrimSpace(safeExplanation) == "" {
		b.WriteString(mutedStyle.Render("(omitted after manual edit; original model explanation discarded)"))
	} else {
		b.WriteString(safeExplanation)
	}
	b.WriteByte('\n')

	b.WriteString(titleStyle.Render("Risk Level: "))
	b.WriteString(renderRiskBadge(data.Proposal.RiskLevel, safeStyle, moderateStyle, dangerousBannerStyle))
	b.WriteByte('\n')

	if len(data.Proposal.Warnings) > 0 {
		b.WriteString(titleStyle.Render("Warnings:"))
		b.WriteByte('\n')
		for _, w := range data.Proposal.Warnings {
			safeWarning := sanitizeTerminalText(w, false)
			if safeWarning == "" {
				continue
			}
			line := fmt.Sprintf("  - %s", safeWarning)
			if data.Proposal.RiskLevel == command.RiskDangerous {
				b.WriteString(warnStyle.Render(line))
			} else {
				b.WriteString(line)
			}
			b.WriteByte('\n')
		}
	}

	_, err := io.WriteString(out, b.String())
	if err != nil {
		return fmt.Errorf("write command preview: %w", err)
	}
	return nil
}

// renderRiskBadge formats the risk classification label with its severity style.
func renderRiskBadge(level command.RiskLevel, safeStyle, moderateStyle, dangerousStyle lipgloss.Style) string {
	switch level {
	case command.RiskSafe:
		return safeStyle.Render("SAFE")
	case command.RiskModerate:
		return moderateStyle.Render("MODERATE")
	case command.RiskDangerous:
		return dangerousStyle.Render("DANGEROUS")
	default:
		return dangerousStyle.Render(strings.ToUpper(sanitizeTerminalText(string(level), false)))
	}
}

// RenderOutputHeader writes a styled divider before streaming executed command output.
func RenderOutputHeader(out io.Writer) error {
	renderer := lipgloss.NewRenderer(out)
	headerStyle := renderer.NewStyle().Bold(true).Foreground(lipgloss.Color("6"))
	line := "\n" + headerStyle.Render("── Command Output ────────────────────────────────") + "\n"
	if _, err := io.WriteString(out, line); err != nil {
		return fmt.Errorf("write output header: %w", err)
	}
	return nil
}

// RenderOutputFooter writes a styled closing divider showing the command completion status.
func RenderOutputFooter(out io.Writer, runErr error) error {
	renderer := lipgloss.NewRenderer(out)
	okStyle := renderer.NewStyle().Foreground(lipgloss.Color("2"))
	errStyle := renderer.NewStyle().Bold(true).Foreground(lipgloss.Color("1"))

	var label string
	var styled string
	if runErr == nil {
		label = "── End Output (exit 0) ───────────────────────────"
		styled = okStyle.Render(label)
	} else {
		var exitErr *ExitError
		if errors.As(runErr, &exitErr) {
			label = fmt.Sprintf("── End Output (exit %d) ──────────────────────────", exitErr.Code)
		} else {
			label = "── End Output (failed) ───────────────────────────"
		}
		styled = errStyle.Render(label)
	}

	if _, err := io.WriteString(out, "\n"+styled+"\n"); err != nil {
		return fmt.Errorf("write output footer: %w", err)
	}
	return nil
}

// formatCommandPreview visibly escapes tabs and control runes without altering command semantics.
// When any rune needs escaping, literal backslashes are doubled as well so a raw tab (\t) and a
// literal backslash-t (\\t) render differently; the returned flag reports whether escaping applied.
func formatCommandPreview(s string) (string, bool) {
	// Plain commands are shown verbatim to keep common backslash usage (e.g. find -exec ... \;) readable.
	if !needsPreviewEscape(s) {
		return s, false
	}

	var b strings.Builder
	b.Grow(len(s))

	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		if r == utf8.RuneError && size == 1 {
			fmt.Fprintf(&b, `\x%02x`, s[i])
			i++
			continue
		}
		switch {
		case r == '\\':
			b.WriteString(`\\`)
		case r == '\n':
			b.WriteByte('\n')
		case r == '\t':
			b.WriteString(`\t`)
		case r == '\r':
			b.WriteString(`\r`)
		case r == '\b':
			b.WriteString(`\b`)
		case unicode.IsControl(r) || isBidiControl(r):
			if r <= 0xff {
				fmt.Fprintf(&b, `\x%02x`, r)
			} else {
				fmt.Fprintf(&b, `\u%04x`, r)
			}
		default:
			b.WriteRune(r)
		}
		i += size
	}
	return b.String(), true
}

// needsPreviewEscape reports whether s contains invalid UTF-8, tabs, control runes (other than
// newline), or bidi overrides that formatCommandPreview must render as visible escapes.
func needsPreviewEscape(s string) bool {
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		if r == utf8.RuneError && size == 1 {
			return true
		}
		if r != '\n' && (unicode.IsControl(r) || isBidiControl(r)) {
			return true
		}
		i += size
	}
	return false
}

// sanitizeTerminalText strips ANSI/C1 escape sequences, control characters, and bidi overrides.
func sanitizeTerminalText(s string, allowNewline bool) string {
	var b strings.Builder
	b.Grow(len(s))

	i := 0
	for i < len(s) {
		r, size := utf8.DecodeRuneInString(s[i:])
		if r == utf8.RuneError && size == 1 {
			i++
			continue
		}

		// Strip 7-bit ESC sequences (CSI, OSC, DCS, SOS, PM, APC, and 2-byte ESC codes).
		if r == 0x1b {
			i = skipEscSequence(s, i+1)
			continue
		}
		// Strip 8-bit C1 CSI sequence (U+009B).
		if r == 0x009b {
			i = skipCSIBody(s, i+size)
			continue
		}
		// Strip 8-bit C1 string sequences (DCS, SOS, OSC, PM, APC).
		if r == 0x0090 || r == 0x0098 || r == 0x009d || r == 0x009e || r == 0x009f {
			i = skipStringSequence(s, i+size)
			continue
		}

		if r == '\n' {
			if allowNewline {
				b.WriteByte('\n')
			} else {
				b.WriteByte(' ')
			}
			i += size
			continue
		}
		if r == '\t' {
			b.WriteByte(' ')
			i += size
			continue
		}
		if unicode.IsControl(r) || isBidiControl(r) {
			i += size
			continue
		}

		b.WriteRune(r)
		i += size
	}
	return b.String()
}

// skipEscSequence advances past a 7-bit ESC terminal sequence starting after 0x1b.
func skipEscSequence(s string, i int) int {
	if i >= len(s) {
		return i
	}
	switch s[i] {
	case '[':
		return skipCSIBody(s, i+1)
	case ']', 'P', 'X', '^', '_':
		return skipStringSequence(s, i+1)
	default:
		// Skip optional intermediate bytes (0x20-0x2F) and final byte (0x30-0x7E).
		for i < len(s) && s[i] >= 0x20 && s[i] <= 0x2F {
			i++
		}
		if i < len(s) && s[i] >= 0x30 && s[i] <= 0x7E {
			i++
		}
		return i
	}
}

// skipCSIBody advances past CSI parameter, intermediate, and final bytes.
func skipCSIBody(s string, i int) int {
	for i < len(s) && s[i] >= 0x30 && s[i] <= 0x3F {
		i++
	}
	for i < len(s) && s[i] >= 0x20 && s[i] <= 0x2F {
		i++
	}
	if i < len(s) && s[i] >= 0x40 && s[i] <= 0x7E {
		i++
	}
	return i
}

// skipStringSequence advances past an OSC/DCS/SOS/PM/APC string sequence until BEL or ST.
func skipStringSequence(s string, i int) int {
	for i < len(s) {
		if s[i] == 0x07 {
			return i + 1
		}
		if s[i] == 0x1b && i+1 < len(s) && s[i+1] == '\\' {
			return i + 2
		}
		r, size := utf8.DecodeRuneInString(s[i:])
		if r == 0x009c {
			return i + size
		}
		i += size
	}
	return i
}

// isBidiControl reports whether r is a Unicode bidirectional override or isolate character.
func isBidiControl(r rune) bool {
	return (r >= 0x202A && r <= 0x202E) || (r >= 0x2066 && r <= 0x2069)
}
