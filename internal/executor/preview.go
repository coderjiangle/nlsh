// Package executor handles command preview rendering, interactive confirmation, and subprocess execution.
package executor

import (
	"errors"
	"fmt"
	"io"
	"strings"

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

	b.WriteString(titleStyle.Render("Command:"))
	b.WriteByte('\n')
	b.WriteString(cmdBoxStyle.Render(data.Proposal.Command))
	b.WriteByte('\n')

	b.WriteString(titleStyle.Render("Explanation: "))
	if data.Modified || strings.TrimSpace(data.Proposal.Explanation) == "" {
		b.WriteString(mutedStyle.Render("(omitted after manual edit; original model explanation discarded)"))
	} else {
		b.WriteString(data.Proposal.Explanation)
	}
	b.WriteByte('\n')

	b.WriteString(titleStyle.Render("Risk Level: "))
	b.WriteString(renderRiskBadge(data.Proposal.RiskLevel, safeStyle, moderateStyle, dangerousBannerStyle))
	b.WriteByte('\n')

	if len(data.Proposal.Warnings) > 0 {
		b.WriteString(titleStyle.Render("Warnings:"))
		b.WriteByte('\n')
		for _, w := range data.Proposal.Warnings {
			line := fmt.Sprintf("  - %s", w)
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

func renderRiskBadge(level command.RiskLevel, safeStyle, moderateStyle, dangerousStyle lipgloss.Style) string {
	switch level {
	case command.RiskSafe:
		return safeStyle.Render("SAFE")
	case command.RiskModerate:
		return moderateStyle.Render("MODERATE")
	case command.RiskDangerous:
		return dangerousStyle.Render("DANGEROUS")
	default:
		return dangerousStyle.Render(strings.ToUpper(string(level)))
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
