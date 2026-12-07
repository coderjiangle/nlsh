// Package command holds internal values shared by generation, auditing and the CLI.
package command

import "nlsh/internal/sysctx"

// RiskLevel identifies a proposal's risk classification.
type RiskLevel string

const (
	// RiskSafe identifies commands classified as low risk.
	RiskSafe RiskLevel = "safe"
	// RiskModerate identifies commands that warrant additional caution.
	RiskModerate RiskLevel = "moderate"
	// RiskDangerous identifies commands that require the strongest confirmation.
	RiskDangerous RiskLevel = "dangerous"
)

// Request contains the user's natural-language task and read-only host context for a provider.
type Request struct {
	Prompt string
	System sysctx.Snapshot
}

// Proposal is the structured generation result; its risk still requires local auditing.
type Proposal struct {
	Command     string    `json:"command"`
	Explanation string    `json:"explanation"`
	RiskLevel   RiskLevel `json:"risk_level"`
	Warnings    []string  `json:"warnings"`
}
