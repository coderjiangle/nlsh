package llm

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"

	"nlsh/internal/command"
)

// rawProposal uses pointer fields to distinguish omitted JSON keys from empty values.
type rawProposal struct {
	Command     *string   `json:"command"`
	Explanation *string   `json:"explanation"`
	RiskLevel   *string   `json:"risk_level"`
	Warnings    *[]string `json:"warnings"`
}

// ParseProposal decodes and validates a structured LLM JSON response without regex extraction.
func ParseProposal(raw string) (command.Proposal, error) {
	cleaned, err := unwrapJSONPayload(raw)
	if err != nil {
		return command.Proposal{}, fmt.Errorf("failed to parse llm response: %w", err)
	}

	dec := json.NewDecoder(strings.NewReader(cleaned))
	var parsed rawProposal
	if err := dec.Decode(&parsed); err != nil {
		return command.Proposal{}, fmt.Errorf("failed to parse llm response: %w", err)
	}

	// Reject trailing tokens or second JSON objects after the primary payload.
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return command.Proposal{}, errors.New("failed to parse llm response: unexpected trailing content")
	}

	if parsed.Command == nil {
		return command.Proposal{}, errors.New("failed to parse llm response: missing required field \"command\"")
	}
	cmdText := strings.TrimSpace(*parsed.Command)
	if cmdText == "" {
		return command.Proposal{}, errors.New("failed to parse llm response: command must not be empty")
	}

	if parsed.Explanation == nil {
		return command.Proposal{}, errors.New("failed to parse llm response: missing required field \"explanation\"")
	}
	explanation := strings.TrimSpace(*parsed.Explanation)
	if explanation == "" {
		return command.Proposal{}, errors.New("failed to parse llm response: explanation must not be empty")
	}

	if parsed.RiskLevel == nil {
		return command.Proposal{}, errors.New("failed to parse llm response: missing required field \"risk_level\"")
	}
	risk, err := parseRiskLevel(*parsed.RiskLevel)
	if err != nil {
		return command.Proposal{}, fmt.Errorf("failed to parse llm response: %w", err)
	}

	var warnings []string
	if parsed.Warnings != nil {
		for _, w := range *parsed.Warnings {
			if trimmed := strings.TrimSpace(w); trimmed != "" {
				warnings = append(warnings, trimmed)
			}
		}
	}
	if warnings == nil {
		warnings = []string{}
	}

	return command.Proposal{
		Command:     cmdText,
		Explanation: explanation,
		RiskLevel:   risk,
		Warnings:    warnings,
	}, nil
}

// unwrapJSONPayload trims whitespace, optional UTF-8 BOM, and an optional outer Markdown code fence.
func unwrapJSONPayload(raw string) (string, error) {
	s := strings.TrimSpace(strings.TrimPrefix(raw, "\ufeff"))
	if s == "" {
		return "", errors.New("empty response")
	}

	if strings.HasPrefix(s, "```") {
		newline := strings.IndexByte(s, '\n')
		if newline < 0 {
			return "", errors.New("incomplete fenced code block")
		}
		header := strings.ToLower(strings.TrimSpace(s[3:newline]))
		if header != "" && header != "json" {
			return "", fmt.Errorf("unsupported code fence language %q", header)
		}
		s = strings.TrimSpace(s[newline+1:])
		if !strings.HasSuffix(s, "```") {
			return "", errors.New("incomplete fenced code block")
		}
		s = strings.TrimSpace(strings.TrimSuffix(s, "```"))
	}

	if s == "" {
		return "", errors.New("empty json payload")
	}
	return s, nil
}

// parseRiskLevel validates that the model's risk_level matches one of the three allowed enum values.
func parseRiskLevel(raw string) (command.RiskLevel, error) {
	switch command.RiskLevel(strings.ToLower(strings.TrimSpace(raw))) {
	case command.RiskSafe:
		return command.RiskSafe, nil
	case command.RiskModerate:
		return command.RiskModerate, nil
	case command.RiskDangerous:
		return command.RiskDangerous, nil
	default:
		return "", fmt.Errorf("invalid risk_level %q", strings.TrimSpace(raw))
	}
}
