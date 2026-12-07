// Package llm implements prompt construction, structured JSON parsing, and OpenAI-compatible HTTP/SSE client logic.
package llm

import (
	"encoding/json"
	"strings"

	"nlsh/internal/command"
)

// BuildSystemPrompt returns the system prompt constraining the LLM to the required JSON contract.
func BuildSystemPrompt() string {
	return strings.TrimSpace(`You are nlsh, an assistant that translates natural-language tasks into safe, executable Linux shell commands.

Respond ONLY with a single valid JSON object matching this exact schema (no prose, no markdown outside the JSON):
{
  "command": "<single shell command>",
  "explanation": "<concise explanation of the command and its key flags>",
  "risk_level": "safe | moderate | dangerous",
  "warnings": ["<optional warning>"]
}

Rules:
1. "command" must be a non-empty string executable in the user's shell.
2. "explanation" must clearly summarize what the command and its main flags do.
3. "risk_level" must be strictly one of: "safe", "moderate", or "dangerous".
4. "warnings" must be a JSON array of strings (use [] when there are no warnings).
5. Use only the provided system metadata. Never ask for or fabricate secrets or file contents.`)
}

// BuildUserPrompt formats the user's task and read-only host snapshot into the user message.
func BuildUserPrompt(req command.Request) string {
	metaJSON, err := json.Marshal(req.System)
	if err != nil {
		// System snapshot only contains primitive strings/slices; fallback avoids silent discard.
		metaJSON = []byte("{}")
	}

	var b strings.Builder
	b.WriteString("Host context (read-only metadata):\n")
	b.Write(metaJSON)
	b.WriteString("\n\nTask:\n")
	b.WriteString(strings.TrimSpace(req.Prompt))
	return b.String()
}
