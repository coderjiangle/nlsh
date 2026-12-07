package llm

import (
	"reflect"
	"strings"
	"testing"

	"nlsh/internal/command"
	"nlsh/internal/sysctx"
)

// TestBuildPrompts checks that system and user prompts enforce the JSON contract and carry allowed metadata.
func TestBuildPrompts(t *testing.T) {
	sysPrompt := BuildSystemPrompt()
	for _, want := range []string{"command", "explanation", "risk_level", "warnings", "safe", "moderate", "dangerous"} {
		if !strings.Contains(sysPrompt, want) {
			t.Fatalf("BuildSystemPrompt() missing %q", want)
		}
	}

	userPrompt := BuildUserPrompt(command.Request{
		Prompt: "find large log files",
		System: sysctx.Snapshot{
			OS:      "linux",
			Distro:  "Ubuntu 24.04",
			Kernel:  "6.8.0",
			Shell:   "/bin/bash",
			Cwd:     "/var/log",
			Entries: []string{"syslog", "auth.log"},
		},
	})
	for _, want := range []string{"linux", "Ubuntu 24.04", "/bin/bash", "/var/log", "syslog", "find large log files"} {
		if !strings.Contains(userPrompt, want) {
			t.Fatalf("BuildUserPrompt() missing %q: %s", want, userPrompt)
		}
	}
}

// TestParseProposal verifies strict JSON decoding, allowed wrappers, and rejection of malformed inputs.
func TestParseProposal(t *testing.T) {
	tests := []struct {
		name    string
		raw     string
		want    command.Proposal
		wantErr string
	}{
		{
			name: "valid plain JSON",
			raw:  `{"command":"ls -la","explanation":"list files","risk_level":"safe","warnings":[]}`,
			want: command.Proposal{
				Command:     "ls -la",
				Explanation: "list files",
				RiskLevel:   command.RiskSafe,
				Warnings:    []string{},
			},
		},
		{
			name: "valid JSON wrapped in json code fence with BOM and backticks in command",
			raw:  "\ufeff```json\n{\"command\":\"echo `uname -r`\",\"explanation\":\"print kernel\",\"risk_level\":\"MODERATE\",\"warnings\":[\"runs subshell\"]}\n```",
			want: command.Proposal{
				Command:     "echo `uname -r`",
				Explanation: "print kernel",
				RiskLevel:   command.RiskModerate,
				Warnings:    []string{"runs subshell"},
			},
		},
		{
			name: "valid JSON wrapped in plain code fence with null warnings",
			raw:  "```\n{\"command\":\"rm -rf /tmp/test\",\"explanation\":\"remove temp dir\",\"risk_level\":\"dangerous\",\"warnings\":null}\n```",
			want: command.Proposal{
				Command:     "rm -rf /tmp/test",
				Explanation: "remove temp dir",
				RiskLevel:   command.RiskDangerous,
				Warnings:    []string{},
			},
		},
		{
			name:    "empty response fails",
			raw:     "   ",
			wantErr: "empty response",
		},
		{
			name:    "truncated JSON fails",
			raw:     `{"command":"ls","explanation":"list"`,
			wantErr: "failed to parse llm response",
		},
		{
			name:    "unclosed code fence fails",
			raw:     "```json\n{\"command\":\"ls\",\"explanation\":\"list\",\"risk_level\":\"safe\",\"warnings\":[]}",
			wantErr: "incomplete fenced code block",
		},
		{
			name:    "unsupported code fence language fails",
			raw:     "```bash\nls -la\n```",
			wantErr: "unsupported code fence language",
		},
		{
			name:    "prose surrounding JSON is rejected without regex extraction",
			raw:     "Here is the command:\n{\"command\":\"ls\",\"explanation\":\"list\",\"risk_level\":\"safe\",\"warnings\":[]}",
			wantErr: "failed to parse llm response",
		},
		{
			name:    "trailing content after JSON fails",
			raw:     `{"command":"ls","explanation":"list","risk_level":"safe","warnings":[]} extra`,
			wantErr: "unexpected trailing content",
		},
		{
			name:    "missing command field fails",
			raw:     `{"explanation":"list","risk_level":"safe","warnings":[]}`,
			wantErr: `missing required field "command"`,
		},
		{
			name:    "empty command fails",
			raw:     `{"command":"   ","explanation":"list","risk_level":"safe","warnings":[]}`,
			wantErr: "command must not be empty",
		},
		{
			name:    "missing explanation field fails",
			raw:     `{"command":"ls","risk_level":"safe","warnings":[]}`,
			wantErr: `missing required field "explanation"`,
		},
		{
			name:    "missing risk_level field fails",
			raw:     `{"command":"ls","explanation":"list","warnings":[]}`,
			wantErr: `missing required field "risk_level"`,
		},
		{
			name:    "invalid risk_level enum fails",
			raw:     `{"command":"ls","explanation":"list","risk_level":"critical","warnings":[]}`,
			wantErr: "invalid risk_level",
		},
		{
			name:    "wrong field type for command fails",
			raw:     `{"command":123,"explanation":"list","risk_level":"safe","warnings":[]}`,
			wantErr: "failed to parse llm response",
		},
		{
			name:    "wrong field type for warnings fails",
			raw:     `{"command":"ls","explanation":"list","risk_level":"safe","warnings":"none"}`,
			wantErr: "failed to parse llm response",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := ParseProposal(tt.raw)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("ParseProposal() error = %v, want containing %q", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("ParseProposal() error = %v", err)
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Fatalf("ParseProposal() = %+v, want %+v", got, tt.want)
			}
		})
	}
}
