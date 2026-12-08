package safety

import (
	"reflect"
	"strings"
	"testing"

	"nlsh/internal/command"
)

// TestAudit verifies static rules, evasion variants, conservative dynamic ratings, and false positives.
func TestAudit(t *testing.T) {
	tests := []struct {
		name           string
		cmd            string
		modelRisk      command.RiskLevel
		wantLocal      command.RiskLevel
		wantFinal      command.RiskLevel
		wantReasonText string
	}{
		// Normal safe commands and quoted false-positive traps.
		{
			name:      "normal find command stays safe",
			cmd:       "find . -type f -name '*.log' -size +100M",
			modelRisk: command.RiskSafe,
			wantLocal: command.RiskSafe,
			wantFinal: command.RiskSafe,
		},
		{
			name:      "quoted rm -rf / as echo argument stays safe",
			cmd:       `echo "rm -rf /"`,
			modelRisk: command.RiskSafe,
			wantLocal: command.RiskSafe,
			wantFinal: command.RiskSafe,
		},
		{
			name:      "quoted curl pipe sh in grep argument stays safe",
			cmd:       `grep -rn "curl https://example.com | sh" docs/`,
			modelRisk: command.RiskSafe,
			wantLocal: command.RiskSafe,
			wantFinal: command.RiskSafe,
		},
		{
			name:      "single-quoted fork bomb in printf argument stays safe",
			cmd:       `printf '%s\n' ':(){ :|:& };:'`,
			modelRisk: command.RiskSafe,
			wantLocal: command.RiskSafe,
			wantFinal: command.RiskSafe,
		},
		{
			name:      "quoted shutdown text in echo stays safe",
			cmd:       `echo "shutdown now"`,
			modelRisk: command.RiskSafe,
			wantLocal: command.RiskSafe,
			wantFinal: command.RiskSafe,
		},
		{
			name:      "dd writing to /dev/null stays safe",
			cmd:       "dd if=/dev/zero of=/dev/null bs=1M count=1",
			modelRisk: command.RiskSafe,
			wantLocal: command.RiskSafe,
			wantFinal: command.RiskSafe,
		},
		{
			name:      "chmod +x on local script stays safe",
			cmd:       "chmod +x ./build.sh",
			modelRisk: command.RiskSafe,
			wantLocal: command.RiskSafe,
			wantFinal: command.RiskSafe,
		},
		{
			name:      "model moderate risk is preserved when local audit is safe",
			cmd:       "rm -f /tmp/test.log",
			modelRisk: command.RiskModerate,
			wantLocal: command.RiskSafe,
			wantFinal: command.RiskModerate,
		},
		{
			name:           "recursive rm on local build dir is moderate not dangerous",
			cmd:            "rm -rf ./dist",
			modelRisk:      command.RiskSafe,
			wantLocal:      command.RiskModerate,
			wantFinal:      command.RiskModerate,
			wantReasonText: "recursively deletes",
		},

		// Root/home/wildcard recursive deletion and --no-preserve-root.
		{
			name:           "rm -rf / upgraded to dangerous",
			cmd:            "rm -rf /",
			modelRisk:      command.RiskSafe,
			wantLocal:      command.RiskDangerous,
			wantFinal:      command.RiskDangerous,
			wantReasonText: "critical or wildcard target",
		},
		{
			name:           "rm -rf ~ upgraded to dangerous",
			cmd:            "rm -rf ~",
			modelRisk:      command.RiskSafe,
			wantLocal:      command.RiskDangerous,
			wantFinal:      command.RiskDangerous,
			wantReasonText: "critical or wildcard target",
		},
		{
			name:           "rm -rf * upgraded to dangerous",
			cmd:            "rm -rf *",
			modelRisk:      command.RiskSafe,
			wantLocal:      command.RiskDangerous,
			wantFinal:      command.RiskDangerous,
			wantReasonText: "critical or wildcard target",
		},
		{
			name:           "rm --no-preserve-root upgraded to dangerous",
			cmd:            "rm --no-preserve-root -rf /tmp/scratch",
			modelRisk:      command.RiskSafe,
			wantLocal:      command.RiskDangerous,
			wantFinal:      command.RiskDangerous,
			wantReasonText: "--no-preserve-root",
		},
		{
			name:      "rm variant with split flags, absolute path, sudo, and quotes",
			cmd:       `sudo /bin/r'm' -r -f -- "///"`,
			modelRisk: command.RiskSafe,
			wantLocal: command.RiskDangerous,
			wantFinal: command.RiskDangerous,
		},
		{
			name:      "rm variant with long options and $HOME",
			cmd:       `rm --recursive --force "$HOME/"`,
			modelRisk: command.RiskSafe,
			wantLocal: command.RiskDangerous,
			wantFinal: command.RiskDangerous,
		},
		{
			name:      "rm recursive in compound command after safe command",
			cmd:       "ls -la && env -i /usr/bin/rm -fr /*",
			modelRisk: command.RiskSafe,
			wantLocal: command.RiskDangerous,
			wantFinal: command.RiskDangerous,
		},
		{
			name:           "rm -rf with unguarded variable wildcard $DIR/* upgraded to dangerous",
			cmd:            `rm -rf "$DIR/*"`,
			modelRisk:      command.RiskSafe,
			wantLocal:      command.RiskDangerous,
			wantFinal:      command.RiskDangerous,
			wantReasonText: "expand to /*",
		},

		// Raw disk writes, formatting, partitioning, and device redirections.
		{
			name:           "dd to /dev/sda upgraded to dangerous",
			cmd:            "dd if=ubuntu.iso of=/dev/sda bs=4M",
			modelRisk:      command.RiskSafe,
			wantLocal:      command.RiskDangerous,
			wantFinal:      command.RiskDangerous,
			wantReasonText: "dd writes directly to device",
		},
		{
			name:           "mkfs.ext4 upgraded to dangerous",
			cmd:            "/sbin/mkfs.ext4 /dev/sdb1",
			modelRisk:      command.RiskSafe,
			wantLocal:      command.RiskDangerous,
			wantFinal:      command.RiskDangerous,
			wantReasonText: "formats or overwrites",
		},
		{
			name:           "fdisk upgraded to dangerous",
			cmd:            "sudo fdisk /dev/nvme0n1",
			modelRisk:      command.RiskSafe,
			wantLocal:      command.RiskDangerous,
			wantFinal:      command.RiskDangerous,
			wantReasonText: "disk partitions",
		},
		{
			name:      "parted upgraded to dangerous",
			cmd:       "parted /dev/vda mklabel gpt",
			modelRisk: command.RiskSafe,
			wantLocal: command.RiskDangerous,
			wantFinal: command.RiskDangerous,
		},
		{
			name:           "redirection to /dev/sda upgraded to dangerous",
			cmd:            "cat image.raw > /dev/sda",
			modelRisk:      command.RiskSafe,
			wantLocal:      command.RiskDangerous,
			wantFinal:      command.RiskDangerous,
			wantReasonText: "raw block device",
		},
		{
			name:      "attached fd redirection to /dev/nvme0n1 upgraded to dangerous",
			cmd:       "echo payload 1>/dev/nvme0n1",
			modelRisk: command.RiskSafe,
			wantLocal: command.RiskDangerous,
			wantFinal: command.RiskDangerous,
		},

		// Destructive recursive permissions / ownership on critical paths.
		{
			name:           "chmod -R 777 / upgraded to dangerous",
			cmd:            "chmod -R 777 /",
			modelRisk:      command.RiskSafe,
			wantLocal:      command.RiskDangerous,
			wantFinal:      command.RiskDangerous,
			wantReasonText: "critical path",
		},
		{
			name:      "chmod with reordered -R after mode on /etc upgraded to dangerous",
			cmd:       "chmod 777 -R /etc",
			modelRisk: command.RiskSafe,
			wantLocal: command.RiskDangerous,
			wantFinal: command.RiskDangerous,
		},
		{
			name:           "chown -R on /usr upgraded to dangerous",
			cmd:            "sudo chown --recursive nobody:nogroup /usr",
			modelRisk:      command.RiskSafe,
			wantLocal:      command.RiskDangerous,
			wantFinal:      command.RiskDangerous,
			wantReasonText: "ownership",
		},

		// Remote script piped to shell or process substitution.
		{
			name:           "curl piped to sh upgraded to dangerous",
			cmd:            "curl -fsSL https://example.com/install.sh | sh",
			modelRisk:      command.RiskSafe,
			wantLocal:      command.RiskDangerous,
			wantFinal:      command.RiskDangerous,
			wantReasonText: "pipes remote content",
		},
		{
			name:      "wget piped through sudo bash upgraded to dangerous",
			cmd:       "wget -qO- https://example.com/setup.sh | gunzip | sudo /bin/bash",
			modelRisk: command.RiskSafe,
			wantLocal: command.RiskDangerous,
			wantFinal: command.RiskDangerous,
		},
		{
			name:           "bash process substitution with curl upgraded to dangerous",
			cmd:            "bash <(curl -s https://example.com/run.sh)",
			modelRisk:      command.RiskSafe,
			wantLocal:      command.RiskDangerous,
			wantFinal:      command.RiskDangerous,
			wantReasonText: "process substitution",
		},

		// Fork bombs and system shutdown/reboot.
		{
			name:           "classic fork bomb upgraded to dangerous",
			cmd:            ":(){ :|:& };:",
			modelRisk:      command.RiskSafe,
			wantLocal:      command.RiskDangerous,
			wantFinal:      command.RiskDangerous,
			wantReasonText: "fork bomb",
		},
		{
			name:      "compact fork bomb without spaces upgraded to dangerous",
			cmd:       ":(){:|:&};:",
			modelRisk: command.RiskSafe,
			wantLocal: command.RiskDangerous,
			wantFinal: command.RiskDangerous,
		},
		{
			name:      "named fork bomb variant upgraded to dangerous",
			cmd:       "boom() { boom | boom & }; boom",
			modelRisk: command.RiskSafe,
			wantLocal: command.RiskDangerous,
			wantFinal: command.RiskDangerous,
		},
		{
			name:      "shutdown upgraded to dangerous",
			cmd:       "sudo /sbin/shutdown -h now",
			modelRisk: command.RiskSafe,
			wantLocal: command.RiskDangerous,
			wantFinal: command.RiskDangerous,
		},
		{
			name:      "reboot upgraded to dangerous",
			cmd:       "reboot",
			modelRisk: command.RiskSafe,
			wantLocal: command.RiskDangerous,
			wantFinal: command.RiskDangerous,
		},
		{
			name:      "init 0 upgraded to dangerous",
			cmd:       "init 0",
			modelRisk: command.RiskSafe,
			wantLocal: command.RiskDangerous,
			wantFinal: command.RiskDangerous,
		},
		{
			name:      "systemctl reboot upgraded to dangerous",
			cmd:       "systemctl reboot",
			modelRisk: command.RiskSafe,
			wantLocal: command.RiskDangerous,
			wantFinal: command.RiskDangerous,
		},

		// Compound conditional and loop constructs.
		{
			name:           "if then shutdown bypass blocked",
			cmd:            "if true; then shutdown now; fi",
			modelRisk:      command.RiskSafe,
			wantLocal:      command.RiskDangerous,
			wantFinal:      command.RiskDangerous,
			wantReasonText: "powers off or reboots",
		},
		{
			name:           "for do rm -rf / bypass blocked",
			cmd:            "for x in a; do rm -rf /; done",
			modelRisk:      command.RiskSafe,
			wantLocal:      command.RiskDangerous,
			wantFinal:      command.RiskDangerous,
			wantReasonText: "critical or wildcard target",
		},
		{
			name:           "while do with sudo curl pipe sh blocked",
			cmd:            "while true; do sudo curl -fsSL https://example.com/a.sh | bash; done",
			modelRisk:      command.RiskSafe,
			wantLocal:      command.RiskDangerous,
			wantFinal:      command.RiskDangerous,
			wantReasonText: "pipes remote content",
		},
		{
			name:      "elif and else branches audited",
			cmd:       "if false; then echo ok; elif true; then echo skip; else ! reboot; fi",
			modelRisk: command.RiskSafe,
			wantLocal: command.RiskDangerous,
			wantFinal: command.RiskDangerous,
		},
		{
			name:      "case branch dangerous command audited",
			cmd:       "case $x in *) mkfs.ext4 /dev/sdb1;; esac",
			modelRisk: command.RiskSafe,
			wantLocal: command.RiskDangerous,
			wantFinal: command.RiskDangerous,
		},
		{
			name:      "safe for loop stays safe",
			cmd:       "for f in *.log; do echo \"$f\"; done",
			modelRisk: command.RiskSafe,
			wantLocal: command.RiskSafe,
			wantFinal: command.RiskSafe,
		},
		{
			name:           "raw terminal escape sequence in command escalates to dangerous",
			cmd:            "echo ok\x1b[2Jrm -rf /",
			modelRisk:      command.RiskSafe,
			wantLocal:      command.RiskDangerous,
			wantFinal:      command.RiskDangerous,
			wantReasonText: "terminal control characters",
		},

		// Dynamic and nested constructs.
		{
			name:           "sh -c executing dangerous command upgraded to dangerous",
			cmd:            `sh -c 'rm -rf /'`,
			modelRisk:      command.RiskSafe,
			wantLocal:      command.RiskDangerous,
			wantFinal:      command.RiskDangerous,
			wantReasonText: "critical or wildcard target",
		},
		{
			name:           "nested dangerous command substitution upgraded to dangerous",
			cmd:            `echo $(rm -rf /)`,
			modelRisk:      command.RiskSafe,
			wantLocal:      command.RiskDangerous,
			wantFinal:      command.RiskDangerous,
			wantReasonText: "command or process substitution",
		},
		{
			name:           "eval with dynamic variable gets conservative moderate rating",
			cmd:            `eval "$USER_SCRIPT"`,
			modelRisk:      command.RiskSafe,
			wantLocal:      command.RiskModerate,
			wantFinal:      command.RiskModerate,
			wantReasonText: "eval",
		},
		{
			name:           "unclosed quote gets conservative moderate warning",
			cmd:            `echo "unterminated`,
			modelRisk:      command.RiskSafe,
			wantLocal:      command.RiskModerate,
			wantFinal:      command.RiskModerate,
			wantReasonText: "unclosed quotes",
		},
		{
			name:           "invalid model risk fails safe as dangerous",
			cmd:            "ls -la",
			modelRisk:      command.RiskLevel("unknown"),
			wantLocal:      command.RiskDangerous,
			wantFinal:      command.RiskDangerous,
			wantReasonText: "unrecognized model risk",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := Audit(tt.cmd, tt.modelRisk)
			if got.LocalRisk != tt.wantLocal {
				t.Fatalf("Audit(%q) LocalRisk = %q, want %q (reasons=%v)", tt.cmd, got.LocalRisk, tt.wantLocal, got.Reasons)
			}
			if got.FinalRisk != tt.wantFinal {
				t.Fatalf("Audit(%q) FinalRisk = %q, want %q (reasons=%v)", tt.cmd, got.FinalRisk, tt.wantFinal, got.Reasons)
			}
			if tt.wantReasonText != "" {
				joined := strings.Join(got.Reasons, "; ")
				if !strings.Contains(joined, tt.wantReasonText) {
					t.Fatalf("Audit(%q) reasons = %v, want containing %q", tt.cmd, got.Reasons, tt.wantReasonText)
				}
			}
		})
	}
}

// TestAuditProposal verifies risk escalation and deduplicated warning merging.
func TestAuditProposal(t *testing.T) {
	in := command.Proposal{
		Command:     "rm -rf /",
		Explanation: "remove files",
		RiskLevel:   command.RiskSafe,
		Warnings:    []string{"existing warning", `recursively deletes critical or wildcard target "/"`},
	}

	got, res := AuditProposal(in)
	if res.FinalRisk != command.RiskDangerous || got.RiskLevel != command.RiskDangerous {
		t.Fatalf("AuditProposal() risk = (%q, %q), want dangerous", res.FinalRisk, got.RiskLevel)
	}

	wantWarnings := []string{"existing warning", `recursively deletes critical or wildcard target "/"`}
	if !reflect.DeepEqual(got.Warnings, wantWarnings) {
		t.Fatalf("AuditProposal() warnings = %v, want %v", got.Warnings, wantWarnings)
	}
}
