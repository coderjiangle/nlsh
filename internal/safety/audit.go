package safety

import (
	"fmt"
	"strings"
	"unicode"

	"nlsh/internal/command"
)

const maxAuditDepth = 6

// Finding records a single static rule match found during command inspection.
type Finding struct {
	Rule   string
	Level  command.RiskLevel
	Reason string
}

// Result contains the deterministic local audit outcome and merged final risk level.
type Result struct {
	LocalRisk command.RiskLevel
	FinalRisk command.RiskLevel
	Findings  []Finding
	Reasons   []string
}

// RiskRank maps a RiskLevel to an ordered severity rank (unknown values fail safe as dangerous).
func RiskRank(level command.RiskLevel) int {
	switch level {
	case command.RiskSafe:
		return 1
	case command.RiskModerate:
		return 2
	case command.RiskDangerous:
		return 3
	default:
		return 3
	}
}

// MaxRisk returns the higher severity between two risk levels.
func MaxRisk(a, b command.RiskLevel) command.RiskLevel {
	if RiskRank(a) >= RiskRank(b) {
		return normalizeRisk(a)
	}
	return normalizeRisk(b)
}

func normalizeRisk(level command.RiskLevel) command.RiskLevel {
	switch level {
	case command.RiskSafe, command.RiskModerate, command.RiskDangerous:
		return level
	default:
		return command.RiskDangerous
	}
}

// Audit evaluates cmdText offline and returns the merged risk level with deterministic reasons.
func Audit(cmdText string, modelRisk command.RiskLevel) Result {
	res := Result{
		LocalRisk: command.RiskSafe,
	}

	seen := make(map[string]struct{})
	addFinding := func(rule string, level command.RiskLevel, reason string) {
		key := rule + "|" + string(level) + "|" + reason
		if _, ok := seen[key]; ok {
			return
		}
		seen[key] = struct{}{}
		res.Findings = append(res.Findings, Finding{
			Rule:   rule,
			Level:  level,
			Reason: reason,
		})
		res.Reasons = append(res.Reasons, reason)
		res.LocalRisk = MaxRisk(res.LocalRisk, level)
	}

	auditRecursive(cmdText, 0, addFinding)

	if hasTerminalControlChars(cmdText) {
		addFinding("control-char-in-command", command.RiskDangerous, "command contains raw terminal control characters")
	}

	if strings.TrimSpace(cmdText) == "" {
		addFinding("empty-command", command.RiskDangerous, "command is empty")
	}

	// Unknown model risk fails safe to dangerous with an explicit reason.
	switch modelRisk {
	case command.RiskSafe, command.RiskModerate, command.RiskDangerous:
	default:
		addFinding("invalid-model-risk", command.RiskDangerous, fmt.Sprintf("unrecognized model risk level %q", modelRisk))
	}

	res.FinalRisk = MaxRisk(res.LocalRisk, modelRisk)
	return res
}

// AuditProposal runs local static auditing on proposal and returns an updated copy with merged risk and warnings.
func AuditProposal(proposal command.Proposal) (command.Proposal, Result) {
	result := Audit(proposal.Command, proposal.RiskLevel)
	updated := proposal
	updated.RiskLevel = result.FinalRisk

	existing := make(map[string]struct{}, len(proposal.Warnings))
	mergedWarnings := make([]string, 0, len(proposal.Warnings)+len(result.Reasons))
	for _, w := range proposal.Warnings {
		if trimmed := strings.TrimSpace(w); trimmed != "" {
			existing[trimmed] = struct{}{}
			mergedWarnings = append(mergedWarnings, trimmed)
		}
	}
	for _, reason := range result.Reasons {
		if _, ok := existing[reason]; !ok {
			existing[reason] = struct{}{}
			mergedWarnings = append(mergedWarnings, reason)
		}
	}
	updated.Warnings = mergedWarnings
	return updated, result
}

type findingSink func(rule string, level command.RiskLevel, reason string)

// auditRecursive lexes and inspects commands and nested substitutions up to maxAuditDepth.
func auditRecursive(cmdText string, depth int, add findingSink) {
	if depth >= maxAuditDepth {
		add("max-depth", command.RiskModerate, "nested shell construct exceeded static analysis depth")
		return
	}

	lexed := lexCommand(cmdText)
	if lexed.unclosedQuote {
		add("unclosed-quote", command.RiskModerate, "command contains unclosed quotes that limit static verification")
	}
	if lexed.hasForkBomb {
		add("fork-bomb", command.RiskDangerous, "command defines a recursive fork bomb pattern")
	}

	for _, pipe := range lexed.pipelines {
		auditPipeline(pipe, depth, add)
	}
}

// auditPipeline evaluates cross-stage pipe rules and per-command rules in one pipeline.
func auditPipeline(pipe pipeline, depth int, add findingSink) {
	sawRemoteFetch := false

	for _, cmd := range pipe.commands {
		for _, sub := range cmd.subCmds {
			add("command-substitution", command.RiskModerate, "command contains dynamic command or process substitution")
			auditRecursive(sub, depth+1, add)
		}

		for _, target := range cmd.redirTargets {
			if isRawBlockDevice(target) {
				add("raw-device-redirect", command.RiskDangerous, fmt.Sprintf("redirects output to raw block device %q", target))
			} else if containsDynamicVar(target) && strings.HasPrefix(target, "/dev/") {
				add("dynamic-device-redirect", command.RiskModerate, fmt.Sprintf("redirects output to dynamic device path %q", target))
			}
		}

		words := unwrapCommandWords(cmd.words)
		if len(words) == 0 {
			continue
		}

		if words[0].hasDynamic {
			add("dynamic-command", command.RiskModerate, "command executable is dynamically constructed")
		}

		cmdName := normalizeCmdName(words[0].value)
		args := words[1:]

		if isRemoteFetcher(cmdName) {
			sawRemoteFetch = true
		}
		if sawRemoteFetch && isShellOrInterpreter(cmdName) {
			add("remote-script-pipe", command.RiskDangerous, fmt.Sprintf("pipes remote content directly into %s", cmdName))
		}

		if isShellOrInterpreter(cmdName) {
			for _, sub := range cmd.subCmds {
				if containsRemoteFetch(sub) {
					add("remote-script-procsub", command.RiskDangerous, fmt.Sprintf("passes remote content into %s via process substitution", cmdName))
				}
			}
		}

		auditSimpleCommand(cmdName, args, depth, add)
	}
}

// auditSimpleCommand applies static rules for a single unwrapped command name and its arguments.
func auditSimpleCommand(cmdName string, args []token, depth int, add findingSink) {
	switch cmdName {
	case "rm":
		auditRM(args, add)
	case "dd":
		auditDD(args, add)
	case "mkfs", "mke2fs", "mkswap":
		add("filesystem-format", command.RiskDangerous, fmt.Sprintf("%s formats or overwrites a filesystem", cmdName))
	case "fdisk", "parted", "gdisk", "cfdisk", "sfdisk", "wipefs":
		add("disk-partition", command.RiskDangerous, fmt.Sprintf("%s modifies disk partitions or filesystem signatures", cmdName))
	case "tee":
		auditTee(args, add)
	case "chmod":
		auditChmod(args, add)
	case "chown", "chgrp":
		auditChown(cmdName, args, add)
	case "shutdown", "reboot", "poweroff", "halt":
		add("system-power", command.RiskDangerous, fmt.Sprintf("%s powers off or reboots the system", cmdName))
	case "init", "telinit":
		auditInit(cmdName, args, add)
	case "systemctl":
		auditSystemctl(args, add)
	case "eval":
		add("dynamic-eval", command.RiskModerate, "eval executes dynamically assembled shell code")
		if len(args) > 0 {
			joined := joinTokenValues(args)
			if strings.TrimSpace(joined) != "" {
				auditRecursive(joined, depth+1, add)
			}
		}
	case "sh", "bash", "zsh", "dash", "ash", "ksh", "fish":
		auditShellExec(cmdName, args, depth, add)
	case "xargs":
		auditXargs(args, depth, add)
	default:
		if strings.HasPrefix(cmdName, "mkfs.") {
			add("filesystem-format", command.RiskDangerous, fmt.Sprintf("%s formats or overwrites a filesystem", cmdName))
		}
	}
}

// unwrapCommandWords strips inline env assignments and transparent wrapper commands (sudo, env, etc.).
func unwrapCommandWords(words []token) []token {
	cur := words
	for len(cur) > 0 {
		if isEnvAssignment(cur[0].value) {
			cur = cur[1:]
			continue
		}

		name := normalizeCmdName(cur[0].value)
		switch name {
		case "if", "elif", "then", "else", "while", "until", "do", "!", "coproc":
			// Strip compound shell keywords and pipeline negation to inspect the underlying command.
			cur = cur[1:]
		case "for", "select", "case":
			// Loop/case headers hold iteration or match items rather than an executable command;
			// any nested substitutions inside them were already audited above.
			return nil
		case "sudo", "doas":
			cur = skipPrefixOptions(cur[1:], map[string]bool{
				"-u": true, "-g": true, "-C": true, "-D": true, "-h": true,
				"-p": true, "-r": true, "-t": true, "-T": true, "-U": true,
			})
		case "env":
			cur = skipPrefixOptions(cur[1:], map[string]bool{
				"-u": true, "-C": true, "-S": true, "-P": true,
			})
		case "command", "builtin", "exec", "nohup", "time":
			cur = skipPrefixOptions(cur[1:], nil)
		case "nice":
			cur = skipPrefixOptions(cur[1:], map[string]bool{"-n": true})
		case "timeout":
			rest := skipPrefixOptions(cur[1:], map[string]bool{"-s": true, "-k": true})
			if len(rest) > 0 && !strings.HasPrefix(rest[0].value, "-") {
				rest = rest[1:]
			}
			cur = rest
		case "busybox":
			cur = cur[1:]
		default:
			return cur
		}
	}
	return nil
}

// skipPrefixOptions advances past options and inline assignments of a wrapper command.
func skipPrefixOptions(args []token, valueFlags map[string]bool) []token {
	i := 0
	for i < len(args) {
		val := args[i].value
		if val == "--" {
			i++
			break
		}
		if strings.HasPrefix(val, "-") && val != "-" {
			if valueFlags != nil && valueFlags[val] && i+1 < len(args) {
				i += 2
				continue
			}
			i++
			continue
		}
		if isEnvAssignment(val) {
			i++
			continue
		}
		break
	}
	return args[i:]
}

func auditRM(args []token, add findingSink) {
	var recursive, noPreserveRoot bool
	var targets []token
	afterDoubleDash := false

	for _, arg := range args {
		v := arg.value
		if !afterDoubleDash && v == "--" {
			afterDoubleDash = true
			continue
		}
		if !afterDoubleDash && strings.HasPrefix(v, "-") && v != "-" {
			if v == "--no-preserve-root" {
				noPreserveRoot = true
				continue
			}
			if v == "--recursive" {
				recursive = true
				continue
			}
			if !strings.HasPrefix(v, "--") {
				for _, ch := range v[1:] {
					if ch == 'r' || ch == 'R' {
						recursive = true
					}
				}
			}
			continue
		}
		targets = append(targets, arg)
	}

	if noPreserveRoot {
		add("rm-no-preserve-root", command.RiskDangerous, "rm uses --no-preserve-root")
	}
	if !recursive {
		return
	}

	hasTargetFinding := false
	for _, t := range targets {
		norm := normalizePosixTarget(t.value)
		switch {
		case isDangerousRMTarget(norm):
			add("rm-dangerous-target", command.RiskDangerous, fmt.Sprintf("recursively deletes critical or wildcard target %q", t.value))
			hasTargetFinding = true
		case containsDynamicVar(t.value) && strings.Contains(norm, "/*"):
			add("rm-dynamic-root-glob", command.RiskDangerous, fmt.Sprintf("recursive rm target %q can expand to /* if variable is empty", t.value))
			hasTargetFinding = true
		case t.hasDynamic || containsDynamicVar(t.value):
			add("rm-dynamic-target", command.RiskModerate, fmt.Sprintf("recursive rm targets dynamic expression %q", t.value))
			hasTargetFinding = true
		}
	}
	if !hasTargetFinding {
		add("rm-recursive", command.RiskModerate, "recursively deletes directories")
	}
}

func auditDD(args []token, add findingSink) {
	for _, arg := range args {
		if target, ok := strings.CutPrefix(arg.value, "of="); ok {
			if isRawBlockDevice(target) || (strings.HasPrefix(target, "/dev/") && !isHarmlessDevNode(target)) {
				add("dd-raw-device", command.RiskDangerous, fmt.Sprintf("dd writes directly to device %q", target))
			} else if containsDynamicVar(target) || arg.hasDynamic {
				add("dd-dynamic-target", command.RiskModerate, fmt.Sprintf("dd output target %q is dynamically constructed", target))
			}
		}
	}
}

func auditTee(args []token, add findingSink) {
	afterDash := false
	for _, arg := range args {
		if !afterDash && arg.value == "--" {
			afterDash = true
			continue
		}
		if !afterDash && strings.HasPrefix(arg.value, "-") {
			continue
		}
		if isRawBlockDevice(arg.value) {
			add("raw-device-tee", command.RiskDangerous, fmt.Sprintf("tee writes directly to block device %q", arg.value))
		}
	}
}

func auditChmod(args []token, add findingSink) {
	recursive, hasRef, positional := parsePermArgs(args)
	if len(positional) == 0 {
		return
	}

	var mode string
	var paths []token
	if hasRef {
		paths = positional
	} else {
		mode = positional[0].value
		paths = positional[1:]
	}

	if recursive {
		for _, p := range paths {
			if isCriticalSystemPath(normalizePosixTarget(p.value)) {
				add("recursive-critical-chmod", command.RiskDangerous, fmt.Sprintf("recursively modifies permissions on critical path %q", p.value))
				return
			}
		}
		add("recursive-chmod", command.RiskModerate, "recursively modifies file permissions")
	}

	if isOverlyPermissiveMode(mode) {
		add("permissive-chmod", command.RiskModerate, fmt.Sprintf("grants broad write permissions (%s)", mode))
	}
}

func auditChown(cmdName string, args []token, add findingSink) {
	recursive, hasRef, positional := parsePermArgs(args)
	if !recursive {
		return
	}

	paths := positional
	if !hasRef && len(positional) > 0 {
		paths = positional[1:]
	}

	for _, p := range paths {
		if isCriticalSystemPath(normalizePosixTarget(p.value)) {
			add("recursive-critical-chown", command.RiskDangerous, fmt.Sprintf("recursively alters ownership via %s on critical path %q", cmdName, p.value))
			return
		}
	}
	add("recursive-chown", command.RiskModerate, fmt.Sprintf("recursively alters ownership via %s", cmdName))
}

func parsePermArgs(args []token) (recursive, hasReference bool, positional []token) {
	afterDash := false
	for _, arg := range args {
		v := arg.value
		if !afterDash && v == "--" {
			afterDash = true
			continue
		}
		if !afterDash && strings.HasPrefix(v, "-") && v != "-" {
			if v == "--recursive" {
				recursive = true
				continue
			}
			if strings.HasPrefix(v, "--reference=") {
				hasReference = true
				continue
			}
			if !strings.HasPrefix(v, "--") && strings.ContainsRune(v[1:], 'R') {
				recursive = true
			}
			continue
		}
		positional = append(positional, arg)
	}
	return recursive, hasReference, positional
}

func auditInit(cmdName string, args []token, add findingSink) {
	for _, arg := range args {
		if arg.value == "0" || arg.value == "6" {
			add("system-runlevel", command.RiskDangerous, fmt.Sprintf("%s %s halts or reboots the system", cmdName, arg.value))
			return
		}
	}
}

func auditSystemctl(args []token, add findingSink) {
	for _, arg := range args {
		if strings.HasPrefix(arg.value, "-") {
			continue
		}
		switch arg.value {
		case "poweroff", "reboot", "halt":
			add("system-power", command.RiskDangerous, fmt.Sprintf("systemctl %s powers off or reboots the system", arg.value))
		}
		return
	}
}

func auditShellExec(cmdName string, args []token, depth int, add findingSink) {
	for i := 0; i < len(args); i++ {
		v := args[i].value
		if v == "--" {
			break
		}
		if strings.HasPrefix(v, "-") && !strings.HasPrefix(v, "--") && strings.ContainsRune(v[1:], 'c') {
			if i+1 < len(args) {
				scriptArg := args[i+1]
				if scriptArg.hasDynamic || containsDynamicVar(scriptArg.value) {
					add("dynamic-shell-exec", command.RiskModerate, fmt.Sprintf("%s -c executes a dynamically constructed string", cmdName))
				}
				auditRecursive(scriptArg.value, depth+1, add)
			}
			return
		}
	}
}

func auditXargs(args []token, depth int, add findingSink) {
	rest := skipPrefixOptions(args, map[string]bool{
		"-I": true, "-i": true, "-n": true, "-P": true, "-d": true,
		"-E": true, "-L": true, "-s": true, "-a": true,
	})
	if len(rest) == 0 {
		return
	}
	joined := joinTokenValues(rest)
	if strings.TrimSpace(joined) != "" {
		auditRecursive(joined, depth+1, add)
	}
	if normalizeCmdName(rest[0].value) == "rm" {
		add("xargs-rm", command.RiskModerate, "xargs passes dynamic input items to rm")
	}
}

func isRemoteFetcher(cmdName string) bool {
	switch cmdName {
	case "curl", "wget", "fetch", "lynx", "http", "xh":
		return true
	default:
		return false
	}
}

func isShellOrInterpreter(cmdName string) bool {
	switch cmdName {
	case "sh", "bash", "zsh", "dash", "ash", "ksh", "fish", "csh", "tcsh",
		"python", "python2", "python3", "perl", "ruby", "node", "php", "eval", "source", ".":
		return true
	default:
		return false
	}
}

func containsRemoteFetch(cmdText string) bool {
	lexed := lexCommand(cmdText)
	for _, p := range lexed.pipelines {
		for _, c := range p.commands {
			words := unwrapCommandWords(c.words)
			if len(words) > 0 && isRemoteFetcher(normalizeCmdName(words[0].value)) {
				return true
			}
		}
	}
	return false
}

func normalizePosixTarget(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	for strings.Contains(s, "//") {
		s = strings.ReplaceAll(s, "//", "/")
	}
	if len(s) > 1 {
		s = strings.TrimRight(s, "/")
	}
	return s
}

func isDangerousRMTarget(norm string) bool {
	switch norm {
	case "/", "/*", "/.", "/..",
		"~", "~/*",
		"$HOME", "$HOME/*", "${HOME}", "${HOME}/*",
		"*", "./*", "../*", ".", "..":
		return true
	}
	if isCriticalSystemPath(norm) {
		return true
	}
	if strings.HasSuffix(norm, "/*") {
		parent := strings.TrimSuffix(norm, "/*")
		if isCriticalSystemPath(parent) {
			return true
		}
	}
	return false
}

func isCriticalSystemPath(norm string) bool {
	switch norm {
	case "/", "/*", "/bin", "/boot", "/dev", "/etc", "/home",
		"/lib", "/lib64", "/opt", "/proc", "/root", "/run",
		"/sbin", "/srv", "/sys", "/usr", "/var":
		return true
	}
	if strings.HasSuffix(norm, "/*") {
		parent := strings.TrimSuffix(norm, "/*")
		switch parent {
		case "/bin", "/boot", "/dev", "/etc", "/home",
			"/lib", "/lib64", "/opt", "/proc", "/root", "/run",
			"/sbin", "/srv", "/sys", "/usr", "/var":
			return true
		}
	}
	return false
}

func isRawBlockDevice(target string) bool {
	norm := normalizePosixTarget(target)
	if !strings.HasPrefix(norm, "/dev/") || isHarmlessDevNode(norm) {
		return false
	}
	rest := strings.TrimPrefix(norm, "/dev/")
	for _, prefix := range []string{"sd", "hd", "vd", "xvd", "nvme", "mmcblk", "loop", "md", "dm-", "mapper/", "disk/"} {
		if strings.HasPrefix(rest, prefix) {
			return true
		}
	}
	return false
}

func isHarmlessDevNode(norm string) bool {
	switch norm {
	case "/dev/null", "/dev/zero", "/dev/stdout", "/dev/stderr", "/dev/stdin",
		"/dev/tty", "/dev/random", "/dev/urandom":
		return true
	}
	return strings.HasPrefix(norm, "/dev/pts/") || strings.HasPrefix(norm, "/dev/tty")
}

func isOverlyPermissiveMode(mode string) bool {
	m := strings.TrimSpace(mode)
	return m == "777" || m == "0777" || strings.Contains(m, "a+rwx") || strings.Contains(m, "o+w") || strings.Contains(m, "+s")
}

func isEnvAssignment(word string) bool {
	eq := strings.IndexByte(word, '=')
	if eq <= 0 {
		return false
	}
	name := word[:eq]
	for i := 0; i < len(name); i++ {
		c := name[i]
		if i == 0 && c >= '0' && c <= '9' {
			return false
		}
		isIdent := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_'
		if !isIdent {
			return false
		}
	}
	return true
}

func containsDynamicVar(s string) bool {
	return strings.ContainsAny(s, "$`")
}

func joinTokenValues(tokens []token) string {
	parts := make([]string, 0, len(tokens))
	for _, t := range tokens {
		parts = append(parts, t.value)
	}
	return strings.Join(parts, " ")
}

// hasTerminalControlChars detects raw control runes (excluding \n and \t) that can spoof previews.
func hasTerminalControlChars(s string) bool {
	for _, r := range s {
		if r == '\n' || r == '\t' {
			continue
		}
		if unicode.IsControl(r) {
			return true
		}
	}
	return false
}
