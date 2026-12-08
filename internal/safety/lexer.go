// Package safety performs deterministic, offline static risk analysis on shell commands.
package safety

import (
	"path"
	"strings"
)

// tokenKind classifies lexical tokens extracted from a shell command string.
type tokenKind int

const (
	tokenWord  tokenKind = iota
	tokenSep             // ;, &&, ||, &, newline
	tokenPipe            // |, |&
	tokenRedir           // >, >>, >|, &>, &>>, <, <<, <>
	tokenLParen
	tokenRParen
	tokenLBrace
	tokenRBrace
)

// token represents a single shell word or operator without executing or expanding it.
type token struct {
	kind        tokenKind
	raw         string
	value       string
	hasDynamic  bool
	subCmds     []string
	outProcSubs []string
	unclosed    bool
}

// commandUnit holds the words and redirection targets of one simple command inside a pipeline.
type commandUnit struct {
	words        []token
	redirTargets []string
	hasDynamic   bool
	subCmds      []string
	outProcSubs  []string
}

// pipeline represents one or more commands connected by pipes (| or |&).
type pipeline struct {
	commands []commandUnit
}

// lexResult contains parsed pipelines plus structural warnings from tokenization.
type lexResult struct {
	pipelines     []pipeline
	unclosedQuote bool
	hasForkBomb   bool
}

// lexCommand tokenizes a shell string into pipelines of simple commands without execution.
func lexCommand(input string) lexResult {
	tokens, unclosed := tokenize(input)
	res := lexResult{
		unclosedQuote: unclosed,
	}

	if detectForkBomb(tokens) {
		res.hasForkBomb = true
	}

	// Split token stream by command separators into pipelines, and by | into commandUnits.
	var currentPipe pipeline
	var currentCmd commandUnit
	expectRedirTarget := false
	expectWriteRedir := false

	flushCmd := func() {
		if len(currentCmd.words) > 0 || len(currentCmd.redirTargets) > 0 || currentCmd.hasDynamic {
			currentPipe.commands = append(currentPipe.commands, currentCmd)
			currentCmd = commandUnit{}
		}
	}
	flushPipe := func() {
		flushCmd()
		if len(currentPipe.commands) > 0 {
			res.pipelines = append(res.pipelines, currentPipe)
			currentPipe = pipeline{}
		}
	}

	for _, tok := range tokens {
		if tok.hasDynamic {
			currentCmd.hasDynamic = true
		}
		if len(tok.subCmds) > 0 {
			currentCmd.subCmds = append(currentCmd.subCmds, tok.subCmds...)
		}
		if len(tok.outProcSubs) > 0 {
			currentCmd.outProcSubs = append(currentCmd.outProcSubs, tok.outProcSubs...)
		}

		if expectRedirTarget {
			isWrite := expectWriteRedir
			expectRedirTarget = false
			expectWriteRedir = false
			if tok.kind == tokenWord {
				if isWrite {
					currentCmd.redirTargets = append(currentCmd.redirTargets, tok.value)
				}
				continue
			}
		}

		switch tok.kind {
		case tokenSep:
			flushPipe()
		case tokenPipe:
			flushCmd()
		case tokenRedir:
			expectRedirTarget = true
			expectWriteRedir = isWriteRedir(tok.raw)
		case tokenWord:
			currentCmd.words = append(currentCmd.words, tok)
		case tokenLParen, tokenRParen, tokenLBrace, tokenRBrace:
			// Group delimiters act as command boundaries for static rule matching.
			flushPipe()
		}
	}
	flushPipe()

	return res
}

// tokenize scans shell text into words and operators while tracking quoting and substitutions.
func tokenize(input string) ([]token, bool) {
	var tokens []token
	var unclosedQuote bool

	i := 0
	n := len(input)
	braceDepth := 0
	var prevKind tokenKind
	hasPrev := false

	for i < n {
		// Skip spaces and tabs; newlines act as command separators.
		ch := input[i]
		if ch == ' ' || ch == '\t' || ch == '\r' {
			i++
			continue
		}
		if ch == '\n' {
			tokens = append(tokens, token{kind: tokenSep, raw: "\n"})
			prevKind = tokenSep
			hasPrev = true
			i++
			continue
		}
		if ch == '#' {
			// Comment outside quotes runs until newline.
			for i < n && input[i] != '\n' {
				i++
			}
			continue
		}

		// Handle two-char and single-char operators.
		if opTok, nextIdx, ok := readOperator(input, i, hasPrev && prevKind == tokenRParen, braceDepth > 0); ok {
			if opTok.unclosed {
				unclosedQuote = true
			}
			if opTok.kind == tokenLBrace {
				braceDepth++
			} else if opTok.kind == tokenRBrace && braceDepth > 0 {
				braceDepth--
			}
			tokens = append(tokens, opTok)
			prevKind = opTok.kind
			hasPrev = true
			i = nextIdx
			continue
		}

		// Read one shell word (may combine adjacent quoted/unquoted segments).
		wordTok, nextIdx, unclosed := readWord(input, i, braceDepth > 0)
		if unclosed {
			unclosedQuote = true
		}
		tokens = append(tokens, wordTok)
		prevKind = wordTok.kind
		hasPrev = true
		i = nextIdx
	}

	return tokens, unclosedQuote
}

// readOperator parses shell separators, pipes, parentheses, braces, and redirections at index i.
func readOperator(input string, i int, afterRParen, inBrace bool) (token, int, bool) {
	n := len(input)
	ch := input[i]

	// Check fd-prefixed redirections such as 1>, 2>, 1>>, 2>&1, 0<&3.
	if (ch >= '0' && ch <= '9') && i+1 < n && (input[i+1] == '>' || input[i+1] == '<') {
		next := scanRedirOp(input, i+1)
		return token{kind: tokenRedir, raw: input[i:next]}, next, true
	}

	if i+1 < n {
		two := input[i : i+2]
		switch two {
		case "&&", "||":
			return token{kind: tokenSep, raw: two}, i + 2, true
		case "|&":
			return token{kind: tokenPipe, raw: two}, i + 2, true
		case "&>", ">>", ">|", ">&", "<>", "<&", "<<":
			if two == "&>" && i+2 < n && input[i+2] == '>' {
				return token{kind: tokenRedir, raw: "&>>"}, i + 3, true
			}
			if two == "<<" && i+2 < n && (input[i+2] == '<' || input[i+2] == '-') {
				return token{kind: tokenRedir, raw: input[i : i+3]}, i + 3, true
			}
			return token{kind: tokenRedir, raw: two}, i + 2, true
		case "<(", ">(":
			// Process substitution <(cmd) or >(cmd): capture inner command for recursive auditing.
			inner, next, closed := readBalanced(input, i+2, '(', ')')
			var subs, outSubs []string
			if strings.TrimSpace(inner) != "" {
				subs = append(subs, inner)
				if two == ">(" {
					outSubs = append(outSubs, inner)
				}
			}
			return token{
				kind:        tokenWord,
				raw:         input[i:next],
				value:       input[i:next],
				hasDynamic:  true,
				subCmds:     subs,
				outProcSubs: outSubs,
				unclosed:    !closed,
			}, next, true
		}
	}

	switch ch {
	case ';', '&':
		return token{kind: tokenSep, raw: string(ch)}, i + 1, true
	case '|':
		return token{kind: tokenPipe, raw: "|"}, i + 1, true
	case '>', '<':
		return token{kind: tokenRedir, raw: string(ch)}, i + 1, true
	case '(':
		return token{kind: tokenLParen, raw: "("}, i + 1, true
	case ')':
		return token{kind: tokenRParen, raw: ")"}, i + 1, true
	case '{':
		// Brace acts as group delimiter after () or when followed by whitespace/EOF.
		if afterRParen || i+1 == n || isShellDelimiter(input[i+1]) {
			return token{kind: tokenLBrace, raw: "{"}, i + 1, true
		}
	case '}':
		if inBrace || i+1 == n || isShellDelimiter(input[i+1]) {
			return token{kind: tokenRBrace, raw: "}"}, i + 1, true
		}
	}

	return token{}, i, false
}

// scanRedirOp consumes a redirection operator starting at '>' or '<' after a file descriptor digit.
func scanRedirOp(input string, i int) int {
	n := len(input)
	if i+1 < n {
		switch input[i : i+2] {
		case ">>", ">|", ">&", "<>", "<&":
			return i + 2
		case "<<":
			if i+2 < n && (input[i+2] == '<' || input[i+2] == '-') {
				return i + 3
			}
			return i + 2
		}
	}
	return i + 1
}

// readWord parses a single word token, unquoting quotes/escapes and capturing substitutions.
func readWord(input string, start int, inBrace bool) (token, int, bool) {
	var val strings.Builder
	var subCmds []string
	var hasDynamic, unclosed bool

	i := start
	n := len(input)

	for i < n {
		ch := input[i]
		if isWordBreak(input, i, inBrace) {
			break
		}

		switch ch {
		case '\'':
			// Single-quoted segment: literal until closing '.
			i++
			closed := false
			for i < n {
				if input[i] == '\'' {
					closed = true
					i++
					break
				}
				val.WriteByte(input[i])
				i++
			}
			if !closed {
				unclosed = true
			}

		case '"':
			// Double-quoted segment: supports escapes and detects $ / backtick expansions.
			i++
			closed := false
			for i < n {
				c := input[i]
				if c == '"' {
					closed = true
					i++
					break
				}
				if c == '\\' && i+1 < n {
					next := input[i+1]
					if next == '\n' {
						i += 2
						continue
					}
					if next == '"' || next == '\\' || next == '$' || next == '`' {
						val.WriteByte(next)
						i += 2
						continue
					}
				}
				if c == '$' {
					hasDynamic = true
					if i+1 < n && input[i+1] == '{' {
						// Keep ${...} parameter expansions intact so their closing brace never ends the word.
						_, nextIdx, ok := readBalanced(input, i+2, '{', '}')
						if !ok {
							unclosed = true
						}
						val.WriteString(input[i:nextIdx])
						i = nextIdx
						continue
					}
					if i+1 < n && input[i+1] == '(' {
						inner, nextIdx, ok := readBalanced(input, i+2, '(', ')')
						if ok && strings.TrimSpace(inner) != "" {
							subCmds = append(subCmds, inner)
						}
						val.WriteString(input[i:nextIdx])
						i = nextIdx
						continue
					}
				}
				if c == '`' {
					hasDynamic = true
					inner, nextIdx, ok := readBacktick(input, i+1)
					if ok && strings.TrimSpace(inner) != "" {
						subCmds = append(subCmds, inner)
					}
					val.WriteString(input[i:nextIdx])
					i = nextIdx
					continue
				}
				val.WriteByte(c)
				i++
			}
			if !closed {
				unclosed = true
			}

		case '\\':
			if i+1 < n {
				if input[i+1] == '\n' {
					i += 2
					continue
				}
				val.WriteByte(input[i+1])
				i += 2
				continue
			}
			val.WriteByte(ch)
			i++

		case '$':
			hasDynamic = true
			if i+1 < n && input[i+1] == '{' {
				// Keep ${...} parameter expansions intact so their closing brace is not taken as a group end.
				_, nextIdx, ok := readBalanced(input, i+2, '{', '}')
				if !ok {
					unclosed = true
				}
				val.WriteString(input[i:nextIdx])
				i = nextIdx
				continue
			}
			if i+1 < n && input[i+1] == '(' {
				inner, nextIdx, ok := readBalanced(input, i+2, '(', ')')
				if ok && strings.TrimSpace(inner) != "" {
					subCmds = append(subCmds, inner)
				}
				val.WriteString(input[i:nextIdx])
				i = nextIdx
				continue
			}
			val.WriteByte(ch)
			i++

		case '`':
			hasDynamic = true
			inner, nextIdx, ok := readBacktick(input, i+1)
			if ok && strings.TrimSpace(inner) != "" {
				subCmds = append(subCmds, inner)
			}
			val.WriteString(input[i:nextIdx])
			i = nextIdx

		default:
			val.WriteByte(ch)
			i++
		}
	}

	raw := input[start:i]
	v := val.String()
	return token{
		kind:       tokenWord,
		raw:        raw,
		value:      v,
		hasDynamic: hasDynamic,
		subCmds:    subCmds,
	}, i, unclosed
}

// readBalanced reads until the matching closing delimiter, respecting quotes.
func readBalanced(input string, start int, openCh, closeCh byte) (string, int, bool) {
	depth := 1
	i := start
	n := len(input)
	inSingle := false
	inDouble := false

	for i < n {
		c := input[i]
		if !inSingle && c == '\\' && i+1 < n {
			i += 2
			continue
		}
		if !inDouble && c == '\'' {
			inSingle = !inSingle
			i++
			continue
		}
		if !inSingle && c == '"' {
			inDouble = !inDouble
			i++
			continue
		}
		if !inSingle && !inDouble {
			switch c {
			case openCh:
				depth++
			case closeCh:
				depth--
				if depth == 0 {
					return input[start:i], i + 1, true
				}
			}
		}
		i++
	}
	return input[start:n], n, false
}

// readBacktick reads a backtick command substitution until the closing backtick.
func readBacktick(input string, start int) (string, int, bool) {
	i := start
	n := len(input)
	for i < n {
		if input[i] == '\\' && i+1 < n {
			i += 2
			continue
		}
		if input[i] == '`' {
			return input[start:i], i + 1, true
		}
		i++
	}
	return input[start:n], n, false
}

// isWordBreak checks whether index i starts whitespace or a shell operator.
func isWordBreak(input string, i int, inBrace bool) bool {
	ch := input[i]
	if isShellDelimiter(ch) {
		return true
	}
	if ch == '>' || ch == '<' || ch == '|' || ch == '&' || ch == ';' || ch == '(' || ch == ')' {
		return true
	}
	if inBrace && ch == '}' {
		return true
	}
	return false
}

// isShellDelimiter reports whether ch is whitespace or a word-separating shell character.
func isShellDelimiter(ch byte) bool {
	return ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n'
}

// isWriteRedir identifies redirection operators that overwrite or write to a target path.
func isWriteRedir(op string) bool {
	return strings.Contains(op, ">")
}

// detectForkBomb looks for recursive self-calling shell functions combined with background pipes.
func detectForkBomb(tokens []token) bool {
	for i := 0; i+2 < len(tokens); i++ {
		var fnName string
		bodyStart := -1

		// Pattern 1: name() { ... }
		if tokens[i].kind == tokenWord && tokens[i+1].kind == tokenLParen && tokens[i+2].kind == tokenRParen {
			fnName = tokens[i].value
			bodyStart = i + 3
		} else if tokens[i].kind == tokenWord && tokens[i].value == "function" && tokens[i+1].kind == tokenWord {
			// Pattern 2: function name { ... } or function name() { ... }
			fnName = tokens[i+1].value
			bodyStart = i + 2
			if bodyStart+1 < len(tokens) && tokens[bodyStart].kind == tokenLParen && tokens[bodyStart+1].kind == tokenRParen {
				bodyStart += 2
			}
		}

		if fnName == "" || bodyStart < 0 || bodyStart >= len(tokens) || tokens[bodyStart].kind != tokenLBrace {
			continue
		}

		selfCalls := 0
		hasPipe := false
		hasBg := false
		for j := bodyStart + 1; j < len(tokens); j++ {
			if tokens[j].kind == tokenRBrace {
				break
			}
			if tokens[j].kind == tokenWord && tokens[j].value == fnName {
				selfCalls++
			}
			if tokens[j].kind == tokenPipe {
				hasPipe = true
			}
			if tokens[j].kind == tokenSep && tokens[j].raw == "&" {
				hasBg = true
			}
		}
		if selfCalls >= 2 && (hasPipe || hasBg) {
			return true
		}
	}
	return false
}

// normalizeCmdName extracts the lowercase POSIX basename of a command path (e.g. /bin/rm -> rm).
func normalizeCmdName(raw string) string {
	cleaned := strings.TrimSpace(raw)
	if cleaned == "" {
		return ""
	}
	return strings.ToLower(path.Base(cleaned))
}
