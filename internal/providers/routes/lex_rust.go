package routes

import "strings"

// lexRust tokenises Rust source (The Rust Reference, "Lexical structure"): line comments, nested block
// comments, string literals with escapes, raw strings r"…" and r#"…"# with any number of hashes, byte and C
// strings (b"…", br#"…"#, c"…"), character literals told apart from lifetimes, raw identifiers r#name.
func lexRust(src []byte) ([]tok, error) {
	l := &lexer{src: src, line: 1}
	for l.err == nil {
		l.skipSpace()
		if l.pos >= len(src) {
			break
		}
		c := src[l.pos]
		switch {
		case c == '/' && l.peek(1) == '/':
			for l.pos < len(src) && src[l.pos] != '\n' {
				l.pos++
			}
		case c == '/' && l.peek(1) == '*':
			l.rustBlockComment()
		case c == '"':
			l.rustString(l.pos+1, 0, true)
		case (c == 'r' || c == 'b' || c == 'c') && l.rustPrefixedString():
		case c == '\'':
			l.rustQuote()
		case c >= '0' && c <= '9':
			l.lexNumber()
		default:
			if name, ok := l.lexIdent(); ok {
				l.emit(tIdent, name, l.line)
				continue
			}
			l.lexPunct()
		}
	}
	return l.out, l.err
}

// rustBlockComment skips a block comment; Rust block comments nest.
func (l *lexer) rustBlockComment() {
	depth := 0
	for l.pos < len(l.src) {
		switch {
		case l.src[l.pos] == '/' && l.peek(1) == '*':
			depth++
			l.pos += 2
		case l.src[l.pos] == '*' && l.peek(1) == '/':
			depth--
			l.pos += 2
			if depth == 0 {
				return
			}
		default:
			if l.src[l.pos] == '\n' {
				l.line++
			}
			l.pos++
		}
	}
	l.err = errUnterminated
}

// rustPrefixedString handles r"…", r#"…"#, b"…", br"…", c"…", cr"…" and raw identifiers r#name. It reports
// false when the prefix letters start an ordinary identifier.
func (l *lexer) rustPrefixedString() bool {
	i := l.pos
	if l.src[i] == 'b' || l.src[i] == 'c' {
		i++
		if i < len(l.src) && l.src[i] == '"' {
			l.rustString(i+1, 0, true)
			return true
		}
		if i < len(l.src) && l.src[i] == '\'' && l.src[l.pos] == 'b' {
			l.pos = i
			l.rustQuote()
			return true
		}
	}
	if i >= len(l.src) || l.src[i] != 'r' {
		return false
	}
	i++
	hashes := 0
	for i < len(l.src) && l.src[i] == '#' {
		hashes++
		i++
	}
	if i < len(l.src) && l.src[i] == '"' {
		l.rustString(i+1, hashes, false)
		return true
	}
	if hashes == 1 && l.pos+1 < len(l.src) && l.src[l.pos] == 'r' {
		// A raw identifier: r#match is the identifier "match".
		l.pos += 2
		if name, ok := l.lexIdent(); ok {
			l.emit(tIdent, name, l.line)
			return true
		}
		l.pos -= 2
	}
	return false
}

// rustString reads a string whose body starts at from. A raw string (escapes false) ends at a quote followed
// by the given number of hashes.
func (l *lexer) rustString(from, hashes int, escapes bool) {
	line := l.line
	var b strings.Builder
	known := true
	i := from
	for i < len(l.src) {
		c := l.src[i]
		if c == '"' {
			if strings.HasPrefix(string(l.src[i+1:min(i+1+hashes, len(l.src))]), strings.Repeat("#", hashes)) && i+1+hashes <= len(l.src) {
				l.countLines(from, i)
				l.pos = i + 1 + hashes
				t := tok{k: tStr, s: b.String(), line: line, interp: !known}
				l.emitTok(t)
				return
			}
		}
		if escapes && c == '\\' {
			text, n, ok := decodeEscape(l.src, i+1)
			if !ok {
				known = false
			}
			if i+1 < len(l.src) && l.src[i+1] == '\n' {
				// A line continuation also drops the whitespace that starts the next line.
				j := i + 2
				for j < len(l.src) && (l.src[j] == ' ' || l.src[j] == '\t' || l.src[j] == '\n' || l.src[j] == '\r') {
					j++
				}
				i = j
				continue
			}
			b.WriteString(text)
			i += 1 + n
			continue
		}
		if !l.stringValue(&b, c) {
			known = false
		}
		i++
	}
	l.err = errUnterminated
}

// rustQuote decides between a character literal ('a', '\n', '\u{1F600}', 'é') and a lifetime or label ('a,
// 'static). A character literal is emitted as a number token: its value never matters here.
func (l *lexer) rustQuote() {
	i := l.pos + 1
	if i < len(l.src) && l.src[i] == '\\' {
		// An escaped character: up to the closing quote, at most a few bytes away.
		for j := i + 1; j < len(l.src) && j < i+16; j++ {
			if l.src[j] == '\'' {
				l.emit(tNum, "'c'", l.line)
				l.pos = j + 1
				return
			}
			if l.src[j] == '\n' {
				break
			}
		}
		l.err = errUnterminated
		return
	}
	// One character (any UTF-8 sequence) followed by a quote is a character literal.
	if i < len(l.src) {
		n := 1
		for n < 4 && i+n < len(l.src) && l.src[i+n]&0xC0 == 0x80 {
			n++
		}
		if i+n < len(l.src) && l.src[i+n] == '\'' && l.src[i] != '\n' {
			l.emit(tNum, "'c'", l.line)
			l.pos = i + n + 1
			return
		}
	}
	// A lifetime: the quote and the identifier that follows.
	l.pos++
	if name, ok := l.lexIdent(); ok {
		l.emit(tPunct, "'"+name, l.line)
		return
	}
	l.emit(tPunct, "'", l.line)
}
