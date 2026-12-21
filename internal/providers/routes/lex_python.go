package routes

import "strings"

// lexPython tokenises Python (The Python Language Reference, "Lexical analysis"): comments, string literals
// with any combination of the prefixes r, b, u, f and t (in either case), triple-quoted strings, implicit line
// joining inside brackets and explicit joining with a backslash. It emits a tNL token at the end of every
// logical line, which is how decorators are told apart from the definition they decorate. Indentation is not
// tracked: no extractor needs it.
//
// An f-string (or t-string) with a replacement field has no known value. Adjacent literals are not joined.
func lexPython(src []byte) ([]tok, error) {
	l := &lexer{src: src, line: 1}
	depth := 0
	if len(src) >= 3 && string(src[:3]) == "\uFEFF" {
		l.pos = 3
	}
	for l.err == nil && l.pos < len(src) {
		c := src[l.pos]
		switch {
		case c == '\n':
			if depth == 0 && len(l.out) > 0 && l.out[len(l.out)-1].k != tNL {
				l.emit(tNL, "", l.line)
			}
			l.line++
			l.pos++
		case c == ' ' || c == '\t' || c == '\r' || c == '\f' || c == '\v':
			l.pos++
		case c == '\\' && (l.peek(1) == '\n' || (l.peek(1) == '\r' && l.peek(2) == '\n')):
			l.pos++
			for l.pos < len(src) && src[l.pos] != '\n' {
				l.pos++
			}
			l.pos++
			l.line++
		case c == '#':
			for l.pos < len(src) && src[l.pos] != '\n' {
				l.pos++
			}
		case c == '"' || c == '\'':
			l.pyString("")
		case c >= '0' && c <= '9', c == '.' && l.peek(1) >= '0' && l.peek(1) <= '9':
			l.lexNumber()
		default:
			start := l.pos
			if name, ok := l.lexIdent(); ok {
				if l.pos < len(src) && (src[l.pos] == '"' || src[l.pos] == '\'') && isStringPrefix(name) {
					l.pyString(strings.ToLower(name))
					continue
				}
				l.emit(tIdent, name, l.line)
				continue
			}
			l.pos = start
			l.lexPunct()
			switch l.out[len(l.out)-1].s {
			case "(", "[", "{":
				depth++
			case ")", "]", "}":
				if depth > 0 {
					depth--
				}
			}
		}
	}
	if l.err == nil && len(l.out) > 0 && l.out[len(l.out)-1].k != tNL {
		l.emit(tNL, "", l.line)
	}
	return l.out, l.err
}

func isStringPrefix(name string) bool {
	switch strings.ToLower(name) {
	case "r", "u", "b", "f", "t", "br", "rb", "fr", "rf", "tr", "rt":
		return true
	}
	return false
}

// pyString reads a string literal whose opening quote is at the current position.
func (l *lexer) pyString(prefix string) {
	line := l.line
	q := l.src[l.pos]
	triple := l.peek(1) == q && l.peek(2) == q
	quote := string(q)
	if triple {
		quote = strings.Repeat(quote, 3)
	}
	raw := strings.Contains(prefix, "r")
	formatted := strings.Contains(prefix, "f") || strings.Contains(prefix, "t")
	i := l.pos + len(quote)
	var b strings.Builder
	known := true
	for i < len(l.src) {
		c := l.src[i]
		if strings.HasPrefix(string(l.src[i:min(i+len(quote), len(l.src))]), quote) {
			l.countLines(l.pos, i)
			l.pos = i + len(quote)
			l.emitTok(tok{k: tStr, s: b.String(), line: line, interp: !known})
			return
		}
		switch {
		case c == '\n' && !triple:
			l.err = errUnterminated
			return
		case c == '\\':
			if i+1 < len(l.src) {
				if raw {
					b.WriteByte(c)
					b.WriteByte(l.src[i+1])
				} else {
					text, _, ok := decodeEscape(l.src, i+1)
					if !ok {
						known = false
					}
					b.WriteString(text)
				}
			}
			i += 2
			continue
		case formatted && c == '{':
			if i+1 < len(l.src) && l.src[i+1] == '{' {
				b.WriteByte('{')
				i += 2
				continue
			}
			known = false
		case formatted && c == '}' && i+1 < len(l.src) && l.src[i+1] == '}':
			b.WriteByte('}')
			i += 2
			continue
		}
		if !l.stringValue(&b, c) {
			known = false
		}
		i++
	}
	l.err = errUnterminated
}
