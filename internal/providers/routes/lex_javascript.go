package routes

import "strings"

// lexJS tokenises JavaScript and TypeScript (ECMA-262, "Lexical Grammar"): line and block comments, single-
// and double-quoted strings, template literals with nested ${…} substitutions, regular-expression literals,
// and the "#!" line a script may start with.
//
// A "/" is a regular expression when the token before it cannot end an expression (the usual rule of
// JavaScript tools that do not parse). A regular expression cannot span lines; when no closing slash is found
// on the line the "/" is taken for a division after all, so a wrong guess cannot swallow the rest of a file.
func lexJS(src []byte) ([]tok, error) {
	l := &lexer{src: src, line: 1}
	if len(src) > 1 && src[0] == '#' && src[1] == '!' {
		for l.pos < len(src) && src[l.pos] != '\n' {
			l.pos++
		}
	}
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
			end := strings.Index(string(src[l.pos+2:]), "*/")
			if end < 0 {
				l.err = errUnterminated
				break
			}
			l.countLines(l.pos, l.pos+2+end+2)
			l.pos += 2 + end + 2
		case c == '"' || c == '\'':
			l.jsQuoted(c)
		case c == '`':
			l.jsTemplate(0)
		case c == '/' && l.regexAllowed():
			if !l.jsRegex() {
				l.lexPunct()
			}
		case c >= '0' && c <= '9':
			l.lexNumber()
		case c == '.' && l.peek(1) >= '0' && l.peek(1) <= '9':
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

// regexKeywords are the words after which an expression starts, so that "/" opens a regular expression.
var regexKeywords = map[string]bool{
	"return": true, "typeof": true, "instanceof": true, "in": true, "of": true, "new": true, "delete": true,
	"void": true, "throw": true, "case": true, "do": true, "else": true, "yield": true, "await": true,
}

func (l *lexer) regexAllowed() bool {
	if len(l.out) == 0 {
		return true
	}
	prev := l.out[len(l.out)-1]
	switch prev.k {
	case tIdent:
		return regexKeywords[prev.s]
	case tNum, tStr:
		return false
	case tPunct:
		switch prev.s {
		case ")", "]", "}":
			return false
		}
	}
	return true
}

// jsRegex reads a regular-expression literal, with classes ([/]) and escapes, and its flags. It reports false,
// consuming nothing, when the line ends before the closing slash.
func (l *lexer) jsRegex() bool {
	i := l.pos + 1
	inClass := false
	for i < len(l.src) {
		c := l.src[i]
		switch {
		case c == '\n' || c == '\r':
			return false
		case c == '\\':
			i += 2
			continue
		case c == '[':
			inClass = true
		case c == ']':
			inClass = false
		case c == '/' && !inClass:
			body := string(l.src[l.pos+1 : i])
			i++
			for i < len(l.src) && ((l.src[i] >= 'a' && l.src[i] <= 'z') || (l.src[i] >= 'A' && l.src[i] <= 'Z')) {
				i++
			}
			l.emitTok(tok{k: tStr, s: body, line: l.line, regex: true})
			l.pos = i
			return true
		}
		i++
	}
	return false
}

// jsQuoted reads a '…' or "…" string. A raw line feed ends it as an error, as in JavaScript.
func (l *lexer) jsQuoted(q byte) {
	line := l.line
	var b strings.Builder
	known := true
	i := l.pos + 1
	for i < len(l.src) {
		c := l.src[i]
		switch {
		case c == q:
			l.pos = i + 1
			l.emitTok(tok{k: tStr, s: b.String(), line: line, interp: !known})
			return
		case c == '\n':
			l.err = errUnterminated
			return
		case c == '\\':
			text, n, ok := decodeEscape(l.src, i+1)
			if !ok {
				known = false
			}
			if i+1 < len(l.src) && l.src[i+1] == '\n' {
				l.line++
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

// maxTemplateDepth bounds templates nested inside substitutions of templates.
const maxTemplateDepth = 32

// jsTemplate reads a template literal. Its substitutions are skipped with their own strings, comments and
// nested templates taken into account; a template with a substitution has no known value.
func (l *lexer) jsTemplate(depth int) {
	if depth > maxTemplateDepth {
		l.err = errTooDeep
		return
	}
	line := l.line
	var b strings.Builder
	known := true
	l.pos++
	for l.pos < len(l.src) && l.err == nil {
		c := l.src[l.pos]
		switch {
		case c == '`':
			l.pos++
			if depth == 0 {
				l.emitTok(tok{k: tStr, s: b.String(), line: line, interp: !known})
			}
			return
		case c == '\\':
			text, n, ok := decodeEscape(l.src, l.pos+1)
			if !ok {
				known = false
			}
			l.countLines(l.pos, l.pos+1+n)
			b.WriteString(text)
			l.pos += 1 + n
		case c == '$' && l.peek(1) == '{':
			known = false
			l.pos += 2
			l.skipSubstitution(depth)
		default:
			if c == '\n' {
				l.line++
			}
			if !l.stringValue(&b, c) {
				known = false
			}
			l.pos++
		}
	}
	if l.err == nil {
		l.err = errUnterminated
	}
}

// skipSubstitution skips the expression of a ${…} up to its closing brace.
func (l *lexer) skipSubstitution(depth int) {
	braces := 0
	for l.pos < len(l.src) && l.err == nil {
		c := l.src[l.pos]
		switch {
		case c == '}' && braces == 0:
			l.pos++
			return
		case c == '}':
			braces--
			l.pos++
		case c == '{':
			braces++
			l.pos++
		case c == '`':
			l.jsTemplate(depth + 1)
		case c == '"' || c == '\'':
			saved := len(l.out)
			l.jsQuoted(c)
			l.out = l.out[:saved]
		case c == '/' && l.peek(1) == '/':
			for l.pos < len(l.src) && l.src[l.pos] != '\n' {
				l.pos++
			}
		case c == '/' && l.peek(1) == '*':
			end := strings.Index(string(l.src[l.pos+2:]), "*/")
			if end < 0 {
				l.err = errUnterminated
				return
			}
			l.countLines(l.pos, l.pos+2+end+2)
			l.pos += 2 + end + 2
		default:
			if c == '\n' {
				l.line++
			}
			l.pos++
		}
	}
	if l.err == nil {
		l.err = errUnterminated
	}
}
