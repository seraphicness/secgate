package routes

import (
	"errors"
	"strings"
	"unicode"
	"unicode/utf8"
)

// The lexers of this package (lex_rust.go, lex_js.go, lex_python.go) turn a source file into a flat list of
// tokens. They know exactly enough of their language to tell code from comments and string literals: a route
// written inside a comment or a string is not code, and code that only looks like a comment from a distance
// ("/*" inside a string, "#" inside a Python string) is code. They do not build a syntax tree; the extractors
// walk the tokens with the bracket pairs computed here.

// tkind is the kind of a token.
type tkind uint8

const (
	tIdent tkind = iota + 1 // identifier or keyword
	tStr                    // string literal; s holds the decoded value
	tNum                    // number literal
	tPunct                  // punctuation; s holds the characters
	tNL                     // end of a logical line (Python only)
)

// tok is one token.
type tok struct {
	k    tkind
	s    string
	line int
	// interp is set for a string literal whose value is not known without running the program: a template
	// literal with ${…}, an f-string with {…}, a string with an escape the lexer does not decode.
	interp bool
	// regex is set for a JavaScript regular-expression literal.
	regex bool
}

// Bounds of the lexers. A file beyond one of them is not examined further and becomes a gap finding.
const (
	maxTokens       = 1_000_000 // tokens of one file
	maxBracketDepth = 512       // nesting of (), [] and {}
	maxStringBytes  = 1 << 20   // one string literal
)

var (
	errTooManyTokens = errors.New("토큰이 너무 많아요")
	errTooDeep       = errors.New("괄호가 너무 깊게 중첩돼 있어요")
	errUnbalanced    = errors.New("괄호의 짝이 맞지 않아요")
	errUnterminated  = errors.New("끝나지 않은 문자열이나 주석이 있어요")
)

// toks is a lexed file: its tokens and, for every opening bracket, the index of its partner (and back).
type toks struct {
	t    []tok
	pair []int // -1 for tokens that are no bracket
}

// newToks pairs the brackets of a token list. Unbalanced or too deeply nested brackets are an error: the
// extractors rely on the pairs to know where an argument list ends.
func newToks(list []tok) (*toks, error) {
	pair := make([]int, len(list))
	stack := make([]int, 0, 64)
	for i := range list {
		pair[i] = -1
		if list[i].k != tPunct || len(list[i].s) != 1 {
			continue
		}
		switch c := list[i].s[0]; c {
		case '(', '[', '{':
			if len(stack) >= maxBracketDepth {
				return nil, errTooDeep
			}
			stack = append(stack, i)
		case ')', ']', '}':
			if len(stack) == 0 {
				return nil, errUnbalanced
			}
			open := stack[len(stack)-1]
			if closing(list[open].s[0]) != c {
				return nil, errUnbalanced
			}
			stack = stack[:len(stack)-1]
			pair[open], pair[i] = i, open
		}
	}
	if len(stack) > 0 {
		return nil, errUnbalanced
	}
	return &toks{t: list, pair: pair}, nil
}

func closing(open byte) byte {
	switch open {
	case '(':
		return ')'
	case '[':
		return ']'
	}
	return '}'
}

// is reports whether token i is punctuation p.
func (x *toks) is(i int, p string) bool {
	return i >= 0 && i < len(x.t) && x.t[i].k == tPunct && x.t[i].s == p
}

// ident reports whether token i is the identifier name ("" for any identifier).
func (x *toks) ident(i int, name string) bool {
	return i >= 0 && i < len(x.t) && x.t[i].k == tIdent && (name == "" || x.t[i].s == name)
}

// str reports whether token i is a string literal whose value is known.
func (x *toks) str(i int) bool {
	return i >= 0 && i < len(x.t) && x.t[i].k == tStr && !x.t[i].interp && !x.t[i].regex
}

// line returns the line of token i, or of the last token when i is past the end.
func (x *toks) line(i int) int {
	if len(x.t) == 0 {
		return 1
	}
	if i >= len(x.t) {
		i = len(x.t) - 1
	}
	if i < 0 {
		i = 0
	}
	return x.t[i].line
}

// span is a half-open range of token indices [from, to).
type span struct{ from, to int }

func (s span) empty() bool { return s.to <= s.from }

// args splits the inside of the bracket that opens at index open into its top-level, comma-separated parts.
// Empty parts (a trailing comma) are dropped.
func (x *toks) args(open int) []span {
	end := x.pair[open]
	var out []span
	start := open + 1
	for i := open + 1; i < end; i++ {
		if x.pair[i] > i { // an opening bracket: skip to its partner
			i = x.pair[i]
			continue
		}
		if x.is(i, ",") {
			if i > start {
				out = append(out, span{start, i})
			}
			start = i + 1
		}
	}
	if end > start {
		out = append(out, span{start, end})
	}
	return out
}

// idents returns the identifiers inside a span, in order, without repeats. It is the material a guard is
// looked for in: every name that is written on a route's chain.
func (x *toks) idents(s span) []string {
	var out []string
	seen := map[string]bool{}
	for i := s.from; i < s.to && i < len(x.t); i++ {
		if x.t[i].k == tIdent && !seen[x.t[i].s] {
			seen[x.t[i].s] = true
			out = append(out, x.t[i].s)
		}
	}
	return out
}

// single reports whether the span is one token, and returns its index.
func (s span) single() (int, bool) { return s.from, s.to == s.from+1 }

// lastIdent returns the last identifier of a span: the name a handler is known by in "a::b::handler" or
// "pkg.Handler".
func (x *toks) lastIdent(s span) string {
	for i := s.to - 1; i >= s.from; i-- {
		if x.t[i].k == tIdent {
			return x.t[i].s
		}
	}
	return ""
}

// lexer is the shared state of the hand-written lexers.
type lexer struct {
	src  []byte
	pos  int
	line int
	out  []tok
	err  error
}

func (l *lexer) emit(k tkind, s string, line int) {
	if l.err != nil {
		return
	}
	if len(l.out) >= maxTokens {
		l.err = errTooManyTokens
		return
	}
	l.out = append(l.out, tok{k: k, s: s, line: line})
}

func (l *lexer) emitTok(t tok) {
	if l.err != nil {
		return
	}
	if len(l.out) >= maxTokens {
		l.err = errTooManyTokens
		return
	}
	l.out = append(l.out, t)
}

func (l *lexer) peek(off int) byte {
	if l.pos+off < len(l.src) && l.pos+off >= 0 {
		return l.src[l.pos+off]
	}
	return 0
}

// identStart and identPart decide identifiers for every language of this package: ASCII letters, digits, "_"
// and "$" (JavaScript), and any letter outside ASCII.
func identStart(r rune) bool {
	return r == '_' || r == '$' || ('a' <= r && r <= 'z') || ('A' <= r && r <= 'Z') || (r >= utf8.RuneSelf && unicode.IsLetter(r))
}

func identPart(r rune) bool {
	return identStart(r) || ('0' <= r && r <= '9') || (r >= utf8.RuneSelf && (unicode.IsDigit(r) || unicode.Is(unicode.Mn, r) || unicode.Is(unicode.Mc, r)))
}

// lexIdent reads an identifier at the current position, if there is one.
func (l *lexer) lexIdent() (string, bool) {
	r, n := utf8.DecodeRune(l.src[l.pos:])
	if !identStart(r) {
		return "", false
	}
	start := l.pos
	l.pos += n
	for l.pos < len(l.src) {
		r, n = utf8.DecodeRune(l.src[l.pos:])
		if !identPart(r) {
			break
		}
		l.pos += n
	}
	return string(l.src[start:l.pos]), true
}

// lexNumber reads a number literal loosely: digits, letters, dots between digits, and an exponent sign. Its
// value is never needed, only where it ends.
func (l *lexer) lexNumber() {
	start := l.pos
	for l.pos < len(l.src) {
		c := l.src[l.pos]
		switch {
		case c >= '0' && c <= '9', c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c == '_':
			l.pos++
		case c == '.' && l.pos+1 < len(l.src) && l.src[l.pos+1] >= '0' && l.src[l.pos+1] <= '9':
			l.pos++
		case (c == '+' || c == '-') && l.pos > start && (l.src[l.pos-1] == 'e' || l.src[l.pos-1] == 'E') && !strings.HasPrefix(string(l.src[start:min(start+2, len(l.src))]), "0x"):
			l.pos++
		default:
			l.emit(tNum, string(l.src[start:l.pos]), l.line)
			return
		}
	}
	l.emit(tNum, string(l.src[start:l.pos]), l.line)
}

// countLines advances the line counter over src[from:to].
func (l *lexer) countLines(from, to int) {
	for i := from; i < to && i < len(l.src); i++ {
		if l.src[i] == '\n' {
			l.line++
		}
	}
}

// decodeEscape decodes the escape sequence that starts after a backslash at src[i] (src[i] is the character
// after the backslash). It returns the text, the number of bytes consumed, and whether the escape is one of
// the common ones every language here shares; an unknown escape makes the literal's value unknown.
func decodeEscape(src []byte, i int) (string, int, bool) {
	if i >= len(src) {
		return "", 0, false
	}
	switch c := src[i]; c {
	case 'n':
		return "\n", 1, true
	case 't':
		return "\t", 1, true
	case 'r':
		return "\r", 1, true
	case '0':
		return "\x00", 1, true
	case '\\', '\'', '"', '/', '`':
		return string(c), 1, true
	case '\n':
		return "", 1, true // a line continuation inside the literal
	}
	return "", 1, false
}

// stringValue bounds and checks the value of a string literal.
func (l *lexer) stringValue(b *strings.Builder, c byte) bool {
	if b.Len() >= maxStringBytes {
		return false
	}
	b.WriteByte(c)
	return true
}

// punct3 lists the multi-character punctuation the extractors look at; everything else is one character.
var punct3 = []string{"...", "::", "->", "=>", "==", "!=", "<=", ">=", "&&", "||", "..", "?."}

func (l *lexer) lexPunct() {
	for _, p := range punct3 {
		if strings.HasPrefix(string(l.src[l.pos:min(l.pos+len(p), len(l.src))]), p) {
			l.emit(tPunct, p, l.line)
			l.pos += len(p)
			return
		}
	}
	r, n := utf8.DecodeRune(l.src[l.pos:])
	if r == utf8.RuneError && n <= 1 {
		n = 1
	}
	l.emit(tPunct, string(l.src[l.pos:l.pos+n]), l.line)
	l.pos += n
}

// skipSpace skips spaces, tabs, form feeds, carriage returns and line feeds (counting lines), and the
// Unicode byte-order mark at the start of a file.
func (l *lexer) skipSpace() {
	if l.pos == 0 && strings.HasPrefix(string(l.src[:min(3, len(l.src))]), "\uFEFF") {
		l.pos = 3
	}
	for l.pos < len(l.src) {
		switch l.src[l.pos] {
		case ' ', '\t', '\r', '\f', '\v':
			l.pos++
		case '\n':
			l.line++
			l.pos++
		default:
			return
		}
	}
}
