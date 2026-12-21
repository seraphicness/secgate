package suppressions

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
	"unicode/utf8"
)

// parseTOML reads a TOML file (version 1.0 of the language) into a tree of nodes.
//
// It is as strict as the language: a key or a table defined twice, a table reopened after it was closed, an
// inline table that is added to, a value that is no value, a control character in a string, bytes that are not
// UTF-8 — each is an error. Two things are taken more lightly than the language asks, because being wrong
// about them can only make secgate report a file a tool would have refused: a byte order mark at the start is
// passed over, and comments are not searched for control characters.
func parseTOML(data []byte) (*node, error) {
	if !utf8.Valid(data) {
		return nil, errNotUTF8
	}
	p := &tomlParser{s: strings.TrimPrefix(string(data), "\uFEFF"), line: 1, budget: budget{left: maxDocNodes},
		state: make(map[*node]*tomlState)}
	root, err := p.table(1)
	if err != nil {
		return nil, err
	}
	current := root
	for {
		if err := p.skipBlank(); err != nil {
			return nil, err
		}
		if p.pos >= len(p.s) {
			return root, nil
		}
		line := p.line
		switch {
		case strings.HasPrefix(p.s[p.pos:], "[["):
			p.pos += 2
			keys, err := p.keyPath()
			if err != nil {
				return nil, err
			}
			if !strings.HasPrefix(p.s[p.pos:], "]]") {
				return nil, p.errorf("\"]]\" 가 있어야 해요")
			}
			p.pos += 2
			if current, err = p.openArrayTable(root, keys, line); err != nil {
				return nil, err
			}
		case p.s[p.pos] == '[':
			p.pos++
			keys, err := p.keyPath()
			if err != nil {
				return nil, err
			}
			if p.pos >= len(p.s) || p.s[p.pos] != ']' {
				return nil, p.errorf("\"]\" 가 있어야 해요")
			}
			p.pos++
			if current, err = p.openTable(root, keys, line); err != nil {
				return nil, err
			}
		default:
			if err := p.pair(current); err != nil {
				return nil, err
			}
		}
		if err := p.endOfLine(); err != nil {
			return nil, err
		}
	}
}

// tomlState is what the language's rules about redefinition need to know of a table or an array.
type tomlState struct {
	explicit bool // a table named in a [header]
	dotted   bool // a table made by a dotted key of a key/value pair
	inline   bool // a table written in braces: nothing may be added to it
	aot      bool // an array made by [[headers]]
}

type tomlParser struct {
	s      string
	pos    int
	line   int
	budget budget
	state  map[*node]*tomlState
}

func (p *tomlParser) errorf(format string, args ...any) error {
	return fmt.Errorf("TOML 로 읽을 수 없어요 (%d번째 줄: %s)", p.line, fmt.Sprintf(format, args...))
}

func (p *tomlParser) table(line int) (*node, error) {
	if err := p.budget.take(); err != nil {
		return nil, err
	}
	n := &node{kind: mapNode, line: line}
	p.state[n] = &tomlState{}
	return n, nil
}

func (n *node) put(key string, v *node, line int) {
	n.keys = append(n.keys, key)
	n.vals = append(n.vals, v)
	n.keyLines = append(n.keyLines, line)
}

func (p *tomlParser) skipSpace() {
	for p.pos < len(p.s) && (p.s[p.pos] == ' ' || p.s[p.pos] == '\t') {
		p.pos++
	}
}

// newline consumes one line end if there is one.
func (p *tomlParser) newline() (bool, error) {
	if p.pos >= len(p.s) {
		return false, nil
	}
	switch p.s[p.pos] {
	case '\n':
		p.pos++
	case '\r':
		if p.pos+1 >= len(p.s) || p.s[p.pos+1] != '\n' {
			return false, p.errorf("줄 끝이 아닌 곳에 CR 문자가 있어요")
		}
		p.pos += 2
	default:
		return false, nil
	}
	p.line++
	return true, nil
}

func (p *tomlParser) comment() {
	if p.pos < len(p.s) && p.s[p.pos] == '#' {
		for p.pos < len(p.s) && p.s[p.pos] != '\n' && p.s[p.pos] != '\r' {
			p.pos++
		}
	}
}

// skipBlank passes over white space, comments and line ends.
func (p *tomlParser) skipBlank() error {
	for {
		p.skipSpace()
		p.comment()
		more, err := p.newline()
		if err != nil {
			return err
		}
		if !more {
			return nil
		}
	}
}

// endOfLine demands that nothing but a comment follows on the line.
func (p *tomlParser) endOfLine() error {
	p.skipSpace()
	p.comment()
	if p.pos >= len(p.s) {
		return nil
	}
	more, err := p.newline()
	if err != nil {
		return err
	}
	if !more {
		return p.errorf("값 뒤에 다른 내용이 있어요")
	}
	return nil
}

// keyPath reads a key, which may be dotted, with the white space around it.
func (p *tomlParser) keyPath() ([]string, error) {
	var keys []string
	for {
		p.skipSpace()
		key, err := p.key()
		if err != nil {
			return nil, err
		}
		if keys = append(keys, key); len(keys) > maxDocDepth {
			return nil, errTooDeep
		}
		p.skipSpace()
		if p.pos >= len(p.s) || p.s[p.pos] != '.' {
			return keys, nil
		}
		p.pos++
	}
}

func (p *tomlParser) key() (string, error) {
	if p.pos >= len(p.s) {
		return "", p.errorf("키가 있어야 해요")
	}
	switch p.s[p.pos] {
	case '"':
		return p.basicString()
	case '\'':
		return p.literalString()
	}
	start := p.pos
	for p.pos < len(p.s) {
		c := p.s[p.pos]
		if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '_' || c == '-') {
			break
		}
		p.pos++
	}
	if p.pos == start {
		return "", p.errorf("키가 있어야 해요")
	}
	return p.s[start:p.pos], nil
}

// pair reads "key = value" into table.
func (p *tomlParser) pair(table *node) error {
	line := p.line
	keys, err := p.keyPath()
	if err != nil {
		return err
	}
	if p.pos >= len(p.s) || p.s[p.pos] != '=' {
		return p.errorf("\"=\" 가 있어야 해요")
	}
	p.pos++
	p.skipSpace()
	v, err := p.value(0)
	if err != nil {
		return err
	}
	for _, key := range keys[:len(keys)-1] {
		child, _, ok := table.get(key, false)
		if !ok {
			if child, err = p.table(line); err != nil {
				return err
			}
			p.state[child].dotted = true
			table.put(key, child, line)
		} else if st := p.state[child]; child.kind != mapNode || st == nil || st.inline || !st.dotted {
			return p.errorf("%q 는 이미 정해져 있어요", key)
		}
		table = child
	}
	last := keys[len(keys)-1]
	if _, _, ok := table.get(last, false); ok {
		return p.errorf("%q 가 두 번 나와요", last)
	}
	table.put(last, v, line)
	return nil
}

// descend walks from root to the table that is to hold the last key of a header.
func (p *tomlParser) descend(root *node, keys []string, line int) (*node, error) {
	table := root
	for _, key := range keys[:len(keys)-1] {
		child, _, ok := table.get(key, false)
		switch {
		case !ok:
			var err error
			if child, err = p.table(line); err != nil {
				return nil, err
			}
			table.put(key, child, line)
		case child.kind == mapNode && p.state[child] != nil && !p.state[child].inline:
		case child.kind == seqNode && p.state[child] != nil && p.state[child].aot && len(child.items) > 0:
			child = child.items[len(child.items)-1]
		default:
			return nil, p.errorf("%q 는 표(table)가 아니에요", key)
		}
		table = child
	}
	return table, nil
}

func (p *tomlParser) openTable(root *node, keys []string, line int) (*node, error) {
	parent, err := p.descend(root, keys, line)
	if err != nil {
		return nil, err
	}
	last := keys[len(keys)-1]
	child, _, ok := parent.get(last, false)
	if !ok {
		if child, err = p.table(line); err != nil {
			return nil, err
		}
		p.state[child].explicit = true
		parent.put(last, child, line)
		return child, nil
	}
	st := p.state[child]
	if child.kind != mapNode || st == nil || st.explicit || st.dotted || st.inline {
		return nil, p.errorf("표 %q 가 두 번 정해져 있어요", last)
	}
	st.explicit = true
	return child, nil
}

func (p *tomlParser) openArrayTable(root *node, keys []string, line int) (*node, error) {
	parent, err := p.descend(root, keys, line)
	if err != nil {
		return nil, err
	}
	last := keys[len(keys)-1]
	array, _, ok := parent.get(last, false)
	if !ok {
		if err := p.budget.take(); err != nil {
			return nil, err
		}
		array = &node{kind: seqNode, line: line}
		p.state[array] = &tomlState{aot: true}
		parent.put(last, array, line)
	} else if st := p.state[array]; array.kind != seqNode || st == nil || !st.aot {
		return nil, p.errorf("%q 는 표의 배열이 아니에요", last)
	}
	table, err := p.table(line)
	if err != nil {
		return nil, err
	}
	p.state[table].explicit = true
	array.items = append(array.items, table)
	return table, nil
}

// tomlScalar is every value that is neither a string, an array nor a table: a truth value, a number in one
// of the language's spellings, a date, a time or both.
var tomlScalar = regexp.MustCompile(`^(?:true|false|[+-]?(?:inf|nan)` +
	`|[+-]?(?:0|[1-9](?:_?[0-9])*)(?:\.[0-9](?:_?[0-9])*)?(?:[eE][+-]?[0-9](?:_?[0-9])*)?` +
	`|0x[0-9A-Fa-f](?:_?[0-9A-Fa-f])*|0o[0-7](?:_?[0-7])*|0b[01](?:_?[01])*` +
	`|[0-9]{4}-[0-9]{2}-[0-9]{2}(?:[Tt ][0-9]{2}:[0-9]{2}(?::[0-9]{2}(?:\.[0-9]+)?)?)?(?:[Zz]|[+-][0-9]{2}:[0-9]{2})?` +
	`|[0-9]{2}:[0-9]{2}(?::[0-9]{2}(?:\.[0-9]+)?)?)$`)

var tomlDate = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}$`)

func (p *tomlParser) value(depth int) (*node, error) {
	if depth > maxDocDepth {
		return nil, errTooDeep
	}
	if err := p.budget.take(); err != nil {
		return nil, err
	}
	if p.pos >= len(p.s) {
		return nil, p.errorf("값이 있어야 해요")
	}
	line := p.line
	rest := p.s[p.pos:]
	switch {
	case strings.HasPrefix(rest, `"""`):
		text, err := p.multiLine('"')
		return &node{kind: scalarNode, line: line, text: text, str: true}, err
	case rest[0] == '"':
		text, err := p.basicString()
		return &node{kind: scalarNode, line: line, text: text, str: true}, err
	case strings.HasPrefix(rest, `'''`):
		text, err := p.multiLine('\'')
		return &node{kind: scalarNode, line: line, text: text, str: true}, err
	case rest[0] == '\'':
		text, err := p.literalString()
		return &node{kind: scalarNode, line: line, text: text, str: true}, err
	case rest[0] == '[':
		return p.array(depth, line)
	case rest[0] == '{':
		return p.inlineTable(depth, line)
	}
	token := p.bare()
	if tomlDate.MatchString(token) && p.pos+3 < len(p.s) && p.s[p.pos] == ' ' &&
		isDigit(p.s[p.pos+1]) && isDigit(p.s[p.pos+2]) && p.s[p.pos+3] == ':' {
		p.pos++
		token += " " + p.bare()
	}
	if !tomlScalar.MatchString(token) {
		return nil, p.errorf("값으로 읽을 수 없는 글자가 있어요")
	}
	return &node{kind: scalarNode, line: line, text: token}, nil
}

func isDigit(c byte) bool { return c >= '0' && c <= '9' }

// bare reads up to the next character that ends a value.
func (p *tomlParser) bare() string {
	start := p.pos
	for p.pos < len(p.s) && !strings.ContainsRune(" \t\r\n,]}#", rune(p.s[p.pos])) {
		p.pos++
	}
	return p.s[start:p.pos]
}

func (p *tomlParser) array(depth, line int) (*node, error) {
	p.pos++ // the opening bracket
	n := &node{kind: seqNode, line: line}
	p.state[n] = &tomlState{}
	for {
		if err := p.skipBlank(); err != nil {
			return nil, err
		}
		if p.pos >= len(p.s) {
			return nil, p.errorf("배열이 닫히지 않았어요")
		}
		if p.s[p.pos] == ']' {
			p.pos++
			return n, nil
		}
		v, err := p.value(depth + 1)
		if err != nil {
			return nil, err
		}
		n.items = append(n.items, v)
		if err := p.skipBlank(); err != nil {
			return nil, err
		}
		switch {
		case p.pos < len(p.s) && p.s[p.pos] == ',':
			p.pos++
		case p.pos < len(p.s) && p.s[p.pos] == ']':
			p.pos++
			return n, nil
		default:
			return nil, p.errorf("배열 안에 \",\" 나 \"]\" 가 있어야 해요")
		}
	}
}

func (p *tomlParser) inlineTable(depth, line int) (*node, error) {
	p.pos++ // the opening brace
	n, err := p.table(line)
	if err != nil {
		return nil, err
	}
	p.skipSpace()
	if p.pos < len(p.s) && p.s[p.pos] == '}' {
		p.pos++
		p.close(n)
		return n, nil
	}
	for {
		keyLine := p.line
		keys, err := p.keyPath()
		if err != nil {
			return nil, err
		}
		if p.pos >= len(p.s) || p.s[p.pos] != '=' {
			return nil, p.errorf("\"=\" 가 있어야 해요")
		}
		p.pos++
		p.skipSpace()
		v, err := p.value(depth + 1)
		if err != nil {
			return nil, err
		}
		table := n
		for _, key := range keys[:len(keys)-1] {
			child, _, ok := table.get(key, false)
			if !ok {
				if child, err = p.table(keyLine); err != nil {
					return nil, err
				}
				p.state[child].dotted = true
				table.put(key, child, keyLine)
			} else if st := p.state[child]; child.kind != mapNode || st == nil || st.inline || !st.dotted {
				return nil, p.errorf("%q 는 이미 정해져 있어요", key)
			}
			table = child
		}
		last := keys[len(keys)-1]
		if _, _, ok := table.get(last, false); ok {
			return nil, p.errorf("%q 가 두 번 나와요", last)
		}
		table.put(last, v, keyLine)
		p.skipSpace()
		switch {
		case p.pos < len(p.s) && p.s[p.pos] == ',':
			p.pos++
		case p.pos < len(p.s) && p.s[p.pos] == '}':
			p.pos++
			p.close(n)
			return n, nil
		default:
			return nil, p.errorf("인라인 표 안에 \",\" 나 \"}\" 가 있어야 해요")
		}
	}
}

// close marks an inline table, and the tables its dotted keys made, as finished.
func (p *tomlParser) close(n *node) {
	if st := p.state[n]; st != nil && n.kind == mapNode {
		if st.inline {
			return
		}
		st.inline = true
		for _, v := range n.vals {
			p.close(v)
		}
	}
}

var errUnclosedString = errors.New("TOML 로 읽을 수 없어요 (문자열이 닫히지 않았어요)")

// basicString reads a string in double quotes that stays on its line.
func (p *tomlParser) basicString() (string, error) {
	p.pos++ // the opening quote
	var b strings.Builder
	for p.pos < len(p.s) {
		c := p.s[p.pos]
		switch {
		case c == '"':
			p.pos++
			return b.String(), nil
		case c == '\\':
			p.pos++
			if err := p.escape(&b); err != nil {
				return "", err
			}
		case c < 0x20 && c != '\t' || c == 0x7f:
			return "", p.errorf("문자열 안에 제어 문자가 있어요")
		default:
			b.WriteByte(c)
			p.pos++
		}
	}
	return "", errUnclosedString
}

// literalString reads a string in single quotes that stays on its line.
func (p *tomlParser) literalString() (string, error) {
	p.pos++ // the opening quote
	start := p.pos
	for p.pos < len(p.s) {
		c := p.s[p.pos]
		switch {
		case c == '\'':
			p.pos++
			return p.s[start : p.pos-1], nil
		case c < 0x20 && c != '\t' || c == 0x7f:
			return "", p.errorf("문자열 안에 제어 문자가 있어요")
		}
		p.pos++
	}
	return "", errUnclosedString
}

// escape reads what follows a backslash in a basic string.
func (p *tomlParser) escape(b *strings.Builder) error {
	if p.pos >= len(p.s) {
		return errUnclosedString
	}
	c := p.s[p.pos]
	p.pos++
	digits := 0
	switch c {
	case 'b':
		b.WriteByte('\b')
	case 't':
		b.WriteByte('\t')
	case 'n':
		b.WriteByte('\n')
	case 'f':
		b.WriteByte('\f')
	case 'r':
		b.WriteByte('\r')
	case '"', '\\':
		b.WriteByte(c)
	case 'u':
		digits = 4
	case 'U':
		digits = 8
	default:
		return p.errorf("모르는 이스케이프(\\%c)가 있어요", c)
	}
	if digits == 0 {
		return nil
	}
	if p.pos+digits > len(p.s) {
		return errUnclosedString
	}
	var value rune
	for _, h := range []byte(p.s[p.pos : p.pos+digits]) {
		var d byte
		switch {
		case h >= '0' && h <= '9':
			d = h - '0'
		case h >= 'a' && h <= 'f':
			d = h - 'a' + 10
		case h >= 'A' && h <= 'F':
			d = h - 'A' + 10
		default:
			return p.errorf("\\u 뒤에 16진수가 있어야 해요")
		}
		value = value<<4 | rune(d)
	}
	if value > utf8.MaxRune || value >= 0xD800 && value <= 0xDFFF {
		return p.errorf("\\u 가 가리키는 값이 문자가 아니에요")
	}
	p.pos += digits
	b.WriteRune(value)
	return nil
}

// multiLine reads a string in three quotes of the given kind. Double quotes know escapes, single ones do not.
func (p *tomlParser) multiLine(quote byte) (string, error) {
	p.pos += 3
	// A line end right after the opening quotes is not part of the string.
	if _, err := p.newline(); err != nil {
		return "", err
	}
	var b strings.Builder
	for p.pos < len(p.s) {
		c := p.s[p.pos]
		switch {
		case c == quote:
			run := 0
			for p.pos+run < len(p.s) && p.s[p.pos+run] == quote {
				run++
			}
			if run < 3 {
				b.WriteString(p.s[p.pos : p.pos+run])
				p.pos += run
				continue
			}
			// Up to two quotes may stand right before the closing three.
			if run > 5 {
				return "", p.errorf("따옴표가 너무 많이 이어져요")
			}
			b.WriteString(p.s[p.pos : p.pos+run-3])
			p.pos += run
			return b.String(), nil
		case c == '\\' && quote == '"':
			p.pos++
			// A backslash at the end of a line swallows the line end and the white space after it.
			probe := p.pos
			for probe < len(p.s) && (p.s[probe] == ' ' || p.s[probe] == '\t') {
				probe++
			}
			if probe < len(p.s) && (p.s[probe] == '\n' || p.s[probe] == '\r') {
				p.pos = probe
				for {
					p.skipSpace()
					more, err := p.newline()
					if err != nil {
						return "", err
					}
					if !more {
						break
					}
				}
				continue
			}
			if err := p.escape(&b); err != nil {
				return "", err
			}
		case c == '\n' || c == '\r':
			if _, err := p.newline(); err != nil {
				return "", err
			}
			b.WriteByte('\n')
		case c < 0x20 && c != '\t' || c == 0x7f:
			return "", p.errorf("문자열 안에 제어 문자가 있어요")
		default:
			b.WriteByte(c)
			p.pos++
		}
	}
	return "", errUnclosedString
}
