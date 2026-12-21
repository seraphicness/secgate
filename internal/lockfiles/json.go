package lockfiles

import (
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

// The lock files written as JSON are read by many decoders — JSON.parse in npm, json.load in pipenv and Conan,
// json_decode in Composer, Newtonsoft in NuGet, Foundation in the Swift package manager, encoding/json/v2 in
// Trivy — and they agree only on the core of the format. Where they part, one of them can read packages out
// of a text in which another sees none:
//
//   - a name given twice in one object: most decoders keep the last value, Trivy's rejects the document;
//   - a byte order mark in front: npm drops it, Trivy's decoder rejects the document;
//   - comments, a comma after the last element, single quotes, NaN: accepted by some, rejected by others;
//   - text after the value, bytes that are not UTF-8, half a surrogate pair.
//
// decodeJSON therefore accepts exactly the texts on which all of them agree — RFC 8259 and nothing more, every
// name in an object once — and nothing that is large or deep. Whatever it rejects is "not proven", never
// "empty".

const (
	// jsonMaxDepth is how deep arrays and objects may be nested. A lock file without packages needs four levels.
	jsonMaxDepth = 32
	// jsonMaxValues bounds the number of values of a document, and with it the memory decoding takes: a lock
	// file without packages holds a few dozen.
	jsonMaxValues = 4096
)

// jsonKind is the type of a JSON value.
type jsonKind uint8

const (
	jsonNull jsonKind = iota
	jsonBool
	jsonNumber
	jsonString
	jsonArray
	jsonObject
)

// jsonValue is a decoded JSON value.
type jsonValue struct {
	kind jsonKind
	// text is the content of a string with its escapes resolved, and the literal of a number, true or false
	// as it stands in the document.
	text string
	// items are the elements of an array.
	items []jsonValue
	// members are the members of an object, in the order of the document. No name occurs twice.
	members []jsonMember
}

// jsonMember is one name and value of an object.
type jsonMember struct {
	name  string
	value jsonValue
}

// member returns the value of the member called name.
func (v jsonValue) member(name string) (jsonValue, bool) {
	for _, m := range v.members {
		if m.name == name {
			return m.value, true
		}
	}
	return jsonValue{}, false
}

// onlyMembers reports whether v is an object and every one of its members has one of the names.
func (v jsonValue) onlyMembers(names ...string) bool {
	if v.kind != jsonObject {
		return false
	}
	for _, m := range v.members {
		known := false
		for _, name := range names {
			if m.name == name {
				known = true
				break
			}
		}
		if !known {
			return false
		}
	}
	return true
}

// emptyObject reports whether v is the object {}.
func (v jsonValue) emptyObject() bool { return v.kind == jsonObject && len(v.members) == 0 }

// emptyArray reports whether v is the array [].
func (v jsonValue) emptyArray() bool { return v.kind == jsonArray && len(v.items) == 0 }

// absentOr reports whether v has no member called name, or one for which ok holds.
func (v jsonValue) absentOr(name string, ok func(jsonValue) bool) bool {
	value, present := v.member(name)
	return !present || ok(value)
}

// has reports whether v has a member called name for which ok holds.
func (v jsonValue) has(name string, ok func(jsonValue) bool) bool {
	value, present := v.member(name)
	return present && ok(value)
}

// isKind returns a test for values of the kind.
func isKind(kind jsonKind) func(jsonValue) bool {
	return func(v jsonValue) bool { return v.kind == kind }
}

// isNumber returns a test for a number written exactly as one of the literals.
func isNumber(literals ...string) func(jsonValue) bool {
	return func(v jsonValue) bool {
		if v.kind != jsonNumber {
			return false
		}
		for _, literal := range literals {
			if v.text == literal {
				return true
			}
		}
		return false
	}
}

// decodeJSON decodes a document that is one JSON value. It reports false for everything that is not JSON as
// RFC 8259 defines it, for an object with a name given twice, and for a document nested deeper or holding
// more values than the limits above.
func decodeJSON(data []byte) (jsonValue, bool) {
	d := jsonDecoder{data: data}
	d.space()
	value, ok := d.value(0)
	if !ok {
		return jsonValue{}, false
	}
	d.space()
	if d.pos != len(d.data) {
		return jsonValue{}, false
	}
	return value, true
}

// jsonDecoder reads a document from front to back.
type jsonDecoder struct {
	data   []byte
	pos    int
	values int
}

// space passes over white space.
func (d *jsonDecoder) space() {
	for d.pos < len(d.data) {
		switch d.data[d.pos] {
		case ' ', '\t', '\n', '\r':
			d.pos++
		default:
			return
		}
	}
}

// literal passes over word if it is next.
func (d *jsonDecoder) literal(word string) bool {
	if len(d.data)-d.pos < len(word) || string(d.data[d.pos:d.pos+len(word)]) != word {
		return false
	}
	d.pos += len(word)
	return true
}

// value decodes the value that starts at the position; depth counts the arrays and objects around it.
func (d *jsonDecoder) value(depth int) (jsonValue, bool) {
	if d.pos >= len(d.data) {
		return jsonValue{}, false
	}
	d.values++
	if d.values > jsonMaxValues {
		return jsonValue{}, false
	}
	switch c := d.data[d.pos]; {
	case c == '{':
		return d.object(depth)
	case c == '[':
		return d.array(depth)
	case c == '"':
		text, ok := d.string()
		return jsonValue{kind: jsonString, text: text}, ok
	case c == 't':
		return jsonValue{kind: jsonBool, text: "true"}, d.literal("true")
	case c == 'f':
		return jsonValue{kind: jsonBool, text: "false"}, d.literal("false")
	case c == 'n':
		return jsonValue{kind: jsonNull}, d.literal("null")
	case c == '-' || c >= '0' && c <= '9':
		text, ok := d.number()
		return jsonValue{kind: jsonNumber, text: text}, ok
	}
	return jsonValue{}, false
}

// object decodes the object whose '{' is at the position.
func (d *jsonDecoder) object(depth int) (jsonValue, bool) {
	if depth >= jsonMaxDepth {
		return jsonValue{}, false
	}
	object := jsonValue{kind: jsonObject}
	d.pos++
	d.space()
	if d.pos < len(d.data) && d.data[d.pos] == '}' {
		d.pos++
		return object, true
	}
	seen := make(map[string]bool)
	for {
		if d.pos >= len(d.data) || d.data[d.pos] != '"' {
			return jsonValue{}, false
		}
		name, ok := d.string()
		if !ok || seen[name] {
			return jsonValue{}, false
		}
		seen[name] = true
		d.space()
		if d.pos >= len(d.data) || d.data[d.pos] != ':' {
			return jsonValue{}, false
		}
		d.pos++
		d.space()
		value, ok := d.value(depth + 1)
		if !ok {
			return jsonValue{}, false
		}
		object.members = append(object.members, jsonMember{name: name, value: value})
		d.space()
		if d.pos >= len(d.data) {
			return jsonValue{}, false
		}
		switch d.data[d.pos] {
		case ',':
			d.pos++
			d.space()
		case '}':
			d.pos++
			return object, true
		default:
			return jsonValue{}, false
		}
	}
}

// array decodes the array whose '[' is at the position.
func (d *jsonDecoder) array(depth int) (jsonValue, bool) {
	if depth >= jsonMaxDepth {
		return jsonValue{}, false
	}
	array := jsonValue{kind: jsonArray}
	d.pos++
	d.space()
	if d.pos < len(d.data) && d.data[d.pos] == ']' {
		d.pos++
		return array, true
	}
	for {
		value, ok := d.value(depth + 1)
		if !ok {
			return jsonValue{}, false
		}
		array.items = append(array.items, value)
		d.space()
		if d.pos >= len(d.data) {
			return jsonValue{}, false
		}
		switch d.data[d.pos] {
		case ',':
			d.pos++
			d.space()
		case ']':
			d.pos++
			return array, true
		default:
			return jsonValue{}, false
		}
	}
}

// string decodes the string whose opening quote is at the position.
func (d *jsonDecoder) string() (string, bool) {
	d.pos++
	var text strings.Builder
	for {
		start := d.pos
		for d.pos < len(d.data) && d.data[d.pos] != '"' && d.data[d.pos] != '\\' && d.data[d.pos] >= 0x20 {
			d.pos++
		}
		if d.pos >= len(d.data) || !utf8.Valid(d.data[start:d.pos]) {
			return "", false
		}
		text.Write(d.data[start:d.pos])
		switch d.data[d.pos] {
		case '"':
			d.pos++
			return text.String(), true
		case '\\':
			char, ok := d.escape()
			if !ok {
				return "", false
			}
			text.WriteRune(char)
		default:
			// A control character, which a string may only hold as an escape.
			return "", false
		}
	}
}

// escape decodes the escape whose backslash is at the position.
func (d *jsonDecoder) escape() (rune, bool) {
	d.pos++
	if d.pos >= len(d.data) {
		return 0, false
	}
	c := d.data[d.pos]
	d.pos++
	switch c {
	case '"', '\\', '/':
		return rune(c), true
	case 'b':
		return '\b', true
	case 'f':
		return '\f', true
	case 'n':
		return '\n', true
	case 'r':
		return '\r', true
	case 't':
		return '\t', true
	case 'u':
		unit, ok := d.hex4()
		if !ok {
			return 0, false
		}
		if !utf16.IsSurrogate(unit) {
			return unit, true
		}
		// The first half of a pair has to be followed by the second half, written the same way.
		if !d.literal(`\u`) {
			return 0, false
		}
		second, ok := d.hex4()
		if !ok {
			return 0, false
		}
		char := utf16.DecodeRune(unit, second)
		return char, char != utf8.RuneError
	}
	return 0, false
}

// hex4 decodes the four hexadecimal digits at the position.
func (d *jsonDecoder) hex4() (rune, bool) {
	if len(d.data)-d.pos < 4 {
		return 0, false
	}
	var unit rune
	for _, c := range d.data[d.pos : d.pos+4] {
		switch {
		case c >= '0' && c <= '9':
			unit = unit<<4 | rune(c-'0')
		case c >= 'a' && c <= 'f':
			unit = unit<<4 | rune(c-'a'+10)
		case c >= 'A' && c <= 'F':
			unit = unit<<4 | rune(c-'A'+10)
		default:
			return 0, false
		}
	}
	d.pos += 4
	return unit, true
}

// number passes over the number at the position and returns it as written.
func (d *jsonDecoder) number() (string, bool) {
	start := d.pos
	if d.data[d.pos] == '-' {
		d.pos++
	}
	digits := func() int {
		from := d.pos
		for d.pos < len(d.data) && d.data[d.pos] >= '0' && d.data[d.pos] <= '9' {
			d.pos++
		}
		return d.pos - from
	}
	// The integer part: one or more digits, and no zero in front of another digit.
	first := d.pos
	if n := digits(); n == 0 || n > 1 && d.data[first] == '0' {
		return "", false
	}
	if d.pos < len(d.data) && d.data[d.pos] == '.' {
		d.pos++
		if digits() == 0 {
			return "", false
		}
	}
	if d.pos < len(d.data) && (d.data[d.pos] == 'e' || d.data[d.pos] == 'E') {
		d.pos++
		if d.pos < len(d.data) && (d.data[d.pos] == '+' || d.data[d.pos] == '-') {
			d.pos++
		}
		if digits() == 0 {
			return "", false
		}
	}
	return string(d.data[start:d.pos]), true
}
