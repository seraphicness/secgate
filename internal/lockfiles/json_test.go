package lockfiles

import (
	"bytes"
	"encoding/json"
	"io"
	"reflect"
	"strings"
	"testing"
	"unicode/utf8"
)

func TestDecodeJSONAccepts(t *testing.T) {
	for _, text := range []string{
		`{}`, `[]`, `null`, `true`, `false`, `0`, `-0`, `12`, `-1.5`, `1e5`, `1E+5`, `2.5e-3`, `""`, `"a"`,
		" \t\r\n{ \"a\" : [ 1 , 2 , { \"b\" : null } ] }\r\n",
		`{"":1}`, `{"a":1,"A":2}`, `{"a":{"a":1}}`, `[[],[[]],{}]`,
		`"\"\\\/\b\f\n\r\t"`, "\"\u00e9\"", "\"\U0001F600\"", `"\ud83d\ude00"`, "\"\u00e9\U0001F600\"", `"\u0000"`,
		strings.Repeat("[", jsonMaxDepth) + strings.Repeat("]", jsonMaxDepth),
		strings.Repeat(`{"a":`, jsonMaxDepth) + "1" + strings.Repeat("}", jsonMaxDepth),
		"[" + strings.Repeat("1,", jsonMaxValues-2) + "1]",
	} {
		if _, ok := decodeJSON([]byte(text)); !ok {
			t.Errorf("decodeJSON rejects %s", head(text))
		}
	}
}

func TestDecodeJSONRejects(t *testing.T) {
	for name, text := range map[string]string{
		"no bytes":                         ``,
		"white space only":                 " \n",
		"an object that is not closed":     `{`,
		"an array that is not closed":      `[1`,
		"a closing brace":                  `}`,
		"a name without a value":           `{"a"}`,
		"a colon without a value":          `{"a":}`,
		"a comma behind the last member":   `{"a":1,}`,
		"a comma behind the last element":  `[1,]`,
		"a comma in front":                 `[,1]`,
		"two commas":                       `[1,,2]`,
		"no comma":                         `{"a":1 "b":2}`,
		"no colon":                         `{"a" 1}`,
		"single quotes":                    `{'a':1}`,
		"a name without quotes":            `{a:1}`,
		"a number as a name":               `{1:1}`,
		"a leading zero":                   `01`,
		"minus zero one":                   `-01`,
		"a dot without digits behind":      `1.`,
		"a dot without digits in front":    `.5`,
		"a plus sign":                      `+1`,
		"an exponent without digits":       `1e`,
		"an exponent sign without digits":  `1e+`,
		"hexadecimal":                      `0x10`,
		"NaN":                              `NaN`,
		"Infinity":                         `Infinity`,
		"minus Infinity":                   `-Infinity`,
		"a lone minus":                     `-`,
		"half a literal":                   `tru`,
		"a literal misspelt":               `trux`,
		"null misspelt in an array":        `[nulx]`,
		"false misspelt in an object":      `{"a":falsy}`,
		"a literal in capitals":            `TRUE`,
		"a literal with a tail":            `nullx`,
		"a string that is not closed":      `"a`,
		"a string that ends in an escape":  `"a\`,
		"an unknown escape":                `"\x41"`,
		"a short unicode escape":           `"\u12"`,
		"a unicode escape with a letter":   `"\u12g4"`,
		"the first half of a pair":         `"\ud83d"`,
		"the second half of a pair":        `"\ude00"`,
		"the first half and a letter":      `"\ud83dA"`,
		"the first half twice":             `"\ud83d\ud83d"`,
		"the first half and a character":   `"\ud83dx"`,
		"a NUL in a string":                "\"a\x00\"",
		"a line break in a string":         "\"a\nb\"",
		"a tab in a string":                "\"a\tb\"",
		"a byte that is not UTF-8":         "\"\xff\"",
		"half a character":                 "\"\xc3\"",
		"an overlong encoding":             "\"\xc0\xaf\"",
		"an encoded surrogate":             "\"\xed\xa0\x80\"",
		"a byte order mark":                "\xef\xbb\xbf{}",
		"a byte order mark of UTF-16":      "\xff\xfe{\x00}\x00",
		"two documents":                    `{} {}`,
		"two documents on two lines":       "{}\n{}",
		"text behind the document":         `{}x`,
		"a NUL behind the document":        "{}\x00",
		"a NUL in front":                   "\x00{}",
		"a form feed in front":             "\f{}",
		"a vertical tab in front":          "\v{}",
		"a no-break space in front":        "\u00a0{}",
		"a line separator behind":          "{}\u2028",
		"a name twice":                     `{"a":1,"a":2}`,
		"a name twice, once escaped":       `{"a":1,"\u0061":2}`,
		"a name twice, far apart":          `{"a":1,"b":2,"c":3,"a":4}`,
		"a name twice in a nested object":  `{"x":{"a":1,"a":1}}`,
		"an empty name twice":              `{"":1,"":2}`,
		"a line comment in front":          "// c\n{}",
		"a block comment in front":         `/* c */{}`,
		"a comment behind":                 `{}//c`,
		"a comment inside":                 `{"a":1/* c */}`,
		"a hash comment":                   "# c\n{}",
		"an empty comment in front":        `/**/{}`,
		"an empty comment behind":          `{}//`,
		"an empty comment inside":          `{"a":/**/1}`,
		"a slash behind":                   `{}/`,
		"arrays nested too deep":           strings.Repeat("[", jsonMaxDepth+1) + strings.Repeat("]", jsonMaxDepth+1),
		"objects nested too deep":          strings.Repeat(`{"a":`, jsonMaxDepth+1) + "1" + strings.Repeat("}", jsonMaxDepth+1),
		"too many values":                  "[" + strings.Repeat("1,", jsonMaxValues-1) + "1]",
		"a megabyte of opening brackets":   strings.Repeat("[", 1<<20),
		"a megabyte of opening braces":     strings.Repeat(`{"a":`, 1<<18),
		"a megabyte of nested empty lists": strings.Repeat("[", 1<<19) + strings.Repeat("]", 1<<19),
	} {
		if _, ok := decodeJSON([]byte(text)); ok {
			t.Errorf("decodeJSON accepts %s: %s", name, head(text))
		}
	}
}

func TestDecodeJSONValues(t *testing.T) {
	doc, ok := decodeJSON([]byte(`{"b":"x\u00e9\ud83d\ude00\n","a":[1,-2.50,true,false,null,{}],"":"e"}`))
	if !ok {
		t.Fatal("decodeJSON rejects the document")
	}
	if doc.kind != jsonObject || len(doc.members) != 3 || doc.members[0].name != "b" || doc.members[1].name != "a" || doc.members[2].name != "" {
		t.Fatalf("the members are not in the order of the document: %+v", doc.members)
	}
	if b, _ := doc.member("b"); b.kind != jsonString || b.text != "x\u00e9\U0001F600\n" {
		t.Errorf("b = %+v", b)
	}
	a, _ := doc.member("a")
	want := []jsonValue{
		{kind: jsonNumber, text: "1"}, {kind: jsonNumber, text: "-2.50"}, {kind: jsonBool, text: "true"},
		{kind: jsonBool, text: "false"}, {kind: jsonNull}, {kind: jsonObject},
	}
	if a.kind != jsonArray || !reflect.DeepEqual(a.items, want) {
		t.Errorf("a = %+v", a)
	}
	if _, ok := doc.member("c"); ok {
		t.Error("a member that is not there is found")
	}

	// The tests the proofs are built from.
	if !doc.onlyMembers("a", "b", "", "z") || doc.onlyMembers("a", "b") || a.onlyMembers() {
		t.Error("onlyMembers")
	}
	empty, _ := decodeJSON([]byte(`{"o":{},"l":[],"n":null,"s":"","z":0}`))
	for name, want := range map[string][2]bool{"o": {true, false}, "l": {false, true}, "n": {false, false}, "s": {false, false}, "z": {false, false}} {
		v, _ := empty.member(name)
		if v.emptyObject() != want[0] || v.emptyArray() != want[1] {
			t.Errorf("%s: emptyObject = %v, emptyArray = %v", name, v.emptyObject(), v.emptyArray())
		}
	}
	if !empty.absentOr("x", jsonValue.emptyObject) || !empty.absentOr("o", jsonValue.emptyObject) || empty.absentOr("l", jsonValue.emptyObject) {
		t.Error("absentOr")
	}
	if empty.has("x", jsonValue.emptyObject) || !empty.has("o", jsonValue.emptyObject) || empty.has("n", jsonValue.emptyObject) {
		t.Error("has")
	}
	// A number is compared as it is written: 1.0 and 1e0 are not the literal 1.
	for text, want := range map[string]bool{`1`: true, `2`: true, `3`: false, `1.0`: false, `1e0`: false, `-1`: false, `"1"`: false, `true`: false} {
		v, _ := decodeJSON([]byte(text))
		if got := isNumber("1", "2")(v); got != want {
			t.Errorf("isNumber(1, 2)(%s) = %v", text, got)
		}
	}
}

// FuzzDecodeJSON compares decodeJSON with encoding/json. What decodeJSON accepts, encoding/json accepts and
// reads to the same values. What decodeJSON rejects, encoding/json rejects too — or it is one of the things
// decodeJSON rejects on purpose: a name given twice, a document that is too deep or too large, bytes that are
// not UTF-8, an escaped surrogate.
func FuzzDecodeJSON(f *testing.F) {
	for _, seed := range []string{
		`{}`, `[]`, `null`, `-1.5e+3`, "\"a\u00e9\U0001F600\\n\"", `"\u00e9\ud83d\ude00"`, `{"a":[1,2,{"b":null}],"c":"d"}`, `{"a":1,"a":2}`,
		`{"lockfileVersion":3,"packages":{"":{"name":"a"}}}`, "\xef\xbb\xbf{}", `[1,]`, `{"a":1}x`, `"\ud83d"`,
		strings.Repeat("[", 40) + strings.Repeat("]", 40),
	} {
		f.Add([]byte(seed))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		value, ok := decodeJSON(data)
		if ok {
			if !json.Valid(data) || !utf8.Valid(data) {
				t.Fatalf("decodeJSON accepts a text that is not JSON in UTF-8: %q", data)
			}
			decoder := json.NewDecoder(bytes.NewReader(data))
			decoder.UseNumber()
			var want any
			if err := decoder.Decode(&want); err != nil {
				t.Fatalf("decodeJSON accepts %q; encoding/json: %v", data, err)
			}
			if got := plain(value); !reflect.DeepEqual(got, want) {
				t.Fatalf("decodeJSON reads %q as %#v; encoding/json reads %#v", data, got, want)
			}
			if reason := refusal(data); reason != "" {
				t.Fatalf("decodeJSON accepts %q, which has %s", data, reason)
			}
			return
		}
		if !json.Valid(data) || !utf8.Valid(data) || bytes.Contains(bytes.ToLower(data), []byte(`\ud`)) {
			return
		}
		if reason := refusal(data); reason == "" {
			t.Fatalf("decodeJSON rejects %q without a reason", data)
		}
	})
}

// plain turns a decoded value into what encoding/json makes of the same text when it keeps numbers as written.
func plain(v jsonValue) any {
	switch v.kind {
	case jsonBool:
		return v.text == "true"
	case jsonNumber:
		return json.Number(v.text)
	case jsonString:
		return v.text
	case jsonArray:
		items := make([]any, 0, len(v.items))
		for _, item := range v.items {
			items = append(items, plain(item))
		}
		return items
	case jsonObject:
		members := make(map[string]any, len(v.members))
		for _, m := range v.members {
			members[m.name] = plain(m.value)
		}
		return members
	}
	return nil
}

// refusal walks a valid JSON text with encoding/json and names the reason decodeJSON has to reject it for —
// a name given twice, too many values, too deep — or returns "".
func refusal(data []byte) string {
	type frame struct {
		object bool
		name   bool // the next token of an object is a name
		names  map[string]bool
	}
	var stack []frame
	values := 0
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	for {
		token, err := decoder.Token()
		if err == io.EOF {
			return ""
		}
		if err != nil {
			return "an error for encoding/json: " + err.Error()
		}
		top := len(stack) - 1
		if delim, ok := token.(json.Delim); ok && (delim == '}' || delim == ']') {
			stack = stack[:top]
			continue
		}
		if top >= 0 && stack[top].object {
			if stack[top].name {
				name := token.(string)
				if stack[top].names[name] {
					return "the name " + name + " twice in one object"
				}
				stack[top].names[name] = true
				stack[top].name = false
				continue
			}
			stack[top].name = true
		}
		if values++; values > jsonMaxValues {
			return "too many values"
		}
		if delim, ok := token.(json.Delim); ok {
			if len(stack) >= jsonMaxDepth {
				return "too many levels"
			}
			stack = append(stack, frame{object: delim == '{', name: true, names: map[string]bool{}})
		}
	}
}

// head is the start of a text, for a message.
func head(text string) string {
	if len(text) > 80 {
		return text[:80] + "…"
	}
	return text
}

func TestPlainText(t *testing.T) {
	for text, want := range map[string][2]bool{ // without tabs, with tabs
		"":                     {true, true},
		"a b~!\n":              {true, true},
		"a\r\nb\r\n":           {true, true},
		"a\tb":                 {false, true},
		"a\rb":                 {false, false},
		"a\r":                  {false, false},
		"a\n\r":                {false, false},
		"a\r\r\n":              {false, false},
		"a\x00":                {false, false},
		"a\x7f":                {false, false},
		"a\x1f":                {false, false},
		"a\f":                  {false, false},
		"a\v":                  {false, false},
		"\xef\xbb\xbfa":        {false, false},
		"\u00e9":               {false, false},
		"a\u0085b":             {false, false},
		"a\u2028b":             {false, false},
		"\xff":                 {false, false},
		strings.Repeat("a", 3): {true, true},
	} {
		if got := isPlainText([]byte(text), false); got != want[0] {
			t.Errorf("isPlainText(%q, false) = %v", text, got)
		}
		if got := isPlainText([]byte(text), true); got != want[1] {
			t.Errorf("isPlainText(%q, true) = %v", text, got)
		}
	}
}

func TestCutLine(t *testing.T) {
	for text, want := range map[string][]string{
		"":           nil,
		"a":          {"a"},
		"a\n":        {"a"},
		"a\nb":       {"a", "b"},
		"a\r\nb\r\n": {"a", "b"},
		"\n\na\n\n":  {"", "", "a", ""},
		"a\r\n\r\n":  {"a", ""},
		"\r\n":       {""},
		"a \n b\n":   {"a ", " b"},
	} {
		var got []string
		for rest := []byte(text); len(rest) > 0; {
			var line string
			line, rest = cutLine(rest)
			got = append(got, line)
		}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("the lines of %q are %q, want %q", text, got, want)
		}
	}
}

// Every format has either a proof or a reason, written down in empty.go, to have none.
func TestProofsCoverTheFormats(t *testing.T) {
	without := map[Format]bool{Cargo: true, GoMod: true, Pom: true, DotNetDeps: true, Bun: true, NuGetConfig: true, PackagesProps: true}
	for _, format := range Formats() {
		if _, ok := proofs[format]; ok == without[format] {
			t.Errorf("%q: has a proof: %v; is documented as having none: %v", format, ok, without[format])
		}
	}
	if len(proofs)+len(without) != len(Formats()) {
		t.Errorf("%d proofs and %d formats without one, of %d formats", len(proofs), len(without), len(Formats()))
	}
}

// The size limit: a megabyte is looked at, a byte more is not.
func TestProofSizeLimit(t *testing.T) {
	comment := []byte("# nothing here\n")
	atLimit := bytes.Repeat([]byte("\n"), maxProofSize)
	copy(atLimit, comment)
	if !ProvablyEmpty(Pip, atLimit) {
		t.Error("a requirements file of exactly the largest size is not looked at")
	}
	if ProvablyEmpty(Pip, append(atLimit, '\n')) {
		t.Error("a requirements file one byte above the largest size is proven empty")
	}
	document := append([]byte(`{"lockfileVersion":3}`), bytes.Repeat([]byte(" "), maxProofSize)...)
	if !ProvablyEmpty(NPM, document[:maxProofSize]) || ProvablyEmpty(NPM, document[:maxProofSize+1]) {
		t.Error("the size limit does not hold for a package-lock.json")
	}
}
