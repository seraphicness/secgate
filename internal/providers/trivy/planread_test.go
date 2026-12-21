package trivy

import (
	"bytes"
	"encoding/json"
	"strconv"
	"strings"
	"testing"
	"unicode/utf8"
)

// hclUnquote reads a quoted string of Terraform code back, and reports whether it is one that stands for a
// text only: no template, no raw control character, every escape one Terraform knows.
func hclUnquote(code string) (string, bool) {
	if len(code) < 2 || code[0] != '"' || code[len(code)-1] != '"' {
		return "", false
	}
	body := code[1 : len(code)-1]
	var text strings.Builder
	for i := 0; i < len(body); {
		c := body[i]
		switch {
		case c == '"' || c < 0x20 || c == 0x7f:
			return "", false
		case c == '\\':
			if i+1 >= len(body) {
				return "", false
			}
			switch body[i+1] {
			case 'n':
				text.WriteByte('\n')
			case 'r':
				text.WriteByte('\r')
			case 't':
				text.WriteByte('\t')
			case '"', '\\':
				text.WriteByte(body[i+1])
			case 'u', 'U':
				n := 4
				if body[i+1] == 'U' {
					n = 8
				}
				if i+2+n > len(body) {
					return "", false
				}
				r, err := strconv.ParseUint(body[i+2:i+2+n], 16, 32)
				if err != nil {
					return "", false
				}
				text.WriteRune(rune(r))
				i += n
			default:
				return "", false
			}
			i += 2
		case (c == '$' || c == '%') && strings.HasPrefix(body[i+1:], string(c)+"{"):
			text.WriteString(string(c) + "{")
			i += 3
		case (c == '$' || c == '%') && strings.HasPrefix(body[i+1:], "{"):
			// A template.
			return "", false
		default:
			text.WriteByte(c)
			i++
		}
	}
	return text.String(), true
}

func checkHCLString(t *testing.T, text string) {
	t.Helper()
	code := hclString(text)
	got, ok := hclUnquote(code)
	if want := string([]rune(text)); !ok || got != want {
		t.Fatalf("hclString(%q) = %s, which reads back as %q (%v)", text, code, got, ok)
	}
	if strings.Contains(code, "trivy:") || strings.Contains(code, "tfsec:") {
		t.Fatalf("hclString(%q) = %s carries what Trivy takes for an ignore rule", text, code)
	}
	for _, r := range code {
		if !strconv.IsPrint(r) {
			t.Fatalf("hclString(%q) = %s holds %U", text, code, r)
		}
	}
}

func TestHCLStringReadsBack(t *testing.T) {
	for _, text := range []string{
		"", "plain", `say "hi"`, `back\slash`, "a${b}", "a%{if x}b", "$${", "%%{", "$$${x}", "${${", "$", "%", "{",
		"two\nlines\r\n\ttab", "# trivy:ignore:*", "x tfsec:ignore:AVD-1", "trivy:", "TRIVY:ignore", "\x00\x1b[31m\x7f",
		"‮⁦bidi", "\U0001F600", "\xff\xfe broken", "버킷", "EOF\n}\nresource \"x\" \"y\" {",
	} {
		checkHCLString(t, text)
	}
}

func FuzzHCLString(f *testing.F) {
	for _, seed := range []string{"a${b}", "# trivy:ignore:*", "\xff", "$$${", " "} {
		f.Add(seed)
	}
	f.Fuzz(checkHCLString)
}

// members and elements agree with Go's JSON library on every well formed document, and do not fail on any.
func checkWalker(t *testing.T, data []byte) {
	t.Helper()
	got := map[string]string{}
	isObject := members(data, func(name string, value []byte) bool {
		got[name] = compactJSON(t, value)
		return true
	})
	var items []string
	isList := elements(data, func(value []byte) bool {
		items = append(items, compactJSON(t, value))
		return true
	})
	if !json.Valid(data) {
		return
	}
	trimmed := bytes.TrimSpace(data)
	var object map[string]json.RawMessage
	if trimmed[0] == '{' && json.Unmarshal(data, &object) == nil {
		if !isObject || len(got) != len(object) {
			t.Fatalf("%q: walker %v %v, library %v", data, isObject, got, object)
		}
		for name, value := range object {
			if got[name] != compactJSON(t, value) {
				t.Fatalf("%q: member %q is %s, library %s", data, name, got[name], value)
			}
		}
	} else if isObject {
		t.Fatalf("%q is taken for an object", data)
	}
	var list []json.RawMessage
	if trimmed[0] == '[' && json.Unmarshal(data, &list) == nil {
		if !isList || len(items) != len(list) {
			t.Fatalf("%q: walker %v %v, library %v", data, isList, items, list)
		}
		for i, value := range list {
			if items[i] != compactJSON(t, value) {
				t.Fatalf("%q: element %d is %s, library %s", data, i, items[i], value)
			}
		}
	} else if isList {
		t.Fatalf("%q is taken for a list", data)
	}
}

func compactJSON(t *testing.T, value []byte) string {
	var out bytes.Buffer
	if err := json.Compact(&out, value); err != nil {
		return "invalid:" + string(value)
	}
	return out.String()
}

func TestWalker(t *testing.T) {
	for _, doc := range []string{
		`{}`, `[]`, `{"a":1,"b":[1,{"c":"]"}],"d":"\"}"}`, ` { "a" : null , "a" : 2 } `, `[1, "x", {"y": [[]]}, true]`,
		`{"a":"esc","b\"":"q"}`, `"text"`, `5`, `null`, `{"a":"\\"}`, `[{"a":"\\\""}]`,
	} {
		checkWalker(t, []byte(doc))
	}
	if !members([]byte(`{"a":1}`), func(string, []byte) bool { return false }) {
		t.Error("a walk that is stopped is no failure")
	}
}

func FuzzWalker(f *testing.F) {
	for _, seed := range []string{`{"a":[1,{"b":"}"}]}`, `[1,2]`, `{"a":"\\\""}`, `{`, `{"a":}`, "{\"a\":1}x"} {
		f.Add([]byte(seed))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) == 0 {
			return
		}
		checkWalker(t, data)
	})
}

func TestTextOf(t *testing.T) {
	for _, c := range []struct {
		value string
		limit int
		want  string
		ok    bool
	}{
		{`"abc"`, 3, "abc", true},
		{`"abcd"`, 3, "", false},
		{`"a"`, 1, "a", true},
		{`5`, 3, "", false},
		{`null`, 3, "", false},
		{`"`, 3, "", false},
	} {
		if got, ok := textOf([]byte(c.value), c.limit); got != c.want || ok != c.ok {
			t.Errorf("textOf(%s, %d) = %q, %v", c.value, c.limit, got, ok)
		}
	}
}

func TestWithinBounds(t *testing.T) {
	deep := func(n int) string { return strings.Repeat("[", n) + strings.Repeat("]", n) }
	if !withinBounds([]byte(deep(maxPlanDepth))) || withinBounds([]byte(deep(maxPlanDepth+1))) {
		t.Error("the bound of the depth")
	}
	// Brackets in a text are no nesting.
	if !withinBounds([]byte(`"` + strings.Repeat("[", maxPlanDepth+5) + `\"["`)) {
		t.Error("brackets in a text are counted")
	}
	many := func(n int) string { return "[" + strings.Repeat("0,", n-1) + "0]" }
	// A list of n elements counts n: the list, and each element after the first.
	if !withinBounds([]byte(many(maxPlanValues))) || withinBounds([]byte(many(maxPlanValues+1))) {
		t.Error("the bound of the values")
	}
}

func TestParseAddress(t *testing.T) {
	for _, c := range []struct {
		text, shown string
		modules     string
		data        bool
	}{
		{"aws_x.a", "aws_x.a", "", false},
		{"data.aws_x.a", "data.aws_x.a", "", true},
		{"module.m.aws_x.a[0]", "module.m.aws_x.a[0]", "m", false},
		{`module.m["k"].module.n[3].data.aws_x.a["b"]`, `module.m["k"].module.n[3].data.aws_x.a["b"]`, "m n", true},
		{`aws_x.a["\u0000\""]`, `aws_x.a["\x00\""]`, "", false},
		{"aws-x.버킷", "aws-x.버킷", "", false},
	} {
		a, ok := parseAddress(c.text)
		if !ok || a.shown != c.shown || strings.Join(a.modules, " ") != c.modules || a.data != c.data {
			t.Errorf("parseAddress(%q) = %+v, %v", c.text, a, ok)
		}
		if !utf8.ValidString(a.shown) {
			t.Errorf("%q is shown as invalid text", c.text)
		}
	}
	for _, text := range []string{
		"", "aws_x", "aws_x.", ".a", "aws_x.a.b", "aws_x.a[", "aws_x.a[]", "aws_x.a[1x]", "aws_x.a[12345678901234567890]",
		"aws_x.a]", "module.m", "module.m.", "module..aws_x.a", "module.m[0]aws_x.a", `aws_x.a["x]`, `aws_x.a["\q"]`,
		"1aws.a", "aws_x.a ", "data.aws_x", "aws_x.a[0][1]",
	} {
		if a, ok := parseAddress(text); ok {
			t.Errorf("parseAddress(%q) is taken: %+v", text, a)
		}
	}
}

func TestPlanCodeRefuses(t *testing.T) {
	change := func(fields string) string {
		return `{"format_version":"1.2","resource_changes":[` + fields + `]}`
	}
	for doc, says := range map[string]string{
		`{"a":`:                    "JSON 으로 읽을 수 없어요",
		`{"a":1} x`:                "JSON 으로 읽을 수 없어요",
		`[1]`:                      "객체",
		`{"format_version":"1.2"}`: "상태(state)",
		`{"resource_changes":{}}`:  "목록이 아니에요",
		change(`5`):                "1번째 자원이 이름과 값을 짝지은 모양",
		change(`{"address":"aws_x.a","mode":"managed","type":"aws_x","name":"a","change":5}`):                                                                                                 "변경 내용",
		change(`{"address":"aws_x.a","mode":"other","type":"aws_x","name":"a","change":{"after":{}}}`):                                                                                        "자원(managed)도 데이터(data)도 아닌",
		change(`{"address":"aws_x.b","mode":"managed","type":"aws_x","name":"a","change":{"after":{}}}`):                                                                                      "주소(address)",
		change(`{"address":"aws_x.a","mode":"data","type":"aws_x","name":"a","change":{"after":{}}}`):                                                                                         "주소(address)",
		change(`{"address":"aws_x.a b","mode":"managed","type":"aws_x","name":"a b","change":{"after":{}}}`):                                                                                  "종류(type)나 이름(name)",
		change(`{"address":"aws_x.a","mode":"managed","type":"aws_x","name":"a","change":{"after":[]}}`):                                                                                      "값(after)이 설정 이름과 값을",
		change(`{"address":"aws_x.a","mode":"managed","type":"aws_x","name":"a","change":{"after":{"count":1}}}`):                                                                             "설정 이름으로 쓰지 않는",
		change(`{"address":"aws_x.a","mode":"managed","type":"aws_x","name":"a","change":{"after":{"a b":1}}}`):                                                                               "설정 이름으로 쓰지 않는",
		change(`{"address":"aws_x.a","mode":"managed","type":"aws_x","name":"a","change":{"after":{"n":1e999}}}`):                                                                             "읽을 수 없는 숫자",
		change(`{"address":"aws_x.a","mode":"managed","type":"aws_x","name":"a","change":{"after":{"d":` + strings.Repeat("[", maxPlanDepth+1) + strings.Repeat("]", maxPlanDepth+1) + `}}}`): "너무 깊이",
	} {
		written, unfit := planCode([]byte(doc))
		if written != nil || !strings.Contains(unfit, says) {
			t.Errorf("%.80s: %q, want %q", doc, unfit, says)
		}
	}
}

func TestPlanCodeWrites(t *testing.T) {
	doc := `{
  "format_version": "1.2",
  "resource_changes": [
    {"address": "aws_x.gone", "mode": "managed", "type": "aws_x", "name": "gone", "change": {"actions": ["delete"], "after": null}},
    {"address": "aws_x.top", "mode": "managed", "type": "aws_x", "name": "top",
     "change": {"after": {"name": "a${b}", "n": 1e+06, "rule": [{"on": true}, {"on": false}], "list": ["x", null], "empty": null}}},
    {"address": "module.m.data.aws_y.d[0]", "mode": "data", "type": "aws_y", "name": "d", "change": {"after": {"key": "v"}}}
  ],
  "configuration": {"root_module": {
    "resources": [{"address": "aws_x.top", "expressions": {"ref": {"references": ["aws_kms_key.k.arn", "aws_kms_key.k"]}, "rule": [{"on": {"constant_value": true}}]}}],
    "module_calls": {"m": {"module": {"resources": [{"address": "data.aws_y.d", "expressions": {"other": {"references": ["data.aws_z.z.id"]}}}]}}}
  }}
}`
	written, unfit := planCode([]byte(doc))
	if unfit != "" {
		t.Fatal(unfit)
	}
	want := `resource "aws_x" "top" {
  list = [
    "x",
    null
  ]
  n = 1e+06
  name = "a$${b}"
  ref = aws_kms_key.k.arn
  rule {
    on = true
  }
  rule {
    on = false
  }
}

data "aws_y" "d_2eb1ed78adfd433cb1e6db467c10635a" {
  key = "v"
  other = data.aws_z.z_2eb1ed78adfd433cb1e6db467c10635a.id
}
`
	if got := string(written.code); got != want {
		t.Errorf("the written code:\n%s\nwant:\n%s", got, want)
	}
	var spans []string
	for _, s := range written.spans {
		spans = append(spans, strconv.Itoa(s.first)+"-"+strconv.Itoa(s.last)+" "+s.address)
	}
	if got := strings.Join(spans, ", "); got != "1-15 aws_x.top, 17-20 module.m.data.aws_y.d[0]" {
		t.Errorf("spans: %s", got)
	}
	for line, want := range map[int]string{0: "", 1: "aws_x.top", 15: "aws_x.top", 16: "", 17: "module.m.data.aws_y.d[0]", 20: "module.m.data.aws_y.d[0]", 21: ""} {
		if got, _ := written.resourceAt(line); got != want {
			t.Errorf("line %d stands for %q, want %q", line, got, want)
		}
	}
	// A plan that leaves nothing behind is fine, and is no code.
	if written, unfit := planCode([]byte(`{"format_version":"1.2","resource_changes":[]}`)); unfit != "" || len(written.code) != 0 || len(written.spans) != 0 {
		t.Errorf("an empty plan: %q", unfit)
	}
}
