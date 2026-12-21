package suppressions

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

// flat renders a parsed document for comparison.
func flat(t *testing.T, n *node) string {
	t.Helper()
	text, cut := flatText(n, 1<<16)
	if cut {
		t.Fatal("the document is larger than a test should need")
	}
	return text
}

func TestTOML(t *testing.T) {
	for _, c := range []struct{ name, in, want string }{
		{"values", "a = 1\nb = \"x\"\nc = true\n", "{a: 1, b: x, c: true}"},
		{"tables", "[t]\nk = 'v'\n[t.sub]\nn = 2\n", "{t: {k: v, sub: {n: 2}}}"},
		{"array of tables", "[[arr]]\nx = 1\n[[arr]]\nx = 2\n", "{arr: [{x: 1}, {x: 2}]}"},
		{"dotted keys", "a.b.c = 1\na.b.d = 2\n", "{a: {b: {c: 1, d: 2}}}"},
		{"inline table", "inline = { x = 1, y = [1, 2, 3] }\n", "{inline: {x: 1, y: [1, 2, 3]}}"},
		{"multi-line basic string", "s = \"\"\"\nline1\nline2\"\"\"\n", "{s: line1\nline2}"},
		{"multi-line literal string", "s = '''a\\n\nb'''\n", "{s: a\\n\nb}"},
		{"line ending backslash", "s = \"\"\"a \\\n   b\"\"\"\n", "{s: a b}"},
		{"escapes", "s = \"tab\\there \\u00e9 \\\"q\\\"\"\n", "{s: tab\there é \"q\"}"},
		{"comments and CRLF", "# c\r\na = 1 # trailing\r\n\r\n[t] # c\r\nb = 2\r\n", "{a: 1, t: {b: 2}}"},
		{"array over lines", "a = [\n  1, # one\n  2,\n]\n", "{a: [1, 2]}"},
		{"numbers and dates", "d = 1979-05-27T07:32:00Z\nf = 3.14\nn = -17\nh = 0xDEAD_BEEF\ni = +inf\n", "{d: 1979-05-27T07:32:00Z, f: 3.14, n: -17, h: 0xDEAD_BEEF, i: +inf}"},
		{"quoted keys", "\"a b\" = 1\n'c.d' = 2\nx.\"y z\" = 3\n", "{a b: 1, c.d: 2, x: {y z: 3}}"},
		{"tables inside an array of tables", "[[f]]\nname = \"a\"\n[f.p]\nc = \"r\"\n[[f.v]]\nname = \"x\"\n[[f]]\nname = \"b\"\n", "{f: [{name: a, p: {c: r}, v: [{name: x}]}, {name: b}]}"},
		{"a table above one defined earlier", "[a.b]\nc = 1\n[a]\nd = 2\n", "{a: {b: {c: 1}, d: 2}}"},
		{"empty", "", "{}"},
		{"only a comment", "# nothing\n", "{}"},
		{"byte order mark", "\uFEFFa = 1\n", "{a: 1}"},
		{"no line end at the end", "a = 1", "{a: 1}"},
		{"empty table and array", "[t]\n[u]\na = []\nb = {}\n", "{t: {}, u: {a: [], b: {}}}"},
		{"literal string keeps backslashes", "p = '''plain\\.txt'''\nq = 'C:\\x'\n", "{p: plain\\.txt, q: C:\\x}"},
	} {
		root, err := parseTOML([]byte(c.in))
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		if got := flat(t, root); got != c.want {
			t.Errorf("%s: read as %s, want %s", c.name, got, c.want)
		}
	}
}

func TestTOMLRefuses(t *testing.T) {
	deep := "a = " + strings.Repeat("[", maxDocDepth+2) + strings.Repeat("]", maxDocDepth+2) + "\n"
	for name, in := range map[string]string{
		"a key twice":                        "a = 1\na = 2\n",
		"a table twice":                      "[t]\n[t]\n",
		"a table over a value":               "a = 1\n[a]\n",
		"a key over a table":                 "[a.b]\nc = 1\n[a]\nb = 2\n",
		"a table over a dotted value":        "a.b = 1\n[a.b]\n",
		"a table reopened after dotted keys": "[a]\nb.c = 1\n[a.b]\n",
		"an inline table extended":           "t = { a = 1 }\nt.b = 2\n",
		"an inline table reopened":           "t = { a = 1 }\n[t]\n",
		"a table over an array of tables":    "[[a]]\n[a]\n",
		"an array of tables over a table":    "[a]\n[[a]]\n",
		"an array of tables over an array":   "a = []\n[[a]]\n",
		"an array that does not end":         "a = [1, 2\n",
		"a string that does not end":         "s = \"abc\n",
		"an unknown escape":                  "s = \"bad \\q\"\n",
		"no key":                             "= 1\n",
		"no value":                           "a = \n",
		"no equals sign":                     "a 1\n",
		"two pairs on a line":                "a = 1 b = 2\n",
		"a header that does not end":         "[t\n",
		"text after a header":                "[t] x\n",
		"bytes that are not UTF-8":           "a = \"\xff\"\n",
		"a control character in a string":    "s = \"a\x01b\"\n",
		"a word that is no value":            "a = truee\n",
		"a comma at the end of inline table": "t = { x = 1, }\n",
		"a line end inside an inline table":  "t = { x = 1,\n y = 2 }\n",
		"nesting beyond the bound":           deep,
		"a key twice in an inline table":     "t = { a = 1, a = 2 }\n",
		"a dotted key over a value":          "a = 1\na.b = 2\n",
		"a dotted key into a header's table": "[a.b]\nc = 1\n[a]\nb.d = 2\n",
		"a header into a plain array":        "a = [{ x = 1 }]\n[a.b]\nc = 1\n",
		"an empty bare key":                  "a..b = 1\n",
		"a multi-line string never closed":   "s = \"\"\"abc\n",
		"a surrogate escape":                 "s = \"\\ud800\"\n",
	} {
		if root, err := parseTOML([]byte(in)); err == nil {
			t.Errorf("%s: accepted, read as %s", name, flat(t, root))
		}
	}
}

func TestTOMLLines(t *testing.T) {
	root, err := parseTOML([]byte("# c\n[advisories]\nignore = [\n  \"A\",\n  \"B\",\n]\n\n[[rules]]\nid = \"x\"\n"))
	if err != nil {
		t.Fatal(err)
	}
	adv, advLine, _ := root.get("advisories", false)
	ignore, ignoreLine, _ := adv.get("ignore", false)
	rules, _, _ := root.get("rules", false)
	if advLine != 2 || ignoreLine != 3 || len(ignore.items) != 2 || ignore.items[0].line != 4 || ignore.items[1].line != 5 {
		t.Errorf("lines: table %d, key %d, items %+v", advLine, ignoreLine, ignore.items)
	}
	if len(rules.items) != 1 || rules.items[0].line != 8 {
		t.Errorf("line of the table in the array: %+v", rules.items)
	}
}

func TestYAML(t *testing.T) {
	for _, c := range []struct{ name, in, want string }{
		{"mapping", "a: 1\nb:\n  - x\n  - y: z\n", "{a: 1, b: [x, {y: z}]}"},
		{"empty", "", "{}"},
		{"only a comment", "# nothing\n", "{}"},
		{"alias", "base: &b [1, 2]\nuse: *b\n", "{base: [1, 2], use: [1, 2]}"},
		{"flow", "{a: [1, 2], b: {c: d}}\n", "{a: [1, 2], b: {c: d}}"},
		{"one document with a marker", "---\na: 1\n", "{a: 1}"},
		{"numbers as keys", "1: a\n2: b\n", "{1: a, 2: b}"},
	} {
		root, err := parseYAML([]byte(c.in))
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		if got := flat(t, root); got != c.want {
			t.Errorf("%s: read as %s, want %s", c.name, got, c.want)
		}
	}
	root, err := parseYAML([]byte("# c\nrules:\n  one:\n    ignore:\n      - a.yml\n      - b.yml\nplain: \"false\"\nflag: false\nnothing:\n"))
	if err != nil {
		t.Fatal(err)
	}
	rules, line, _ := root.get("rules", false)
	one, _, _ := rules.get("one", false)
	ignore, ignoreLine, _ := one.get("ignore", false)
	if line != 2 || ignoreLine != 4 || ignore.items[1].line != 6 {
		t.Errorf("lines: %d, %d, %d", line, ignoreLine, ignore.items[1].line)
	}
	plain, _, _ := root.get("plain", false)
	flag, _, _ := root.get("flag", false)
	nothing, _, _ := root.get("nothing", false)
	if !plain.str || flag.str || isFalse(plain) || !isFalse(flag) || !isFalse(nothing) || notFalse(flag) || !notFalse(plain) || !notFalse(rules) {
		t.Errorf("a quoted \"false\" is a string and says nothing off; false and an empty value do")
	}
	if _, _, ok := root.get("RULES", false); ok {
		t.Error("keys are compared with their case unless asked otherwise")
	}
	if _, _, ok := root.get("RULES", true); !ok {
		t.Error("keys are compared without their case when asked")
	}
}

func TestYAMLRefuses(t *testing.T) {
	bomb := "a: &a [x, x, x, x, x, x, x, x, x, x]\n"
	for i, prev := 'b', 'a'; i <= 'f'; i, prev = i+1, i {
		bomb += string(i) + ": &" + string(i) + " [" + strings.Repeat("*"+string(prev)+", ", 9) + "*" + string(prev) + "]\n"
	}
	for name, in := range map[string]string{
		"a key twice":              "a: 1\na: 2\n",
		"a key twice, deeper":      "x:\n  a: 1\n  a: 2\n",
		"two documents":            "a: 1\n---\nb: 2\n",
		"a merge key":              "base: &b\n  q: 1\n<<: *b\n",
		"a key that is a sequence": "? [a, b]\n: 1\n",
		"what is no YAML":          "a: [1, 2\n",
		"bytes that are not UTF-8": "a: \xff\n",
		"aliases beyond the bound": bomb,
		"nesting beyond the bound": strings.Repeat("[", maxDocDepth+2) + strings.Repeat("]", maxDocDepth+2),
	} {
		if root, err := parseYAML([]byte(in)); err == nil {
			t.Errorf("%s: accepted, read as a document of %d keys", name, len(root.keys))
		} else if strings.Contains(err.Error(), "\xff") || strings.Contains(err.Error(), "[1, 2") {
			t.Errorf("%s: the error quotes the file: %v", name, err)
		}
	}
}

func TestJSON(t *testing.T) {
	root, err := parseJSON([]byte("{\n  \"a\": [1, \"x\", true, null],\n  \"b\": {\"c\": -1.5e3}\n}\n"))
	if err != nil {
		t.Fatal(err)
	}
	if got := flat(t, root); got != "{a: [1, x, true, null], b: {c: -1.5e3}}" {
		t.Errorf("read as %s", got)
	}
	a, aLine, _ := root.get("a", false)
	_, bLine, _ := root.get("b", false)
	if aLine != 2 || bLine != 3 || !a.items[1].str || a.items[0].str || a.items[3].str {
		t.Errorf("lines %d and %d; items %+v", aLine, bLine, a.items)
	}
	for name, in := range map[string]string{
		"a name twice":             `{"a": 1, "a": 2}`,
		"text after the value":     `{"a": 1} x`,
		"a second value":           `{"a": 1} {"b": 2}`,
		"a byte order mark":        "\uFEFF{}",
		"what does not end":        `{"a": [1, 2`,
		"nothing":                  "",
		"a comment":                "{} // x",
		"a comma too many":         `{"a": 1,}`,
		"bytes that are not UTF-8": "{\"a\": \"\xff\"}",
		"nesting beyond the bound": strings.Repeat("[", maxDocDepth+2) + strings.Repeat("]", maxDocDepth+2),
	} {
		if _, err := parseJSON([]byte(in)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// The reason names what is wrong, for the one who has to repair the file.
	if _, err := parseJSON([]byte("\uFEFF{}")); err == nil || !strings.Contains(err.Error(), "BOM") {
		t.Errorf("a byte order mark is refused with %v", err)
	}
}

// TestNestingAtTheBound: the deepest document each reader takes, and one level more.
func TestNestingAtTheBound(t *testing.T) {
	nested := func(levels int) string { return strings.Repeat("[", levels) + strings.Repeat("]", levels) }
	for name, c := range map[string]struct {
		parse  func([]byte) (*node, error)
		prefix string
		most   int
	}{
		"YAML": {parseYAML, "", maxDocDepth},
		"JSON": {parseJSON, "", maxDocDepth + 1},
		"TOML": {parseTOML, "a = ", maxDocDepth + 1},
	} {
		if _, err := c.parse([]byte(c.prefix + nested(c.most) + "\n")); err != nil {
			t.Errorf("%s: %d levels are refused: %v", name, c.most, err)
		}
		if _, err := c.parse([]byte(c.prefix + nested(c.most+1) + "\n")); err == nil {
			t.Errorf("%s: %d levels are read", name, c.most+1)
		}
	}
}

func TestParseDocBounds(t *testing.T) {
	exact := []byte("a: \"" + strings.Repeat("x", maxConfigBytes-6) + "\"\n")
	if root, err := parseDoc(formatYAML, exact); err != nil || len(exact) != maxConfigBytes || len(root.keys) != 1 {
		t.Errorf("a configuration of exactly the bound (%d bytes) is not read: %v", len(exact), err)
	}
	big := []byte("a: \"" + strings.Repeat("x", maxConfigBytes) + "\"\n")
	if _, err := parseDoc(formatYAML, big); err == nil {
		t.Error("a configuration above the bound is read")
	}
	if formatOf(formatByName, "a/config.json") != formatJSON || formatOf(formatByName, "a/config.yml") != formatYAML || formatOf(formatTOML, "x.json") != formatTOML {
		t.Error("formatOf")
	}
	if _, err := parseDoc(formatByName, []byte("a: 1\n")); err == nil {
		t.Error("a format that was not settled is read")
	}
}

// sound checks what every parsed document must be, whatever it was read from.
func sound(t *testing.T, n *node, depth int, count *int) {
	t.Helper()
	*count++
	if n == nil || depth > maxDocDepth+1 || *count > maxDocNodes {
		t.Fatalf("a document beyond the bounds, or with a hole (depth %d, %d values)", depth, *count)
	}
	switch n.kind {
	case scalarNode:
		if len(n.items) != 0 || len(n.keys) != 0 {
			t.Fatal("a scalar with children")
		}
	case seqNode:
		for _, item := range n.items {
			sound(t, item, depth+1, count)
		}
	case mapNode:
		if len(n.keys) != len(n.vals) || len(n.keys) != len(n.keyLines) {
			t.Fatal("a mapping with keys, values and lines that do not go together")
		}
		seen := map[string]bool{}
		for i, key := range n.keys {
			if seen[key] {
				t.Fatalf("a mapping with the key %q twice", key)
			}
			seen[key] = true
			sound(t, n.vals[i], depth+1, count)
		}
	default:
		t.Fatalf("a value of kind %d", n.kind)
	}
}

func FuzzParsers(f *testing.F) {
	for _, p := range provings {
		for _, content := range append(append([]string{}, p.catch...), p.miss...) {
			f.Add([]byte(content))
		}
	}
	f.Add([]byte("a = { b = [1, \"x\", '''y'''], c.d = 1979-05-27 }\n[[t]]\n\"k\" = \"\"\"\\\n  z\"\"\"\n"))
	f.Add([]byte("a: &x {b: [1, 2]}\nc: *x\n? [k]\n: v\n<<: *x\n"))
	f.Add([]byte(`{"a": [1, {"b": null}], "a": 2}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 1<<14 {
			return
		}
		for format, parse := range map[string]func([]byte) (*node, error){"TOML": parseTOML, "YAML": parseYAML, "JSON": parseJSON} {
			root, err := parse(data)
			if err != nil {
				continue
			}
			count := 0
			sound(t, root, 0, &count)
			// What the scan does with a document must hold for any document.
			flatText(root, 256)
			for _, h := range rest(root, nil, true) {
				if h.value == nil {
					t.Fatalf("%s: a setting without a value", format)
				}
			}
			switch format {
			case "JSON":
				if !json.Valid(data) {
					t.Fatalf("JSON accepted that encoding/json refuses: %q", data)
				}
			case "YAML":
				var any any
				if err := yaml.Unmarshal(data, &any); err != nil && !bytes.Contains(data, []byte("<<")) {
					t.Fatalf("YAML accepted that the library refuses to decode (%v): %q", err, data)
				}
			}
		}
	})
}

// BenchmarkExamine measures the two paths of a file: text without anything of the catalogue in it, which only
// the prefilter sees, and text with a marker on every line.
func BenchmarkExamine(b *testing.B) {
	plain := bytes.Repeat([]byte("the quick brown fox jumps over the lazy dog, 0123456789 times\n"), 1<<17)
	marked := bytes.Repeat([]byte("value = compute(input)  # nosec B101 and the reason for it\n"), 1<<17)
	for name, data := range map[string][]byte{"plain": plain, "marked": marked} {
		b.Run(name, func(b *testing.B) {
			b.SetBytes(int64(len(data)))
			for i := 0; i < b.N; i++ {
				s := newScan(nil, nil, theCatalogue, false)
				fs := newFileScan(s, "a.py", "a.py")
				hits := s.cat.prefilter.newHits()
				s.cat.prefilter.scan(0, data, hits)
				if mechs := s.applicable("a.py", false, hits, data); len(mechs) > 0 {
					fs.inline(data, mechs)
				}
			}
		})
	}
}
