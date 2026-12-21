package script

import (
	"context"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"go.starlark.net/starlark"

	"github.com/seraphicness/secgate/internal/core"
)

// FuzzDecode: no input makes a reader panic or run long, and whatever is accepted stays within the bounds.
func FuzzDecode(f *testing.F) {
	for _, seed := range []string{
		`{"a": [1, 2.5, true, null, "x"]}`, "a: &x [1]\nb: *x\n", "[t]\nx = 1\n[[a]]\ny = 'z'\n",
		"a = \"\"\"\nmulti\n\"\"\"\n", "<<: {a: 1}\n", "{\"a\":1,\"a\":2}", "a: !!binary aGk=\n", "x = 1979-05-27T07:32:00Z\n",
		strings.Repeat("[", 70), "- - - - - x\n", "a.b.\"c\" = 1\n", "1e400", "\ufeff{}",
	} {
		for _, format := range []byte{0, 1, 2} {
			f.Add(format, []byte(seed))
		}
	}
	formats := []format{formatJSONName, formatYAMLName, formatTOMLName}
	f.Fuzz(func(t *testing.T, which byte, data []byte) {
		if len(data) > 64<<10 {
			return
		}
		start := time.Now()
		v, err := decodeDoc(context.Background(), formats[int(which)%3], data)
		if d := time.Since(start); d > 5*time.Second {
			t.Fatalf("decoding %d bytes took %s", len(data), d)
		}
		if err != nil {
			if !utf8.ValidString(err.Error()) {
				t.Fatalf("error text is not UTF-8: %q", err.Error())
			}
			return
		}
		if n := count(v, 0); n > maxDocNodes+1 {
			t.Fatalf("%d values accepted", n)
		}
	})
}

// count returns the number of values in v, and fails on nesting beyond the bound.
func count(v starlark.Value, depth int) int {
	if depth > maxDocDepth+2 {
		panic("nesting beyond the bound was accepted")
	}
	n := 1
	switch x := v.(type) {
	case *starlark.List:
		for i := 0; i < x.Len(); i++ {
			n += count(x.Index(i), depth+1)
		}
	case *starlark.Dict:
		for _, item := range x.Items() {
			n += count(item[1], depth+1)
		}
	}
	return n
}

// FuzzReport: whatever report() accepts is a finding core accepts, with text that holds no hidden character
// and is within its bounds.
func FuzzReport(f *testing.F) {
	f.Add("r", "low", "title", "", "", "", "", "", 0, 0)
	f.Add("rule-1", "critical", "제목", "a.txt", "설명\n둘째 줄", "고쳐요", "증거", "sast", 3, 4)
	f.Add("r", "high", "t\x1b[2J", "../x", "\u202e", "", "", "vuln", -1, 0)
	f.Add("r", "info", "t", "a.txt", "", "", "", "gap", 0, 5)
	f.Fuzz(func(t *testing.T, id, severity, title, path, description, remediation, evidence, kind string, line, endLine int) {
		kwargs := []starlark.Tuple{
			{starlark.String("id"), starlark.String(id)},
			{starlark.String("severity"), starlark.String(severity)},
			{starlark.String("title"), starlark.String(title)},
			{starlark.String("path"), starlark.String(path)},
			{starlark.String("description"), starlark.String(description)},
			{starlark.String("remediation"), starlark.String(remediation)},
			{starlark.String("evidence"), starlark.String(evidence)},
			{starlark.String("kind"), starlark.String(kind)},
			{starlark.String("line"), starlark.MakeInt(line)},
			{starlark.String("end_line"), starlark.MakeInt(endLine)},
		}
		fd, err := makeFinding("rule", nil, kwargs, func(p string) bool { return p == "a.txt" })
		if err != nil {
			return
		}
		if !cleanText(fd.Title, false) || !cleanText(fd.Evidence, false) || !cleanText(fd.Description, true) || !cleanText(fd.Remediation, true) {
			t.Fatalf("hidden character accepted: %+v", fd)
		}
		if utf8.RuneCountInString(fd.Title) > maxTitle || utf8.RuneCountInString(fd.Description) > maxDescription ||
			utf8.RuneCountInString(fd.Remediation) > maxRemediation || utf8.RuneCountInString(fd.Evidence) > maxEvidence {
			t.Fatalf("text over its bound accepted: %+v", fd)
		}
		if fd.Location.Path != "" && fd.Location.Path != "a.txt" {
			t.Fatalf("path outside the view accepted: %q", fd.Location.Path)
		}
		if !strings.HasPrefix(fd.ID, "rule.") && !strings.HasPrefix(fd.ID, "gap.rule.") {
			t.Fatalf("id %q", fd.ID)
		}
		fd.Provider = ID
		if err := fd.Normalize(); err != nil {
			t.Fatalf("accepted by the host, refused by core: %v", err)
		}
	})
}

// hostAPIScript hands the content of tree files to every host function. The fuzzer chooses the files, so it
// chooses the arguments: patterns, texts, documents, paths.
const hostAPIScript = `
def check():
    p = read("in/pattern")
    t = read("in/text")
    g = read("in/glob")
    path = read("in/path")
    for name in ["in/pattern", "in/text"]:
        lines(name)
    files()
    if g:
        files(g)
    if p:
        re_search(p, t)
        re_findall(p, t)
        grep(p, "in/text")
    exists(path)
    for f in ["json", "yaml", "toml"]:
        read_json("in/text")
        read_yaml("in/text")
        read_toml("in/text")
    safe_text(t)
    if path:
        read(path)
`

// FuzzHostAPI: no argument makes a host function panic, hang or hand back an unbounded value, and every
// failure is classified (never a host panic).
func FuzzHostAPI(f *testing.F) {
	f.Add("a+", "aaa\nbbb\n", "**/*", "in/text")
	f.Add("(", "x", "[", "../etc/passwd")
	f.Add("(?i)x{1000}", strings.Repeat("x", 3000), "in/*", "C:\\Windows\\win.ini")
	f.Add("^(a|b)*$", "{\"a\": [1, 2]}", "**", "in/pattern")
	f.Add("", "a = 1\n", "", "\x00")
	f.Fuzz(func(t *testing.T, pattern, text, glob, path string) {
		if len(pattern)+len(text)+len(glob)+len(path) > 64<<10 {
			return
		}
		tr := tree("in/pattern", pattern, "in/text", text, "in/glob", glob, "in/path", path)
		lim := testLimits()
		lim.MaxSteps = 1_000_000
		lim.Timeout = 10 * time.Second
		start := time.Now()
		out := Exec(context.Background(), "fuzz", []byte(hostAPIScript), nil, tr, lim)
		if d := time.Since(start); d > 10*time.Second {
			t.Fatalf("took %s", d)
		}
		if out.Failure != nil && out.Failure.Kind == FailHost {
			t.Fatalf("host failure: %s", out.Failure.Msg)
		}
		for _, g := range out.Gaps {
			g.Provider = ID
			if err := g.Normalize(); err != nil || !cleanText(g.Title, false) || g.Kind != core.KindGap {
				t.Fatalf("gap %+v: %v", g, err)
			}
		}
	})
}
