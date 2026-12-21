package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"

	"github.com/seraphicness/secgate/internal/core"
)

// Command-line mistakes end with 3 and say what was wrong in Korean; help ends with 0.
func TestUsage(t *testing.T) {
	cases := []struct {
		args []string
		code int
		want string
	}{
		{nil, exitUsage, "사용법"},
		{[]string{"help"}, exitPass, "종료 코드"},
		{[]string{"--help"}, exitPass, "종료 코드"},
		{[]string{"help", "scan"}, exitPass, "--trust-tree-config"},
		{[]string{"help", "nosuch"}, exitUsage, "모르는 명령"},
		{[]string{"nosuch"}, exitUsage, "모르는 명령"},
		{[]string{"scan", "-h"}, exitPass, "--out"},
		{[]string{"report", "--help"}, exitPass, "--format"},
		{[]string{"scan"}, exitUsage, "트리"},
		{[]string{"scan", "tree"}, exitUsage, "--out"},
		{[]string{"scan", "--nosuch", "tree"}, exitUsage, "모르는 옵션이에요: -nosuch"},
		{[]string{"scan", "--out"}, exitUsage, "값이 없어요"},
		{[]string{"scan", "--out", "a", "--out", "b", "tree"}, exitUsage, "두 번"},
		{[]string{"scan", "--out", "a", "tree", "--defaults"}, exitUsage, "인자 앞에"},
		{[]string{"scan", "--out", "a", "t1", "t2"}, exitUsage, "인자가 너무 많아요"},
		{[]string{"scan", "--out", "a", "--config", "c", "--defaults", "tree"}, exitUsage, "함께 쓸 수 없어요"},
		{[]string{"scan", "--out", "a", "--stage", "meta", "tree"}, exitUsage, "모르는 단계"},
		{[]string{"scan", "--out", "a", "--stage", "nope", "tree"}, exitUsage, "모르는 단계"},
		{[]string{"scan", "--out", "a", "--format", "html", "tree"}, exitUsage, "모르는 보고서 형식"},
		{[]string{"scan", "--out", "a", "--format", "none,sarif", "tree"}, exitUsage, "none"},
		{[]string{"scan", "--out", "a", "--format", "sarif,", "tree"}, exitUsage, "빈 이름"},
		{[]string{"scan", "--out", "a", "--only", "x,x", "tree"}, exitUsage, "두 번"},
		{[]string{"scan", "--out", "a", "--only", "x", "--skip", "x", "tree"}, exitUsage, "함께"},
		{[]string{"scan", "--out", "a", "--skip", "coverage", "tree"}, exitUsage, "coverage"},
		{[]string{"scan", "--out", "a", "--parallel", "0", "tree"}, exitUsage, "1 부터 64"},
		{[]string{"scan", "--out", "a", "--parallel", "x", "tree"}, exitUsage, "정수가 아니에요"},
		{[]string{"scan", "--out", "a", "--annotations", "-1", "tree"}, exitUsage, "0 부터"},
		{[]string{"scan", "--out", "a", "--marker", "Bad Key", "tree"}, exitUsage, "--marker"},
		{[]string{"scan", "--out", "", "tree"}, exitUsage, "비어 있어요"},
		{[]string{"scan", "--defaults=maybe", "--out", "a", "tree"}, exitUsage, "-defaults"},
		{[]string{"report"}, exitUsage, "--in"},
		{[]string{"report", "--in", "x"}, exitUsage, "--format"},
		{[]string{"report", "--in", "x", "--format", "pdf"}, exitUsage, "모르는 형식"},
		{[]string{"report", "--in", "x", "--format", "sarif"}, exitUsage, "--out"},
		{[]string{"report", "--in", "x", "--format", "summary", "--max", "3"}, exitUsage, "annotations"},
		{[]string{"report", "--in", "x", "--format", "summary", "extra"}, exitUsage, "인자가 너무 많아요"},
		{[]string{"checks", "extra"}, exitUsage, "인자가 너무 많아요"},
		{[]string{"version", "--json"}, exitUsage, "모르는 옵션"},
		{[]string{"tools", "--offline", "nosuch-tool"}, exitUsage, "고정 목록에 없는"},
	}
	for _, c := range cases {
		t.Run(strings.Join(c.args, " "), func(t *testing.T) {
			o := runApp(t, context.Background(), testApp(&fakeProvider{id: "fake-a"}), c.args...)
			mustCode(t, o, c.code)
			mustContain(t, o.stdout+o.stderr, c.want)
		})
	}
}

func TestParseScanDefaults(t *testing.T) {
	o, err := parseScan([]string{"--out", "o", "t"})
	if err != nil {
		t.Fatal(err)
	}
	if o.stage != core.StageSource || strings.Join(o.formats, ",") != "summary,sarif" || o.marker != "gate" ||
		o.annotations != 0 || o.trustTree || o.outInTree || o.defaults || o.unpinned || o.offline {
		t.Errorf("defaults: %+v", o)
	}
	o, err = parseScan([]string{"--out", "o", "--format", "comment", "--only", "a,b", "--only", "c", "--stage", "artifact", "t"})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(o.formats, ",") != "comment" || strings.Join(o.only, ",") != "a,b,c" || o.stage != core.StageArtifact {
		t.Errorf("parsed: %+v", o)
	}
}

func TestTranslateFlagError(t *testing.T) {
	cases := map[string]string{
		"flag provided but not defined: -x":              "모르는 옵션이에요: -x",
		"flag needs an argument: -out":                   "옵션에 값이 없어요: -out",
		`invalid value "a" for flag -out: 두 번 줬어요`:       `옵션 -out 의 값 "a" 을 쓸 수 없어요: 두 번 줬어요`,
		`invalid boolean value "x" for -ci: parse error`: "옵션 값이 올바르지 않아요",
		"bad flag syntax: ---x":                          "형식이 올바르지 않아요: ---x",
		"something else":                                 "something else",
	}
	for in, want := range cases {
		if got := translateFlagError(errors.New(in)); !strings.Contains(got, want) {
			t.Errorf("%q → %q, want %q", in, got, want)
		}
	}
}

func TestWithin(t *testing.T) {
	sep := string(filepath.Separator)
	base := filepath.Join(t.TempDir(), "tree")
	cases := []struct {
		p    string
		in   bool
		name string
	}{
		{base, true, "same"},
		{base + sep + "a", true, "child"},
		{base + sep + "a" + sep + "b", true, "grandchild"},
		{base + "2", false, "sibling with the same prefix"},
		{base + sep + ".." + sep + "x", false, "dot-dot"},
		{filepath.Dir(base), false, "parent"},
		{base + sep + "..a", true, "child named ..a"},
	}
	if caseInsensitiveFS {
		cases = append(cases, struct {
			p    string
			in   bool
			name string
		}{strings.ToUpper(base) + sep + "a", true, "other case"})
	}
	for _, c := range cases {
		p := filepath.Clean(c.p)
		if got := within(p, base); got != c.in {
			t.Errorf("%s: within(%q, %q) = %v", c.name, p, base, got)
		}
	}
	if !overlaps(filepath.Dir(base), base) || !overlaps(base, filepath.Dir(base)) || overlaps(base+"2", base) {
		t.Error("overlaps")
	}
}

func TestResolvePathFollowsLinks(t *testing.T) {
	dir := t.TempDir()
	tree := filepath.Join(dir, "tree")
	os.MkdirAll(tree, 0o755)
	link := filepath.Join(dir, "link")
	if !linkDir(t, tree, link) {
		t.Skip("cannot make a link here")
	}
	p, err := resolvePath(filepath.Join(link, "new", "out"))
	if err != nil {
		t.Fatal(err)
	}
	rt, _ := resolvePath(tree)
	if !within(p, rt) {
		t.Fatalf("%s is not seen inside %s", p, rt)
	}
	// And an output folder given through the link is refused like one inside the tree.
	o := runApp(t, context.Background(), testApp(&fakeProvider{id: "fake-a"}), "scan", "--out", filepath.Join(link, "out"), "--defaults", tree)
	mustCode(t, o, exitError)
	mustContain(t, o.stderr, "--allow-out-in-tree")
}

func TestPrepareOutDir(t *testing.T) {
	dir := t.TempDir()
	if err := prepareOutDir(filepath.Join(dir, "a", "b")); err != nil {
		t.Errorf("new nested: %v", err)
	}
	if err := prepareOutDir(filepath.Join(dir, "a", "b")); err != nil {
		t.Errorf("existing empty: %v", err)
	}
	write(t, filepath.Join(dir, "a", "b", ".hidden"), "")
	if err := prepareOutDir(filepath.Join(dir, "a", "b")); err == nil {
		t.Error("folder with a hidden file accepted")
	}
	write(t, filepath.Join(dir, "f"), "")
	if err := prepareOutDir(filepath.Join(dir, "f")); err == nil {
		t.Error("file accepted")
	}
	target := filepath.Join(dir, "empty")
	os.MkdirAll(target, 0o755)
	if linkDir(t, target, filepath.Join(dir, "ln")) {
		if err := prepareOutDir(filepath.Join(dir, "ln")); err == nil {
			t.Error("link accepted")
		}
	}
}

func TestWriteNewNeverOverwrites(t *testing.T) {
	p := filepath.Join(t.TempDir(), "x", "f.txt")
	if err := writeNew(p, []byte("one")); err != nil {
		t.Fatal(err)
	}
	if err := writeNew(p, []byte("two")); err == nil {
		t.Fatal("overwrote")
	}
	if data, _ := os.ReadFile(p); string(data) != "one" {
		t.Fatalf("content %q", data)
	}
}

func TestReadInside(t *testing.T) {
	dir := t.TempDir()
	write(t, filepath.Join(dir, "p", "ok.json"), "12345")
	write(t, filepath.Join(dir, "outside.json"), "x")
	root := filepath.Join(dir, "p")
	if data, err := readInside(root, "ok.json", 5); err != nil || string(data) != "12345" {
		t.Errorf("ok: %q %v", data, err)
	}
	if _, err := readInside(root, "ok.json", 4); err == nil {
		t.Error("over the bound accepted")
	}
	bad := []string{"", ".", "..", "../outside.json", "a/../../outside.json", filepath.Join(dir, "outside.json"), "/etc/passwd", "missing.json"}
	if runtime.GOOS == "windows" {
		bad = append(bad, `C:\x`, `..\outside.json`, `\outside.json`)
	}
	for _, rel := range bad {
		if _, err := readInside(root, rel, 100); err == nil {
			t.Errorf("%q accepted", rel)
		}
	}
	os.MkdirAll(filepath.Join(root, "d"), 0o755)
	if _, err := readInside(root, "d", 100); err == nil {
		t.Error("folder accepted")
	}
	if err := os.Symlink(filepath.Join(dir, "outside.json"), filepath.Join(root, "ln.json")); err == nil {
		if _, err := readInside(root, "ln.json", 100); err == nil {
			t.Error("link accepted")
		}
	}
}

func TestReadBounded(t *testing.T) {
	p := filepath.Join(t.TempDir(), "c.yml")
	write(t, p, "abcd")
	if _, err := readBounded(p, 4); err != nil {
		t.Error(err)
	}
	if _, err := readBounded(p, 3); err == nil {
		t.Error("over the bound accepted")
	}
	if _, err := readBounded(filepath.Dir(p), 100); err == nil {
		t.Error("folder accepted")
	}
}

func TestNeutralise(t *testing.T) {
	cases := map[string]string{
		"plain text":            "plain text",
		"::error::x":            "| ::error::x",
		"   ::stop-commands::t": "|    ::stop-commands::t",
		"\t::warning::x":        "| \t::warning::x",
		"a ##[error] b":         "a ## [error] b",
		"###[x":                 "### [x",
		"a\x1b[31mb":            "a\ufffd[31mb",
		"cr\rlf":                "cr\ufffdlf",
		"bidi\u202ex":           "bidi\ufffdx",
		"zw\u200bx":             "zw\ufffdx",
		"bad\xffutf8":           "bad\ufffdutf8",
		"tab\tok":               "tab\tok",
		"한국어 ::x":               "한국어 ::x",
	}
	for in, want := range cases {
		if got := neutralise(in); got != want {
			t.Errorf("neutralise(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestSafeWriterSplitsAndJoinsWrites(t *testing.T) {
	var b lockedBuffer
	w := newSafeWriter(&b)
	for _, part := range []string{"one ##", "[x]\n:", ":error::y\nlast"} {
		w.Write([]byte(part))
	}
	w.Flush()
	want := "one ## [x]\n| ::error::y\nlast\n"
	if b.String() != want {
		t.Fatalf("got %q, want %q", b.String(), want)
	}
	// A line that never ends is cut at the bound rather than held without limit.
	b = lockedBuffer{}
	w = newSafeWriter(&b)
	w.Write([]byte(strings.Repeat("a", maxLine+10)))
	if got := len(b.String()); got != maxLine+1 {
		t.Fatalf("wrote %d bytes before the end of the line", got)
	}
}

// Property: whatever the input, no output line can be read as a workflow command or carries a control.
func FuzzNeutralise(f *testing.F) {
	for _, s := range []string{"::error::x", "##[group]", " \t::a", "\x1b]0;t\x07", "\u2066x\u2069", "#\x00#[", "::"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		var b lockedBuffer
		w := newSafeWriter(&b)
		w.Write([]byte(s))
		w.Flush()
		out := b.String()
		if !utf8.ValidString(out) {
			t.Fatalf("invalid UTF-8 from %q", s)
		}
		if strings.Contains(out, "##[") {
			t.Fatalf("##[ passed from %q: %q", s, out)
		}
		for _, line := range strings.Split(strings.TrimSuffix(out, "\n"), "\n") {
			if strings.HasPrefix(strings.TrimLeftFunc(line, unicode.IsSpace), "::") {
				t.Fatalf("command line from %q: %q", s, line)
			}
			for _, r := range line {
				if r != '\t' && (unicode.IsControl(r) || unicode.Is(unicode.Cf, r)) {
					t.Fatalf("control %U from %q", r, s)
				}
			}
		}
	})
}

// The numbers are the interface: scripts and workflows compare against them.
func TestExitCodeValues(t *testing.T) {
	if exitPass != 0 || exitBlocked != 1 || exitError != 2 || exitUsage != 3 {
		t.Fatalf("exit codes %d %d %d %d, documented 0 1 2 3", exitPass, exitBlocked, exitError, exitUsage)
	}
}
