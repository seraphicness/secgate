package script

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"go.starlark.net/starlark"

	"github.com/seraphicness/secgate/internal/core"
)

// memTree is a tree held in memory. unreadable names files whose read fails.
type memTree struct {
	files      map[string]string
	unreadable map[string]bool
	listErr    error
	reads      int
}

func (t *memTree) Files() ([]string, error) {
	if t.listErr != nil {
		return nil, t.listErr
	}
	out := make([]string, 0, len(t.files))
	for k := range t.files {
		out = append(out, k)
	}
	sort.Strings(out)
	return out, nil
}

func (t *memTree) ReadFile(rel string, max int) ([]byte, error) {
	t.reads++
	if t.unreadable[rel] {
		return nil, errors.New("permission denied")
	}
	s, ok := t.files[rel]
	if !ok {
		return nil, os.ErrNotExist
	}
	if len(s) > max {
		return nil, errTooLarge
	}
	return []byte(s), nil
}

func tree(kv ...string) *memTree {
	t := &memTree{files: map[string]string{}}
	for i := 0; i+1 < len(kv); i += 2 {
		t.files[kv[i]] = kv[i+1]
	}
	return t
}

// testLimits are the defaults with a shorter time bound, so that a test that fails does not hang.
func testLimits() Limits {
	l := DefaultLimits()
	l.Timeout = 20 * time.Second
	return l
}

func run(t *testing.T, src string, tr Tree, lim Limits) Outcome {
	t.Helper()
	if tr == nil {
		tr = tree()
	}
	return Exec(context.Background(), "rule", []byte(src), nil, tr, lim)
}

func mustFinish(t *testing.T, out Outcome) {
	t.Helper()
	if out.Failure != nil {
		t.Fatalf("script failed: %s", out.Failure)
	}
}

func mustFail(t *testing.T, out Outcome, kind FailKind, fragment string) {
	t.Helper()
	if out.Failure == nil {
		t.Fatalf("script finished; want a failure of kind %s mentioning %q", kind, fragment)
	}
	if out.Failure.Kind != kind || !strings.Contains(out.Failure.Msg, fragment) {
		t.Fatalf("failure %s: %q; want kind %s mentioning %q", out.Failure.Kind, out.Failure.Msg, kind, fragment)
	}
}

func TestExecReportsAndReads(t *testing.T) {
	tr := tree("a.txt", "one\r\ntwo TODO\nthree\n", "b/c.go", "package c\n")
	out := run(t, `
def check():
    for p in files():
        for m in grep("TODO", p):
            report(id = "todo", severity = "low", title = "todo", path = p, line = m.line, evidence = m.text)
    if lines("a.txt") != ["one", "two TODO", "three"]:
        fail("lines: %r" % lines("a.txt"))
    if files("**/*.go") != ["b/c.go"] or not exists("a.txt") or exists("nope"):
        fail("files")
    if re_search(r"(t)(w)?o", "xtwo") != ("two", "t", "w") or re_search("z", "a") != None:
        fail("re_search")
    if re_findall("o", "foo") != ["o", "o"]:
        fail("re_findall")
`, tr, testLimits())
	mustFinish(t, out)
	if len(out.Findings) != 1 {
		t.Fatalf("findings: %+v", out.Findings)
	}
	f := out.Findings[0]
	if f.ID != "rule.todo" || f.Check != "script.custom" || f.Location.Path != "a.txt" || f.Location.Line != 2 || f.Severity != core.SeverityLow {
		t.Fatalf("finding: %+v", f)
	}
	if out.Steps == 0 {
		t.Fatal("steps not counted")
	}
}

func TestExecNeedsCheck(t *testing.T) {
	mustFail(t, run(t, "x = 1\n", nil, testLimits()), FailError, "check()")
	mustFail(t, run(t, "def check(a):\n    pass\n", nil, testLimits()), FailError, "인자")
	mustFail(t, run(t, "check = 1\n", nil, testLimits()), FailError, "check()")
	mustFinish(t, run(t, "def check():\n    pass\n", nil, testLimits()))
}

// TestSandbox: what a script must not reach or do, and that each attempt ends the script as a failure (never
// as a script that finished cleanly).
func TestSandbox(t *testing.T) {
	big := strings.Repeat("x", 2<<20)
	tr := tree("ok.txt", "fine\n", "big.txt", big)
	cases := []struct {
		name, src string
		kind      FailKind
		fragment  string
	}{
		// No file system, network, clock, randomness or modules of the library.
		{"open", "def check():\n    open('/etc/passwd')\n", FailError, "undefined: open"},
		{"json module", "def check():\n    json.decode('{}')\n", FailError, "undefined: json"},
		{"time module", "def check():\n    time.now()\n", FailError, "undefined: time"},
		{"math module", "def check():\n    math.sqrt(4)\n", FailError, "undefined: math"},
		{"import", "import os\n", FailError, "got import"},
		{"load without folder", "load('lib.star', 'x')\ndef check():\n    pass\n", FailError, "모듈이 없어요"},
		{"load parent", "load('../x.star', 'x')\ndef check():\n    pass\n", FailError, "쓸 수 없어요"},
		{"load absolute", "load('/etc/x.star', 'x')\ndef check():\n    pass\n", FailError, "쓸 수 없어요"},
		{"load backslash", "load('..\\\\x.star', 'x')\ndef check():\n    pass\n", FailError, "쓸 수 없어요"},
		// Files outside the view.
		{"read outside", "def check():\n    read('../secret')\n", FailError, "볼 수 있는 파일이 아니에요"},
		{"read absolute", "def check():\n    read('C:/Windows/win.ini')\n", FailError, "볼 수 있는 파일이 아니에요"},
		{"read unlisted", "def check():\n    read('.git/config')\n", FailError, "볼 수 있는 파일이 아니에요"},
		{"read not a string", "def check():\n    read(1)\n", FailError, "문자열"},
		// Endless loops and recursion.
		{"endless for", "def check():\n    for i in range(1 << 40):\n        pass\n", FailLimit, "실행 단계"},
		{"while", "def check():\n    while True:\n        pass\n", FailError, "while"},
		{"recursion", "def f(n):\n    return f(n + 1)\ndef check():\n    f(0)\n", FailError, "called recursively"},
		{"mutual recursion", "def f(n):\n    return g(n)\ndef g(n):\n    return f(n)\ndef check():\n    f(0)\n", FailError, "called recursively"},
		{"recursion through builtin", "def f(x):\n    return sorted([1, 2], key = f)\ndef check():\n    f(1)\n", FailError, "called recursively"},
		// Huge allocations that the interpreter or the host refuses.
		{"excessive repeat", "def check():\n    x = 'a' * (1 << 30)\n", FailError, "excessive repeat"},
		{"huge shift", "def check():\n    x = 1 << 100000000\n", FailError, "shift count too large"},
		{"decode too large", "def check():\n    decode('json', '[' + ' ' * (2 << 20) + ']')\n", FailLimit, "decode()"},
		{"argument too large", "def check():\n    re_search('a', 'b' * (3 << 20))\n", FailLimit, "바이트를 넘어요"},
		{"regex too long", "def check():\n    re_search('a' * 5000, 'b')\n", FailLimit, "4096"},
		{"bad regex", "def check():\n    re_search('(', 'b')\n", FailError, "정규식"},
		// Errors a script cannot catch.
		{"fail", "def check():\n    fail('stop')\n", FailError, "stop"},
		{"index", "def check():\n    [][1]\n", FailError, "index"},
		{"frozen global", "X = []\ndef check():\n    X.append(1)\n", FailError, "frozen"},
		{"set", "def check():\n    s = set([1])\n", FailError, "set"},
		{"top-level for", "for x in []:\n    pass\ndef check():\n    pass\n", FailError, "for loop not within a function"},
		{"global reassign", "X = 1\nX = 2\ndef check():\n    pass\n", FailError, "cannot reassign"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			lim := testLimits()
			lim.MaxSteps = 1_000_000
			mustFail(t, run(t, c.src, tr, lim), c.kind, c.fragment)
		})
	}
}

func TestReadTooLargeIsGap(t *testing.T) {
	lim := testLimits()
	lim.MaxReadBytes = 10
	tr := tree("small.txt", "0123456789", "large.txt", "0123456789A")
	tr.unreadable = map[string]bool{"locked.txt": true}
	tr.files["locked.txt"] = "x"
	out := run(t, `
def check():
    if read("small.txt") != "0123456789":
        fail("small")
    for f in [read, lines, read_json]:
        if f("large.txt") != None:
            fail("large")
    if grep("x", "large.txt") != None or read("locked.txt") != None:
        fail("none")
`, tr, lim)
	mustFinish(t, out)
	ids := map[string]int{}
	for _, g := range out.Gaps {
		ids[g.ID+" "+g.Location.Path]++
		if g.Kind != core.KindGap || !strings.Contains(g.Title, "rule") {
			t.Fatalf("gap %+v", g)
		}
	}
	// One gap per file and reason, however often the file was asked for.
	if ids["gap.script-file-too-large large.txt"] != 1 || ids["gap.script-file-unreadable locked.txt"] != 1 || len(out.Gaps) != 2 {
		t.Fatalf("gaps: %v", ids)
	}
}

// TestDecodeBound: decode() takes no document larger than a file a script may read, even when the bound on
// string arguments is larger.
func TestDecodeBound(t *testing.T) {
	lim := testLimits()
	lim.MaxReadBytes = 10
	mustFinish(t, run(t, "def check():\n    decode('json', '[' + ' ' * 8 + ']')\n", nil, lim))
	mustFail(t, run(t, "def check():\n    decode('json', '[' + ' ' * 9 + ']')\n", nil, lim), FailLimit, "decode()")
}

func TestTotalReadBound(t *testing.T) {
	lim := testLimits()
	lim.MaxTotalRead = 25
	tr := tree("a", strings.Repeat("x", 10), "b", strings.Repeat("y", 10), "c", strings.Repeat("z", 10))
	mustFail(t, run(t, "def check():\n    for p in files():\n        read(p)\n", tr, lim), FailLimit, "25")
	lim.MaxTotalRead = 30
	mustFinish(t, run(t, "def check():\n    for p in files():\n        read(p)\n", tr, lim))
}

func TestListBounds(t *testing.T) {
	lim := testLimits()
	lim.MaxListItems = 3
	tr := tree("a", "1\n2\n3\n", "b", "1\n2\n3\n4\n", "c", "", "d", "")
	mustFail(t, run(t, "def check():\n    files()\n", tr, lim), FailLimit, "3")
	lim.MaxListItems = 4
	mustFinish(t, run(t, "def check():\n    files()\n    lines('a')\n    grep('[0-9]', 'b')\n    re_findall('x', 'xxxx')\n", tr, lim))
	mustFail(t, run(t, "def check():\n    re_findall('x', 'xxxxx')\n", tr, lim), FailLimit, "re_findall")
	lim.MaxListItems = 5
	tr.files["e"] = "1\n2\n3\n4\n5\n6\n"
	mustFail(t, run(t, "def check():\n    lines('e')\n", tr, lim), FailLimit, "lines")
	mustFail(t, run(t, "def check():\n    grep('[0-9]', 'e')\n", tr, lim), FailLimit, "grep")
}

func TestPatternBound(t *testing.T) {
	lim := testLimits()
	lim.MaxPatterns = 3
	src := "def check():\n    for i in range(%d):\n        re_search('a%%d' %% i, 'x')\n"
	mustFinish(t, run(t, fmt.Sprintf(src, 3), nil, lim))
	mustFail(t, run(t, fmt.Sprintf(src, 4), nil, lim), FailLimit, "패턴")
	// The same pattern again is not another pattern.
	mustFinish(t, run(t, "def check():\n    for i in range(100):\n        re_search('a', 'x')\n        files('*.go')\n", nil, lim))
	mustFail(t, run(t, "def check():\n    files('a', 'b')\n    re_search('c', 'x')\n    files('d')\n", nil, lim), FailLimit, "패턴")
}

func TestFindingBound(t *testing.T) {
	lim := testLimits()
	lim.MaxFindings = 2
	src := "def check():\n    for i in range(%d):\n        report(id = 'r', severity = 'low', title = 't%%d' %% i)\n"
	out := run(t, fmt.Sprintf(src, 2), nil, lim)
	mustFinish(t, out)
	out = run(t, fmt.Sprintf(src, 3), nil, lim)
	mustFail(t, out, FailLimit, "2")
	if len(out.Findings) != 2 {
		t.Fatalf("findings before the bound are kept: %d", len(out.Findings))
	}
}

func TestStepBound(t *testing.T) {
	lim := testLimits()
	lim.MaxSteps = 100_000
	mustFinish(t, run(t, "def check():\n    for i in range(1000):\n        pass\n", nil, lim))
	mustFail(t, run(t, "def check():\n    for i in range(100000):\n        pass\n", nil, lim), FailLimit, "100000")
}

func TestTimeBound(t *testing.T) {
	lim := testLimits()
	lim.MaxSteps = 1 << 62
	lim.Timeout = 200 * time.Millisecond
	start := time.Now()
	mustFail(t, run(t, "def check():\n    for i in range(1 << 50):\n        pass\n", nil, lim), FailLimit, "시간 한도")
	if d := time.Since(start); d > 5*time.Second {
		t.Fatalf("took %s", d)
	}
}

func TestContextCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	lim := testLimits()
	lim.MaxSteps = 1 << 62
	go func() { time.Sleep(100 * time.Millisecond); cancel() }()
	out := Exec(ctx, "rule", []byte("def check():\n    for i in range(1 << 50):\n        pass\n"), nil, tree(), lim)
	if out.Failure == nil || out.Failure.Kind != FailLimit {
		t.Fatalf("failure: %v", out.Failure)
	}
	// Cancelled before the start: no host function does any work.
	tr := tree("a", "x")
	out = Exec(ctx, "rule", []byte("def check():\n    read('a')\n"), nil, tr, lim)
	if out.Failure == nil || out.Failure.Kind != FailLimit || tr.reads != 0 {
		t.Fatalf("failure: %v, reads %d", out.Failure, tr.reads)
	}
}

func TestSourceBounds(t *testing.T) {
	lim := testLimits()
	lim.MaxSourceBytes = 100
	ok := "def check():\n    pass\n" + strings.Repeat("#", 100-len("def check():\n    pass\n"))
	mustFinish(t, run(t, ok, nil, lim))
	mustFail(t, run(t, ok+"#", nil, lim), FailLimit, "100")
	mustFail(t, run(t, "def check():\n    pass\n#\xff\n", nil, testLimits()), FailError, "UTF-8")
	if out := Exec(context.Background(), "Bad Name", []byte("def check():\n    pass\n"), nil, tree(), testLimits()); out.Failure == nil {
		t.Fatal("a bad script name was accepted")
	}
}

func TestPrintBounded(t *testing.T) {
	lim := testLimits()
	lim.MaxPrintBytes = 50
	out := run(t, "def check():\n    print('a\\x1b[31m\\u202eb')\n    for i in range(100):\n        print('x' * 30)\n", nil, lim)
	mustFinish(t, out)
	if len(out.Output) == 0 || out.Output[0] != "a [31m b" {
		t.Fatalf("output %q", out.Output)
	}
	total := 0
	for _, l := range out.Output {
		total += len(l)
	}
	if total > 50+30 {
		t.Fatalf("print kept %d bytes", total)
	}
}

func TestHostPanicAndNil(t *testing.T) {
	testBuiltins = map[string]func(*starlark.Thread, *starlark.Builtin, starlark.Tuple, []starlark.Tuple) (starlark.Value, error){
		"boom": func(*starlark.Thread, *starlark.Builtin, starlark.Tuple, []starlark.Tuple) (starlark.Value, error) {
			panic("kaput")
		},
		"empty": func(*starlark.Thread, *starlark.Builtin, starlark.Tuple, []starlark.Tuple) (starlark.Value, error) {
			return nil, nil
		},
	}
	defer func() { testBuiltins = nil }()
	out := run(t, "def check():\n    report(id = 'a', severity = 'low', title = 'before')\n    boom()\n", nil, testLimits())
	mustFail(t, out, FailHost, "엔진 함수 boom() 가 비정상 종료했어요: kaput")
	if len(out.Findings) != 1 {
		t.Fatal("findings before the panic are kept")
	}
	mustFail(t, run(t, "def check():\n    empty()\n", nil, testLimits()), FailHost, "empty")
	// The thread is usable again afterwards: another script runs normally.
	mustFinish(t, run(t, "def check():\n    pass\n", nil, testLimits()))
}

func TestListingFailure(t *testing.T) {
	tr := tree()
	tr.listErr = errors.New("walk failed")
	mustFail(t, run(t, "def check():\n    files()\n", tr, testLimits()), FailError, "walk failed")
	mustFail(t, run(t, "def check():\n    report(id = 'a', severity = 'low', title = 't')\n", tr, testLimits()), FailError, "walk failed")
}

func TestHiddenNamesAreGaps(t *testing.T) {
	tr := tree("ok.txt", "", "bad\x1b[0m.txt", "", "rtl\u202e.txt", "", "bin\xff.txt", "")
	out := run(t, "def check():\n    if files() != ['ok.txt']:\n        fail('%r' % files())\n", tr, testLimits())
	mustFinish(t, out)
	if len(out.Gaps) != 3 {
		t.Fatalf("gaps: %+v", out.Gaps)
	}
	for _, g := range out.Gaps {
		if g.ID != gapFileName || !cleanText(g.Title, false) || !cleanText(g.Location.Resource, false) {
			t.Fatalf("gap %+v", g)
		}
	}
}

func TestModules(t *testing.T) {
	mods := map[string]string{
		"lib.star":      "def double(x):\n    return x * 2\n",
		"sub/two.star":  "load('lib.star', 'double')\ndef four(x):\n    return double(double(x))\n",
		"loop.star":     "load('loop.star', 'x')\n",
		"a.star":        "load('b.star', 'y')\nx = 1\n",
		"b.star":        "load('a.star', 'x')\ny = 1\n",
		"bad.star":      "def f(:\n",
		"_private.star": "_hidden = 1\nshown = 2\n",
		"host.star":     "def all_files():\n    return files()\n",
	}
	read := func(name string) ([]byte, error) {
		s, ok := mods[name]
		if !ok {
			return nil, os.ErrNotExist
		}
		return []byte(s), nil
	}
	exec := func(src string, lim Limits) Outcome {
		return Exec(context.Background(), "rule", []byte(src), read, tree(), lim)
	}
	mustFinish(t, exec("load('sub/two.star', 'four')\nload('lib.star', 'double')\ndef check():\n    if four(1) != 4 or double(2) != 4:\n        fail('x')\n", testLimits()))
	// A module can use the host functions too.
	mustFinish(t, exec("load('host.star', 'all_files')\ndef check():\n    if all_files() != []:\n        fail('x')\n", testLimits()))
	mustFail(t, exec("load('loop.star', 'x')\ndef check():\n    pass\n", testLimits()), FailError, "순환")
	mustFail(t, exec("load('a.star', 'x')\ndef check():\n    pass\n", testLimits()), FailError, "순환")
	mustFail(t, exec("load('missing.star', 'x')\ndef check():\n    pass\n", testLimits()), FailError, "missing.star")
	mustFail(t, exec("load('bad.star', 'f')\ndef check():\n    pass\n", testLimits()), FailError, "bad.star")
	mustFail(t, exec("load('_private.star', '_hidden')\ndef check():\n    pass\n", testLimits()), FailError, "_hidden")
	lim := testLimits()
	lim.MaxModules = 1
	mustFail(t, exec("load('sub/two.star', 'four')\ndef check():\n    pass\n", lim), FailLimit, "모듈")
	// Modules count against the step budget of the script.
	mods["slow.star"] = "def f():\n    for i in range(100000):\n        pass\n    return 1\nv = f()\n"
	lim = testLimits()
	lim.MaxSteps = 100_000
	mustFail(t, exec("load('slow.star', 'v')\ndef check():\n    pass\n", lim), FailLimit, "실행 단계")
}

// TestNoSharedState: two runs do not see each other's values, and a value handed to one script cannot be
// changed for the next.
func TestNoSharedState(t *testing.T) {
	src := "CACHE = {}\ndef check():\n    CACHE['x'] = 1\n"
	mustFail(t, run(t, src, nil, testLimits()), FailError, "frozen")
	src = "def check():\n    l = files()\n    l.append('injected')\n    if 'injected' in files():\n        fail('shared')\n"
	mustFinish(t, run(t, src, tree("a", ""), testLimits()))
	src = "def check():\n    report.x = 1\n"
	if out := run(t, src, nil, testLimits()); out.Failure == nil {
		t.Fatal("a host function was changed")
	}
}

// TestDeterminism: the same script over the same tree gives the same findings, gaps and steps every time.
func TestDeterminism(t *testing.T) {
	files := map[string]string{}
	for i := 0; i < 50; i++ {
		files[fmt.Sprintf("d%02d/f%02d.txt", i%7, i)] = fmt.Sprintf("line %d\nTODO %d\n", i, i*7%13)
	}
	files["big.json"] = "{\"debug\": true, \"z\": 1, \"a\": [1, 2, {\"debug\": true}]}"
	src := `
def check():
    seen = {}
    for p in files():
        for m in (grep("TODO", p) or []):
            seen[m.text] = p
    for k, v in seen.items():
        report(id = "todo", severity = "low", title = k, path = v, anchor = k)
    doc = read_json("big.json")
    report(id = "doc", severity = "info", title = str(doc))
    report(id = "hash", severity = "info", title = str(hash("abc")) + " " + str(dir(doc)))
`
	var first string
	for i := 0; i < 5; i++ {
		tr := &memTree{files: files}
		out := run(t, src, tr, testLimits())
		mustFinish(t, out)
		got := fmt.Sprintf("%d %+v %+v", out.Steps, out.Findings, out.Gaps)
		if i == 0 {
			first = got
		} else if got != first {
			t.Fatalf("run %d differs:\n%s\n%s", i, got, first)
		}
	}
}

// TestProviderTreeDir: the script folder is refused inside the examined tree unless the configuration says so.
func TestInside(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "a", "b"), 0o755); err != nil {
		t.Fatal(err)
	}
	other := t.TempDir()
	for _, c := range []struct {
		path string
		want bool
	}{
		{root, true}, {filepath.Join(root, "a"), true}, {filepath.Join(root, "a", "b"), true}, {other, false},
	} {
		got, err := inside(root, c.path)
		if err != nil || got != c.want {
			t.Fatalf("inside(%s) = %v, %v; want %v", c.path, got, err, c.want)
		}
	}
	if _, err := inside(root, filepath.Join(root, "missing")); err == nil {
		t.Fatal("a missing folder must be an error")
	}
}

// TestGuardChecksContext: a host function does no work once the run is cancelled, even when the interpreter has
// not noticed the cancellation yet.
func TestGuardChecksContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	called := false
	fn := guard(&state{ctx: ctx}, func(*starlark.Thread, *starlark.Builtin, starlark.Tuple, []starlark.Tuple) (starlark.Value, error) {
		called = true
		return starlark.None, nil
	})
	if _, err := fn(nil, starlark.NewBuiltin("f", nil), nil, nil); err == nil || called {
		t.Fatalf("err %v, called %v", err, called)
	}
}
