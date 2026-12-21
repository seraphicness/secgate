package semgrep

import (
	"errors"
	"fmt"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/seraphicness/secgate/internal/core"
	"github.com/seraphicness/secgate/internal/engine"
	"github.com/seraphicness/secgate/internal/providers/ptest"
)

// The tests in this file each hold one guard in place that a first round of mutation testing found unheld.

func TestRuleYAMLGuards(t *testing.T) {
	for name, text := range map[string]string{
		"nested alias":            "rules:\n  - id: a\n    x: &v 1\n    y: *v\n",
		"merge key without alias": "rules:\n  - id: a\n    <<: {pattern: x}\n",
		"second document":         "rules:\n  - id: a\n---\nrules:\n  - id: b\n",
		"broken second document":  "rules:\n  - id: a\n---\n[\n",
	} {
		if _, err := ruleIDs([]byte(text)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// Control: the same shapes without the forbidden part are accepted.
	for _, text := range []string{"rules:\n  - id: a\n    x: 1\n    y: 1\n", "rules:\n  - id: a\n    m: {pattern: x}\n", "rules:\n  - id: a\n"} {
		if _, err := ruleIDs([]byte(text)); err != nil {
			t.Errorf("%q refused: %v", text, err)
		}
	}
}

// TestRuleFolderJunction: a junction in a rule folder is refused, not passed over.
func TestRuleFolderJunction(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("junctions exist on Windows only; links are covered by TestLoadRules")
	}
	policy := t.TempDir()
	ptest.WriteFile(t, policy, "dir/a.yaml", oneRule)
	other := t.TempDir()
	ptest.WriteFile(t, other, "b.yaml", strings.Replace(oneRule, "my.rule", "other.rule", 1))
	off := false
	if _, err := loadRules(policy, settings{Builtin: &off, Rules: []string{"dir"}}); err != nil {
		t.Fatalf("control: %v", err)
	}
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", filepath.Join(policy, "dir", "more"), other).CombinedOutput(); err != nil {
		t.Skipf("mklink /J: %v %s", err, out)
	}
	if _, err := loadRules(policy, settings{Builtin: &off, Rules: []string{"dir"}}); err == nil {
		t.Errorf("a junction in a rule folder was passed over or followed")
	}
}

// TestNamesOnDisk: a file name with a direction control (which Windows allows) is not handed over.
func TestNamesOnDisk(t *testing.T) {
	withToken(t)
	replay(t, "hostile")
	root := t.TempDir()
	hostileTree(t, root)
	ptest.WriteFile(t, root, "src/a\u202eyp.py", "eval(x)\n")
	res := ptest.Run(t, New(), root, "")
	ptest.MustBeOK(t, res)
	g := ptest.MustFind(t, res, gapName, `src/a\u202eyp.py`)
	if !shown(g.Title) {
		t.Errorf("title %q", g.Title)
	}
}

func TestBounded(t *testing.T) {
	var list []core.Finding
	for i := range maxListed + 5 {
		list = append(list, linkGap(fmt.Sprintf("f%04d", i)))
	}
	out := bounded(list)
	if len(out) != maxListed+1 || out[maxListed].Anchor != "more" || !strings.Contains(out[maxListed].Title, "5개") {
		t.Fatalf("bounded: %d, last %+v", len(out), out[len(out)-1])
	}
	if n := len(bounded(list[:maxListed])); n != maxListed {
		t.Errorf("at the bound: %d", n)
	}
}

func TestReadFailure(t *testing.T) {
	st := &stage{}
	g, ok := st.readFailure("a.py", errors.New("access denied"), 3)
	if !ok || g.ID != gapUnreadable || !strings.Contains(g.Description, "access denied") {
		t.Errorf("unreadable source: %v %+v", ok, g)
	}
	g, ok = st.readFailure("a.py", fmt.Errorf("a.py: %w", engine.ErrTooLarge), 9<<20)
	if !ok || g.ID != gapTooLarge || !strings.Contains(g.Description, strconv.Itoa(9<<20)) {
		t.Errorf("large source: %v %+v", ok, g)
	}
	if _, ok := st.readFailure("a.bin", errors.New("x"), 1); ok || st.skippedNon != 1 {
		t.Errorf("non-source: %v, counted %d", ok, st.skippedNon)
	}
}

var countNote = regexp.MustCompile(`소스 코드로 치지 않는 파일 ([0-9]+)개`)

// TestNonSourceCount: a non-source file that cannot be handed over is counted.
func TestNonSourceCount(t *testing.T) {
	count := func(extra bool) int {
		t.Helper()
		withToken(t)
		replay(t, "hostile")
		root := t.TempDir()
		hostileTree(t, root)
		if extra {
			ptest.WriteFile(t, root, "gen/huge.bin", strings.Repeat("x", engine.MaxFileBytes+1))
		}
		res := ptest.Run(t, New(), root, "")
		for _, n := range res.Notes {
			if m := countNote.FindStringSubmatch(n); m != nil {
				v, _ := strconv.Atoi(m[1])
				return v
			}
		}
		t.Fatalf("no count in %q", res.Notes)
		return 0
	}
	if base, with := count(false), count(true); with != base+1 {
		t.Errorf("count %d with the large file, %d without", with, base)
	}
}

// TestCanaryLayout: the planted files are where the defaults would hide them.
func TestCanaryLayout(t *testing.T) {
	for _, honor := range []bool{false, true} {
		c := plantCanary("t", honor)
		for _, name := range []string{"plain.py", "tests/test_canary.py", "node_modules/pkg/canary.py", ".hidden/canary.py", "nosem.py", ".gitignore"} {
			if _, ok := c.files[name]; !ok {
				t.Errorf("honor=%v: %s not planted", honor, name)
			}
		}
		if (c.ignored != "") != honor {
			t.Errorf("honor=%v: ignored %q", honor, c.ignored)
		}
	}
	// A report that speaks of a file that was not planted does not count.
	withToken(t)
	stray := mountPoint + "/c" + fixedToken + "/stray.py"
	answerWith(t, minimal("", "", `"`+stray+`"`, ""))
	root := t.TempDir()
	ptest.WriteFile(t, root, "a.py", "x = 1\n")
	ptest.MustFail(t, ptest.Run(t, New(), root, ""), "stray.py")
}

// minimalHonor is minimal for a run with suppressions honoured: nosem.py is scanned and not reported, the
// canary that the planted ignore file names is skipped.
func minimalHonor(scanIgnored bool, skipped string) string {
	c := mountPoint + "/c" + fixedToken + "/"
	var results []string
	for _, f := range []string{"plain.py", "tests/test_canary.py", "node_modules/pkg/canary.py", ".hidden/canary.py"} {
		results = append(results, `{"check_id":"secgate.canary","path":"`+c+f+`","start":{"line":1,"col":1,"offset":0},"end":{"line":1,"col":40,"offset":39},"extra":{"message":"secgate canary","metadata":{},"severity":"INFO","fingerprint":"requires login","lines":"requires login","engine_kind":"OSS"}}`)
	}
	scanned := []string{`"` + c + `plain.py"`, `"` + c + `tests/test_canary.py"`, `"` + c + `node_modules/pkg/canary.py"`, `"` + c + `.hidden/canary.py"`, `"` + c + `nosem.py"`}
	skips := []string{`{"path":"` + c + `ignored/canary.py","reason":"semgrepignore_patterns_match"}`}
	if scanIgnored {
		scanned = append(scanned, `"`+c+`ignored/canary.py"`)
		skips = nil
	}
	if skipped != "" {
		skips = append(skips, skipped)
	}
	return `{"version":"1.190.0","results":[` + strings.Join(results, ",") + `],"errors":[],"paths":{"scanned":[` +
		strings.Join(scanned, ",") + `],"skipped":[` + strings.Join(skips, ",") + `]},"engine_requested":"OSS","skipped_rules":[]}`
}

const honorCfg = "version: 1\npolicy:\n  suppressions: honor\n"

func TestHonorCanary(t *testing.T) {
	withToken(t)
	root := t.TempDir()
	ptest.WriteFile(t, root, "a.md", "x")
	ptest.WriteFile(t, root, "a.py", "x = 1\n")
	answerWith(t, minimalHonor(false, ""))
	ptest.MustBeOK(t, ptest.Run(t, New(), root, honorCfg)) // control
	answerWith(t, minimalHonor(true, ""))
	ptest.MustFail(t, ptest.Run(t, New(), root, honorCfg), "ignored/canary.py")
}

// TestHonorKeepsOtherSkips: honouring the tree's ignore files excuses only what they skip.
func TestHonorKeepsOtherSkips(t *testing.T) {
	withToken(t)
	root := t.TempDir()
	ptest.WriteFile(t, root, "a.py", "x = 1\n")
	ptest.WriteFile(t, root, "b.py", "x = 1\n")
	answerWith(t, minimalHonor(false, `{"path":"`+copied("a.py")+`","reason":"binary"},{"path":"`+copied("b.py")+`","reason":"semgrepignore_patterns_match"}`))
	res := ptest.Run(t, New(), root, honorCfg)
	ptest.MustBeOK(t, res)
	ptest.MustFind(t, res, gapSkipped, "a.py")
	mustNotFind(t, res, gapSkipped, "b.py")
	mustNotFind(t, res, gapUncovered, ".py")
}

func TestParseOutputMissingParts(t *testing.T) {
	for name, text := range map[string]string{
		"no results":         `{"version":"1.190.0","errors":[],"paths":{"scanned":[]}}`,
		"null results":       `{"version":"1.190.0","results":null,"errors":[],"paths":{"scanned":[]}}`,
		"no errors":          `{"version":"1.190.0","results":[],"paths":{"scanned":[]}}`,
		"no paths":           `{"version":"1.190.0","results":[],"errors":[]}`,
		"no scanned":         `{"version":"1.190.0","results":[],"errors":[],"paths":{}}`,
		"end line earlier":   strings.Replace(goodReport, `"start":{"line":1,"col":1,"offset":0},"end":{"line":1,"col":8,"offset":7}`, `"start":{"line":2,"col":1,"offset":0},"end":{"line":1,"col":8,"offset":7}`, 1),
		"end offset earlier": strings.Replace(goodReport, `"start":{"line":1,"col":1,"offset":0},"end":{"line":1,"col":8,"offset":7}`, `"start":{"line":1,"col":1,"offset":9},"end":{"line":1,"col":8,"offset":7}`, 1),
	} {
		if _, err := parseOutput([]byte(text)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := parseOutput([]byte(`{"version":"1.190.0","results":[],"errors":[],"paths":{"scanned":[]}}`)); err != nil {
		t.Errorf("control refused: %v", err)
	}
}

func TestClean(t *testing.T) {
	for _, tc := range []struct {
		in   string
		max  int
		want string
	}{
		{"abc", 10, "abc"},
		{"abcdefghijkl", 5, "abcd…"},
		{"a\nb\tc", 10, "a b c"},
		{"\x1b[31mred", 10, "[31mred"},
		{"x\u202ey", 10, "x y"},
		{"한글텍스트입니다", 4, "한글텍…"},
		{"  a  ", 10, "a"},
		{"abc", 0, ""},
	} {
		if got := clean(tc.in, tc.max); got != tc.want {
			t.Errorf("clean(%q, %d) = %q, want %q", tc.in, tc.max, got, tc.want)
		}
		if utf8.RuneCountInString(clean(tc.in, tc.max)) > tc.max {
			t.Errorf("clean(%q, %d) too long", tc.in, tc.max)
		}
	}
}
