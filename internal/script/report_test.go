package script

import (
	"strings"
	"testing"

	"github.com/seraphicness/secgate/internal/core"
)

// TestReportValidation: every rule of report() with a call it accepts and calls it refuses. A refused call
// ends the script as a FailFinding failure.
func TestReportValidation(t *testing.T) {
	tr := tree("src/a.go", "x\n", "b.txt", "", "bin.txt", "a\xffb")
	ok := []struct{ name, call string }{
		{"minimal", `id = "r", severity = "low", title = "t"`},
		{"every field", `id = "rule_one-2", severity = "critical", title = "제목", path = "src/a.go", line = 3, end_line = 4,
            kind = "iac", description = "줄\n바꿈", remediation = "고쳐\n주세요", evidence = "e", anchor = "a",
            confidence = "high", cwe = ["CWE-79", "CWE-1"], refs = ("https://example.invalid/x",)`},
		{"each kind sast", `id = "r", severity = "info", title = "t", kind = "sast"`},
		{"each kind ci", `id = "r", severity = "info", title = "t", kind = "ci"`},
		{"each kind config", `id = "r", severity = "info", title = "t", kind = "config"`},
		{"each kind secret", `id = "r", severity = "info", title = "t", kind = "secret"`},
		{"each kind supply-chain", `id = "r", severity = "info", title = "t", kind = "supply-chain"`},
		{"each kind gap", `id = "r", severity = "info", title = "t", kind = "gap"`},
		{"each severity high", `id = "r", severity = "high", title = "t"`},
		{"each severity medium", `id = "r", severity = "medium", title = "t"`},
		{"title at bound", `id = "r", severity = "low", title = "가" * 300`},
		{"description at bound", `id = "r", severity = "low", title = "t", description = "d" * 2000`},
		{"remediation at bound", `id = "r", severity = "low", title = "t", remediation = "d" * 1200`},
		{"evidence at bound", `id = "r", severity = "low", title = "t", evidence = "d" * 800`},
		{"anchor at bound", `id = "r", severity = "low", title = "t", anchor = "d\x1b" * 500`},
		{"id at bound", `id = "a" * 64, severity = "low", title = "t"`},
		{"line without end", `id = "r", severity = "low", title = "t", path = "b.txt", line = 1`},
		{"line at bound", `id = "r", severity = "low", title = "t", path = "b.txt", line = 10000000, end_line = 10000000`},
		{"none lists", `id = "r", severity = "low", title = "t", cwe = None, refs = None`},
		{"twelve cwe", `id = "r", severity = "low", title = "t", cwe = ["CWE-%d" % i for i in range(1, 13)]`},
	}
	for _, c := range ok {
		t.Run("ok/"+c.name, func(t *testing.T) {
			out := run(t, "def check():\n    report("+c.call+")\n", tr, testLimits())
			mustFinish(t, out)
			if len(out.Findings) != 1 {
				t.Fatalf("findings: %d", len(out.Findings))
			}
			f := out.Findings[0]
			if f.Provider != "" {
				t.Fatalf("the script named a provider: %q", f.Provider)
			}
			f.Provider = ID
			if err := f.Normalize(); err != nil {
				t.Fatalf("the host accepted a finding core refuses: %v", err)
			}
			if f.Check != CheckCustom.ID || !strings.HasPrefix(f.ID, "rule.") && !strings.HasPrefix(f.ID, "gap.rule.") {
				t.Fatalf("finding %+v", f)
			}
		})
	}
	bad := []struct{ name, call, fragment string }{
		{"positional", `"r", "low", "t"`, "이름을 붙여"},
		{"no id", `severity = "low", title = "t"`, "missing argument for id"},
		{"no severity", `id = "r", title = "t"`, "missing argument for severity"},
		{"no title", `id = "r", severity = "low"`, "missing argument for title"},
		{"unknown argument", `id = "r", severity = "low", title = "t", verdict = "pass"`, "unexpected keyword argument"},
		{"provider argument", `id = "r", severity = "low", title = "t", provider = "trivy"`, "unexpected keyword argument"},
		{"check argument", `id = "r", severity = "low", title = "t", check = "secret.history"`, "unexpected keyword argument"},
		{"fingerprint argument", `id = "r", severity = "low", title = "t", fingerprint = "abc"`, "unexpected keyword argument"},
		{"upper id", `id = "R", severity = "low", title = "t"`, "id"},
		{"dotted id", `id = "a.b", severity = "low", title = "t"`, "id"},
		{"gap id", `id = "gap.x", severity = "low", title = "t"`, "id"},
		{"empty id", `id = "", severity = "low", title = "t"`, "id"},
		{"long id", `id = "a" * 65, severity = "low", title = "t"`, "id"},
		{"bad severity", `id = "r", severity = "LOW", title = "t"`, "severity"},
		{"severity none", `id = "r", severity = "none", title = "t"`, "severity"},
		{"blank title", `id = "r", severity = "low", title = "  "`, "title"},
		{"title newline", `id = "r", severity = "low", title = "a\nb"`, "title"},
		{"title escape", `id = "r", severity = "low", title = "a\x1b[2Jb"`, "title"},
		{"title bidi", `id = "r", severity = "low", title = "a\u202eb"`, "title"},
		{"title zero width", `id = "r", severity = "low", title = "a\u200bb"`, "title"},
		{"title bom", `id = "r", severity = "low", title = "\ufeffa"`, "title"},
		{"title replacement character", `id = "r", severity = "low", title = "a\ufffdb"`, "title"},
		{"title del", `id = "r", severity = "low", title = "a\x7fb"`, "title"},
		{"title c1", `id = "r", severity = "low", title = "a\u0085b"`, "title"},
		{"title invalid utf8", `id = "r", severity = "low", title = read("bin.txt")`, "title"},
		{"title over bound", `id = "r", severity = "low", title = "가" * 301`, "300"},
		{"description over bound", `id = "r", severity = "low", title = "t", description = "d" * 2001`, "2000"},
		{"description tab", `id = "r", severity = "low", title = "t", description = "a\tb"`, "description"},
		{"description cr", `id = "r", severity = "low", title = "t", description = "a\rb"`, "description"},
		{"remediation over bound", `id = "r", severity = "low", title = "t", remediation = "d" * 1201`, "1200"},
		{"evidence over bound", `id = "r", severity = "low", title = "t", evidence = "d" * 801`, "800"},
		{"evidence newline", `id = "r", severity = "low", title = "t", evidence = "a\nb"`, "evidence"},
		{"anchor over bound", `id = "r", severity = "low", title = "t", anchor = "d" * 1001`, "1000"},
		{"kind vuln", `id = "r", severity = "low", title = "t", kind = "vuln"`, "kind"},
		{"kind coverage", `id = "r", severity = "low", title = "t", kind = "coverage"`, "kind"},
		{"kind redteam", `id = "r", severity = "low", title = "t", kind = "redteam"`, "kind"},
		{"kind unknown", `id = "r", severity = "low", title = "t", kind = "x"`, "kind"},
		{"confidence", `id = "r", severity = "low", title = "t", confidence = "sure"`, "confidence"},
		{"path missing", `id = "r", severity = "low", title = "t", path = "nope.go"`, "볼 수 있는 파일이 아니에요"},
		{"path outside", `id = "r", severity = "low", title = "t", path = "../etc/passwd"`, "볼 수 있는 파일이 아니에요"},
		{"path unclean", `id = "r", severity = "low", title = "t", path = "./b.txt"`, "볼 수 있는 파일이 아니에요"},
		{"line without path", `id = "r", severity = "low", title = "t", line = 1`, "path"},
		{"negative line", `id = "r", severity = "low", title = "t", path = "b.txt", line = -1`, "line"},
		{"line over bound", `id = "r", severity = "low", title = "t", path = "b.txt", line = 10000001`, "line"},
		{"end before line", `id = "r", severity = "low", title = "t", path = "b.txt", line = 5, end_line = 4`, "end_line"},
		{"end without line", `id = "r", severity = "low", title = "t", path = "b.txt", end_line = 4`, "end_line"},
		{"line not int", `id = "r", severity = "low", title = "t", path = "b.txt", line = "3"`, "line"},
		{"cwe malformed", `id = "r", severity = "low", title = "t", cwe = ["79"]`, "cwe"},
		{"cwe zero", `id = "r", severity = "low", title = "t", cwe = ["CWE-0"]`, "cwe"},
		{"cwe not list", `id = "r", severity = "low", title = "t", cwe = "CWE-79"`, "cwe"},
		{"cwe not strings", `id = "r", severity = "low", title = "t", cwe = [79]`, "cwe"},
		{"thirteen cwe", `id = "r", severity = "low", title = "t", cwe = ["CWE-%d" % i for i in range(1, 14)]`, "12"},
		{"ref scheme", `id = "r", severity = "low", title = "t", refs = ["javascript:alert(1)"]`, "refs"},
		{"ref space", `id = "r", severity = "low", title = "t", refs = ["https://a b"]`, "refs"},
		{"ref long", `id = "r", severity = "low", title = "t", refs = ["https://a/" + "x" * 300]`, "refs"},
	}
	for _, c := range bad {
		t.Run("bad/"+c.name, func(t *testing.T) {
			out := run(t, "def check():\n    report(id = 'before', severity = 'low', title = 'kept')\n    report("+c.call+")\n", tr, testLimits())
			mustFail(t, out, FailFinding, c.fragment)
			if len(out.Findings) != 1 || out.Findings[0].ID != "rule.before" {
				t.Fatalf("findings: %+v", out.Findings)
			}
		})
	}
}

func TestReportIDs(t *testing.T) {
	out := run(t, "def check():\n    report(id = 'x', severity = 'low', title = 't')\n    report(id = 'y', kind = 'gap', severity = 'medium', title = 't')\n", nil, testLimits())
	mustFinish(t, out)
	if out.Findings[0].ID != "rule.x" || out.Findings[0].Kind != core.KindSAST || out.Findings[1].ID != "gap.rule.y" || out.Findings[1].Kind != core.KindGap {
		t.Fatalf("%+v", out.Findings)
	}
	if out.Findings[0].Location.Resource != "script:rule" || out.Findings[0].Anchor != "" {
		t.Fatalf("location %+v", out.Findings[0].Location)
	}
	out = run(t, "def check():\n    report(id = 'x', severity = 'low', title = 't', anchor = 'a  b')\n", nil, testLimits())
	if out.Findings[0].Anchor != core.AnchorOf("a b") {
		t.Fatal("anchor")
	}
}

func TestSafeText(t *testing.T) {
	out := run(t, `
def check():
    if safe_text("a\x1b[1m\u202e\n b") != "a [1m b":
        fail(repr(safe_text("a\x1b[1m\u202e\n b")))
    if safe_text("abcdef", max = 3) != "ab…":
        fail("clip")
    report(id = "r", severity = "low", title = safe_text(read("bin.txt") * 200, 300))
`, tree("bin.txt", "t\x00\xff"), testLimits())
	mustFinish(t, out)
	mustFail(t, run(t, "def check():\n    safe_text('a', max = 0)\n", nil, testLimits()), FailError, "max")
	mustFail(t, run(t, "def check():\n    safe_text('a', max = 801)\n", nil, testLimits()), FailError, "max")
}
