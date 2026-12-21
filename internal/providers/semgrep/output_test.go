package semgrep

import (
	"os"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/seraphicness/secgate/internal/core"
	"github.com/seraphicness/secgate/internal/providers/ptest"
	"github.com/seraphicness/secgate/internal/toolchain"
)

// A report the pinned version wrote, cut down to one of each part (experiment out1.json, by hand).
const goodReport = `{"version":"1.190.0","results":[{"check_id":"r","path":"/src/a.py","start":{"line":1,"col":1,"offset":0},"end":{"line":1,"col":8,"offset":7},"extra":{"message":"m","metadata":{"cwe":["CWE-95: x"],"owasp":["A03:2021 - Injection"]},"severity":"ERROR","fingerprint":"requires login","lines":"requires login","validation_state":"NO_VALIDATOR","engine_kind":"OSS"}}],"errors":[{"code":3,"level":"warn","type":["PartialParsing",[{"path":"/src/b.py","start":{"line":1,"col":1,"offset":0},"end":{"line":1,"col":7,"offset":6}}]],"message":"Syntax error","path":"/src/b.py","spans":[{"file":"/src/b.py","start":{"line":1,"col":1,"offset":0},"end":{"line":1,"col":7,"offset":6}}]},{"code":2,"level":"warn","type":"Timeout","rule_id":"r","message":"Timeout when running r","path":"/src/c.py"}],"paths":{"scanned":["/src/a.py"],"skipped":[{"path":"/src/c.py","reason":"analysis_failed_parser_or_internal_error"}]},"time":{"rules":[]},"engine_requested":"OSS","skipped_rules":[],"profiling_results":[]}`

func TestParseOutput(t *testing.T) {
	if _, err := parseOutput([]byte(goodReport)); err != nil {
		t.Fatalf("good report refused: %v", err)
	}
	for _, name := range []string{"examples", "hostile", "hostile-honor"} {
		data, err := os.ReadFile(storedRun(name))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := parseOutput(data); err != nil {
			t.Errorf("stored run %s refused: %v", name, err)
		}
	}
	bad := map[string]string{
		"duplicate key":        strings.Replace(goodReport, `"version":"1.190.0"`, `"version":"1.190.0","version":"1.190.0"`, 1),
		"duplicate inner key":  strings.Replace(goodReport, `"line":1,"col":1,"offset":0},"end"`, `"line":1,"line":2,"col":1,"offset":0},"end"`, 1),
		"trailing data":        goodReport + `{}`,
		"trailing garbage":     goodReport + `x`,
		"two values":           goodReport + "\n" + goodReport,
		"empty":                ``,
		"not json":             `nope`,
		"invalid utf-8":        strings.Replace(goodReport, `"m"`, "\"\xff\"", 1),
		"unknown field":        strings.Replace(goodReport, `"version"`, `"surprise":1,"version"`, 1),
		"unknown extra field":  strings.Replace(goodReport, `"message":"m"`, `"message":"m","surprise":1`, 1),
		"missing results":      strings.Replace(goodReport, `"results":[`, `"resultz":[`, 1),
		"missing scanned":      strings.Replace(goodReport, `"scanned":`, `"scannedx":`, 1),
		"null results":         strings.Replace(strings.Replace(goodReport, `"results":[{`, `"results":null,"x":[{`, 1), `"x":`, `"explanations":`, 1),
		"unknown severity":     strings.Replace(goodReport, `"severity":"ERROR"`, `"severity":"FATAL"`, 1),
		"unknown level":        strings.Replace(goodReport, `"level":"warn","type":"Timeout"`, `"level":"loud","type":"Timeout"`, 1),
		"unknown error type":   strings.Replace(goodReport, `"type":"Timeout"`, `"type":"Gremlins"`, 1),
		"unknown constructor":  strings.Replace(goodReport, `["PartialParsing",`, `["Gremlins",`, 1),
		"bad error type shape": strings.Replace(goodReport, `"type":"Timeout"`, `"type":7`, 1),
		"unknown skip reason":  strings.Replace(goodReport, `"reason":"analysis_failed_parser_or_internal_error"`, `"reason":"felt_like_it"`, 1),
		"pro engine":           strings.Replace(goodReport, `"engine_requested":"OSS"`, `"engine_requested":"PRO"`, 1),
		"pro finding":          strings.Replace(goodReport, `"engine_kind":"OSS"`, `"engine_kind":"PRO"`, 1),
		"sca finding":          strings.Replace(goodReport, `"engine_kind":"OSS"`, `"engine_kind":"OSS","sca_info":{}`, 1),
		"explanations":         strings.Replace(goodReport, `"engine_requested"`, `"explanations":[],"engine_requested"`, 1),
		"line zero":            strings.Replace(goodReport, `"start":{"line":1,"col":1,"offset":0},"end":{"line":1,"col":8`, `"start":{"line":0,"col":1,"offset":0},"end":{"line":1,"col":8`, 1),
		"end before start":     strings.Replace(goodReport, `"end":{"line":1,"col":8,"offset":7}`, `"end":{"line":1,"col":8,"offset":-1}`, 1),
		"missing message":      strings.Replace(goodReport, `"message":"m",`, ``, 1),
		"missing metadata":     strings.Replace(goodReport, `"metadata":{"cwe":["CWE-95: x"],"owasp":["A03:2021 - Injection"]},`, ``, 1),
		"metadata not object":  strings.Replace(goodReport, `"metadata":{"cwe":["CWE-95: x"],"owasp":["A03:2021 - Injection"]}`, `"metadata":[]`, 1),
		"cwe not text":         strings.Replace(goodReport, `"cwe":["CWE-95: x"]`, `"cwe":[95]`, 1),
		"bad confidence":       strings.Replace(goodReport, `"owasp":`, `"confidence":"SURE","owasp":`, 1),
		"span without file":    strings.Replace(goodReport, `"spans":[{"file":"/src/b.py",`, `"spans":[{`, 1),
		"skipped rule shape":   strings.Replace(goodReport, `"skipped_rules":[]`, `"skipped_rules":[{"rule_id":"r"}]`, 1),
		"deep":                 strings.Replace(goodReport, `"metadata":{`, `"metadata":{"deep":`+strings.Repeat("[", 70)+strings.Repeat("]", 70)+`,`, 1),
	}
	for name, text := range bad {
		if text == goodReport && name != "trailing data" {
			t.Errorf("%s: the test did not change the report", name)
			continue
		}
		if _, err := parseOutput([]byte(text)); err == nil {
			t.Errorf("%s: report accepted", name)
		}
	}
}

// TestRunsThatMustNotCount: anything that leaves doubt about what Semgrep examined is an error.
func TestRunsThatMustNotCount(t *testing.T) {
	canaryPlain := mountPoint + "/c" + fixedToken + "/plain.py"
	ok := minimal(evalMatch("a.py", 1, 0, 7), "", `"`+copied("a.py")+`"`, "")
	cases := map[string]struct {
		report string
		out    *toolchain.Output
		want   string
	}{
		"exit code":               {out: &toolchain.Output{Stdout: []byte(ok), ExitCode: 2, Stderr: []byte("boom\x1b[31m")}, want: "종료 코드 2"},
		"truncated":               {out: &toolchain.Output{Stdout: []byte(ok), StdoutTruncated: true}, want: "잘렸어요"},
		"version":                 {report: strings.Replace(ok, `"1.190.0"`, `"1.191.0"`, 1), want: "버전"},
		"no canary result":        {report: strings.Replace(ok, `"path":"`+canaryPlain+`"`, `"path":"`+mountPoint+"/c"+fixedToken+`/nosem.py"`, 1), want: "plain.py"},
		"canary not scanned":      {report: strings.Replace(ok, `"scanned":["`+canaryPlain+`",`, `"scanned":[`, 1), want: "plain.py"},
		"canary rule in tree":     {report: minimal(strings.Replace(evalMatch("a.py", 1, 0, 7), evalRule, canaryRuleID, 1), "", `"`+copied("a.py")+`"`, ""), want: "확인용 규칙"},
		"unknown path scanned":    {report: minimal("", "", `"/src/elsewhere.py"`, ""), want: "넘기지 않은 경로"},
		"path not staged":         {report: minimal("", "", `"`+copied("ghost.py")+`"`, ""), want: "넘기지 않은 경로"},
		"result not scanned":      {report: minimal(evalMatch("a.py", 1, 0, 7), "", "", ""), want: "검사했다고 하지 않은"},
		"unknown rule":            {report: minimal(strings.Replace(evalMatch("a.py", 1, 0, 7), evalRule, "other.rule", 1), "", `"`+copied("a.py")+`"`, ""), want: "실행하지 않은 규칙"},
		"offset outside":          {report: minimal(evalMatch("a.py", 1, 0, 70), "", `"`+copied("a.py")+`"`, ""), want: "밖이에요"},
		"rule error":              {report: minimal("", `[{"code":7,"level":"error","type":"Rule parse error","message":"bad rule"}]`, "", ""), want: "Rule parse error"},
		"missing plugin":          {report: minimal("", `[{"code":2,"level":"warn","type":"Missing plugin","message":"csharp needs pro"}]`, "", ""), want: "Missing plugin"},
		"incompatible rule":       {report: minimal("", `[{"code":2,"level":"warn","type":["IncompatibleRule",{}],"message":"needs newer"}]`, "", ""), want: "IncompatibleRule"},
		"warning on error level":  {report: minimal("", `[{"code":2,"level":"error","type":"SemgrepWarning","message":"w"}]`, "", ""), want: "SemgrepWarning"},
		"file error without file": {report: minimal("", `[{"code":2,"level":"warn","type":"Timeout","message":"t"}]`, "", ""), want: "어느 파일인지"},
		"error on canary":         {report: minimal("", `[{"code":2,"level":"warn","type":"Timeout","path":"`+canaryPlain+`","message":"t"}]`, "", ""), want: "오류를 냈어요"},
		"canary skipped":          {report: minimal("", "", "", `[{"path":"`+canaryPlain+`","reason":"too_big"}]`), want: "건너뛰었어요"},
		"skipped unknown path":    {report: minimal("", "", "", `[{"path":"/etc/passwd","reason":"too_big"}]`), want: "넘기지 않은 경로"},
		"bad report":              {report: `{"version":"1.190.0"}`, want: "형식"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			withToken(t)
			out := tc.out
			if out == nil {
				out = &toolchain.Output{Stdout: []byte(tc.report)}
			}
			standIn(t, func(toolchain.Container) (*toolchain.Output, error) { return out, nil })
			root := t.TempDir()
			ptest.WriteFile(t, root, "a.py", "eval(x)\n")
			res := ptest.Run(t, New(), root, "")
			ptest.MustFail(t, res, tc.want)
			if strings.ContainsRune(res.Reason, 0x1b) {
				t.Errorf("reason carries an escape character: %q", res.Reason)
			}
		})
	}
	// The control: the base report counts.
	withToken(t)
	answerWith(t, ok)
	root := t.TempDir()
	ptest.WriteFile(t, root, "a.py", "eval(x)\n")
	res := ptest.Run(t, New(), root, "")
	ptest.MustBeOK(t, res)
	ptest.MustFind(t, res, evalRule, "a.py:1")
}

// TestGaps: what Semgrep says it did not examine becomes a gap — never nothing.
func TestGaps(t *testing.T) {
	withToken(t)
	scanned := `"` + copied("a.py") + `","` + copied("b.py") + `","` + copied("c.py") + `"`
	errs := `[` +
		// Shapes as recorded from the pinned version (experiments out1.json and out2.json).
		`{"code":3,"level":"warn","type":["PartialParsing",[{"path":"` + copied("b.py") + `","start":{"line":4,"col":1,"offset":0},"end":{"line":4,"col":7,"offset":6}}]],"message":"Syntax error at line 4","path":"` + copied("b.py") + `","spans":[{"file":"` + copied("b.py") + `","start":{"line":4,"col":1,"offset":0},"end":{"line":4,"col":7,"offset":6}}]},` +
		`{"code":2,"level":"warn","type":"Timeout","rule_id":"secgate.python.eval-exec","message":"Timeout when running secgate.python.eval-exec on c.py","path":"` + copied("c.py") + `"},` +
		`{"code":2,"level":"warn","type":"Out of memory","rule_id":"secgate.python.pickle-load","message":"oom","path":"` + copied("c.py") + `"},` +
		`{"code":2,"level":"warn","type":"SemgrepWarning","message":"something odd"}` +
		`]`
	skipped := `[{"path":"` + copied("c.py") + `","reason":"analysis_failed_parser_or_internal_error"},{"path":"` + copied("d.py") + `","reason":"binary","details":"looks\u001b[2J binary"}]`
	report := strings.Replace(minimal("", errs, scanned, skipped), `"skipped_rules":[]`, `"skipped_rules":[{"rule_id":"secgate.go.exec-shell","details":"needs a newer engine","position":{"line":1,"col":1,"offset":0}}]`, 1)
	answerWith(t, report)
	root := t.TempDir()
	for _, f := range []string{"a.py", "b.py", "c.py", "d.py"} {
		ptest.WriteFile(t, root, f, "x = 1\n")
	}
	res := ptest.Run(t, New(), root, "")
	ptest.MustBeOK(t, res)
	b := ptest.MustFind(t, res, gapPartial, "b.py:4")
	c := ptest.MustFind(t, res, gapPartial, "c.py")
	if !strings.Contains(b.Description, "PartialParsing") || !strings.Contains(c.Description, "Out of memory") || !strings.Contains(c.Description, "Timeout") || !strings.Contains(c.Description, "secgate.python.pickle-load") {
		t.Errorf("descriptions: %q / %q", b.Description, c.Description)
	}
	mustNotFind(t, res, gapSkipped, "c.py") // reported once, as partial
	d := ptest.MustFind(t, res, gapSkipped, "d.py")
	if strings.ContainsRune(d.Description, 0x1b) || !strings.Contains(d.Description, "binary") {
		t.Errorf("skipped description %q", d.Description)
	}
	ptest.MustFind(t, res, gapWarning, "semgrep")
	ptest.MustFind(t, res, gapRuleSkipped, "rule secgate.go.exec-shell")
	for _, f := range res.Findings {
		if f.Kind != core.KindGap || f.Severity != core.SeverityHigh {
			t.Errorf("%s: kind %s severity %s", f.ID, f.Kind, f.Severity)
		}
	}
	if len(res.Findings) != 5 {
		t.Errorf("got %d findings, want 5:\n  %s", len(res.Findings), strings.Join(ptest.Listing(res), "\n  "))
	}
}

// TestFindingShape: severities, metadata and anchors.
func TestFindingShape(t *testing.T) {
	for word, want := range map[string]core.Severity{
		"CRITICAL": core.SeverityCritical, "ERROR": core.SeverityHigh, "HIGH": core.SeverityHigh,
		"WARNING": core.SeverityMedium, "MEDIUM": core.SeverityMedium, "INFO": core.SeverityLow, "LOW": core.SeverityLow,
		"INVENTORY": core.SeverityInfo, "EXPERIMENT": core.SeverityInfo,
	} {
		if severities[word] != want {
			t.Errorf("%s → %s, want %s", word, severities[word], want)
		}
	}
	for word := range matchSeverities {
		if _, ok := severities[word]; !ok {
			t.Errorf("severity %s is accepted but not mapped", word)
		}
	}
	run := func(content string, line, start, end int, meta string) *core.Result {
		t.Helper()
		withToken(t)
		m := evalMatch("a.py", line, start, end)
		if meta != "" {
			m = strings.Replace(m, `{"cwe":["CWE-95: Eval Injection"],"owasp":["A03:2021 - Injection"],"confidence":"MEDIUM"}`, meta, 1)
		}
		answerWith(t, minimal(m, "", `"`+copied("a.py")+`"`, ""))
		root := t.TempDir()
		ptest.WriteFile(t, root, "a.py", content)
		res := ptest.Run(t, New(), root, "")
		ptest.MustBeOK(t, res)
		return res
	}
	a := ptest.MustFind(t, run("eval(x)\n", 1, 0, 7, ""), evalRule, "a.py:1")
	moved := ptest.MustFind(t, run("\n\n# moved\neval(x)\n", 4, 10, 17, ""), evalRule, "a.py:4")
	other := ptest.MustFind(t, run("eval(y)\n", 1, 0, 7, ""), evalRule, "a.py:1")
	if a.Fingerprint != moved.Fingerprint {
		t.Errorf("a finding that only moved down changed its fingerprint")
	}
	if a.Fingerprint == other.Fingerprint {
		t.Errorf("different code has the same fingerprint")
	}
	f := ptest.MustFind(t, run("eval(x)\n", 1, 0, 7, `{"cwe":"CWE-78: x","references":["https://example.invalid/a","javascript:alert(1)","https://example.invalid/b c"],"confidence":"HIGH","owasp":"A1"}`), evalRule, "a.py:1")
	if strings.Join(f.CWE, ",") != "CWE-78" || f.Confidence != "high" || strings.Join(f.Refs, ",") != "https://example.invalid/a" || !strings.Contains(f.Description, "OWASP: A1") {
		t.Errorf("metadata: cwe %v confidence %q refs %v desc %q", f.CWE, f.Confidence, f.Refs, f.Description)
	}
	g := ptest.MustFind(t, run("eval(x)\n", 1, 0, 7, `{}`), evalRule, "a.py:1")
	if len(g.CWE) != 0 || g.Confidence != "" {
		t.Errorf("empty metadata gave cwe %v confidence %q", g.CWE, g.Confidence)
	}
}

// TestTwinFindings: the same rule on the same text twice in a file gives two findings with different
// fingerprints.
func TestTwinFindings(t *testing.T) {
	withToken(t)
	answerWith(t, minimal(evalMatch("a.py", 1, 0, 7)+","+evalMatch("a.py", 2, 8, 15), "", `"`+copied("a.py")+`"`, ""))
	root := t.TempDir()
	ptest.WriteFile(t, root, "a.py", "eval(x)\neval(x)\n")
	res := ptest.Run(t, New(), root, "")
	ptest.MustBeOK(t, res)
	if n := len(ptest.Find(res, evalRule, "a.py")); n != 2 {
		t.Fatalf("got %d findings, want 2", n)
	}
}

// TestManyFindings: more findings than one result keeps are summed up in a gap.
func TestManyFindings(t *testing.T) {
	withToken(t)
	var b strings.Builder
	var content strings.Builder
	for i := range maxFindings + 3 {
		if i > 0 {
			b.WriteString(",")
		}
		b.WriteString(evalMatch("a.py", i+1, i*8, i*8+7))
		content.WriteString("eval(x)\n")
	}
	answerWith(t, minimal(b.String(), "", `"`+copied("a.py")+`"`, ""))
	root := t.TempDir()
	ptest.WriteFile(t, root, "a.py", content.String())
	res := ptest.Run(t, New(), root, "")
	ptest.MustBeOK(t, res)
	if n := len(ptest.Find(res, evalRule, "")); n != maxFindings {
		t.Errorf("kept %d findings, want %d", n, maxFindings)
	}
	cut := ptest.MustFind(t, res, gapCut, "semgrep")
	if !strings.Contains(cut.Title, "3개") {
		t.Errorf("cut gap %q", cut.Title)
	}
}

func TestCheckJSON(t *testing.T) {
	for _, ok := range []string{`{}`, `[]`, `{"a":{"a":1},"b":[{"a":1},{"a":2}]}`, `{"a":[]}`, `{"a":{}}`, `[{},{}]`, `"x"`, `1`} {
		if err := checkJSON([]byte(ok)); err != nil {
			t.Errorf("%s refused: %v", ok, err)
		}
	}
	for _, bad := range []string{``, `{"a":1,"a":2}`, `{"a":{"b":1,"b":1}}`, `[{"a":1,"a":1}]`, `{} {}`, `{"a":1}]`, `{`, strings.Repeat("[", maxJSONDepth+1) + strings.Repeat("]", maxJSONDepth+1)} {
		if err := checkJSON([]byte(bad)); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	at := strings.Repeat("[", maxJSONDepth) + strings.Repeat("]", maxJSONDepth)
	if err := checkJSON([]byte(at)); err != nil {
		t.Errorf("nesting at the bound refused: %v", err)
	}
}

func FuzzParseOutput(f *testing.F) {
	f.Add([]byte(goodReport))
	for _, name := range []string{"examples", "hostile"} {
		if data, err := os.ReadFile(storedRun(name)); err == nil {
			f.Add(data)
		}
	}
	f.Add([]byte(`{"a":1,"a":2}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		out, err := parseOutput(data)
		if err != nil {
			return
		}
		// Whatever is accepted is UTF-8 and has the parts the reader relies on.
		if !utf8.Valid(data) || out.Results == nil || out.Errors == nil || out.Paths == nil {
			t.Fatalf("accepted a report without its parts")
		}
		for _, m := range out.Results {
			if _, err := readMetadata(m.Extra.Metadata); err != nil {
				t.Fatalf("accepted metadata the reader refuses: %v", err)
			}
			if _, ok := severities[*m.Extra.Severity]; !ok {
				t.Fatalf("accepted unmapped severity %q", *m.Extra.Severity)
			}
		}
	})
}

func FuzzClean(f *testing.F) {
	for _, s := range []string{"", "a", "a\nb", "\x1b[31mred", "\u202eevil", "한글 텍스트", "\xff\xfe", "  lead  trail  ", "a\u2028b\u200bc"} {
		f.Add(s, 10)
	}
	f.Fuzz(func(t *testing.T, s string, max int) {
		if max < 0 || max > 1000 {
			return
		}
		got := clean(s, max)
		if n := utf8.RuneCountInString(got); n > max {
			t.Fatalf("clean(%q, %d) has %d runes", s, max, n)
		}
		if utf8.RuneCountInString(got) > utf8.RuneCountInString(s)+1 {
			t.Fatalf("clean lengthened %q to %q", s, got)
		}
		if !utf8.ValidString(got) || strings.ContainsAny(got, "\n\r\t") {
			t.Fatalf("clean(%q) = %q", s, got)
		}
		for _, r := range got {
			if unsafeRune(r) {
				t.Fatalf("clean(%q) kept %U", s, r)
			}
		}
	})
}
