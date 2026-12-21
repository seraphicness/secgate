package codeql

import (
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/seraphicness/secgate/internal/checks"
	"github.com/seraphicness/secgate/internal/core"
)

// The files in testdata are reports CodeQL 2.27.7 wrote for small synthetic trees (build mode none,
// security-extended), with the paths of the machine replaced by C:/work.

func load(t *testing.T, name string) *sarifLog {
	t.Helper()
	data, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	log, err := parseSARIF(data)
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	return log
}

func findingsWith(list []core.Finding, id string) []core.Finding {
	var out []core.Finding
	for _, f := range list {
		if f.ID == id {
			out = append(out, f)
		}
	}
	return out
}

func TestRealReportJavaScript(t *testing.T) {
	js, _ := lookup("javascript")
	c, err := convert(load(t, "javascript.sarif"), js, "", "", 100, "C:/work/src")
	if err != nil {
		t.Fatal(err)
	}
	f := findingsWith(c.findings, "js/command-line-injection")
	if len(f) != 1 {
		t.Fatalf("command-line-injection: %v", c.findings)
	}
	got := f[0]
	if got.Check != checks.SASTCode.ID || got.Kind != core.KindSAST || got.Location.Path != "web/app.js" || got.Location.Line != 5 {
		t.Errorf("finding: %+v", got)
	}
	if got.Severity != core.SeverityCritical { // security-severity 9.8
		t.Errorf("severity %s", got.Severity)
	}
	if !slices.Contains(got.CWE, "CWE-78") || got.Confidence != "high" {
		t.Errorf("cwe %v confidence %q", got.CWE, got.Confidence)
	}
	if !strings.HasPrefix(got.Anchor, "line:") || !strings.Contains(got.Evidence, "web/app.js:5 → web/app.js:5") {
		t.Errorf("anchor %q evidence %q", got.Anchor, got.Evidence)
	}
	if len(findingsWith(c.findings, "js/reflected-xss")) != 1 {
		t.Errorf("reflected-xss missing")
	}
	if !c.extracted["web/app.js"] || !c.extracted["web/util.ts"] || len(c.extracted) != 2 {
		t.Errorf("extracted: %v", c.extracted)
	}
	for _, f := range c.findings {
		if f.Kind == core.KindGap {
			t.Errorf("unexpected gap %s: %s", f.ID, f.Title)
		}
	}
}

// The Java report of a tree whose dependencies could not be fetched carries extraction errors and the
// analysis-quality warning: both become gaps.
func TestRealReportJavaGaps(t *testing.T) {
	java, _ := lookup("java")
	c, err := convert(load(t, "java.sarif"), java, "", "", 100, "C:/work/src")
	if err != nil {
		t.Fatal(err)
	}
	if len(findingsWith(c.findings, "java/concatenated-command-line")) != 1 {
		t.Errorf("concatenated-command-line missing: %v", c.findings)
	}
	errs := findingsWith(c.findings, gapExtractionErrors)
	if len(errs) != 1 || errs[0].Severity != core.SeverityHigh || !strings.Contains(errs[0].Description, "Unknown errors in file: java/src/App.java") {
		t.Errorf("extraction errors: %+v", errs)
	}
	var quality bool
	for _, f := range findingsWith(c.findings, gapToolNotice) {
		if strings.Contains(f.Title, "java/diagnostic/database-quality") && f.Severity == core.SeverityMedium {
			quality = true
		}
	}
	if !quality {
		t.Errorf("database-quality warning not reported: %v", c.findings)
	}
	if !c.extracted["java/src/App.java"] || c.informational == 0 {
		t.Errorf("extracted %v informational %d", c.extracted, c.informational)
	}
}

func TestRealReportsOtherLanguages(t *testing.T) {
	for _, tc := range []struct {
		file, lang, rule, path string
	}{
		{"ruby.sarif", "ruby", "rb/command-line-injection", "rb/app.rb"},
		{"cpp.sarif", "cpp", "cpp/unbounded-write", "c/main.c"},
	} {
		l, _ := lookup(tc.lang)
		c, err := convert(load(t, tc.file), l, "", "", 100, "C:/work/src")
		if err != nil {
			t.Fatalf("%s: %v", tc.file, err)
		}
		f := findingsWith(c.findings, tc.rule)
		if len(f) != 1 || f[0].Location.Path != tc.path {
			t.Errorf("%s: %v", tc.file, f)
		}
		if !c.extracted[tc.path] {
			t.Errorf("%s: extracted %v", tc.file, c.extracted)
		}
	}
	rust, _ := lookup("rust")
	c, err := convert(load(t, "rust.sarif"), rust, "", "", 100, "C:/work/src")
	if err != nil {
		t.Fatal(err)
	}
	// Rust reports its extraction warnings without a level, which SARIF reads as "warning".
	if len(findingsWith(c.findings, gapExtractionErrors)) != 1 || !c.extracted["rs/src/main.rs"] {
		t.Errorf("rust: %v %v", c.findings, c.extracted)
	}
}

// Results in the canary folder are not findings; the canary's rule there is what proves the analysis.
func TestCanaryResultsAreTakenOut(t *testing.T) {
	js, _ := lookup("javascript")
	c, err := convert(load(t, "javascript.sarif"), js, "web", "js/command-line-injection", 100, "C:/work/src")
	if err != nil {
		t.Fatal(err)
	}
	if !c.canaryFound || len(findingsWith(c.findings, "js/command-line-injection")) != 0 {
		t.Errorf("canaryFound %v findings %v", c.canaryFound, c.findings)
	}
	c, _ = convert(load(t, "javascript.sarif"), js, "web", "js/no-such-rule", 100, "C:/work/src")
	if c.canaryFound {
		t.Error("a canary was found under a rule that did not report it")
	}
	c, _ = convert(load(t, "javascript.sarif"), js, "we", "js/command-line-injection", 100, "C:/work/src")
	if c.canaryFound {
		t.Error("a folder name that is only a prefix of the path counted as the canary folder")
	}
}

func TestMaxResults(t *testing.T) {
	js, _ := lookup("javascript")
	c, err := convert(load(t, "javascript.sarif"), js, "", "", 1, "")
	if err != nil {
		t.Fatal(err)
	}
	var sast int
	for _, f := range c.findings {
		if f.Kind == core.KindSAST {
			sast++
		}
	}
	if sast != 1 || len(findingsWith(c.findings, gapResultsCut)) != 1 {
		t.Errorf("findings: %v", c.findings)
	}
	c, _ = convert(load(t, "javascript.sarif"), js, "", "", 3, "")
	if len(findingsWith(c.findings, gapResultsCut)) != 0 {
		t.Error("cut reported although every result fitted")
	}
}

func TestSeverity(t *testing.T) {
	for _, tc := range []struct {
		ri   ruleInfo
		want core.Severity
	}{
		{ruleInfo{securitySeverity: "9.8"}, core.SeverityCritical},
		{ruleInfo{securitySeverity: "9.0"}, core.SeverityCritical},
		{ruleInfo{securitySeverity: "8.9"}, core.SeverityHigh},
		{ruleInfo{securitySeverity: "7.0"}, core.SeverityHigh},
		{ruleInfo{securitySeverity: "6.9"}, core.SeverityMedium},
		{ruleInfo{securitySeverity: "4.0"}, core.SeverityMedium},
		{ruleInfo{securitySeverity: "3.9"}, core.SeverityLow},
		{ruleInfo{securitySeverity: "0.1"}, core.SeverityLow},
		{ruleInfo{securitySeverity: "0"}, core.SeverityInfo},
		{ruleInfo{securitySeverity: " 5.0 "}, core.SeverityMedium},
		{ruleInfo{securitySeverity: "11", problemSeverity: "warning"}, core.SeverityMedium},
		{ruleInfo{securitySeverity: "-1"}, core.SeverityHigh},
		{ruleInfo{securitySeverity: "NaN", problemSeverity: "recommendation"}, core.SeverityLow},
		{ruleInfo{problemSeverity: "error"}, core.SeverityHigh},
		{ruleInfo{problemSeverity: "warning"}, core.SeverityMedium},
		{ruleInfo{problemSeverity: "recommendation"}, core.SeverityLow},
		{ruleInfo{problemSeverity: "unknown"}, core.SeverityHigh},
		{ruleInfo{}, core.SeverityHigh},
	} {
		if got := severityOf(tc.ri); got != tc.want {
			t.Errorf("%+v: %s, want %s", tc.ri, got, tc.want)
		}
	}
	for in, want := range map[string]string{"very-high": "high", "high": "high", "medium": "medium", "low": "low", "": "", "HIGH": ""} {
		if got := confidenceOf(in); got != want {
			t.Errorf("confidence %q: %q", in, got)
		}
	}
}

func TestCWEs(t *testing.T) {
	got := cwes([]string{"security", "external/cwe/cwe-078", "external/cwe/cwe-88", "External/CWE/CWE-079", "external/cwe/cwe-", "external/cwe/cwe-1x", "cwe-22"})
	if !slices.Equal(got, []string{"CWE-78", "CWE-88", "CWE-79"}) {
		t.Errorf("%v", got)
	}
}

func TestPlace(t *testing.T) {
	loc := func(uri, base string, line int) *location {
		return &location{PhysicalLocation: &physicalLocation{ArtifactLocation: &artifactLocation{URI: uri, URIBaseID: base}, Region: &region{StartLine: line, EndLine: line + 1}}}
	}
	for _, tc := range []struct {
		l    *location
		rel  string
		line int
		ok   bool
	}{
		{loc("src/a.js", srcRoot, 3), "src/a.js", 3, true},
		{loc("src/my%20file.js", srcRoot, 1), "src/my file.js", 1, true},
		{loc("src/a.js", "", 3), "", 0, false},
		{loc("file:///etc/passwd", srcRoot, 1), "", 0, false},
		{loc("/etc/passwd", srcRoot, 1), "", 0, false},
		{loc("../a.js", srcRoot, 1), "", 0, false},
		{loc("src/../../a.js", srcRoot, 1), "", 0, false},
		{loc("src/%2e%2e/%2e%2e/a.js", srcRoot, 1), "", 0, false},
		{loc(`src\a.js`, srcRoot, 1), "", 0, false},
		{loc("C:/a.js", srcRoot, 1), "", 0, false},
		{loc("a.js?x=1", srcRoot, 1), "", 0, false},
		{loc("", srcRoot, 1), "", 0, false},
		{loc("a.js", srcRoot, -4), "a.js", 0, true},
		{&location{}, "", 0, false},
		{nil, "", 0, false},
	} {
		rel, line, _, ok := place(tc.l)
		if rel != tc.rel || line != tc.line || ok != tc.ok {
			t.Errorf("%+v: %q %d %v", tc.l, rel, line, ok)
		}
	}
}

func TestShown(t *testing.T) {
	for in, want := range map[string]string{
		"plain text":               "plain text",
		"two\nlines\r\n  here":     "two lines here",
		"\x1b[31mred\x1b[0m":       "?[31mred?[0m",
		"bidi \u202eevil\u202c ok": "bidi ?evil? ok",
		"zero\u200bwidth":          "zero?width",
		"  lead and trail  ":       "lead and trail",
	} {
		if got := shown(in, 100); got != want {
			t.Errorf("shown(%q) = %q, want %q", in, got, want)
		}
	}
	long := strings.Repeat("가", 50)
	if got := shown(long, 10); got != strings.Repeat("가", 9)+"…" {
		t.Errorf("clipped: %q", got)
	}
	if got := shown(strings.Repeat("a", 10), 10); got != strings.Repeat("a", 9)+"…" {
		t.Errorf("at the bound: %q", got)
	}
	if got := shown(strings.Repeat("a", 9), 10); got != strings.Repeat("a", 9) {
		t.Errorf("under the bound: %q", got)
	}
}

func TestFlowIsBounded(t *testing.T) {
	step := func(n int) threadFlowLocation {
		return threadFlowLocation{Location: &location{PhysicalLocation: &physicalLocation{ArtifactLocation: &artifactLocation{URI: "a.js", URIBaseID: srcRoot}, Region: &region{StartLine: n}}}}
	}
	var steps []threadFlowLocation
	for i := 1; i <= 20; i++ {
		steps = append(steps, step(i))
	}
	r := &result{CodeFlows: []codeFlow{{ThreadFlows: []threadFlow{{Locations: steps}}}}}
	got := flow(r)
	if !strings.HasPrefix(got, "데이터 흐름: a.js:1 → ") || !strings.HasSuffix(got, "→ a.js:20") || !strings.Contains(got, "(14단계 생략)") || strings.Count(got, "→") != maxFlowSteps {
		t.Errorf("%q", got)
	}
	r.CodeFlows[0].ThreadFlows[0].Locations = steps[:maxFlowSteps]
	if got := flow(r); strings.Contains(got, "생략") || strings.Count(got, "→") != maxFlowSteps-1 {
		t.Errorf("%q", got)
	}
	if flow(&result{}) != "" {
		t.Error("flow without code flows")
	}
}
