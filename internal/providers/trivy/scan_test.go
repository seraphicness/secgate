package trivy

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/seraphicness/secgate/internal/checks"
	"github.com/seraphicness/secgate/internal/config"
	"github.com/seraphicness/secgate/internal/core"
	"github.com/seraphicness/secgate/internal/engine"
	"github.com/seraphicness/secgate/internal/providers/ptest"
	"github.com/seraphicness/secgate/internal/redact"
	"github.com/seraphicness/secgate/internal/trivyx"
)

// newScan makes the state of a run over root without running anything.
func newScan(t *testing.T, root, cfg string) *scan {
	t.Helper()
	if cfg == "" {
		cfg = "version: 1\n"
	}
	parsed, err := config.Parse([]byte(cfg))
	if err != nil {
		t.Fatal(err)
	}
	env := &engine.Env{Root: root, Config: parsed, Tools: ptest.Tools(t), Redactor: redact.New(), WorkDir: t.TempDir()}
	// After the folders above were made, so before they are removed.
	t.Cleanup(env.Close)
	res := core.NewResult(ID, core.StageSource)
	res.Stats = map[string]any{}
	s := &scan{
		env: env, res: res, honor: env.HonorSuppressions(),
		gapSeen: make(map[string]bool), gapCount: make(map[string]int), warned: make(map[string]int),
		spoken: make(map[string]bool),
		inv:    &inventory{markers: make(map[string]int), kept: make(map[string]bool)},
	}
	s.lines.env = env
	return s
}

// digest reads what a run left behind and judges it, the way trivy does for a run that stayed inside the tree.
func digest(s *scan, r trivyRun, log []byte, report string) (*trivyOutput, error) {
	out, lines, err := s.read(r, log, report)
	if err != nil {
		return nil, err
	}
	if err := s.judge(r, lines, out.report); err != nil {
		return nil, err
	}
	return out, nil
}

// logText builds lines the way Trivy logs them.
func logText(lines ...string) []byte {
	var b strings.Builder
	for _, line := range lines {
		b.WriteString("2026-01-02T03:04:05+09:00\t" + line + "\n")
	}
	return []byte(b.String())
}

// judgeLog has the scan judge lines of Trivy's log, with a report that lists nothing.
func judgeLog(t *testing.T, s *scan, r trivyRun, lines ...string) error {
	t.Helper()
	return s.judge(r, parsedLog(t, lines...), &trivyx.Report{})
}

func parsedLog(t *testing.T, lines ...string) []trivyx.LogLine {
	t.Helper()
	out, other := trivyx.ParseLog(logText(lines...))
	if len(other) > 0 || len(out) != len(lines) {
		t.Fatalf("the test's own log lines are not in Trivy's format: %q", other)
	}
	return out
}

// findingsOf returns the findings recorded so far as "check id path".
func findingsOf(s *scan) []string {
	var out []string
	for _, f := range s.res.Findings {
		out = append(out, strings.TrimSpace(f.Check+" "+f.ID+" "+f.Location.Path))
	}
	return out
}

func mustEqual(t *testing.T, got, want []string) {
	t.Helper()
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("got:\n  %s\nwant:\n  %s", strings.Join(got, "\n  "), strings.Join(want, "\n  "))
	}
}

func TestLogRulesAreSound(t *testing.T) {
	seen := make(map[string]bool)
	for i, rule := range logRules {
		if rule.level != trivyx.LevelWarn && rule.level != trivyx.LevelError {
			t.Errorf("rule %d (%q): level %q", i, rule.text, rule.level)
		}
		if seen[rule.level+rule.text] {
			t.Errorf("rule %q is listed twice", rule.text)
		}
		seen[rule.level+rule.text] = true
		sample := rule.text
		if rule.prefix {
			sample += " and what follows"
		}
		// An earlier rule with a shorter beginning must not take the line away from this one.
		if got, ok := ruleFor(trivyx.LogLine{Level: rule.level, Text: sample}); !ok || got.text != rule.text {
			t.Errorf("rule %q is never reached: %q is matched by %q", rule.text, sample, got.text)
		}
		switch rule.verdict {
		case logFileGap:
			if rule.gap == "" {
				t.Errorf("rule %q names no gap", rule.text)
			}
		case logTreeGap, logOSGap:
			if rule.gap == "" || rule.what == "" {
				t.Errorf("rule %q needs a gap and a description", rule.text)
			}
		case logFine, logNoted, logModuleGap, logFailed:
			if rule.gap != "" || rule.what != "" {
				t.Errorf("rule %q has a gap it never reports", rule.text)
			}
		default:
			t.Errorf("rule %q: unknown verdict", rule.text)
		}
	}
	// A message has its meaning at one level only.
	if _, ok := ruleFor(trivyx.LogLine{Level: trivyx.LevelWarn, Text: "Falling back to embedded checks"}); ok {
		t.Error("a rule for an error also matches a warning")
	}
}

func TestJudgeWhatIsExpected(t *testing.T) {
	s := newScan(t, t.TempDir(), "")
	err := judgeLog(t, s, trivyRun{scanner: scannerMisconfig},
		`INFO	[misconfig] Misconfiguration scanning is enabled`,
		`ERROR	[misconfig] Falling back to embedded checks	err="failed to check cache: cache does not exist"`,
		`ERROR	[dockerfile scanner] Failed to parse file	file_path="d07/Dockerfile.dockerignore" err="parse dockerfile instruction: parse instruction \"node_modules\": unknown instruction: node_modules"`,
		`ERROR	[dockerfile scanner] Failed to parse file	file_path="d15/Dockerfile" err="dockerfile parse error: file with no instructions"`,
		"WARN	[pip] Unable to find python `site-packages` directory. License detection is skipped.	err=\"site-packages directory not found\"",
		`WARN	Using severities from other vendors for some vulnerabilities. Read https://trivy.dev/docs/v0.77/guide/scanner/vulnerability#severity-selection for details.`,
	)
	if err != nil {
		t.Fatal(err)
	}
	s.closeBooks()
	if len(s.res.Findings) != 0 || len(s.res.Notes) != 0 {
		t.Fatalf("an ordinary run left findings %v or notes %v", findingsOf(s), s.res.Notes)
	}
}

func TestJudgeGaps(t *testing.T) {
	root := t.TempDir()
	ptest.WriteFile(t, root, "infra/main.tf", "# one\n# two\nmodule \"remote\" {\n  source = \"example.test/mod\"\n}\n")
	s := newScan(t, root, "version: 1\nexclude: [\"legacy/**\"]\n")
	address := "https://user:hunter2-not-a-real-password@registry.test/mod.git"
	err := judgeLog(t, s, trivyRun{scanner: scannerMisconfig},
		`ERROR	[dockerfile scanner] Failed to parse file	file_path="d12/Dockerfile" err="parse dockerfile instruction: unknown instruction: frm"`,
		`ERROR	[terraform parser] Error parsing file	module="root" file_path="broken/main.tf" cause="  location = \n" err="broken/main.tf:3,14-4,1: Invalid expression"`,
		`ERROR	[terraform scanner] Failed to read dir	file_path="." err="boom"`,
		`ERROR	[terraform evaluator] Failed to load module. Maybe try 'terraform init'?	module="root" loc="infra/main.tf:3-5" err="failed to download: `+address+`"`,
		`ERROR	[terraform evaluator] Failed to load module. Maybe try 'terraform init'?	module="root" loc="../outside/main.tf:1-3" err="x"`,
		`ERROR	[terraform evaluator] Failed to load submodule	name="inner" err="x"`,
		// Not the project's: a folder tools fill. But a module Terraform downloaded is examined for the project.
		`ERROR	[dockerfile scanner] Failed to parse file	file_path="node_modules/pkg/Dockerfile" err="unknown instruction: x"`,
		`ERROR	[terraform parser] Error parsing file	file_path="infra/.terraform/modules/net/main.tf" err="x"`,
		// Taken out of the examination by the configuration.
		`ERROR	[terraform parser] Error parsing file	file_path="legacy/main.tf" err="x"`,
		`WARN	[helm scanner] Skipping chart	file_path="charts/app" err="parse chart: boom"`,
		`WARN	[helm scanner] Skipping chart	file_path="." err="parse chart: boom"`,
		`WARN	[helm scanner] Skipping chart	file_path="pkg/app-1.0.0.tgz" err="parse chart: boom"`,
		`WARN	A warning nobody has seen before	thing="x"`,
	)
	if err != nil {
		t.Fatal(err)
	}
	mustEqual(t, findingsOf(s), []string{
		"container.build gap.iac-unparsed d12/Dockerfile",
		"iac.misconfig gap.iac-unparsed broken/main.tf",
		"iac.misconfig gap.iac-unparsed",
		"iac.misconfig gap.terraform-module infra/main.tf",
		"iac.misconfig gap.terraform-module",
		"iac.misconfig gap.terraform-module",
		"iac.misconfig gap.iac-unparsed infra/.terraform/modules/net/main.tf",
		"iac.misconfig gap.helm-unrendered charts/app/Chart.yaml",
		"iac.misconfig gap.helm-unrendered Chart.yaml",
		"iac.misconfig gap.helm-unrendered pkg/app-1.0.0.tgz",
		"iac.misconfig gap.scanner-warning",
	})
	if s.dropped != 2 {
		t.Errorf("dropped %d results, want 2 (the tool folder and the excluded folder)", s.dropped)
	}
	module := s.res.Findings[3]
	if module.Location.Line != 3 || module.Location.EndLine != 5 || module.Anchor != core.AnchorOf(`module "remote" {`) {
		t.Errorf("the module gap is at %d-%d with anchor %q", module.Location.Line, module.Location.EndLine, module.Anchor)
	}
	// Each finding is well-formed and has an identity of its own.
	prints := make(map[string]string)
	for i := range s.res.Findings {
		f := &s.res.Findings[i]
		f.Provider = ID
		if f.Kind != core.KindGap || f.Severity != core.SeverityHigh {
			t.Errorf("%s: kind %s, severity %s", f.ID, f.Kind, f.Severity)
		}
		if err := f.Normalize(); err != nil {
			t.Errorf("%s: %v", f.ID, err)
		}
		if other, dup := prints[f.Fingerprint]; dup {
			t.Errorf("%q and %q share a fingerprint", f.Title, other)
		}
		prints[f.Fingerprint] = f.Title
	}
	// What Trivy gives as the reason is never copied: it can hold an address with a password.
	all, _ := json.Marshal(s.res.Findings)
	for _, leaked := range []string{"hunter2", "registry.test", "outside", "unknown instruction", "boom"} {
		if bytes.Contains(all, []byte(leaked)) {
			t.Errorf("the findings repeat %q from Trivy's log", leaked)
		}
	}
}

func TestJudgeSubRootAndSecretScope(t *testing.T) {
	s := newScan(t, t.TempDir(), "version: 1\nexclude: [\"legacy/**\"]\n")
	err := judgeLog(t, s, trivyRun{scanner: scannerSecret, sub: "dev/proc"},
		`ERROR	[secret] Failed to read content during streaming	file_path="big.env" err="read error"`,
	)
	if err == nil {
		// The secret scan is not narrowed by the exclude list; what is not the project's stays out.
		err = judgeLog(t, s, trivyRun{scanner: scannerSecret},
			`ERROR	[secret] Failed to read content during streaming	file_path="legacy/old.env" err="read error"`,
			`ERROR	[secret] Failed to read content during streaming	file_path="node_modules/x/y.env" err="read error"`,
		)
	}
	if err != nil {
		t.Fatal(err)
	}
	mustEqual(t, findingsOf(s), []string{
		"secret.files gap.secret-unread dev/proc/big.env",
		"secret.files gap.secret-unread legacy/old.env",
	})
}

func TestJudgeFailures(t *testing.T) {
	cases := []struct {
		name  string
		run   trivyRun
		line  string
		wants string
	}{
		{"an error nobody has seen before", trivyRun{scanner: scannerVuln}, `ERROR	Something new went wrong	err="x"`, "Something new went wrong"},
		{"checks that were left out", trivyRun{scanner: scannerMisconfig},
			`WARN	[rego] Module will be skipped as current version of Trivy is older than minimum trivy version required - please update Trivy to use this module	file_path="x.rego"`, "Module will be skipped"},
		{"a gap in what secgate planted", trivyRun{scanner: scannerMisconfig, planted: true},
			`ERROR	[dockerfile scanner] Failed to parse file	file_path="docker/Dockerfile" err="unknown instruction"`, "Failed to parse file"},
		{"an unknown warning about what secgate planted", trivyRun{scanner: scannerVuln, planted: true}, `WARN	New warning`, "New warning"},
	}
	for _, c := range cases {
		s := newScan(t, t.TempDir(), "")
		err := judgeLog(t, s, c.run, c.line)
		if err == nil || !strings.Contains(err.Error(), c.wants) {
			t.Errorf("%s: error %v, want one naming %q", c.name, err, c.wants)
		}
		if len(s.res.Findings) != 0 {
			t.Errorf("%s: left findings %v", c.name, findingsOf(s))
		}
	}
}

func TestJudgeNotesAndRepeats(t *testing.T) {
	s := newScan(t, t.TempDir(), "")
	var lines []string
	for i := 0; i < 3; i++ {
		lines = append(lines,
			`WARN	[cloudformation parser] Missing parameter values	file_path="a.yaml" parameters="Env"`,
			`WARN	Version matching error	err="malformed version: 1.x"`,
			`WARN	Version matching error	err="cannot compare a/b"`,
		)
	}
	if err := judgeLog(t, s, trivyRun{scanner: scannerVuln}, lines...); err != nil {
		t.Fatal(err)
	}
	s.closeBooks()
	// One finding for each reason that can be shown, and one for all that cannot.
	mustEqual(t, findingsOf(s), []string{"sca.vuln gap.version-unmatched", "sca.vuln gap.version-unmatched"})
	titles := s.res.Findings[0].Title + "|" + s.res.Findings[1].Title
	if !strings.Contains(titles, "malformed version: 1.x") || strings.Contains(titles, "a/b") {
		t.Errorf("titles: %s", titles)
	}
	if len(s.res.Notes) != 1 || !strings.Contains(s.res.Notes[0], "Missing parameter values") || !strings.Contains(s.res.Notes[0], "3번") {
		t.Errorf("notes: %q", s.res.Notes)
	}
}

func TestGapsAreBounded(t *testing.T) {
	s := newScan(t, t.TempDir(), "")
	for i := 0; i < maxListed+50; i++ {
		s.addGap(iacUnparsedGap(checks.IaCMisconfig.ID, fmt.Sprintf("d%03d/main.tf", i)))
		// The same gap again changes nothing.
		s.addGap(iacUnparsedGap(checks.IaCMisconfig.ID, fmt.Sprintf("d%03d/main.tf", i)))
	}
	s.addGap(unreadableGap("x"))
	s.closeBooks()
	if got := len(s.res.Findings); got != maxListed+2 {
		t.Fatalf("%d findings, want %d listed, one for the rest and one of another kind", got, maxListed+2)
	}
	last := s.res.Findings[len(s.res.Findings)-1]
	if last.ID != gapIaCUnparsed || !strings.Contains(last.Title, "50개 더") {
		t.Errorf("the finding for the rest: %s %q", last.ID, last.Title)
	}
	gaps, _ := s.res.Stats["gaps"].(map[string]int)
	if gaps[gapIaCUnparsed] != maxListed+50 || gaps[gapUnreadable] != 1 {
		t.Errorf("stats: %v", s.res.Stats["gaps"])
	}
}

func TestDigest(t *testing.T) {
	dir := t.TempDir()
	good := filepath.Join(dir, "good.json")
	if err := os.WriteFile(good, []byte(`{"SchemaVersion": 2}`), 0o600); err != nil {
		t.Fatal(err)
	}
	broken := filepath.Join(dir, "broken.json")
	if err := os.WriteFile(broken, []byte(`{"SchemaVersion": 2, "Results": [`), 0o600); err != nil {
		t.Fatal(err)
	}
	rules := filepath.Join(dir, "rules.yaml")
	on := `INFO	[secret] Secret scanning is enabled`
	loading := func(file string) string {
		return `INFO	[secret] Loading the config file for secret scanning...	config_path=` + fmt.Sprintf("%q", file)
	}
	cases := []struct {
		name   string
		run    trivyRun
		log    []byte
		report string
		wants  string // "" for success
	}{
		{"a secret scan with its rules", trivyRun{scanner: scannerSecret, secretConfig: rules}, logText(on, loading(rules)), good, ""},
		{"the scanner never started", trivyRun{scanner: scannerVuln}, logText(on), good, "시작했다는 기록"},
		{"no log at all", trivyRun{scanner: scannerVuln}, nil, good, "시작했다는 기록"},
		{"the rules were not loaded", trivyRun{scanner: scannerSecret, secretConfig: rules}, logText(on), good, "규칙 파일"},
		{"other rules were loaded", trivyRun{scanner: scannerSecret, secretConfig: rules}, logText(on, loading(filepath.Join(dir, "other.yaml"))), good, "규칙 파일"},
		{"a fatal error", trivyRun{scanner: scannerSecret}, logText(on, `FATAL	Fatal error	run error: boom`), good, "치명적"},
		{"output that is no log", trivyRun{scanner: scannerSecret}, append(logText(on), "panic: runtime error\n"...), good, "로그 형식이 아닌"},
		{"no report", trivyRun{scanner: scannerSecret}, logText(on), filepath.Join(dir, "missing.json"), "보고서"},
		{"a report cut short", trivyRun{scanner: scannerSecret}, logText(on), broken, "보고서"},
		{"an error nobody knows", trivyRun{scanner: scannerSecret}, logText(on, `ERROR	Unheard of`), good, "Unheard of"},
	}
	for _, c := range cases {
		s := newScan(t, dir, "")
		out, err := digest(s, c.run, c.log, c.report)
		switch {
		case c.wants == "" && err != nil:
			t.Errorf("%s: %v", c.name, err)
		case c.wants != "" && (err == nil || !strings.Contains(err.Error(), c.wants)):
			t.Errorf("%s: error %v, want one saying %q", c.name, err, c.wants)
		case c.wants == "" && out.report == nil:
			t.Errorf("%s: no report", c.name)
		}
	}

	s := newScan(t, dir, "")
	out, err := digest(s, trivyRun{scanner: scannerMisconfig}, logText(
		`INFO	[misconfig] Misconfiguration scanning is enabled`,
		`INFO	[terraform executor] Ignore finding	rule="google-storage-no-public-access" range="infra/main.tf:5-9"`,
		`INFO	[cloudformation scanner] Ignore finding	rule="aws-s3-enable-versioning" range="stack/template.yaml:4-7"`,
	), good)
	if err != nil {
		t.Fatal(err)
	}
	if len(out.ignored) != 2 || out.ignored[0].where != "infra/main.tf:5-9" || out.ignored[1].rule != "aws-s3-enable-versioning" {
		t.Errorf("ignored results: %+v", out.ignored)
	}
}

func TestTreePath(t *testing.T) {
	cases := []struct {
		sub, reported, want string
		ok                  bool
	}{
		{"", "a/b.tf", "a/b.tf", true},
		{"", `a\b.tf`, "a/b.tf", true},
		{"", "./a//b.tf", "a/b.tf", true},
		{"", "a/../b.tf", "b.tf", true},
		{"dev", "x/Dockerfile", "dev/x/Dockerfile", true},
		{"dev/proc", "x", "dev/proc/x", true},
		{"", "", "", false},
		{"", ".", "", false},
		{"", "..", "", false},
		{"", "../outside/main.tf", "", false},
		// Out of the scanned folder and still in the tree.
		{"dev", "../modules/x/main.tf", "modules/x/main.tf", true},
		{"dev/proc", "../../a/../b", "b", true},
		{"dev", ".", "dev", true},
		// The tree itself is not a file or folder in it.
		{"dev", "..", "", false},
		{"dev", "../..", "", false},
		{"dev", "../../outside/main.tf", "", false},
		{"dev", "x/../../../y", "", false},
		{"", "a/../../x", "", false},
		{"", "/etc/passwd", "", false},
		{"", `\\server\share\x`, "", false},
	}
	for _, c := range cases {
		got, ok := treePath(c.sub, c.reported)
		if got != c.want || ok != c.ok {
			t.Errorf("treePath(%q, %q) = %q, %v; want %q, %v", c.sub, c.reported, got, ok, c.want, c.ok)
		}
	}
	if _, ok := treePath("", filepath.Join(t.TempDir(), "x")); ok {
		t.Error("an absolute path of this machine was taken for a path of the tree")
	}

	// What lies outside the tree, the tree itself counting as inside.
	for _, c := range []struct {
		sub, reported string
		leaves        bool
	}{
		{"", ".", false},
		{"", "infra", false},
		{"", "infra/../mods", false},
		{"dev", "..", false},
		{"dev", "../mods/inside", false},
		{"dev/proc", "../..", false},
		{"", "..", true},
		{"", "../outside/mod", true},
		{"", "infra/../../outside", true},
		{"dev", "../..", true},
		{"dev", "../../outside", true},
		{"", "", true},
		{"", "/etc/terraform", true},
		{"", `\\server\share\mod`, true},
		{"", `..\outside`, true},
	} {
		if got := leavesTree(c.sub, c.reported); got != c.leaves {
			t.Errorf("leavesTree(%q, %q) = %v", c.sub, c.reported, got)
		}
	}
	if !leavesTree("", t.TempDir()) {
		t.Error("an absolute path of this machine was taken for a folder of the tree")
	}
}

func TestSmallParsers(t *testing.T) {
	for _, c := range []struct {
		loc, file  string
		start, end int
	}{
		{"infra/main.tf:13-16", "infra/main.tf", 13, 16},
		{"infra/main.tf:7", "infra/main.tf", 7, 7},
		{"a:b/main.tf:1-2", "a:b/main.tf", 1, 2},
		{"infra/main.tf", "infra/main.tf", 0, 0},
		{"infra/main.tf:x-y", "infra/main.tf:x-y", 0, 0},
		{"infra/main.tf:9-3", "infra/main.tf", 9, 9},
		{"", "", 0, 0},
	} {
		file, start, end := splitRange(c.loc)
		if file != c.file || start != c.start || end != c.end {
			t.Errorf("splitRange(%q) = %q, %d, %d", c.loc, file, start, end)
		}
	}
	for _, c := range []struct {
		target, archive, inner string
		ok                     bool
	}{
		{"charts/app-1.0.0.tgz:templates/deploy.yaml", "charts/app-1.0.0.tgz", "templates/deploy.yaml", true},
		{"a.tar.gz:b:c.yaml", "a.tar.gz", "b:c.yaml", true},
		{"infra/main.tf", "", "", false},
		{"weird:name/main.tf", "", "", false},
		{"app.tgz", "", "", false},
	} {
		archive, inner, ok := splitArchiveTarget(c.target)
		if archive != c.archive || inner != c.inner || ok != c.ok {
			t.Errorf("splitArchiveTarget(%q) = %q, %q, %v", c.target, archive, inner, ok)
		}
	}
	for text, want := range map[string]string{
		"malformed version: 1.x": "malformed version: 1.x", "  spaced  ": "spaced",
		"": "", "has/slash": "", `has\backslash`: "", strings.Repeat("x", 121): "",
	} {
		if got := safeDetail(text); got != want {
			t.Errorf("safeDetail(%q) = %q", text, got)
		}
	}
	for chart, want := range map[string]string{"charts/app": "charts/app/Chart.yaml", "": "Chart.yaml", "pkg/a.tgz": "pkg/a.tgz", "pkg/a.tar.gz": "pkg/a.tar.gz"} {
		if got := chartFile(chart); got != want {
			t.Errorf("chartFile(%q) = %q", chart, got)
		}
	}
}

func TestLineReader(t *testing.T) {
	root := t.TempDir()
	ptest.WriteFile(t, root, "a.txt", "one\ntwo\nthree")
	ptest.WriteFile(t, root, "b.txt", "other\n")
	s := newScan(t, root, "")
	for _, c := range []struct {
		file   string
		number int
		want   string
		ok     bool
	}{
		{"a.txt", 2, "two", true}, {"a.txt", 3, "three", true}, {"b.txt", 1, "other", true}, {"a.txt", 1, "one", true},
		{"a.txt", 0, "", false}, {"a.txt", 4, "", false}, {"missing.txt", 1, "", false}, {"../outside.txt", 1, "", false},
	} {
		got, ok := s.lines.text(c.file, c.number)
		if got != c.want || ok != c.ok {
			t.Errorf("line %d of %s = %q, %v", c.number, c.file, got, ok)
		}
	}
}

func TestOutsideTree(t *testing.T) {
	root := t.TempDir()
	for _, d := range []string{filepath.Join(root, "sub", "work"), root + "-sibling", filepath.Join(root, "..", "elsewhere")} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { os.RemoveAll(d) })
	}
	// A folder that does not exist cannot be placed: refused.
	if err := outsideTree(root, filepath.Join(t.TempDir(), "missing")); err == nil {
		t.Error("a missing work folder was accepted")
	}
	if runtime.GOOS == "windows" {
		// A junction outside the tree that leads into it (filepath.EvalSymlinks leaves it unresolved).
		link := filepath.Join(t.TempDir(), "j")
		if out, err := exec.Command("cmd", "/c", "mklink", "/J", link, filepath.Join(root, "sub", "work")).CombinedOutput(); err != nil {
			t.Fatalf("mklink /J: %v\n%s", err, out)
		}
		if err := outsideTree(root, link); err == nil {
			t.Error("a work folder reached through a junction into the tree was accepted")
		}
	}
	for work, inside := range map[string]bool{
		root:                                   true,
		filepath.Join(root, "sub", "work"):     true,
		t.TempDir():                            false,
		filepath.Dir(root):                     false,
		root + "-sibling":                      false,
		filepath.Join(root, "..", "elsewhere"): false,
	} {
		if err := outsideTree(root, work); (err != nil) != inside {
			t.Errorf("work folder %s: %v", work, err)
		}
	}
}
