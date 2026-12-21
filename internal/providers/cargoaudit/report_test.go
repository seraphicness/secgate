package cargoaudit

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/seraphicness/secgate/internal/checks"
	"github.com/seraphicness/secgate/internal/core"
	"github.com/seraphicness/secgate/internal/toolchain"
)

// The files in testdata are output of the pinned cargo-audit, captured while its behaviour was worked out.
// Advisory descriptions are shortened and paths replaced by {{LOCK}} and {{PATH}}; nothing else is changed.

func testdata(t *testing.T, name string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// privateLock stands for the path of the private copy of a lock file, as it is named on the command line.
const privateLock = "/work/lock-0/Cargo.lock"

func rawTail(output []byte) string { return strings.TrimSpace(string(output)) }

// finished is the output of a run of cargo-audit.
func finished(exit int, stdout, stderr string) *toolchain.Output {
	return &toolchain.Output{ExitCode: exit, Stdout: []byte(stdout), Stderr: []byte(strings.ReplaceAll(stderr, "{{LOCK}}", privateLock))}
}

func mustClassify(t *testing.T, out *toolchain.Output) *outcome {
	t.Helper()
	oc, err := classify(out, privateLock, rawTail)
	if err != nil {
		t.Fatalf("classify: %v", err)
	}
	return oc
}

func byID(t *testing.T, list []core.Finding, id string) core.Finding {
	t.Helper()
	var found []core.Finding
	for _, f := range list {
		if f.ID == id {
			found = append(found, f)
		}
	}
	if len(found) != 1 {
		t.Fatalf("%d findings with id %s, want one", len(found), id)
	}
	return found[0]
}

// What cargo-audit reports for the lock file of the vulnerable fixture, and what becomes of it.
func TestFixtureReport(t *testing.T) {
	oc := mustClassify(t, finished(1, testdata(t, "fixture.json"), ""))
	if oc.report == nil || oc.unloadable != "" || len(oc.self) != 0 {
		t.Fatalf("outcome: %+v", oc)
	}
	if err := oc.agree(1, false); err != nil {
		t.Fatal(err)
	}
	rep := oc.report
	if rep.advisories() != 1663 || rep.dependencies() != 3 {
		t.Errorf("counts: %d advisories, %d dependencies", rep.advisories(), rep.dependencies())
	}
	list := findings("svc/Cargo.lock", rep)
	if len(list) != 5 {
		t.Fatalf("%d findings, want 5", len(list))
	}

	f := byID(t, list, "RUSTSEC-2019-0009")
	if f.Check != checks.SCAVuln.ID || f.Kind != core.KindVuln || f.Severity != core.SeverityCritical {
		t.Errorf("RUSTSEC-2019-0009: check %s, kind %s, severity %s", f.Check, f.Kind, f.Severity)
	}
	want := core.Location{Path: "svc/Cargo.lock", Package: "smallvec", Version: "0.6.9", Fixed: ">=0.6.10"}
	if f.Location != want {
		t.Errorf("location %+v, want %+v", f.Location, want)
	}
	if f.FixAvailable == nil || !*f.FixAvailable {
		t.Error("a patched version exists, FixAvailable must say so")
	}
	if !strings.Contains(f.Evidence, "CVSS 9.8") {
		t.Errorf("evidence %q does not show the score", f.Evidence)
	}
	if !strings.Contains(strings.Join(f.Aliases, " "), "CVE-2019-15551") {
		t.Errorf("aliases %v lack the CVE", f.Aliases)
	}
	if len(f.Refs) == 0 || f.Refs[0] != "https://rustsec.org/advisories/RUSTSEC-2019-0009.html" {
		t.Errorf("refs %v do not start with the advisory's page", f.Refs)
	}
	if !strings.Contains(f.Title, "smallvec") || !strings.Contains(f.Remediation, ">=0.6.10") {
		t.Errorf("title %q, remediation %q", f.Title, f.Remediation)
	}

	// A vector that scores below "high" is taken at its word.
	if f := byID(t, list, "RUSTSEC-2020-0071"); f.Severity != core.SeverityMedium || f.Location.Package != "time" || !strings.Contains(f.Evidence, "CVSS 6.2") {
		t.Errorf("RUSTSEC-2020-0071: %s %s %q", f.Severity, f.Location.Package, f.Evidence)
	}
	// Two requirements, either of which is a fix.
	if f := byID(t, list, "RUSTSEC-2021-0003"); f.Location.Fixed != ">=0.6.14, <1.0.0 || >=1.6.1" {
		t.Errorf("RUSTSEC-2021-0003: fixed %q", f.Location.Fixed)
	}
	// An advisory that is not a vulnerability belongs to the other check.
	u := byID(t, list, "RUSTSEC-2018-0018")
	if u.Check != checks.SCAHealth.ID || u.Kind != core.KindSupplyChain || u.Severity != core.SeverityMedium {
		t.Errorf("RUSTSEC-2018-0018: check %s, kind %s, severity %s", u.Check, u.Kind, u.Severity)
	}
	if u.FixAvailable != nil {
		t.Error("FixAvailable is for vulnerabilities only")
	}
	if !strings.Contains(u.Title, "unsound") || u.Location.Fixed == "" {
		t.Errorf("RUSTSEC-2018-0018: title %q, fixed %q", u.Title, u.Location.Fixed)
	}

	// Every finding is one the engine accepts, and no two share an identity.
	seen := map[string]string{}
	for _, f := range list {
		f.Provider = ID
		if err := f.Normalize(); err != nil {
			t.Errorf("%s: %v", f.ID, err)
		}
		if other, dup := seen[f.Fingerprint]; dup {
			t.Errorf("%s and %s have the same fingerprint", other, f.ID)
		}
		seen[f.Fingerprint] = f.ID
	}
}

func TestClassify(t *testing.T) {
	fixture, warningOnly := testdata(t, "fixture.json"), testdata(t, "warning-only.json")
	selfMessage := testdata(t, "self-advisory.stderr")
	half := fixture[:len(fixture)/2]

	cases := []struct {
		name string
		out  *toolchain.Output
		// wantErr is a part of the expected error; "" means the run is understood.
		wantErr string
		// unloadable is the expected reason when cargo-audit could not load the lock file.
		unloadable string
		self       int
	}{
		{name: "vulnerabilities", out: finished(1, fixture, "")},
		{name: "nothing but a warning", out: finished(0, warningOnly, "")},
		{name: "advisories about cargo-audit itself", out: finished(1, testdata(t, "self-advisory.stdout"), selfMessage), self: 1},
		{name: "the same, with a clean lock file", out: finished(0, testdata(t, "self-advisory-clean.stdout"), selfMessage), self: 1},

		{name: "lock file is not TOML", out: finished(2, "", testdata(t, "unloadable-toml.stderr")),
			unloadable: "parse error: TOML parse error at line 1, column 6"},
		{name: "lock file of an unknown format version", out: finished(2, "", testdata(t, "unloadable-version.stderr")),
			unloadable: "parse error: parse error: invalid Cargo.lock format version: `5`"},
		{name: "lock file is not UTF-8", out: finished(2, "", testdata(t, "unloadable-utf8.stderr")), unloadable: "invalid data"},
		{name: "lock file cannot be opened", out: finished(2, "", testdata(t, "unloadable-directory.stderr")), unloadable: "permission denied"},
		{name: "lock file could not be loaded, no cause given", out: finished(2, "", "error: not found: Couldn't load "+privateLock+"\n"),
			unloadable: "이유를 알리지 않았어요"},

		{name: "no output at all", out: finished(0, "", ""), wantErr: "보고서 없이 끝났어요 (종료 코드 0)"},
		{name: "database cannot be loaded", out: finished(1, "", testdata(t, "database-broken.stderr")), wantErr: "unexpected start of advisory"},
		{name: "database is missing", out: finished(1, "", testdata(t, "database-missing.stderr")), wantErr: "보고서 없이 끝났어요 (종료 코드 1)"},
		{name: "configuration rejected", out: finished(1, "", testdata(t, "config-rejected.stderr")), wantErr: "unknown field"},
		{name: "wrong arguments", out: finished(2, "", testdata(t, "usage.stderr")), wantErr: "cargo-audit 가 실패했어요 (종료 코드 2)"},
		{name: "another file could not be loaded", out: finished(2, "", "error: not found: Couldn't load /somewhere/else/Cargo.lock\n"),
			wantErr: "cargo-audit 가 실패했어요 (종료 코드 2)"},
		{name: "could not load, yet a report", out: finished(2, fixture, testdata(t, "unloadable-toml.stderr")), wantErr: "종료 코드 2"},
		{name: "crash", out: finished(101, "", "thread 'main' panicked"), wantErr: "종료 코드 101"},
		{name: "killed", out: finished(-1, fixture, ""), wantErr: "종료 코드 -1"},
		{name: "report cut in half", out: finished(1, half, ""), wantErr: "보고서를 읽지 못했어요"},
		{name: "report cut by the output limit", out: &toolchain.Output{ExitCode: 1, Stdout: []byte(fixture), StdoutTruncated: true}, wantErr: "잘렸어요"},
		{name: "error output cut by the limit", out: &toolchain.Output{ExitCode: 1, Stdout: []byte(fixture), StderrTruncated: true}, wantErr: "잘렸어요"},
		{name: "something after the report", out: finished(1, fixture+"and one more thing\n", ""), wantErr: "보고서 뒤에"},
		{name: "a second report after the first", out: finished(1, fixture+fixture, ""), wantErr: "보고서 뒤에"},
		{name: "complaint beside the report", out: finished(1, fixture, "warning: couldn't read something\n"), wantErr: "문제를 알렸어요"},
		{name: "error beside the report", out: finished(1, fixture, "error: something went wrong\n"), wantErr: "문제를 알렸어요"},
		{name: "self-advisory block without the message", out: finished(1, testdata(t, "self-advisory.stdout"), ""), wantErr: "자기 자신에 대한 권고"},
		{name: "self-advisory message without the block", out: finished(1, fixture, selfMessage), wantErr: "자기 자신에 대한 권고"},
		{name: "not JSON", out: finished(0, "Scanning Cargo.lock for vulnerabilities (3 crate dependencies)\n", ""), wantErr: "보고서를 읽지 못했어요"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			oc, err := classify(c.out, privateLock, rawTail)
			if c.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), c.wantErr) {
					t.Fatalf("error %v, want one mentioning %q", err, c.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if c.unloadable != "" {
				if oc.report != nil || oc.unloadable != c.unloadable {
					t.Fatalf("outcome %+v, want unloadable %q", oc, c.unloadable)
				}
				return
			}
			if oc.report == nil || oc.unloadable != "" || len(oc.self) != c.self {
				t.Fatalf("outcome %+v", oc)
			}
			if err := oc.agree(c.out.ExitCode, false); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// Why the canary is needed: run with a database that holds no advisory, cargo-audit reports a lock file with two
// packages that have long-standing advisories as clean, and nothing in the report or the exit code is amiss —
// but for the number of advisories it loaded.
func TestEmptyDatabaseLooksClean(t *testing.T) {
	oc := mustClassify(t, finished(0, testdata(t, "empty-database.json"), ""))
	if oc.report == nil {
		t.Fatal("no report")
	}
	if err := oc.agree(0, false); err != nil {
		t.Errorf("the report of a run with an empty database is refused for itself: %v", err)
	}
	if got := findings("Cargo.lock", oc.report); len(got) != 0 || oc.report.dependencies() != 2 {
		t.Errorf("%d findings, %d dependencies", len(got), oc.report.dependencies())
	}
	if oc.report.advisories() != 0 {
		t.Errorf("%d advisories; the capture is of a run with none", oc.report.advisories())
	}
}

// The reason given for a lock file cargo-audit could not load carries nothing of the file's content: the
// excerpt cargo-audit prints is left out.
func TestLoadFailureLeavesOutTheExcerpt(t *testing.T) {
	oc := mustClassify(t, finished(2, "", testdata(t, "unloadable-toml.stderr")))
	if strings.Contains(oc.unloadable, "this is not a lock file") {
		t.Errorf("reason %q quotes the file", oc.unloadable)
	}
}

// TestLoadFailure: which line of cargo-audit's message is the reason, and that it stays short and plain
// whatever cargo-audit repeats of the file in it.
func TestLoadFailure(t *testing.T) {
	long := strings.Repeat("x", 5000)
	cases := []struct{ causes, want string }{
		{"Caused by:\n  -> I/O operation failed: I/O operation failed: permission denied\n  -> I/O operation failed: permission denied\n", "permission denied"},
		{"Caused by:\n  -> parse error: TOML parse error at line 6, column 10\n  |\n6 | source = \"x\"\n  -> second\n", "parse error: TOML parse error at line 6, column 10"},
		{"  -> \n  ->\n  -> the second cause\n", "the second cause"},
		{"", "이유를 알리지 않았어요"},
		{"Caused by:\n  nothing that names a cause\n", "이유를 알리지 않았어요"},
		// What cargo-audit repeats of the file is cut short, and no control character of it is kept.
		{"  -> parse error: invalid Cargo.lock format version: `" + long + "`\n", "parse error: invalid Cargo.lock format version: `" + strings.Repeat("x", maxReason-len("parse error: invalid Cargo.lock format version: `")-1) + "…"},
		{"  -> parse error: \x1b[31mred\x07\u0085\tand more\r\n", "parse error:  [31mred   and more"},
		{"  -> \x1b\x07\r\n  -> next\n", "next"},
	}
	for _, c := range cases {
		if got := loadFailure(c.causes); got != c.want {
			t.Errorf("loadFailure(%q) = %q, want %q", c.causes, got, c.want)
		}
	}
}

// A report must agree with the exit code and with the way cargo-audit was run.
func TestAgree(t *testing.T) {
	fixture, warningOnly := testdata(t, "fixture.json"), testdata(t, "warning-only.json")
	configured := testdata(t, "configured.json")
	denied := fakeReport{advisories: 2, dependencies: 1, warnings: map[string][]map[string]any{"unsound": {func() map[string]any {
		w := warnJSON("unsound", "RUSTSEC-2099-0005", "smallvec", "0.6.9")
		w["denied"] = true
		return w
	}()}}}.String()
	selfClean, selfMessage := testdata(t, "self-advisory-clean.stdout"), testdata(t, "self-advisory.stderr")

	cases := []struct {
		name       string
		out        *toolchain.Output
		configured bool
		wantErr    string
	}{
		{name: "vulnerabilities, exit 1", out: finished(1, fixture, "")},
		{name: "vulnerabilities, exit 0", out: finished(0, fixture, ""), wantErr: "성공(종료 코드 0)"},
		{name: "none, exit 0", out: finished(0, warningOnly, "")},
		{name: "none, exit 1", out: finished(1, warningOnly, ""), wantErr: "실패(종료 코드 1)"},
		{name: "none, exit 1, with a configuration", out: finished(1, warningOnly, ""), configured: true, wantErr: "실패(종료 코드 1)"},

		{name: "settings without a configuration", out: finished(1, configured, ""), wantErr: "설정이 적용됐다고"},
		{name: "settings with a configuration", out: finished(1, configured, ""), configured: true},
		{name: "warning made a failure, without a configuration", out: finished(1, denied, ""), wantErr: "경고를 실패로"},
		{name: "warning made a failure, with a configuration", out: finished(1, denied, ""), configured: true},
		{name: "warning made a failure, exit 0", out: finished(0, denied, ""), configured: true, wantErr: "성공(종료 코드 0)"},
		{name: "self-advisory and a configuration that fails on warnings", out: finished(1, selfClean, selfMessage), configured: true},
		{name: "self-advisory, exit 1, no configuration", out: finished(1, selfClean, selfMessage), wantErr: "실패(종료 코드 1)"},

		// cargo-audit names a commit only when it read the database through its Git repository — which it
		// does when it fetches, and never with --no-fetch.
		{name: "database read through Git", out: finished(1, testdata(t, "fetched-with-yanked.json"), ""), wantErr: "Git 저장소로"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			err := mustClassify(t, c.out).agree(c.out.ExitCode, c.configured)
			if c.wantErr == "" {
				if err != nil {
					t.Fatal(err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), c.wantErr) {
				t.Fatalf("error %v, want one mentioning %q", err, c.wantErr)
			}
		})
	}
}

func TestParseReportRejects(t *testing.T) {
	good := fakeReport{advisories: 2, dependencies: 1}.String()
	if _, err := parseReport([]byte(good)); err != nil {
		t.Fatalf("the base report must be accepted: %v", err)
	}
	edit := func(old, new string) string {
		t.Helper()
		if !strings.Contains(good, old) {
			t.Fatalf("base report has no %q", old)
		}
		return strings.Replace(good, old, new, 1)
	}
	vuln := `{"advisory":{"id":"RUSTSEC-2099-0001"},"versions":{"patched":[]},"package":{"name":"a","version":"1.0.0"}}`
	cases := map[string]string{
		"empty object":               `{}`,
		"null":                       `null`,
		"a list":                     `[]`,
		"no database":                edit(`"database":{"advisory-count":2,"last-commit":null,"last-updated":null},`, ``),
		"no advisory count":          edit(`"advisory-count":2,`, ``),
		"advisory count as text":     edit(`"advisory-count":2`, `"advisory-count":"2"`),
		"negative advisory count":    edit(`"advisory-count":2`, `"advisory-count":-1`),
		"no lockfile":                edit(`"lockfile":{"dependency-count":1},`, ``),
		"no settings":                edit(`"settings":`, `"other":`),
		"no vulnerabilities":         edit(`"vulnerabilities":`, `"other":`),
		"no list":                    edit(`"list":[]`, `"items":[]`),
		"list is null":               edit(`"list":[]`, `"list":null`),
		"no warnings":                edit(`"warnings":{}`, `"other":{}`),
		"warnings is null":           edit(`"warnings":{}`, `"warnings":null`),
		"count without entries":      edit(`"count":0`, `"count":3`),
		"found without entries":      edit(`"found":false`, `"found":true`),
		"entries without found":      edit(`"count":0,"found":false,"list":[]`, `"count":1,"found":false,"list":[`+vuln+`]`),
		"vulnerability without id":   edit(`"count":0,"found":false,"list":[]`, `"count":1,"found":true,"list":[`+strings.Replace(vuln, `"id":"RUSTSEC-2099-0001"`, `"id":""`, 1)+`]`),
		"vulnerability, no package":  edit(`"count":0,"found":false,"list":[]`, `"count":1,"found":true,"list":[{"advisory":{"id":"RUSTSEC-2099-0001"},"versions":{"patched":[]}}]`),
		"vulnerability, no versions": edit(`"count":0,"found":false,"list":[]`, `"count":1,"found":true,"list":[{"advisory":{"id":"RUSTSEC-2099-0001"},"package":{"name":"a","version":"1.0.0"}}]`),
		"warning of another kind":    edit(`"warnings":{}`, `"warnings":{"unsound":[{"kind":"notice","package":{"name":"a","version":"1.0.0"},"advisory":{"id":"RUSTSEC-2099-0001"}}]}`),
		"warning without advisory":   edit(`"warnings":{}`, `"warnings":{"unsound":[{"kind":"unsound","package":{"name":"a","version":"1.0.0"},"advisory":null}]}`),
		"warning without package":    edit(`"warnings":{}`, `"warnings":{"unsound":[{"kind":"unsound","advisory":{"id":"RUSTSEC-2099-0001"}}]}`),
		"text after the document":    strings.TrimSpace(good) + ` {}`,
	}
	for name, doc := range cases {
		if _, err := parseReport([]byte(doc)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// The control for the cases above: the same entry, complete, is accepted.
	if _, err := parseReport([]byte(edit(`"count":0,"found":false,"list":[]`, `"count":1,"found":true,"list":[`+vuln+`]`))); err != nil {
		t.Errorf("complete vulnerability entry: %v", err)
	}
}

// How severe a finding is, and that the reader is told how that was arrived at.
func TestSeverity(t *testing.T) {
	const (
		critical31 = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
		low30      = "CVSS:3.0/AV:L/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N"
		none31     = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N"
		// The scores of the version 4.0 vectors are published ones (see internal/core/cvss4_test.go).
		critical40 = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"
		low40      = "CVSS:4.0/AV:L/AC:L/AT:P/PR:L/UI:N/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N"
		none40     = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N/SC:N/SI:N/SA:N"
		v2         = "AV:N/AC:L/Au:N/C:C/I:C/A:C"
	)
	vulns := []struct {
		name     string
		cvss     any
		want     core.Severity
		evidence string
	}{
		{"scored critical", critical31, core.SeverityCritical, "CVSS 9.8"},
		{"scored low", low30, core.SeverityLow, "CVSS 1.8"},
		// Nobody rated it: not harmless, and never "low".
		{"no vector", nil, core.SeverityHigh, "CVSS 점수가 없어요"},
		{"empty vector", "", core.SeverityHigh, "CVSS 점수가 없어요"},
		{"scored critical, version 4.0", critical40, core.SeverityCritical, "CVSS 9.3"},
		{"scored low, version 4.0", low40, core.SeverityLow, "CVSS 2.0"},
		// A version 4.0 vector is rated by its base metrics, whatever it says about exploits and environments.
		{"version 4.0 with threat metrics", critical40 + "/E:U", core.SeverityCritical, "CVSS 9.3"},
		{"broken vector", "CVSS:3.1/AV:X", core.SeverityHigh, "점수로 바꾸지 못하는 형식"},
		{"broken vector, version 4.0", "CVSS:4.0/AV:X/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", core.SeverityHigh, "점수로 바꾸지 못하는 형식"},
		{"the metrics of version 3 under the name of 4.0", "CVSS:4.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", core.SeverityHigh, "점수로 바꾸지 못하는 형식"},
		{"version 2 vector", v2, core.SeverityHigh, "점수로 바꾸지 못하는 형식"},
		{"a score instead of a vector", "9.8", core.SeverityHigh, "점수로 바꾸지 못하는 형식"},
		{"vector that scores zero", none31, core.SeverityHigh, "점수가 0.0이라"},
		{"vector that scores zero, version 4.0", none40, core.SeverityHigh, "점수가 0.0이라"},
		// What stands in the place of a vector is repeated up to a bound.
		{"a text of any length", "CVSS:3.1/" + strings.Repeat("AV:N/", 2000), core.SeverityHigh, "점수로 바꾸지 못하는 형식"},
		{"a text of any length under the name of version 4.0", "CVSS:4.0/" + strings.Repeat("AV:N/", 2000), core.SeverityHigh, "점수로 바꾸지 못하는 형식"},
	}
	for _, c := range vulns {
		rep, err := parseReport([]byte(fakeReport{advisories: 1, dependencies: 1,
			vulnerabilities: []map[string]any{vulnJSON("RUSTSEC-2099-0001", "a", "1.0.0", c.cvss)}}.String()))
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		f := findings("Cargo.lock", rep)[0]
		if f.Severity != c.want || !strings.Contains(f.Evidence, c.evidence) {
			t.Errorf("vulnerability, %s: severity %s, evidence %q; want %s and %q", c.name, f.Severity, f.Evidence, c.want, c.evidence)
		}
		if c.want == core.SeverityHigh && !strings.Contains(f.Evidence, "'높음'") {
			t.Errorf("vulnerability, %s: the evidence %q does not say that the severity is a fallback", c.name, f.Evidence)
		}
		if n := utf8.RuneCountInString(f.Evidence); n > maxVectorShown+300 {
			t.Errorf("vulnerability, %s: the evidence has %d characters", c.name, n)
		}
		if f.FixAvailable == nil || *f.FixAvailable {
			t.Errorf("vulnerability, %s: no patched version, FixAvailable must be false", c.name)
		}
	}

	kinds := []struct {
		kind string
		cvss any
		want core.Severity
	}{
		{kindUnsound, nil, core.SeverityMedium},
		{kindNotice, nil, core.SeverityMedium},
		{kindUnmaintained, nil, core.SeverityLow},
		{"something-new", nil, core.SeverityMedium}, // a kind this code does not know: not "low"
		{kindUnsound, critical31, core.SeverityCritical},
		{kindUnmaintained, low30, core.SeverityLow},
		{kindUnmaintained, critical31, core.SeverityCritical},
		{kindUnsound, low40, core.SeverityLow},
		{kindUnmaintained, critical40, core.SeverityCritical},
		// A vector that cannot be scored leaves the severity of the kind.
		{kindUnsound, v2, core.SeverityMedium},
		{kindUnmaintained, none40, core.SeverityLow},
	}
	for _, c := range kinds {
		w := warnJSON(c.kind, "RUSTSEC-2099-0002", "a", "1.0.0")
		w["advisory"].(map[string]any)["cvss"] = c.cvss
		rep, err := parseReport([]byte(fakeReport{advisories: 1, dependencies: 1, warnings: map[string][]map[string]any{c.kind: {w}}}.String()))
		if err != nil {
			t.Fatalf("%s: %v", c.kind, err)
		}
		f := findings("Cargo.lock", rep)[0]
		if f.Severity != c.want || f.Check != checks.SCAHealth.ID || f.Kind != core.KindSupplyChain || f.Evidence == "" {
			t.Errorf("%s with vector %v: severity %s (want %s), check %s, kind %s, evidence %q", c.kind, c.cvss, f.Severity, c.want, f.Check, f.Kind, f.Evidence)
		}
	}
}

// A package that is in the lock file in several versions gives one finding per advisory, naming them all.
func TestFindingsJoinVersions(t *testing.T) {
	rep, err := parseReport([]byte(fakeReport{advisories: 3, dependencies: 5,
		vulnerabilities: []map[string]any{
			vulnJSON("RUSTSEC-2099-0001", "a", "1.0.0", nil, ">= 1.2.0"),
			vulnJSON("RUSTSEC-2099-0001", "a", "1.1.0", nil, ">= 1.2.0"),
			vulnJSON("RUSTSEC-2099-0001", "a", "1.0.0", nil, ">= 1.2.0"), // the same entry twice in the lock file
			vulnJSON("RUSTSEC-2099-0001", "b", "1.0.0", nil, ">= 1.2.0"), // an advisory can name… a second package
			vulnJSON("RUSTSEC-2099-0003", "a", "1.0.0", nil),
		},
		warnings: map[string][]map[string]any{"unsound": {
			warnJSON("unsound", "RUSTSEC-2099-0002", "a", "1.0.0"),
			warnJSON("unsound", "RUSTSEC-2099-0002", "a", "1.1.0"),
		}},
	}.String()))
	if err != nil {
		t.Fatal(err)
	}
	list := findings("Cargo.lock", rep)
	var got []string
	for _, f := range list {
		got = append(got, f.ID+" "+f.Location.Package+" "+f.Location.Version)
	}
	want := []string{
		"RUSTSEC-2099-0001 a 1.0.0, 1.1.0",
		"RUSTSEC-2099-0001 b 1.0.0",
		"RUSTSEC-2099-0003 a 1.0.0",
		"RUSTSEC-2099-0002 a 1.0.0, 1.1.0",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("findings:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	if !strings.Contains(list[0].Evidence, "2가지 버전") || strings.Contains(list[1].Evidence, "가지 버전") {
		t.Errorf("evidence: %q / %q", list[0].Evidence, list[1].Evidence)
	}
}

// A report made with the look-up of withdrawn versions switched on (captured before this provider existed):
// the entry has no advisory, and still becomes a finding rather than being dropped.
func TestWithdrawnVersion(t *testing.T) {
	rep, err := parseReport([]byte(strings.TrimSpace(testdata(t, "fetched-with-yanked.json"))))
	if err != nil {
		t.Fatal(err)
	}
	f := byID(t, findings("Cargo.lock", rep), yankedID)
	if f.Check != checks.SCAHealth.ID || f.Kind != core.KindSupplyChain || f.Severity != core.SeverityMedium {
		t.Errorf("check %s, kind %s, severity %s", f.Check, f.Kind, f.Severity)
	}
	if f.Location.Package != "smallvec" || f.Location.Version != "0.6.9" || len(f.Refs) != 0 {
		t.Errorf("location %+v, refs %v", f.Location, f.Refs)
	}
	f.Provider = ID
	if err := f.Normalize(); err != nil {
		t.Fatal(err)
	}
}

func TestSettingsFiltered(t *testing.T) {
	rep, err := parseReport([]byte(strings.TrimSpace(testdata(t, "configured.json"))))
	if err != nil {
		t.Fatal(err)
	}
	got := strings.Join(rep.Settings.filtered(), "; ")
	for _, want := range []string{"ignore = RUSTSEC-2019-0009", "severity_threshold = critical", "target.arch = x86_64", "target.os = windows"} {
		if !strings.Contains(got, want) {
			t.Errorf("filtered() = %q lacks %q", got, want)
		}
	}
	if strings.Contains(got, "informational_warnings") {
		t.Errorf("filtered() = %q: all three kinds are shown in this report", got)
	}
	if !rep.denied() {
		t.Error("the captured report marks its warning as one to fail on")
	}

	plain, err := parseReport([]byte(strings.TrimSpace(testdata(t, "fixture.json"))))
	if err != nil {
		t.Fatal(err)
	}
	if left := plain.Settings.filtered(); len(left) != 0 || plain.denied() {
		t.Errorf("a run without configuration filters nothing, got %v", left)
	}

	hidden := reportSettings{InformationalWarnings: []string{"unsound"}}
	if got := strings.Join(hidden.filtered(), "; "); !strings.Contains(got, "unmaintained, notice") {
		t.Errorf("filtered() = %q does not name the hidden kinds", got)
	}
}
