package cargoaudit

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/seraphicness/secgate/internal/checks"
	"github.com/seraphicness/secgate/internal/core"
	"github.com/seraphicness/secgate/internal/providers/ptest"
)

// Integration tests: the provider with the real, pinned cargo-audit, run through the engine. They need
// SECGATE_INTEGRATION=1.
//
// The two fixture tests use the live RustSec database and so the network. All others give the provider a
// database made up by the test, through a network that is the test's own (see realWorld): they need no
// connection and say exactly what must be found.

// The vulnerable fixture: every advisory that is known for its two packages must be reported.
func TestVulnerableFixture(t *testing.T) {
	ptest.Integration(t)
	res := ptest.Run(t, New(), ptest.Vulnerable(t), "")
	ptest.MustBeOK(t, res)

	const lock = "svc/Cargo.lock"
	for id, want := range map[string]struct {
		pkg, version string
		severity     core.Severity
	}{
		"RUSTSEC-2019-0009": {"smallvec", "0.6.9", core.SeverityCritical}, // CVSS 9.8
		"RUSTSEC-2019-0012": {"smallvec", "0.6.9", core.SeverityCritical}, // CVSS 9.8
		"RUSTSEC-2021-0003": {"smallvec", "0.6.9", core.SeverityCritical}, // CVSS 9.8
		"RUSTSEC-2020-0071": {"time", "0.1.43", core.SeverityMedium},      // CVSS 6.2
	} {
		f := ptest.MustFind(t, res, id, lock)
		if f.Check != checks.SCAVuln.ID || f.Kind != core.KindVuln || f.Severity != want.severity {
			t.Errorf("%s: check %s, kind %s, severity %s (want %s)", id, f.Check, f.Kind, f.Severity, want.severity)
		}
		if f.Location.Path != lock || f.Location.Package != want.pkg || f.Location.Version != want.version || f.Location.Fixed == "" {
			t.Errorf("%s: location %+v", id, f.Location)
		}
		if f.FixAvailable == nil || !*f.FixAvailable || len(f.Refs) == 0 || f.Title == "" || f.Remediation == "" {
			t.Errorf("%s: %+v", id, f)
		}
	}
	if f := ptest.MustFind(t, res, "RUSTSEC-2019-0009", lock); !slices.Contains(f.Aliases, "CVE-2019-15551") {
		t.Errorf("aliases: %v", f.Aliases)
	}
	// An advisory that is not a vulnerability.
	u := ptest.MustFind(t, res, "RUSTSEC-2018-0018", lock)
	if u.Check != checks.SCAHealth.ID || u.Kind != core.KindSupplyChain || u.Location.Package != "smallvec" {
		t.Errorf("RUSTSEC-2018-0018: %+v", u)
	}
	if ptest.CheckStatus(res, checks.SCAVuln.ID) != core.CheckFail || ptest.CheckStatus(res, checks.SCAHealth.ID) != core.CheckFail {
		t.Errorf("checks: %+v", res.Checks)
	}
	// Nothing of the fixture is left unexamined, and nothing but its lock file is reported on.
	for _, f := range res.Findings {
		if f.Kind == core.KindGap || f.Location.Path != lock {
			t.Errorf("unexpected finding: %s @ %s", f.ID, f.Location.String())
		}
	}

	if res.Tool == nil || res.Tool.Name != toolName || res.Tool.Version == "" || !strings.HasPrefix(res.Tool.Digest, "sha256:") {
		t.Errorf("tool: %+v", res.Tool)
	}
	db := dbStats(t, res)
	if n, _ := db["advisories"].(int); n < 1000 {
		t.Errorf("the database holds %v advisories; the real one has well over a thousand", db["advisories"])
	}
	for _, key := range []string{"digest", "commit", "committedAt", "refreshedAt"} {
		if s, _ := db[key].(string); s == "" {
			t.Errorf("the result does not record the database's %s: %v", key, db)
		}
	}
	if res.Stats["lockFiles"] != 1 || res.Stats["packages"] != 3 {
		t.Errorf("stats: %v", res.Stats)
	}
}

// The harmless fixture has no Rust in it.
func TestCleanFixture(t *testing.T) {
	ptest.Integration(t)
	res := ptest.Run(t, New(), ptest.Clean(t), "")
	if !notApplicable(res) || len(res.Findings) != 0 {
		t.Fatalf("status %s/%s (%s), findings %v; want not applicable", res.Status, res.Skip, res.Reason, ptest.Listing(res))
	}
}

const (
	cvss31Critical = `cvss = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"`
	cvss31Low      = `cvss = "CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N"`
	cvss40Low      = `cvss = "CVSS:4.0/AV:L/AC:H/AT:P/PR:H/UI:A/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N"`
)

// What the real cargo-audit reports becomes findings as the package documentation says.
func TestRealToolFindings(t *testing.T) {
	w := realWorld(t)
	w.serve(with(map[string]string{
		"crates/left/RUSTSEC-2099-0001.md": advisoryText("RUSTSEC-2099-0001", "left", ">= 1.2.0", cvss31Critical,
			`aliases = ["CVE-2099-0001", "GHSA-aaaa-bbbb-cccc"]`, `url = "https://example.invalid/advisory"`, `references = ["https://example.invalid/more"]`),
		"crates/left/RUSTSEC-2099-0002.md":  advisoryText("RUSTSEC-2099-0002", "left", ""),
		"crates/right/RUSTSEC-2099-0003.md": advisoryText("RUSTSEC-2099-0003", "right", ">= 3.0.0", cvss40Low),
		"crates/right/RUSTSEC-2099-0004.md": advisoryText("RUSTSEC-2099-0004", "right", ">= 3.0.0", `informational = "unsound"`),
		"crates/up/RUSTSEC-2099-0005.md":    advisoryText("RUSTSEC-2099-0005", "up", "", `informational = "unmaintained"`),
		"crates/down/RUSTSEC-2099-0006.md":  advisoryText("RUSTSEC-2099-0006", "down", "", `informational = "notice"`),
		"crates/gone/RUSTSEC-2099-0007.md":  advisoryText("RUSTSEC-2099-0007", "gone", "", `withdrawn = "2021-01-01"`),
		"crates/fixed/RUSTSEC-2099-0008.md": advisoryText("RUSTSEC-2099-0008", "fixed", ">= 2.0.0"),
		"crates/minor/RUSTSEC-2099-0009.md": advisoryText("RUSTSEC-2099-0009", "minor", "", cvss31Low),
	}))
	root := tree(t, map[string]string{
		"Cargo.lock": lockOf("app 0.1.0 -", "left 1.0.0", "left 1.1.0", "right 1.0.0", "up 1.0.0", "down 1.0.0", "gone 1.0.0", "fixed 2.0.0", "minor 1.0.0", "harmless 1.0.0"),
		"Cargo.toml": "[package]\nname = \"app\"\nversion = \"0.1.0\"\n",
	})
	res := w.run(root, "")
	ptest.MustBeOK(t, res)

	type expect struct {
		check    string
		kind     core.Kind
		severity core.Severity
		pkg      string
		version  string
		fixed    string
	}
	want := map[string]expect{
		"RUSTSEC-2099-0001": {checks.SCAVuln.ID, core.KindVuln, core.SeverityCritical, "left", "1.0.0, 1.1.0", ">=1.2.0"},
		"RUSTSEC-2099-0002": {checks.SCAVuln.ID, core.KindVuln, core.SeverityHigh, "left", "1.0.0, 1.1.0", ""}, // nobody rated it
		"RUSTSEC-2099-0003": {checks.SCAVuln.ID, core.KindVuln, core.SeverityLow, "right", "1.0.0", ">=3.0.0"}, // CVSS 4.0, base score 1.0
		"RUSTSEC-2099-0009": {checks.SCAVuln.ID, core.KindVuln, core.SeverityLow, "minor", "1.0.0", ""},
		"RUSTSEC-2099-0004": {checks.SCAHealth.ID, core.KindSupplyChain, core.SeverityMedium, "right", "1.0.0", ">=3.0.0"},
		"RUSTSEC-2099-0005": {checks.SCAHealth.ID, core.KindSupplyChain, core.SeverityLow, "up", "1.0.0", ""},
		"RUSTSEC-2099-0006": {checks.SCAHealth.ID, core.KindSupplyChain, core.SeverityMedium, "down", "1.0.0", ""},
	}
	if len(res.Findings) != len(want) {
		t.Errorf("%d findings, want %d:\n  %s", len(res.Findings), len(want), strings.Join(ptest.Listing(res), "\n  "))
	}
	for id, e := range want {
		f := ptest.MustFind(t, res, id, "Cargo.lock")
		got := expect{f.Check, f.Kind, f.Severity, f.Location.Package, f.Location.Version, f.Location.Fixed}
		if got != e {
			t.Errorf("%s: %+v, want %+v", id, got, e)
		}
		if f.Location.Path != "Cargo.lock" || f.Title == "" || f.Description == "" || f.Remediation == "" || f.Evidence == "" {
			t.Errorf("%s: %+v", id, f)
		}
		if isVuln := e.kind == core.KindVuln; (f.FixAvailable != nil) != isVuln || (isVuln && *f.FixAvailable != (e.fixed != "")) {
			t.Errorf("%s: FixAvailable %v with fixed %q", id, f.FixAvailable, e.fixed)
		}
	}
	first := ptest.MustFind(t, res, "RUSTSEC-2099-0001", "Cargo.lock")
	if !slices.Equal(first.Aliases, []string{"CVE-2099-0001", "GHSA-aaaa-bbbb-cccc"}) {
		t.Errorf("aliases: %v", first.Aliases)
	}
	if !slices.Equal(first.Refs, []string{"https://rustsec.org/advisories/RUSTSEC-2099-0001.html", "https://example.invalid/advisory", "https://example.invalid/more"}) {
		t.Errorf("refs: %v", first.Refs)
	}
	if !strings.Contains(first.Evidence, "CVSS 9.8") || !strings.Contains(first.Evidence, "2가지 버전") || !strings.Contains(first.Description, "Description of RUSTSEC-2099-0001.") {
		t.Errorf("evidence %q, description %q", first.Evidence, first.Description)
	}
	// A vector of CVSS 4.0 comes through cargo-audit as it stands in the advisory, and is scored.
	if f := ptest.MustFind(t, res, "RUSTSEC-2099-0003", "Cargo.lock"); !strings.Contains(f.Evidence, "CVSS 1.0 (CVSS:4.0/AV:L/AC:H/AT:P/PR:H/UI:A/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N)") {
		t.Errorf("evidence of the advisory with a CVSS 4.0 vector: %q", f.Evidence)
	}
	if res.Tool == nil || res.Tool.Version != w.version {
		t.Errorf("tool: %+v", res.Tool)
	}
	if db := dbStats(t, res); db["advisories"] != 11 || db["commit"] != testCommit {
		t.Errorf("database: %v", db)
	}
	if res.Stats["packages"] != 10 || len(res.Notes) != 0 {
		t.Errorf("stats %v, notes %q", res.Stats, res.Notes)
	}
}

// The tree's own configuration for cargo-audit: without effect by default, in force with
// policy.suppressions: honor — and even then unable to change where the advisories come from.
func TestRealToolTreeConfiguration(t *testing.T) {
	w := realWorld(t)
	w.serve(with(map[string]string{
		"crates/left/RUSTSEC-2099-0001.md":  advisoryText("RUSTSEC-2099-0001", "left", ""),
		"crates/right/RUSTSEC-2099-0004.md": advisoryText("RUSTSEC-2099-0004", "right", "", `informational = "unsound"`),
	}))
	elsewhere := t.TempDir() // an empty database, should cargo-audit let itself be sent there
	if err := os.Mkdir(filepath.Join(elsewhere, "crates"), 0o755); err != nil {
		t.Fatal(err)
	}
	config := "[advisories]\nignore = [\"RUSTSEC-2099-0001\"]\ninformational_warnings = [\"unmaintained\"]\n\n" +
		"[database]\npath = '" + elsewhere + "'\nurl = \"https://example.invalid/advisory-db.git\"\nfetch = true\nstale = true\n\n" +
		"[yanked]\nenabled = true\nupdate_index = true\n\n[output]\nformat = \"terminal\"\nquiet = true\n"
	root := tree(t, map[string]string{
		"Cargo.lock":               lockOf("app 0.1.0 -", "left 1.0.0", "right 1.0.0"),
		".cargo/audit.toml":        config,
		".cargo/config.toml":       "[net]\noffline = false\n\n[env]\nCARGO_HOME = \".\"\n",
		"audit.toml":               config,
		"sub/Cargo.lock":           lockOf("sub 0.1.0 -", "left 1.0.0"),
		"broken/Cargo.lock":        lockOf("broken 0.1.0 -", "left 1.0.0"),
		"broken/.cargo/audit.toml": "[advisories]\nnonsense = 1\n",
		"strict/Cargo.lock":        lockOf("strict 0.1.0 -", "right 1.0.0"),
		"strict/.cargo/audit.toml": "[output]\ndeny = [\"warnings\"]\nquiet = false\n",
	})

	// By default: as if none of these files were there.
	res := w.run(root, "")
	ptest.MustBeOK(t, res)
	for _, where := range []string{"left@1.0.0 — Cargo.lock", "sub/Cargo.lock", "broken/Cargo.lock"} {
		ptest.MustFind(t, res, "RUSTSEC-2099-0001", where)
	}
	for _, where := range []string{"right@1.0.0 — Cargo.lock", "strict/Cargo.lock"} {
		ptest.MustFind(t, res, "RUSTSEC-2099-0004", where)
	}
	if len(res.Findings) != 5 || len(res.Notes) != 0 {
		t.Errorf("findings %v, notes %q", ptest.Listing(res), res.Notes)
	}

	// Honoured: the file beside a lock file filters what is reported for that lock file.
	res = w.run(root, honorConfig)
	ptest.MustBeOK(t, res)
	// The file at the top hides both advisories of the lock file at the top. It does not reach the lock file
	// in sub/ (cargo-audit reads no configuration from a directory above), the broken one is left out, and
	// the one in strict/ makes cargo-audit fail on a warning — which is reported as before.
	ptest.MustFind(t, res, "RUSTSEC-2099-0001", "sub/Cargo.lock")
	ptest.MustFind(t, res, "RUSTSEC-2099-0001", "broken/Cargo.lock")
	ptest.MustFind(t, res, "RUSTSEC-2099-0004", "strict/Cargo.lock")
	if len(res.Findings) != 3 {
		t.Errorf("findings with the configuration honoured: %v", ptest.Listing(res))
	}
	n := notes(res)
	if len(res.Notes) != 2 {
		t.Fatalf("notes: %q", res.Notes)
	}
	for _, want := range []string{
		".cargo/audit.toml 를 인정했어요", "ignore = RUSTSEC-2099-0001", "informational_warnings 에서 뺀 종류 = unsound, notice",
		"broken/.cargo/audit.toml 를 인정하려 했지만", "설정 없이 검사했어요", "unknown field `nonsense`",
	} {
		if !strings.Contains(n, want) {
			t.Errorf("notes lack %q:\n%s", want, n)
		}
	}
	// The database was the one secgate prepared, for every lock file: the configured path, address and
	// fetching had no effect, or the run would have failed on the number of advisories.
	if db := dbStats(t, res); db["advisories"] != 4 {
		t.Errorf("database: %v", db)
	}
	if strings.Contains(n, filepath.Dir(elsewhere)) {
		t.Errorf("a note names a path of this machine: %s", n)
	}
}

// Lock files of every sort in one tree: each is examined or reported as not examined, and none of them stops
// the others.
func TestRealToolLockFiles(t *testing.T) {
	w := realWorld(t)
	w.serve(with(map[string]string{"crates/left/RUSTSEC-2099-0001.md": advisoryText("RUSTSEC-2099-0001", "left", "")}))
	// The address of the fork carries a user and a password.
	const (
		account = "some-account-name"
		secret  = "not-a-real-credential"
		fork    = "git+https://" + account + ":" + secret + "@example.invalid/fork/left?rev=1#fedcba9876543210fedcba9876543210fedcba98"
	)
	vulnerable := lockOf("app 0.1.0 -", "left 1.0.0")
	root := tree(t, map[string]string{
		"good/Cargo.lock":    vulnerable,
		"windows/Cargo.lock": "\xef\xbb\xbf" + strings.ReplaceAll(vulnerable, "\n", "\r\n"),
		"old/Cargo.lock": "[root]\nname = \"app\"\nversion = \"0.1.0\"\ndependencies = [\n \"left 1.0.0 (" + cratesIO + ")\",\n]\n\n" +
			"[[package]]\nname = \"left\"\nversion = \"1.0.0\"\nsource = \"" + cratesIO + "\"\n\n[metadata]\n\"checksum left 1.0.0 (" + cratesIO + ")\" = \"" + strings.Repeat("0", 64) + "\"\n",
		"clean/Cargo.lock":   lockOf("app 0.1.0 -", "harmless 1.0.0"),
		"bad/Cargo.lock":     "this is not a lock file [[[\n",
		"future/Cargo.lock":  "version = 5\n\n[[package]]\nname = \"left\"\nversion = \"1.0.0\"\nsource = \"" + cratesIO + "\"\n",
		"binary/Cargo.lock":  "\x00\x01\x02\xff",
		"empty/Cargo.lock":   "",
		"edited/Cargo.lock":  vulnerable + "extra = \"x\"\n",
		"fork/Cargo.lock":    lockOf("app 0.1.0 -", "left 1.0.0 "+fork),
		"local/Cargo.lock":   lockOf("app 0.1.0 -", "left 1.0.0 -"),
		"sparse/Cargo.lock":  lockOf("app 0.1.0 -", "left 1.0.0 sparse+https://index.crates.io/"),
		"mirror/Cargo.lock":  lockOf("app 0.1.0 -", "left 1.0.0 registry+https://example.invalid/mirror"),
		"spelled/Cargo.lock": lockOf("app 0.1.0 -", "left 1.0.0 registry+https://GITHUB.com/rust-lang/crates.io-index"),
	})
	res := w.run(root, "")
	ptest.MustBeOK(t, res)

	want := []string{
		// examined, and the vulnerability found
		"high RUSTSEC-2099-0001 @ left@1.0.0 — good/Cargo.lock",
		"high RUSTSEC-2099-0001 @ left@1.0.0 — windows/Cargo.lock",
		"high RUSTSEC-2099-0001 @ left@1.0.0 — old/Cargo.lock",
		// cargo-audit cannot load the file
		"high " + gapLockUnread + " @ bad/Cargo.lock",
		"high " + gapLockUnread + " @ future/Cargo.lock",
		"high " + gapLockUnread + " @ binary/Cargo.lock",
		// cargo-audit finds no package in it and calls it clean
		"high " + gapLockEmpty + " @ empty/Cargo.lock",
		// examined, but secgate cannot tell which packages were passed over
		"high RUSTSEC-2099-0001 @ left@1.0.0 — edited/Cargo.lock",
		"high " + gapLockUnverified + " @ edited/Cargo.lock",
		// a package cargo-audit passes over, for whose name there is an advisory
		"high " + gapPackageSkipped + " @ left@1.0.0 — fork/Cargo.lock",
		"high " + gapPackageSkipped + " @ left@1.0.0 — local/Cargo.lock",
		"high " + gapPackageSkipped + " @ left@1.0.0 — sparse/Cargo.lock",
		"high " + gapPackageSkipped + " @ left@1.0.0 — mirror/Cargo.lock",
		// crates.io in another spelling: cargo-audit examines it, which secgate cannot know beforehand
		"high RUSTSEC-2099-0001 @ left@1.0.0 — spelled/Cargo.lock",
		"high " + gapPackageSkipped + " @ left@1.0.0 — spelled/Cargo.lock",
	}
	got := ptest.Listing(res)
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Fatalf("findings:\n  %s\nwant:\n  %s", strings.Join(got, "\n  "), strings.Join(want, "\n  "))
	}

	bad := ptest.MustFind(t, res, gapLockUnread, "bad/Cargo.lock")
	if bad.Kind != core.KindGap || bad.Check != checks.SCAVuln.ID || !strings.Contains(bad.Description, "TOML parse error at line 1, column 6") {
		t.Errorf("bad/Cargo.lock: %+v", bad)
	}
	// Nothing of the file's content is repeated, and no path of this machine.
	if strings.Contains(bad.Description, "not a lock file") || strings.Contains(bad.Description, "lock-") {
		t.Errorf("bad/Cargo.lock: the description quotes the file or names its private copy: %s", bad.Description)
	}
	if f := ptest.MustFind(t, res, gapLockUnread, "future/Cargo.lock"); !strings.Contains(f.Description, "invalid Cargo.lock format version: `5`") {
		t.Errorf("future/Cargo.lock: %s", f.Description)
	}
	if f := ptest.MustFind(t, res, gapPackageSkipped, "fork/Cargo.lock"); !strings.Contains(f.Description, "출처 git+https://example.invalid/fork/left"+sourceCut+" 들어") ||
		!strings.Contains(f.Description, "RUSTSEC-2099-0001") || !strings.Contains(f.Title, "대조되지 않았어요") {
		t.Errorf("fork/Cargo.lock: %q %q", f.Title, f.Description)
	}
	// Where the fork lies is said; what its address carries besides is in no part of the result.
	if all := resultText(t, res); strings.Contains(all, secret) || strings.Contains(all, account) || strings.Contains(all, "fedcba9876543210") {
		t.Errorf("the result repeats what the address of a source carries: %s", all)
	}
	if f := ptest.MustFind(t, res, gapPackageSkipped, "local/Cargo.lock"); !strings.Contains(f.Description, "출처 없이") {
		t.Errorf("local/Cargo.lock: %s", f.Description)
	}
	// Of a registry address in another spelling secgate says that it does not know, not that it was skipped.
	for _, where := range []string{"mirror/Cargo.lock", "spelled/Cargo.lock"} {
		if f := ptest.MustFind(t, res, gapPackageSkipped, where); !strings.Contains(f.Title, "확인하지 못했어요") || !strings.Contains(f.Description, "알 수 없어요") {
			t.Errorf("%s: %q %q", where, f.Title, f.Description)
		}
	}
	if res.Stats["lockFiles"] != 14 {
		t.Errorf("stats: %v", res.Stats)
	}
}

// The canary with the real cargo-audit: a database it cannot read, or one that lacks what is known to be in
// it, ends the run — and oddities cargo-audit takes in its stride do not.
func TestRealToolDatabaseProblems(t *testing.T) {
	w := realWorld(t)
	root := tree(t, map[string]string{"Cargo.lock": lockOf("app 0.1.0 -", "harmless 1.0.0")})
	replace := func(files map[string]string, name, old, new string) map[string]string {
		t.Helper()
		if !strings.Contains(files[name], old) {
			t.Fatalf("%s has no %q", name, old)
		}
		files[name] = strings.Replace(files[name], old, new, 1)
		return files
	}
	const vulnFile, warnFile = "crates/base64/RUSTSEC-2017-0004.md", "crates/rust-crypto/RUSTSEC-2016-0005.md"

	refused := map[string]struct {
		files map[string]string
		want  string
	}{
		"a file that is no advisory":             {with(map[string]string{"crates/left/RUSTSEC-2099-0001.md": "not an advisory\n"}), "unexpected start of advisory"},
		"an advisory in the wrong folder":        {with(map[string]string{"crates/right/RUSTSEC-2099-0001.md": advisoryText("RUSTSEC-2099-0001", "left", "")}), "보고서 없이 끝났어요"},
		"the same id twice":                      {with(map[string]string{"crates/left/RUSTSEC-2017-0004.md": advisoryText("RUSTSEC-2017-0004", "left", "")}), "보고서 없이 끝났어요"},
		"the known vulnerability withdrawn":      {replace(canaryAdvisories(), vulnFile, `date = "2020-01-02"`, "date = \"2020-01-02\"\nwithdrawn = \"2021-01-01\""), canaryVulnID + " 를 보고하지 않았어요"},
		"the known vulnerability narrowed":       {replace(canaryAdvisories(), vulnFile, `patched = [">= 0.5.2"]`, `patched = [">= 0.5.1"]`), canaryVulnID + " 를 보고하지 않았어요"},
		"the known vulnerability gone":           {map[string]string{warnFile: canaryAdvisories()[warnFile], "crates/left/RUSTSEC-2099-0001.md": advisoryText("RUSTSEC-2099-0001", "left", "")}, canaryVulnID + " 를 보고하지 않았어요"},
		"the known warning of another kind":      {replace(canaryAdvisories(), warnFile, `informational = "unmaintained"`, `informational = "something-new"`), canaryWarnID + " 를 보고하지 않았어요"},
		"the known warning made a vulnerability": {replace(canaryAdvisories(), warnFile, "informational = \"unmaintained\"\n", ""), canaryWarnID + " 를 보고하지 않았어요"},
	}
	for name, c := range refused {
		w.serve(c.files)
		res := w.run(root, "")
		if res.Status != core.StatusError || !strings.Contains(res.Reason, "권고 DB를 준비하지 못했어요") || !strings.Contains(res.Reason, c.want) {
			t.Errorf("%s: status %s (%s); want an error mentioning %q", name, res.Status, res.Reason, c.want)
		}
		if strings.Contains(res.Reason, w.cache) || strings.Contains(res.Reason, os.TempDir()) {
			t.Errorf("%s: the reason names a path of this machine: %s", name, res.Reason)
		}
	}
	if kept := listTree(cacheOf(t, w)); len(kept) != 0 {
		t.Errorf("a database that failed the canary was kept: %v", kept)
	}

	// Accepted, with the number of advisories cargo-audit says it loaded.
	accepted := map[string]struct {
		files      map[string]string
		advisories int
	}{
		"a draft (read, not counted)":          {with(map[string]string{"crates/draft/RUSTSEC-0000-0000.md": advisoryText("RUSTSEC-0000-0000", "draft", "")}), 2},
		"an id secgate's reader does not read": {with(map[string]string{"crates/literal/RUSTSEC-2099-0021.md": strings.Replace(advisoryText("RUSTSEC-2099-0021", "literal", ""), `id = "RUSTSEC-2099-0021"`, `id = 'RUSTSEC-2099-0021'`, 1)}), 3},
		"files cargo-audit skips":              {with(map[string]string{"crates/base64/.hidden.md": "x\n", "crates/README.md": "x\n", "README.md": "x\n"}), 2},
		"advisories about the toolchain":       {with(map[string]string{"rust/std/CVE-2099-0001.md": advisoryText("CVE-2099-0001", "std", "")}), 3},
	}
	for name, c := range accepted {
		w.serve(c.files)
		res := w.run(root, "")
		if res.Status != core.StatusOK || len(res.Findings) != 0 {
			t.Errorf("%s: status %s (%s), findings %v", name, res.Status, res.Reason, ptest.Listing(res))
			continue
		}
		// No note: the database is the one just served, not one kept from an earlier case.
		if db := dbStats(t, res); db["advisories"] != c.advisories || len(res.Notes) != 0 {
			t.Errorf("%s: %v advisories (want %d), notes %q", name, db["advisories"], c.advisories, res.Notes)
		}
	}
}

// What this provider does not examine and cannot report file by file. Each limit is pinned down here, with a
// control that shows the test would notice if the limit went away: a change of the tool or of the provider
// that closes a gap then fails this test, and the documentation gets corrected.
func TestKnownGaps(t *testing.T) {
	w := realWorld(t)
	w.serve(with(map[string]string{
		"crates/left/RUSTSEC-2099-0001.md": advisoryText("RUSTSEC-2099-0001", "left", ""),
		"rust/std/CVE-2099-0001.md":        advisoryText("CVE-2099-0001", "std", ""),
	}))

	// 1. Versions withdrawn by their author are not reported: the look-up is switched off. smallvec 0.6.9 is
	// such a version (testdata/fetched-with-yanked.json shows cargo-audit saying so when it may go online).
	t.Run("withdrawn versions", func(t *testing.T) {
		res := w.run(tree(t, map[string]string{"Cargo.lock": lockOf("app 0.1.0 -", "smallvec 0.6.9")}), "")
		ptest.MustBeClean(t, res)
		if !slices.Contains(arguments("db", "lock"), "--no-yanked") {
			t.Error("the look-up is no longer switched off: this gap may be closed")
		}
	})

	// 2. A copy of a vulnerable package under another name is not noticed.
	t.Run("a copy under another name", func(t *testing.T) {
		res := w.run(tree(t, map[string]string{"Cargo.lock": lockOf("app 0.1.0 -", "left-fork 1.0.0 -", "my-left 1.0.0 git+https://example.invalid/left#0123456789abcdef0123456789abcdef01234567")}), "")
		ptest.MustBeClean(t, res)
		// The control: under its own name the copy is reported as not examined.
		res = w.run(tree(t, map[string]string{"Cargo.lock": lockOf("app 0.1.0 -", "left 1.0.0 -")}), "")
		ptest.MustFind(t, res, gapPackageSkipped, "left")
	})

	// 3. The advisories about the Rust toolchain are never compared with anything.
	t.Run("the rust collection", func(t *testing.T) {
		res := w.run(tree(t, map[string]string{"Cargo.lock": lockOf("app 0.1.0 -", "std 1.0.0")}), "")
		ptest.MustBeClean(t, res)
		if db := dbStats(t, res); db["advisories"] != 4 {
			t.Errorf("the advisory about std is not in the database: %v", db)
		}
	})

	// 4. A manifest without a lock file: nothing is examined (the "lockfile" check is to report it).
	t.Run("a manifest without a lock file", func(t *testing.T) {
		res := w.run(tree(t, map[string]string{"Cargo.toml": "[package]\nname = \"app\"\nversion = \"0.1.0\"\n\n[dependencies]\nleft = \"1.0.0\"\n"}), "")
		if !notApplicable(res) {
			t.Errorf("status %s/%s (%s)", res.Status, res.Skip, res.Reason)
		}
		// The control: with the lock file, the dependency is examined.
		res = w.run(tree(t, map[string]string{"Cargo.toml": "[package]\nname = \"app\"\nversion = \"0.1.0\"\n", "Cargo.lock": lockOf("app 0.1.0 -", "left 1.0.0")}), "")
		ptest.MustFind(t, res, "RUSTSEC-2099-0001", "Cargo.lock")
	})

	// 5. A Cargo.lock that is a symbolic link is not followed.
	t.Run("a lock file that is a link", func(t *testing.T) {
		root := tree(t, map[string]string{"real/Cargo.lock.txt": lockOf("app 0.1.0 -", "left 1.0.0")})
		if err := os.Symlink(filepath.Join("real", "Cargo.lock.txt"), filepath.Join(root, "Cargo.lock")); err != nil {
			t.Skipf("this machine does not let the test create a symbolic link: %v", err)
		}
		if res := w.run(root, ""); !notApplicable(res) {
			t.Errorf("status %s/%s (%s), findings %v", res.Status, res.Skip, res.Reason, ptest.Listing(res))
		}
	})

	// 6. Lock files outside the examined scope: excluded by the configuration, or in a folder that tools fill
	// and Git does not track.
	t.Run("out of scope", func(t *testing.T) {
		root := tree(t, map[string]string{
			"vendor/x/Cargo.lock":         lockOf("x 0.1.0 -", "left 1.0.0"),
			"target/package/y/Cargo.lock": lockOf("y 0.1.0 -", "left 1.0.0"),
		})
		if res := w.run(root, "version: 1\nexclude:\n  - vendor/**\n"); !notApplicable(res) {
			t.Errorf("status %s/%s (%s), findings %v", res.Status, res.Skip, res.Reason, ptest.Listing(res))
		}
		// The control: without the exclusion the first is examined.
		ptest.MustFind(t, w.run(root, ""), "RUSTSEC-2099-0001", "vendor/x/Cargo.lock")
	})
}
