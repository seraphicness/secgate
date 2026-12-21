package suppressions

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"
	"unicode/utf16"

	"github.com/seraphicness/secgate/internal/core"
	"github.com/seraphicness/secgate/internal/decoy"
	"github.com/seraphicness/secgate/internal/engine"
	"github.com/seraphicness/secgate/internal/providers/ptest"
)

// write puts files into a folder.
func write(t *testing.T, dir string, files map[string]string) {
	t.Helper()
	for rel, content := range files {
		ptest.WriteFile(t, dir, rel, content)
	}
}

// at returns the one finding with an id at a place (the start of "path:line"), and fails when there is none
// or more than one.
func at(t *testing.T, res *core.Result, id, where string) core.Finding {
	t.Helper()
	var found []core.Finding
	for _, f := range ptest.Find(res, id, where) {
		if strings.HasPrefix(f.Location.String(), where) {
			found = append(found, f)
		}
	}
	if len(found) != 1 {
		t.Fatalf("%d findings %s at %q, want one.\nreported:\n  %s", len(found), id, where, strings.Join(ptest.Listing(res), "\n  "))
	}
	return found[0]
}

func none(t *testing.T, res *core.Result, id, where string) {
	t.Helper()
	if found := ptest.Find(res, id, where); len(found) != 0 {
		t.Fatalf("%s is reported at %s, where nothing is expected", id, found[0].Location.String())
	}
}

// utf16Text encodes text as UTF-16 with a byte-order mark.
func utf16Text(text string, order binary.ByteOrder) string {
	var b bytes.Buffer
	for _, unit := range append([]uint16{0xFEFF}, utf16.Encode([]rune(text))...) {
		var pair [2]byte
		order.PutUint16(pair[:], unit)
		b.Write(pair[:])
	}
	return b.String()
}

// TestReportsTheSuppressionsOfATree is the provider as a whole: markers, lists of exceptions and settings of
// several tools in one tree, each reported once, at its place, with the severity of the mode.
func TestReportsTheSuppressionsOfATree(t *testing.T) {
	root := t.TempDir()
	write(t, root, map[string]string{
		"Dockerfile":               "FROM scratch\n# trivy:ignore:AVD-DS-0002\nUSER root\n",
		"src/app.py":               "import os\nx = os.system(y)  # nosec B605\nassert x  # noqa: S101\n",
		"src/run.go":               "package main\n\nvar k = \"v\" // #nosec G101\n",
		".trivyignore":             "# why\nCVE-2024-0001\nCVE-2024-0002 exp:2030-01-01\n",
		".gitleaks.toml":           "[extend]\nuseDefault = true\n\n[[allowlists]]\npaths = ['''test/.*''']\n",
		".github/workflows/ci.yml": "on: push\njobs:\n  a:\n    steps:\n      - run: echo ${{ github.ref }} # zizmor: ignore[template-injection]\n",
		"deploy/app.tf":            "resource \"x\" \"y\" {\n  #checkov:skip=CKV_AWS_20:public on purpose\n}\n",
		"osv-scanner.toml":         "[[IgnoredVulns]]\nid = \"GHSA-aaaa-bbbb-cccc\"\nreason = \"r\"\n",
		"README.md":                "# A project\n\nNothing to see.\n",
	})
	type want struct {
		id, where   string
		deny, honor core.Severity
		title       string
	}
	low, medium := core.SeverityLow, core.SeverityMedium
	wants := []want{
		{"suppression.trivy.inline-ignore", "Dockerfile:2", low, medium, "Trivy 무시 주석(trivy:ignore) — AVD-DS-0002"},
		{"suppression.bandit.inline-nosec", "src/app.py:2", low, low, "Bandit 무시 주석(# nosec) — B605"},
		{"suppression.ruff.inline-noqa", "src/app.py:3", low, low, "ruff·flake8 무시 주석(# noqa: S…) — S101"},
		{"suppression.gosec.inline-nosec", "src/run.go:3", low, low, "gosec 무시 주석(#nosec)"},
		{"suppression.trivy.ignore-file", ".trivyignore:2", low, medium, "Trivy 무시 파일(.trivyignore) 항목 — CVE-2024-0001"},
		{"suppression.trivy.ignore-file", ".trivyignore:3", low, medium, "Trivy 무시 파일(.trivyignore) 항목 — CVE-2024-0002"},
		{"suppression.gitleaks.config-allowlist", ".gitleaks.toml:4", low, medium, "gitleaks 설정(.gitleaks.toml)의 허용 목록(allowlist)"},
		{"suppression.zizmor.inline-ignore", ".github/workflows/ci.yml:5", low, medium, "zizmor 무시 주석(zizmor: ignore[…]) — template-injection"},
		{"suppression.checkov.inline-skip", "deploy/app.tf:2", medium, medium, "Checkov 건너뛰기 주석(checkov:skip) — CKV_AWS_20"},
		{"suppression.osv-scanner.config-ignore", "osv-scanner.toml:1", low, low, "OSV-Scanner 설정(osv-scanner.toml)의 무시 목록 — GHSA-aaaa-bbbb-cccc"},
	}
	deny := ptest.Run(t, New(), root, "")
	honor := ptest.Run(t, New(), root, honorConfig)
	for _, res := range []*core.Result{deny, honor} {
		ptest.MustBeOK(t, res)
		if len(res.Findings) != len(wants) {
			t.Fatalf("%d findings, want %d:\n  %s", len(res.Findings), len(wants), strings.Join(ptest.Listing(res), "\n  "))
		}
		if got := ptest.CheckStatus(res, Check.ID); got != core.CheckFail {
			t.Errorf("the check is recorded as %q although suppressions were found", got)
		}
	}
	for _, w := range wants {
		d, h := at(t, deny, w.id, w.where), at(t, honor, w.id, w.where)
		if d.Severity != w.deny || h.Severity != w.honor {
			t.Errorf("%s at %s: %s by default and %s when honoured; want %s and %s", w.id, w.where, d.Severity, h.Severity, w.deny, w.honor)
		}
		if d.Title != w.title {
			t.Errorf("%s at %s: title %q, want %q", w.id, w.where, d.Title, w.title)
		}
		if d.Kind != core.KindConfig || d.Check != Check.ID || d.Provider != ID {
			t.Errorf("%s: kind %q, check %q, provider %q", w.id, d.Kind, d.Check, d.Provider)
		}
		// The severity is no part of what a finding is: the same marker is the same finding in both modes.
		if d.Fingerprint != h.Fingerprint {
			t.Errorf("%s at %s has another fingerprint when suppressions are honoured", w.id, w.where)
		}
	}
	// What the mode changes is said in words, too.
	d, h := at(t, deny, "suppression.trivy.inline-ignore", "Dockerfile:2"), at(t, honor, "suppression.trivy.inline-ignore", "Dockerfile:2")
	if !strings.Contains(d.Description, "무력화") || !strings.Contains(d.Description, "internal/providers/trivy/mirror.go") {
		t.Errorf("by default the description must say that the marker is neutralised, and by what: %q", d.Description)
	}
	if !strings.Contains(h.Description, "그대로 적용돼요") {
		t.Errorf("when honoured the description must say that the marker takes effect: %q", h.Description)
	}
	if deny.Stats["suppressions"] != len(wants) || deny.Stats["inEffect"] != 1 || honor.Stats["inEffect"] != 6 {
		t.Errorf("statistics: by default %v, when honoured %v", deny.Stats, honor.Stats)
	}
}

func TestATreeWithoutSuppressionsIsClean(t *testing.T) {
	root := t.TempDir()
	write(t, root, map[string]string{
		"main.go":    "package main\n\n// Nothing is ignored in this file, and nolint is not a security marker.\nfunc main() {}\n",
		"app.py":     "import os  # noqa\nprint(1)  # noqa: E501\n",
		"web/app.js": "// eslint-disable-next-line no-console\nconsole.log(1)\n",
		"trivy.yaml": "format: json\nquiet: true\n",
		"README.md":  "Run trivy and gitleaks. Read the docs about ignore rules.\n",
	})
	res := ptest.Run(t, New(), root, "")
	ptest.MustBeClean(t, res)
	if got := ptest.CheckStatus(res, Check.ID); got != core.CheckPass {
		t.Errorf("the check is recorded as %q, want pass", got)
	}
	if res.Stats["files"] != 5 {
		t.Errorf("files examined: %v, want 5", res.Stats["files"])
	}
}

// TestApplicable: there is nothing to examine in a tree without a file of its own.
func TestApplicable(t *testing.T) {
	empty := t.TempDir()
	if err := os.MkdirAll(filepath.Join(empty, "a", "b"), 0o755); err != nil {
		t.Fatal(err)
	}
	// A tool's folder is not the tree's own when nothing says so.
	ptest.WriteFile(t, empty, "node_modules/pkg/index.js", "/* eslint-disable */\n")
	res := ptest.Run(t, New(), empty, "")
	if res.Status != core.StatusSkipped || !strings.Contains(res.Reason, "살펴볼 파일이 없어요") {
		t.Fatalf("status %s (%s), want skipped for a tree without files", res.Status, res.Reason)
	}
	ptest.WriteFile(t, empty, "a/b/c.txt", "text\n")
	ptest.MustBeClean(t, ptest.Run(t, New(), empty, ""))
}

// TestSettingsAreRefused: the provider has no settings of its own, and a key written for it is an error,
// not something silently without effect.
func TestSettingsAreRefused(t *testing.T) {
	root := t.TempDir()
	ptest.WriteFile(t, root, "a.txt", "x # gitleaks:allow\n")
	res := ptest.Run(t, New(), root, "version: 1\nproviders:\n  suppressions:\n    ignoreTools: [gitleaks]\n")
	ptest.MustFail(t, res, "ignoreTools")
	// The common settings are still there.
	res = ptest.Run(t, New(), root, "version: 1\nproviders:\n  suppressions:\n    timeout: 1m\n")
	ptest.MustBeOK(t, res)
	at(t, res, "suppression.gitleaks.inline-allow", "a.txt:1")
}

// TestEvidenceShowsOnlyTheMarker: nothing else of a marker's line reaches a finding, and a value that may be
// a credential is not shown at all.
func TestEvidenceShowsOnlyTheMarker(t *testing.T) {
	token, err := decoy.GitHubToken()
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	write(t, root, map[string]string{
		"a.env":             "TOKEN=" + token + " # gitleaks:allow\n",
		"b.py":              "password = \"" + token + "\"  # nosec B105\n",
		".gitleaks.toml":    "[extend]\nuseDefault = true\n[allowlist]\nregexes = ['''" + token + "''']\nstopwords = [\"" + token + "\"]\n",
		"trivy.yaml":        "registry:\n  password: " + token + "\n",
		".gitguardian.yaml": "secret:\n  ignored_matches:\n    - name: mine\n      match: " + token + "\n",
		"c.txt":             "x \x1b[2J\u202e # trivy:ignore:AVD-\u202eDS-0002\x07 and more\n",
	})
	res := ptest.Run(t, New(), root, honorConfig)
	ptest.MustBeOK(t, res)
	if f := at(t, res, "suppression.gitleaks.inline-allow", "a.env:1"); f.Evidence != "gitleaks:allow" {
		t.Errorf("evidence %q, want the marker alone", f.Evidence)
	}
	if f := at(t, res, "suppression.bandit.inline-nosec", "b.py:1"); f.Evidence != "# nosec B105" {
		t.Errorf("evidence %q, want the marker alone", f.Evidence)
	}
	for _, id := range []string{"suppression.gitleaks.config-allowlist", "suppression.trivy.config-other", "suppression.gitguardian.config-ignore"} {
		f := ptest.MustFind(t, res, id, "")
		if !strings.Contains(f.Evidence, "값은 가렸어요") {
			t.Errorf("%s: the value is to be hidden; evidence %q", id, f.Evidence)
		}
	}
	if f := at(t, res, "suppression.trivy.inline-ignore", "c.txt:1"); !shown(f.Evidence) || !shown(f.Title) || strings.Contains(f.Evidence, "and more") {
		t.Errorf("title %q and evidence %q must be clean of control and format characters and of the rest of the line", f.Title, f.Evidence)
	}
	for _, f := range res.Findings {
		for name, text := range map[string]string{"title": f.Title, "description": f.Description, "evidence": f.Evidence, "remediation": f.Remediation, "anchor": f.Anchor} {
			if strings.Contains(text, token) || strings.Contains(text, token[:12]) {
				t.Errorf("%s at %s: the %s holds text of the credential", f.ID, f.Location.String(), name)
			}
		}
	}
}

// fingerprints returns the fingerprints of the findings with an id in a file, in the order reported.
func fingerprints(t *testing.T, files map[string]string, id, file string) []string {
	t.Helper()
	root := t.TempDir()
	write(t, root, files)
	res := ptest.Run(t, New(), root, "")
	ptest.MustBeOK(t, res)
	var out []string
	for _, f := range ptest.Find(res, id, file+":") {
		if f.Anchor == "" {
			t.Fatalf("%s has no anchor", id)
		}
		out = append(out, f.Fingerprint)
	}
	return out
}

// TestIdentitySurvivesEditsElsewhere: a finding is the same finding when lines are put in above it, another
// one when its own line changes, and two markers with the same text are two findings.
func TestIdentitySurvivesEditsElsewhere(t *testing.T) {
	const id = "suppression.gitleaks.inline-allow"
	file := func(content string) map[string]string { return map[string]string{"a.txt": content} }
	base := fingerprints(t, file("one = 1\ntwo = 2 # gitleaks:allow\n"), id, "a.txt")
	moved := fingerprints(t, file("zero = 0\n\n\none = 1\ntwo = 2 # gitleaks:allow\nthree = 3\n"), id, "a.txt")
	spaced := fingerprints(t, file("one = 1\ntwo = 2    #   gitleaks:allow\n"), id, "a.txt")
	changed := fingerprints(t, file("one = 1\ntwo = 22 # gitleaks:allow\n"), id, "a.txt")
	if len(base) != 1 || len(moved) != 1 || len(changed) != 1 || len(spaced) != 1 {
		t.Fatalf("findings: %d, %d, %d, %d; want one each", len(base), len(moved), len(changed), len(spaced))
	}
	if base[0] != moved[0] {
		t.Error("the fingerprint changed because lines were put in around the marker")
	}
	if base[0] != spaced[0] {
		t.Error("the fingerprint changed with the white space of the line")
	}
	if base[0] == changed[0] {
		t.Error("the fingerprint did not change with the line the marker is on")
	}

	twice := fingerprints(t, file("x # gitleaks:allow\ny\nx # gitleaks:allow\nx # gitleaks:allow gitleaks:allow\n"), id, "a.txt")
	if len(twice) != 4 {
		t.Fatalf("%d findings for four markers", len(twice))
	}
	seen := map[string]bool{}
	for _, fp := range twice {
		if seen[fp] {
			t.Fatal("two markers share a fingerprint")
		}
		seen[fp] = true
	}
	// The first of the equal lines keeps its identity when the second is taken away.
	once := fingerprints(t, file("x # gitleaks:allow\ny\n"), id, "a.txt")
	if once[0] != twice[0] {
		t.Error("the first of two equal markers is not the same finding as the marker alone")
	}

	// A setting: the same when another entry is put before it, another when its value changes.
	const cfg = "suppression.cargo-audit.config-ignore"
	toml := func(list string) map[string]string {
		return map[string]string{".cargo/audit.toml": "[advisories]\nignore = [" + list + "]\n"}
	}
	one := fingerprints(t, toml(`"RUSTSEC-2099-0001"`), cfg, ".cargo/audit.toml")
	two := fingerprints(t, toml(`"RUSTSEC-2099-0002", "RUSTSEC-2099-0001"`), cfg, ".cargo/audit.toml")
	if len(one) != 1 || len(two) != 2 {
		t.Fatalf("findings: %d and %d", len(one), len(two))
	}
	if one[0] != two[1] || one[0] == two[0] {
		t.Error("an entry of a list must keep its identity when another is put before it, and differ from the other")
	}
}

// TestGaps: what cannot be examined is reported as that, never passed over.
func TestGaps(t *testing.T) {
	root := t.TempDir()
	filler := strings.Repeat("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcde\n", (engine.MaxFileBytes>>6)+16)
	// Bytes that are neither UTF-8 nor recognised as a wide encoding, then text in UTF-16 without a mark.
	junk := strings.Repeat("\x80\x81\x82\x83\x90\xa0", 100)
	wide := utf16Text("x = 1 # gitleaks:allow\n", binary.LittleEndian)[2:]
	write(t, root, map[string]string{
		"big/marked.txt":            filler + "x # gitleaks:allow\n",
		"big/exact.txt":             filler[:engine.MaxFileBytes-64] + fmt.Sprintf("%-63s\n", "x # gitleaks:allow"),
		"big/plain.txt":             filler + "nothing here\n",
		"big/.trivyignore":          filler,
		"bin/blob.dat":              junk + wide,
		"bin/zeros.dat":             "\x00\x00\x01\x02 nothing \x00 to see\x00",
		"bin/both.dat":              "\x00\x01\x02 x # gitleaks:allow\n",
		"cfg/.trivyignore.yaml":     "vulnerabilities:\n  - id: CVE-2024-0001\nvulnerabilities: []\n",
		"cfg/.gitleaks.toml":        "[extend\nuseDefault = true\n",
		"cfg/trivy.yaml":            "severity: [LOW]\n---\nseverity: [HIGH]\n",
		"cfg/.nsprc":                "{\"1\": {}, \"1\": {}}",
		"cfg/.checkov.yaml":         "base: &b\n  quiet: true\n<<: *b\n",
		"cfg/sub/.trivyignore.yaml": "- not\n- a mapping\n",
	})
	res := ptest.Run(t, New(), root, "")
	ptest.MustBeOK(t, res)

	large := at(t, res, gapTooLarge, "big/marked.txt")
	if large.Kind != core.KindGap || large.Severity != core.SeverityLow || !strings.Contains(large.Description, "gitleaks 허용 표식") {
		t.Errorf("gap of the large file: %+v", large)
	}
	none(t, res, gapTooLarge, "big/plain.txt")
	at(t, res, gapTooLarge, "big/.trivyignore")
	// A file of exactly the read limit is read like any other.
	if info, err := os.Stat(filepath.Join(root, "big", "exact.txt")); err != nil || info.Size() != engine.MaxFileBytes {
		t.Fatalf("the file at the bound has another size: %v", err)
	}
	at(t, res, "suppression.gitleaks.inline-allow", fmt.Sprintf("big/exact.txt:%d", engine.MaxFileBytes/64))
	none(t, res, gapTooLarge, "big/exact.txt")
	none(t, res, "suppression.gitleaks.inline-allow", "big/marked.txt")
	if res.Stats["unexamined"] != 8 {
		t.Errorf("gaps counted: %v, want 8", res.Stats["unexamined"])
	}

	undecoded := at(t, res, gapUndecoded, "bin/blob.dat")
	if !strings.Contains(undecoded.Description, "gitleaks 허용 표식") {
		t.Errorf("the gap must name what shows without the zero bytes: %q", undecoded.Description)
	}
	none(t, res, gapUndecoded, "bin/zeros.dat")
	// Zero bytes beside a marker that is read as it stands: reported as the marker, and no gap.
	at(t, res, "suppression.gitleaks.inline-allow", "bin/both.dat:1")
	none(t, res, gapUndecoded, "bin/both.dat")

	for _, file := range []string{"cfg/.trivyignore.yaml", "cfg/.gitleaks.toml", "cfg/trivy.yaml", "cfg/.nsprc", "cfg/.checkov.yaml"} {
		f := at(t, res, gapUnparsed, file)
		if f.Kind != core.KindGap || f.Anchor == "" {
			t.Errorf("%s: %+v", file, f)
		}
	}
	// Checkov has no provider yet: what its configuration hides counts as in effect, and so does the gap.
	if f := at(t, res, gapUnparsed, "cfg/.checkov.yaml"); f.Severity != core.SeverityMedium {
		t.Errorf("gap for a configuration of Checkov: %s, want medium", f.Severity)
	}
	if f := at(t, res, gapUnparsed, "cfg/.nsprc"); f.Severity != core.SeverityLow {
		t.Errorf("gap for a configuration of a tool secgate does not run: %s, want low", f.Severity)
	}
	// A document that is no mapping is read, and holds none of the settings.
	none(t, res, gapUnparsed, "cfg/sub/.trivyignore.yaml")
	if got := ptest.CheckStatus(res, Check.ID); got != core.CheckFail {
		t.Errorf("the check is recorded as %q with gaps reported", got)
	}

	// A gap ends when the file changes: its anchor follows the content.
	before := at(t, res, gapUnparsed, "cfg/.gitleaks.toml").Fingerprint
	ptest.WriteFile(t, root, "cfg/.gitleaks.toml", "[extend\nuseDefault = true\n[allowlist\n")
	after := at(t, ptest.Run(t, New(), root, ""), gapUnparsed, "cfg/.gitleaks.toml").Fingerprint
	if before == after {
		t.Error("the gap of an unreadable configuration keeps its fingerprint when the file changes")
	}
}

// TestWideText: a file in UTF-16 is examined as the text it is.
func TestWideText(t *testing.T) {
	root := t.TempDir()
	write(t, root, map[string]string{
		"Dockerfile":   utf16Text("FROM scratch\r\n# trivy:ignore:AVD-DS-0002\r\nUSER root\r\n", binary.LittleEndian),
		".trivyignore": utf16Text("# c\nCVE-2024-0001\n", binary.BigEndian),
		"trivy.yaml":   utf16Text("severity:\n  - CRITICAL\n", binary.LittleEndian),
	})
	res := ptest.Run(t, New(), root, "")
	ptest.MustBeOK(t, res)
	if f := at(t, res, "suppression.trivy.inline-ignore", "Dockerfile:2"); f.Evidence != "trivy:ignore:AVD-DS-0002" {
		t.Errorf("evidence %q", f.Evidence)
	}
	at(t, res, "suppression.trivy.ignore-file", ".trivyignore:2")
	at(t, res, "suppression.trivy.config-filter", "trivy.yaml:1")
	if len(res.Findings) != 3 {
		t.Errorf("findings:\n  %s", strings.Join(ptest.Listing(res), "\n  "))
	}
}

// TestLineEnds: lines end at a line feed, with or without a carriage return before it, and the pieces between
// lone carriage returns are lines for the tools that read them so.
func TestLineEnds(t *testing.T) {
	root := t.TempDir()
	write(t, root, map[string]string{
		"a.yml": "on: push\r\njobs: {} # zizmor: ignore[template-injection]\r\nlast: 1 # zizmor: ignore[x]",
		"b.txt": "code()\r#nosemgrep\rmore()\n",
		"c.txt": "x=1 #nosemgrep\n",
		"d.go":  "package d\r\n//gosec:disable\r\nvar x = 1\r\n",
		"f.txt": "x = 1 # nosemgrep\ry = 2\n",
		"g.yml": "a: 1\ncheckov:\n  skip: []\n",
		"e.yml": "Resources:\n  Bucket:\n    Metadata:\n      checkov:\n        skip:\n          - id: CKV_AWS_18\n",
	})
	res := ptest.Run(t, New(), root, "")
	ptest.MustBeOK(t, res)
	at(t, res, "suppression.zizmor.inline-ignore", "a.yml:2")
	at(t, res, "suppression.zizmor.inline-ignore", "a.yml:3")
	if f := at(t, res, "suppression.semgrep.inline-nosemgrep", "b.txt:1"); f.Evidence != "nosemgrep" {
		t.Errorf("evidence %q", f.Evidence)
	}
	none(t, res, "suppression.semgrep.inline-nosemgrep", "c.txt")
	at(t, res, "suppression.gosec.inline-nosec", "d.go:2")
	at(t, res, "suppression.checkov.metadata-skip", "g.yml:2")
	// Found in the line as a whole and in a piece of it: one marker, one finding.
	at(t, res, "suppression.semgrep.inline-nosemgrep", "f.txt:1")
	// A marker that runs over lines is reported where it starts.
	if f := at(t, res, "suppression.checkov.metadata-skip", "e.yml:4"); f.Evidence != "checkov: skip:" {
		t.Errorf("evidence %q", f.Evidence)
	}
}

// TestManyMarkers: the number of findings for one file is bounded, and what is beyond the bound is said.
func TestManyMarkers(t *testing.T) {
	root := t.TempDir()
	var many strings.Builder
	for i := 0; i < maxPerMechanism+50; i++ {
		fmt.Fprintf(&many, "v%d = %d # gitleaks:allow\n", i, i)
	}
	write(t, root, map[string]string{
		"many.txt": many.String(),
		"line.txt": strings.Repeat("gitleaks:allow ", maxPerLine+8) + "\n",
		"few.txt":  strings.Repeat("gitleaks:allow ", maxPerLine) + "\n",
		"full.txt": strings.Repeat("x # gitleaks:allow\n", maxPerMechanism),
		"long.txt": strings.Repeat("a", 1<<20) + " # gitleaks:allow " + strings.Repeat("b", 1<<20) + "\n",
	})
	res := ptest.Run(t, New(), root, "")
	ptest.MustBeOK(t, res)
	const id = "suppression.gitleaks.inline-allow"
	found := ptest.Find(res, id, "many.txt")
	if len(found) != maxPerMechanism+1 {
		t.Fatalf("%d findings for many.txt, want %d and one for the rest", len(found), maxPerMechanism)
	}
	rest := theRest(t, found)
	if !strings.Contains(rest.Title, "50개 더 있어요") || rest.Location.Line != maxPerMechanism+1 || rest.Anchor == "" {
		t.Errorf("the finding for the rest: %q at line %d", rest.Title, rest.Location.Line)
	}
	if found := ptest.Find(res, id, "line.txt"); len(found) != maxPerLine+1 || !strings.Contains(theRest(t, found).Title, "1개 이상 더 있어요") {
		t.Errorf("%d findings for a line with more markers than are looked for in one line", len(found))
	}
	// At the bounds everything is listed and nothing is said to be left out.
	if found := ptest.Find(res, id, "few.txt"); len(found) != maxPerLine {
		t.Errorf("%d findings for a line with %d markers", len(found), maxPerLine)
	}
	if found := ptest.Find(res, id, "full.txt"); len(found) != maxPerMechanism {
		t.Errorf("%d findings for a file with %d markers", len(found), maxPerMechanism)
	}
	for _, f := range append(ptest.Find(res, id, "few.txt"), ptest.Find(res, id, "full.txt")...) {
		if strings.Contains(f.Title, "더 있어요") {
			t.Fatalf("a finding for the rest at %s, where there is no rest", f.Location.String())
		}
	}
	if f := at(t, res, id, "long.txt:1"); f.Evidence != "gitleaks:allow" {
		t.Errorf("evidence %q for a marker in a long line", f.Evidence)
	}

	// The rest has an identity of its own that follows what it stands for.
	before := rest.Fingerprint
	ptest.WriteFile(t, root, "many.txt", many.String()+"one more # gitleaks:allow\n")
	again := ptest.Find(ptest.Run(t, New(), root, ""), id, "many.txt")
	if after := theRest(t, again); after.Fingerprint == before || !strings.Contains(after.Title, "51개 더 있어요") {
		t.Errorf("the finding for the rest did not change with one more marker: %q", after.Title)
	}
}

// theRest returns the one finding among found that stands for the markers not listed one by one.
func theRest(t *testing.T, found []core.Finding) core.Finding {
	t.Helper()
	var rest []core.Finding
	for _, f := range found {
		if strings.Contains(f.Title, "더 있어요") {
			rest = append(rest, f)
		}
	}
	if len(rest) != 1 {
		t.Fatalf("%d findings stand for the rest, want one", len(rest))
	}
	return rest[0]
}

// TestTooManyFindingsFailTheRun: a run does not end quietly with a report that is cut short.
func TestTooManyFindingsFailTheRun(t *testing.T) {
	root := t.TempDir()
	content := strings.Repeat("x # gitleaks:allow\n", maxPerMechanism)
	for i := 0; i < maxFindings/maxPerMechanism; i++ {
		ptest.WriteFile(t, root, fmt.Sprintf("d/f%03d.txt", i), content)
	}
	// At the bound the run still succeeds, with every finding.
	res := ptest.Run(t, New(), root, "")
	ptest.MustBeOK(t, res)
	if len(res.Findings) != maxFindings {
		t.Fatalf("%d findings, want %d", len(res.Findings), maxFindings)
	}
	ptest.WriteFile(t, root, "d/one-more.txt", "x # gitleaks:allow\n")
	ptest.MustFail(t, ptest.Run(t, New(), root, ""), "결과가 20000개를 넘어서")
}

// TestExclude: the configuration's "exclude" takes a file out, except for what takes effect there anyway.
func TestExclude(t *testing.T) {
	root := t.TempDir()
	write(t, root, map[string]string{
		"vendor/lib/a.py":     "x = 1  # nosec\ny = 2  # gitleaks:allow\n",
		"vendor/lib/Makefile": "# trivy:ignore:AVD-DS-0002\n",
		"vendor/.trivyignore": "CVE-2024-0001\n",
		".trivyignore":        "CVE-2024-0002\n",
		"trivy-secret.yaml":   "disable-rules:\n  - github-pat\n",
		"src/a.py":            "x = 1  # nosec\n",
		"zizmor.yml":          "rules:\n  x:\n    disable: true\n",
	})
	res := ptest.Run(t, New(), root, "version: 1\nexclude:\n  - \"vendor/**\"\n  - .trivyignore\n  - trivy-secret.yaml\n  - zizmor.yml\n")
	ptest.MustBeOK(t, res)
	at(t, res, "suppression.bandit.inline-nosec", "src/a.py:1")
	none(t, res, "suppression.bandit.inline-nosec", "vendor/")
	none(t, res, "suppression.trivy.inline-ignore", "vendor/")
	// gitleaks reads excluded files; the providers open these two by name.
	at(t, res, "suppression.gitleaks.inline-allow", "vendor/lib/a.py:2")
	at(t, res, "suppression.trivy.ignore-file", ".trivyignore:1")
	at(t, res, "suppression.trivy.ignore-file", "vendor/.trivyignore:1")
	at(t, res, "suppression.trivy.secret-config", "trivy-secret.yaml:2")
	// zizmor's provider is given the workflows the configuration leaves in, and its own file with them.
	none(t, res, "suppression.zizmor.config-disable", "")
}

// TestFoldersOfToolsAreNotExamined: what is not the tree's own is left alone, by the engine's rules.
func TestFoldersOfToolsAreNotExamined(t *testing.T) {
	root := t.TempDir()
	write(t, root, map[string]string{
		"node_modules/pkg/.trivyignore": "CVE-2024-0001\n",
		".git/hooks/x.sample":           "# gitleaks:allow\n",
		"src/.trivyignore":              "CVE-2024-0001\n",
	})
	res := ptest.Run(t, New(), root, "")
	ptest.MustBeOK(t, res)
	if len(res.Findings) != 1 {
		t.Fatalf("findings:\n  %s", strings.Join(ptest.Listing(res), "\n  "))
	}
	at(t, res, "suppression.trivy.ignore-file", "src/.trivyignore:1")
	if len(res.Notes) == 0 || !strings.Contains(strings.Join(res.Notes, "\n"), "Git 저장소가 아니어서") {
		t.Errorf("a run outside a repository must say so; notes: %q", res.Notes)
	}
}

// TestUntrackedFilesOfToolFolders: in a repository, a tool's folder is the tree's own as far as it is tracked.
func TestUntrackedFilesOfToolFolders(t *testing.T) {
	root := t.TempDir()
	ptest.Git(t, root, "init", "-q")
	write(t, root, map[string]string{"node_modules/kept/a.txt": "x # gitleaks:allow\n", "src/b.txt": "y # gitleaks:allow\n"})
	ptest.Commit(t, root, "first")
	write(t, root, map[string]string{"node_modules/kept/new.txt": "z # gitleaks:allow\n", "src/new.txt": "w # gitleaks:allow\n"})
	res := ptest.Run(t, New(), root, "")
	ptest.MustBeOK(t, res)
	at(t, res, "suppression.gitleaks.inline-allow", "node_modules/kept/a.txt:1")
	at(t, res, "suppression.gitleaks.inline-allow", "src/b.txt:1")
	// Outside a tool's folder a file is examined whether it is tracked or not.
	at(t, res, "suppression.gitleaks.inline-allow", "src/new.txt:1")
	none(t, res, "suppression.gitleaks.inline-allow", "node_modules/kept/new.txt")
	if strings.Contains(strings.Join(res.Notes, "\n"), "Git 저장소가 아니어서") {
		t.Errorf("a run inside a repository says it is outside one: %q", res.Notes)
	}
}

// TestFileThatCannotBeRead needs a system on which taking the permissions away stops the owner from reading.
func TestFileThatCannotBeRead(t *testing.T) {
	root := t.TempDir()
	write(t, root, map[string]string{"locked.txt": "x # gitleaks:allow\n", "open.txt": "y # gitleaks:allow\n"})
	locked := filepath.Join(root, "locked.txt")
	if err := os.Chmod(locked, 0); err != nil {
		t.Skip(err)
	}
	t.Cleanup(func() { os.Chmod(locked, 0o644) })
	if f, err := os.Open(locked); err == nil {
		f.Close()
		t.Skip("this system lets the owner read a file without permissions")
	}
	res := ptest.Run(t, New(), root, "")
	ptest.MustBeOK(t, res)
	at(t, res, "suppression.gitleaks.inline-allow", "open.txt:1")
	if f := at(t, res, gapUnread, "locked.txt"); f.Kind != core.KindGap || f.Severity != core.SeverityMedium || strings.Contains(f.Description, root) {
		t.Errorf("gap: %+v", f)
	}
}

// symlink makes a symbolic link, or skips the test where the system does not let this user make one.
func symlink(t *testing.T, target, link string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(link), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("symbolic links cannot be made here: %v", err)
	}
}

// TestLinkWithTheNameOfAToolsFile: a provider opens ".trivyignore" by its name, link or not; so does this one.
func TestLinkWithTheNameOfAToolsFile(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()
	write(t, root, map[string]string{"docs/exceptions.txt": "CVE-2024-0001\n", "docs/notes.txt": "x # gitleaks:allow\n"})
	ptest.WriteFile(t, outside, "list.txt", "CVE-2024-0009\n")
	symlink(t, filepath.Join("docs", "exceptions.txt"), filepath.Join(root, ".trivyignore"))
	symlink(t, filepath.Join("docs", "notes.txt"), filepath.Join(root, "alias.txt"))
	symlink(t, filepath.Join(outside, "list.txt"), filepath.Join(root, "sub", ".trivyignore"))
	res := ptest.Run(t, New(), root, "")
	ptest.MustBeOK(t, res)
	at(t, res, "suppression.trivy.ignore-file", ".trivyignore:1")
	// Any other link is not followed: the file it leads to is examined where it lies.
	at(t, res, "suppression.gitleaks.inline-allow", "docs/notes.txt:1")
	none(t, res, "suppression.gitleaks.inline-allow", "alias.txt")
	// A link that leads out of the tree is not read, and reported as not read.
	if f := at(t, res, gapUnread, "sub/.trivyignore"); f.Kind != core.KindGap || strings.Contains(f.Description, outside) {
		t.Errorf("gap for a link out of the tree: %+v", f)
	}
}

// TestKnownGaps pins what this provider is known not to see (package documentation, "What this provider does
// not examine"). Each case has a control beside it that is seen. A case that starts to fail here has been
// closed: move it to the tests above.
func TestKnownGaps(t *testing.T) {
	t.Run("a marker that is only in the history", func(t *testing.T) {
		root := t.TempDir()
		ptest.Git(t, root, "init", "-q")
		write(t, root, map[string]string{"old.txt": "x = 1 # gitleaks:allow\n", "now.txt": "y = 2 # gitleaks:allow\n"})
		ptest.Commit(t, root, "first")
		ptest.WriteFile(t, root, "old.txt", "x = 1\n")
		ptest.Commit(t, root, "second")
		res := ptest.Run(t, New(), root, honorConfig)
		ptest.MustBeOK(t, res)
		at(t, res, "suppression.gitleaks.inline-allow", "now.txt:1") // control
		none(t, res, "suppression.gitleaks.inline-allow", "old.txt")
	})
	t.Run("a tool's file above the examined tree", func(t *testing.T) {
		repo := t.TempDir()
		write(t, repo, map[string]string{".gitleaksignore": "a:b:1\n", "part/.gitleaksignore": "c:d:1\n", "part/a.txt": "text\n"})
		res := ptest.Run(t, New(), filepath.Join(repo, "part"), honorConfig)
		ptest.MustBeOK(t, res)
		if len(res.Findings) != 1 {
			t.Fatalf("findings:\n  %s", strings.Join(ptest.Listing(res), "\n  "))
		}
		at(t, res, "suppression.gitleaks.ignore-file", ".gitleaksignore:1") // control: the one inside the tree
	})
	t.Run("a tool's file under a name the catalogue does not know", func(t *testing.T) {
		root := t.TempDir()
		write(t, root, map[string]string{"ci/trivy-exceptions.txt": "CVE-2024-0001\n", ".trivyignore": "CVE-2024-0001\n"})
		res := ptest.Run(t, New(), root, "")
		ptest.MustBeOK(t, res)
		at(t, res, "suppression.trivy.ignore-file", ".trivyignore:1") // control
		none(t, res, "suppression.trivy.ignore-file", "ci/")
	})
	t.Run("a tool's file behind a link to a folder", func(t *testing.T) {
		root := t.TempDir()
		write(t, root, map[string]string{"conf/audit.toml": "[advisories]\nignore = [\"RUSTSEC-2099-0001\"]\n", "Cargo.lock": "version = 3\n"})
		symlink(t, "conf", filepath.Join(root, ".cargo"))
		res := ptest.Run(t, New(), root, honorConfig)
		ptest.MustBeOK(t, res)
		// Control: the file is seen where it lies, as a file cargo-audit does not read there.
		if f := at(t, res, "suppression.cargo-audit.config-ignore", "conf/audit.toml:2"); f.Severity != core.SeverityLow {
			t.Errorf("severity %s", f.Severity)
		}
		none(t, res, "suppression.cargo-audit.config-ignore", ".cargo/")
	})
	t.Run("a blanket noqa for one line", func(t *testing.T) {
		root := t.TempDir()
		write(t, root, map[string]string{"a.py": "assert x  # noqa\nassert y  # noqa: S101\n"})
		res := ptest.Run(t, New(), root, "")
		ptest.MustBeOK(t, res)
		at(t, res, "suppression.ruff.inline-noqa", "a.py:2") // control
		none(t, res, "suppression.ruff.inline-noqa", "a.py:1")
	})
}

// TestOnATree runs the provider on a tree named in SECGATE_SUPPRESSIONS_TREE and logs what it finds there, by
// id and severity — and one by one when SECGATE_SUPPRESSIONS_LIST is set. It is a way to look at a real
// repository; it asserts only that the run succeeds.
func TestOnATree(t *testing.T) {
	root := os.Getenv("SECGATE_SUPPRESSIONS_TREE")
	if root == "" {
		t.Skip("set SECGATE_SUPPRESSIONS_TREE to a folder to examine it")
	}
	start := time.Now()
	res := ptest.Run(t, New(), root, os.Getenv("SECGATE_SUPPRESSIONS_CONFIG"))
	took := time.Since(start)
	ptest.MustBeOK(t, res)
	counts := map[string]int{}
	for _, f := range res.Findings {
		counts[string(f.Severity)+" "+f.ID]++
		if os.Getenv("SECGATE_SUPPRESSIONS_LIST") != "" {
			t.Logf("%s %s @ %s: %s", f.Severity, f.ID, f.Location.String(), f.Evidence)
		}
	}
	lines := make([]string, 0, len(counts))
	for key, n := range counts {
		lines = append(lines, fmt.Sprintf("%5d  %s", n, key))
	}
	sort.Strings(lines)
	t.Logf("%v files in %v, %d findings:\n%s\nnotes: %q", res.Stats["files"], took.Round(time.Millisecond), len(res.Findings), strings.Join(lines, "\n"), res.Notes)
}
