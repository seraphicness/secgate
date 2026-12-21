package core

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf8"
)

func TestParseSeverity(t *testing.T) {
	cases := []struct {
		in   string
		want Severity
		ok   bool
	}{
		{"CRITICAL", SeverityCritical, true},
		{" High ", SeverityHigh, true},
		{"ERROR", SeverityHigh, true},
		{"WARNING", SeverityMedium, true},
		{"moderate", SeverityMedium, true},
		{"Low", SeverityLow, true},
		{"Informational", SeverityInfo, true},
		{"9.8", SeverityCritical, true},
		{"7.0", SeverityHigh, true},
		{"6.9", SeverityMedium, true},
		{"0.1", SeverityLow, true},
		{"0", SeverityInfo, true},
		// A scanner that says nothing usable must not be silently mapped to anything.
		{"UNKNOWN", "", false},
		{"", "", false},
		{"11", "", false},
		{"-1", "", false},
	}
	for _, c := range cases {
		got, ok := ParseSeverity(c.in)
		if got != c.want || ok != c.ok {
			t.Errorf("ParseSeverity(%q) = %q, %v; want %q, %v", c.in, got, ok, c.want, c.ok)
		}
	}
}

func TestSeverityOrder(t *testing.T) {
	if !SeverityCritical.AtLeast(SeverityHigh) || SeverityMedium.AtLeast(SeverityHigh) || !SeverityHigh.AtLeast(SeverityHigh) {
		t.Fatal("AtLeast ordering is wrong")
	}
	if Severity("bogus").Valid() || Severity("bogus").AtLeast(SeverityInfo) {
		t.Fatal("an unknown severity must be invalid and below info")
	}
	if SeverityHigh.Lower() != SeverityMedium || SeverityInfo.Lower() != SeverityInfo {
		t.Fatal("Lower is wrong")
	}
	if SeverityCritical.Cap(SeverityMedium) != SeverityMedium || SeverityLow.Cap(SeverityMedium) != SeverityLow {
		t.Fatal("Cap is wrong")
	}
}

func valid() Finding {
	return Finding{Provider: "trivy", Check: "sca.vuln", ID: "CVE-2024-0001", Kind: KindVuln, Severity: SeverityHigh, Title: "t"}
}

func TestNormalizeRejectsMalformed(t *testing.T) {
	cases := map[string]func(*Finding){
		"no provider":    func(f *Finding) { f.Provider = " " },
		"no check":       func(f *Finding) { f.Check = "" },
		"no id":          func(f *Finding) { f.ID = "" },
		"no title":       func(f *Finding) { f.Title = "  \n " },
		"bad kind":       func(f *Finding) { f.Kind = "bug" },
		"no kind":        func(f *Finding) { f.Kind = "" },
		"bad severity":   func(f *Finding) { f.Severity = "HIGH" },
		"bad confidence": func(f *Finding) { f.Confidence = "certain" },
		"negative line":  func(f *Finding) { f.Location.Line = -1 },
	}
	for name, breakIt := range cases {
		f := valid()
		breakIt(&f)
		if err := f.Normalize(); err == nil {
			t.Errorf("%s: Normalize accepted a malformed finding", name)
		}
	}
	f := valid()
	if err := f.Normalize(); err != nil {
		t.Fatalf("valid finding rejected: %v", err)
	}
	if len(f.Fingerprint) != 24 {
		t.Fatalf("fingerprint %q should be 24 hex characters", f.Fingerprint)
	}
}

func TestNormalizeBoundsText(t *testing.T) {
	f := valid()
	f.Title = "  제목\n이 \t 여러   줄  "
	f.Description = strings.Repeat("가", maxDescription+50) // multi-byte: must be cut on a character boundary
	f.Refs = []string{"https://a", "", "https://a", " https://b "}
	f.Controls = []string{"WSTG-ATHZ-04", "API1:2023", "WSTG-ATHZ-04"}
	f.Location.Path = `.\backend\src\main.rs`
	if err := f.Normalize(); err != nil {
		t.Fatal(err)
	}
	if f.Title != "제목 이 여러 줄" {
		t.Errorf("title not collapsed to one line: %q", f.Title)
	}
	if n := utf8.RuneCountInString(f.Description); n != maxDescription || !utf8.ValidString(f.Description) {
		t.Errorf("description has %d runes (valid UTF-8: %v), want %d", n, utf8.ValidString(f.Description), maxDescription)
	}
	if len(f.Refs) != 2 || f.Refs[1] != "https://b" {
		t.Errorf("refs not de-duplicated: %v", f.Refs)
	}
	if len(f.Controls) != 2 || f.Controls[0] != "API1:2023" {
		t.Errorf("controls not de-duplicated and sorted: %v", f.Controls)
	}
	if f.Location.Path != "backend/src/main.rs" {
		t.Errorf("path not normalised: %q", f.Location.Path)
	}
}

func fp(t *testing.T, mut func(*Finding)) string {
	t.Helper()
	f := valid()
	mut(&f)
	if err := f.Normalize(); err != nil {
		t.Fatal(err)
	}
	return f.Fingerprint
}

func TestFingerprintIgnoresWhatDrifts(t *testing.T) {
	// A dependency: bumping to another still-vulnerable version is the same finding.
	a := fp(t, func(f *Finding) {
		f.Location = Location{Path: "web/package-lock.json", Package: "lodash", Version: "4.17.15"}
	})
	b := fp(t, func(f *Finding) {
		f.Location = Location{Path: "web/package-lock.json", Package: "lodash", Version: "4.17.16"}
	})
	if a != b {
		t.Error("package version changed the fingerprint")
	}
	// An image: every build has a new tag and digest.
	a = fp(t, func(f *Finding) {
		f.Location = Location{Image: "reg.io/app/api:aaa111", Package: "openssl", Path: "usr/lib"}
	})
	b = fp(t, func(f *Finding) {
		f.Location = Location{Image: "reg.io/app/api:bbb222@sha256:0123", Package: "openssl", Path: "usr/lib"}
	})
	if a != b {
		t.Error("image tag changed the fingerprint")
	}
	// Code: with an anchor, moving the line does not matter.
	a = fp(t, func(f *Finding) { f.Anchor = "abc"; f.Location = Location{Path: "a.go", Line: 10} })
	b = fp(t, func(f *Finding) { f.Anchor = "abc"; f.Location = Location{Path: "a.go", Line: 99} })
	if a != b {
		t.Error("line number changed the fingerprint although an anchor exists")
	}
	// An endpoint: the query string is not part of the identity, the method and parameter are.
	a = fp(t, func(f *Finding) { f.Location = Location{URL: "https://x/api?a=1", Method: "get", Param: "q"} })
	b = fp(t, func(f *Finding) { f.Location = Location{URL: "https://x/api?b=2#frag", Method: "GET", Param: "q"} })
	if a != b {
		t.Error("query string or method case changed the fingerprint")
	}
}

func TestFingerprintSeparatesDifferentProblems(t *testing.T) {
	base := func(f *Finding) { f.Location = Location{Path: "a.tf", Resource: "google_storage_bucket.a"} }
	seen := map[string]string{}
	variants := map[string]func(*Finding){
		"base":           base,
		"other rule":     func(f *Finding) { base(f); f.ID = "CVE-2024-0002" },
		"other provider": func(f *Finding) { base(f); f.Provider = "checkov" },
		"other file":     func(f *Finding) { base(f); f.Location.Path = "b.tf" },
		"other resource": func(f *Finding) { base(f); f.Location.Resource = "google_storage_bucket.b" },
		"other package":  func(f *Finding) { f.Location = Location{Path: "a.tf", Package: "p"} },
		"other param":    func(f *Finding) { f.Location = Location{URL: "https://x/a", Param: "id"} },
		"other method":   func(f *Finding) { f.Location = Location{URL: "https://x/a", Param: "id", Method: "POST"} },
	}
	for name, mut := range variants {
		got := fp(t, mut)
		if prev, dup := seen[got]; dup {
			t.Errorf("%q and %q share a fingerprint", name, prev)
		}
		seen[got] = name
	}
}

func TestCVSS3BaseScore(t *testing.T) {
	// Reference scores as published by NVD / the FIRST calculator for these vectors.
	cases := map[string]float64{
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H": 9.8,
		"CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H": 9.8,
		"CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H": 10.0,
		"CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H": 9.9,
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:H/A:H": 9.6,
		"CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:C/C:H/I:H/A:H": 9.1,
		"CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H": 8.8,
		"CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H": 8.8,
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H": 8.8,
		"CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H": 8.1,
		"CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H": 7.8,
		"CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H": 7.8,
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N": 7.5,
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H": 7.5,
		"CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:H/A:H": 7.4,
		"CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H": 7.2,
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N": 6.5,
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N": 6.1,
		"CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:N": 5.4,
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N": 5.3,
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N": 4.3,
		"CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N": 1.8,
		"CVSS:3.1/AV:P/AC:H/PR:H/UI:R/S:U/C:N/I:N/A:L": 1.6, // the lowest non-zero score
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N": 0.0,
		// Temporal and environmental metrics after the base ones are ignored.
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/E:P/RL:O/RC:C": 9.8,
	}
	for vector, want := range cases {
		got, err := CVSS3BaseScore(vector)
		if err != nil || got != want {
			t.Errorf("CVSS3BaseScore(%s) = %v, %v; want %v", vector, got, err, want)
		}
	}
	for _, bad := range []string{
		"", "AV:N/AC:M/Au:N/C:N/I:P/A:P", // v2
		"CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H",          // a metric missing
		"CVSS:3.1/AV:X/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",      // unknown value
		"CVSS:3.1/AV:N/AV:L/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", // repeated metric
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:X/C:H/I:H/A:H",
		"CVSS:3.1/AVN/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
	} {
		if score, err := CVSS3BaseScore(bad); err == nil {
			t.Errorf("CVSS3BaseScore(%q) = %v, want an error (never a guessed score)", bad, score)
		}
	}
}

func TestImageName(t *testing.T) {
	cases := map[string]string{
		"reg.io/app/api:abc":             "reg.io/app/api",
		"reg.io/app/api@sha256:00":       "reg.io/app/api",
		"reg.io/app/api:abc@sha256:00":   "reg.io/app/api",
		"localhost:5000/app/api":         "localhost:5000/app/api", // a registry port is not a tag
		"localhost:5000/app/api:v1":      "localhost:5000/app/api",
		"alpine":                         "alpine",
		"alpine:3.20":                    "alpine",
		"":                               "",
		"asia-docker.pkg.dev/p/r/web:1a": "asia-docker.pkg.dev/p/r/web",
	}
	for in, want := range cases {
		if got := ImageName(in); got != want {
			t.Errorf("ImageName(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestDedupeKeepsMostSevere(t *testing.T) {
	low, high := valid(), valid()
	low.Severity, high.Severity = SeverityLow, SeverityHigh
	other := valid()
	other.ID = "CVE-2024-0002"
	for _, f := range []*Finding{&low, &high, &other} {
		if err := f.Normalize(); err != nil {
			t.Fatal(err)
		}
	}
	got := Dedupe([]Finding{low, other, high})
	if len(got) != 2 || got[0].Severity != SeverityHigh || got[1].ID != "CVE-2024-0002" {
		t.Fatalf("Dedupe = %+v", got)
	}
}

func TestFinalizeDerivesCheckRuns(t *testing.T) {
	r := NewResult("trivy", StageSource)
	r.Add(Finding{Check: "sca.vuln", ID: "CVE-1", Kind: KindVuln, Severity: SeverityHigh, Title: "x", Location: Location{Package: "a"}})
	r.SetCheck("iac.misconfig", CheckNotApplicable, "no IaC files")
	if err := r.Finalize([]string{"sca.vuln", "secret.files", "iac.misconfig"}); err != nil {
		t.Fatal(err)
	}
	got := map[string]CheckRun{}
	for _, c := range r.Checks {
		got[c.ID] = c
	}
	if got["sca.vuln"].Status != CheckFail || got["sca.vuln"].Findings != 1 {
		t.Errorf("sca.vuln = %+v, want fail with 1 finding", got["sca.vuln"])
	}
	if got["secret.files"].Status != CheckPass {
		t.Errorf("secret.files = %+v, want pass (it ran and found nothing)", got["secret.files"])
	}
	if got["iac.misconfig"].Status != CheckNotApplicable {
		t.Errorf("iac.misconfig = %+v, want the explicit status kept", got["iac.misconfig"])
	}
	if r.Findings[0].Provider != "trivy" || r.Findings[0].Fingerprint == "" {
		t.Errorf("finding not stamped and normalised: %+v", r.Findings[0])
	}
}

func TestFinalizeRejectsUndeclaredCheckAndFixesContradiction(t *testing.T) {
	r := NewResult("p", StageSource)
	r.Add(Finding{Check: "not.declared", ID: "x", Kind: KindSAST, Severity: SeverityLow, Title: "x"})
	if err := r.Finalize([]string{"sast.semgrep"}); err == nil {
		t.Fatal("a finding for an undeclared check must be an error")
	}

	r = NewResult("p", StageSource)
	r.SetCheck("sast.semgrep", CheckPass, "")
	r.Add(Finding{Check: "sast.semgrep", ID: "x", Kind: KindSAST, Severity: SeverityLow, Title: "x"})
	if err := r.Finalize(nil); err != nil {
		t.Fatal(err)
	}
	if r.Checks[0].Status != CheckFail {
		t.Fatal("a check marked pass that has findings must become fail")
	}
}

func TestResultFileRoundTripAndSchemaGuard(t *testing.T) {
	dir := t.TempDir()
	r := NewResult("gitleaks", StageSource)
	r.Tool = &ToolInfo{Name: "gitleaks", Version: "8.30.1", Digest: "sha256:00"}
	r.Add(Finding{Check: "secret.history", ID: "github-pat", Kind: KindSecret, Severity: SeverityCritical, Title: "토큰", Location: Location{Path: "a.env", Line: 2}})
	if err := r.Finalize([]string{"secret.history"}); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(dir, "results", "gitleaks.json")
	if err := r.WriteFile(file); err != nil {
		t.Fatal(err)
	}
	back, err := ReadResult(file)
	if err != nil {
		t.Fatal(err)
	}
	if back.Provider != "gitleaks" || len(back.Findings) != 1 || back.Findings[0].Fingerprint != r.Findings[0].Fingerprint {
		t.Fatalf("round trip changed the result: %+v", back)
	}
	if left, _ := filepath.Glob(filepath.Join(dir, "results", ".result-*")); len(left) != 0 {
		t.Fatalf("temporary files left behind: %v", left)
	}

	for name, body := range map[string]string{
		"other schema": `{"schema":"secgate.result/v2","provider":"x","stage":"source","status":"ok"}`,
		"no provider":  `{"schema":"secgate.result/v1","stage":"source","status":"ok"}`,
		"bad stage":    `{"schema":"secgate.result/v1","provider":"x","stage":"nowhere","status":"ok"}`,
		"bad status":   `{"schema":"secgate.result/v1","provider":"x","stage":"source","status":"fine"}`,
		"skip no why":  `{"schema":"secgate.result/v1","provider":"x","stage":"source","status":"skipped"}`,
		"skip bad why": `{"schema":"secgate.result/v1","provider":"x","stage":"source","status":"skipped","skip":"lazy"}`,
		"bad finding":  `{"schema":"secgate.result/v1","provider":"x","stage":"source","status":"ok","findings":[{"id":"a"}]}`,
		"not json":     `{`,
	} {
		bad := filepath.Join(dir, "bad.json")
		if err := os.WriteFile(bad, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := ReadResult(bad); err == nil {
			t.Errorf("%s: ReadResult accepted it", name)
		}
	}
}

// TestReadRegular: a result is read only from a regular file within the bound.
func TestReadRegular(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "r.json")
	if err := os.WriteFile(file, []byte("12345"), 0o600); err != nil {
		t.Fatal(err)
	}
	if data, err := ReadRegular(file, 5); err != nil || string(data) != "12345" {
		t.Fatalf("control: %q, %v", data, err)
	}
	if _, err := ReadRegular(file, 4); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("a file above the bound: %v", err)
	}
	if _, err := ReadRegular(dir, 1<<20); err == nil || !strings.Contains(err.Error(), "not a regular file") {
		t.Fatalf("a folder: %v", err)
	}
	link := filepath.Join(dir, "link.json")
	if err := os.Symlink(file, link); err != nil {
		t.Skipf("cannot make a symbolic link here (privilege?): %v", err)
	}
	if _, err := ReadRegular(link, 1<<20); err == nil || !strings.Contains(err.Error(), "not a regular file") {
		t.Fatalf("a link: %v", err)
	}
}

func TestLocationString(t *testing.T) {
	cases := map[string]Location{
		"GET https://x/a (id)":             {URL: "https://x/a", Method: "GET", Param: "id"},
		"lodash@4.17.15 — web/lock.json":   {Package: "lodash", Version: "4.17.15", Path: "web/lock.json"},
		"openssl@3 — reg/api:1 › usr/lib":  {Package: "openssl", Version: "3", Image: "reg/api:1", Path: "usr/lib"},
		"infra/main.tf:12 (google_x.y)":    {Path: "infra/main.tf", Line: 12, Resource: "google_x.y"},
		"reg/api:1":                        {Image: "reg/api:1"},
		"projects/p/serviceAccounts/x":     {Resource: "projects/p/serviceAccounts/x"},
		"":                                 {},
		"Dockerfile":                       {Path: "Dockerfile"},
		"POST https://x/b":                 {URL: "https://x/b", Method: "POST"},
		"minimist — svc/Cargo.lock":        {Package: "minimist", Path: "svc/Cargo.lock"},
		"a.rs:3":                           {Path: "a.rs", Line: 3},
		"https://x/c":                      {URL: "https://x/c"},
		"pkg":                              {Package: "pkg"},
		"bucket-a":                         {Resource: "bucket-a"},
		"x.tf (r)":                         {Path: "x.tf", Resource: "r"},
		"https://x/d (q)":                  {URL: "https://x/d", Param: "q"},
		"zlib@1.2 — img":                   {Package: "zlib", Version: "1.2", Image: "img"},
		"busybox — alpine:3.10 › bin":      {Package: "busybox", Image: "alpine:3.10", Path: "bin"},
		"app/server.js:8":                  {Path: "app/server.js", Line: 8, EndLine: 9},
		"DELETE https://x/e (roomId)":      {URL: "https://x/e", Method: "DELETE", Param: "roomId"},
		".github/workflows/ci.yml:11":      {Path: ".github/workflows/ci.yml", Line: 11},
		"config/settings.env:2":            {Path: "config/settings.env", Line: 2},
		"time@0.1.43 — svc/Cargo.lock":     {Package: "time", Version: "0.1.43", Path: "svc/Cargo.lock", Fixed: ">=0.2.23"},
		"infra/main.tf (google_compute.x)": {Path: "infra/main.tf", Resource: "google_compute.x"},
	}
	for want, loc := range cases {
		if got := loc.String(); got != want {
			t.Errorf("Location%+v.String() = %q, want %q", loc, got, want)
		}
	}
}

// Every kind a finding may carry is known, and a hole in the examination is one of them: it is reported and
// judged like a weakness.
func TestKinds(t *testing.T) {
	for _, k := range []Kind{KindVuln, KindSecret, KindSAST, KindIaC, KindCI, KindDAST, KindRedTeam, KindSupplyChain, KindPosture, KindConfig, KindCoverage, KindGap} {
		if !k.Valid() {
			t.Errorf("kind %q is not accepted", k)
		}
	}
	if len(kinds) != 12 {
		t.Errorf("%d kinds are known: a new one needs a place in this test", len(kinds))
	}
	gap := Finding{Provider: "trivy", Check: "iac.misconfig", ID: "gap.iac-unparsed", Kind: KindGap, Severity: SeverityHigh, Title: "읽지 못한 파일", Location: Location{Path: "infra/main.tf"}}
	if err := gap.Normalize(); err != nil {
		t.Fatalf("a gap finding was rejected: %v", err)
	}
}
