package policy

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/seraphicness/secgate/internal/core"
)

func TestNewBaseline(t *testing.T) {
	trivy := run(t, "trivy",
		finding(id("CVE-2024-0002"), severity(core.SeverityCritical)),
		finding(),
		// A credential found by a scanner of files is as little part of a baseline as one found in the history,
		// whatever severity it carries.
		leak(id("aws-access-key"), severity(core.SeverityInfo)),
	)
	semgrep := failedRun(t, "semgrep", finding(kind(core.KindSAST), id("rule.x"), place(core.Location{Path: "src/a.go", Line: 3})))
	// The same rule further down in the same file: another finding, which the entries show the same way.
	again := targeted(run(t, "semgrep", finding(kind(core.KindSAST), id("rule.x"), place(core.Location{Path: "src/a.go", Line: 7}))), core.StageSource, "again")
	gitleaks := run(t, "gitleaks", leak())
	zap := run(t, "zap", finding(kind(core.KindDAST), id("10038"), place(core.Location{URL: "https://staging.example.com/v1/users?id=1", Method: "GET"})))
	nowhere := run(t, "repo", finding(kind(core.KindPosture), id("branch-protection"), place(core.Location{})))
	// The same problem in two builds of one image: one fingerprint, two places.
	build := func(tag string) *core.Result {
		res := run(t, "imgscan", finding(kind(core.KindIaC), id("root-user"), place(core.Location{Image: "registry.example.com/app/api:" + tag})))
		return targeted(res, core.StageArtifact, "api-"+tag)
	}

	at := time.Date(2026, 6, 15, 21, 30, 15, 987654321, time.FixedZone("KST", 9*60*60))
	results := []*core.Result{zap, build("2"), gitleaks, trivy, build("1"), semgrep, again, nowhere}
	b, err := NewBaseline(results, at)
	if err != nil {
		t.Fatal(err)
	}
	if b.Schema != BaselineSchema || !b.CreatedAt.Equal(time.Date(2026, 6, 15, 12, 30, 15, 0, time.UTC)) || b.CreatedAt.Location() != time.UTC {
		t.Errorf("schema %q, createdAt %v; want the moment in UTC, to the second", b.Schema, b.CreatedAt)
	}
	var got []string
	for _, e := range b.Entries {
		got = append(got, e.Provider+" "+e.ID+" "+e.Where)
	}
	want := []string{
		"imgscan root-user registry.example.com/app/api:1",
		"repo branch-protection ",
		"semgrep rule.x src/a.go",
		"semgrep rule.x src/a.go",
		"trivy CVE-2024-0001 web/package-lock.json",
		"trivy CVE-2024-0002 web/package-lock.json",
		"zap 10038 https://staging.example.com/v1/users?id=1",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("entries:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	for _, r := range results {
		for _, f := range r.Findings {
			listed := false
			for _, e := range b.Entries {
				listed = listed || e.Fingerprint == f.Fingerprint
			}
			if listed != (f.Kind != core.KindSecret) {
				t.Errorf("%s/%s (%s): listed = %v", f.Provider, f.ID, f.Kind, listed)
			}
		}
	}

	// The same findings give the same file, whatever order the results come in.
	first, err := b.Encode()
	if err != nil {
		t.Fatal(err)
	}
	other, err := NewBaseline([]*core.Result{nowhere, again, semgrep, build("1"), trivy, gitleaks, build("2"), zap}, at)
	if err != nil {
		t.Fatal(err)
	}
	if second, _ := other.Encode(); string(second) != string(first) {
		t.Errorf("two baselines of the same findings differ:\n%s\n%s", first, second)
	}

	// What the baseline lists is what the gate then lets through — and the credentials it left out still block.
	d := Judge(Input{Config: policyWith(), Results: results, Baseline: b, Now: now})
	if n := d.Counts.Outcomes[OutcomeBaselined].Total; n != 8 || d.Counts.Outcomes[OutcomeBlock].Total != 2 || d.Counts.Total != 10 {
		t.Errorf("judged with its own baseline: %+v", d.Counts)
	}
	for _, f := range d.Findings {
		if (f.Outcome == OutcomeBlock) != (f.Finding.Kind == core.KindSecret) {
			t.Errorf("%s/%s (%s): %s", f.Finding.Provider, f.Finding.ID, f.Finding.Kind, f.Outcome)
		}
	}

	// No findings: a baseline that is valid and empty.
	empty, err := NewBaseline([]*core.Result{run(t, "scan"), gitleaks}, now)
	if err != nil || empty.Entries == nil || len(empty.Entries) != 0 {
		t.Fatalf("NewBaseline without findings to list = %+v, %v", empty, err)
	}
	text, err := empty.Encode()
	if err != nil || !strings.Contains(string(text), `"entries": []`) {
		t.Errorf("an empty baseline is written as %s (%v)", text, err)
	}
	if _, err := ParseBaseline(text); err != nil {
		t.Errorf("an empty baseline written by Encode is not read back: %v", err)
	}
}

func TestNewBaselineRefusesWhatItCannotList(t *testing.T) {
	odd := func(change func(*core.Finding)) *core.Result {
		res := run(t, "scan", finding())
		change(&res.Findings[0])
		return res
	}
	cases := map[string]struct {
		results []*core.Result
		at      time.Time
	}{
		"no moment":                         {[]*core.Result{run(t, "scan", finding())}, time.Time{}},
		"a nil result":                      {[]*core.Result{run(t, "scan"), nil}, now},
		"a finding with an unknown kind":    {[]*core.Result{odd(func(f *core.Finding) { f.Kind = "bug" })}, now},
		"a finding without an id":           {[]*core.Result{odd(func(f *core.Finding) { f.ID = "" })}, now},
		"a fingerprint of another shape":    {[]*core.Result{odd(func(f *core.Finding) { f.Fingerprint = "custom-identity" })}, now},
		"a fingerprint in upper case":       {[]*core.Result{odd(func(f *core.Finding) { f.Fingerprint = strings.Repeat("AB", 12) })}, now},
		"a malformed finding after a valid": {[]*core.Result{run(t, "other", finding()), odd(func(f *core.Finding) { f.Severity = "" })}, now},
	}
	for name, c := range cases {
		if b, err := NewBaseline(c.results, c.at); err == nil || b != nil {
			t.Errorf("%s: NewBaseline = %+v, %v; want an error and no baseline", name, b, err)
		}
	}
	// A credential is left out before its fingerprint is looked at: it is not what makes a baseline fail.
	secret := run(t, "gitleaks", leak())
	secret.Findings[0].Fingerprint = "custom-identity"
	if b, err := NewBaseline([]*core.Result{secret}, now); err != nil || len(b.Entries) != 0 {
		t.Errorf("a credential with a fingerprint of another shape: %+v, %v", b, err)
	}
}

func TestBaselineFileFormat(t *testing.T) {
	res := run(t, "trivy", finding())
	fp := res.Findings[0].Fingerprint
	b, err := NewBaseline([]*core.Result{res}, now)
	if err != nil {
		t.Fatal(err)
	}
	text, err := b.Encode()
	if err != nil {
		t.Fatal(err)
	}
	want := fmt.Sprintf(`{
  "schema": "secgate.baseline/v1",
  "createdAt": "2026-06-15T12:00:00Z",
  "entries": [
    {
      "fingerprint": "%s",
      "provider": "trivy",
      "id": "CVE-2024-0001",
      "where": "web/package-lock.json"
    }
  ]
}
`, fp)
	if string(text) != want {
		t.Errorf("the baseline is written as\n%s\nwant\n%s", text, want)
	}
	back, err := ParseBaseline(text)
	if err != nil {
		t.Fatal(err)
	}
	if again, _ := back.Encode(); string(again) != want {
		t.Errorf("the baseline does not survive being read and written:\n%s", again)
	}

	// From a file.
	dir := t.TempDir()
	path := filepath.Join(dir, "baseline.json")
	if err := os.WriteFile(path, text, 0o600); err != nil {
		t.Fatal(err)
	}
	fromFile, err := ReadBaseline(path)
	if err != nil || len(fromFile.Entries) != 1 || fromFile.Entries[0].Fingerprint != fp {
		t.Fatalf("ReadBaseline = %+v, %v", fromFile, err)
	}
	d := Judge(Input{Config: policyWith(), Results: []*core.Result{res}, Baseline: fromFile, Now: now})
	if d.Verdict != VerdictPass || one(t, d).Outcome != OutcomeBaselined {
		t.Errorf("judged with the baseline read from a file: verdict %s, %s", d.Verdict, one(t, d).Outcome)
	}

	// A file that is not there is an error — never "no baseline", which would look the same as a deliberate one.
	for name, p := range map[string]string{"missing file": filepath.Join(dir, "nope.json"), "a folder": dir} {
		if b, err := ReadBaseline(p); err == nil || b != nil {
			t.Errorf("%s: ReadBaseline = %+v, %v; want an error", name, b, err)
		}
	}
	// An error names the file.
	bad := filepath.Join(dir, "bad.json")
	if err := os.WriteFile(bad, []byte(`{"schema":"secgate.baseline/v2"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadBaseline(bad); err == nil || !mentions(err.Error(), "bad.json", "secgate.baseline/v2") {
		t.Errorf("the error does not name the file and the fault: %v", err)
	}
	// A baseline put together in memory without a list of entries is written with an empty list — the form
	// the reader accepts — and never with "null".
	text, err = (&Baseline{Schema: BaselineSchema, CreatedAt: now}).Encode()
	if err != nil || !strings.Contains(string(text), `"entries": []`) {
		t.Errorf("a baseline without a list of entries is written as %s (%v)", text, err)
	}
	if _, err := ParseBaseline(text); err != nil {
		t.Errorf("a baseline without a list of entries is not read back: %v", err)
	}
	// What cannot be written is an error, not half a file.
	if text, err := (&Baseline{Schema: BaselineSchema, CreatedAt: time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC)}).Encode(); err == nil {
		t.Errorf("a baseline with a date that cannot be written gave %s", text)
	}
	// An invalid baseline is not written either.
	b.Entries = append(b.Entries, b.Entries[0])
	if text, err := b.Encode(); err == nil {
		t.Errorf("a baseline with a repeated entry was written: %s", text)
	}
}

func TestBaselineReaderIsStrict(t *testing.T) {
	// Two values of the form of a fingerprint, put together here so that the source holds no long hex string.
	a, b := strings.Repeat("0a1b2c3d", 3), strings.Repeat("4e5f6071", 3)
	entry := func(fp string) string {
		return fmt.Sprintf(`{"fingerprint":%q,"provider":"trivy","id":"CVE-2024-0001","where":"web/package-lock.json"}`, fp)
	}
	file := func(entries ...string) string {
		return `{"schema":"secgate.baseline/v1","createdAt":"2026-05-15T12:00:00Z","entries":[` + strings.Join(entries, ",") + `]}`
	}

	good := map[string]string{
		"no entries":             file(),
		"one entry":              file(entry(a)),
		"two entries":            file(entry(a), entry(b)),
		"indented, with newline": "{\n  \"schema\": \"secgate.baseline/v1\",\n  \"createdAt\": \"2026-05-15T12:00:00+09:00\",\n  \"entries\": []\n}\n",
		// A finding without a place has an empty "where".
		"entry without a place": file(`{"fingerprint":"` + a + `","provider":"repo","id":"branch-protection","where":""}`),
		"entry without where":   file(`{"fingerprint":"` + a + `","provider":"repo","id":"branch-protection"}`),
		// Not sorted: order is for the reader's eyes.
		"entries in another order": file(entry(b), entry(a)),
	}
	for name, text := range good {
		if _, err := ParseBaseline([]byte(text)); err != nil {
			t.Errorf("%s: refused: %v", name, err)
		}
	}

	bad := map[string]string{
		"empty file":                     "",
		"only white space":               "  \n",
		"not JSON":                       "schema: secgate.baseline/v1",
		"a list":                         "[]",
		"null":                           "null",
		"a string":                       `"secgate.baseline/v1"`,
		"cut short":                      file(entry(a))[:60],
		"cut inside the entries":         strings.TrimSuffix(file(entry(a), entry(b)), "]}"),
		"no schema":                      `{"createdAt":"2026-05-15T12:00:00Z","entries":[]}`,
		"empty schema":                   `{"schema":"","createdAt":"2026-05-15T12:00:00Z","entries":[]}`,
		"a later version":                `{"schema":"secgate.baseline/v2","createdAt":"2026-05-15T12:00:00Z","entries":[]}`,
		"the schema of a result":         `{"schema":"secgate.result/v1","createdAt":"2026-05-15T12:00:00Z","entries":[]}`,
		"schema in another case":         `{"schema":"SECGATE.BASELINE/V1","createdAt":"2026-05-15T12:00:00Z","entries":[]}`,
		"no date":                        `{"schema":"secgate.baseline/v1","entries":[]}`,
		"the zero date":                  `{"schema":"secgate.baseline/v1","createdAt":"0001-01-01T00:00:00Z","entries":[]}`,
		"a date that is only a day":      `{"schema":"secgate.baseline/v1","createdAt":"2026-05-15","entries":[]}`,
		"a date that is a number":        `{"schema":"secgate.baseline/v1","createdAt":1781179200,"entries":[]}`,
		"no entries at all":              `{"schema":"secgate.baseline/v1","createdAt":"2026-05-15T12:00:00Z"}`,
		"entries: null":                  `{"schema":"secgate.baseline/v1","createdAt":"2026-05-15T12:00:00Z","entries":null}`,
		"entries: an object":             `{"schema":"secgate.baseline/v1","createdAt":"2026-05-15T12:00:00Z","entries":{}}`,
		"entries: fingerprints only":     file(`"` + a + `"`),
		"an entry that is null":          file(entry(a), "null"),
		"an entry without a fingerprint": file(`{"provider":"trivy","id":"CVE-2024-0001","where":"x"}`),
		"an empty fingerprint":           file(entry("")),
		"a short fingerprint":            file(entry(a[:23])),
		"a long fingerprint":             file(entry(a + "0")),
		"a fingerprint in upper case":    file(entry(strings.ToUpper(a))),
		"a fingerprint with a space":     file(entry(" " + a[:23])),
		"a fingerprint that is a glob":   file(entry(strings.Repeat("*", 24))),
		"an entry without a provider":    file(`{"fingerprint":"` + a + `","id":"CVE-2024-0001","where":"x"}`),
		"a provider with a space":        file(`{"fingerprint":"` + a + `","provider":" trivy","id":"CVE-2024-0001","where":"x"}`),
		"an entry without an id":         file(`{"fingerprint":"` + a + `","provider":"trivy","where":"x"}`),
		"an id that is only white space": file(`{"fingerprint":"` + a + `","provider":"trivy","id":" ","where":"x"}`),
		"the same entry twice":           file(entry(a), entry(a)),
		"the same fingerprint twice":     file(entry(a), entry(b), `{"fingerprint":"`+a+`","provider":"other","id":"other","where":"y"}`),
		"an unknown key":                 `{"schema":"secgate.baseline/v1","createdAt":"2026-05-15T12:00:00Z","entries":[],"comment":"x"}`,
		"an unknown key in an entry":     file(`{"fingerprint":"` + a + `","provider":"trivy","id":"CVE-2024-0001","where":"x","severity":"low"}`),
		"a misspelt key":                 `{"schema":"secgate.baseline/v1","createdAt":"2026-05-15T12:00:00Z","entires":[]}`,
		"a second document":              file(entry(a)) + "\n" + file(entry(b)),
		"something after the document":   file(entry(a)) + " x",
		"a number as fingerprint":        file(`{"fingerprint":1234,"provider":"trivy","id":"x","where":"x"}`),
	}
	for name, text := range bad {
		b, err := ParseBaseline([]byte(text))
		if err == nil || b != nil {
			t.Errorf("%s: read as %+v, %v; want an error and no baseline", name, b, err)
		}
	}

	// Every fault is found, and the first ones are spelled out.
	var many []string
	for i := 0; i < 15; i++ {
		many = append(many, entry(fmt.Sprintf("%023dx", i)))
	}
	_, err := ParseBaseline([]byte(file(many...)))
	if err == nil || !mentions(err.Error(), "15개", "entries[0]", "entries[9]", "외 5개") || strings.Contains(err.Error(), "entries[10]") {
		t.Errorf("the error for 15 bad entries: %v", err)
	}
	// A repeated entry is named with the place of the first.
	_, err = ParseBaseline([]byte(file(entry(a), entry(b), entry(a))))
	if err == nil || !mentions(err.Error(), "entries[2]", "entries[0]", a) {
		t.Errorf("the error for a repeated entry: %v", err)
	}
}

// A baseline handed to Judge in memory is held to the standard of one read from a file.
func TestJudgeRefusesAnInvalidBaseline(t *testing.T) {
	res := run(t, "trivy", finding())
	fp := res.Findings[0].Fingerprint
	valid := func() *Baseline { return baselineOf(fp) }
	cases := map[string]func(*Baseline){
		"another schema":       func(b *Baseline) { b.Schema = "secgate.baseline/v2" },
		"no schema":            func(b *Baseline) { b.Schema = "" },
		"no date":              func(b *Baseline) { b.CreatedAt = time.Time{} },
		"a repeated entry":     func(b *Baseline) { b.Entries = append(b.Entries, b.Entries[0]) },
		"a malformed entry":    func(b *Baseline) { b.Entries[0].Fingerprint = "*" },
		"an entry of nothing":  func(b *Baseline) { b.Entries = append(b.Entries, BaselineEntry{}) },
		"an entry with no id":  func(b *Baseline) { b.Entries[0].ID = "" },
		"an entry no provider": func(b *Baseline) { b.Entries[0].Provider = "" },
	}
	for name, breakIt := range cases {
		b := valid()
		breakIt(b)
		d := Judge(Input{Config: policyWith(), Results: []*core.Result{res}, Baseline: b, Now: now})
		if d.Verdict != VerdictError || !strings.Contains(strings.Join(d.Errors, "\n"), "기준선") {
			t.Errorf("%s: verdict %s, errors %v; want an error about the baseline", name, d.Verdict, d.Errors)
		}
		// And it covers nothing: the finding it lists is judged as if there were no baseline.
		if got := one(t, d); got.Outcome != OutcomeBlock {
			t.Errorf("%s: the finding got %s under an invalid baseline, want block", name, got.Outcome)
		}
	}
	if d := Judge(Input{Config: policyWith(), Results: []*core.Result{res}, Baseline: valid(), Now: now}); d.Verdict != VerdictPass {
		t.Errorf("the valid baseline: verdict %s (errors %v)", d.Verdict, d.Errors)
	}
	// A baseline without entries is valid in memory: it covers nothing.
	none := &Baseline{Schema: BaselineSchema, CreatedAt: now}
	if d := Judge(Input{Config: policyWith(), Results: []*core.Result{res}, Baseline: none, Now: now}); d.Verdict != VerdictBlocked || len(d.Errors) != 0 {
		t.Errorf("a baseline without entries: verdict %s (errors %v)", d.Verdict, d.Errors)
	}
}
