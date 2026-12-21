package policy

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/seraphicness/secgate/internal/config"
	"github.com/seraphicness/secgate/internal/core"
)

// store writes a result where a run would have put it.
func store(t *testing.T, dir, name string, res *core.Result) {
	t.Helper()
	if err := res.WriteFile(filepath.Join(dir, name)); err != nil {
		t.Fatal(err)
	}
}

func put(t *testing.T, dir, name, content string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestLoadResults(t *testing.T) {
	dir := t.TempDir()
	store(t, dir, "trivy.json", run(t, "trivy", finding()))
	store(t, dir, "gitleaks.json", failedRun(t, "gitleaks", leak()))
	store(t, dir, "imgscan--api.json", targeted(run(t, "imgscan"), core.StageArtifact, "api"))
	store(t, dir, "zap.json", skippedRun(t, "zap", core.SkipNotApplicable))
	// The extension decides, in whatever case it is written.
	store(t, dir, "SEMGREP.JSON", run(t, "semgrep"))
	// Not result files: left alone, whatever is in them.
	put(t, dir, "notes.txt", "not a result")
	put(t, dir, ".result-123.tmp", "{ half a result")
	put(t, dir, "json", "{")
	if err := os.Mkdir(filepath.Join(dir, "logs"), 0o755); err != nil {
		t.Fatal(err)
	}
	put(t, filepath.Join(dir, "logs"), "nested.json", "{ results are not looked for in sub-folders")

	results, err := LoadResults(dir)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, r := range results {
		got = append(got, r.Provider+":"+string(r.Status))
	}
	// In the order of the file names.
	want := "semgrep:ok gitleaks:error imgscan:ok trivy:ok zap:skipped"
	if strings.Join(got, " ") != want {
		t.Errorf("loaded %q, want %q", strings.Join(got, " "), want)
	}
	for _, r := range results {
		if r.Provider == "gitleaks" && (len(r.Findings) != 1 || r.Findings[0].Fingerprint == "") {
			t.Errorf("the findings of a failed run were not loaded: %+v", r.Findings)
		}
	}

	// An empty folder is not the loader's error: the judgement calls it what it is.
	empty := t.TempDir()
	results, err = LoadResults(empty)
	if err != nil || results == nil || len(results) != 0 {
		t.Fatalf("LoadResults of an empty folder = %v, %v", results, err)
	}
	if d := Judge(Input{Config: policyWith(), Results: results, Now: now}); d.Verdict != VerdictError {
		t.Errorf("an empty results folder judged: verdict %s, want error", d.Verdict)
	}
}

func TestLoadResultsSkipsNothing(t *testing.T) {
	valid := func(t *testing.T) string {
		dir := t.TempDir()
		store(t, dir, "a.json", run(t, "alpha"))
		store(t, dir, "z.json", run(t, "zeta"))
		return dir
	}
	bad := map[string]string{
		"not JSON":             "{",
		"an empty file":        "",
		"another schema":       `{"schema":"secgate.result/v2","provider":"x","stage":"source","status":"ok"}`,
		"no schema":            `{"provider":"x","stage":"source","status":"ok"}`,
		"no provider":          `{"schema":"secgate.result/v1","stage":"source","status":"ok"}`,
		"an unknown stage":     `{"schema":"secgate.result/v1","provider":"x","stage":"nowhere","status":"ok"}`,
		"an unknown status":    `{"schema":"secgate.result/v1","provider":"x","stage":"source","status":"fine"}`,
		"a skip with no cause": `{"schema":"secgate.result/v1","provider":"x","stage":"source","status":"skipped"}`,
		"a malformed finding":  `{"schema":"secgate.result/v1","provider":"x","stage":"source","status":"ok","findings":[{"id":"a"}]}`,
		"a baseline":           `{"schema":"secgate.baseline/v1","createdAt":"2026-05-15T12:00:00Z","entries":[]}`,
		"a decision":           `{"schema":"secgate.decision/v1","verdict":"pass"}`,
		"two results":          `{"schema":"secgate.result/v1","provider":"x","stage":"source","status":"ok"}{"schema":"secgate.result/v1","provider":"y","stage":"source","status":"ok"}`,
	}
	for name, content := range bad {
		dir := valid(t)
		put(t, dir, "m.json", content)
		results, err := LoadResults(dir)
		if err == nil || results != nil {
			t.Errorf("%s: LoadResults = %d results, %v; want an error and no results at all", name, len(results), err)
			continue
		}
		if !mentions(err.Error(), "m.json", "1개") {
			t.Errorf("%s: the error does not name the file: %v", name, err)
		}
	}

	// A result file that cannot be read at all — here: a folder that carries the name of one.
	dir := valid(t)
	if err := os.Mkdir(filepath.Join(dir, "trivy.json"), 0o755); err != nil {
		t.Fatal(err)
	}
	if results, err := LoadResults(dir); err == nil || results != nil || !strings.Contains(err.Error(), "trivy.json") {
		t.Errorf("an unreadable result: LoadResults = %v, %v", results, err)
	}

	// Every bad file is named, not only the first.
	dir = valid(t)
	put(t, dir, "b.json", "{")
	put(t, dir, "y.json", `{"schema":"other"}`)
	if _, err := LoadResults(dir); err == nil || !mentions(err.Error(), "b.json", "y.json", "2개") {
		t.Errorf("two bad files: %v", err)
	}

	// A folder that is not there, or is not a folder.
	missing := filepath.Join(t.TempDir(), "results")
	if results, err := LoadResults(missing); err == nil || results != nil {
		t.Errorf("a missing folder: LoadResults = %v, %v", results, err)
	}
	file := filepath.Join(t.TempDir(), "results")
	if err := os.WriteFile(file, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if results, err := LoadResults(file); err == nil || results != nil {
		t.Errorf("a file instead of a folder: LoadResults = %v, %v", results, err)
	}
	if results, err := LoadResults(""); err == nil || results != nil {
		t.Errorf("no folder named: LoadResults = %v, %v", results, err)
	}
}

// From the files of a run to the decision, the way the gate command will go.
func TestLoadThenJudge(t *testing.T) {
	dir := t.TempDir()
	store(t, dir, "trivy.json", run(t, "trivy",
		finding(), // exempted below
		finding(id("CVE-2024-0002"), severity(core.SeverityMedium)),
		finding(id("CVE-2024-0003"), fix(core.Bool(false))),
	))
	store(t, dir, "gitleaks.json", run(t, "gitleaks"))
	store(t, dir, "semgrep.json", failedRun(t, "semgrep", finding(kind(core.KindSAST), id("rule.x"), severity(core.SeverityLow))))
	store(t, dir, "codeql.json", skippedRun(t, "codeql", core.SkipNotApplicable))

	cfg := policyWith(lenient, func(p *config.Policy) {
		p.Required = []string{"gitleaks", "trivy"}
		p.Optional = []string{"semgrep"}
		p.Ignore = []config.IgnoreRule{rule()}
	})
	results, err := LoadResults(dir)
	if err != nil {
		t.Fatal(err)
	}
	in := Input{Config: cfg, Results: results, Expected: []string{"codeql", "gitleaks", "semgrep", "trivy"}, Now: now}
	d := Judge(in)
	if d.Verdict != VerdictPass || d.ExitCode() != 0 || len(d.Errors) != 0 {
		t.Fatalf("verdict %s, errors %v; want pass", d.Verdict, d.Errors)
	}
	c := d.Counts.Outcomes
	if c[OutcomeIgnored].Total != 1 || c[OutcomeWarn].Total != 2 || c[OutcomeRecord].Total != 1 || c[OutcomeBlock].Total != 0 {
		t.Errorf("counts = %+v", d.Counts)
	}
	if len(d.ProviderProblems) != 1 || d.ProviderProblems[0].Provider != "semgrep" || d.ProviderProblems[0].Outcome != OutcomeWarn {
		t.Errorf("provider problems = %+v", d.ProviderProblems)
	}

	// The same files, with the scanner for credentials required and its result gone.
	if err := os.Remove(filepath.Join(dir, "gitleaks.json")); err != nil {
		t.Fatal(err)
	}
	if results, err = LoadResults(dir); err != nil {
		t.Fatal(err)
	}
	in.Results = results
	if d := Judge(in); d.Verdict != VerdictBlocked || len(problemOf(d, "gitleaks")) != 1 {
		t.Errorf("a required result removed: verdict %s, problems %+v", d.Verdict, d.ProviderProblems)
	}

	// A second file for the same run: nothing says which one to believe.
	store(t, dir, "gitleaks.json", run(t, "gitleaks"))
	store(t, dir, "gitleaks-copy.json", run(t, "gitleaks", leak()))
	if results, err = LoadResults(dir); err != nil {
		t.Fatal(err)
	}
	in.Results = results
	if d := Judge(in); d.Verdict != VerdictError || d.ExitCode() != 2 {
		t.Errorf("two files for one run: verdict %s, want error", d.Verdict)
	}
}
