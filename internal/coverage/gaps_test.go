package coverage

import (
	"os"
	"strings"
	"testing"

	"github.com/seraphicness/secgate/internal/config"
	"github.com/seraphicness/secgate/internal/core"
	"github.com/seraphicness/secgate/internal/engine"
)

// TestKnownGaps pins every limit the package documentation lists under "What this package does not examine".
// Each case shows the limit as it is — the judgement a reader might not expect — and, beside it, a control:
// the nearest thing that is examined. When a limit is closed its case fails, and the documentation has to
// change with it.
func TestKnownGaps(t *testing.T) {
	cat := testCatalogue(t)
	const enforced = "version: 1\ncoverage:\n  standards: [api-top10-2023]\n  enforce: true\n"
	apiSource := Source{
		Providers: func() []engine.ProviderInfo { return nil },
		Results:   func() ([]*core.Result, error) { return nil, nil },
	}

	t.Run("whether a mapping is true", func(t *testing.T) {
		// A check that looks for leaked credentials is declared full evidence for a control about something
		// else. Nothing here can know better: the control passes.
		m := mustEvaluate(t, Input{Catalogue: cat, Standards: []string{"lv-1.0"},
			Providers: []engine.ProviderInfo{described("p1", check("secret.files", "lv-1.0:2.2"))},
			Results:   []*core.Result{ran("p1", outcomeRun("secret.files", core.CheckPass))}})
		if got := cell(t, m, "lv-1.0:2.2"); got.Status != StatusPassed {
			t.Fatalf("the limit is gone: %s", got.Status)
		}
		// Control: that the control exists is examined.
		_, err := Evaluate(Input{Catalogue: cat, Standards: []string{"lv-1.0"}, Now: testNow,
			Providers: []engine.ProviderInfo{described("p1", check("secret.files", "lv-1.0:2.3"))}})
		wantError(t, err, "기준 목록에 없는 항목")
	})

	t.Run("whether an attestation is true, and who wrote it", func(t *testing.T) {
		// A statement nobody could follow up, signed with a name nobody has.
		file := "version: 1\nattestations:\n  - control: lv-1.0:1.1.1\n    status: verified\n    evidence: \"trust me, it is fine\"\n    by: \"nobody\"\n    date: 2026-12-21\n    expires: 2027-12-21\n"
		a, err := ParseAttestations([]byte(file), cat, testNow)
		if err != nil {
			t.Fatalf("the limit is gone: %v", err)
		}
		m := mustEvaluate(t, Input{Catalogue: cat, Standards: []string{"lv-1.0"}, Attestations: a})
		if got := cell(t, m, "lv-1.0:1.1.1"); got.Status != StatusAttested {
			t.Fatalf("the limit is gone: %s", got.Status)
		}
		// Control: that there is a statement at all, and a name, is examined.
		_, err = ParseAttestations([]byte(strings.Replace(file, "trust me, it is fine", "ok", 1)), cat, testNow)
		wantError(t, err, "evidence 가 없거나 너무 짧아요")
		_, err = ParseAttestations([]byte(strings.Replace(file, `by: "nobody"`, `by: ""`, 1)), cat, testNow)
		wantError(t, err, "by 가 없거나 너무 짧아요")
	})

	t.Run("which findings made a check fail", func(t *testing.T) {
		// The check is mapped to two controls; its one finding names only the first. Both fail.
		res := ran("p1", outcomeRun("a.two", core.CheckFail))
		res.Findings = []core.Finding{{Provider: "p1", Check: "a.two", ID: "rule-1", Controls: []string{"lv-1.0:1.1.1"}}}
		m := mustEvaluate(t, Input{Catalogue: cat, Standards: []string{"lv-1.0"},
			Providers: []engine.ProviderInfo{described("p1", check("a.two", "lv-1.0:1.1.1", "lv-1.0:1.1.2"))},
			Results:   []*core.Result{res}})
		if a, b := cell(t, m, "lv-1.0:1.1.1"), cell(t, m, "lv-1.0:1.1.2"); a.Status != StatusFailed || b.Status != StatusFailed {
			t.Fatalf("the limit is gone: %s, %s", a.Status, b.Status)
		}
		// Control: a control the check is not mapped to does not fail with it.
		if got := cell(t, m, "lv-1.0:1.1.3"); got.Status != StatusUnmapped {
			t.Fatalf("a control the check is not mapped to: %s", got.Status)
		}
	})

	t.Run("what the policy did with a finding", func(t *testing.T) {
		// The policy exempts the finding that made the check fail. The matrix does not know: failed.
		cfg := config.Default()
		cfg.Coverage.Standards = []string{"lv-1.0"}
		cfg.Policy.Ignore = []config.IgnoreRule{{ID: "rule-1", Provider: "p1", Reason: "accepted for now", Owner: "team"}}
		failing := ran("p1", outcomeRun("a.full", core.CheckFail))
		failing.Findings = []core.Finding{{Provider: "p1", Check: "a.full", ID: "rule-1"}}
		in := RunInput{Config: cfg, Now: testNow, Catalogue: cat,
			Providers: []engine.ProviderInfo{described("p1", check("a.full", "lv-1.0:1.1.1"))}, Results: []*core.Result{failing}}
		_, m := Run(in)
		if got := cell(t, m, "lv-1.0:1.1.1"); got.Status != StatusFailed {
			t.Fatalf("the limit is gone: %s", got.Status)
		}
		// Control: without the failure the same control passes.
		in.Results = []*core.Result{ran("p1", outcomeRun("a.full", core.CheckPass))}
		_, m = Run(in)
		if got := cell(t, m, "lv-1.0:1.1.1"); got.Status != StatusPassed {
			t.Fatalf("the control: %s", got.Status)
		}
	})

	t.Run("whether the results belong to this tree and revision, and every stage ran", func(t *testing.T) {
		// A result of another subject, made a year ago, counts like one of this run.
		old := ran("p1", outcomeRun("a.full", core.CheckPass))
		old.Target, old.StartedAt = "some other system", testNow.AddDate(-1, 0, 0)
		providers := []engine.ProviderInfo{described("p1", check("a.full", "lv-1.0:1.1.1"))}
		m := mustEvaluate(t, Input{Catalogue: cat, Standards: []string{"lv-1.0"}, Providers: providers, Results: []*core.Result{old}})
		if got := cell(t, m, "lv-1.0:1.1.1"); got.Status != StatusPassed {
			t.Fatalf("the limit is gone: %s", got.Status)
		}
		// A provider the caller does not list is not missed: its control has no check, not a missing one.
		m = mustEvaluate(t, Input{Catalogue: cat, Standards: []string{"lv-1.0"}})
		if got := cell(t, m, "lv-1.0:1.1.1"); got.Status != StatusUnmapped || got.Why != WhyNoCheck {
			t.Fatalf("the limit is gone: %s (%s)", got.Status, got.Why)
		}
		// Control: a provider that is listed and left no result is missed.
		m = mustEvaluate(t, Input{Catalogue: cat, Standards: []string{"lv-1.0"}, Providers: providers})
		if got := cell(t, m, "lv-1.0:1.1.1"); got.Status != StatusUnmapped || got.Why != WhyCheckMissing {
			t.Fatalf("the control: %s (%s)", got.Status, got.Why)
		}
	})

	t.Run("how many results a provider should have left", func(t *testing.T) {
		providers := []engine.ProviderInfo{described("p1", check("a.full", "lv-1.0:1.1.1"))}
		api, web := ran("p1", outcomeRun("a.full", core.CheckPass)), ran("p1", outcomeRun("a.full", core.CheckFail))
		api.Target, web.Target = "api", "web"
		m := mustEvaluate(t, Input{Catalogue: cat, Standards: []string{"lv-1.0"}, Providers: providers, Results: []*core.Result{api, web}})
		if got := cell(t, m, "lv-1.0:1.1.1"); got.Status != StatusFailed {
			t.Fatalf("two images, one failed: %s", got.Status)
		}
		// The result of the failing image does not reach the gate: the other one stands, and the control passes.
		m = mustEvaluate(t, Input{Catalogue: cat, Standards: []string{"lv-1.0"}, Providers: providers, Results: []*core.Result{api}})
		if got := cell(t, m, "lv-1.0:1.1.1"); got.Status != StatusPassed {
			t.Fatalf("the limit is gone: %s", got.Status)
		}
		// Control: when no result of the provider reaches the gate, the check is missing and nothing passes.
		m = mustEvaluate(t, Input{Catalogue: cat, Standards: []string{"lv-1.0"}, Providers: providers})
		if got := cell(t, m, "lv-1.0:1.1.1"); got.Status != StatusUnmapped || got.Why != WhyCheckMissing {
			t.Fatalf("the control: %s (%s)", got.Status, got.Why)
		}
	})

	t.Run("results of providers that are not described", func(t *testing.T) {
		results := []*core.Result{ran("p1", outcomeRun("a.full", core.CheckFail))}
		m := mustEvaluate(t, Input{Catalogue: cat, Standards: []string{"lv-1.0"}, Results: results})
		// Not even its failure is used: nothing says which control it would be about.
		if got := cell(t, m, "lv-1.0:1.1.1"); got.Status != StatusUnmapped || !strings.Contains(strings.Join(m.Notes, "\n"), `"p1"`) {
			t.Fatalf("the limit is gone: %s, notes %v", got.Status, m.Notes)
		}
		// Control: described, the same result fails the control.
		m = mustEvaluate(t, Input{Catalogue: cat, Standards: []string{"lv-1.0"}, Results: results,
			Providers: []engine.ProviderInfo{described("p1", check("a.full", "lv-1.0:1.1.1"))}})
		if got := cell(t, m, "lv-1.0:1.1.1"); got.Status != StatusFailed || len(m.Notes) != 0 {
			t.Fatalf("the control: %s, notes %v", got.Status, m.Notes)
		}
	})

	t.Run("whether the policy folder is the copy from the base branch", func(t *testing.T) {
		const cfg = enforced + "  attestations: policy/attestations.yml\n"
		tree := t.TempDir()
		writePolicy(t, tree, "policy/attestations.yml", apiAttestations("verified"))
		// The caller names the examined tree as the policy folder: the tree attests itself.
		res := engineRun(t, cfg, tree, tree, apiSource, engine.Selection{})
		if res.Status != core.StatusOK || statusOf(res, "coverage.evidence") != core.CheckPass || len(res.Findings) != 0 {
			t.Fatalf("the limit is gone: status %s (%s), %d findings", res.Status, res.Reason, len(res.Findings))
		}
		// Control: given no policy folder, the engine does not fall back to the tree; the file cannot be read.
		res = engineRun(t, cfg, tree, "", apiSource, engine.Selection{})
		if res.Status != core.StatusError || !strings.Contains(res.Reason, "정책 폴더가 정해지지 않았어요") {
			t.Fatalf("the control (no policy folder): status %s (%s)", res.Status, res.Reason)
		}
		// Control: given a policy folder, the file of the tree has no effect.
		baseCopy := t.TempDir()
		writePolicy(t, baseCopy, "policy/attestations.yml", attestationsFile())
		res = engineRun(t, cfg, tree, baseCopy, apiSource, engine.Selection{})
		if statusOf(res, "coverage.evidence") != core.CheckFail || len(res.Findings) != 10 {
			t.Fatalf("the control: check %s, %d findings", statusOf(res, "coverage.evidence"), len(res.Findings))
		}
	})

	t.Run("whether the judgement is asked for at all", func(t *testing.T) {
		// Enforcement is on, and the provider is switched off: the engine does not call this package.
		res := engineRun(t, enforced+"providers:\n  coverage:\n    enabled: false\n", t.TempDir(), t.TempDir(), apiSource, engine.Selection{})
		if res.Status != core.StatusSkipped || res.Skip != core.SkipDisabled || len(res.Findings) != 0 {
			t.Fatalf("the limit is gone: status %s, skip %s, %d findings", res.Status, res.Skip, len(res.Findings))
		}
		res = engineRun(t, enforced, t.TempDir(), t.TempDir(), apiSource, engine.Selection{Skip: []string{"coverage"}})
		if res.Status != core.StatusSkipped || res.Skip != core.SkipDisabled || len(res.Findings) != 0 {
			t.Fatalf("the limit is gone: status %s, skip %s, %d findings", res.Status, res.Skip, len(res.Findings))
		}
		// Control: asked, it reports every control.
		res = engineRun(t, enforced, t.TempDir(), t.TempDir(), apiSource, engine.Selection{})
		if res.Status != core.StatusOK || len(res.Findings) != 10 {
			t.Fatalf("the control: status %s (%s), %d findings", res.Status, res.Reason, len(res.Findings))
		}
	})

	t.Run("whether a data file says what the standard says", func(t *testing.T) {
		// A requirement that says the opposite of the original is a well-formed requirement.
		doc := levelDoc()
		doc["controls"].([]any)[0].(map[string]any)["text"] = "Verify that the first thing is never done."
		if _, err := ParseStandard(encode(t, doc)); err != nil {
			t.Fatalf("the limit is gone: %v", err)
		}
		// Control: the structure is examined — a requirement without words is refused.
		doc["controls"].([]any)[0].(map[string]any)["text"] = ""
		_, err := ParseStandard(encode(t, doc))
		wantError(t, err, "title 도 text 도 없어요")
	})

	t.Run("the API routes", func(t *testing.T) {
		// A result that says routes were left untested changes nothing: only the outcomes of checks are read.
		providers := []engine.ProviderInfo{described("routes", check("routes.tested", "lv-1.0:1.1.1"))}
		res := ran("routes", outcomeRun("routes.tested", core.CheckPass))
		res.Stats = map[string]any{"routes": map[string]any{"total": 40, "untested": 39}}
		res.Notes = []string{"39 of 40 routes were not tested"}
		m := mustEvaluate(t, Input{Catalogue: cat, Standards: []string{"lv-1.0"}, Providers: providers, Results: []*core.Result{res}})
		if got := cell(t, m, "lv-1.0:1.1.1"); got.Status != StatusPassed {
			t.Fatalf("the limit is gone: %s", got.Status)
		}
		// Control: the outcome of the check is read.
		res.Checks[0].Status = core.CheckFail
		m = mustEvaluate(t, Input{Catalogue: cat, Standards: []string{"lv-1.0"}, Providers: providers, Results: []*core.Result{res}})
		if got := cell(t, m, "lv-1.0:1.1.1"); got.Status != StatusFailed {
			t.Fatalf("the control: %s", got.Status)
		}
	})
}

// TestKnownGapsAreTheDocumentedOnes keeps the list in the package documentation and the cases above in step:
// a limit that is documented has a case, and a case has a line in the documentation.
func TestKnownGapsAreTheDocumentedOnes(t *testing.T) {
	between := func(file, from, to string) string {
		t.Helper()
		data, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		text := strings.ReplaceAll(string(data), "\r\n", "\n")
		start := strings.Index(text, from)
		end := strings.Index(text, to)
		if start < 0 || end < start {
			t.Fatalf("%s has no part between %q and %q", file, from, to)
		}
		return text[start:end]
	}
	documented := strings.Count(between("doc.go", "// # What this package does not examine", "// Each of these limits is pinned by TestKnownGaps."), "\n//   - ")
	pinned := strings.Count(between("gaps_test.go", "func TestKnownGaps(", "// TestKnownGapsAreTheDocumentedOnes keeps"), "\n\tt.Run(\"")
	if documented != pinned || documented < 11 {
		t.Fatalf("the package documentation lists %d limits, TestKnownGaps pins %d", documented, pinned)
	}
}
