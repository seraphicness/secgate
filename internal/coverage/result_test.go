package coverage

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/seraphicness/secgate/internal/config"
	"github.com/seraphicness/secgate/internal/core"
	"github.com/seraphicness/secgate/internal/engine"
	"github.com/seraphicness/secgate/internal/redact"
)

func parseConfig(t testing.TB, coverage string) *config.Config {
	t.Helper()
	cfg, err := config.Parse([]byte("version: 1\n" + coverage))
	if err != nil {
		t.Fatalf("test configuration: %v", err)
	}
	return cfg
}

func writePolicy(t testing.TB, dir, rel, text string) {
	t.Helper()
	p := filepath.Join(dir, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
}

// refsOf collects the controls the findings stand for, and fails when one is reported twice.
func refsOf(t testing.TB, findings []core.Finding, id string) []string {
	t.Helper()
	seen := map[string]bool{}
	var out []string
	for _, f := range findings {
		if f.ID != id {
			continue
		}
		for _, ref := range f.Controls {
			if seen[ref] {
				t.Fatalf("%s is reported twice under %s", ref, id)
			}
			seen[ref] = true
			out = append(out, ref)
		}
	}
	sort.Strings(out)
	return out
}

func refsWith(m *Matrix, status Status) []string {
	var out []string
	for _, s := range m.Standards {
		for _, c := range s.Controls {
			if c.Status == status {
				out = append(out, c.Ref)
			}
		}
	}
	sort.Strings(out)
	return out
}

// TestFindings: which controls become findings, and what a finding says.
func TestFindings(t *testing.T) {
	cat := testCatalogue(t)
	m := mustEvaluate(t, Input{
		Catalogue: cat, Standards: []string{"lv-1.0", "flat-2024"},
		Providers: []engine.ProviderInfo{
			described("p1", check("a.full", "lv-1.0:1.1.1"), check("a.fail", "lv-1.0:1.1.2"), check("a.part", "lv-1.0:1.1.3~", "flat-2024:T3:2024~"),
				check("a.err", "lv-1.0:2.1"), experimental(check("a.exp", "lv-1.0:2.2"))),
			described("p2", check("b.gone", "flat-2024:T1:2024")),
		},
		Results: []*core.Result{ran("p1", outcomeRun("a.full", core.CheckPass), outcomeRun("a.fail", core.CheckFail),
			outcomeRun("a.part", core.CheckPass), outcomeRun("a.err", core.CheckError), outcomeRun("a.exp", core.CheckPass))},
		Attestations: mustAttest(t, cat, testNow,
			attestation("flat-2024:T3:2024", "verified", "2026-06-01", "2026-12-20"),
			attestation("flat-2024:T2:2024", "not_applicable", "2026-12-01", "2027-06-01"),
		),
	})
	findings := m.Findings()
	var got []string
	for _, f := range findings {
		got = append(got, f.ID+" "+f.Location.Resource)
		if f.Check != "coverage.evidence" || f.Kind != core.KindCoverage || f.Severity != core.SeverityHigh {
			t.Errorf("%s: check %q, kind %q, severity %q", f.Location.Resource, f.Check, f.Kind, f.Severity)
		}
		if len(f.Controls) != 1 || f.Controls[0] != f.Location.Resource || !strings.HasSuffix(f.Title, ": "+f.Location.Resource) {
			t.Errorf("%s: controls %v, title %q", f.Location.Resource, f.Controls, f.Title)
		}
		if f.Location.Path != "" || f.Location.URL != "" || f.Anchor != "" || f.Description == "" || f.Remediation == "" || f.Evidence == "" {
			t.Errorf("%s: %+v", f.Location.Resource, f)
		}
	}
	// lv-1.0 first (its unmapped controls in the order of the standard), then flat-2024: unmapped, then expired.
	// Passed (1.1.1), failed (1.1.2) and not applicable (T2) controls are no findings.
	want := []string{
		"coverage.unmapped lv-1.0:1.1.3", "coverage.unmapped lv-1.0:2.1", "coverage.unmapped lv-1.0:2.2",
		"coverage.unmapped flat-2024:T1:2024", "coverage.expired flat-2024:T3:2024",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("findings\n got %v\nwant %v", got, want)
	}
	for i, part := range []string{
		"일부만 확인해요", "오류로 끝나서", "증거를 남기지 않았어요", "결과가 게이트까지 오지 않았어요", "만료일이 지났어요",
	} {
		if !strings.Contains(findings[i].Description, part) {
			t.Errorf("%s: the description does not say %q: %s", findings[i].Location.Resource, part, findings[i].Description)
		}
	}
	if d := findings[0].Description; !strings.Contains(d, "“Verify the third thing.”") {
		t.Errorf("the description does not quote the requirement: %s", d)
	}
	for i, wantEvidence := range []string{
		"연결된 검사: p1/a.part (부분 증거) → pass",
		"연결된 검사: p1/a.err → error",
		"연결된 검사: p1/a.exp (검증 전) → pass",
		"연결된 검사: p2/b.gone → missing",
		"확인일 2026-06-01 · 만료일 2026-12-20 · 확인한 사람 reviewer · 상태 verified",
	} {
		if findings[i].Evidence != wantEvidence {
			t.Errorf("evidence of %s: %q, want %q", findings[i].Location.Resource, findings[i].Evidence, wantEvidence)
		}
	}
	// A control nothing is mapped to.
	bare := mustEvaluate(t, Input{Catalogue: cat, Standards: []string{"flat-2024"}}).Findings()
	if len(bare) != 3 || bare[0].Evidence != "연결된 검사 없음" || !strings.Contains(bare[0].Description, "하나도 연결돼 있지 않고") ||
		!strings.Contains(bare[0].Description, "“First risk”") {
		t.Fatalf("findings of a standard nothing is mapped to: %+v", bare)
	}
	// Nothing open: no findings.
	if none := mustEvaluate(t, Input{Catalogue: cat}).Findings(); len(none) != 0 {
		t.Fatalf("findings of an empty matrix: %v", none)
	}
}

// TestFindingsCoverExactlyTheOpenControls: over random runs, every unmapped and every expired control is in
// exactly one finding of its kind, and no other control is in any.
func TestFindingsCoverExactlyTheOpenControls(t *testing.T) {
	cat := testCatalogue(t)
	rng := rand.New(rand.NewSource(11))
	for round := 0; round < 500; round++ {
		m, err := Evaluate(randomScenario(rng, cat).input(cat))
		if err != nil {
			t.Fatal(err)
		}
		findings := m.Findings()
		if got, want := refsOf(t, findings, FindingUnmapped), refsWith(m, StatusUnmapped); strings.Join(got, " ") != strings.Join(want, " ") {
			t.Fatalf("round %d: unmapped findings %v, controls %v", round, got, want)
		}
		if got, want := refsOf(t, findings, FindingExpired), refsWith(m, StatusExpired); strings.Join(got, " ") != strings.Join(want, " ") {
			t.Fatalf("round %d: expired findings %v, controls %v", round, got, want)
		}
		if len(refsOf(t, findings, FindingUnmapped))+len(refsOf(t, findings, FindingExpired)) != m.Summary.Unmapped+m.Summary.Expired {
			t.Fatalf("round %d: the counts do not add up", round)
		}
	}
}

// TestFindingsVolume: beyond MaxFindingsPerGroup controls of one standard, the rest is one finding that names
// every one of them.
func TestFindingsVolume(t *testing.T) {
	cat := testCatalogue(t)
	refs := func(from, to int) []string {
		var out []string
		for i := from; i <= to; i++ {
			out = append(out, fmt.Sprintf("big-1:B%03d", i))
		}
		return out
	}
	attest := func(status, date, expires string, list []string) []string {
		var out []string
		for _, ref := range list {
			out = append(out, attestation(ref, status, date, expires))
		}
		return out
	}
	for _, tc := range []struct {
		name                   string
		settled                int // controls B001… that a person verified
		expired                int // the controls after those whose statement is over
		unmapped, summary      int // findings one by one / controls in the bundle, for coverage.unmapped
		expiredOne, expiredSum int
	}{
		{"nothing settled", 0, 0, 50, 70, 0, 0},
		{"exactly the limit is open", 70, 0, 50, 0, 0, 0},
		{"one more than the limit", 69, 0, 50, 1, 0, 0},
		{"one less than the limit", 71, 0, 49, 0, 0, 0},
		{"half of them expired", 0, 60, 50, 10, 50, 10},
		{"expired at the limit, unmapped over it", 0, 50, 50, 20, 50, 0},
		{"expired one over the limit", 10, 51, 50, 9, 50, 1},
		{"everything settled", 120, 0, 0, 0, 0, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			entries := attest("verified", "2026-12-01", "2027-06-01", refs(1, tc.settled))
			entries = append(entries, attest("verified", "2026-06-01", "2026-12-20", refs(tc.settled+1, tc.settled+tc.expired))...)
			m := mustEvaluate(t, Input{Catalogue: cat, Standards: []string{"big-1"}, Attestations: mustAttest(t, cat, testNow, entries...)})
			findings := m.Findings()
			count := map[string]int{}
			for _, f := range findings {
				bundle := f.Location.Resource == "big-1"
				if !bundle {
					count[f.ID+" one"]++
					continue
				}
				count[f.ID+" bundle"]++
				count[f.ID+" bundled"] += len(f.Controls)
				total := tc.unmapped + tc.summary
				if f.ID == FindingExpired {
					total = tc.expiredOne + tc.expiredSum
				}
				for _, part := range []string{fmt.Sprintf("모두 %d개", total), fmt.Sprintf("나머지 %d개", len(f.Controls)), "앞의 50개"} {
					if !strings.Contains(f.Description, part) {
						t.Errorf("the bundle of %s does not say %q: %s", f.ID, part, f.Description)
					}
				}
				if !strings.Contains(f.Title, fmt.Sprintf("%d개 더 있어요: big-1", len(f.Controls))) || f.Anchor == "" || f.Severity != core.SeverityHigh || f.Kind != core.KindCoverage {
					t.Errorf("the bundle of %s: %+v", f.ID, f)
				}
				kind := "증거가 없는"
				if f.ID == FindingExpired {
					kind = "확인 기록이 만료된"
				}
				if !strings.HasPrefix(f.Title, kind+" 기준 항목이 ") || !strings.Contains(f.Description, "에서 "+kind+" 항목은 모두") ||
					!strings.HasPrefix(f.Evidence, "묶인 항목: big-1:B") || f.Check != Check.ID || f.Remediation == "" {
					t.Errorf("the bundle of %s says: %q / %q / %q", f.ID, f.Title, f.Description, f.Evidence)
				}
			}
			want := map[string]int{}
			set := func(key string, n int) {
				if n > 0 {
					want[key] = n
				}
			}
			set(FindingUnmapped+" one", tc.unmapped)
			set(FindingUnmapped+" bundled", tc.summary)
			set(FindingExpired+" one", tc.expiredOne)
			set(FindingExpired+" bundled", tc.expiredSum)
			if tc.summary > 0 {
				want[FindingUnmapped+" bundle"] = 1
			}
			if tc.expiredSum > 0 {
				want[FindingExpired+" bundle"] = 1
			}
			if fmt.Sprint(count) != fmt.Sprint(want) {
				t.Fatalf("findings %v, want %v", count, want)
			}
			// Nothing is dropped: every open control is in exactly one finding.
			if got, want := refsOf(t, findings, FindingUnmapped), refsWith(m, StatusUnmapped); strings.Join(got, " ") != strings.Join(want, " ") {
				t.Fatalf("unmapped controls in findings: %d, in the matrix: %d", len(got), len(want))
			}
			if got, want := refsOf(t, findings, FindingExpired), refsWith(m, StatusExpired); strings.Join(got, " ") != strings.Join(want, " ") {
				t.Fatalf("expired controls in findings: %d, in the matrix: %d", len(got), len(want))
			}
		})
	}

	// The findings survive the checks of the result format whole: none is merged with another, none loses a
	// control, and the bundle keeps its identity when the number of controls in it changes.
	identity := func(settled int) (single, bundle string) {
		m := mustEvaluate(t, Input{Catalogue: cat, Standards: []string{"big-1"},
			Attestations: mustAttest(t, cat, testNow, attest("verified", "2026-12-01", "2027-06-01", refs(61, 60+settled))...)})
		res := core.NewResult(ProviderID, core.StageMeta)
		res.Add(m.Findings()...)
		if err := res.Finalize([]string{Check.ID}); err != nil {
			t.Fatal(err)
		}
		if len(res.Findings) != 51 || len(refsOf(t, res.Findings, FindingUnmapped)) != 120-settled {
			t.Fatalf("after Finalize: %d findings for %d controls", len(res.Findings), len(refsOf(t, res.Findings, FindingUnmapped)))
		}
		prints := map[string]bool{}
		for _, f := range res.Findings {
			if f.Fingerprint == "" || prints[f.Fingerprint] {
				t.Fatalf("finding %s %s has no identity of its own", f.ID, f.Location.Resource)
			}
			prints[f.Fingerprint] = true
			switch f.Location.Resource {
			case "big-1:B001":
				single = f.Fingerprint
			case "big-1":
				bundle = f.Fingerprint
			}
		}
		return single, bundle
	}
	single1, bundle1 := identity(0)
	single2, bundle2 := identity(7)
	if single1 == "" || single1 != single2 || bundle1 == "" || bundle1 != bundle2 || single1 == bundle1 {
		t.Fatal("the identity of a finding changes with the number of open controls")
	}
}

// TestFindingsOfTheRealStandards: with every built-in standard switched on and nothing mapped, every control
// is reported, and no title or description is cut by the limits of the result format.
func TestFindingsOfTheRealStandards(t *testing.T) {
	cat := embeddedCatalogue(t)
	m := mustEvaluate(t, Input{Catalogue: cat, Standards: []string{"asvs-5.0", "wstg-4.2", "api-top10-2023", "masvs-2.1"}})
	findings := m.Findings()
	// 50 + 1 for ASVS and for WSTG, 10 for the API list, 24 for MASVS.
	if len(findings) != 51+51+10+24 || m.Summary.Unmapped != 345+97+10+24 {
		t.Fatalf("%d findings for %d controls", len(findings), m.Summary.Unmapped)
	}
	if got := len(refsOf(t, findings, FindingUnmapped)); got != 476 {
		t.Fatalf("the findings stand for %d controls, want 476", got)
	}
	for _, f := range findings {
		before := f
		f.Provider = ProviderID
		if err := f.Normalize(); err != nil {
			t.Fatalf("%s: %v", f.Location.Resource, err)
		}
		if f.Title != before.Title || f.Description != before.Description || f.Remediation != before.Remediation || f.Evidence != before.Evidence {
			t.Errorf("%s: the result format cut a text of the finding", f.Location.Resource)
		}
	}
}

func TestFit(t *testing.T) {
	items := []string{"aaaa", "bbbb", "cccc", "dddd"}
	for max, want := range map[int]string{
		100: "aaaa, bbbb, cccc, dddd",
		16:  "aaaa, bbbb, cccc … 외 1개",
		10:  "aaaa, bbbb … 외 2개",
		9:   "aaaa … 외 3개",
		1:   "aaaa … 외 3개", // the first item is always named
	} {
		if got := fit(items, max); got != want {
			t.Errorf("fit(%d) = %q, want %q", max, got, want)
		}
	}
	if got := fit(nil, 10); got != "" {
		t.Errorf("fit of nothing = %q", got)
	}
	if got := clip("가나다라마", 5); got != "가나다라마" {
		t.Errorf("clip at the limit = %q", got)
	}
	if got := clip("가나다라마바", 5); got != "가나다라…" || utf8.RuneCountInString(got) != 5 {
		t.Errorf("clip over the limit = %q", got)
	}
}

// TestRun: the judgement as a result of provider "coverage".
func TestRun(t *testing.T) {
	cat := testCatalogue(t)
	policy := t.TempDir()
	writePolicy(t, policy, "attestations.yml", attestationsFile(
		attestation("lv-1.0:1.1.2", "verified", "2026-12-01", "2027-06-01"),
		attestation("lv-1.0:1.1.3", "verified", "2026-06-01", "2026-12-20"),
		attestation("flat-2024:T2:2024", "not_applicable", "2026-12-01", "2027-06-01"),
	))
	writePolicy(t, policy, "all.yml", attestationsFile(
		attestation("lv-1.0:1.1.2", "verified", "2026-12-01", "2027-06-01"),
		attestation("lv-1.0:1.1.3", "verified", "2026-12-01", "2027-06-01"),
		attestation("lv-1.0:2.1", "verified", "2026-12-01", "2027-06-01"),
		attestation("lv-1.0:2.2", "not_applicable", "2026-12-01", "2027-06-01"),
		attestation("flat-2024:T1:2024", "verified", "2026-12-01", "2027-06-01"),
		attestation("flat-2024:T2:2024", "not_applicable", "2026-12-01", "2027-06-01"),
		attestation("flat-2024:T3:2024", "verified", "2026-12-01", "2027-06-01"),
	))
	writePolicy(t, policy, "broken.yml", "version: 1\nattestations:\n  - control: lv-1.0:1.1.2\n    status: verified\n")
	base := func(coverage string) RunInput {
		return RunInput{
			Config: parseConfig(t, coverage), PolicyDir: policy, Now: testNow, Catalogue: cat,
			Providers: []engine.ProviderInfo{described("p1", check("a.full", "lv-1.0:1.1.1"))},
			Results:   []*core.Result{ran("p1", outcomeRun("a.full", core.CheckPass))},
		}
	}
	checkOf := func(res *core.Result) core.CheckRun {
		t.Helper()
		if len(res.Checks) != 1 || res.Checks[0].ID != "coverage.evidence" {
			t.Fatalf("checks of the result: %+v", res.Checks)
		}
		return res.Checks[0]
	}

	t.Run("enforced, controls open", func(t *testing.T) {
		res, m := Run(base("coverage:\n  standards: [lv-1.0, flat-2024]\n  enforce: true\n  attestations: attestations.yml\n"))
		if res.Status != core.StatusOK || res.Provider != "coverage" || res.Stage != core.StageMeta || res.Schema != core.ResultSchema || !res.StartedAt.Equal(testNow) {
			t.Fatalf("result: %+v", res)
		}
		if c := checkOf(res); c.Status != core.CheckFail || c.Findings != 5 {
			t.Fatalf("check: %+v", c)
		}
		// Sorted as every result is: by id, then by where.
		var got []string
		for _, f := range res.Findings {
			got = append(got, f.ID+" "+f.Location.Resource)
			if f.Provider != "coverage" || f.Fingerprint == "" {
				t.Errorf("finding %+v", f)
			}
		}
		want := "coverage.expired lv-1.0:1.1.3|coverage.unmapped flat-2024:T1:2024|coverage.unmapped flat-2024:T3:2024|coverage.unmapped lv-1.0:2.1|coverage.unmapped lv-1.0:2.2"
		if strings.Join(got, "|") != want {
			t.Fatalf("findings %v", got)
		}
		if m == nil || m.Summary != (Counts{Total: 8, Passed: 1, Attested: 1, NotApplicable: 1, Expired: 1, Unmapped: 4}) {
			t.Fatalf("matrix: %+v", m)
		}
		stats := res.Stats["coverage"].(map[string]any)
		if stats["enforce"] != true || stats["total"] != 8 || stats["unmapped"] != 4 || stats["expired"] != 1 || stats["passed"] != 1 || stats["attested"] != 1 || stats["notApplicable"] != 1 || stats["failed"] != 0 {
			t.Fatalf("stats: %v", stats)
		}
		// The result is one the gate can store and read back.
		path := filepath.Join(t.TempDir(), "coverage.json")
		if err := res.WriteFile(path); err != nil {
			t.Fatal(err)
		}
		back, err := core.ReadResult(path)
		if err != nil || len(back.Findings) != 5 || back.Provider != "coverage" {
			t.Fatalf("read back: %+v, %v", back, err)
		}
		// The same input gives the same result.
		again, _ := Run(base("coverage:\n  standards: [lv-1.0, flat-2024]\n  enforce: true\n  attestations: attestations.yml\n"))
		for i := range res.Findings {
			if res.Findings[i].Fingerprint != again.Findings[i].Fingerprint || res.Findings[i].Title != again.Findings[i].Title {
				t.Fatalf("a second run gives another finding at %d", i)
			}
		}
	})

	t.Run("not enforced, controls open", func(t *testing.T) {
		res, m := Run(base("coverage:\n  standards: [lv-1.0, flat-2024]\n  attestations: attestations.yml\n"))
		if c := checkOf(res); res.Status != core.StatusOK || c.Status != core.CheckPass || len(res.Findings) != 0 {
			t.Fatalf("result: %+v", res)
		}
		if notes := strings.Join(res.Notes, "\n"); !strings.Contains(notes, "증거가 없는 항목 4개와 확인 기록이 만료된 항목 1개를 문제로 올리지 않았어요") {
			t.Fatalf("notes: %s", notes)
		}
		if m == nil || m.Summary.Unmapped != 4 || res.Stats["coverage"].(map[string]any)["enforce"] != false {
			t.Fatalf("matrix %+v, stats %v", m, res.Stats)
		}
	})

	t.Run("enforced, everything settled", func(t *testing.T) {
		res, m := Run(base("coverage:\n  standards: [lv-1.0, flat-2024]\n  enforce: true\n  attestations: all.yml\n"))
		if c := checkOf(res); res.Status != core.StatusOK || c.Status != core.CheckPass || len(res.Findings) != 0 {
			t.Fatalf("result: %+v", res)
		}
		if m.Summary != (Counts{Total: 8, Passed: 1, Attested: 5, NotApplicable: 2}) || len(res.Notes) != 0 {
			t.Fatalf("matrix %+v, notes %v", m.Summary, res.Notes)
		}
	})

	t.Run("enforced, no attestations configured", func(t *testing.T) {
		res, _ := Run(base("coverage:\n  standards: [flat-2024]\n  enforce: true\n"))
		if c := checkOf(res); c.Status != core.CheckFail || c.Findings != 3 {
			t.Fatalf("check: %+v", c)
		}
		if notes := strings.Join(res.Notes, "\n"); !strings.Contains(notes, "coverage.attestations 가 없어서") {
			t.Fatalf("notes: %s", notes)
		}
	})

	t.Run("enforced, more open controls than are reported one by one", func(t *testing.T) {
		res, m := Run(base("coverage:\n  standards: [big-1]\n  enforce: true\n"))
		if c := checkOf(res); c.Status != core.CheckFail || c.Findings != 51 || len(res.Findings) != 51 || m.Summary.Unmapped != 120 {
			t.Fatalf("check %+v, %d findings", c, len(res.Findings))
		}
		if notes := strings.Join(res.Notes, "\n"); !strings.Contains(notes, "항목 120개를 문제 51건으로 보고했어요") {
			t.Fatalf("notes: %s", notes)
		}
		if got := len(refsOf(t, res.Findings, FindingUnmapped)); got != 120 {
			t.Fatalf("the findings of the result stand for %d controls", got)
		}
	})

	t.Run("no standards selected", func(t *testing.T) {
		res, m := Run(base(""))
		if c := checkOf(res); res.Status != core.StatusSkipped || res.Skip != core.SkipNotApplicable || c.Status != core.CheckNotApplicable || m != nil || len(res.Findings) != 0 {
			t.Fatalf("result: %+v", res)
		}
		if !strings.Contains(res.Reason, "coverage.standards 가 없어서") {
			t.Fatalf("reason: %s", res.Reason)
		}
	})

	// Whatever keeps the judgement from being made is an error, and an error is not a pass.
	enforceWithoutStandards := config.Default()
	enforceWithoutStandards.Coverage.Enforce = true
	for name, tc := range map[string]struct {
		in   func() RunInput
		want string
	}{
		"no configuration":           {func() RunInput { in := base(""); in.Config = nil; return in }, "설정이 없어서"},
		"enforced without standards": {func() RunInput { in := base(""); in.Config = enforceWithoutStandards; return in }, "coverage.standards 에 기준이 없어요"},
		"an unknown standard":        {func() RunInput { return base("coverage:\n  standards: [lv-1.0, pci-4.0]\n  enforce: true\n") }, "모르는 기준"},
		"an unknown level":           {func() RunInput { return base("coverage:\n  standards: [\"lv-1.0@L9\"]\n") }, "단계가 아니에요"},
		"a mapping to an unknown control": {func() RunInput {
			in := base("coverage:\n  standards: [lv-1.0]\n  enforce: true\n")
			in.Providers = []engine.ProviderInfo{described("p1", check("a.full", "lv-1.0:1.1.1", "lv-1.0:7.7.7"))}
			return in
		}, "기준 목록에 없는 항목"},
		"an attestations file that is not there": {func() RunInput { return base("coverage:\n  standards: [lv-1.0]\n  attestations: none.yml\n") }, "찾지 못했어요"},
		"a broken attestations file":             {func() RunInput { return base("coverage:\n  standards: [lv-1.0]\n  attestations: broken.yml\n") }, "확인 기록 파일에 문제가"},
		"no policy folder": {func() RunInput {
			in := base("coverage:\n  standards: [lv-1.0]\n  attestations: attestations.yml\n")
			in.PolicyDir = ""
			return in
		}, "정책 폴더가 정해지지 않았어요"},
		"no moment": {func() RunInput { in := base("coverage:\n  standards: [lv-1.0]\n"); in.Now = time.Time{}; return in }, "판정 시각"},
	} {
		t.Run(name, func(t *testing.T) {
			res, m := Run(tc.in())
			if res.Status != core.StatusError || m != nil || len(res.Findings) != 0 || !strings.Contains(res.Reason, tc.want) {
				t.Fatalf("status %s, reason %q, matrix %v", res.Status, res.Reason, m)
			}
			if c := checkOf(res); c.Status != core.CheckError {
				t.Fatalf("check: %+v", c)
			}
			if strings.Contains(res.Reason, policy) {
				t.Fatalf("the reason names a local folder: %s", res.Reason)
			}
		})
	}
}

// engineRun runs the coverage provider through the real engine.
func engineRun(t *testing.T, cfgText, root, policyDir string, src Source, sel engine.Selection) *core.Result {
	t.Helper()
	return engineRunAt(t, testNow, cfgText, root, policyDir, src, sel)
}

// engineRunAt is engineRun with the clock of the engine set to now.
func engineRunAt(t *testing.T, now time.Time, cfgText, root, policyDir string, src Source, sel engine.Selection) *core.Result {
	t.Helper()
	cfg, err := config.Parse([]byte(cfgText))
	if err != nil {
		t.Fatalf("test configuration: %v", err)
	}
	reg := engine.NewRegistry()
	reg.Register(NewProvider(src))
	red := redact.New()
	var logs bytes.Buffer
	runner := &engine.Runner{
		Registry: reg, Config: cfg, Root: root, PolicyDir: policyDir, OutDir: t.TempDir(),
		Redactor: red, Resolver: config.NewResolver(red), Log: engine.NewLogger(&logs, red, true),
		Now: func() time.Time { return now },
	}
	sel.Stage = core.StageMeta
	results, err := runner.Run(context.Background(), sel)
	if err != nil {
		t.Fatalf("engine: %v\n%s", err, logs.String())
	}
	if len(results) != 1 {
		t.Fatalf("%d results, want one", len(results))
	}
	return results[0]
}

func apiAttestations(status string) string {
	var entries []string
	for i := 1; i <= 10; i++ {
		entries = append(entries, attestation(fmt.Sprintf("api-top10-2023:API%d:2023", i), status, "2026-12-01", "2027-06-01"))
	}
	return attestationsFile(entries...)
}

func statusOf(res *core.Result, id string) core.CheckStatus {
	for _, c := range res.Checks {
		if c.ID == id {
			return c.Status
		}
	}
	return ""
}

// TestProviderThroughTheEngine: the provider form of the judgement, run by the engine as the gate runs it.
func TestProviderThroughTheEngine(t *testing.T) {
	const enforced = "version: 1\ncoverage:\n  standards: [api-top10-2023]\n  enforce: true\n"
	src := func(sink *[]*Matrix) Source {
		return Source{
			Providers: func() []engine.ProviderInfo {
				return []engine.ProviderInfo{described("scanner", check("scan.authz", "api-top10-2023:API1:2023"))}
			},
			Results: func() ([]*core.Result, error) {
				return []*core.Result{ran("scanner", outcomeRun("scan.authz", core.CheckPass))}, nil
			},
			Matrix: func(m *Matrix) error {
				if sink != nil {
					*sink = append(*sink, m)
				}
				return nil
			},
		}
	}
	info := NewProvider(Source{}).Info()
	if info.ID != "coverage" || info.Stage != core.StageMeta || len(info.Checks) != 1 || info.Checks[0].ID != "coverage.evidence" ||
		info.Checks[0].Kind != core.KindCoverage || info.Experimental || len(info.Checks[0].Controls) != 0 || info.Timeout != 2*time.Minute {
		t.Fatalf("description of the provider: %+v", info)
	}

	t.Run("enforced: one control passed, nine open", func(t *testing.T) {
		var sink []*Matrix
		res := engineRun(t, enforced, t.TempDir(), t.TempDir(), src(&sink), engine.Selection{})
		if res.Status != core.StatusOK || statusOf(res, "coverage.evidence") != core.CheckFail || len(res.Findings) != 9 {
			t.Fatalf("status %s (%s), check %s, %d findings", res.Status, res.Reason, statusOf(res, "coverage.evidence"), len(res.Findings))
		}
		prints := map[string]bool{}
		for i, f := range res.Findings {
			// Sorted as text: API10 comes before API2. API1 passed and is not among them.
			want := fmt.Sprintf("api-top10-2023:API%d:2023", i+1)
			if i == 0 {
				want = "api-top10-2023:API10:2023"
			}
			if f.ID != "coverage.unmapped" || f.Location.Resource != want || len(f.Controls) != 1 || f.Controls[0] != want ||
				f.Kind != core.KindCoverage || f.Severity != core.SeverityHigh || f.Provider != "coverage" || f.Check != "coverage.evidence" {
				t.Errorf("finding %d: %s %s %v", i, f.ID, f.Location.Resource, f.Controls)
			}
			if f.Fingerprint == "" || prints[f.Fingerprint] {
				t.Errorf("finding %d has no identity of its own", i)
			}
			prints[f.Fingerprint] = true
		}
		if len(sink) != 1 || sink[0].Summary != (Counts{Total: 10, Passed: 1, Unmapped: 9}) {
			t.Fatalf("the matrix handed over: %+v", sink)
		}
		// A second run gives the same findings with the same identities.
		again := engineRun(t, enforced, t.TempDir(), t.TempDir(), src(nil), engine.Selection{})
		for i := range res.Findings {
			if again.Findings[i].Fingerprint != res.Findings[i].Fingerprint {
				t.Fatalf("finding %d has another identity in a second run", i)
			}
		}
	})

	t.Run("not enforced: a note and no finding", func(t *testing.T) {
		res := engineRun(t, "version: 1\ncoverage:\n  standards: [api-top10-2023]\n", t.TempDir(), t.TempDir(), src(nil), engine.Selection{})
		if res.Status != core.StatusOK || statusOf(res, "coverage.evidence") != core.CheckPass || len(res.Findings) != 0 ||
			!strings.Contains(strings.Join(res.Notes, "\n"), "증거가 없는 항목 9개") {
			t.Fatalf("status %s, check %s, notes %v", res.Status, statusOf(res, "coverage.evidence"), res.Notes)
		}
	})

	t.Run("no standards: not applicable", func(t *testing.T) {
		res := engineRun(t, "version: 1\n", t.TempDir(), t.TempDir(), src(nil), engine.Selection{})
		if res.Status != core.StatusSkipped || res.Skip != core.SkipNotApplicable || statusOf(res, "coverage.evidence") != core.CheckNotApplicable {
			t.Fatalf("status %s, skip %s, check %s", res.Status, res.Skip, statusOf(res, "coverage.evidence"))
		}
	})

	// The property the design rests on: the attestations are read from the policy folder, which is a copy
	// taken from the base branch when a pull request is examined. A file in the examined tree attests nothing.
	t.Run("the examined tree cannot attest its own controls", func(t *testing.T) {
		const cfg = enforced + "  attestations: policy/attestations.yml\n"
		tree, baseCopy := t.TempDir(), t.TempDir()
		writePolicy(t, tree, "policy/attestations.yml", apiAttestations("verified"))
		writePolicy(t, baseCopy, "policy/attestations.yml", attestationsFile())
		res := engineRun(t, cfg, tree, baseCopy, src(nil), engine.Selection{})
		if statusOf(res, "coverage.evidence") != core.CheckFail || len(res.Findings) != 9 {
			t.Fatalf("the file of the tree was used: check %s, %d findings (%s)", statusOf(res, "coverage.evidence"), len(res.Findings), res.Reason)
		}
		// The other way round: the statements are in the policy folder, the tree has none.
		res = engineRun(t, cfg, baseCopy, tree, src(nil), engine.Selection{})
		if res.Status != core.StatusOK || statusOf(res, "coverage.evidence") != core.CheckPass || len(res.Findings) != 0 {
			t.Fatalf("the file of the policy folder was not used: status %s (%s), %d findings", res.Status, res.Reason, len(res.Findings))
		}
		// The policy folder has no file at all, the tree has one: an error, not a pass and not the tree's file.
		res = engineRun(t, cfg, tree, t.TempDir(), src(nil), engine.Selection{})
		if res.Status != core.StatusError || statusOf(res, "coverage.evidence") != core.CheckError || !strings.Contains(res.Reason, "찾지 못했어요") {
			t.Fatalf("status %s (%s), check %s", res.Status, res.Reason, statusOf(res, "coverage.evidence"))
		}
	})

	t.Run("errors", func(t *testing.T) {
		for name, tc := range map[string]struct {
			cfg  string
			src  Source
			want string
		}{
			"a setting below providers.coverage": {enforced + "providers:\n  coverage:\n    mode: lenient\n", src(nil), "providers.coverage 에는 설정이 없어요"},
			"no source":                          {enforced, Source{}, "연결되지 않았어요"},
			"a source without results":           {enforced, Source{Providers: src(nil).Providers}, "연결되지 않았어요"},
			"results that cannot be read": {enforced, Source{Providers: src(nil).Providers, Results: func() ([]*core.Result, error) {
				return nil, errors.New("the results folder is gone")
			}}, "다른 제공자의 결과를 읽지 못했어요"},
			"a matrix that cannot be stored": {enforced, Source{Providers: src(nil).Providers, Results: src(nil).Results, Matrix: func(*Matrix) error {
				return errors.New("the disk is full")
			}}, "커버리지 매트릭스를 남기지 못했어요"},
			"an unknown standard": {"version: 1\ncoverage:\n  standards: [asvs-9.9]\n  enforce: true\n", src(nil), "모르는 기준"},
			"a mapping to an unknown control": {enforced, Source{Results: src(nil).Results, Providers: func() []engine.ProviderInfo {
				return []engine.ProviderInfo{described("scanner", check("scan.authz", "api-top10-2023:API11:2023"))}
			}}, "기준 목록에 없는 항목"},
		} {
			t.Run(name, func(t *testing.T) {
				res := engineRun(t, tc.cfg, t.TempDir(), t.TempDir(), tc.src, engine.Selection{})
				if res.Status != core.StatusError || statusOf(res, "coverage.evidence") != core.CheckError || !strings.Contains(res.Reason, tc.want) {
					t.Fatalf("status %s, check %s, reason %q", res.Status, statusOf(res, "coverage.evidence"), res.Reason)
				}
			})
		}
	})
}

// TestProviderUsesTheClockOfTheEngine: the dates of the attestations are held against the moment the engine
// gives, not against the clock of the machine. The moment here is years away from any day the test runs on.
func TestProviderUsesTheClockOfTheEngine(t *testing.T) {
	const cfg = "version: 1\ncoverage:\n  standards: [api-top10-2023]\n  enforce: true\n  attestations: attestations.yml\n"
	src := Source{
		Providers: func() []engine.ProviderInfo { return nil },
		Results:   func() ([]*core.Result, error) { return nil, nil },
	}
	var entries []string
	for i := 1; i <= 10; i++ {
		entries = append(entries, attestation(fmt.Sprintf("api-top10-2023:API%d:2023", i), "verified", "2041-02-01", "2041-08-01"))
	}
	policy := t.TempDir()
	writePolicy(t, policy, "attestations.yml", attestationsFile(entries...))
	at := func(s string) time.Time {
		v, err := time.Parse(time.RFC3339, s)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	// In force at the engine's moment: everything is attested.
	res := engineRunAt(t, at("2041-03-01T00:00:00Z"), cfg, t.TempDir(), policy, src, engine.Selection{})
	if res.Status != core.StatusOK || statusOf(res, "coverage.evidence") != core.CheckPass || len(res.Findings) != 0 {
		t.Fatalf("in force: status %s (%s), %d findings", res.Status, res.Reason, len(res.Findings))
	}
	// A day after the last day: every statement is over.
	res = engineRunAt(t, at("2041-08-02T00:00:00Z"), cfg, t.TempDir(), policy, src, engine.Selection{})
	if statusOf(res, "coverage.evidence") != core.CheckFail || len(res.Findings) != 10 || res.Findings[0].ID != "coverage.expired" {
		t.Fatalf("over: check %s, %d findings (%s)", statusOf(res, "coverage.evidence"), len(res.Findings), res.Reason)
	}
	// Before the day of verification: the file is refused, because it is dated in the future.
	res = engineRunAt(t, at("2041-01-01T00:00:00Z"), cfg, t.TempDir(), policy, src, engine.Selection{})
	if res.Status != core.StatusError || !strings.Contains(res.Reason, "아직 오지 않은 날") {
		t.Fatalf("before: status %s (%s)", res.Status, res.Reason)
	}
}

// TestProviderDirectly calls the provider the way the engine does, without the engine around it.
func TestProviderDirectly(t *testing.T) {
	ctx := context.Background()
	p := NewProvider(Source{
		Providers: func() []engine.ProviderInfo { return nil },
		Results:   func() ([]*core.Result, error) { return nil, nil },
	})
	none := config.Default()
	selected := parseConfig(t, "coverage:\n  standards: [api-top10-2023]\n  enforce: true\n")
	enforcedOnly := config.Default()
	enforcedOnly.Coverage.Enforce = true

	if ok, why, err := p.Applicable(ctx, &engine.Env{Config: none}); ok || err != nil || !strings.Contains(why, "coverage.standards 가 없어서") {
		t.Fatalf("no standards: applicable=%v, %q, %v", ok, why, err)
	}
	if ok, why, err := p.Applicable(ctx, &engine.Env{Config: selected}); !ok || why != "" || err != nil {
		t.Fatalf("standards selected: applicable=%v, %q, %v", ok, why, err)
	}
	// Enforcement without a standard has to reach the run, where it is an error; "not applicable" would hide it.
	if ok, _, err := p.Applicable(ctx, &engine.Env{Config: enforcedOnly}); !ok || err != nil {
		t.Fatalf("enforced without standards: applicable=%v, %v", ok, err)
	}
	if _, err := p.Run(ctx, &engine.Env{Config: enforcedOnly}); err == nil || !strings.Contains(err.Error(), "coverage.standards 에 기준이 없어요") {
		t.Fatalf("enforced without standards: %v", err)
	}
	// Asked to run although nothing is selected: a skipped result, not findings and not an error.
	res, err := p.Run(ctx, &engine.Env{Config: none})
	if err != nil || res.Status != core.StatusSkipped || res.Skip != core.SkipNotApplicable || len(res.Findings) != 0 {
		t.Fatalf("no standards, run anyway: %+v, %v", res, err)
	}
	// Without a clock from the engine the clock of the machine is used.
	res, err = p.Run(ctx, &engine.Env{Config: selected})
	if err != nil || len(res.Findings) != 10 || res.Stats == nil {
		t.Fatalf("without a clock: %v, %v", res, err)
	}
}

// TestRunMasksWithTheCallersRedactor: a value the gate knows to be secret does not reach the result or the
// matrix through the attestations file.
func TestRunMasksWithTheCallersRedactor(t *testing.T) {
	cat := testCatalogue(t)
	const known = "zq-internal-name-7781-kept-private"
	policy := t.TempDir()
	writePolicy(t, policy, "attestations.yml", "version: 1\nattestations:\n  - control: flat-2024:T1:2024\n    status: verified\n"+
		"    evidence: \"reviewed with "+known+" present\"\n    by: \""+known+"\"\n    date: 2026-06-01\n    expires: 2026-12-01\n")
	run := func(red *redact.Redactor) string {
		res, m := Run(RunInput{
			Config:    parseConfig(t, "coverage:\n  standards: [flat-2024]\n  enforce: true\n  attestations: attestations.yml\n"),
			PolicyDir: policy, Now: testNow, Catalogue: cat, Redactor: red,
		})
		if res.Status != core.StatusOK || m == nil || len(res.Findings) != 3 {
			t.Fatalf("status %s (%s), %d findings", res.Status, res.Reason, len(res.Findings))
		}
		matrix, err := m.JSON()
		if err != nil {
			t.Fatal(err)
		}
		all := string(matrix)
		for _, f := range res.Findings {
			all += "\n" + f.Title + "\n" + f.Description + "\n" + f.Evidence + "\n" + f.Remediation
		}
		return all
	}
	// Control: the value is there to be masked — without a redactor that knows it, it is repeated.
	if !strings.Contains(run(nil), known) {
		t.Fatal("the value does not reach the output even unmasked; the test proves nothing")
	}
	red := redact.New()
	red.Add(known)
	if strings.Contains(run(red), known) {
		t.Fatal("a value the redactor knows is repeated in the result or the matrix")
	}
}

// TestRunWithoutEnforcementSaysWhatIsOpen: the note about open controls is there from the first open control
// on, and not when nothing is open.
func TestRunWithoutEnforcementSaysWhatIsOpen(t *testing.T) {
	cat := testCatalogue(t)
	policy := t.TempDir()
	writePolicy(t, policy, "two.yml", attestationsFile(
		attestation("flat-2024:T1:2024", "verified", "2026-12-01", "2027-06-01"),
		attestation("flat-2024:T2:2024", "verified", "2026-12-01", "2027-06-01")))
	writePolicy(t, policy, "three.yml", attestationsFile(
		attestation("flat-2024:T1:2024", "verified", "2026-12-01", "2027-06-01"),
		attestation("flat-2024:T2:2024", "verified", "2026-12-01", "2027-06-01"),
		attestation("flat-2024:T3:2024", "not_applicable", "2026-12-01", "2027-06-01")))
	notes := func(file string) string {
		res, _ := Run(RunInput{Config: parseConfig(t, "coverage:\n  standards: [flat-2024]\n  attestations: "+file+"\n"), PolicyDir: policy, Now: testNow, Catalogue: cat})
		if res.Status != core.StatusOK || len(res.Findings) != 0 {
			t.Fatalf("%s: status %s (%s), %d findings", file, res.Status, res.Reason, len(res.Findings))
		}
		return strings.Join(res.Notes, "\n")
	}
	if got := notes("two.yml"); !strings.Contains(got, "증거가 없는 항목 1개와 확인 기록이 만료된 항목 0개를 문제로 올리지 않았어요") {
		t.Errorf("one control open: %q", got)
	}
	if got := notes("three.yml"); got != "" {
		t.Errorf("nothing open: %q", got)
	}
}

// TestRunMasksItsErrors: what the configuration says is repeated in an error, so the error goes through the
// caller's redactor too.
func TestRunMasksItsErrors(t *testing.T) {
	cat := testCatalogue(t)
	const known = "zq-internal-name-7781-kept-private"
	reason := func(red *redact.Redactor) string {
		cfg := config.Default()
		cfg.Coverage.Standards = []string{"flat-2024"}
		cfg.Coverage.Attestations = "../" + known + ".yml"
		res, m := Run(RunInput{Config: cfg, PolicyDir: t.TempDir(), Now: testNow, Catalogue: cat, Redactor: red})
		if res.Status != core.StatusError || m != nil || !strings.Contains(res.Reason, "상대 경로여야") {
			t.Fatalf("status %s, reason %q", res.Status, res.Reason)
		}
		return res.Reason
	}
	if !strings.Contains(reason(nil), known) {
		t.Fatal("the value does not reach the error even unmasked; the test proves nothing")
	}
	red := redact.New()
	red.Add(known)
	if strings.Contains(reason(red), known) {
		t.Fatal("a value the redactor knows is repeated in the reason of the result")
	}
}
