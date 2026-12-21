package coverage

import (
	"encoding/json"
	"fmt"
	"math/rand"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/seraphicness/secgate/internal/core"
	"github.com/seraphicness/secgate/internal/engine"
	"github.com/seraphicness/secgate/internal/redact"
)

const subject = "lv-1.0:1.1.1"

// TestJudgeRules states every rule of the automatic judgement on one control, each with the case beside it
// that differs in one thing and ends otherwise.
func TestJudgeRules(t *testing.T) {
	cat := testCatalogue(t)
	full, part := check("a.full", subject), check("a.part", subject+"~")
	other := check("b.full", subject)
	pass, fail := core.CheckPass, core.CheckFail
	failedRun := func(provider string, runs ...core.CheckRun) *core.Result {
		r := ran(provider, runs...)
		r.Status = core.StatusError
		return r
	}
	skippedRun := func(provider string, runs ...core.CheckRun) *core.Result {
		r := ran(provider, runs...)
		r.Status, r.Skip = core.StatusSkipped, core.SkipDisabled
		return r
	}
	withFindings := func(r *core.Result, checkID string) *core.Result {
		r.Findings = append(r.Findings, core.Finding{Provider: r.Provider, Check: checkID, ID: "x", Kind: core.KindSAST, Severity: core.SeverityLow, Title: "x"})
		return r
	}
	onTarget := func(r *core.Result, target string) *core.Result {
		r.Target = target
		return r
	}
	cases := []struct {
		name      string
		providers []engine.ProviderInfo
		results   []*core.Result
		status    Status
		why       string
	}{
		{"no check is mapped", []engine.ProviderInfo{described("p1", check("a.other", "lv-1.0:2.1"))}, []*core.Result{ran("p1", outcomeRun("a.other", pass))}, StatusUnmapped, WhyNoCheck},
		{"no provider at all", nil, nil, StatusUnmapped, WhyNoCheck},

		{"a full check passed", []engine.ProviderInfo{described("p1", full)}, []*core.Result{ran("p1", outcomeRun("a.full", pass))}, StatusPassed, ""},
		{"a full check failed", []engine.ProviderInfo{described("p1", full)}, []*core.Result{ran("p1", outcomeRun("a.full", fail))}, StatusFailed, ""},
		{"a full check ended in an error", []engine.ProviderInfo{described("p1", full)}, []*core.Result{failedRun("p1", outcomeRun("a.full", core.CheckError))}, StatusUnmapped, WhyCheckError},
		{"a full check was skipped", []engine.ProviderInfo{described("p1", full)}, []*core.Result{skippedRun("p1", outcomeRun("a.full", core.CheckSkipped))}, StatusUnmapped, WhyNoEvidence},
		{"a full check was not applicable", []engine.ProviderInfo{described("p1", full)}, []*core.Result{skippedRun("p1", outcomeRun("a.full", core.CheckNotApplicable))}, StatusUnmapped, WhyNoEvidence},
		{"a full check left no result", []engine.ProviderInfo{described("p1", full)}, nil, StatusUnmapped, WhyCheckMissing},
		{"the provider ran, the check has no outcome", []engine.ProviderInfo{described("p1", full, check("a.other"))}, []*core.Result{ran("p1", outcomeRun("a.other", pass))}, StatusUnmapped, WhyCheckMissing},

		{"only a partial check passed", []engine.ProviderInfo{described("p1", part)}, []*core.Result{ran("p1", outcomeRun("a.part", pass))}, StatusUnmapped, WhyPartialOnly},
		{"two partial checks passed", []engine.ProviderInfo{described("p1", part), described("p2", check("b.part", subject+"~"))}, []*core.Result{ran("p1", outcomeRun("a.part", pass)), ran("p2", outcomeRun("b.part", pass))}, StatusUnmapped, WhyPartialOnly},
		{"a partial check failed", []engine.ProviderInfo{described("p1", part)}, []*core.Result{ran("p1", outcomeRun("a.part", fail))}, StatusFailed, ""},
		{"a full check passed, a partial one failed", []engine.ProviderInfo{described("p1", full, part)}, []*core.Result{ran("p1", outcomeRun("a.full", pass), outcomeRun("a.part", fail))}, StatusFailed, ""},
		{"a full and a partial check passed", []engine.ProviderInfo{described("p1", full, part)}, []*core.Result{ran("p1", outcomeRun("a.full", pass), outcomeRun("a.part", pass))}, StatusPassed, ""},
		{"a full check passed, a partial one ended in an error", []engine.ProviderInfo{described("p1", full, part)}, []*core.Result{ran("p1", outcomeRun("a.full", pass), outcomeRun("a.part", core.CheckError))}, StatusUnmapped, WhyCheckError},

		{"a full check passed, another one too", []engine.ProviderInfo{described("p1", full), described("p2", other)}, []*core.Result{ran("p1", outcomeRun("a.full", pass)), ran("p2", outcomeRun("b.full", pass))}, StatusPassed, ""},
		{"a full check passed, another one failed", []engine.ProviderInfo{described("p1", full), described("p2", other)}, []*core.Result{ran("p1", outcomeRun("a.full", pass)), ran("p2", outcomeRun("b.full", fail))}, StatusFailed, ""},
		{"a full check passed, another one ended in an error", []engine.ProviderInfo{described("p1", full), described("p2", other)}, []*core.Result{ran("p1", outcomeRun("a.full", pass)), failedRun("p2", outcomeRun("b.full", core.CheckError))}, StatusUnmapped, WhyCheckError},
		{"a full check passed, another one is missing", []engine.ProviderInfo{described("p1", full), described("p2", other)}, []*core.Result{ran("p1", outcomeRun("a.full", pass))}, StatusUnmapped, WhyCheckMissing},
		{"a full check passed, another one was skipped", []engine.ProviderInfo{described("p1", full), described("p2", other)}, []*core.Result{ran("p1", outcomeRun("a.full", pass)), skippedRun("p2", outcomeRun("b.full", core.CheckSkipped))}, StatusPassed, ""},
		{"a full check passed, another one was not applicable", []engine.ProviderInfo{described("p1", full), described("p2", other)}, []*core.Result{ran("p1", outcomeRun("a.full", pass)), skippedRun("p2", outcomeRun("b.full", core.CheckNotApplicable))}, StatusPassed, ""},
		{"an error and a missing check: the error is named", []engine.ProviderInfo{described("p1", full), described("p2", other)}, []*core.Result{failedRun("p1", outcomeRun("a.full", core.CheckError))}, StatusUnmapped, WhyCheckError},
		{"a missing check and a partial pass: the missing one is named", []engine.ProviderInfo{described("p1", part), described("p2", other)}, []*core.Result{ran("p1", outcomeRun("a.part", pass))}, StatusUnmapped, WhyCheckMissing},

		{"an experimental check passed", []engine.ProviderInfo{described("p1", experimental(full))}, []*core.Result{ran("p1", outcomeRun("a.full", pass))}, StatusUnmapped, WhyNoEvidence},
		{"an experimental check failed", []engine.ProviderInfo{described("p1", experimental(full))}, []*core.Result{ran("p1", outcomeRun("a.full", fail))}, StatusFailed, ""},
		{"a check of an experimental provider passed", []engine.ProviderInfo{{ID: "p1", Checks: []engine.CheckSpec{full}, Experimental: true}}, []*core.Result{ran("p1", outcomeRun("a.full", pass))}, StatusUnmapped, WhyNoEvidence},
		{"a proven and an experimental check passed", []engine.ProviderInfo{described("p1", full), described("p2", experimental(other))}, []*core.Result{ran("p1", outcomeRun("a.full", pass)), ran("p2", outcomeRun("b.full", pass))}, StatusPassed, ""},
		{"a proven check passed, an experimental one was skipped", []engine.ProviderInfo{described("p1", full), described("p2", experimental(other))}, []*core.Result{ran("p1", outcomeRun("a.full", pass)), ran("p2", outcomeRun("b.full", core.CheckSkipped))}, StatusPassed, ""},
		{"a proven check passed, an experimental one ended in an error", []engine.ProviderInfo{described("p1", full), described("p2", experimental(other))}, []*core.Result{ran("p1", outcomeRun("a.full", pass)), failedRun("p2", outcomeRun("b.full", core.CheckError))}, StatusUnmapped, WhyCheckError},
		{"an experimental partial check passed", []engine.ProviderInfo{described("p1", experimental(part))}, []*core.Result{ran("p1", outcomeRun("a.part", pass))}, StatusUnmapped, WhyNoEvidence},

		{"a pass inside a run that failed", []engine.ProviderInfo{described("p1", full)}, []*core.Result{failedRun("p1", outcomeRun("a.full", pass))}, StatusUnmapped, WhyCheckError},
		{"a pass inside a run that was skipped", []engine.ProviderInfo{described("p1", full)}, []*core.Result{skippedRun("p1", outcomeRun("a.full", pass))}, StatusUnmapped, WhyCheckError},
		{"a pass with a count of findings", []engine.ProviderInfo{described("p1", full)}, []*core.Result{ran("p1", core.CheckRun{ID: "a.full", Status: pass, Findings: 1})}, StatusFailed, ""},
		{"a pass with findings in the result", []engine.ProviderInfo{described("p1", full)}, []*core.Result{withFindings(ran("p1", outcomeRun("a.full", pass)), "a.full")}, StatusFailed, ""},
		{"a pass beside findings of another check", []engine.ProviderInfo{described("p1", full, check("a.other"))}, []*core.Result{withFindings(ran("p1", outcomeRun("a.full", pass), outcomeRun("a.other", fail)), "a.other")}, StatusPassed, ""},
		{"an error with findings", []engine.ProviderInfo{described("p1", full)}, []*core.Result{withFindings(failedRun("p1", outcomeRun("a.full", core.CheckError)), "a.full")}, StatusFailed, ""},
		{"findings of a check that has no outcome", []engine.ProviderInfo{described("p1", full)}, []*core.Result{withFindings(ran("p1"), "a.full")}, StatusFailed, ""},
		{"a status in upper case", []engine.ProviderInfo{described("p1", full)}, []*core.Result{ran("p1", outcomeRun("a.full", "PASS"))}, StatusUnmapped, WhyCheckError},
		{"a status nobody knows", []engine.ProviderInfo{described("p1", full)}, []*core.Result{ran("p1", outcomeRun("a.full", "ok"))}, StatusUnmapped, WhyCheckError},
		{"an empty status", []engine.ProviderInfo{described("p1", full)}, []*core.Result{ran("p1", outcomeRun("a.full", ""))}, StatusUnmapped, WhyCheckError},

		{"two images, both passed", []engine.ProviderInfo{described("p1", full)}, []*core.Result{onTarget(ran("p1", outcomeRun("a.full", pass)), "api"), onTarget(ran("p1", outcomeRun("a.full", pass)), "web")}, StatusPassed, ""},
		{"two images, one failed", []engine.ProviderInfo{described("p1", full)}, []*core.Result{onTarget(ran("p1", outcomeRun("a.full", pass)), "api"), onTarget(ran("p1", outcomeRun("a.full", fail)), "web")}, StatusFailed, ""},
		{"two images, one ended in an error", []engine.ProviderInfo{described("p1", full)}, []*core.Result{onTarget(ran("p1", outcomeRun("a.full", pass)), "api"), onTarget(failedRun("p1", outcomeRun("a.full", core.CheckError)), "web")}, StatusUnmapped, WhyCheckError},
		{"two images, one was not applicable", []engine.ProviderInfo{described("p1", full)}, []*core.Result{onTarget(ran("p1", outcomeRun("a.full", pass)), "api"), onTarget(skippedRun("p1", outcomeRun("a.full", core.CheckNotApplicable)), "web")}, StatusPassed, ""},
		{"the same result twice", []engine.ProviderInfo{described("p1", full)}, []*core.Result{ran("p1", outcomeRun("a.full", pass)), ran("p1", outcomeRun("a.full", pass))}, StatusPassed, ""},
		{"a passing copy beside a failing result", []engine.ProviderInfo{described("p1", full)}, []*core.Result{ran("p1", outcomeRun("a.full", pass)), ran("p1", outcomeRun("a.full", fail))}, StatusFailed, ""},

		{"a pass of a provider that is not described", []engine.ProviderInfo{described("p1", full)}, []*core.Result{ran("p9", outcomeRun("a.full", pass))}, StatusUnmapped, WhyCheckMissing},
		{"a pass of another provider's check of the same name", []engine.ProviderInfo{described("p1", full), described("p2", check("a.full"))}, []*core.Result{ran("p2", outcomeRun("a.full", pass))}, StatusUnmapped, WhyCheckMissing},
		{"a pass of a check mapped to another control", []engine.ProviderInfo{described("p1", check("a.full", "lv-1.0:1.1.2"))}, []*core.Result{ran("p1", outcomeRun("a.full", pass))}, StatusUnmapped, WhyNoCheck},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m := mustEvaluate(t, Input{Catalogue: cat, Standards: []string{"lv-1.0"}, Providers: tc.providers, Results: tc.results})
			got := cell(t, m, subject)
			if got.Status != tc.status || got.Why != tc.why {
				t.Fatalf("status %s (%s), want %s (%s); checks %+v", got.Status, got.Why, tc.status, tc.why, got.Checks)
			}
			if got.Attestation != nil {
				t.Fatalf("an attestation out of nowhere: %+v", got.Attestation)
			}
		})
	}
}

// TestAttestationRules: what a person's statement changes, and what it cannot change.
func TestAttestationRules(t *testing.T) {
	cat := testCatalogue(t)
	full, part := check("a.full", subject), check("a.part", subject+"~")
	inForce := attestation(subject, "verified", "2026-12-01", "2027-06-01")
	notApplicable := attestation(subject, "not_applicable", "2026-12-01", "2027-06-01")
	lastDay := attestation(subject, "verified", "2026-12-01", "2026-12-21")
	over := attestation(subject, "verified", "2026-06-01", "2026-12-20")
	overNA := attestation(subject, "not_applicable", "2026-06-01", "2026-12-20")
	type auto struct {
		providers []engine.ProviderInfo
		results   []*core.Result
	}
	nothing := auto{}
	passed := auto{[]engine.ProviderInfo{described("p1", full)}, []*core.Result{ran("p1", outcomeRun("a.full", core.CheckPass))}}
	failed := auto{[]engine.ProviderInfo{described("p1", full)}, []*core.Result{ran("p1", outcomeRun("a.full", core.CheckFail))}}
	partial := auto{[]engine.ProviderInfo{described("p1", part)}, []*core.Result{ran("p1", outcomeRun("a.part", core.CheckPass))}}
	partialFailed := auto{[]engine.ProviderInfo{described("p1", part)}, []*core.Result{ran("p1", outcomeRun("a.part", core.CheckFail))}}
	errored := auto{[]engine.ProviderInfo{described("p1", full)}, []*core.Result{ran("p1", outcomeRun("a.full", core.CheckError))}}
	missing := auto{[]engine.ProviderInfo{described("p1", full)}, nil}
	skipped := auto{[]engine.ProviderInfo{described("p1", full)}, []*core.Result{ran("p1", outcomeRun("a.full", core.CheckSkipped))}}
	for _, tc := range []struct {
		name   string
		auto   auto
		entry  string
		status Status
		why    string
		used   bool
	}{
		{"no check, verified", nothing, inForce, StatusAttested, "", true},
		{"no check, not applicable", nothing, notApplicable, StatusNotApplicable, "", true},
		{"no check, verified, on the last day", nothing, lastDay, StatusAttested, "", true},
		{"no check, verified, the day after the last", nothing, over, StatusExpired, "", true},
		{"no check, not applicable, over", nothing, overNA, StatusExpired, "", true},
		{"partial evidence, verified", partial, inForce, StatusAttested, "", true},
		{"partial evidence, verified, over", partial, over, StatusExpired, "", true},
		{"partial evidence, not applicable", partial, notApplicable, StatusNotApplicable, "", true},
		{"a check in error, verified", errored, inForce, StatusAttested, "", true},
		{"a missing check, verified", missing, inForce, StatusAttested, "", true},
		{"a skipped check, verified", skipped, inForce, StatusAttested, "", true},
		{"passed, verified", passed, inForce, StatusPassed, "", false},
		{"passed, a statement that is over", passed, over, StatusPassed, "", false},
		{"passed, not applicable", passed, notApplicable, StatusPassed, "", false},
		{"failed, verified", failed, inForce, StatusFailed, "", false},
		{"failed, not applicable", failed, notApplicable, StatusFailed, "", false},
		{"failed, a statement that is over", failed, over, StatusFailed, "", false},
		{"a partial check failed, verified", partialFailed, inForce, StatusFailed, "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := mustEvaluate(t, Input{
				Catalogue: cat, Standards: []string{"lv-1.0"}, Providers: tc.auto.providers, Results: tc.auto.results,
				Attestations: mustAttest(t, cat, testNow, tc.entry),
			})
			got := cell(t, m, subject)
			if got.Status != tc.status || got.Why != tc.why {
				t.Fatalf("status %s (%s), want %s (%s)", got.Status, got.Why, tc.status, tc.why)
			}
			if got.Attestation == nil || got.Attestation.Used != tc.used {
				t.Fatalf("attestation %+v, want used=%v", got.Attestation, tc.used)
			}
			// The control beside it has no statement and is judged without one.
			if next := cell(t, m, "lv-1.0:1.1.2"); next.Status != StatusUnmapped || next.Attestation != nil {
				t.Fatalf("the statement reached another control: %+v", next)
			}
		})
	}

	// The same statement at three moments: the last second of its last day, and the first second after it.
	entry := mustAttest(t, cat, testNow, lastDay)
	for moment, want := range map[string]Status{
		"2026-12-21T23:59:59Z": StatusAttested,
		"2026-12-22T00:00:00Z": StatusExpired,
		"2027-06-01T00:00:00Z": StatusExpired,
	} {
		now, _ := time.Parse(time.RFC3339, moment)
		m := mustEvaluate(t, Input{Catalogue: cat, Standards: []string{"lv-1.0"}, Attestations: entry, Now: now})
		if got := cell(t, m, subject); got.Status != want || got.Attestation.Expired != (want == StatusExpired) {
			t.Errorf("at %s: %s, want %s", moment, got.Status, want)
		}
	}
}

// TestEvaluateSetupErrors: a wrong setup is an error, never a matrix with holes.
func TestEvaluateSetupErrors(t *testing.T) {
	cat := testCatalogue(t)
	base := func() Input {
		return Input{Catalogue: cat, Standards: []string{"lv-1.0"}, Now: testNow,
			Providers: []engine.ProviderInfo{described("p1", check("a.full", subject))},
			Results:   []*core.Result{ran("p1", outcomeRun("a.full", core.CheckPass))}}
	}
	if _, err := Evaluate(base()); err != nil {
		t.Fatalf("the unbroken input is refused: %v", err)
	}
	for name, tc := range map[string]struct {
		break_ func(in *Input)
		want   []string
	}{
		"no moment":           {func(in *Input) { in.Now = time.Time{} }, []string{"판정 시각"}},
		"an unknown selector": {func(in *Input) { in.Standards = []string{"lv-1.0", "nope-1"} }, []string{"모르는 기준"}},
		"a mapping to an unknown control": {func(in *Input) {
			in.Providers = []engine.ProviderInfo{described("p1", check("a.full", "lv-1.0:9.9.9"))}
		}, []string{"p1 의 검사 a.full", `"lv-1.0:9.9.9"`, "기준 목록에 없는 항목"}},
		"a mapping to an unknown standard": {func(in *Input) {
			in.Providers = []engine.ProviderInfo{described("p1", check("a.full", "pci-4.0:6.2.4"))}
		}, []string{`"pci-4.0:6.2.4"`, "기준 목록에 없는 항목"}},
		"a partial mapping to an unknown control": {func(in *Input) {
			in.Providers = []engine.ProviderInfo{described("p1", check("a.full", "lv-1.0:9.9.9~"))}
		}, []string{"기준 목록에 없는 항목"}},
		"a mapping to a chapter": {func(in *Input) { in.Providers = []engine.ProviderInfo{described("p1", check("a.full", "lv-1.0:G1"))} }, []string{"기준 목록에 없는 항목"}},
		"a mapping in another case": {func(in *Input) {
			in.Providers = []engine.ProviderInfo{described("p1", check("a.full", "flat-2024:t1:2024"))}
		}, []string{"기준 목록에 없는 항목"}},
		"a mapping with a wildcard": {func(in *Input) {
			in.Providers = []engine.ProviderInfo{described("p1", check("a.full", "lv-1.0:1.1.*"))}
		}, []string{"하나씩"}},
		"a mapping without a standard": {func(in *Input) { in.Providers = []engine.ProviderInfo{described("p1", check("a.full", "1.1.1"))} }, []string{"형태가 아니에요"}},
		"a mapping with space": {func(in *Input) {
			in.Providers = []engine.ProviderInfo{described("p1", check("a.full", " lv-1.0:1.1.1"))}
		}, []string{"공백"}},
		"a mapping with two marks": {func(in *Input) {
			in.Providers = []engine.ProviderInfo{described("p1", check("a.full", "lv-1.0:1.1.1~~"))}
		}, []string{"형태가 아니에요"}},
		"an empty mapping": {func(in *Input) { in.Providers = []engine.ProviderInfo{described("p1", check("a.full", ""))} }, []string{"비어 있어요"}},
		"a control twice in one check": {func(in *Input) {
			in.Providers = []engine.ProviderInfo{described("p1", check("a.full", subject, subject))}
		}, []string{"두 번 적혀"}},
		"a control full and partial in one check": {func(in *Input) {
			in.Providers = []engine.ProviderInfo{described("p1", check("a.full", subject, subject+"~"))}
		}, []string{"두 번 적혀"}},
		"a mapping to an unknown control of a standard that is not selected": {func(in *Input) {
			in.Providers = []engine.ProviderInfo{described("p1", check("a.full", subject, "flat-2024:T9:2024"))}
		}, []string{"기준 목록에 없는 항목"}},
		"a provider described twice": {func(in *Input) { in.Providers = append(in.Providers, described("p1", check("a.other"))) }, []string{"두 번 설명"}},
		"a result that is nil":       {func(in *Input) { in.Results = append(in.Results, nil) }, []string{"비어 있어요"}},
	} {
		t.Run(name, func(t *testing.T) {
			in := base()
			tc.break_(&in)
			m, err := Evaluate(in)
			wantError(t, err, tc.want...)
			if m != nil {
				t.Fatal("a matrix is returned beside the error")
			}
		})
	}
	// A mapping to a control of a standard that exists and is not selected is fine: it is evidence for nothing here.
	in := base()
	in.Providers = []engine.ProviderInfo{described("p1", check("a.full", subject, "flat-2024:T1:2024~"))}
	if _, err := Evaluate(in); err != nil {
		t.Fatalf("a mapping to a standard that is not selected: %v", err)
	}
	// Every wrong mapping is reported, with the exact count.
	var specs []engine.CheckSpec
	for i := 0; i < maxListedProblems+3; i++ {
		specs = append(specs, check(fmt.Sprintf("a.c%02d", i), fmt.Sprintf("lv-1.0:9.%d", i)))
	}
	in = base()
	in.Providers = []engine.ProviderInfo{described("p1", specs...)}
	_, err := Evaluate(in)
	wantError(t, err, "문제가 23개", "외 3개")
}

// TestMatrixShape pins the matrix as the report reads it: names, order, counts.
func TestMatrixShape(t *testing.T) {
	cat := testCatalogue(t)
	in := Input{
		Catalogue: cat, Standards: []string{"lv-1.0@L2", "flat-2024"}, Now: time.Date(2026, 12, 21, 21, 30, 15, 999, time.FixedZone("KST", 9*3600)),
		Providers: []engine.ProviderInfo{
			described("zz", check("z.full", "lv-1.0:1.1.1")),
			described("aa", check("a.part", "lv-1.0:1.1.1~", "lv-1.0:1.1.2~"), check("a.full", "lv-1.0:2.1", "flat-2024:T1:2024")),
		},
		Results: []*core.Result{
			ran("aa", outcomeRun("a.part", core.CheckPass), outcomeRun("a.full", core.CheckFail)),
			ran("zz", outcomeRun("z.full", core.CheckPass)),
			ran("stranger", outcomeRun("s.x", core.CheckPass)),
		},
		Attestations: mustAttest(t, cat, testNow,
			attestation("lv-1.0:1.1.1", "verified", "2026-12-01", "2027-06-01"),
			attestation("lv-1.0:1.1.2", "verified", "2026-12-01", "2027-06-01"),
			attestation("lv-1.0:1.1.3", "verified", "2026-12-01", "2027-06-01"),
			attestation("lv-1.0:2.1", "not_applicable", "2026-12-01", "2027-06-01"),
			attestation("lv-1.0:2.2", "not_applicable", "2026-06-01", "2026-12-01"),
			attestation("flat-2024:T2:2024", "not_applicable", "2026-12-01", "2027-06-01"),
			attestation("big-1:B001", "verified", "2026-12-01", "2027-06-01"),
		),
	}
	m := mustEvaluate(t, in)
	if m.Schema != "secgate.coverage/v1" || !m.At.Equal(time.Date(2026, 12, 21, 12, 30, 15, 0, time.UTC)) || m.At.Location() != time.UTC {
		t.Fatalf("schema %q at %v", m.Schema, m.At)
	}
	var order []string
	for _, s := range m.Standards {
		for _, c := range s.Controls {
			order = append(order, c.Ref+"="+string(c.Status))
		}
	}
	want := "lv-1.0:1.1.1=passed lv-1.0:1.1.2=attested lv-1.0:2.1=failed lv-1.0:2.2=expired " +
		"flat-2024:T1:2024=failed flat-2024:T2:2024=not_applicable flat-2024:T3:2024=unmapped"
	if got := strings.Join(order, " "); got != want {
		t.Fatalf("controls\n got %s\nwant %s", got, want)
	}
	if want := (Counts{Total: 7, Passed: 1, Failed: 2, Attested: 1, NotApplicable: 1, Expired: 1, Unmapped: 1}); m.Summary != want {
		t.Fatalf("summary %+v", m.Summary)
	}
	if lv := m.Standards[0]; lv.Counts != (Counts{Total: 4, Passed: 1, Failed: 1, Attested: 1, Expired: 1}) || lv.Selector != "lv-1.0@L2" ||
		lv.License != "CC-BY-SA-4.0" || lv.Attribution != "Test Standard, the test authors." || lv.Version != "1.0.0" {
		t.Fatalf("first standard: %+v", lv)
	}
	first := cell(t, m, "lv-1.0:1.1.1")
	if got := fmt.Sprint(first.Checks); got != "[{aa a.part true false pass} {zz z.full false false pass}]" {
		t.Fatalf("checks of the first control: %s", got)
	}
	if first.Group != "G1.1" || first.Level != "L1" || first.Text != "Verify the first thing." || first.ID != "1.1.1" {
		t.Fatalf("first control: %+v", first)
	}
	if a := first.Attestation; a == nil || a.Used || a.Date != "2026-12-01" || a.Expires != "2027-06-01" || a.By != "reviewer" || a.Status != AttestVerified {
		t.Fatalf("attestation of the first control: %+v", a)
	}
	notes := strings.Join(m.Notes, "\n")
	for _, part := range []string{
		"실패로 판정한 항목이 1개 있어요: lv-1.0:2.1",
		"확인 기록이 쓰이지 않은 항목이 1개 있어요: lv-1.0:1.1.1",
		"판정하지 않은 항목이 2개 있어요: big-1:B001, lv-1.0:1.1.3",
		`설명이 없는 제공자 1곳의 결과는 증거로 쓰지 않았어요: "stranger"`,
	} {
		if !strings.Contains(notes, part) {
			t.Errorf("the notes do not say %q:\n%s", part, notes)
		}
	}

	data, err := m.JSON()
	if err != nil {
		t.Fatal(err)
	}
	var wire map[string]any
	if err := json.Unmarshal(data, &wire); err != nil {
		t.Fatal(err)
	}
	if wire["schema"] != MatrixSchema || wire["at"] != "2026-12-21T12:30:15Z" {
		t.Fatalf("wire: schema %v at %v", wire["schema"], wire["at"])
	}
	control := wire["standards"].([]any)[0].(map[string]any)["controls"].([]any)[0].(map[string]any)
	for _, key := range []string{"ref", "id", "group", "level", "text", "status", "checks", "attestation"} {
		if _, ok := control[key]; !ok {
			t.Errorf("a control of the matrix has no %q: %v", key, control)
		}
	}
	if got := control["checks"].([]any)[0].(map[string]any); got["provider"] != "aa" || got["check"] != "a.part" || got["partial"] != true || got["outcome"] != "pass" {
		t.Errorf("wire check: %v", got)
	}
	if got := wire["summary"].(map[string]any); got["total"] != float64(7) || got["notApplicable"] != float64(1) || got["unmapped"] != float64(1) {
		t.Errorf("wire summary: %v", got)
	}
	if data[len(data)-1] != '\n' {
		t.Error("the matrix does not end with a line feed")
	}

	// No standards selected: an empty matrix, not an error; "standards" is a list, never null.
	none := mustEvaluate(t, Input{Catalogue: cat, Providers: in.Providers, Results: in.Results})
	data, _ = none.JSON()
	if none.Summary.Total != 0 || !strings.Contains(string(data), `"standards": []`) {
		t.Fatalf("an empty matrix: %s", data)
	}
}

// TestEvaluateMasksAttestationText: what a person wrote into the attestations file goes through the mask before
// it is repeated in the matrix — the mask that is handed over, or the engine's own when none is.
func TestEvaluateMasksAttestationText(t *testing.T) {
	cat := testCatalogue(t)
	const evidence = "checked the vault, password=not-a-real-one-12345"
	file := "version: 1\nattestations:\n  - control: lv-1.0:1.1.1\n    status: verified\n    evidence: \"" + evidence + "\"\n    by: \"reviewer\"\n    date: 2026-12-01\n    expires: 2027-06-01\n"
	a, err := ParseAttestations([]byte(file), cat, testNow)
	if err != nil {
		t.Fatal(err)
	}
	// Without a mask of the caller: exactly what the engine's redactor makes of the text. What that is belongs
	// to the redactor and is not pinned here.
	m := mustEvaluate(t, Input{Catalogue: cat, Standards: []string{"lv-1.0"}, Attestations: a})
	want := redact.New().String(evidence)
	if got := cell(t, m, subject).Attestation.Evidence; got != want {
		t.Fatalf("evidence in the matrix: %q, the redactor gives %q", got, want)
	}
	if want == evidence {
		t.Log("the redactor leaves the test text as it is; the default mask is not told apart from none here")
	}
	// With a mask of the caller: every text taken from the file goes through it, and nothing else does.
	shout := func(s string) string { return "<" + strings.ToUpper(s) + ">" }
	m = mustEvaluate(t, Input{Catalogue: cat, Standards: []string{"lv-1.0"}, Attestations: a, Mask: shout})
	got := cell(t, m, subject)
	if got.Attestation.By != "<REVIEWER>" || got.Attestation.Evidence != shout(evidence) || got.Attestation.Reason != "" {
		t.Fatalf("the given mask was not applied: %+v", got.Attestation)
	}
	if got.Text != "Verify the first thing." || got.Attestation.Date != "2026-12-01" || got.Attestation.Expires != "2027-06-01" {
		t.Fatalf("the mask was applied to more than the text of the file: %+v", got)
	}
	notApplicable := mustAttest(t, cat, testNow, attestation("lv-1.0:1.1.2", "not_applicable", "2026-12-01", "2027-06-01"))
	m = mustEvaluate(t, Input{Catalogue: cat, Standards: []string{"lv-1.0"}, Attestations: notApplicable, Mask: shout})
	if got := cell(t, m, "lv-1.0:1.1.2").Attestation; got.Reason != "<THE SYSTEM HAS NO SUCH FUNCTION>" || got.Evidence != "" {
		t.Fatalf("the given mask and a reason: %+v", got)
	}
}

// TestEvaluateIsDeterministic: the order in which providers and results are handed over changes nothing, and
// the input is left as it was.
func TestEvaluateIsDeterministic(t *testing.T) {
	cat := testCatalogue(t)
	rng := rand.New(rand.NewSource(7))
	for round := 0; round < 200; round++ {
		sc := randomScenario(rng, cat)
		in := sc.input(cat)
		before, _ := json.Marshal(struct {
			P []engine.ProviderInfo
			R []*core.Result
		}{in.Providers, in.Results})
		first, err := Evaluate(in)
		if err != nil {
			t.Fatal(err)
		}
		want, _ := first.JSON()
		after, _ := json.Marshal(struct {
			P []engine.ProviderInfo
			R []*core.Result
		}{in.Providers, in.Results})
		if string(before) != string(after) {
			t.Fatal("Evaluate changed its input")
		}
		for i := 0; i < 3; i++ {
			rng.Shuffle(len(in.Providers), func(a, b int) { in.Providers[a], in.Providers[b] = in.Providers[b], in.Providers[a] })
			rng.Shuffle(len(in.Results), func(a, b int) { in.Results[a], in.Results[b] = in.Results[b], in.Results[a] })
			again, err := Evaluate(in)
			if err != nil {
				t.Fatal(err)
			}
			if got, _ := again.JSON(); string(got) != string(want) {
				t.Fatalf("round %d: another order gives another matrix", round)
			}
		}
	}
}

// scenario is a random gate run over the test catalogue.
type scenario struct {
	providers []engine.ProviderInfo
	results   []*core.Result
	entries   []string
}

func (sc *scenario) input(cat *Catalogue) Input {
	in := Input{Catalogue: cat, Standards: []string{"lv-1.0", "flat-2024"}, Now: testNow,
		Providers: append([]engine.ProviderInfo{}, sc.providers...), Results: append([]*core.Result{}, sc.results...)}
	if len(sc.entries) > 0 {
		a, err := ParseAttestations([]byte(attestationsFile(sc.entries...)), cat, testNow)
		if err != nil {
			panic(err)
		}
		in.Attestations = a
	}
	return in
}

var scenarioRefs = []string{"lv-1.0:1.1.1", "lv-1.0:1.1.2", "lv-1.0:1.1.3", "lv-1.0:2.1", "lv-1.0:2.2", "flat-2024:T1:2024", "flat-2024:T2:2024", "flat-2024:T3:2024"}

func randomScenario(rng *rand.Rand, cat *Catalogue) *scenario {
	sc := &scenario{}
	statuses := []core.CheckStatus{core.CheckPass, core.CheckPass, core.CheckPass, core.CheckFail, core.CheckError, core.CheckSkipped, core.CheckNotApplicable, "passed"}
	for p := 0; p < 1+rng.Intn(4); p++ {
		info := engine.ProviderInfo{ID: fmt.Sprintf("p%d", p), Experimental: rng.Intn(12) == 0}
		for c := 0; c < 1+rng.Intn(3); c++ {
			spec := engine.CheckSpec{ID: fmt.Sprintf("c.n%d", c), Experimental: rng.Intn(8) == 0}
			for _, ref := range scenarioRefs {
				if rng.Intn(4) == 0 {
					if rng.Intn(3) == 0 {
						ref += "~"
					}
					spec.Controls = append(spec.Controls, ref)
				}
			}
			info.Checks = append(info.Checks, spec)
		}
		sc.providers = append(sc.providers, info)
		// No result, one, or one per image.
		for n := rng.Intn(3) + rng.Intn(2) - 1; n > 0; n-- {
			r := &core.Result{Provider: info.ID, Status: core.StatusOK, Target: fmt.Sprint("t", n)}
			if rng.Intn(6) == 0 {
				r.Status = []core.Status{core.StatusError, core.StatusSkipped}[rng.Intn(2)]
			}
			for _, spec := range info.Checks {
				if rng.Intn(8) == 0 {
					continue // the check left no outcome in this result
				}
				run := core.CheckRun{ID: spec.ID, Status: statuses[rng.Intn(len(statuses))]}
				if rng.Intn(15) == 0 {
					run.Findings = 1
				}
				r.Checks = append(r.Checks, run)
			}
			if rng.Intn(15) == 0 {
				r.Findings = []core.Finding{{Check: info.Checks[rng.Intn(len(info.Checks))].ID}}
			}
			sc.results = append(sc.results, r)
		}
	}
	for _, ref := range scenarioRefs {
		switch rng.Intn(6) {
		case 0:
			sc.entries = append(sc.entries, attestation(ref, "verified", "2026-12-01", "2027-06-01"))
		case 1:
			sc.entries = append(sc.entries, attestation(ref, "not_applicable", "2026-12-01", "2027-06-01"))
		case 2:
			sc.entries = append(sc.entries, attestation(ref, []string{"verified", "not_applicable"}[rng.Intn(2)], "2026-06-01", "2026-12-20"))
		}
	}
	return sc
}

// model states the rules of the brief a second time, as plainly as possible and without the helpers of the
// implementation, so that the two can be held against each other.
func model(sc *scenario, ref string) Status {
	anyFail, anyBlock, proof := false, false, false
	for _, info := range sc.providers {
		for _, spec := range info.Checks {
			mappedFull, mappedPartial := false, false
			for _, entry := range spec.Controls {
				mappedFull = mappedFull || entry == ref
				mappedPartial = mappedPartial || entry == ref+"~"
			}
			if !mappedFull && !mappedPartial {
				continue
			}
			facts, fail, block, pass := 0, false, false, false
			for _, r := range sc.results {
				if r.Provider != info.ID {
					continue
				}
				findings, listed := 0, false
				for _, f := range r.Findings {
					if f.Check == spec.ID {
						findings++
					}
				}
				for _, run := range r.Checks {
					if run.ID != spec.ID {
						continue
					}
					listed = true
					facts++
					switch {
					case run.Status == core.CheckFail || run.Findings > 0 || findings > 0:
						fail = true
					case run.Status == core.CheckPass && r.Status == core.StatusOK:
						pass = true
					case run.Status == core.CheckSkipped || run.Status == core.CheckNotApplicable:
					default:
						block = true
					}
				}
				if !listed && findings > 0 {
					facts++
					fail = true
				}
			}
			switch {
			case facts == 0:
				anyBlock = true
			case fail:
				anyFail = true
			case block:
				anyBlock = true
			case pass && mappedFull && !spec.Experimental && !info.Experimental:
				proof = true
			}
		}
	}
	switch {
	case anyFail:
		return StatusFailed
	case proof && !anyBlock:
		return StatusPassed
	}
	for _, entry := range sc.entries {
		if strings.Contains(entry, "control: "+ref+"\n") {
			switch {
			case strings.Contains(entry, "expires: 2026-12-20"):
				return StatusExpired
			case strings.Contains(entry, "status: not_applicable"):
				return StatusNotApplicable
			}
			return StatusAttested
		}
	}
	return StatusUnmapped
}

// TestEvaluateAgainstModel holds the judgement against the second statement of the rules, over random runs.
func TestEvaluateAgainstModel(t *testing.T) {
	cat := testCatalogue(t)
	rng := rand.New(rand.NewSource(20261221))
	seen := map[Status]int{}
	rounds := 4000
	if testing.Short() {
		rounds = 400
	}
	for round := 0; round < rounds; round++ {
		sc := randomScenario(rng, cat)
		m, err := Evaluate(sc.input(cat))
		if err != nil {
			t.Fatalf("round %d: %v", round, err)
		}
		total := Counts{}
		for _, ref := range scenarioRefs {
			got, want := cell(t, m, ref), model(sc, ref)
			if got.Status != want {
				dump, _ := json.MarshalIndent(sc, "", " ")
				t.Fatalf("round %d, %s: judged %s, the model says %s\nchecks %+v\n%s", round, ref, got.Status, want, got.Checks, dump)
			}
			if (got.Why != "") != (got.Status == StatusUnmapped) {
				t.Fatalf("round %d, %s: status %s with reason %q", round, ref, got.Status, got.Why)
			}
			seen[got.Status]++
			total.add(got.Status)
		}
		if m.Summary != total {
			t.Fatalf("round %d: summary %+v, counted %+v", round, m.Summary, total)
		}
	}
	// The random runs have to reach every status, or the comparison proves little.
	for _, s := range []Status{StatusPassed, StatusFailed, StatusAttested, StatusNotApplicable, StatusExpired, StatusUnmapped} {
		if seen[s] < rounds/50 {
			t.Errorf("status %s was reached only %d times in %d rounds", s, seen[s], rounds)
		}
	}
}

// TestFailureIsMonotone: whatever else is true of a run, one more failing result of a mapped check makes the
// control failed, and no statement and no other result brings it back.
func TestFailureIsMonotone(t *testing.T) {
	cat := testCatalogue(t)
	rng := rand.New(rand.NewSource(99))
	tried := 0
	for round := 0; round < 1500; round++ {
		sc := randomScenario(rng, cat)
		info := sc.providers[rng.Intn(len(sc.providers))]
		spec := info.Checks[rng.Intn(len(info.Checks))]
		if len(spec.Controls) == 0 {
			continue
		}
		tried++
		in := sc.input(cat)
		in.Results = append(in.Results, &core.Result{Provider: info.ID, Status: core.StatusOK, Target: "extra", Checks: []core.CheckRun{{ID: spec.ID, Status: core.CheckFail}}})
		m, err := Evaluate(in)
		if err != nil {
			t.Fatal(err)
		}
		for _, entry := range spec.Controls {
			if got := cell(t, m, strings.TrimSuffix(entry, "~")); got.Status != StatusFailed {
				t.Fatalf("round %d: %s is %s although %s/%s failed", round, entry, got.Status, info.ID, spec.ID)
			}
		}
	}
	if tried < 500 {
		t.Fatalf("only %d rounds had a mapped check", tried)
	}
}

// harmless reports whether a result holds nothing that fails or blocks: every outcome in it is a pass of a
// run that ended well, a skip or a "not applicable", and it has no findings.
func harmless(r *core.Result) bool {
	if len(r.Findings) > 0 {
		return false
	}
	for _, run := range r.Checks {
		switch {
		case run.Findings > 0:
			return false
		case run.Status == core.CheckPass && r.Status == core.StatusOK:
		case run.Status == core.CheckSkipped || run.Status == core.CheckNotApplicable:
		default:
			return false
		}
	}
	return true
}

// TestRemovingAHarmlessResultNeverHelps: taking away a result that holds no failure and no error never turns
// a control that had not passed into one that has, and never frees a failed control. (Taking away a result
// that does hold a failure or an error can: that limit is documented and pinned in TestKnownGaps.)
func TestRemovingAHarmlessResultNeverHelps(t *testing.T) {
	cat := testCatalogue(t)
	rng := rand.New(rand.NewSource(4242))
	removed := 0
	for round := 0; round < 3000; round++ {
		sc := randomScenario(rng, cat)
		if len(sc.results) == 0 {
			continue
		}
		drop := rng.Intn(len(sc.results))
		if !harmless(sc.results[drop]) {
			continue
		}
		before, err := Evaluate(sc.input(cat))
		if err != nil {
			t.Fatal(err)
		}
		less := &scenario{providers: sc.providers, entries: sc.entries}
		less.results = append(append([]*core.Result{}, sc.results[:drop]...), sc.results[drop+1:]...)
		after, err := Evaluate(less.input(cat))
		if err != nil {
			t.Fatal(err)
		}
		removed++
		for _, ref := range scenarioRefs {
			was, is := cell(t, before, ref), cell(t, after, ref)
			if is.Status == StatusPassed && was.Status != StatusPassed {
				t.Fatalf("round %d: %s was %s and passed once a harmless result was removed", round, ref, was.Status)
			}
			if (was.Status == StatusFailed) != (is.Status == StatusFailed) {
				t.Fatalf("round %d: %s was %s and is %s once a harmless result was removed", round, ref, was.Status, is.Status)
			}
		}
	}
	if removed < 300 {
		t.Fatalf("only %d rounds removed a harmless result", removed)
	}
}

func TestCountsAdd(t *testing.T) {
	var c Counts
	for _, s := range []Status{StatusPassed, StatusFailed, StatusFailed, StatusAttested, StatusNotApplicable, StatusExpired, StatusUnmapped, "something else"} {
		c.add(s)
	}
	if want := (Counts{Total: 8, Passed: 1, Failed: 2, Attested: 1, NotApplicable: 1, Expired: 1, Unmapped: 2}); !reflect.DeepEqual(c, want) {
		t.Fatalf("%+v", c)
	}
}

// TestJudgementOverTheRealCatalogue runs the rules over the built-in standards, with mappings written the way
// checks declare them: one check id shared by two providers, every mapping partial.
func TestJudgementOverTheRealCatalogue(t *testing.T) {
	cat := embeddedCatalogue(t)
	vuln := check("sca.vuln", "api-top10-2023:API8:2023~", "asvs-5.0:15.2.1~", "masvs-2.1:MASVS-CODE-3~")
	providers := []engine.ProviderInfo{
		described("scanner-a", check("secret.files", "asvs-5.0:13.3.1~"), vuln),
		described("scanner-b", vuln),
	}
	results := func(second core.CheckStatus) []*core.Result {
		return []*core.Result{
			ran("scanner-a", outcomeRun("secret.files", core.CheckPass), outcomeRun("sca.vuln", core.CheckPass)),
			ran("scanner-b", outcomeRun("sca.vuln", second)),
		}
	}
	selected := []string{"asvs-5.0@L2", "api-top10-2023", "masvs-2.1", "wstg-4.2"}

	// Everything ran and found nothing. Partial evidence passes nothing: all 253 + 10 + 24 + 97 controls are open.
	m := mustEvaluate(t, Input{Catalogue: cat, Standards: selected, Providers: providers, Results: results(core.CheckNotApplicable)})
	if m.Summary != (Counts{Total: 384, Unmapped: 384}) {
		t.Fatalf("summary: %+v", m.Summary)
	}
	for ref, why := range map[string]string{
		"asvs-5.0:13.3.1": WhyPartialOnly, "asvs-5.0:15.2.1": WhyPartialOnly, "api-top10-2023:API8:2023": WhyPartialOnly,
		"masvs-2.1:MASVS-CODE-3": WhyPartialOnly, "asvs-5.0:1.1.1": WhyNoCheck, "wstg-4.2:WSTG-INFO-01": WhyNoCheck,
	} {
		if got := cell(t, m, ref); got.Status != StatusUnmapped || got.Why != why {
			t.Errorf("%s: %s (%s), want unmapped (%s)", ref, got.Status, got.Why, why)
		}
	}
	if got := fmt.Sprint(cell(t, m, "asvs-5.0:15.2.1").Checks); got != "[{scanner-a sca.vuln true false pass} {scanner-b sca.vuln true false not_applicable}]" {
		t.Errorf("checks of asvs-5.0:15.2.1: %s", got)
	}

	// A person verified two of them: those are attested, and nothing else moves.
	attested := mustAttest(t, cat, testNow,
		attestation("asvs-5.0:13.3.1", "verified", "2026-12-01", "2027-06-01"),
		attestation("masvs-2.1:MASVS-CODE-3", "verified", "2026-12-01", "2027-06-01"))
	m = mustEvaluate(t, Input{Catalogue: cat, Standards: selected, Providers: providers, Results: results(core.CheckNotApplicable), Attestations: attested})
	if m.Summary != (Counts{Total: 384, Attested: 2, Unmapped: 382}) {
		t.Fatalf("summary with two statements: %+v", m.Summary)
	}

	// The second scanner reports a vulnerable dependency: the three controls of the check fail, attested or not.
	m = mustEvaluate(t, Input{Catalogue: cat, Standards: selected, Providers: providers, Results: results(core.CheckFail), Attestations: attested})
	if m.Summary != (Counts{Total: 384, Failed: 3, Attested: 1, Unmapped: 380}) {
		t.Fatalf("summary with a failing check: %+v", m.Summary)
	}
	for _, ref := range []string{"asvs-5.0:15.2.1", "api-top10-2023:API8:2023", "masvs-2.1:MASVS-CODE-3"} {
		if got := cell(t, m, ref); got.Status != StatusFailed {
			t.Errorf("%s: %s, want failed", ref, got.Status)
		}
	}

	// At level 1 the requirement about secrets (level 2) is not judged, and the mapping to it is no error.
	m = mustEvaluate(t, Input{Catalogue: cat, Standards: []string{"asvs-5.0@L1"}, Providers: providers, Results: results(core.CheckNotApplicable), Attestations: attested})
	if m.Summary.Total != 70 {
		t.Fatalf("controls at level 1: %d", m.Summary.Total)
	}
	for _, c := range m.Standards[0].Controls {
		if c.Ref == "asvs-5.0:13.3.1" || c.Level != "L1" {
			t.Fatalf("%s (%s) is judged at level 1", c.Ref, c.Level)
		}
	}
	if got := cell(t, m, "asvs-5.0:15.2.1"); got.Status != StatusUnmapped || got.Why != WhyPartialOnly {
		t.Errorf("asvs-5.0:15.2.1 at level 1: %s (%s)", got.Status, got.Why)
	}
}

// TestEvaluateUsesTheBuiltInCatalogue: without a catalogue of the caller's, the built-in standards are judged.
func TestEvaluateUsesTheBuiltInCatalogue(t *testing.T) {
	m := mustEvaluate(t, Input{Standards: []string{"api-top10-2023"}})
	if m.Summary != (Counts{Total: 10, Unmapped: 10}) || m.Standards[0].Controls[0].Ref != "api-top10-2023:API1:2023" {
		t.Fatalf("summary %+v", m.Summary)
	}
	if _, err := Evaluate(Input{Standards: []string{"lv-1.0"}, Now: testNow}); err == nil {
		t.Fatal("a standard of the test catalogue is known without that catalogue")
	}
}

// TestEvidenceIsListedInOneOrder: the checks of a control are listed by provider and then by check, in
// whatever order a provider lists its checks.
func TestEvidenceIsListedInOneOrder(t *testing.T) {
	cat := testCatalogue(t)
	m := mustEvaluate(t, Input{Catalogue: cat, Standards: []string{"lv-1.0"}, Providers: []engine.ProviderInfo{
		described("p2", check("m.check", subject), check("a.check", subject+"~")),
		described("p1", check("z.check", subject), check("b.check", subject), check("k.check", subject+"~")),
	}})
	var got []string
	for _, e := range cell(t, m, subject).Checks {
		got = append(got, e.Provider+"/"+e.Check)
	}
	if want := "p1/b.check p1/k.check p1/z.check p2/a.check p2/m.check"; strings.Join(got, " ") != want {
		t.Fatalf("checks listed as %v, want %s", got, want)
	}
}

// TestNotesNameAFewAndCountAll: a note spells out at most maxNoted names and always gives the exact number.
func TestNotesNameAFewAndCountAll(t *testing.T) {
	names := func(n int) []string {
		var out []string
		for i := 1; i <= n; i++ {
			out = append(out, fmt.Sprintf("n%02d", i))
		}
		return out
	}
	if got := listBounded(names(maxNoted), maxNoted); got != strings.Join(names(maxNoted), ", ") {
		t.Errorf("exactly %d names: %s", maxNoted, got)
	}
	if got := listBounded(names(maxNoted+1), maxNoted); got != strings.Join(names(maxNoted), ", ")+" … 외 1개" {
		t.Errorf("%d names: %s", maxNoted+1, got)
	}
	if got := listBounded(nil, maxNoted); got != "" {
		t.Errorf("no names: %q", got)
	}
	// In a matrix: statements about 12 controls of a standard that is not selected.
	cat := testCatalogue(t)
	var entries []string
	for i := 1; i <= 12; i++ {
		entries = append(entries, attestation(fmt.Sprintf("big-1:B%03d", i), "verified", "2026-12-01", "2027-06-01"))
	}
	m := mustEvaluate(t, Input{Catalogue: cat, Standards: []string{"flat-2024"}, Attestations: mustAttest(t, cat, testNow, entries...)})
	if len(m.Notes) != 1 || !strings.Contains(m.Notes[0], "판정하지 않은 항목이 12개 있어요: big-1:B001, ") ||
		!strings.HasSuffix(m.Notes[0], "big-1:B010 … 외 2개") {
		t.Fatalf("notes: %v", m.Notes)
	}
}
