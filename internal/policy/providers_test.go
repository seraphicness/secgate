package policy

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/seraphicness/secgate/internal/config"
	"github.com/seraphicness/secgate/internal/core"
)

// What a provider did, against what the policy and the caller say about it. In every case a second provider
// ("base") ran well, so that the run as a whole can be judged.
func TestProviderRules(t *testing.T) {
	type role struct {
		name               string
		required, optional bool
		expected           bool
	}
	roles := []role{
		{name: "plain"},
		{name: "required", required: true},
		{name: "optional", optional: true},
		{name: "expected", expected: true},
		{name: "expected and optional", expected: true, optional: true},
		{name: "required and expected", required: true, expected: true},
		// Validation refuses a provider listed as both; should one get here anyway, "required" wins.
		{name: "required and optional", required: true, optional: true},
	}
	type state struct {
		name   string
		result func(t *testing.T) *core.Result // nil: the provider left no result
		// what the state costs a provider that is neither required nor optional, and a required one
		plain, required ProblemKind
	}
	states := []state{
		{name: "no result", result: nil, plain: "", required: ProblemMissing},
		{name: "ran well", result: func(t *testing.T) *core.Result { return run(t, "scan") }},
		{name: "ended in an error", result: func(t *testing.T) *core.Result { return failedRun(t, "scan") }, plain: ProblemError, required: ProblemError},
		{name: "one check ended in an error", result: func(t *testing.T) *core.Result {
			return withCheck(run(t, "scan"), "demo.second", core.CheckError, "분석기를 불러오지 못했어요")
		}, plain: ProblemCheckError, required: ProblemCheckError},
		{name: "skipped: disabled", result: func(t *testing.T) *core.Result { return skippedRun(t, "scan", core.SkipDisabled) }, required: ProblemSkipped},
		{name: "skipped: not applicable", result: func(t *testing.T) *core.Result { return skippedRun(t, "scan", core.SkipNotApplicable) }, required: ProblemSkipped},
		{name: "skipped: experimental", result: func(t *testing.T) *core.Result { return skippedRun(t, "scan", core.SkipExperimental) }, required: ProblemSkipped},
		{name: "ran without carrying out a check", result: func(t *testing.T) *core.Result { return idle(t, "scan") }, required: ProblemNoCheck},
	}
	for _, r := range roles {
		for _, s := range states {
			label := r.name + " / " + s.name
			cfg := policyWith(func(p *config.Policy) {
				if r.required {
					p.Required = []string{"scan"}
				}
				if r.optional {
					p.Optional = []string{"scan"}
				}
			})
			in := Input{Config: cfg, Results: []*core.Result{run(t, "base")}, Now: now}
			if r.expected {
				in.Expected = []string{"base", "scan"}
			}
			if s.result != nil {
				in.Results = append(in.Results, s.result(t))
			}
			d := Judge(in)

			// What is expected.
			wantKind := s.plain
			if r.required {
				wantKind = s.required
			}
			if s.result == nil && (r.expected || r.required) {
				wantKind = ProblemMissing
			}
			wantOutcome := OutcomeBlock
			softens := wantKind == ProblemError || wantKind == ProblemCheckError || wantKind == ProblemMissing
			if r.optional && !r.required && softens {
				wantOutcome = OutcomeWarn
			}

			problems := problemOf(d, "scan")
			if len(d.Errors) != 0 || len(problemOf(d, "base")) != 0 {
				t.Errorf("%s: errors %v, problems of the other provider %v", label, d.Errors, problemOf(d, "base"))
			}
			if wantKind == "" {
				if len(problems) != 0 || d.Verdict != VerdictPass {
					t.Errorf("%s: problems %+v, verdict %s; want none, pass", label, problems, d.Verdict)
				}
				continue
			}
			if len(problems) != 1 {
				t.Errorf("%s: %d problems (%+v), want one of kind %s", label, len(problems), problems, wantKind)
				continue
			}
			p := problems[0]
			if p.Kind != wantKind || p.Outcome != wantOutcome || p.Required != r.required || p.Reason == "" {
				t.Errorf("%s: problem %+v; want kind %s, outcome %s, required %v", label, p, wantKind, wantOutcome, r.required)
			}
			wantVerdict := VerdictBlocked
			if wantOutcome == OutcomeWarn {
				wantVerdict = VerdictPass
			}
			if d.Verdict != wantVerdict {
				t.Errorf("%s: verdict %s, want %s", label, d.Verdict, wantVerdict)
			}
			// The problem says which run it is about, when there is one.
			if s.result == nil {
				if p.Stage != "" || p.Target != "" {
					t.Errorf("%s: a missing provider has no stage or target: %+v", label, p)
				}
			} else if p.Stage != core.StageSource {
				t.Errorf("%s: stage %q, want the stage of the result", label, p.Stage)
			}
			// The reason tells the three cases apart.
			switch {
			case wantOutcome == OutcomeWarn && !strings.Contains(p.Reason, "policy.optional"):
				t.Errorf("%s: the reason does not say why it only warns: %q", label, p.Reason)
			case wantOutcome == OutcomeBlock && r.required && !strings.Contains(p.Reason, "policy.required"):
				t.Errorf("%s: the reason does not say that the provider is required: %q", label, p.Reason)
			case wantOutcome == OutcomeBlock && !strings.Contains(p.Reason, "배포를 막아요"):
				t.Errorf("%s: the reason does not say that it blocks: %q", label, p.Reason)
			}
		}
	}
}

func TestProviderProblemDetails(t *testing.T) {
	// An error: the result's own explanation is carried along, and the checks that did not happen are named.
	d := judge(policyWith(), run(t, "base"), failedRun(t, "scan"))
	p := theProblem(t, d, "scan")
	if p.Detail != "스캐너가 비정상 종료했어요" || strings.Join(p.Checks, ",") != "demo.scan" || p.Skip != "" {
		t.Errorf("error problem = %+v", p)
	}

	// A check error inside a run that ended well.
	res := withCheck(withCheck(run(t, "scan"), "demo.second", core.CheckError, "분석기를 불러오지 못했어요"), "demo.third", core.CheckError, "")
	p = theProblem(t, judge(policyWith(), run(t, "base"), res), "scan")
	if p.Kind != ProblemCheckError || strings.Join(p.Checks, ",") != "demo.second,demo.third" || p.Detail != "demo.second: 분석기를 불러오지 못했어요" {
		t.Errorf("check error problem = %+v", p)
	}
	if !mentions(p.Reason, "demo.second", "demo.third") {
		t.Errorf("the reason does not name the checks: %q", p.Reason)
	}
	// Checks that were skipped or not applicable inside a run are not errors.
	res = withCheck(withCheck(run(t, "scan"), "demo.second", core.CheckSkipped, "아직 검증이 끝나지 않은 검사예요"), "demo.third", core.CheckNotApplicable, "IaC 파일이 없어요")
	if d := judge(policyWith(), res); len(d.ProviderProblems) != 0 || d.Verdict != VerdictPass {
		t.Errorf("skipped and not applicable checks: problems %+v, verdict %s", d.ProviderProblems, d.Verdict)
	}

	// A required provider that was skipped: the reason says why it did not run and what to do about it.
	required := policyWith(func(p *config.Policy) { p.Required = []string{"scan"} })
	for why, word := range map[core.SkipReason]string{
		core.SkipDisabled: "꺼 두어서", core.SkipNotApplicable: "검사할 대상이 없어서", core.SkipExperimental: "검증이 끝나지 않은",
	} {
		p := theProblem(t, judge(required, run(t, "base"), skippedRun(t, "scan", why)), "scan")
		if p.Skip != why || p.Detail != "건너뛴 이유" || !mentions(p.Reason, word, "policy.required 에서 직접 빼") {
			t.Errorf("skipped (%s) problem = %+v", why, p)
		}
	}
	// A required provider whose only check ended in an error: that is the problem. "No check was carried out"
	// would say the same thing a second time.
	failedOnly := withCheck(idle(t, "scan"), "demo.scan", core.CheckError, "")
	if got := problemOf(judge(required, run(t, "base"), failedOnly), "scan"); len(got) != 1 || got[0].Kind != ProblemCheckError || got[0].Outcome != OutcomeBlock {
		t.Errorf("a required provider whose only check failed: %+v, want one check error that blocks", got)
	}
	// A required provider that is skipped and has a check in error has both problems.
	both := withCheck(skippedRun(t, "scan", core.SkipDisabled), "demo.second", core.CheckError, "")
	if got := problemOf(judge(required, run(t, "base"), both), "scan"); len(got) != 2 || got[0].Kind != ProblemCheckError || got[1].Kind != ProblemSkipped {
		t.Errorf("skipped with a check error: %+v", got)
	}
}

// A required provider has to have run every time it was asked to: one good result does not make up for another.
func TestRequiredProviderNeedsEveryRunToBeGood(t *testing.T) {
	required := policyWith(func(p *config.Policy) { p.Required = []string{"imgscan"} })
	image := func(res *core.Result, name string) *core.Result { return targeted(res, core.StageArtifact, name) }
	cases := []struct {
		name    string
		results []*core.Result
		want    string // "kind@target", comma separated
	}{
		{"both images scanned", []*core.Result{image(run(t, "imgscan"), "api"), image(run(t, "imgscan"), "web")}, ""},
		{"one image failed", []*core.Result{image(run(t, "imgscan"), "api"), image(failedRun(t, "imgscan"), "web")}, "error@web"},
		{"one image skipped", []*core.Result{image(run(t, "imgscan"), "api"), image(skippedRun(t, "imgscan", core.SkipNotApplicable), "web")}, "skipped@web"},
		{"one image without a check", []*core.Result{image(idle(t, "imgscan"), "api"), image(run(t, "imgscan"), "web")}, "no_check@api"},
		{"both images skipped", []*core.Result{image(skippedRun(t, "imgscan", core.SkipDisabled), "api"), image(skippedRun(t, "imgscan", core.SkipDisabled), "web")}, "skipped@api,skipped@web"},
	}
	for _, c := range cases {
		d := judge(required, append(c.results, run(t, "base"))...)
		var got []string
		for _, p := range d.ProviderProblems {
			got = append(got, string(p.Kind)+"@"+p.Target)
			if p.Outcome != OutcomeBlock || p.Stage != core.StageArtifact || !p.Required {
				t.Errorf("%s: problem %+v, want a block of the required provider", c.name, p)
			}
		}
		if strings.Join(got, ",") != c.want {
			t.Errorf("%s: problems %v, want %q", c.name, got, c.want)
		}
		if want := map[bool]Verdict{true: VerdictPass, false: VerdictBlocked}[c.want == ""]; d.Verdict != want {
			t.Errorf("%s: verdict %s, want %s (errors %v)", c.name, d.Verdict, want, d.Errors)
		}
	}
}

// A gate in which no check ran is an error, not a pass.
func TestNothingRanIsAnError(t *testing.T) {
	cases := []struct {
		name    string
		results []*core.Result
		ran     bool
	}{
		{"no results", nil, false},
		{"an empty list", []*core.Result{}, false},
		{"only a failed run", []*core.Result{failedRun(t, "scan")}, false},
		{"only skipped runs", []*core.Result{skippedRun(t, "a", core.SkipDisabled), skippedRun(t, "b", core.SkipNotApplicable), skippedRun(t, "c", core.SkipExperimental)}, false},
		{"failed and skipped", []*core.Result{failedRun(t, "a"), skippedRun(t, "b", core.SkipNotApplicable)}, false},
		{"a run that carried out no check", []*core.Result{idle(t, "scan")}, false},
		{"a run whose only check ended in an error", []*core.Result{withCheck(idle(t, "scan"), "demo.scan", core.CheckError, "")}, false},
		// A failed run does not count, even though some of its checks were carried out before it failed.
		{"a failed run with findings", []*core.Result{failedRun(t, "scan", finding())}, false},
		// The status of the run decides, not what its list of checks claims.
		{"a skipped run that claims a passed check", []*core.Result{withCheck(skippedRun(t, "scan", core.SkipDisabled), "demo.second", core.CheckPass, "")}, false},
		{"a failed run that claims a passed check", []*core.Result{withCheck(failedRun(t, "scan"), "demo.second", core.CheckPass, "")}, false},
		{"one good run", []*core.Result{run(t, "scan")}, true},
		{"one good run with findings", []*core.Result{run(t, "scan", finding(severity(core.SeverityLow)))}, true},
		{"one good run among skipped ones", []*core.Result{skippedRun(t, "a", core.SkipDisabled), run(t, "scan")}, true},
	}
	for _, c := range cases {
		d := judge(policyWith(), c.results...)
		if c.ran {
			if d.Verdict != VerdictPass || len(d.Errors) != 0 || d.ExitCode() != ExitPass {
				t.Errorf("%s: verdict %s (errors %v), want pass", c.name, d.Verdict, d.Errors)
			}
			continue
		}
		if d.Verdict != VerdictError || d.ExitCode() != ExitError {
			t.Errorf("%s: verdict %s, want error", c.name, d.Verdict)
		}
		if !strings.Contains(strings.Join(d.Errors, "\n"), "아무 검사도 돌지 않은 게이트") {
			t.Errorf("%s: the errors do not say that nothing ran: %v", c.name, d.Errors)
		}
	}

	// It stays an error whatever the policy says about the providers.
	lenient := policyWith(func(p *config.Policy) { p.Optional = []string{"scan"}; p.Block = []core.Severity{} })
	if d := judge(lenient, failedRun(t, "scan")); d.Verdict != VerdictError {
		t.Errorf("an optional provider as the only one, failed: verdict %s, want error", d.Verdict)
	}
	// What is missing is still listed next to the error.
	required := policyWith(func(p *config.Policy) { p.Required = []string{"trivy"} })
	d := Judge(Input{Config: required, Expected: []string{"gitleaks"}, Now: now})
	if d.Verdict != VerdictError || len(d.ProviderProblems) != 2 || d.ProviderProblems[0].Provider != "gitleaks" || d.ProviderProblems[1].Provider != "trivy" {
		t.Errorf("no results, two providers awaited: verdict %s, problems %+v", d.Verdict, d.ProviderProblems)
	}
}

func TestDuplicateResultsAreAnError(t *testing.T) {
	image := func(res *core.Result, name string) *core.Result { return targeted(res, core.StageArtifact, name) }
	cases := []struct {
		name    string
		results []*core.Result
		dup     bool
	}{
		{"one provider twice", []*core.Result{run(t, "scan"), run(t, "scan")}, true},
		{"one provider three times", []*core.Result{run(t, "scan"), run(t, "scan"), run(t, "scan")}, true},
		{"once well, once failed", []*core.Result{run(t, "scan"), failedRun(t, "scan")}, true},
		{"the same image twice", []*core.Result{image(run(t, "imgscan"), "api"), image(run(t, "imgscan"), "api")}, true},
		{"two images", []*core.Result{image(run(t, "imgscan"), "api"), image(run(t, "imgscan"), "web")}, false},
		{"with and without a target", []*core.Result{run(t, "scan"), targeted(run(t, "scan"), core.StageSource, "api")}, false},
		{"the same name in two stages", []*core.Result{run(t, "scan"), targeted(run(t, "scan"), core.StageRuntime, "")}, false},
		{"two providers", []*core.Result{run(t, "scan"), run(t, "other")}, false},
	}
	for _, c := range cases {
		d := judge(policyWith(), c.results...)
		if c.dup {
			if d.Verdict != VerdictError || len(d.Errors) != 1 || !strings.Contains(d.Errors[0], "같은 검사의 결과가") {
				t.Errorf("%s: verdict %s, errors %v; want one error about the repeated result", c.name, d.Verdict, d.Errors)
			}
			continue
		}
		if d.Verdict != VerdictPass || len(d.Errors) != 0 {
			t.Errorf("%s: verdict %s, errors %v; want pass", c.name, d.Verdict, d.Errors)
		}
	}

	// The error names the result, and the findings of both copies are still in the decision.
	d := judge(policyWith(), image(run(t, "imgscan", finding()), "api"), image(run(t, "imgscan", finding(id("CVE-2024-0002"))), "api"))
	if len(d.Errors) != 1 || !mentions(d.Errors[0], "2개", "imgscan", "artifact", "api") || len(d.Findings) != 2 {
		t.Errorf("errors %v, %d findings", d.Errors, len(d.Findings))
	}
}

// Results of providers nobody expected are judged like any other: their findings count, their failures block.
func TestUnexpectedProvidersAreJudged(t *testing.T) {
	expected := []string{"trivy"}
	d := Judge(Input{Config: policyWith(), Expected: expected, Now: now,
		Results: []*core.Result{run(t, "trivy"), run(t, "stranger", finding())}})
	if d.Verdict != VerdictBlocked || len(d.Findings) != 1 || d.Findings[0].Outcome != OutcomeBlock || len(d.ProviderProblems) != 0 {
		t.Errorf("a finding of an unexpected provider: verdict %s, findings %+v, problems %+v", d.Verdict, d.Findings, d.ProviderProblems)
	}
	d = Judge(Input{Config: policyWith(), Expected: expected, Now: now,
		Results: []*core.Result{run(t, "trivy"), failedRun(t, "stranger")}})
	if got := problemOf(d, "stranger"); d.Verdict != VerdictBlocked || len(got) != 1 || got[0].Kind != ProblemError || got[0].Outcome != OutcomeBlock {
		t.Errorf("a failed run of an unexpected provider: verdict %s, problems %+v", d.Verdict, d.ProviderProblems)
	}
	// And a provider that was expected is missed even when others ran.
	d = Judge(Input{Config: policyWith(), Expected: []string{"trivy", "gitleaks", "gitleaks"}, Now: now,
		Results: []*core.Result{run(t, "trivy"), run(t, "stranger")}})
	if got := problemOf(d, "gitleaks"); d.Verdict != VerdictBlocked || len(d.ProviderProblems) != 1 || len(got) != 1 || got[0].Kind != ProblemMissing {
		t.Errorf("an expected provider without a result: verdict %s, problems %+v", d.Verdict, d.ProviderProblems)
	}
}

// What a run found before it failed, or although it was only optional, is judged all the same.
func TestFindingsCountWhateverBecameOfTheRun(t *testing.T) {
	optional := policyWith(func(p *config.Policy) { p.Optional = []string{"scan"} })

	d := judge(optional, run(t, "base"), failedRun(t, "scan", leak()))
	if got := problemOf(d, "scan"); len(got) != 1 || got[0].Outcome != OutcomeWarn {
		t.Fatalf("problems = %+v, want the failure of an optional provider as a warning", d.ProviderProblems)
	}
	if d.Verdict != VerdictBlocked || one(t, d).Outcome != OutcomeBlock {
		t.Errorf("a credential found by a failed optional run: verdict %s, want blocked", d.Verdict)
	}

	// "Optional" softens a failure to run. It does not soften findings.
	d = judge(optional, run(t, "base"), run(t, "scan", finding()))
	if d.Verdict != VerdictBlocked {
		t.Errorf("a high finding of an optional provider: verdict %s, want blocked", d.Verdict)
	}

	// A skipped result does not normally carry findings; if one does, they are not dropped.
	odd := skippedRun(t, "scan", core.SkipDisabled)
	odd.Findings = run(t, "scan", finding()).Findings
	if d := judge(policyWith(), run(t, "base"), odd); d.Verdict != VerdictBlocked || len(d.Findings) != 1 {
		t.Errorf("findings in a skipped result: verdict %s, %d findings", d.Verdict, len(d.Findings))
	}
}

// Input the gate cannot interpret is an error of the gate, never something to step over.
func TestInputTheGateCannotJudge(t *testing.T) {
	good := func() *core.Result { return run(t, "scan") }
	broken := func(change func(*core.Result)) *core.Result {
		res := run(t, "odd", finding(severity(core.SeverityLow)))
		change(res)
		return res
	}
	cases := []struct {
		name    string
		in      Input
		mention string
		// findings the decision still has to list
		findings int
	}{
		{"no configuration", Input{Results: []*core.Result{good()}, Now: now}, "설정이 없어서", 0},
		{"no moment", Input{Config: policyWith(), Results: []*core.Result{good()}}, "판정 시각이 없어요", 0},
		{"a nil result", Input{Config: policyWith(), Results: []*core.Result{good(), nil}, Now: now}, "빈 항목", 0},
		{"a result of another format", Input{Config: policyWith(), Now: now,
			Results: []*core.Result{good(), broken(func(r *core.Result) { r.Schema = "secgate.result/v2" })}}, "secgate.result/v1", 1},
		{"a result without a format", Input{Config: policyWith(), Now: now,
			Results: []*core.Result{good(), broken(func(r *core.Result) { r.Schema = "" })}}, "형식", 1},
		{"a result without a provider", Input{Config: policyWith(), Now: now,
			Results: []*core.Result{good(), broken(func(r *core.Result) { r.Provider = "" })}}, "제공자 이름이 없어요", 1},
		{"a result of an unknown stage", Input{Config: policyWith(), Now: now,
			Results: []*core.Result{good(), broken(func(r *core.Result) { r.Stage = "later" })}}, "모르는 단계", 1},
		{"a result with an unknown status", Input{Config: policyWith(), Now: now,
			Results: []*core.Result{good(), broken(func(r *core.Result) { r.Status = "fine" })}}, "모르는 상태", 1},
		{"a result without a status", Input{Config: policyWith(), Now: now,
			Results: []*core.Result{good(), broken(func(r *core.Result) { r.Status = "" })}}, "모르는 상태", 1},
		{"a skip without a reason", Input{Config: policyWith(), Now: now,
			Results: []*core.Result{good(), broken(func(r *core.Result) { r.Status = core.StatusSkipped })}}, "건너뛴 이유", 1},
		{"a skip for an unknown reason", Input{Config: policyWith(), Now: now,
			Results: []*core.Result{good(), broken(func(r *core.Result) { r.Status, r.Skip = core.StatusSkipped, "lazy" })}}, "건너뛴 이유", 1},
		{"a finding with an unknown severity", Input{Config: policyWith(), Now: now,
			Results: []*core.Result{good(), broken(func(r *core.Result) { r.Findings[0].Severity = "LOW" })}}, "올바르지 않은 문제 항목", 1},
		{"a finding without a severity", Input{Config: policyWith(), Now: now,
			Results: []*core.Result{good(), broken(func(r *core.Result) { r.Findings[0].Severity = "" })}}, "올바르지 않은 문제 항목", 1},
		{"a finding of an unknown kind", Input{Config: policyWith(), Now: now,
			Results: []*core.Result{good(), broken(func(r *core.Result) { r.Findings[0].Kind = "bug" })}}, "올바르지 않은 문제 항목", 1},
		{"a finding without an id", Input{Config: policyWith(), Now: now,
			Results: []*core.Result{good(), broken(func(r *core.Result) { r.Findings[0].ID = " " })}}, "올바르지 않은 문제 항목", 1},
	}
	for _, c := range cases {
		d := Judge(c.in)
		if d == nil {
			t.Fatalf("%s: no decision", c.name)
		}
		if d.Verdict != VerdictError || d.ExitCode() != ExitError {
			t.Errorf("%s: verdict %s, want error", c.name, d.Verdict)
		}
		if !strings.Contains(strings.Join(d.Errors, "\n"), c.mention) {
			t.Errorf("%s: the errors do not mention %q: %v", c.name, c.mention, d.Errors)
		}
		if len(d.Findings) != c.findings {
			t.Errorf("%s: %d findings in the decision, want %d", c.name, len(d.Findings), c.findings)
		}
		if d.Schema != DecisionSchema || d.Errors == nil || d.Findings == nil || d.ProviderProblems == nil || d.ExpiredRules == nil || d.UnusedRules == nil {
			t.Errorf("%s: the decision is not complete: %+v", c.name, d)
		}
	}

	// A finding that cannot be judged is listed as blocking — never as something merely recorded.
	d := Judge(Input{Config: policyWith(), Now: now, Results: []*core.Result{good(), broken(func(r *core.Result) { r.Findings[0].Severity = "LOW" })}})
	if got := one(t, d); got.Outcome != OutcomeBlock || !strings.Contains(got.Reason, "판정할 수 없어요") {
		t.Errorf("a finding with an unknown severity: %+v", got)
	}
	// A result the gate cannot place does not stand in for its provider.
	required := policyWith(func(p *config.Policy) { p.Required = []string{"odd"} })
	d = Judge(Input{Config: required, Now: now, Results: []*core.Result{good(), broken(func(r *core.Result) { r.Status = "fine" })}})
	if got := problemOf(d, "odd"); len(got) != 1 || got[0].Kind != ProblemMissing {
		t.Errorf("a required provider with an unreadable result: problems %+v, want it missed", d.ProviderProblems)
	}
	// The zero moment is refused even when no rule could expire: the judge does not guess what time it is.
	if d := Judge(Input{Config: policyWith(), Results: []*core.Result{good()}, Now: time.Time{}}); d.Verdict != VerdictError {
		t.Errorf("zero moment: verdict %s", d.Verdict)
	}
}

func TestProviderProblemsAreOrdered(t *testing.T) {
	cfg := policyWith(func(p *config.Policy) { p.Required = []string{"zeta", "alpha"} })
	results := []*core.Result{
		run(t, "base"),
		targeted(failedRun(t, "middle"), core.StageRuntime, "staging"),
		targeted(failedRun(t, "middle"), core.StageArtifact, "web"),
		targeted(failedRun(t, "middle"), core.StageArtifact, "api"),
		withCheck(skippedRun(t, "zeta", core.SkipDisabled), "demo.second", core.CheckError, ""),
	}
	want := "alpha///missing middle/artifact/api/error middle/artifact/web/error middle/runtime/staging/error zeta/source//check_error zeta/source//skipped"
	for i := 0; i < 5; i++ {
		// Whatever order the results come in.
		rotated := append(append([]*core.Result{}, results[i:]...), results[:i]...)
		d := judge(cfg, rotated...)
		var got []string
		for _, p := range d.ProviderProblems {
			got = append(got, fmt.Sprintf("%s/%s/%s/%s", p.Provider, p.Stage, p.Target, p.Kind))
		}
		if strings.Join(got, " ") != want {
			t.Errorf("rotation %d: problems in the order\n  %s\nwant\n  %s", i, strings.Join(got, " "), want)
		}
	}
}
