package policy

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/seraphicness/secgate/internal/config"
	"github.com/seraphicness/secgate/internal/core"
	"github.com/seraphicness/secgate/internal/glob"
)

func TestSeverityDecides(t *testing.T) {
	strict := func(p *config.Policy) {
		p.Block = []core.Severity{core.SeverityCritical, core.SeverityHigh, core.SeverityMedium}
		p.Warn = []core.Severity{core.SeverityLow}
	}
	// Audit-only adoption: the configuration allows an empty block list.
	audit := func(p *config.Policy) {
		p.Block = []core.Severity{}
		p.Warn = []core.Severity{core.SeverityCritical, core.SeverityHigh, core.SeverityMedium}
	}
	// Validation refuses a severity listed twice; should one get here anyway, the stricter list wins.
	both := func(p *config.Policy) {
		p.Block = []core.Severity{core.SeverityCritical, core.SeverityHigh}
		p.Warn = []core.Severity{core.SeverityHigh, core.SeverityMedium}
	}
	cases := []struct {
		name   string
		policy func(*config.Policy)
		sev    core.Severity
		want   Outcome
	}{
		{"default", nil, core.SeverityCritical, OutcomeBlock},
		{"default", nil, core.SeverityHigh, OutcomeBlock},
		{"default", nil, core.SeverityMedium, OutcomeWarn},
		{"default", nil, core.SeverityLow, OutcomeRecord},
		{"default", nil, core.SeverityInfo, OutcomeRecord},
		{"strict", strict, core.SeverityMedium, OutcomeBlock},
		{"strict", strict, core.SeverityLow, OutcomeWarn},
		{"strict", strict, core.SeverityInfo, OutcomeRecord},
		{"audit only", audit, core.SeverityCritical, OutcomeWarn},
		{"audit only", audit, core.SeverityMedium, OutcomeWarn},
		{"audit only", audit, core.SeverityLow, OutcomeRecord},
		{"listed in both", both, core.SeverityHigh, OutcomeBlock},
	}
	for _, c := range cases {
		cfg := policyWith()
		if c.policy != nil {
			cfg = policyWith(c.policy)
		}
		d := judge(cfg, run(t, "semgrep", finding(kind(core.KindSAST), severity(c.sev))))
		got := one(t, d)
		if got.Outcome != c.want || got.Severity != c.sev || got.OriginalSeverity != "" {
			t.Errorf("%s policy, %s: outcome %s (severity %s, original %q), want %s", c.name, c.sev, got.Outcome, got.Severity, got.OriginalSeverity, c.want)
		}
		wantVerdict := VerdictPass
		if c.want == OutcomeBlock {
			wantVerdict = VerdictBlocked
		}
		if d.Verdict != wantVerdict {
			t.Errorf("%s policy, %s: verdict %s, want %s (errors: %v)", c.name, c.sev, d.Verdict, wantVerdict, d.Errors)
		}
		if !strings.Contains(got.Reason, string(c.sev)) {
			t.Errorf("%s policy, %s: the reason does not name the severity: %q", c.name, c.sev, got.Reason)
		}
	}
}

func TestSecretBlocksWhateverItsSeverity(t *testing.T) {
	for _, sev := range core.Severities {
		d := judge(policyWith(), run(t, "gitleaks", leak(severity(sev))))
		if got := one(t, d); got.Outcome != OutcomeBlock || d.Verdict != VerdictBlocked {
			t.Errorf("a leaked credential of severity %s: outcome %s, verdict %s; want block, blocked", sev, got.Outcome, d.Verdict)
		}
	}

	// Not even a policy that blocks nothing lets one through: that part is not configurable.
	audit := policyWith(func(p *config.Policy) { p.Block = []core.Severity{}; p.Warn = []core.Severity{} })
	if got := one(t, judge(audit, run(t, "gitleaks", leak(severity(core.SeverityInfo))))); got.Outcome != OutcomeBlock {
		t.Errorf("with an empty block list a leaked credential got %s, want block", got.Outcome)
	}

	// No rule grades one down: a rule that asks for a lower severity changes nothing, not even what is shown.
	lowered := policyWith(raising(config.Raise{ID: "generic-api-key", Severity: core.SeverityInfo, Reason: "테스트용 값이라고 판단함"}))
	got := one(t, judge(lowered, run(t, "gitleaks", leak())))
	if got.Outcome != OutcomeBlock || got.Severity != core.SeverityCritical || got.OriginalSeverity != "" || got.Raise != nil {
		t.Errorf("a leaked credential under a rule that asks for less: %+v; want block, critical, nothing raised", got)
	}

	// The baseline never covers one.
	res := run(t, "gitleaks", leak())
	d := Judge(Input{Config: policyWith(), Results: []*core.Result{res}, Baseline: baselineOf(fingerprints(res)...), Now: now})
	got = one(t, d)
	if got.Outcome != OutcomeBlock || d.Verdict != VerdictBlocked {
		t.Errorf("a leaked credential in the baseline: outcome %s, verdict %s; want block, blocked", got.Outcome, d.Verdict)
	}
	if !mentions(got.Reason, "기준선", "policy.ignore", "fingerprint") {
		t.Errorf("the reason does not say that the baseline cannot cover a credential, and what can: %q", got.Reason)
	}
}

// A leaked credential is exempted one at a time: by a rule that names its fingerprint, with a reason and a
// last day. A rule for an id or a folder would also cover the next credential that turns up there.
func TestSecretIsExemptedByItsFingerprintOnly(t *testing.T) {
	fp := run(t, "gitleaks", leak()).Findings[0].Fingerprint
	other := run(t, "gitleaks", leak(place(core.Location{Path: "config/other.env", Line: 2}))).Findings[0].Fingerprint
	if fp == other {
		t.Fatal("the two credentials of the test have one fingerprint")
	}
	const why = "폐기를 마친 예전 키, 기록 정리 전까지"
	with := func(change func(*config.IgnoreRule)) config.IgnoreRule {
		r := config.IgnoreRule{Reason: why, Expires: day(live)}
		change(&r)
		return r
	}
	cases := []struct {
		name    string
		rule    config.IgnoreRule
		exempts bool
		// about: the rule is about the credential (so it is not listed as unused) although it may not exempt it.
		about bool
	}{
		{"its fingerprint", with(func(r *config.IgnoreRule) { r.Fingerprint = fp }), true, true},
		{"its fingerprint and more", with(func(r *config.IgnoreRule) {
			r.Fingerprint, r.ID, r.Provider, r.Check, r.Path = fp, "generic-api-key", "gitleaks", "secret.history", "config/**"
		}), true, true},
		{"its fingerprint, another id", with(func(r *config.IgnoreRule) { r.Fingerprint, r.ID = fp, "aws-access-token" }), false, false},
		{"the fingerprint of another credential", with(func(r *config.IgnoreRule) { r.Fingerprint = other }), false, false},
		{"its fingerprint, expired", with(func(r *config.IgnoreRule) { r.Fingerprint, r.Expires = fp, day(expired) }), false, true},
		{"its id", with(func(r *config.IgnoreRule) { r.ID = "generic-api-key" }), false, true},
		{"its id and its file", with(func(r *config.IgnoreRule) { r.ID, r.Path = "generic-api-key", "config/settings.env" }), false, true},
		{"its id and its folder", with(func(r *config.IgnoreRule) { r.ID, r.Path = "generic-api-key", "config/**" }), false, true},
		{"its id, provider and check", with(func(r *config.IgnoreRule) {
			r.ID, r.Provider, r.Check = "generic-api-key", "gitleaks", "secret.history"
		}), false, true},
		{"a pattern for its id", with(func(r *config.IgnoreRule) { r.ID = "generic-*" }), false, true},
	}
	for _, c := range cases {
		d := judge(policyWith(ignoring(c.rule)), run(t, "gitleaks", leak()))
		got := one(t, d)
		if c.exempts {
			if got.Outcome != OutcomeIgnored || got.Exception == nil || got.Exception.Fingerprint != fp || d.Verdict != VerdictPass {
				t.Errorf("%s: %s (exception %+v, verdict %s); want the credential exempted", c.name, got.Outcome, got.Exception, d.Verdict)
			}
			if strings.Contains(got.Reason, "하나씩만") {
				t.Errorf("%s: the reason of an exempted credential talks about a rule that was not applied: %q", c.name, got.Reason)
			}
			continue
		}
		if got.Outcome != OutcomeBlock || got.Exception != nil || d.Verdict != VerdictBlocked {
			t.Errorf("%s: %s (exception %+v, verdict %s); want the credential to block", c.name, got.Outcome, got.Exception, d.Verdict)
		}
		if unused := ruleNames(d.UnusedRules) == "policy.ignore[0]"; unused == c.about {
			t.Errorf("%s: listed as unused = %v, want %v", c.name, unused, !c.about)
		}
		// A rule that would have exempted anything else says why it did not exempt this.
		wide := c.about && c.rule.Fingerprint == ""
		if said := mentions(got.Reason, "policy.ignore[0]", "fingerprint", "하나씩만"); said != wide {
			t.Errorf("%s: the reason says that the rule is too wide = %v, want %v: %q", c.name, said, wide, got.Reason)
		}
	}

	// The same rules exempt what is not a credential — every one of them that is about the finding and still
	// in force: the limit is about credentials, not about the rules.
	for _, c := range cases {
		plain := run(t, "gitleaks", leak(kind(core.KindSAST)))
		got := one(t, judge(policyWith(ignoring(c.rule)), plain))
		if want := c.about && !c.rule.Expires.ExpiredAt(now); (got.Outcome == OutcomeIgnored) != want {
			t.Errorf("%s, on a finding that is no credential: %s, want ignored = %v", c.name, got.Outcome, want)
		}
		if strings.Contains(got.Reason, "하나씩만") {
			t.Errorf("%s, on a finding that is no credential: the reason talks about credentials: %q", c.name, got.Reason)
		}
	}

	// A rule that is too wide does not stand in the way of one that names the fingerprint — before or after it.
	wide := with(func(r *config.IgnoreRule) { r.ID = "generic-api-key" })
	exact := with(func(r *config.IgnoreRule) { r.Fingerprint = fp })
	for name, rules := range map[string][]config.IgnoreRule{"wide first": {wide, exact}, "exact first": {exact, wide}} {
		d := judge(policyWith(ignoring(rules...)), run(t, "gitleaks", leak()))
		got := one(t, d)
		if got.Outcome != OutcomeIgnored || got.Exception == nil || got.Exception.Fingerprint != fp || len(d.UnusedRules) != 0 {
			t.Errorf("%s: %s by %+v (unused %v); want exempted by the rule with the fingerprint", name, got.Outcome, got.Exception, d.UnusedRules)
		}
		// What was exempted needs no word about the rule that could not have exempted it.
		if mentions(got.Reason, "하나씩만") || mentions(got.Reason, "적용하지 않았어요") {
			t.Errorf("%s: the reason of an exempted credential talks about a rule that was not applied: %q", name, got.Reason)
		}
	}

	// Of two credentials in one file, a rule for the file exempts neither, and a fingerprint exactly one.
	two := run(t, "gitleaks", leak(), leak(place(core.Location{Path: "config/settings.env", Line: 9})))
	if two.Findings[0].Fingerprint == two.Findings[1].Fingerprint {
		t.Fatal("two credentials in one file have one fingerprint")
	}
	d := judge(policyWith(ignoring(with(func(r *config.IgnoreRule) { r.ID, r.Path = "generic-api-key", "config/settings.env" }))), two)
	if d.Counts.Outcomes[OutcomeBlock].Total != 2 || d.Verdict != VerdictBlocked {
		t.Errorf("a rule for the file of two credentials: %+v, verdict %s; want both to block", d.Counts, d.Verdict)
	}
	d = judge(policyWith(ignoring(with(func(r *config.IgnoreRule) { r.Fingerprint = two.Findings[0].Fingerprint }))), two)
	if d.Counts.Outcomes[OutcomeBlock].Total != 1 || d.Counts.Outcomes[OutcomeIgnored].Total != 1 || d.Verdict != VerdictBlocked {
		t.Errorf("the fingerprint of one of two credentials: %+v, verdict %s; want one exempted, one blocking", d.Counts, d.Verdict)
	}
}

func TestUnfixedVulnerabilities(t *testing.T) {
	yes, no := core.Bool(true), core.Bool(false)
	cases := []struct {
		name    string
		kind    core.Kind
		fix     *bool
		unfixed string
		sev     core.Severity
		want    Outcome
	}{
		{"no fix yet, policy warns", core.KindVuln, no, "warn", core.SeverityHigh, OutcomeWarn},
		{"no fix yet, policy warns, critical", core.KindVuln, no, "warn", core.SeverityCritical, OutcomeWarn},
		{"no fix yet, policy blocks", core.KindVuln, no, "block", core.SeverityHigh, OutcomeBlock},
		{"a fix exists", core.KindVuln, yes, "warn", core.SeverityHigh, OutcomeBlock},
		// A provider that says nothing about a fix has not said that there is none.
		{"nothing known about a fix", core.KindVuln, nil, "warn", core.SeverityHigh, OutcomeBlock},
		// Only what would block is lowered; nothing is raised to a warning.
		{"already a warning", core.KindVuln, no, "warn", core.SeverityMedium, OutcomeWarn},
		{"only recorded", core.KindVuln, no, "warn", core.SeverityLow, OutcomeRecord},
		// The rule is about vulnerable dependencies, nothing else.
		{"not a vulnerability", core.KindSupplyChain, no, "warn", core.SeverityHigh, OutcomeBlock},
		{"not a vulnerability", core.KindSAST, no, "warn", core.SeverityHigh, OutcomeBlock},
		{"not a vulnerability", core.KindGap, no, "warn", core.SeverityHigh, OutcomeBlock},
	}
	for _, c := range cases {
		cfg := policyWith(func(p *config.Policy) { p.Unfixed = c.unfixed })
		got := one(t, judge(cfg, run(t, "trivy", finding(kind(c.kind), fix(c.fix), severity(c.sev)))))
		if got.Outcome != c.want {
			t.Errorf("%s (%s, %s, unfixed: %s): outcome %s, want %s", c.name, c.kind, c.sev, c.unfixed, got.Outcome, c.want)
		}
	}
	// The default of the configuration is to block: turning what has no fix yet into a warning is a choice
	// somebody has to make and write down.
	d := judge(config.Default(), run(t, "trivy", finding(fix(no))))
	if got := one(t, d); got.Outcome != OutcomeBlock || d.Verdict != VerdictBlocked || !strings.Contains(got.Reason, "policy.unfixed: block") {
		t.Errorf("default policy, no fix yet: %s, verdict %s (%q); want block", got.Outcome, d.Verdict, got.Reason)
	}
	if got := one(t, judge(policyWith(lenient), run(t, "trivy", finding(fix(no))))); got.Outcome != OutcomeWarn || !strings.Contains(got.Reason, "policy.unfixed: warn") {
		t.Errorf("policy.unfixed: warn, no fix yet: %s (%q), want warn", got.Outcome, got.Reason)
	}
	// Only the word "warn" lowers anything. Any other value but "block" is one the configuration's validation
	// would have refused: an error of the gate, and until it is repaired nothing is lowered on its account.
	for _, value := range []string{"", "WARN", "warning", "record", "ignore", "BLOCK"} {
		d := judge(policyWith(func(p *config.Policy) { p.Unfixed = value }), run(t, "trivy", finding(fix(no))))
		if got := one(t, d); got.Outcome != OutcomeBlock || d.Verdict != VerdictError {
			t.Errorf("policy.unfixed %q: outcome %s, verdict %s; want block, error", value, got.Outcome, d.Verdict)
		}
	}
	// "Would block" is judged with the severity the policy raised the finding to.
	raised := raising(config.Raise{ID: "CVE-2024-0001", Severity: core.SeverityCritical, Reason: "인터넷에 바로 노출되는 서비스"})
	if got := one(t, judge(policyWith(lenient, raised), run(t, "trivy", finding(fix(no), severity(core.SeverityLow))))); got.Outcome != OutcomeWarn {
		t.Errorf("a low finding raised to critical, no fix yet, policy warns: %s, want warn", got.Outcome)
	}
	if got := one(t, judge(policyWith(raised), run(t, "trivy", finding(fix(no), severity(core.SeverityLow))))); got.Outcome != OutcomeBlock {
		t.Errorf("a low finding raised to critical, no fix yet, policy blocks: %s, want block", got.Outcome)
	}
	// And a rule that asks for less leaves it where it was: nothing gets below the warning that way.
	lower := raising(config.Raise{ID: "CVE-2024-0001", Severity: core.SeverityLow, Reason: "해당 함수를 쓰지 않음"})
	if got := one(t, judge(policyWith(lenient, lower), run(t, "trivy", finding(fix(no))))); got.Outcome != OutcomeWarn || got.Severity != core.SeverityHigh {
		t.Errorf("a high finding under a rule that asks for low, no fix yet: %s with %s; want warn with high", got.Outcome, got.Severity)
	}
}

func TestRaise(t *testing.T) {
	const why = "인터넷에 바로 노출되는 서비스"
	to := func(sev core.Severity, change ...func(*config.Raise)) config.Raise {
		r := config.Raise{ID: "CVE-2024-0001", Severity: sev, Reason: why}
		for _, ch := range change {
			ch(&r)
		}
		return r
	}
	top := func(change ...func(*config.Raise)) config.Raise { return to(core.SeverityCritical, change...) }
	cases := []struct {
		name    string
		sev     core.Severity // of the finding; high when left out
		rules   []config.Raise
		applies int // index of the entry that has to be named, -1 for none
	}{
		{"exact id", "", []config.Raise{top()}, 0},
		{"another id", "", []config.Raise{top(func(r *config.Raise) { r.ID = "CVE-2024-0002" })}, -1},
		{"id with *", "", []config.Raise{top(func(r *config.Raise) { r.ID = "CVE-2024-*" })}, 0},
		{"id with ?", "", []config.Raise{top(func(r *config.Raise) { r.ID = "CVE-2024-000?" })}, 0},
		{"id pattern that does not fit", "", []config.Raise{top(func(r *config.Raise) { r.ID = "CVE-2023-*" })}, -1},
		{"id is matched whole", "", []config.Raise{top(func(r *config.Raise) { r.ID = "CVE-2024-000" })}, -1},
		{"id in another case", "", []config.Raise{top(func(r *config.Raise) { r.ID = "cve-2024-0001" })}, -1},
		{"every id", "", []config.Raise{top(func(r *config.Raise) { r.ID = "*" })}, 0},
		// The other names of the advisory count as they do for an exception: exactly, never by a pattern.
		{"an alias", "", []config.Raise{top(func(r *config.Raise) { r.ID = "GHSA-aaaa-bbbb-cccc" })}, 0},
		{"a pattern does not reach the aliases", "", []config.Raise{top(func(r *config.Raise) { r.ID = "GHSA-*" })}, -1},
		{"part of an alias", "", []config.Raise{top(func(r *config.Raise) { r.ID = "GHSA-aaaa" })}, -1},
		{"the same provider", "", []config.Raise{top(func(r *config.Raise) { r.Provider = "trivy" })}, 0},
		{"another provider", "", []config.Raise{top(func(r *config.Raise) { r.Provider = "grype" })}, -1},
		{"provider is matched exactly", "", []config.Raise{top(func(r *config.Raise) { r.Provider = "triv*" })}, -1},
		{"path that fits", "", []config.Raise{top(func(r *config.Raise) { r.Path = "web/**" })}, 0},
		{"path that does not fit", "", []config.Raise{top(func(r *config.Raise) { r.Path = "backend/**" })}, -1},
		{"every field has to fit", "", []config.Raise{top(func(r *config.Raise) { r.Provider, r.Path = "trivy", "backend/**" })}, -1},
		{"every field fits", "", []config.Raise{top(func(r *config.Raise) { r.Provider, r.Path = "trivy", "web/*.json" })}, 0},
		// A rule need not name an id: everything of a provider, everything in a folder.
		{"a provider and nothing else", "", []config.Raise{top(func(r *config.Raise) { r.ID, r.Provider = "", "trivy" })}, 0},
		{"another provider and nothing else", "", []config.Raise{top(func(r *config.Raise) { r.ID, r.Provider = "", "grype" })}, -1},
		{"a path and nothing else", "", []config.Raise{top(func(r *config.Raise) { r.ID, r.Path = "", "web/**" })}, 0},
		{"another path and nothing else", "", []config.Raise{top(func(r *config.Raise) { r.ID, r.Path = "", "infra/**" })}, -1},
		// It raises, and that is all it does.
		{"the severity the finding has", "", []config.Raise{to(core.SeverityHigh)}, -1},
		{"a lower severity", "", []config.Raise{to(core.SeverityMedium)}, -1},
		{"the lowest severity", "", []config.Raise{to(core.SeverityInfo)}, -1},
		{"nothing is above critical", core.SeverityCritical, []config.Raise{top()}, -1},
		// Of several rules about a finding the highest counts, wherever it stands; of equals the first.
		{"the highest, in the middle", core.SeverityLow, []config.Raise{to(core.SeverityMedium), top(), to(core.SeverityHigh)}, 1},
		{"the highest, last", core.SeverityLow, []config.Raise{to(core.SeverityMedium), to(core.SeverityHigh), top()}, 2},
		{"the highest, first", core.SeverityLow, []config.Raise{top(), to(core.SeverityHigh), to(core.SeverityMedium)}, 0},
		{"the first of equals", core.SeverityLow, []config.Raise{to(core.SeverityHigh), to(core.SeverityHigh, func(r *config.Raise) { r.ID = "CVE-2024-*" })}, 0},
		{"rules that ask for less are passed over", "", []config.Raise{to(core.SeverityLow), to(core.SeverityHigh), top(), to(core.SeverityInfo)}, 2},
		{"a rule about something else is passed over", core.SeverityLow, []config.Raise{top(func(r *config.Raise) { r.ID = "CVE-2023-*" }), to(core.SeverityMedium)}, 1},
	}
	for _, c := range cases {
		was := c.sev
		if was == "" {
			was = core.SeverityHigh
		}
		res := run(t, "trivy", finding(severity(was), func(f *core.Finding) { f.Aliases = []string{"GHSA-aaaa-bbbb-cccc"} }))
		got := one(t, judge(policyWith(raising(c.rules...)), res))
		if got.Finding.Severity != was {
			t.Errorf("%s: the finding itself now says %s, the provider said %s", c.name, got.Finding.Severity, was)
		}
		if c.applies < 0 {
			bare := one(t, judge(policyWith(), res))
			if got.Raise != nil || got.OriginalSeverity != "" || got.Severity != was || got.Outcome != bare.Outcome || got.Reason != bare.Reason {
				t.Errorf("%s: %+v; want the finding judged as if the rules were not there", c.name, got)
			}
			continue
		}
		want := c.rules[c.applies]
		if got.Raise == nil || got.Raise.Rule != fmt.Sprintf("policy.raise[%d]", c.applies) {
			t.Errorf("%s: raised by %+v, want policy.raise[%d]", c.name, got.Raise, c.applies)
			continue
		}
		if got.Severity != want.Severity || got.OriginalSeverity != was {
			t.Errorf("%s: judged with %s (original %q); want %s, the provider's %s kept next to it", c.name, got.Severity, got.OriginalSeverity, want.Severity, was)
		}
		named := SeverityRaise{Rule: got.Raise.Rule, Provider: want.Provider, ID: want.ID, Path: want.Path, Severity: want.Severity, Reason: why}
		if *got.Raise != named {
			t.Errorf("%s: the decision names the rule as %+v, want %+v", c.name, *got.Raise, named)
		}
		if !mentions(got.Reason, why, got.Raise.Rule, string(was)+" → "+string(want.Severity)) {
			t.Errorf("%s: the reason does not explain the raise: %q", c.name, got.Reason)
		}
	}

	// Every severity a finding can have against every severity a rule can ask for: the finding is judged
	// with the graver of the two, and the rule is named exactly when it made a difference.
	for _, was := range core.Severities {
		for _, asked := range core.Severities {
			got := one(t, judge(policyWith(raising(to(asked))), run(t, "trivy", finding(severity(was)))))
			want := was
			if above(asked, was) {
				want = asked
			}
			if got.Severity != want || (got.Raise != nil) != above(asked, was) || (got.OriginalSeverity != "") != above(asked, was) {
				t.Errorf("a %s finding under a rule that asks for %s: judged with %s (raise %+v, original %q); want %s", was, asked, got.Severity, got.Raise, got.OriginalSeverity, want)
			}
			if above(was, got.Severity) {
				t.Errorf("a %s finding under a rule that asks for %s was judged with the lower %s", was, asked, got.Severity)
			}
		}
	}

	// What a raise does to the outcome under the default lists: info and low are recorded, medium warns,
	// high and critical block.
	for _, c := range []struct {
		was, asked core.Severity
		want       Outcome
	}{
		{core.SeverityInfo, core.SeverityLow, OutcomeRecord},
		{core.SeverityInfo, core.SeverityMedium, OutcomeWarn},
		{core.SeverityLow, core.SeverityHigh, OutcomeBlock},
		{core.SeverityMedium, core.SeverityCritical, OutcomeBlock},
		{core.SeverityMedium, core.SeverityLow, OutcomeWarn},
		{core.SeverityHigh, core.SeverityInfo, OutcomeBlock},
	} {
		d := judge(policyWith(raising(to(c.asked))), run(t, "trivy", finding(severity(c.was))))
		if got := one(t, d); got.Outcome != c.want || (d.Verdict == VerdictBlocked) != (c.want == OutcomeBlock) {
			t.Errorf("a %s finding under a rule that asks for %s: %s, verdict %s; want %s", c.was, c.asked, got.Outcome, d.Verdict, c.want)
		}
	}
}

func TestIgnoreRuleFields(t *testing.T) {
	subject := finding(func(f *core.Finding) {
		f.Aliases = []string{"GHSA-aaaa-bbbb-cccc", "RUSTSEC-2024-0001"}
		f.Component = "web"
	})
	fp := run(t, "trivy", subject).Findings[0].Fingerprint
	other := strings.Repeat("0", 24)
	set := func(change func(*config.IgnoreRule)) config.IgnoreRule { return rule(change) }
	cases := []struct {
		name string
		rule config.IgnoreRule
		want bool
	}{
		{"id", rule(), true},
		{"another id", set(func(r *config.IgnoreRule) { r.ID = "CVE-2024-0002" }), false},
		{"id with *", set(func(r *config.IgnoreRule) { r.ID = "CVE-2024-*" }), true},
		{"id with ?", set(func(r *config.IgnoreRule) { r.ID = "CVE-????-0001" }), true},
		{"id pattern that does not fit", set(func(r *config.IgnoreRule) { r.ID = "CVE-2023-*" }), false},
		{"id is matched whole", set(func(r *config.IgnoreRule) { r.ID = "CVE-2024" }), false},
		{"id in another case", set(func(r *config.IgnoreRule) { r.ID = "cve-2024-0001" }), false},
		{"an alias", set(func(r *config.IgnoreRule) { r.ID = "GHSA-aaaa-bbbb-cccc" }), true},
		{"the second alias", set(func(r *config.IgnoreRule) { r.ID = "RUSTSEC-2024-0001" }), true},
		{"a pattern does not reach the aliases", set(func(r *config.IgnoreRule) { r.ID = "GHSA-*" }), false},
		{"a pattern does not reach the aliases (?)", set(func(r *config.IgnoreRule) { r.ID = "RUSTSEC-2024-000?" }), false},
		{"part of an alias", set(func(r *config.IgnoreRule) { r.ID = "GHSA-aaaa" }), false},
		{"fingerprint", set(func(r *config.IgnoreRule) { r.ID, r.Fingerprint = "", fp }), true},
		{"another fingerprint", set(func(r *config.IgnoreRule) { r.ID, r.Fingerprint = "", other }), false},
		{"id and fingerprint", set(func(r *config.IgnoreRule) { r.Fingerprint = fp }), true},
		{"id fits, fingerprint does not", set(func(r *config.IgnoreRule) { r.Fingerprint = other }), false},
		{"fingerprint fits, id does not", set(func(r *config.IgnoreRule) { r.ID, r.Fingerprint = "CVE-2024-0002", fp }), false},
		// A fingerprint is matched exactly: not its start, not in another case, not as a pattern.
		{"the start of the fingerprint", set(func(r *config.IgnoreRule) { r.ID, r.Fingerprint = "", fp[:12] }), false},
		{"the fingerprint in upper case", set(func(r *config.IgnoreRule) { r.ID, r.Fingerprint = "", strings.ToUpper(fp) }), false},
		{"a fingerprint is not a pattern", set(func(r *config.IgnoreRule) { r.ID, r.Fingerprint = "", fp[:12]+"*" }), false},
		{"provider", set(func(r *config.IgnoreRule) { r.Provider = "trivy" }), true},
		{"another provider", set(func(r *config.IgnoreRule) { r.Provider = "grype" }), false},
		{"check", set(func(r *config.IgnoreRule) { r.Check = "sca.vuln" }), true},
		{"another check", set(func(r *config.IgnoreRule) { r.Check = "sca.health" }), false},
		{"check is matched exactly", set(func(r *config.IgnoreRule) { r.Check = "sca.*" }), false},
		{"path", set(func(r *config.IgnoreRule) { r.Path = "web/**" }), true},
		{"the path itself", set(func(r *config.IgnoreRule) { r.Path = "web/package-lock.json" }), true},
		{"another path", set(func(r *config.IgnoreRule) { r.Path = "backend/**" }), false},
		{"* stays inside one folder", set(func(r *config.IgnoreRule) { r.Path = "*.json" }), false},
		{"component", set(func(r *config.IgnoreRule) { r.Component = "web" }), true},
		{"another component", set(func(r *config.IgnoreRule) { r.Component = "api" }), false},
		{"every field", set(func(r *config.IgnoreRule) {
			r.Fingerprint, r.Provider, r.Check, r.Path, r.Component = fp, "trivy", "sca.vuln", "web/*", "web"
		}), true},
		{"every field but one", set(func(r *config.IgnoreRule) {
			r.Fingerprint, r.Provider, r.Check, r.Path, r.Component = fp, "trivy", "sca.vuln", "web/*", "api"
		}), false},
	}
	for _, c := range cases {
		d := judge(policyWith(ignoring(c.rule)), run(t, "trivy", subject))
		got := one(t, d)
		if c.want {
			if got.Outcome != OutcomeIgnored || got.Exception == nil || got.Exception.Rule != "policy.ignore[0]" || d.Verdict != VerdictPass {
				t.Errorf("%s: %s (exception %+v, verdict %s); want the finding ignored by policy.ignore[0]", c.name, got.Outcome, got.Exception, d.Verdict)
			}
			if len(d.UnusedRules) != 0 || !mentions(got.Reason, "policy.ignore[0]", live, c.rule.Reason) {
				t.Errorf("%s: unused %v, reason %q", c.name, d.UnusedRules, got.Reason)
			}
			continue
		}
		if got.Outcome != OutcomeBlock || got.Exception != nil || d.Verdict != VerdictBlocked {
			t.Errorf("%s: %s (exception %+v, verdict %s); want the finding judged as if the rule were not there", c.name, got.Outcome, got.Exception, d.Verdict)
		}
		if ruleNames(d.UnusedRules) != "policy.ignore[0]" {
			t.Errorf("%s: unused rules %q, want the rule listed as unused", c.name, ruleNames(d.UnusedRules))
		}
	}

	// The decision names the rule with everything it says.
	full := rule(func(r *config.IgnoreRule) {
		r.Fingerprint, r.Provider, r.Check, r.Path, r.Component, r.Owner = fp, "trivy", "sca.vuln", "web/**", "web", "@frontend"
	})
	got := one(t, judge(policyWith(ignoring(full)), run(t, "trivy", subject)))
	want := Exception{
		Rule: "policy.ignore[0]", ID: "CVE-2024-0001", Fingerprint: fp, Provider: "trivy", Check: "sca.vuln", Path: "web/**",
		Component: "web", Reason: full.Reason, Owner: "@frontend", Expires: live,
	}
	if got.Exception == nil || *got.Exception != want {
		t.Errorf("exception = %+v, want %+v", got.Exception, want)
	}
}

func TestIgnoreRuleExpiry(t *testing.T) {
	seoul := time.FixedZone("KST", 9*60*60)
	cases := []struct {
		name    string
		at      time.Time
		applies bool
	}{
		{"long before", time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC), true},
		{"the day before", time.Date(2026, 6, 29, 23, 59, 59, 0, time.UTC), true},
		{"the first moment of the last day", time.Date(2026, 6, 30, 0, 0, 0, 0, time.UTC), true},
		{"noon of the last day", time.Date(2026, 6, 30, 12, 0, 0, 0, time.UTC), true},
		{"the last moment of the last day", time.Date(2026, 6, 30, 23, 59, 59, 999999999, time.UTC), true},
		{"the first moment of the next day", time.Date(2026, 7, 1, 0, 0, 0, 0, time.UTC), false},
		{"a year later", time.Date(2027, 6, 30, 0, 0, 0, 0, time.UTC), false},
		// The day is a day in UTC, wherever the clock of the machine stands.
		{"next morning in Seoul, still the 30th in UTC", time.Date(2026, 7, 1, 8, 59, 59, 0, seoul), true},
		{"nine in Seoul, the 1st in UTC", time.Date(2026, 7, 1, 9, 0, 0, 0, seoul), false},
	}
	for _, c := range cases {
		d := Judge(Input{Config: policyWith(ignoring(rule())), Results: []*core.Result{run(t, "trivy", finding())}, Now: c.at})
		got := one(t, d)
		if c.applies {
			if got.Outcome != OutcomeIgnored || d.Verdict != VerdictPass || len(d.ExpiredRules) != 0 {
				t.Errorf("%s: %s (verdict %s, expired %v); want the exception to apply", c.name, got.Outcome, d.Verdict, d.ExpiredRules)
			}
			continue
		}
		if got.Outcome != OutcomeBlock || got.Exception != nil || d.Verdict != VerdictBlocked {
			t.Errorf("%s: %s (verdict %s); want the finding to block again", c.name, got.Outcome, d.Verdict)
		}
		if ruleNames(d.ExpiredRules) != "policy.ignore[0]" || len(d.UnusedRules) != 0 {
			t.Errorf("%s: expired %q, unused %q; want the rule listed as expired only", c.name, ruleNames(d.ExpiredRules), ruleNames(d.UnusedRules))
		}
		if !mentions(got.Reason, "만료", "policy.ignore[0]", live) {
			t.Errorf("%s: the reason does not say that the exception expired: %q", c.name, got.Reason)
		}
		// Exactly what the gate says without the rule, apart from that remark.
		bare := one(t, Judge(Input{Config: policyWith(), Results: []*core.Result{run(t, "trivy", finding())}, Now: c.at}))
		if got.Outcome != bare.Outcome || got.Severity != bare.Severity || !strings.HasPrefix(got.Reason, bare.Reason) {
			t.Errorf("%s: an expired rule changed the judgement: %+v, without the rule %+v", c.name, got, bare)
		}
	}
}

func TestIgnoreRulesUsedExpiredUnused(t *testing.T) {
	other := func(r *config.IgnoreRule) { r.ID = "CVE-1999-0001" }
	gone := func(r *config.IgnoreRule) { r.Expires = day(expired) }
	cases := []struct {
		name          string
		rules         []config.IgnoreRule
		outcome       Outcome
		by            string // the rule that exempts
		expired, idle string
	}{
		{"no rules", nil, OutcomeBlock, "", "", ""},
		{"the first of two that match is named, both are used", []config.IgnoreRule{rule(), rule(func(r *config.IgnoreRule) { r.ID = "CVE-2024-*" })}, OutcomeIgnored, "policy.ignore[0]", "", ""},
		{"an expired rule before a live one", []config.IgnoreRule{rule(gone), rule()}, OutcomeIgnored, "policy.ignore[1]", "policy.ignore[0]", ""},
		{"a live rule before an expired one", []config.IgnoreRule{rule(), rule(gone)}, OutcomeIgnored, "policy.ignore[0]", "policy.ignore[1]", ""},
		{"only expired rules", []config.IgnoreRule{rule(gone), rule(gone, func(r *config.IgnoreRule) { r.ID = "CVE-2024-*" })}, OutcomeBlock, "", "policy.ignore[0],policy.ignore[1]", ""},
		{"a rule about something else", []config.IgnoreRule{rule(other), rule()}, OutcomeIgnored, "policy.ignore[1]", "", "policy.ignore[0]"},
		// Over, and nothing would miss it: both are true, both are said.
		{"expired and about nothing", []config.IgnoreRule{rule(other, gone)}, OutcomeBlock, "", "policy.ignore[0]", "policy.ignore[0]"},
		{"lists follow the order of the configuration", []config.IgnoreRule{rule(other), rule(gone), rule(other, gone), rule(other)}, OutcomeBlock, "",
			"policy.ignore[1],policy.ignore[2]", "policy.ignore[0],policy.ignore[2],policy.ignore[3]"},
	}
	for _, c := range cases {
		d := judge(policyWith(ignoring(c.rules...)), run(t, "trivy", finding()))
		got := one(t, d)
		by := ""
		if got.Exception != nil {
			by = got.Exception.Rule
		}
		if got.Outcome != c.outcome || by != c.by {
			t.Errorf("%s: %s by %q, want %s by %q", c.name, got.Outcome, by, c.outcome, c.by)
		}
		if ruleNames(d.ExpiredRules) != c.expired || ruleNames(d.UnusedRules) != c.idle {
			t.Errorf("%s: expired %q unused %q, want %q and %q", c.name, ruleNames(d.ExpiredRules), ruleNames(d.UnusedRules), c.expired, c.idle)
		}
		// An exempted finding is not said to suffer from an expired rule.
		if got.Outcome == OutcomeIgnored && strings.Contains(got.Reason, "만료된") {
			t.Errorf("%s: the reason of an exempted finding talks about expiry: %q", c.name, got.Reason)
		}
	}

	// Expired and unused rules are warnings: by themselves they never block and never fail the gate.
	d := judge(policyWith(ignoring(rule(other), rule(other, gone))), run(t, "trivy", finding(severity(core.SeverityLow))))
	if d.Verdict != VerdictPass || len(d.ExpiredRules) != 1 || len(d.UnusedRules) != 2 || len(d.Errors) != 0 {
		t.Errorf("verdict %s with expired %v and unused %v (errors %v); want pass", d.Verdict, d.ExpiredRules, d.UnusedRules, d.Errors)
	}

	// One rule can be about several findings; it is used once any of them matches.
	two := run(t, "trivy", finding(), finding(id("CVE-2024-0002")), finding(id("CVE-2023-0009")))
	d = judge(policyWith(ignoring(rule(func(r *config.IgnoreRule) { r.ID = "CVE-2024-*" }))), two)
	if d.Counts.Outcomes[OutcomeIgnored].Total != 2 || d.Counts.Outcomes[OutcomeBlock].Total != 1 || len(d.UnusedRules) != 0 {
		t.Errorf("a pattern for two of three findings: counts %+v, unused %v", d.Counts, d.UnusedRules)
	}
}

func TestBaseline(t *testing.T) {
	res := run(t, "trivy", finding(), finding(id("CVE-2024-0002"), severity(core.SeverityCritical)))
	known := fingerprints(run(t, "trivy", finding()))
	in := func(cfg *config.Config, b *Baseline) *Decision {
		return Judge(Input{Config: cfg, Results: []*core.Result{res}, Baseline: b, Now: now})
	}
	outcomes := func(d *Decision) map[string]Outcome {
		m := map[string]Outcome{}
		for _, f := range d.Findings {
			m[f.Finding.ID] = f.Outcome
		}
		return m
	}

	// Known findings are reported and do not block; anything new is judged as ever.
	d := in(policyWith(), baselineOf(known...))
	if got := outcomes(d); got["CVE-2024-0001"] != OutcomeBaselined || got["CVE-2024-0002"] != OutcomeBlock || d.Verdict != VerdictBlocked {
		t.Errorf("one known, one new: %v, verdict %s", got, d.Verdict)
	}
	d = in(policyWith(), baselineOf(fingerprints(res)...))
	if got := outcomes(d); got["CVE-2024-0001"] != OutcomeBaselined || got["CVE-2024-0002"] != OutcomeBaselined || d.Verdict != VerdictPass {
		t.Errorf("both known: %v, verdict %s (errors %v)", got, d.Verdict, d.Errors)
	}
	if d.Counts.Outcomes[OutcomeBaselined].Total != 2 || d.Counts.Outcomes[OutcomeBaselined].Severities[core.SeverityCritical] != 1 {
		t.Errorf("baselined findings are still counted, with their severity: %+v", d.Counts)
	}
	// Without a baseline, and with one that knows other findings, nothing is taken out.
	for name, b := range map[string]*Baseline{"none": nil, "empty": baselineOf(), "others": baselineOf(strings.Repeat("ab", 12))} {
		if d := in(policyWith(), b); d.Counts.Outcomes[OutcomeBlock].Total != 2 || d.Verdict != VerdictBlocked {
			t.Errorf("baseline %s: counts %+v, verdict %s (errors %v); want both findings to block", name, d.Counts, d.Verdict, d.Errors)
		}
	}

	// An exception in force comes first: the finding is exempted by the rule, and the rule counts as used.
	d = in(policyWith(ignoring(rule())), baselineOf(known...))
	if got := outcomes(d); got["CVE-2024-0001"] != OutcomeIgnored || len(d.UnusedRules) != 0 {
		t.Errorf("exception and baseline: %v (unused %v), want ignored", got, d.UnusedRules)
	}
	// An expired exception is as good as none: the baseline is what is left.
	d = in(policyWith(ignoring(rule(func(r *config.IgnoreRule) { r.Expires = day(expired) }))), baselineOf(known...))
	if got := outcomes(d); got["CVE-2024-0001"] != OutcomeBaselined || ruleNames(d.ExpiredRules) != "policy.ignore[0]" {
		t.Errorf("expired exception and baseline: %v (expired %v), want baselined", got, d.ExpiredRules)
	}
	// The baseline stands before the verdict, so the severity — also a raised one — no longer matters.
	raised := policyWith(raising(config.Raise{ID: "CVE-2024-0001", Severity: core.SeverityCritical, Reason: "인터넷에 바로 노출되는 서비스"}))
	d = in(raised, baselineOf(known...))
	for _, f := range d.Findings {
		if f.Finding.ID == "CVE-2024-0001" && (f.Outcome != OutcomeBaselined || f.Severity != core.SeverityCritical || f.OriginalSeverity != core.SeverityHigh || f.Raise == nil) {
			t.Errorf("raise and baseline: %+v, want baselined with the raise recorded", f)
		}
	}

	// A baseline that is not valid covers nothing and fails the gate.
	twice := baselineOf(known[0], known[0])
	d = in(policyWith(), twice)
	if d.Verdict != VerdictError || d.Counts.Outcomes[OutcomeBaselined].Total != 0 || d.ExitCode() != ExitError {
		t.Errorf("a baseline with a repeated entry: verdict %s, counts %+v", d.Verdict, d.Counts)
	}
}

// oracle restates the order of the rules for one finding, independently of the implementation. exception is
// "" (none), "id" or "fingerprint" (a rule in force that names the one or the other) or "expired".
func oracle(k core.Kind, sev, raise core.Severity, exception string, known bool, fixed *bool, unfixed string) (Outcome, core.Severity) {
	judged := sev
	if raise != "" && above(raise, sev) {
		judged = raise
	}
	if exception == "fingerprint" || (exception == "id" && k != core.KindSecret) {
		return OutcomeIgnored, judged
	}
	if known && k != core.KindSecret {
		return OutcomeBaselined, judged
	}
	if k == core.KindSecret {
		return OutcomeBlock, judged
	}
	switch judged {
	case core.SeverityCritical, core.SeverityHigh:
		if k == core.KindVuln && fixed != nil && !*fixed && unfixed == "warn" {
			return OutcomeWarn, judged
		}
		return OutcomeBlock, judged
	case core.SeverityMedium:
		return OutcomeWarn, judged
	}
	return OutcomeRecord, judged
}

// Every combination of raise × exception × baseline × unfixed × kind × severity, against the default block
// and warn lists.
func TestRulesInOrder(t *testing.T) {
	kinds := []core.Kind{core.KindSecret, core.KindVuln, core.KindSAST, core.KindSupplyChain}
	raises := append([]core.Severity{""}, core.Severities...)
	fixes := []*bool{nil, core.Bool(true), core.Bool(false)}
	n := 0
	for _, k := range kinds {
		for _, sev := range core.Severities {
			for _, up := range raises {
				for _, exception := range []string{"", "id", "fingerprint", "expired"} {
					for _, known := range []bool{false, true} {
						for _, fixed := range fixes {
							for _, unfixed := range []string{"warn", "block"} {
								n++
								res := run(t, "trivy", finding(kind(k), severity(sev), fix(fixed)))
								cfg := policyWith(func(p *config.Policy) {
									p.Unfixed = unfixed
									if up != "" {
										p.Raise = []config.Raise{{ID: "CVE-2024-0001", Severity: up, Reason: "판정 순서를 확인하는 테스트"}}
									}
									switch exception {
									case "id":
										p.Ignore = []config.IgnoreRule{rule()}
									case "fingerprint":
										p.Ignore = []config.IgnoreRule{rule(func(r *config.IgnoreRule) { r.ID, r.Fingerprint = "", res.Findings[0].Fingerprint })}
									case "expired":
										p.Ignore = []config.IgnoreRule{rule(func(r *config.IgnoreRule) { r.Expires = day(expired) })}
									}
								})
								var b *Baseline
								if known {
									b = baselineOf(fingerprints(res)...)
								}
								d := Judge(Input{Config: cfg, Results: []*core.Result{res}, Baseline: b, Now: now})
								got := one(t, d)
								wantOutcome, wantSeverity := oracle(k, sev, up, exception, known, fixed, unfixed)
								label := fmt.Sprintf("kind=%s severity=%s raise=%q exception=%q baseline=%v fix=%v unfixed=%s", k, sev, up, exception, known, show(fixed), unfixed)
								if got.Outcome != wantOutcome || got.Severity != wantSeverity {
									t.Errorf("%s: %s judged with %s, want %s with %s", label, got.Outcome, got.Severity, wantOutcome, wantSeverity)
								}
								raised := up != "" && above(up, sev)
								if (got.Raise != nil) != raised || (got.OriginalSeverity != "") != raised || (raised && got.OriginalSeverity != sev) {
									t.Errorf("%s: raise %+v, original severity %q", label, got.Raise, got.OriginalSeverity)
								}
								// A rule is used when it is about the finding — also the one that may not exempt a credential.
								if (got.Exception != nil) != (wantOutcome == OutcomeIgnored) || (len(d.ExpiredRules) == 1) != (exception == "expired") || len(d.UnusedRules) != 0 {
									t.Errorf("%s: exception %+v, expired %v, unused %v", label, got.Exception, d.ExpiredRules, d.UnusedRules)
								}
								wantVerdict := VerdictPass
								if wantOutcome == OutcomeBlock {
									wantVerdict = VerdictBlocked
								}
								if d.Verdict != wantVerdict || len(d.Errors) != 0 {
									t.Errorf("%s: verdict %s (errors %v), want %s", label, d.Verdict, d.Errors, wantVerdict)
								}
							}
						}
					}
				}
			}
		}
	}
	if n != 4*5*6*4*2*3*2 {
		t.Fatalf("%d combinations were judged", n)
	}
}

func show(b *bool) string {
	if b == nil {
		return "nil"
	}
	return fmt.Sprint(*b)
}

func TestWhere(t *testing.T) {
	cases := []struct {
		loc  core.Location
		want string
	}{
		{core.Location{Path: "infra/main.tf", Line: 12, Resource: "google_storage_bucket.a"}, "infra/main.tf"},
		{core.Location{Path: "web/package-lock.json", Package: "lodash", Version: "4.17.15"}, "web/package-lock.json"},
		// A package inside an image: the file inside the image, when the provider names one.
		{core.Location{Image: "registry.example.com/app/api:1", Package: "openssl", Path: "usr/lib/libssl.so"}, "usr/lib/libssl.so"},
		{core.Location{URL: "https://staging.example.com/v1/users?id=1", Method: "GET", Param: "id"}, "https://staging.example.com/v1/users?id=1"},
		{core.Location{URL: "https://staging.example.com/v1/users", Resource: "users"}, "https://staging.example.com/v1/users"},
		{core.Location{Image: "registry.example.com/app/api:1@sha256:00", Package: "openssl"}, "registry.example.com/app/api:1@sha256:00"},
		{core.Location{Image: "registry.example.com/app/api:1", Resource: "USER root"}, "registry.example.com/app/api:1"},
		{core.Location{Resource: "projects/demo/serviceAccounts/deployer"}, "projects/demo/serviceAccounts/deployer"},
		{core.Location{Package: "lodash"}, ""},
		{core.Location{}, ""},
		// Path before URL before image before resource.
		{core.Location{Path: "a.go", URL: "https://x.example.com/a", Image: "img", Resource: "res"}, "a.go"},
		{core.Location{URL: "https://x.example.com/a", Image: "img", Resource: "res"}, "https://x.example.com/a"},
		{core.Location{Image: "img", Resource: "res"}, "img"},
	}
	for _, c := range cases {
		if got := Where(core.Finding{Location: c.loc}); got != c.want {
			t.Errorf("Where(%+v) = %q, want %q", c.loc, got, c.want)
		}
	}
}

// The path of a rule is a pattern on where the finding is — whatever kind of place that is — for exceptions
// and raises alike.
func TestPathRulesMatchThePlace(t *testing.T) {
	cases := []struct {
		name    string
		loc     core.Location
		pattern string
		want    bool
	}{
		{"file", core.Location{Path: "infra/prod/main.tf", Line: 3}, "infra/**", true},
		{"file, one folder deep only", core.Location{Path: "infra/prod/main.tf"}, "infra/*", false},
		{"file anywhere", core.Location{Path: "infra/prod/main.tf"}, "**/*.tf", true},
		{"file with Windows separators in the pattern", core.Location{Path: "infra/prod/main.tf"}, `infra\prod\*`, true},
		{"file with a name outside ASCII", core.Location{Path: "문서/안내.md"}, "문서/**", true},
		{"file with a name outside ASCII, exact", core.Location{Path: "문서/안내.md"}, "문서/안내.md", true},
		{"file with a name outside ASCII, another folder", core.Location{Path: "문서/안내.md"}, "자료/**", false},
		{"file with a name outside ASCII, ASCII pattern", core.Location{Path: "docs/안내.md"}, "docs/??.md", true},
		{"URL", core.Location{URL: "https://staging.example.com/v1/admin/users", Method: "GET"}, "https://staging.example.com/v1/admin/**", true},
		{"URL on another host", core.Location{URL: "https://staging.example.com/v1/admin/users"}, "https://www.example.com/**", false},
		{"URL, any host", core.Location{URL: "https://staging.example.com/v1/admin/users"}, "**/v1/admin/*", true},
		{"URL keeps its query", core.Location{URL: "https://staging.example.com/v1/search?q=1"}, "https://staging.example.com/v1/search", false},
		{"URL with its query", core.Location{URL: "https://staging.example.com/v1/search?q=1"}, "https://staging.example.com/v1/search*", true},
		{"image", core.Location{Image: "registry.example.com/app/api:1a2b"}, "registry.example.com/app/api:*", true},
		{"image keeps its tag", core.Location{Image: "registry.example.com/app/api:1a2b"}, "registry.example.com/app/api", false},
		{"another image", core.Location{Image: "registry.example.com/app/api-internal:1a2b"}, "registry.example.com/app/api:*", false},
		{"every image of the registry", core.Location{Image: "registry.example.com/app/api:1a2b"}, "registry.example.com/**", true},
		{"resource", core.Location{Resource: "projects/demo/serviceAccounts/deployer"}, "projects/demo/serviceAccounts/*", true},
		{"another resource", core.Location{Resource: "projects/demo/buckets/uploads"}, "projects/demo/serviceAccounts/*", false},
		{"resource by name", core.Location{Resource: "google_storage_bucket.uploads"}, "google_storage_bucket.*", true},
		// The file comes first: a pattern for the image does not see a finding that names a file inside it.
		{"file inside an image", core.Location{Image: "registry.example.com/app/api:1", Package: "openssl", Path: "usr/lib/libssl.so"}, "registry.example.com/**", false},
		{"file inside an image, by the file", core.Location{Image: "registry.example.com/app/api:1", Package: "openssl", Path: "usr/lib/libssl.so"}, "usr/lib/*", true},
		// Nowhere is not everywhere.
		{"no place at all", core.Location{}, "**", false},
		{"only a package name", core.Location{Package: "lodash"}, "**", false},
	}
	for _, c := range cases {
		res := run(t, "trivy", finding(place(c.loc)))

		exempt := policyWith(ignoring(rule(func(r *config.IgnoreRule) { r.Path = c.pattern })))
		got := one(t, judge(exempt, res))
		if (got.Outcome == OutcomeIgnored) != c.want {
			t.Errorf("exception, %s: pattern %q on %q gave %s, want match = %v", c.name, c.pattern, Where(got.Finding), got.Outcome, c.want)
		}

		for name, up := range map[string]config.Raise{
			"raise with an id":         {ID: "CVE-2024-0001", Path: c.pattern, Severity: core.SeverityCritical, Reason: "장소 패턴을 확인하는 테스트"},
			"raise by the place alone": {Path: c.pattern, Severity: core.SeverityCritical, Reason: "장소 패턴을 확인하는 테스트"},
		} {
			got = one(t, judge(policyWith(raising(up)), res))
			if (got.Raise != nil) != c.want || (got.Severity == core.SeverityCritical) != c.want {
				t.Errorf("%s, %s: pattern %q on %q applied = %v, want %v", name, c.name, c.pattern, Where(got.Finding), got.Raise != nil, c.want)
			}
		}
	}

	// A rule without a path is not limited to findings that have a place.
	nowhere := run(t, "trivy", finding(place(core.Location{})))
	if got := one(t, judge(policyWith(ignoring(rule())), nowhere)); got.Outcome != OutcomeIgnored {
		t.Errorf("a rule without a path on a finding without a place: %s, want ignored", got.Outcome)
	}
}

// The matcher for patterns outside ASCII has to give the answers of package glob wherever glob can answer.
func TestPlacePatternsFollowGlob(t *testing.T) {
	patterns := []string{
		"**", "*", "?", "", "a", "**/node_modules/**", "frontend/**", "*.tf", "**/*.tf", "infra/*/main.tf", "a?c", "Dockerfile",
		"**/Dockerfile*", "a.b", "a+b(1)[x]", "file$", `backend\**`, "./backend/**", "**/", "a/**/b", "a/**b", "***", "**/**", "a**",
		"^a", "a|b", `a\b`, "{a,b}", "[ab]", "https://x.example.com/v1/*", "registry.example.com/app/api:*",
	}
	values := []string{
		"", "a", "abc", "a/c", "axb", "a.b", "main.tf", "infra/main.tf", "infra/prod/main.tf", "infra/a/b/main.tf", "frontend",
		"frontend/app/a.tsx", "frontendx/a", "node_modules/a/b.js", "web/node_modules/a.js", "web/node_modules", "Dockerfile",
		"docker/Dockerfile", "svc/Dockerfile.dev", "a+b(1)[x]", "file$", `.\backend\src\main.rs`, "backend/src/main.rs", "a/b",
		"a/x/y/b", "a/xb", "^a", "a|b", "{a,b}", "[ab]", "b", "https://x.example.com/v1/users", "https://x.example.com/v1/users/1",
		"registry.example.com/app/api:1@sha256:00", "docs/안내.md", "문서/a.md",
	}
	for _, p := range patterns {
		re := compileRunes(glob.Clean(p))
		for _, v := range values {
			if got, want := re.MatchString(glob.Clean(v)), glob.Match(p, v); got != want {
				t.Errorf("pattern %q on %q: %v, package glob says %v", p, v, got, want)
			}
		}
	}
	// What it is there for: a pattern with characters outside ASCII.
	for _, c := range []struct {
		pattern, value string
		want           bool
	}{
		{"문서/**", "문서/안내.md", true},
		{"문서/*", "문서/하위/안내.md", false},
		{"**/안내.md", "문서/하위/안내.md", true},
		{"문서/??.md", "문서/안내.md", true},
		{"문서/?.md", "문서/안내.md", false},
		{"문서/**", "문서", false},
		{"문서/**", "문서2/안내.md", false},
		{"données/*.csv", "données/a.csv", true},
		{"données/*.csv", "donnees/a.csv", false},
		// Pattern and place are cleaned the way package glob cleans them: back slashes, a leading "./".
		{"문서/**", `문서\하위\안내.md`, true},
		{"문서/*", `문서\하위\안내.md`, false},
		{"문서/**", "./문서/안내.md", true},
		{`문서\**`, "문서/안내.md", true},
		{"./문서/*", "문서/안내.md", true},
	} {
		match := placeMatcher(c.pattern)
		if got := match(c.value); got != c.want {
			t.Errorf("placeMatcher(%q)(%q) = %v, want %v", c.pattern, c.value, got, c.want)
		}
	}
	if placeMatcher("") != nil {
		t.Error("a rule without a path must not get a path test")
	}
}

// What the judgement rests on is checked again by the judge: a policy that did not go through the
// configuration's validation must not be able to carry an exception without an end or without a subject.
func TestUnvalidatedPolicyIsAnError(t *testing.T) {
	elsewhere := func(r *config.IgnoreRule) { r.ID = "CVE-1999-0001" }
	cases := []struct {
		name    string
		change  func(*config.Policy)
		mention string
		// inert: the faulty rule would have been about the finding, and must leave it as it is.
		inert bool
	}{
		{"exception without a subject", ignoring(config.IgnoreRule{Provider: "trivy", Reason: "모든 것을 예외로 두려는 규칙", Expires: day(live)}), "policy.ignore[0]", true},
		{"exception with nothing at all", ignoring(config.IgnoreRule{}), "policy.ignore[0]", true},
		{"exception for everything", ignoring(rule(func(r *config.IgnoreRule) { r.ID = "*" })), "policy.ignore[0]", true},
		{"exception for everything, spelled differently", ignoring(rule(func(r *config.IgnoreRule) { r.ID = " *.?* " })), "policy.ignore[0]", true},
		{"exception without an end", ignoring(rule(func(r *config.IgnoreRule) { r.Expires = config.Date{} })), "expires", true},
		{"the second exception", ignoring(rule(elsewhere), rule(func(r *config.IgnoreRule) { r.Expires = config.Date{} })), "policy.ignore[1]", true},
		{"exception without a reason", ignoring(rule(func(r *config.IgnoreRule) { r.Reason = "" })), "reason", true},
		{"exception with a blank reason", ignoring(rule(func(r *config.IgnoreRule) { r.Reason = " \t" })), "reason", true},
		{"raise without a reason", raising(config.Raise{ID: "CVE-2024-0001", Severity: core.SeverityCritical}), "reason", true},
		{"raise with a blank reason", raising(config.Raise{ID: "CVE-2024-0001", Severity: core.SeverityCritical, Reason: " \t"}), "reason", true},
		{"raise about nothing", raising(config.Raise{Severity: core.SeverityCritical, Reason: "무엇의 등급인지 적지 않은 규칙"}), "policy.raise[0]", true},
		{"raise to no severity", raising(config.Raise{ID: "CVE-2024-0001", Reason: "등급을 적지 않은 규칙"}), "severity", true},
		{"raise to an unknown severity", raising(config.Raise{ID: "CVE-2024-0001", Severity: "CRITICAL", Reason: "등급을 잘못 적은 규칙"}), "severity", true},
		{"the second raise", raising(
			config.Raise{ID: "CVE-1999-0001", Severity: core.SeverityCritical, Reason: "다른 문제에 대한 규칙"},
			config.Raise{ID: "CVE-2024-0001", Severity: core.SeverityCritical},
		), "policy.raise[1]", true},
		// The lists are otherwise in order, so that the unknown word is the only thing wrong with them.
		{"unknown severity in the block list", func(p *config.Policy) {
			p.Block = []core.Severity{core.SeverityCritical, core.SeverityHigh, "hihg"}
		}, `policy.block: "hihg" 는 심각도가 아니에요`, false},
		{"unknown severity alone in the block list", func(p *config.Policy) { p.Block = []core.Severity{"hihg"} }, `policy.block: "hihg" 는 심각도가 아니에요`, false},
		{"unknown severity in the warn list", func(p *config.Policy) { p.Warn = []core.Severity{"medium", ""} }, `policy.warn: "" 는 심각도가 아니에요`, false},
		// Lists that treat a severity more mildly than a lower one.
		{"high blocks, critical does not", func(p *config.Policy) { p.Block = []core.Severity{core.SeverityHigh} }, "critical 를 high 보다 가볍게", false},
		{"high blocks, critical only warns", func(p *config.Policy) {
			p.Block, p.Warn = []core.Severity{core.SeverityHigh}, []core.Severity{core.SeverityCritical}
		}, "critical 를 high 보다 가볍게", false},
		{"low warns, medium does not", func(p *config.Policy) { p.Warn = []core.Severity{core.SeverityLow} }, "medium 를 low 보다 가볍게", false},
		{"unfixed left empty", func(p *config.Policy) { p.Unfixed = "" }, "policy.unfixed", false},
		{"unfixed with another word", func(p *config.Policy) { p.Unfixed = "ignore" }, "policy.unfixed", false},
	}
	for _, c := range cases {
		d := judge(policyWith(c.change), run(t, "trivy", finding()))
		if d.Verdict != VerdictError || d.ExitCode() != ExitError {
			t.Errorf("%s: verdict %s, want error", c.name, d.Verdict)
			continue
		}
		errors := strings.Join(d.Errors, "\n")
		if !strings.Contains(errors, c.mention) {
			t.Errorf("%s: the errors do not mention %s: %v", c.name, c.mention, d.Errors)
		}
		// Whatever the faulty rule says, it takes nothing out of the judgement and changes no severity.
		if got := one(t, d); c.inert && (got.Outcome != OutcomeBlock || got.Exception != nil || got.Raise != nil || got.Severity != core.SeverityHigh) {
			t.Errorf("%s: the faulty rule applied: %+v", c.name, got)
		}
		// A faulty rule is an error, not one more warning in the lists.
		for _, e := range slices.Concat(d.ExpiredRules, d.UnusedRules) {
			if strings.Contains(errors, e.Rule+":") {
				t.Errorf("%s: %s is listed as expired or unused as well", c.name, e.Rule)
			}
		}
	}

	// A configuration that never saw its defaults is refused, not judged with empty lists.
	d := judge(&config.Config{}, run(t, "trivy", finding()))
	if d.Verdict != VerdictError {
		t.Errorf("a configuration without defaults: verdict %s, want error", d.Verdict)
	}
}

// Everything the configuration's own validation accepts is sound for the judge: its checks never refuse a
// configuration that config.Parse let through.
func TestParsedConfigurationIsSound(t *testing.T) {
	// The fingerprint is put in here so that the source holds no long hex string.
	cfg, err := config.Parse([]byte(strings.ReplaceAll(`
version: 1
components:
  - {name: web, paths: ["web/**"]}
policy:
  block: [critical, high]
  warn: [medium, low]
  unfixed: block
  required: [trivy]
  optional: [zap]
  ignore:
    - id: CVE-2024-0001
      reason: 고친 버전이 아직 없어 다음 릴리스에서 올림
      owner: "@frontend"
      expires: 2026-06-30
    - id: "CVE-2023-*"
      provider: trivy
      check: sca.vuln
      path: "web/**"
      component: web
      reason: 개발 도구에만 쓰이는 의존성이라 배포물에 없음
      expires: 2026-06-01
    - fingerprint: "FINGERPRINT"
      reason: 오탐으로 확인했고 규칙 수정 요청을 올림
      expires: 2026-07-31
    - id: "?*x"
      fingerprint: "FINGERPRINT"
      reason: 패턴과 지문을 함께 쓰는 규칙도 받아들여짐
      expires: 2026-07-31
  raise:
    - {provider: checkov, id: CKV_GCP_62, path: "infra/**", severity: high, reason: 운영 버킷은 공개되면 바로 사고로 이어짐}
    - {id: "CVE-2024-000?", severity: critical, reason: 인터넷에 바로 노출되는 서비스에서 쓰는 함수}
    - {path: "web/**", severity: medium, reason: 사용자 화면에 닿는 코드는 낮게 보지 않음}
    - {provider: trivy, severity: low, reason: 이 도구가 알려 주는 것은 기록만 하지 않음}
    - {id: "*", severity: low, reason: 어떤 문제도 기록만 하고 넘어가지 않음}
`, "FINGERPRINT", strings.Repeat("0a1b2c3d", 3))))
	if err != nil {
		t.Fatal(err)
	}
	res := run(t, "trivy", finding(func(f *core.Finding) { f.Component = "web" }), finding(id("CVE-2023-0001"), func(f *core.Finding) { f.Component = "web" }))
	d := judge(cfg, res)
	if len(d.Errors) != 0 {
		t.Fatalf("a parsed configuration was refused: %v", d.Errors)
	}
	byID := map[string]FindingDecision{}
	for _, f := range d.Findings {
		byID[f.Finding.ID] = f
	}
	// CVE-2024-0001: raised to critical by raise[1], then exempted by ignore[0].
	if f := byID["CVE-2024-0001"]; f.Outcome != OutcomeIgnored || f.Severity != core.SeverityCritical || f.Raise == nil || f.Raise.Rule != "policy.raise[1]" || f.Exception == nil || f.Exception.Rule != "policy.ignore[0]" {
		t.Errorf("CVE-2024-0001: %+v", f)
	}
	// CVE-2023-0001: its exception expired on the 1st, so the high finding blocks. The rules about it that
	// ask for less than high leave it as it is.
	if f := byID["CVE-2023-0001"]; f.Outcome != OutcomeBlock || f.Exception != nil || f.Raise != nil || f.Severity != core.SeverityHigh {
		t.Errorf("CVE-2023-0001: %+v", f)
	}
	if ruleNames(d.ExpiredRules) != "policy.ignore[1]" || ruleNames(d.UnusedRules) != "policy.ignore[2],policy.ignore[3]" || d.Verdict != VerdictBlocked {
		t.Errorf("expired %q, unused %q, verdict %s", ruleNames(d.ExpiredRules), ruleNames(d.UnusedRules), d.Verdict)
	}
}
