package policy

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/seraphicness/secgate/internal/config"
	"github.com/seraphicness/secgate/internal/core"
)

// now is the moment the tests judge at, unless a test says otherwise. It lies in the past on purpose: the
// dates of the rules around it never come near the "too far in the future" limit of the configuration's
// validation, whenever the tests are run.
var now = time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)

const (
	live    = "2026-06-30" // an expiry day that has not come at now
	expired = "2026-06-01" // an expiry day that is over at now
)

func day(s string) config.Date {
	t, err := time.Parse("2006-01-02", s)
	if err != nil {
		panic(err)
	}
	return config.Date{Time: t}
}

// policyWith is the default configuration with changes to its policy.
func policyWith(change ...func(*config.Policy)) *config.Config {
	c := config.Default()
	for _, ch := range change {
		ch(&c.Policy)
	}
	return c
}

// finding is a vulnerable dependency of high severity in a lock file, with changes.
func finding(change ...func(*core.Finding)) core.Finding {
	f := core.Finding{
		Check: "sca.vuln", ID: "CVE-2024-0001", Kind: core.KindVuln, Severity: core.SeverityHigh, Title: "취약한 의존성",
		Location: core.Location{Path: "web/package-lock.json", Package: "lodash", Version: "4.17.15"},
	}
	for _, ch := range change {
		ch(&f)
	}
	return f
}

// leak is a credential found in the Git history, with changes. No credential-shaped text is involved: the
// gate judges the finding, not the value.
func leak(change ...func(*core.Finding)) core.Finding {
	f := core.Finding{
		Check: "secret.history", ID: "generic-api-key", Kind: core.KindSecret, Severity: core.SeverityCritical,
		Title: "Git 기록에 비밀 값이 있어요", Location: core.Location{Path: "config/settings.env", Line: 2},
	}
	for _, ch := range change {
		ch(&f)
	}
	return f
}

func severity(s core.Severity) func(*core.Finding) { return func(f *core.Finding) { f.Severity = s } }
func kind(k core.Kind) func(*core.Finding)         { return func(f *core.Finding) { f.Kind = k } }
func id(v string) func(*core.Finding)              { return func(f *core.Finding) { f.ID = v } }
func place(l core.Location) func(*core.Finding)    { return func(f *core.Finding) { f.Location = l } }
func fix(v *bool) func(*core.Finding)              { return func(f *core.Finding) { f.FixAvailable = v } }

// rule is an exception for the finding of finding(), in force at now, with changes.
func rule(change ...func(*config.IgnoreRule)) config.IgnoreRule {
	r := config.IgnoreRule{ID: "CVE-2024-0001", Reason: "고친 버전이 아직 없어 다음 릴리스에서 올림", Expires: day(live)}
	for _, ch := range change {
		ch(&r)
	}
	return r
}

func ignoring(rules ...config.IgnoreRule) func(*config.Policy) {
	return func(p *config.Policy) { p.Ignore = append(p.Ignore, rules...) }
}

func raising(rules ...config.Raise) func(*config.Policy) {
	return func(p *config.Policy) { p.Raise = append(p.Raise, rules...) }
}

// lenient is the policy that turns what has no fix yet into a warning; the default blocks it.
func lenient(p *config.Policy) { p.Unfixed = "warn" }

// above reports whether a is the graver of two severities.
func above(a, b core.Severity) bool { return a.Rank() < b.Rank() }

// run builds the result of a provider run that ended well, the way the engine settles it: findings stamped
// with the provider and normalised, and a check run for every check — one of them always carried out.
func run(t testing.TB, provider string, findings ...core.Finding) *core.Result {
	t.Helper()
	res := core.NewResult(provider, core.StageSource)
	res.StartedAt = now
	executed := []string{"demo." + provider}
	for _, f := range findings {
		f.Provider, f.Fingerprint = provider, ""
		res.Add(f)
		if !slices.Contains(executed, f.Check) {
			executed = append(executed, f.Check)
		}
	}
	if err := res.Finalize(executed); err != nil {
		t.Fatal(err)
	}
	return res
}

// failedRun is a run that ended in an error. What it found before failing is kept, and every check that has
// no outcome of its own is an error, as the engine records it.
func failedRun(t testing.TB, provider string, findings ...core.Finding) *core.Result {
	t.Helper()
	res := run(t, provider, findings...)
	res.Status, res.Reason = core.StatusError, "스캐너가 비정상 종료했어요"
	for i := range res.Checks {
		if res.Checks[i].Status == core.CheckPass {
			res.Checks[i].Status, res.Checks[i].Detail = core.CheckError, "제공자 실행이 실패했어요"
		}
	}
	return res
}

// skippedRun is a run that did not happen, for the reason given.
func skippedRun(t testing.TB, provider string, why core.SkipReason) *core.Result {
	t.Helper()
	res := core.NewResult(provider, core.StageSource)
	res.StartedAt = now
	res.Status, res.Skip, res.Reason = core.StatusSkipped, why, "건너뛴 이유"
	status := core.CheckSkipped
	if why == core.SkipNotApplicable {
		status = core.CheckNotApplicable
	}
	res.SetCheck("demo."+provider, status, res.Reason)
	if err := res.Finalize(nil); err != nil {
		t.Fatal(err)
	}
	return res
}

// withCheck returns the result with one more check run of the given status.
func withCheck(res *core.Result, id string, status core.CheckStatus, detail string) *core.Result {
	res.SetCheck(id, status, detail)
	return res
}

// idle is a run that ended well without carrying out a single check.
func idle(t testing.TB, provider string) *core.Result {
	t.Helper()
	res := run(t, provider)
	for i := range res.Checks {
		res.Checks[i].Status, res.Checks[i].Detail = core.CheckSkipped, "아직 검증이 끝나지 않은 검사예요"
	}
	return res
}

func targeted(res *core.Result, stage core.Stage, target string) *core.Result {
	res.Stage, res.Target = stage, target
	return res
}

// fingerprints lists the fingerprints of the findings of results.
func fingerprints(results ...*core.Result) []string {
	var out []string
	for _, r := range results {
		for _, f := range r.Findings {
			out = append(out, f.Fingerprint)
		}
	}
	return out
}

// baselineOf is a baseline that covers the given fingerprints.
func baselineOf(fps ...string) *Baseline {
	b := &Baseline{Schema: BaselineSchema, CreatedAt: now.AddDate(0, -1, 0), Entries: []BaselineEntry{}}
	for _, fp := range fps {
		b.Entries = append(b.Entries, BaselineEntry{Fingerprint: fp, Provider: "trivy", ID: "CVE-2024-0001", Where: "web/package-lock.json"})
	}
	return b
}

func judge(cfg *config.Config, results ...*core.Result) *Decision {
	return Judge(Input{Config: cfg, Results: results, Now: now})
}

// one returns the decision about the only finding of d.
func one(t *testing.T, d *Decision) FindingDecision {
	t.Helper()
	if len(d.Findings) != 1 {
		t.Fatalf("the decision has %d findings, want exactly 1 (errors: %v)", len(d.Findings), d.Errors)
	}
	return d.Findings[0]
}

func ruleNames(list []Exception) string {
	names := make([]string, len(list))
	for i, e := range list {
		names[i] = e.Rule
	}
	return strings.Join(names, ",")
}

func problemOf(d *Decision, provider string) []ProviderProblem {
	var out []ProviderProblem
	for _, p := range d.ProviderProblems {
		if p.Provider == provider {
			out = append(out, p)
		}
	}
	return out
}

// theProblem returns the only problem the decision has with a provider.
func theProblem(t *testing.T, d *Decision, provider string) ProviderProblem {
	t.Helper()
	got := problemOf(d, provider)
	if len(got) != 1 {
		t.Fatalf("%d problems with %s (all: %+v), want exactly 1", len(got), provider, d.ProviderProblems)
	}
	return got[0]
}

func mentions(text string, fragments ...string) bool {
	for _, f := range fragments {
		if !strings.Contains(text, f) {
			return false
		}
	}
	return true
}
