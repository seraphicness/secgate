package policy

import (
	"encoding/json"
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/seraphicness/secgate/internal/config"
	"github.com/seraphicness/secgate/internal/core"
)

// The two values of policy.unfixed. The configuration fills in "block" when the file says nothing.
const (
	unfixedWarn  = "warn"
	unfixedBlock = "block"
)

// Input is everything a decision depends on.
type Input struct {
	// Config is the configuration as config.Parse returns it: defaults filled in, validated.
	Config *config.Config
	// Results are the results of the providers, one per provider and subject (image or target).
	Results []*core.Result
	// Expected names the providers whose result has to be there: the ones that were supposed to run for the
	// stages being judged. The caller knows which those are; the policy does not.
	Expected []string
	// Baseline holds the findings accepted when the gate was adopted. Nil when there is none. Judge takes it
	// as given: that it is the file the policy names (policy.baseline), read from the same trusted revision as
	// the configuration, is for the caller to see to.
	Baseline *Baseline
	// Now is the moment of the decision. Exceptions expire against it.
	Now time.Time
}

// Judge decides whether the deploy may go ahead. It reads nothing and changes nothing: the decision depends
// on the input alone, and the input is left as it was.
//
// A decision is always returned. When the gate cannot judge — no configuration, no moment to measure expiry
// against, results it cannot interpret, a run in which no check happened — the verdict is "error", and the
// decision still lists everything that could be judged.
func Judge(in Input) *Decision {
	d := newDecision(in.Now)
	switch {
	case in.Config == nil:
		d.Errors = append(d.Errors, "설정이 없어서 판정할 수 없어요.")
		return d.settle()
	case in.Now.IsZero():
		d.Errors = append(d.Errors, "판정 시각이 없어요. 예외 규칙이 만료됐는지 알 수 없어서 판정하지 않아요.")
		return d.settle()
	}
	policy := &in.Config.Policy

	book, problems := newRulebook(policy, in.Baseline, in.Now)
	d.Errors = append(d.Errors, problems...)

	results, problems := wellFormed(in.Results)
	d.Errors = append(d.Errors, problems...)

	d.ProviderProblems, problems = judgeProviders(policy, results, in.Expected)
	d.Errors = append(d.Errors, problems...)

	// Findings are judged whatever became of the run that reported them: a provider that failed half-way, was
	// not expected or handed in a result the gate cannot place still found what it found.
	findings, unreadable := gather(in.Results)
	for i := range findings {
		d.Findings = append(d.Findings, book.judge(&findings[i]))
	}
	for _, u := range unreadable {
		d.Errors = append(d.Errors, fmt.Sprintf("결과에 올바르지 않은 문제 항목이 있어요 (제공자 %q): %v", u.finding.Provider, u.err))
		d.Findings = append(d.Findings, FindingDecision{
			Finding: u.finding, Outcome: OutcomeBlock, Severity: u.finding.Severity,
			Reason: "항목이 올바르지 않아서 판정할 수 없어요. 판정할 수 없는 문제는 통과시키지 않아요.",
		})
	}
	d.ExpiredRules, d.UnusedRules = book.notes()
	return d.settle()
}

// rulebook is the policy made ready for judging at one moment: which exceptions are in force, what the
// baseline covers, and how often each exception matched.
type rulebook struct {
	policy   *config.Policy
	baseline map[string]bool
	raises   []raise
	ignore   []exception
}

type raise struct {
	rule  *config.Raise
	named SeverityRaise
	place func(where string) bool // nil when the rule names no path
	sound bool
}

type exception struct {
	rule    *config.IgnoreRule
	named   Exception
	place   func(where string) bool // nil when the rule names no path
	sound   bool
	expired bool
	matched int // findings of this run the rule is about, whether or not it exempted them
}

// newRulebook prepares the policy and re-checks the part of the configuration's validation that the judgement
// rests on. A configuration read by config.Parse always passes. One put together some other way must not be
// able to carry an exception without an end, without a subject or without a reason, a severity nobody
// knows, or lists that treat a severity more mildly than a lower one: such a policy is an error of the gate,
// and the rule in question applies to nothing.
func newRulebook(p *config.Policy, baseline *Baseline, now time.Time) (*rulebook, []string) {
	book := &rulebook{policy: p}
	var problems []string
	flag := func(at, text string) {
		problems = append(problems, "설정이 검증되지 않았어요 — "+at+": "+text)
	}

	for _, s := range p.Block {
		if !s.Valid() {
			flag("policy.block", fmt.Sprintf("%q 는 심각도가 아니에요.", s))
		}
	}
	for _, s := range p.Warn {
		if !s.Valid() {
			flag("policy.warn", fmt.Sprintf("%q 는 심각도가 아니에요.", s))
		}
	}
	// With lists that treat a severity more mildly than a lower one, judging a finding graver could let it
	// pass: nothing the judgement does with a severity would mean what it says.
	if graver, milder, found := config.Inversion(p.Block, p.Warn); found {
		flag("policy.block", fmt.Sprintf("%s 를 %s 보다 가볍게 다뤄요.", graver, milder))
	}
	if p.Unfixed != unfixedWarn && p.Unfixed != unfixedBlock {
		flag("policy.unfixed", fmt.Sprintf("%q 가 아니라 block 또는 warn 이어야 해요.", p.Unfixed))
	}

	for i := range p.Raise {
		r := &p.Raise[i]
		at := fmt.Sprintf("policy.raise[%d]", i)
		up := raise{
			rule: r, sound: true, place: placeMatcher(r.Path),
			named: SeverityRaise{Rule: at, Provider: r.Provider, ID: r.ID, Path: r.Path, Severity: r.Severity, Reason: r.Reason},
		}
		if r.Provider == "" && r.ID == "" && r.Path == "" {
			flag(at, "provider 도 id 도 path 도 없어요. 무엇의 등급을 올리는지 없는 규칙은 쓸 수 없어요.")
			up.sound = false
		}
		if !r.Severity.Valid() {
			flag(at, fmt.Sprintf("severity %q 는 심각도가 아니에요.", r.Severity))
			up.sound = false
		}
		if strings.TrimSpace(r.Reason) == "" {
			flag(at, "reason 이 없어요. 왜 등급을 올리는지 없는 규칙은 쓸 수 없어요.")
			up.sound = false
		}
		book.raises = append(book.raises, up)
	}

	for i := range p.Ignore {
		r := &p.Ignore[i]
		at := fmt.Sprintf("policy.ignore[%d]", i)
		e := exception{
			rule: r, sound: true, place: placeMatcher(r.Path), expired: r.Expires.ExpiredAt(now),
			named: Exception{
				Rule: at, ID: r.ID, Fingerprint: r.Fingerprint, Provider: r.Provider, Check: r.Check, Path: r.Path,
				Component: r.Component, Reason: r.Reason, Owner: r.Owner, Expires: r.Expires.String(),
			},
		}
		switch {
		case r.ID == "" && r.Fingerprint == "":
			flag(at, "id 도 fingerprint 도 없어요. 무엇을 예외로 하는지 없는 규칙은 쓸 수 없어요.")
			e.sound = false
		case r.ID != "" && onlyWildcards(r.ID):
			flag(at, fmt.Sprintf("id %q 는 모든 것을 예외로 해요.", r.ID))
			e.sound = false
		}
		if r.Expires.IsZero() {
			flag(at, "expires 가 없어요. 끝이 없는 예외는 쓸 수 없어요.")
			e.sound = false
		}
		if strings.TrimSpace(r.Reason) == "" {
			flag(at, "reason 이 없어요. 이유가 없는 예외는 쓸 수 없어요.")
			e.sound = false
		}
		book.ignore = append(book.ignore, e)
	}

	covered, err := baseline.fingerprints()
	if err != nil {
		problems = append(problems, fmt.Sprintf("기준선이 올바르지 않아요: %v", err))
	}
	book.baseline = covered
	return book, problems
}

// onlyWildcards is the test the configuration's validation applies to an id: nothing in it but wildcards and
// what surrounds them.
func onlyWildcards(s string) bool {
	return strings.Trim(s, "*?. \t") == ""
}

// judge applies the rules to one finding, in their order.
func (b *rulebook) judge(f *core.Finding) FindingDecision {
	d := FindingDecision{Finding: *f, Severity: f.Severity}
	where := Where(*f)

	// 1. Raise: the highest severity that an entry about this finding asks for — the first entry that asks
	// for it — when that is above the provider's own, which is then kept next to it. An entry that asks for
	// less changes nothing: no rule of the policy lowers a severity.
	for i := range b.raises {
		if r := &b.raises[i]; r.matches(f, where) && r.rule.Severity.Rank() < d.Severity.Rank() {
			named := r.named
			d.Raise, d.OriginalSeverity, d.Severity = &named, f.Severity, r.rule.Severity
		}
	}

	// 2. Exception: the first rule that matches and has not expired. An expired rule exempts nothing, and a
	// leaked credential is exempted only by a rule that names its fingerprint — one written for an id or a
	// folder would cover the next credential that turns up there as well. Every rule is tried, also after
	// one applied, because a rule counts as used when it is about a finding.
	var lapsed, tooWide []*exception
	for i := range b.ignore {
		e := &b.ignore[i]
		if !e.matches(f, where) {
			continue
		}
		e.matched++
		switch {
		case e.expired:
			lapsed = append(lapsed, e)
		case f.Kind == core.KindSecret && e.rule.Fingerprint == "":
			tooWide = append(tooWide, e)
		case d.Exception == nil:
			named := e.named
			d.Exception = &named
		}
	}

	var reason string
	switch {
	case d.Exception != nil:
		d.Outcome = OutcomeIgnored
		reason = fmt.Sprintf("예외 규칙 %s 에 따라 %s 까지 판정에서 빼요 (이유: %s).", d.Exception.Rule, d.Exception.Expires, d.Exception.Reason)
	case f.Kind != core.KindSecret && b.baseline[f.Fingerprint]:
		// 3. Baseline. It never covers a leaked credential: that has to be revoked, not accepted.
		d.Outcome = OutcomeBaselined
		reason = "기준선에 들어 있는 문제라서 보고만 하고 배포는 막지 않아요."
	default:
		// 4. Verdict.
		d.Outcome, reason = b.verdict(f, d.Severity)
	}

	notes := []string{reason}
	if d.Raise != nil {
		notes = append(notes, fmt.Sprintf("심각도는 %s 에 따라 올려서 봤어요: %s → %s (이유: %s).", d.Raise.Rule, d.OriginalSeverity, d.Severity, d.Raise.Reason))
	}
	if d.Outcome != OutcomeIgnored {
		for _, e := range lapsed {
			notes = append(notes, fmt.Sprintf("만료된 예외 규칙은 적용하지 않았어요 (%s, 만료일 %s).", e.named.Rule, e.named.Expires))
		}
		for _, e := range tooWide {
			notes = append(notes, fmt.Sprintf("예외 규칙 %s 는 적용하지 않았어요: 비밀 값은 fingerprint 를 적은 규칙으로 하나씩만 예외로 둘 수 있어요.", e.named.Rule))
		}
	}
	d.Reason = strings.Join(notes, " ")
	return d
}

// verdict judges a finding that no exception and no baseline took out. sev is the severity it is judged
// with: the provider's, or the one the policy raised it to.
func (b *rulebook) verdict(f *core.Finding, sev core.Severity) (Outcome, string) {
	if f.Kind == core.KindSecret {
		// Whatever severity it carries.
		reason := "비밀 값 유출은 심각도와 상관없이 배포를 막아요. 이 값을 지금 폐기하고 새로 발급해 주세요."
		if b.baseline[f.Fingerprint] {
			reason += " 비밀 값은 기준선에 있어도 넘어가지 않아요. 예외는 policy.ignore 에 이 문제의 fingerprint 와 이유, 만료일을 적어야만 둘 수 있어요."
		}
		return OutcomeBlock, reason
	}
	switch {
	case slices.Contains(b.policy.Block, sev):
		// A vulnerable dependency nobody has fixed yet cannot be repaired by the team being blocked. "Unfixed"
		// is what a provider said outright; a provider that said nothing has not said that.
		if f.Kind == core.KindVuln && f.FixAvailable != nil && !*f.FixAvailable {
			if b.policy.Unfixed == unfixedWarn {
				return OutcomeWarn, fmt.Sprintf("심각도(%s)는 차단 등급이지만, 고친 버전이 아직 없는 취약점이라 경고만 해요 (policy.unfixed: warn).", sev)
			}
			return OutcomeBlock, fmt.Sprintf("심각도(%s)가 차단 등급이라 배포를 막아요 (policy.block). 고친 버전이 아직 없어도 마찬가지예요 (policy.unfixed: block).", sev)
		}
		return OutcomeBlock, fmt.Sprintf("심각도(%s)가 차단 등급이라 배포를 막아요 (policy.block).", sev)
	case slices.Contains(b.policy.Warn, sev):
		return OutcomeWarn, fmt.Sprintf("심각도(%s)가 경고 등급이라 경고만 해요 (policy.warn).", sev)
	}
	return OutcomeRecord, fmt.Sprintf("심각도(%s)가 차단 등급도 경고 등급도 아니라서 기록만 해요.", sev)
}

// notes lists the exceptions that need the reader's attention. An expired rule that matches nothing is in
// both lists: it is over, and nothing would miss it.
func (b *rulebook) notes() (expired, unused []Exception) {
	expired, unused = []Exception{}, []Exception{}
	for i := range b.ignore {
		e := &b.ignore[i]
		if !e.sound {
			continue // already an error of the decision
		}
		if e.expired {
			expired = append(expired, e.named)
		}
		if e.matched == 0 {
			unused = append(unused, e.named)
		}
	}
	return expired, unused
}

// wellFormed keeps the results the gate can place, in a fixed order (provider, stage, target), and says why
// it cannot place the others. Results read by core.ReadResult are always well-formed; results handed over in
// memory are held to the same standard.
func wellFormed(results []*core.Result) ([]*core.Result, []string) {
	var kept []*core.Result
	var problems []string
	for _, r := range results {
		if r == nil {
			problems = append(problems, "결과 목록에 빈 항목이 있어요.")
			continue
		}
		if why := flaw(r); why != "" {
			problems = append(problems, fmt.Sprintf("결과를 판정할 수 없어요 (제공자 %q): %s", r.Provider, why))
			continue
		}
		kept = append(kept, r)
	}
	sort.SliceStable(kept, func(i, j int) bool {
		a, b := kept[i], kept[j]
		if a.Provider != b.Provider {
			return a.Provider < b.Provider
		}
		if a.Stage != b.Stage {
			return stageRank(a.Stage) < stageRank(b.Stage)
		}
		return a.Target < b.Target
	})
	sort.Strings(problems)
	return kept, problems
}

// flaw says what keeps a result from being judged, or "" when nothing does.
func flaw(r *core.Result) string {
	switch {
	case r.Schema != core.ResultSchema:
		return fmt.Sprintf("형식이 %s 가 아니에요 (%q).", core.ResultSchema, r.Schema)
	case r.Provider == "":
		return "제공자 이름이 없어요."
	case !r.Stage.Valid():
		return fmt.Sprintf("모르는 단계예요 (%q).", r.Stage)
	}
	switch r.Status {
	case core.StatusOK, core.StatusError:
		return ""
	case core.StatusSkipped:
		switch r.Skip {
		case core.SkipDisabled, core.SkipNotApplicable, core.SkipExperimental:
			return ""
		}
		return fmt.Sprintf("건너뛴 이유를 알 수 없어요 (%q).", r.Skip)
	}
	return fmt.Sprintf("모르는 상태예요 (%q).", r.Status)
}

func stageRank(s core.Stage) int {
	return slices.Index(core.Stages, s)
}

type unreadableFinding struct {
	finding core.Finding
	err     error
}

// gather returns the findings of all results in the order reports use (core.SortFindings). What that order
// leaves undecided is settled by the content of the findings, so the outcome does not depend on the order
// the results were handed over in. Findings that are not what core accepts are returned apart.
func gather(results []*core.Result) ([]core.Finding, []unreadableFinding) {
	type keyed struct {
		finding core.Finding
		err     error
		key     string
	}
	var all []keyed
	for _, r := range results {
		if r == nil {
			continue
		}
		for _, f := range r.Findings {
			// The decision gets a copy of its own. Normalize works on that copy; for a finding that went
			// through core already it changes nothing.
			f = detach(f)
			err := f.Normalize()
			raw, _ := json.Marshal(f)
			all = append(all, keyed{finding: f, err: err, key: string(raw)})
		}
	}
	sort.SliceStable(all, func(i, j int) bool { return all[i].key < all[j].key })

	findings := make([]core.Finding, 0, len(all))
	var unreadable []unreadableFinding
	for _, k := range all {
		if k.err != nil {
			unreadable = append(unreadable, unreadableFinding{finding: k.finding, err: k.err})
			continue
		}
		findings = append(findings, k.finding)
	}
	core.SortFindings(findings)
	return findings, unreadable
}

// detach returns a copy of a finding that shares no memory with the original. The decision holds findings of
// its own: judging leaves the results as they were, and so does whatever is done with the decision later.
func detach(f core.Finding) core.Finding {
	f.Aliases, f.Refs, f.CWE, f.Controls = slices.Clone(f.Aliases), slices.Clone(f.Refs), slices.Clone(f.CWE), slices.Clone(f.Controls)
	if f.FixAvailable != nil {
		f.FixAvailable = core.Bool(*f.FixAvailable)
	}
	return f
}
