package policy

import (
	"encoding/json"
	"math/rand/v2"
	"slices"
	"testing"
	"time"

	"github.com/seraphicness/secgate/internal/config"
	"github.com/seraphicness/secgate/internal/core"
)

// The properties below are checked on inputs drawn at random from a small world: few providers, few ids, few
// places, so that rules, findings and baseline meet often. The seeds are fixed: a failure can be repeated.

const propertyRounds = 2500

var (
	worldProviders  = []string{"alpha", "beta", "gamma"}
	worldIDs        = []string{"CVE-2024-0001", "CVE-2024-0002", "RULE-1", "generic-api-key"}
	worldAliases    = [][]string{nil, nil, {"GHSA-aaaa-bbbb-cccc"}, {"CVE-2024-0001"}}
	worldKinds      = []core.Kind{core.KindVuln, core.KindVuln, core.KindSecret, core.KindSAST, core.KindIaC}
	worldChecks     = []string{"sca.vuln", "secret.history", "sast.code"}
	worldComponents = []string{"", "api", "web"}
	worldPlaces     = []core.Location{
		{Path: "src/app.go", Line: 3},
		{Path: "infra/main.tf", Resource: "google_storage_bucket.a"},
		{Path: "web/package-lock.json", Package: "lodash"},
		{URL: "https://staging.example.com/v1/users", Method: "GET"},
		{Image: "registry.example.com/app/api:1"},
		{Resource: "bucket-a"},
		{},
	}
	worldPatterns   = []string{"src/**", "**/*.tf", "web/*", "https://staging.example.com/**", "registry.example.com/app/api:*", "bucket-*", "**"}
	worldIDPatterns = []string{"CVE-2024-0001", "CVE-2024-0002", "RULE-1", "generic-api-key", "CVE-2024-*", "CVE-*", "GHSA-aaaa-bbbb-cccc", "*-key", "RULE-?"}
	// Days around the moment of the decision, both sides of the boundary included.
	worldExpiryOffsets = []int{-400, -30, -1, 0, 1, 30, 150}
)

type world struct {
	t   *testing.T
	rng *rand.Rand
}

func newWorld(t *testing.T, seed uint64) *world {
	return &world{t: t, rng: rand.New(rand.NewPCG(seed, 0x5ec9a7e))}
}

func pick[T any](w *world, list []T) T { return list[w.rng.IntN(len(list))] }

func (w *world) chance(percent int) bool { return w.rng.IntN(100) < percent }

func (w *world) finding() core.Finding {
	f := core.Finding{
		Check: pick(w, worldChecks), ID: pick(w, worldIDs), Aliases: pick(w, worldAliases), Kind: pick(w, worldKinds),
		Severity: pick(w, core.Severities), Title: "무작위로 만든 문제", Location: pick(w, worldPlaces), Component: pick(w, worldComponents),
	}
	switch w.rng.IntN(3) {
	case 0:
		f.FixAvailable = core.Bool(true)
	case 1:
		f.FixAvailable = core.Bool(false)
	}
	return f
}

func (w *world) result(provider string) *core.Result {
	var findings []core.Finding
	for range w.rng.IntN(5) {
		findings = append(findings, w.finding())
	}
	switch n := w.rng.IntN(20); {
	case n < 11:
		return run(w.t, provider, findings...)
	case n < 13:
		return withCheck(run(w.t, provider, findings...), "demo.second", core.CheckError, "")
	case n < 14:
		return idle(w.t, provider)
	case n < 17:
		return failedRun(w.t, provider, findings...)
	default:
		return skippedRun(w.t, provider, pick(w, []core.SkipReason{core.SkipDisabled, core.SkipNotApplicable, core.SkipExperimental}))
	}
}

func (w *world) expiry(offsets []int) config.Date {
	today := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.UTC)
	return config.Date{Time: today.AddDate(0, 0, pick(w, offsets))}
}

// rule draws an exception the configuration's validation would accept. fps are fingerprints it may name.
func (w *world) rule(fps []string) config.IgnoreRule {
	r := config.IgnoreRule{Reason: "무작위로 만든 예외 규칙", Expires: w.expiry(worldExpiryOffsets)}
	switch {
	case len(fps) > 0 && w.chance(20):
		r.Fingerprint = pick(w, fps)
	case len(fps) > 0 && w.chance(10):
		r.ID, r.Fingerprint = pick(w, worldIDPatterns), pick(w, fps)
	default:
		r.ID = pick(w, worldIDPatterns)
	}
	if w.chance(25) {
		r.Provider = pick(w, worldProviders)
	}
	if w.chance(15) {
		r.Check = pick(w, worldChecks)
	}
	if w.chance(25) {
		r.Path = pick(w, worldPatterns)
	}
	if w.chance(15) {
		r.Component = pick(w, worldComponents[1:])
	}
	return r
}

// raise draws a rule the configuration's validation would accept, the lowest step apart: a rule that asks
// for "info" is refused there and harmless here, so it stays among what is drawn.
func (w *world) raise() config.Raise {
	r := config.Raise{Severity: pick(w, core.Severities), Reason: "무작위로 만든 등급 올림"}
	if w.chance(80) {
		r.ID = pick(w, worldIDPatterns)
	}
	if w.chance(25) || r.ID == "" {
		r.Provider = pick(w, worldProviders)
	}
	if w.chance(25) {
		r.Path = pick(w, worldPatterns)
	}
	return r
}

// lists draws block and warn lists that treat no severity more mildly than a lower one: the scale is cut in
// two places, what is above the first blocks, what is between them warns.
func (w *world) lists() (block, warn []core.Severity) {
	a, b := w.rng.IntN(len(core.Severities)+1), w.rng.IntN(len(core.Severities)+1)
	if a > b {
		a, b = b, a
	}
	block = append([]core.Severity{}, core.Severities[:a]...)
	warn = append([]core.Severity{}, core.Severities[a:b]...)
	// The order they are written in means nothing.
	w.rng.Shuffle(len(block), func(i, j int) { block[i], block[j] = block[j], block[i] })
	return block, warn
}

func (w *world) input() Input {
	var results []*core.Result
	for _, p := range worldProviders {
		if w.chance(75) {
			results = append(results, w.result(p))
		}
	}
	if len(results) > 0 && w.chance(4) {
		results = append(results, w.result(results[0].Provider)) // the same run reported twice
	}
	fps := fingerprints(results...)
	slices.Sort(fps)
	fps = slices.Compact(fps)

	names := append(slices.Clone(worldProviders), "delta") // "delta" never has a result
	cfg := policyWith(func(p *config.Policy) {
		p.Block, p.Warn = w.lists()
		p.Unfixed = pick(w, []string{"warn", "block"})
		for _, n := range names {
			switch w.rng.IntN(8) {
			case 0:
				p.Required = append(p.Required, n)
			case 1, 2:
				p.Optional = append(p.Optional, n)
			}
		}
		for range w.rng.IntN(3) {
			p.Raise = append(p.Raise, w.raise())
		}
		for range w.rng.IntN(4) {
			p.Ignore = append(p.Ignore, w.rule(fps))
		}
	})
	in := Input{Config: cfg, Results: results, Now: now}
	for _, n := range append(names, "epsilon") {
		if w.chance(20) {
			in.Expected = append(in.Expected, n)
		}
	}
	if w.chance(50) {
		var covered []string
		for _, fp := range fps {
			if w.chance(50) {
				covered = append(covered, fp)
			}
		}
		in.Baseline = baselineOf(covered...)
	}
	return in
}

// withPolicy returns in with a changed copy of its policy; the original is left as it was.
func withPolicy(in Input, change func(*config.Policy)) Input {
	cfg := *in.Config
	cfg.Policy.Ignore = slices.Clone(cfg.Policy.Ignore)
	cfg.Policy.Raise = slices.Clone(cfg.Policy.Raise)
	change(&cfg.Policy)
	in.Config = &cfg
	return in
}

func rank(v Verdict) int {
	switch v {
	case VerdictPass:
		return 0
	case VerdictBlocked:
		return 1
	default:
		return 2
	}
}

func encoded(t *testing.T, v any) string {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

// sameFindings fails the test unless both decisions are about the same findings in the same order: a policy
// decides what happens to a finding, never which findings there are.
func sameFindings(t *testing.T, round int, a, b *Decision) bool {
	t.Helper()
	if len(a.Findings) != len(b.Findings) {
		t.Errorf("round %d: %d findings became %d", round, len(a.Findings), len(b.Findings))
		return false
	}
	for i := range a.Findings {
		if encoded(t, a.Findings[i].Finding) != encoded(t, b.Findings[i].Finding) {
			t.Errorf("round %d: finding %d is another finding", round, i)
			return false
		}
	}
	return true
}

// spread counts what the rounds exercised, so that a property cannot hold only because its case never came up.
type spread map[string]int

func (s spread) need(t *testing.T, min int, names ...string) {
	t.Helper()
	for _, n := range names {
		if s[n] < min {
			t.Errorf("the random inputs reached %q only %d times (want at least %d): the property was not really tested", n, s[n], min)
		}
	}
}

// Adding an exception never turns pass into blocked: it can take a finding out of the judgement, nothing else.
func TestPropertyAddingAnExceptionNeverBlocks(t *testing.T) {
	w := newWorld(t, 1)
	seen := spread{}
	for round := range propertyRounds {
		in := w.input()
		before := Judge(in)
		seen["before:"+string(before.Verdict)]++
		added := w.rule(fingerprints(in.Results...))
		pos := w.rng.IntN(len(in.Config.Policy.Ignore) + 1)
		after := Judge(withPolicy(in, func(p *config.Policy) { p.Ignore = slices.Insert(p.Ignore, pos, added) }))

		if rank(after.Verdict) > rank(before.Verdict) {
			t.Fatalf("round %d: adding the exception %+v turned %s into %s", round, added, before.Verdict, after.Verdict)
		}
		if encoded(t, after.Errors) != encoded(t, before.Errors) || encoded(t, after.ProviderProblems) != encoded(t, before.ProviderProblems) {
			t.Fatalf("round %d: an exception changed the errors or the provider problems", round)
		}
		if !sameFindings(t, round, before, after) {
			t.FailNow()
		}
		for i := range before.Findings {
			was, is := before.Findings[i].Outcome, after.Findings[i].Outcome
			if is != was && is != OutcomeIgnored {
				t.Fatalf("round %d: adding an exception turned %s into %s", round, was, is)
			}
			if is != was {
				seen["newly ignored"]++
				if was == OutcomeBlock {
					seen["unblocked"]++
				}
			}
		}
		if before.Verdict == VerdictBlocked && after.Verdict == VerdictPass {
			seen["blocked to pass"]++
		}
	}
	seen.need(t, 100, "before:pass", "before:blocked", "before:error", "newly ignored", "unblocked")
	seen.need(t, 5, "blocked to pass")
}

// Removing an exception never unblocks: what blocked with it blocks without it.
func TestPropertyRemovingAnExceptionNeverUnblocks(t *testing.T) {
	w := newWorld(t, 2)
	seen := spread{}
	for round := range propertyRounds {
		in := w.input()
		before := Judge(in)
		for i := range in.Config.Policy.Ignore {
			seen["rules removed"]++
			after := Judge(withPolicy(in, func(p *config.Policy) { p.Ignore = slices.Delete(p.Ignore, i, i+1) }))
			if rank(after.Verdict) < rank(before.Verdict) {
				t.Fatalf("round %d: removing policy.ignore[%d] turned %s into %s", round, i, before.Verdict, after.Verdict)
			}
			if !sameFindings(t, round, before, after) {
				t.FailNow()
			}
			for j := range before.Findings {
				was, is := before.Findings[j].Outcome, after.Findings[j].Outcome
				if was == OutcomeBlock && is != OutcomeBlock {
					t.Fatalf("round %d: removing policy.ignore[%d] unblocked a finding (%s)", round, i, is)
				}
				if was != OutcomeIgnored && is != was {
					t.Fatalf("round %d: removing policy.ignore[%d] changed a finding it did not exempt: %s to %s", round, i, was, is)
				}
				if was == OutcomeIgnored && is == OutcomeBlock {
					seen["blocks again"]++
				}
			}
			if before.Verdict == VerdictPass && after.Verdict == VerdictBlocked {
				seen["pass to blocked"]++
			}
		}
		if before.Verdict == VerdictBlocked {
			seen["before:blocked"]++
		}
	}
	seen.need(t, 100, "rules removed", "before:blocked", "blocks again")
	seen.need(t, 5, "pass to blocked")
}

// An expired exception never exempts: a policy whose exceptions are all over judges like one without any.
func TestPropertyAnExpiredExceptionNeverExempts(t *testing.T) {
	w := newWorld(t, 3)
	seen := spread{}
	for round := range propertyRounds {
		in := w.input()
		if before := Judge(in); before.Counts.Outcomes[OutcomeIgnored].Total > 0 {
			seen["had exemptions"]++
		}
		over := Judge(withPolicy(in, func(p *config.Policy) {
			for i := range p.Ignore {
				p.Ignore[i].Expires = w.expiry([]int{-400, -30, -2, -1}) // the day before the decision included
			}
		}))
		none := Judge(withPolicy(in, func(p *config.Policy) { p.Ignore = nil }))

		if n := over.Counts.Outcomes[OutcomeIgnored].Total; n != 0 {
			t.Fatalf("round %d: %d findings are exempted although every exception has expired", round, n)
		}
		if len(over.ExpiredRules) != len(in.Config.Policy.Ignore) {
			t.Fatalf("round %d: %d of %d expired exceptions are listed", round, len(over.ExpiredRules), len(in.Config.Policy.Ignore))
		}
		if over.Verdict != none.Verdict || encoded(t, over.Counts) != encoded(t, none.Counts) || !sameFindings(t, round, over, none) {
			t.Fatalf("round %d: expired exceptions judge differently (%s, %+v) from no exceptions (%s, %+v)", round, over.Verdict, over.Counts, none.Verdict, none.Counts)
		}
		for i := range over.Findings {
			a, b := over.Findings[i], none.Findings[i]
			if a.Outcome != b.Outcome || a.Severity != b.Severity || a.Exception != nil {
				t.Fatalf("round %d: finding %d is %s under expired exceptions and %s without exceptions", round, i, a.Outcome, b.Outcome)
			}
		}
		seen["verdict:"+string(over.Verdict)]++
	}
	seen.need(t, 100, "had exemptions", "verdict:pass", "verdict:blocked")
}

// A leaked credential is never unblocked by the baseline, by a raise or by an exception written for an id or
// a place. Only an exception in force that names its fingerprint takes it out, and the decision names it.
func TestPropertyASecretIsOnlyEverExemptedByItsFingerprint(t *testing.T) {
	w := newWorld(t, 4)
	seen := spread{}
	for round := range propertyRounds {
		in := w.input()
		var leaked []string
		for _, r := range in.Results {
			for _, f := range r.Findings {
				if f.Kind == core.KindSecret {
					leaked = append(leaked, f.Fingerprint)
				}
			}
		}
		// The most a baseline and rules without a fingerprint can do: everything known, and an exception in
		// force for every id of this world.
		in.Baseline = baselineOf(slices.Compact(slices.Sorted(slices.Values(fingerprints(in.Results...))))...)
		everything := w.chance(50)
		in = withPolicy(in, func(p *config.Policy) {
			if everything {
				p.Ignore = append(p.Ignore, config.IgnoreRule{ID: "*-*", Reason: "이름으로 닿는 모든 문제를 예외로 두려는 규칙", Expires: day(live)})
			}
			if len(leaked) > 0 && w.chance(50) {
				p.Ignore = append(p.Ignore, config.IgnoreRule{Fingerprint: pick(w, leaked), Reason: "폐기를 마친 예전 키", Expires: w.expiry(worldExpiryOffsets)})
			}
		})
		d := Judge(in)
		for _, f := range d.Findings {
			if f.Finding.Kind != core.KindSecret {
				if everything && f.Outcome != OutcomeIgnored {
					t.Fatalf("round %d: the exception for every id left a finding that is no credential at %s", round, f.Outcome)
				}
				continue
			}
			switch f.Outcome {
			case OutcomeBlock:
				seen["blocked"]++
				if everything {
					seen["blocked under an exception for its id"]++
				}
			case OutcomeIgnored:
				seen["exempted"]++
				if f.Exception == nil || f.Exception.Fingerprint == "" || f.Exception.Fingerprint != f.Finding.Fingerprint {
					t.Fatalf("round %d: a credential is exempted by %+v, which does not name its fingerprint", round, f.Exception)
				}
				expires, err := time.Parse("2006-01-02", f.Exception.Expires)
				if err != nil || (config.Date{Time: expires}).ExpiredAt(now) {
					t.Fatalf("round %d: a credential is exempted by an exception that is over (%s)", round, f.Exception.Expires)
				}
			default:
				t.Fatalf("round %d: a leaked credential got %s", round, f.Outcome)
			}
		}
		// Without the exceptions that name a fingerprint nothing lets a credential through — and the gate
		// does not pass.
		bare := Judge(withPolicy(in, func(p *config.Policy) {
			p.Ignore = slices.DeleteFunc(p.Ignore, func(r config.IgnoreRule) bool { return r.Fingerprint != "" })
		}))
		for _, f := range bare.Findings {
			if f.Finding.Kind == core.KindSecret && f.Outcome != OutcomeBlock {
				t.Fatalf("round %d: without an exception for its fingerprint a leaked credential got %s", round, f.Outcome)
			}
		}
		if len(leaked) > 0 {
			seen["rounds with a credential"]++
			if bare.Verdict == VerdictPass {
				t.Fatalf("round %d: the gate passed with %d leaked credentials and no exception for their fingerprints", round, len(leaked))
			}
		}
	}
	seen.need(t, 100, "rounds with a credential", "blocked", "blocked under an exception for its id", "exempted")
}

// Rules that raise never make the gate milder: with them no finding is judged with a lower severity or gets
// a milder outcome than without them, and the verdict is never better.
func TestPropertyARaiseNeverMakesTheGateMilder(t *testing.T) {
	strength := map[Outcome]int{OutcomeRecord: 0, OutcomeWarn: 1, OutcomeBlock: 2}
	w := newWorld(t, 7)
	seen := spread{}
	for round := range propertyRounds {
		in := w.input()
		in = withPolicy(in, func(p *config.Policy) {
			for range 1 + w.rng.IntN(3) {
				p.Raise = append(p.Raise, w.raise())
			}
		})
		with := Judge(in)
		without := Judge(withPolicy(in, func(p *config.Policy) { p.Raise = nil }))

		if rank(with.Verdict) < rank(without.Verdict) {
			t.Fatalf("round %d: the rules that raise turned %s into %s", round, without.Verdict, with.Verdict)
		}
		if encoded(t, with.Errors) != encoded(t, without.Errors) || encoded(t, with.ProviderProblems) != encoded(t, without.ProviderProblems) {
			t.Fatalf("round %d: the rules that raise changed the errors or the provider problems", round)
		}
		if !sameFindings(t, round, without, with) {
			t.FailNow()
		}
		for i := range with.Findings {
			a, b := without.Findings[i], with.Findings[i]
			if above(a.Severity, b.Severity) {
				t.Fatalf("round %d: a finding judged with %s is judged with %s under the rules that raise", round, a.Severity, b.Severity)
			}
			if a.Raise != nil || (b.Raise != nil) != above(b.Severity, a.Severity) {
				t.Fatalf("round %d: raise %+v on a finding judged with %s instead of %s", round, b.Raise, b.Severity, a.Severity)
			}
			// What an exception or the baseline took out stays out; everything else is judged, and not more mildly.
			_, judgedBefore := strength[a.Outcome]
			_, judgedAfter := strength[b.Outcome]
			switch {
			case !judgedBefore || !judgedAfter:
				if a.Outcome != b.Outcome {
					t.Fatalf("round %d: the rules that raise turned %s into %s", round, a.Outcome, b.Outcome)
				}
			case strength[b.Outcome] < strength[a.Outcome]:
				t.Fatalf("round %d: the rules that raise turned %s into the milder %s", round, a.Outcome, b.Outcome)
			case strength[b.Outcome] > strength[a.Outcome]:
				seen["stricter outcome"]++
			}
			if b.Raise != nil {
				seen["raised"]++
			}
		}
		if without.Verdict == VerdictPass && with.Verdict == VerdictBlocked {
			seen["pass to blocked"]++
		}
	}
	seen.need(t, 100, "raised", "stricter outcome")
	seen.need(t, 5, "pass to blocked")
}

// Making a result an error never turns blocked into pass — nor does it ever improve a verdict.
func TestPropertyAFailedRunNeverImprovesTheVerdict(t *testing.T) {
	w := newWorld(t, 5)
	seen := spread{}
	for round := range propertyRounds {
		in := w.input()
		before := Judge(in)
		for i, r := range in.Results {
			if r.Status == core.StatusError {
				continue
			}
			failed := *r
			failed.Status, failed.Skip, failed.Reason = core.StatusError, "", "실행 도중에 실패했어요"
			if w.chance(50) {
				// The way the engine records it: what was not carried out for certain is an error too.
				failed.Checks = slices.Clone(r.Checks)
				for j := range failed.Checks {
					if failed.Checks[j].Status != core.CheckFail {
						failed.Checks[j].Status = core.CheckError
					}
				}
				seen["checks failed with the run"]++
			}
			changed := in
			changed.Results = slices.Clone(in.Results)
			changed.Results[i] = &failed
			after := Judge(changed)

			seen["before:"+string(before.Verdict)]++
			if before.Verdict == VerdictBlocked && after.Verdict == VerdictPass {
				t.Fatalf("round %d: making the result of %s an error turned blocked into pass", round, r.Provider)
			}
			if rank(after.Verdict) < rank(before.Verdict) {
				t.Fatalf("round %d: making the result of %s an error turned %s into %s", round, r.Provider, before.Verdict, after.Verdict)
			}
			// What it found is still judged, and the same way.
			if !sameFindings(t, round, before, after) {
				t.FailNow()
			}
			for j := range before.Findings {
				if before.Findings[j].Outcome != after.Findings[j].Outcome {
					t.Fatalf("round %d: a failed run changed the outcome of a finding", round)
				}
			}
			if before.Verdict == VerdictPass && after.Verdict != VerdictPass {
				seen["pass lost"]++
			}
			if before.Verdict == VerdictPass && after.Verdict == VerdictPass {
				seen["pass kept (optional provider)"]++
			}
		}
	}
	seen.need(t, 100, "before:pass", "before:blocked", "before:error", "pass lost", "checks failed with the run")
	seen.need(t, 5, "pass kept (optional provider)")
}

// The decision does not depend on the order of the results or on being made twice.
func TestPropertyTheDecisionIsAFunctionOfItsInput(t *testing.T) {
	w := newWorld(t, 6)
	for round := range propertyRounds / 3 {
		in := w.input()
		want := encoded(t, Judge(in))
		if again := encoded(t, Judge(in)); again != want {
			t.Fatalf("round %d: judging twice gave two decisions", round)
		}
		shuffled := in
		shuffled.Results = slices.Clone(in.Results)
		w.rng.Shuffle(len(shuffled.Results), func(i, j int) {
			shuffled.Results[i], shuffled.Results[j] = shuffled.Results[j], shuffled.Results[i]
		})
		shuffled.Expected = slices.Clone(in.Expected)
		slices.Reverse(shuffled.Expected)
		if got := encoded(t, Judge(shuffled)); got != want {
			t.Fatalf("round %d: another order of the results gave another decision:\n%s\n%s", round, got, want)
		}
	}
}
