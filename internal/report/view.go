package report

import (
	"slices"
	"sort"

	"github.com/seraphicness/secgate/internal/core"
	"github.com/seraphicness/secgate/internal/policy"
)

// view is the input sorted into the groups the reports show. It reads the decision and changes nothing.
type view struct {
	// verdict is the verdict of the decision, or "error" when there is no decision or its verdict is not one
	// this package knows: what is not an explicit pass or block is an error (policy.Decision.ExitCode).
	verdict        policy.Verdict
	noDecision     bool
	unknownVerdict string

	errors   []string
	problems []policy.ProviderProblem // those that block first, otherwise in the order of the decision

	// Findings, each list in the order of sortDecisions. A finding of kind "gap" is in gaps and in no other
	// list but ignored and baselined, which hold every finding with that outcome.
	blocking  []*policy.FindingDecision
	warnings  []*policy.FindingDecision
	gaps      []*policy.FindingDecision
	ignored   []*policy.FindingDecision
	baselined []*policy.FindingDecision
	records   int
	// gapsBlocking is how many of gaps stop the deploy. unknownOutcomes is how many findings carry an outcome
	// this package does not know; they are treated as blocking, as the policy treats them.
	gapsBlocking     int
	problemsBlocking int // problems of providers that stop the deploy
	unknownOutcomes  int

	// expired are the exceptions whose day is over, unused the ones that are still valid and match nothing
	// in this run; idle holds every rule that matched nothing, the expired ones included.
	expired, unused []policy.Exception
	idle            map[policy.Exception]bool
	counts          tally

	results    []*core.Result // without the nil entries, in the order of the policy: provider, stage, target
	nilResults int
}

// tally counts findings by what the gate does with them and by the severity they were judged with: a row for
// each outcome in the order of policy.Outcomes, a column for each severity in the order of core.Severities
// and a last column for severities that are none of them. TestTallyMatchesCore holds the two numbers to the
// lists they stand for.
type tally [outcomeRows][severityColumns]int

const (
	outcomeRows     = 5
	severityColumns = 6
)

// outcomeClass is the outcome a finding is treated as: its own when it lets a deploy through, "block" for
// everything else — as policy.Decision.settle derives the verdict.
func outcomeClass(o policy.Outcome) policy.Outcome {
	switch o {
	case policy.OutcomeWarn, policy.OutcomeRecord, policy.OutcomeIgnored, policy.OutcomeBaselined:
		return o
	}
	return policy.OutcomeBlock
}

// outcomeRank orders outcomes as reports show them: what blocks first.
func outcomeRank(o policy.Outcome) int {
	return slices.Index(policy.Outcomes, outcomeClass(o))
}

// severityRank is 0 for critical up to 4 for info, and -1 for a severity that is none of the five: what
// cannot be read is put first, not last.
func severityRank(s core.Severity) int {
	if !s.Valid() {
		return -1
	}
	return s.Rank()
}

// sortDecisions puts findings in the order reports use: the order of core.SortFindings — most severe first,
// then provider, id and place — with the severity the gate judged with, and with fingerprint, title and
// finally the whole content to settle what that order leaves open. The order decides what is left out when
// a report is too long, so it must not depend on the order of the input: two findings change places only
// when nothing tells them apart.
func sortDecisions(list []*policy.FindingDecision) {
	type keyed struct {
		fd    *policy.FindingDecision
		where string
		whole *contentKey // the key of the whole decision; made only for findings that agree in everything else
	}
	keys := make([]keyed, len(list))
	for i, fd := range list {
		keys[i] = keyed{fd: fd, where: fd.Finding.Location.String()}
	}
	content := func(k *keyed) contentKey {
		if k.whole == nil {
			key := contentHash(k.fd)
			k.whole = &key
		}
		return *k.whole
	}
	sort.SliceStable(keys, func(i, j int) bool {
		a, b := keys[i].fd, keys[j].fd
		if x, y := severityRank(a.Severity), severityRank(b.Severity); x != y {
			return x < y
		}
		if a.Finding.Provider != b.Finding.Provider {
			return a.Finding.Provider < b.Finding.Provider
		}
		if a.Finding.ID != b.Finding.ID {
			return a.Finding.ID < b.Finding.ID
		}
		if keys[i].where != keys[j].where {
			return keys[i].where < keys[j].where
		}
		if a.Finding.Fingerprint != b.Finding.Fingerprint {
			return a.Finding.Fingerprint < b.Finding.Fingerprint
		}
		if a.Finding.Title != b.Finding.Title {
			return a.Finding.Title < b.Finding.Title
		}
		return content(&keys[i]).before(content(&keys[j]))
	})
	for i := range keys {
		list[i] = keys[i].fd
	}
}

// sortByOutcome orders by what the gate does (what blocks first), then as sortDecisions does.
func sortByOutcome(list []*policy.FindingDecision) {
	sortDecisions(list)
	sort.SliceStable(list, func(i, j int) bool { return outcomeRank(list[i].Outcome) < outcomeRank(list[j].Outcome) })
}

func newView(in *Input) *view {
	v := &view{verdict: policy.VerdictError}
	for _, r := range in.Results {
		if r == nil {
			v.nilResults++
			continue
		}
		v.results = append(v.results, r)
	}
	// Provider, stage, target; results that agree in all three (which the gate reports as an error) are put
	// in the order of their content, so that the order of the input decides nothing.
	whole := map[*core.Result]contentKey{}
	content := func(r *core.Result) contentKey {
		if _, made := whole[r]; !made {
			whole[r] = contentHash(r)
		}
		return whole[r]
	}
	sort.SliceStable(v.results, func(i, j int) bool {
		a, b := v.results[i], v.results[j]
		if a.Provider != b.Provider {
			return a.Provider < b.Provider
		}
		if a.Stage != b.Stage {
			return slices.Index(core.Stages, a.Stage) < slices.Index(core.Stages, b.Stage)
		}
		if a.Target != b.Target {
			return a.Target < b.Target
		}
		return a != b && content(a).before(content(b))
	})

	d := in.Decision
	if d == nil {
		v.noDecision = true
		return v
	}
	switch d.Verdict {
	case policy.VerdictPass, policy.VerdictBlocked, policy.VerdictError:
		v.verdict = d.Verdict
	default:
		v.unknownVerdict = string(d.Verdict)
	}
	v.errors = d.Errors
	for _, p := range d.ProviderProblems {
		if p.Outcome != policy.OutcomeWarn {
			v.problems = append(v.problems, p)
		}
	}
	for _, p := range d.ProviderProblems {
		if p.Outcome == policy.OutcomeWarn {
			v.problems = append(v.problems, p)
		}
	}
	for _, p := range v.problems {
		if p.Outcome != policy.OutcomeWarn {
			v.problemsBlocking++
		}
	}
	// The gate lists a rule that has expired and matches nothing under both headings. A report shows it
	// once, as expired — that is what its owner has to act on — and says there that it matched nothing.
	v.expired = d.ExpiredRules
	expired := make(map[policy.Exception]bool, len(d.ExpiredRules))
	for _, rule := range d.ExpiredRules {
		expired[rule] = true
	}
	v.idle = make(map[policy.Exception]bool, len(d.UnusedRules))
	for _, rule := range d.UnusedRules {
		v.idle[rule] = true
		if !expired[rule] {
			v.unused = append(v.unused, rule)
		}
	}

	for i := range d.Findings {
		fd := &d.Findings[i]
		class := outcomeClass(fd.Outcome)
		if class != fd.Outcome {
			v.unknownOutcomes++
		}
		column := severityColumns - 1
		if rank := fd.Severity.Rank(); fd.Severity.Valid() && rank < column {
			column = rank
		}
		v.counts[min(outcomeRank(fd.Outcome), outcomeRows-1)][column]++

		switch class {
		case policy.OutcomeIgnored:
			v.ignored = append(v.ignored, fd)
		case policy.OutcomeBaselined:
			v.baselined = append(v.baselined, fd)
		}
		if fd.Finding.Kind == core.KindGap {
			v.gaps = append(v.gaps, fd)
			if class == policy.OutcomeBlock {
				v.gapsBlocking++
			}
			continue
		}
		switch class {
		case policy.OutcomeBlock:
			v.blocking = append(v.blocking, fd)
		case policy.OutcomeWarn:
			v.warnings = append(v.warnings, fd)
		case policy.OutcomeRecord:
			v.records++
		}
	}
	sortDecisions(v.blocking)
	sortDecisions(v.warnings)
	sortByOutcome(v.gaps)
	sortDecisions(v.ignored)
	sortDecisions(v.baselined)
	return v
}

// viewOf returns the view of the input, making it when the renderer has not.
func (in *Input) viewOf() *view {
	if in.view == nil {
		in.view = newView(in)
	}
	return in.view
}

// blockers is how many things stop the deploy: findings, gaps and problems of providers.
func (v *view) blockers() int {
	return len(v.blocking) + v.gapsBlocking + v.problemsBlocking
}

// derived is the verdict the lists amount to. The verdict of a report is the decision's; this is only what
// it is compared with, so that a decision whose verdict and lists disagree is not passed on without a word.
func (v *view) derived() policy.Verdict {
	switch {
	case v.noDecision || len(v.errors) > 0:
		return policy.VerdictError
	case v.blockers() > 0:
		return policy.VerdictBlocked
	}
	return policy.VerdictPass
}

// outcomeTotal is how many findings the gate treats in one way.
func (v *view) outcomeTotal(o policy.Outcome) int {
	n := 0
	for _, c := range v.counts[min(outcomeRank(o), outcomeRows-1)] {
		n += c
	}
	return n
}

// countsDiffer reports whether the counts written in the decision disagree with its list of findings.
func (v *view) countsDiffer(d *policy.Decision) bool {
	if d == nil || d.Counts.Outcomes == nil {
		return false
	}
	total := 0
	for _, o := range policy.Outcomes {
		n := v.outcomeTotal(o)
		total += n
		if o == policy.OutcomeBlock {
			// Findings with an outcome nobody knows are counted here as blocking and there under their own name.
			n -= v.unknownOutcomes
		}
		if d.Counts.Outcomes[o].Total != n {
			return true
		}
	}
	return d.Counts.Total != total
}
