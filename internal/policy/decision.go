// Package policy is the gate decision: given what the providers reported and the policy of the configuration,
// may the deploy go ahead?
//
// Judge is a pure function of its input — no file is read, no clock is asked — so the same results and the
// same policy always give the same decision. The files around it are read by LoadResults and ReadBaseline,
// which refuse rather than guess: a file that cannot be read is an error of the gate, never a file left out.
//
// One finding is judged in this order:
//
//  1. the policy may raise the severity the provider reported (policy.raise) — never lower it;
//  2. an exception (policy.ignore) that has not expired takes the finding out of the judgement — a leaked
//     credential only when the exception names its fingerprint;
//  3. the baseline does the same for what was known when the gate was adopted — never for a leaked credential;
//  4. otherwise a leaked credential blocks whatever its severity, and for the rest the severity decides.
//
// Only the second and the third step make the gate milder, and each says for which findings: the one with a
// reason and a last day, the other with a list made once. Nothing else in the policy takes a finding out.
//
// Next to the findings stands what the providers did: a check that was supposed to happen and did not is a
// reason to block by itself, and a gate in which no check happened at all is an error, not a pass.
//
// Where the rules say nothing, the strict reading applies: what cannot be judged does not pass.
package policy

import (
	"time"

	"github.com/seraphicness/secgate/internal/core"
)

// DecisionSchema names the format of a serialised decision. Fields are only ever added; a change of meaning
// bumps the version.
const DecisionSchema = "secgate.decision/v1"

// Verdict is the answer of the gate.
type Verdict string

const (
	VerdictPass    Verdict = "pass"    // nothing blocks: the deploy may go ahead
	VerdictBlocked Verdict = "blocked" // a finding or a provider problem stops the deploy
	VerdictError   Verdict = "error"   // the gate could not judge; this is never a pass
)

// The exit status of the process for each verdict.
const (
	ExitPass    = 0
	ExitBlocked = 1
	ExitError   = 2
)

// Outcome is what the gate does with one finding, or with one problem of a provider.
type Outcome string

const (
	OutcomeBlock     Outcome = "block"     // stops the deploy
	OutcomeWarn      Outcome = "warn"      // reported as a warning
	OutcomeRecord    Outcome = "record"    // kept in the report, nothing more
	OutcomeIgnored   Outcome = "ignored"   // exempted by a policy.ignore rule that has not expired
	OutcomeBaselined Outcome = "baselined" // known when the gate was adopted: reported, not blocking
)

// Outcomes lists every outcome a finding can have, in the order reports show them.
var Outcomes = []Outcome{OutcomeBlock, OutcomeWarn, OutcomeRecord, OutcomeIgnored, OutcomeBaselined}

// Decision is the judgement of one gate run. It is what the report is written from, and it can be stored as
// JSON: the field names are part of the format.
type Decision struct {
	Schema  string  `json:"schema"`
	Verdict Verdict `json:"verdict"`
	// JudgedAt is the moment the decision was made for: exceptions expired against it.
	JudgedAt time.Time `json:"judgedAt"`
	// Errors say why the gate could not judge. One entry is enough to make the verdict "error".
	Errors []string `json:"errors"`
	Counts Counts   `json:"counts"`
	// ProviderProblems are the checks that did not happen as they were supposed to.
	ProviderProblems []ProviderProblem `json:"providerProblems"`
	// Findings holds every finding of every result with what the gate does with it, in core.SortFindings order.
	// Findings the gate could not read (an error of the decision) come after the others, as blocking.
	Findings []FindingDecision `json:"findings"`
	// ExpiredRules are the exceptions whose day is over: they exempt nothing any more.
	// UnusedRules are the exceptions no finding of this run matches. Both are warnings, never a block.
	ExpiredRules []Exception `json:"expiredRules"`
	UnusedRules  []Exception `json:"unusedRules"`
}

// ExitCode maps the verdict to the exit status of the process: 0 pass, 1 blocked, 2 error.
// Whatever is not an explicit pass or block — no decision at all, a verdict nobody knows — is 2.
func (d *Decision) ExitCode() int {
	if d == nil {
		return ExitError
	}
	switch d.Verdict {
	case VerdictPass:
		return ExitPass
	case VerdictBlocked:
		return ExitBlocked
	default:
		return ExitError
	}
}

// FindingDecision is one finding and what the gate does with it.
type FindingDecision struct {
	// Finding is the finding as the provider reported it. Its own severity is left as it was.
	Finding core.Finding `json:"finding"`
	Outcome Outcome      `json:"outcome"`
	// Severity is the severity the finding was judged with: the provider's, or a higher one the policy asks for.
	Severity core.Severity `json:"severity"`
	// OriginalSeverity is the severity the provider reported. It is set only when the policy raised it.
	OriginalSeverity core.Severity `json:"originalSeverity,omitempty"`
	// Reason says, for the reader of the report, why the outcome is what it is.
	Reason string `json:"reason"`
	// Raise is the policy.raise entry that raised the severity. Set exactly when OriginalSeverity is.
	Raise *SeverityRaise `json:"raise,omitempty"`
	// Exception is the policy.ignore entry that exempts the finding. Set exactly when the outcome is "ignored".
	Exception *Exception `json:"exception,omitempty"`
}

// Exception is an entry of policy.ignore as a decision names it.
type Exception struct {
	// Rule is where the entry stands in the configuration, counted from 0 as its validation does: "policy.ignore[2]".
	Rule        string `json:"rule"`
	ID          string `json:"id,omitempty"`
	Fingerprint string `json:"fingerprint,omitempty"`
	Provider    string `json:"provider,omitempty"`
	Check       string `json:"check,omitempty"`
	Path        string `json:"path,omitempty"`
	Component   string `json:"component,omitempty"`
	Reason      string `json:"reason"`
	Owner       string `json:"owner,omitempty"`
	// Expires is the last day the exception applies, as "2027-01-31".
	Expires string `json:"expires"`
}

// SeverityRaise is an entry of policy.raise as a decision names it.
type SeverityRaise struct {
	// Rule is where the entry stands in the configuration: "policy.raise[0]".
	Rule     string        `json:"rule"`
	Provider string        `json:"provider,omitempty"`
	ID       string        `json:"id,omitempty"`
	Path     string        `json:"path,omitempty"`
	Severity core.Severity `json:"severity"`
	Reason   string        `json:"reason"`
}

// ProblemKind says what is wrong with a provider's part of the run.
type ProblemKind string

const (
	ProblemError      ProblemKind = "error"       // the run ended in an error: the check could not be carried out
	ProblemCheckError ProblemKind = "check_error" // the run ended, one of its checks did not
	ProblemMissing    ProblemKind = "missing"     // no result, though the provider is required or was expected
	ProblemSkipped    ProblemKind = "skipped"     // a required provider did not run
	ProblemNoCheck    ProblemKind = "no_check"    // a required provider ran without carrying out a single check
)

// ProviderProblem is a check that did not happen as it was supposed to.
type ProviderProblem struct {
	Provider string `json:"provider"`
	// Stage and Target say which run it is about. Both are empty when there is no result to take them from.
	Stage  core.Stage  `json:"stage,omitempty"`
	Target string      `json:"target,omitempty"`
	Kind   ProblemKind `json:"kind"`
	// Outcome is "block", or "warn" for a provider the policy lists as optional.
	Outcome Outcome `json:"outcome"`
	Reason  string  `json:"reason"`
	// Required is true for a provider of policy.required.
	Required bool `json:"required,omitempty"`
	// Skip is why a skipped run did not happen.
	Skip core.SkipReason `json:"skip,omitempty"`
	// Checks are the ids of the checks that ended in an error.
	Checks []string `json:"checks,omitempty"`
	// Detail is what the result itself says about it (the engine masked it when it wrote the result).
	Detail string `json:"detail,omitempty"`
}

// Counts tallies the findings of a decision.
type Counts struct {
	Total int `json:"total"`
	// Outcomes has an entry for every outcome, also for those nothing ended with.
	Outcomes map[Outcome]OutcomeCount `json:"outcomes"`
}

// OutcomeCount is how many findings ended with one outcome, and how they spread over the severities they were
// judged with.
type OutcomeCount struct {
	Total      int                   `json:"total"`
	Severities map[core.Severity]int `json:"severities"`
}

func newDecision(now time.Time) *Decision {
	return &Decision{
		Schema:           DecisionSchema,
		JudgedAt:         now.UTC(),
		Errors:           []string{},
		ProviderProblems: []ProviderProblem{},
		Findings:         []FindingDecision{},
		ExpiredRules:     []Exception{},
		UnusedRules:      []Exception{},
	}
}

// settle counts the findings and derives the verdict. Pass is what is left when nothing else is true: every
// finding has an outcome that lets a deploy through, every provider problem is only a warning, and nothing
// kept the gate from judging.
func (d *Decision) settle() *Decision {
	d.Counts = count(d.Findings)
	blocked := false
	for i := range d.Findings {
		switch d.Findings[i].Outcome {
		case OutcomeWarn, OutcomeRecord, OutcomeIgnored, OutcomeBaselined:
		default:
			blocked = true
		}
	}
	for i := range d.ProviderProblems {
		if d.ProviderProblems[i].Outcome != OutcomeWarn {
			blocked = true
		}
	}
	switch {
	case len(d.Errors) > 0:
		d.Verdict = VerdictError
	case blocked:
		d.Verdict = VerdictBlocked
	default:
		d.Verdict = VerdictPass
	}
	return d
}

func count(findings []FindingDecision) Counts {
	c := Counts{Outcomes: make(map[Outcome]OutcomeCount, len(Outcomes))}
	for _, o := range Outcomes {
		c.Outcomes[o] = OutcomeCount{Severities: zeroSeverities()}
	}
	for i := range findings {
		f := &findings[i]
		oc := c.Outcomes[f.Outcome]
		if oc.Severities == nil {
			oc.Severities = zeroSeverities()
		}
		oc.Total++
		oc.Severities[f.Severity]++
		c.Outcomes[f.Outcome] = oc
		c.Total++
	}
	return c
}

func zeroSeverities() map[core.Severity]int {
	m := make(map[core.Severity]int, len(core.Severities))
	for _, s := range core.Severities {
		m[s] = 0
	}
	return m
}
