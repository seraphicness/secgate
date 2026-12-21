package coverage

import (
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/seraphicness/secgate/internal/core"
	"github.com/seraphicness/secgate/internal/engine"
	"github.com/seraphicness/secgate/internal/redact"
)

// MatrixSchema names the format of the coverage matrix. Fields are only ever added; a change of meaning bumps
// the version.
const MatrixSchema = "secgate.coverage/v1"

// Status is what the judgement says about one control. Every control of a selected standard has exactly one.
type Status string

const (
	// StatusFailed: a check that is evidence for the control — fully or partially, proven or experimental —
	// reported a problem. Nothing a person states overrides it.
	StatusFailed Status = "failed"
	// StatusPassed: at least one proven check that is full evidence for the control ran and found nothing, and
	// no check mapped to the control failed, ended in an error or is missing from the results.
	StatusPassed Status = "passed"
	// StatusAttested: not passed automatically, and a person's "verified" statement is in force.
	StatusAttested Status = "attested"
	// StatusNotApplicable: not passed automatically, and a person's "not_applicable" statement is in force.
	StatusNotApplicable Status = "not_applicable"
	// StatusExpired: not passed automatically, and the day up to which the person's statement counted is over.
	StatusExpired Status = "expired"
	// StatusUnmapped: none of the above. The control has no evidence.
	StatusUnmapped Status = "unmapped"
)

// The reasons a control is unmapped, most specific first.
const (
	// WhyCheckError: a check mapped to the control ended in an error.
	WhyCheckError = "check_error"
	// WhyCheckMissing: a check mapped to the control left no outcome in the results at all.
	WhyCheckMissing = "check_missing"
	// WhyPartialOnly: only checks that are partial evidence passed. A person has to attest the rest.
	WhyPartialOnly = "partial_only"
	// WhyNoEvidence: checks are mapped, but none produced evidence in this run (skipped, not applicable,
	// switched off, or not proven yet).
	WhyNoEvidence = "no_evidence"
	// WhyNoCheck: no check is mapped to the control.
	WhyNoCheck = "no_check"
)

// Outcome is what the results say about one check of one provider, over all its runs.
type Outcome string

const (
	OutcomeFail          Outcome = "fail"
	OutcomeError         Outcome = "error"
	OutcomePass          Outcome = "pass"
	OutcomeSkipped       Outcome = "skipped"
	OutcomeNotApplicable Outcome = "not_applicable"
	// OutcomeMissing: the provider is described, and no result holds a run of this check.
	OutcomeMissing Outcome = "missing"
)

// rank orders outcomes for a check that ran more than once (one run per image): the worst one stands.
func (o Outcome) rank() int {
	switch o {
	case OutcomeFail:
		return 5
	case OutcomeError:
		return 4
	case OutcomePass:
		return 3
	case OutcomeSkipped:
		return 2
	case OutcomeNotApplicable:
		return 1
	}
	return 0
}

// Matrix is the judgement: for every selected standard, the status of every control and what is behind it.
type Matrix struct {
	Schema string `json:"schema"`
	// At is the moment the judgement was made for; attestations expire against it.
	At        time.Time        `json:"at"`
	Summary   Counts           `json:"summary"`
	Standards []StandardMatrix `json:"standards"`
	// Notes are things the reader of the report should know: attestations that were not used, results that
	// could not be evidence.
	Notes []string `json:"notes,omitempty"`
}

// Counts says how many controls have each status.
type Counts struct {
	Total         int `json:"total"`
	Passed        int `json:"passed"`
	Failed        int `json:"failed"`
	Attested      int `json:"attested"`
	NotApplicable int `json:"notApplicable"`
	Expired       int `json:"expired"`
	Unmapped      int `json:"unmapped"`
}

func (c *Counts) add(s Status) {
	c.Total++
	switch s {
	case StatusPassed:
		c.Passed++
	case StatusFailed:
		c.Failed++
	case StatusAttested:
		c.Attested++
	case StatusNotApplicable:
		c.NotApplicable++
	case StatusExpired:
		c.Expired++
	default:
		c.Unmapped++
	}
}

// StandardMatrix is the part of the matrix about one standard.
type StandardMatrix struct {
	ID       string `json:"id"`
	Title    string `json:"title"`
	Version  string `json:"version"`
	Selector string `json:"selector"`
	// License and Attribution travel with the matrix because it repeats the text of the standard.
	License     string          `json:"license"`
	Attribution string          `json:"attribution"`
	Counts      Counts          `json:"counts"`
	Controls    []ControlStatus `json:"controls"`
}

// ControlStatus is the judgement of one control.
type ControlStatus struct {
	// Ref is "<standard>:<id>".
	Ref    string `json:"ref"`
	ID     string `json:"id"`
	Group  string `json:"group,omitempty"`
	Level  string `json:"level,omitempty"`
	Title  string `json:"title,omitempty"`
	Text   string `json:"text,omitempty"`
	Status Status `json:"status"`
	// Why says why an unmapped control is unmapped (one of the Why… codes).
	Why string `json:"why,omitempty"`
	// Checks are the checks mapped to the control and what became of each, sorted by provider and check.
	Checks      []Evidence         `json:"checks,omitempty"`
	Attestation *AttestationRecord `json:"attestation,omitempty"`
}

// Evidence is one check mapped to a control, and its outcome in this run.
type Evidence struct {
	Provider string `json:"provider"`
	Check    string `json:"check"`
	// Partial: the check proves only part of the control.
	Partial bool `json:"partial,omitempty"`
	// Experimental: the check is not proven; a pass of it is not evidence.
	Experimental bool    `json:"experimental,omitempty"`
	Outcome      Outcome `json:"outcome"`
}

// AttestationRecord is the person's statement about a control, as the matrix shows it.
type AttestationRecord struct {
	Status   AttestationStatus `json:"status"`
	Evidence string            `json:"evidence,omitempty"`
	Reason   string            `json:"reason,omitempty"`
	By       string            `json:"by"`
	Date     string            `json:"date"`
	Expires  string            `json:"expires"`
	Expired  bool              `json:"expired,omitempty"`
	// Used is true when the statement decided the status. A statement about a control that passed or failed
	// automatically is shown, and changes nothing.
	Used bool `json:"used"`
}

// JSON is the matrix as the report stores it.
func (m *Matrix) JSON() ([]byte, error) {
	data, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(data, '\n'), nil
}

// Input is everything the judgement depends on. Evaluate reads nothing else and changes none of it.
type Input struct {
	// Catalogue holds the standards. Nil means the catalogue built into secgate.
	Catalogue *Catalogue
	// Standards are the selectors of the configuration (coverage.standards).
	Standards []string
	// Providers describes every provider whose results the gate expects. A check of a provider listed here
	// that has no outcome in Results is missing, and a control cannot pass with a missing check.
	Providers []engine.ProviderInfo
	// Results are the results of the run.
	Results []*core.Result
	// Attestations is the validated attestations file; nil when the configuration names none.
	Attestations *Attestations
	// Now is the moment of the judgement.
	Now time.Time
	// Mask is applied to text taken from the attestations file before it enters the matrix. Nil masks
	// everything that is shaped like a credential.
	Mask func(string) string
}

// Evaluate judges every control of the selected standards. It is a pure function of its input: the same input
// gives the same matrix, byte for byte, in whatever order providers and results are handed over.
//
// An error means the gate's own setup is wrong, and no matrix is returned: a selector that names no standard,
// a check mapped to a control the catalogue does not hold, a provider described twice.
func Evaluate(in Input) (*Matrix, error) {
	cat := in.Catalogue
	if cat == nil {
		var err error
		if cat, err = Embedded(); err != nil {
			return nil, err
		}
	}
	if in.Now.IsZero() {
		return nil, errors.New("판정 시각이 없어요. 확인 기록이 만료됐는지 알 수 없어서 판정하지 않아요")
	}
	mask := in.Mask
	if mask == nil {
		mask = redact.New().String
	}
	selections, err := Select(cat, in.Standards)
	if err != nil {
		return nil, err
	}
	mapping, described, err := mapControls(cat, in.Providers)
	if err != nil {
		return nil, err
	}
	outcomes, strangers, err := outcomesOf(in.Results, described)
	if err != nil {
		return nil, err
	}

	m := &Matrix{Schema: MatrixSchema, At: in.Now.UTC().Truncate(time.Second), Standards: []StandardMatrix{}}
	selected := map[Ref]bool{}
	var superfluous, overruled []string
	for _, sel := range selections {
		sm := StandardMatrix{
			ID: sel.Standard.ID, Title: sel.Standard.Title, Version: sel.Standard.Version, Selector: sel.Selector,
			License: sel.Standard.License.SPDX, Attribution: sel.Standard.License.Attribution,
			Controls: make([]ControlStatus, 0, len(sel.Controls)),
		}
		for _, c := range sel.Controls {
			ref := Ref{Standard: sel.Standard.ID, Control: c.ID}
			selected[ref] = true
			cell := ControlStatus{Ref: ref.String(), ID: c.ID, Group: c.Group, Level: c.Level, Title: c.Title, Text: c.Text}
			cell.Status, cell.Why, cell.Checks = judge(mapping[ref], outcomes)
			if a, ok := in.Attestations.For(ref); ok {
				rec := &AttestationRecord{
					Status: a.Status, Evidence: maskText(mask, a.Evidence), Reason: maskText(mask, a.Reason), By: maskText(mask, a.By),
					Date: a.Date.String(), Expires: a.Expires.String(), Expired: a.ExpiredAt(in.Now),
				}
				cell.Attestation = rec
				switch cell.Status {
				case StatusPassed:
					superfluous = append(superfluous, cell.Ref)
				case StatusFailed:
					overruled = append(overruled, cell.Ref)
				default:
					// The statement of a person fills in only where the checks leave the control open.
					rec.Used, cell.Why = true, ""
					switch {
					case rec.Expired:
						cell.Status = StatusExpired
					case a.Status == AttestNotApplicable:
						cell.Status = StatusNotApplicable
					default:
						cell.Status = StatusAttested
					}
				}
			}
			sm.Counts.add(cell.Status)
			m.Summary.add(cell.Status)
			sm.Controls = append(sm.Controls, cell)
		}
		m.Standards = append(m.Standards, sm)
	}

	var unselected []string
	if in.Attestations != nil {
		for i := range in.Attestations.Entries {
			if ref := in.Attestations.Entries[i].Control; !selected[ref] {
				unselected = append(unselected, ref.String())
			}
		}
	}
	sort.Strings(unselected)
	note := func(list []string, format string) {
		if len(list) > 0 {
			m.Notes = append(m.Notes, fmt.Sprintf(format, len(list), listBounded(list, maxNoted)))
		}
	}
	note(overruled, "확인 기록이 있지만 연결된 검사가 문제를 찾아서 실패로 판정한 항목이 %d개 있어요: %s")
	note(superfluous, "검사만으로 통과해서 확인 기록이 쓰이지 않은 항목이 %d개 있어요: %s")
	note(unselected, "확인 기록이 있지만 설정(coverage.standards)이 고르지 않아서 판정하지 않은 항목이 %d개 있어요: %s")
	note(strangers, "어떤 검사를 하는지 설명이 없는 제공자 %d곳의 결과는 증거로 쓰지 않았어요: %s")
	return m, nil
}

// maxNoted bounds how many names one note spells out; the count in the note is always exact.
const maxNoted = 10

func listBounded(list []string, max int) string {
	if len(list) <= max {
		return strings.Join(list, ", ")
	}
	return fmt.Sprintf("%s … 외 %d개", strings.Join(list[:max], ", "), len(list)-max)
}

// source is one check of one provider.
type source struct{ provider, check string }

// mapped is a check that declares itself evidence for a control.
type mapped struct {
	source
	partial      bool
	experimental bool
}

// mapControls reads what every check declares (engine.CheckSpec.Controls) and returns, per control, the checks
// mapped to it, sorted, and the set of described providers.
//
// A declaration that names nothing in the catalogue is an error, loudly, for every standard of the catalogue
// and not only the selected ones: a mapping to a control that does not exist proves nothing, and a check whose
// author believes it covers a requirement must not turn out to cover none.
func mapControls(cat *Catalogue, providers []engine.ProviderInfo) (map[Ref][]mapped, map[string]bool, error) {
	out := map[Ref][]mapped{}
	described := map[string]bool{}
	var problems []string
	for _, info := range providers {
		if described[info.ID] {
			problems = append(problems, fmt.Sprintf("제공자 %s 가 두 번 설명돼 있어요", info.ID))
			continue
		}
		described[info.ID] = true
		for _, spec := range info.Checks {
			at := fmt.Sprintf("%s 의 검사 %s", info.ID, spec.ID)
			seen := map[Ref]bool{}
			for _, entry := range spec.Controls {
				ref, partial, err := ParseControl(entry)
				if err != nil {
					problems = append(problems, fmt.Sprintf("%s: %v", at, err))
					continue
				}
				if _, _, ok := cat.Lookup(ref); !ok {
					problems = append(problems, fmt.Sprintf("%s: %q 는 기준 목록에 없는 항목이에요", at, entry))
					continue
				}
				if seen[ref] {
					problems = append(problems, fmt.Sprintf("%s: 항목 %s 가 두 번 적혀 있어요", at, ref))
					continue
				}
				seen[ref] = true
				out[ref] = append(out[ref], mapped{
					source: source{info.ID, spec.ID}, partial: partial,
					experimental: spec.Experimental || info.Experimental,
				})
			}
		}
	}
	if len(problems) > 0 {
		sort.Strings(problems)
		return nil, nil, fmt.Errorf("검사와 기준 항목의 연결(Controls)에 문제가 %d개 있어요: %s", len(problems), joinBounded(problems, maxListedProblems))
	}
	for _, list := range out {
		sort.Slice(list, func(i, j int) bool {
			if list[i].provider != list[j].provider {
				return list[i].provider < list[j].provider
			}
			return list[i].check < list[j].check
		})
	}
	return out, described, nil
}

// outcomesOf reads what the results say about every check of every described provider. It also names the
// providers that left results without being described: their checks are mapped to nothing.
func outcomesOf(results []*core.Result, described map[string]bool) (map[source]Outcome, []string, error) {
	out := map[source]Outcome{}
	unknown := map[string]bool{}
	for i, r := range results {
		if r == nil {
			return nil, nil, fmt.Errorf("결과 %d번이 비어 있어요", i)
		}
		if !described[r.Provider] {
			unknown[fmt.Sprintf("%.64q", r.Provider)] = true
			continue
		}
		found := map[string]int{}
		for j := range r.Findings {
			found[r.Findings[j].Check]++
		}
		record := func(check string, o Outcome) {
			key := source{r.Provider, check}
			if o.rank() > out[key].rank() {
				out[key] = o
			}
		}
		for _, run := range r.Checks {
			record(run.ID, runOutcome(r, run, found[run.ID]))
			delete(found, run.ID)
		}
		// Findings of a check the result does not list as run are still findings.
		for check := range found {
			record(check, OutcomeFail)
		}
	}
	strangers := make([]string, 0, len(unknown))
	for name := range unknown {
		strangers = append(strangers, name)
	}
	sort.Strings(strangers)
	return out, strangers, nil
}

// runOutcome is what one recorded run of a check is worth.
func runOutcome(r *core.Result, run core.CheckRun, findings int) Outcome {
	switch {
	case findings > 0 || run.Findings > 0 || run.Status == core.CheckFail:
		// Findings win over whatever the status says, as they do when a result is finalised.
		return OutcomeFail
	case run.Status == core.CheckPass && r.Status == core.StatusOK:
		return OutcomePass
	case run.Status == core.CheckSkipped:
		return OutcomeSkipped
	case run.Status == core.CheckNotApplicable:
		return OutcomeNotApplicable
	}
	// An error, a "pass" inside a run that did not end well, or a status nobody knows: not evidence.
	return OutcomeError
}

// judge decides what the checks alone say about a control.
func judge(sources []mapped, outcomes map[source]Outcome) (Status, string, []Evidence) {
	var failed, errored, missing, fullPass, partialPass bool
	var evidence []Evidence
	for _, s := range sources {
		o, ok := outcomes[s.source]
		if !ok {
			o = OutcomeMissing
		}
		evidence = append(evidence, Evidence{Provider: s.provider, Check: s.check, Partial: s.partial, Experimental: s.experimental, Outcome: o})
		switch o {
		case OutcomeFail:
			failed = true
		case OutcomeError:
			errored = true
		case OutcomeMissing:
			missing = true
		case OutcomePass:
			switch {
			case s.experimental:
				// An unproven check that found nothing has shown nothing.
			case s.partial:
				partialPass = true
			default:
				fullPass = true
			}
		}
	}
	switch {
	case failed:
		return StatusFailed, "", evidence
	case fullPass && !errored && !missing:
		return StatusPassed, "", evidence
	case errored:
		return StatusUnmapped, WhyCheckError, evidence
	case missing:
		return StatusUnmapped, WhyCheckMissing, evidence
	case partialPass:
		return StatusUnmapped, WhyPartialOnly, evidence
	case len(sources) > 0:
		return StatusUnmapped, WhyNoEvidence, evidence
	}
	return StatusUnmapped, WhyNoCheck, evidence
}

// maskText applies the mask to a text taken from the attestations file. A member the file does not have stays
// empty, whatever the mask makes of an empty text.
func maskText(mask func(string) string, text string) string {
	if text == "" {
		return ""
	}
	return mask(text)
}
