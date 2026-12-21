package coverage

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/seraphicness/secgate/internal/config"
	"github.com/seraphicness/secgate/internal/core"
	"github.com/seraphicness/secgate/internal/engine"
	"github.com/seraphicness/secgate/internal/redact"
)

// ProviderID is the name the coverage judgement has among the providers.
const ProviderID = "coverage"

// Check is the one check of the coverage judgement: every control of every selected standard has evidence.
var Check = engine.CheckSpec{ID: "coverage.evidence", Title: "기준 항목마다 증거가 있는지", Kind: core.KindCoverage}

// The ids of the findings. The control is in the location (Location.Resource), never in the id.
const (
	// FindingUnmapped: a control without evidence.
	FindingUnmapped = "coverage.unmapped"
	// FindingExpired: a control whose attestation is past its last day.
	FindingExpired = "coverage.expired"
)

// MaxFindingsPerGroup bounds how many controls of one standard are reported one by one under one finding id.
// The controls beyond it are reported together, in one finding that says how many they are and lists every
// one of them in its Controls: a standard that was just switched on can have hundreds of controls without
// evidence, and a report of hundreds of identical findings is a report nobody reads. Nothing is dropped.
const MaxFindingsPerGroup = 50

// severity is what a control without evidence weighs when coverage is enforced: enough to block under the
// default policy (which blocks "high" and above).
const severity = core.SeverityHigh

// Findings turns the controls that fail an enforced gate — unmapped, or attested and expired — into findings,
// in the order of the matrix. Failed controls are not among them: the check that failed has reported its own
// findings, and the policy judges those.
func (m *Matrix) Findings() []core.Finding {
	var out []core.Finding
	for i := range m.Standards {
		std := &m.Standards[i]
		for _, id := range []string{FindingUnmapped, FindingExpired} {
			var cells []*ControlStatus
			for j := range std.Controls {
				c := &std.Controls[j]
				if id == FindingUnmapped && c.Status == StatusUnmapped || id == FindingExpired && c.Status == StatusExpired {
					cells = append(cells, c)
				}
			}
			single := cells
			if len(single) > MaxFindingsPerGroup {
				single = single[:MaxFindingsPerGroup]
			}
			for _, c := range single {
				out = append(out, finding(id, c))
			}
			if rest := cells[len(single):]; len(rest) > 0 {
				out = append(out, summary(id, std.ID, len(cells), rest))
			}
		}
	}
	return out
}

func finding(id string, c *ControlStatus) core.Finding {
	f := core.Finding{
		Check: Check.ID, ID: id, Kind: core.KindCoverage, Severity: severity,
		Location: core.Location{Resource: c.Ref}, Controls: []string{c.Ref},
	}
	label := c.Title
	if label == "" {
		label = c.Text
	}
	quoted := fmt.Sprintf(" 항목 내용: “%s”", label)
	if id == FindingExpired {
		f.Title = "확인 기록이 만료된 기준 항목: " + c.Ref
		f.Description = "사람이 확인한 기록의 만료일이 지났어요. 다시 확인하기 전까지는 증거로 쓰지 않아요." + quoted
		f.Remediation = "항목을 다시 확인하고 확인 기록 파일(coverage.attestations)의 date 와 expires 를 새로 적어 주세요. 이제 해당하지 않는 항목이면 status: not_applicable 과 이유를 적어 주세요."
		if a := c.Attestation; a != nil {
			f.Evidence = fmt.Sprintf("확인일 %s · 만료일 %s · 확인한 사람 %s · 상태 %s", a.Date, a.Expires, a.By, a.Status)
		}
		return f
	}
	f.Title = "증거가 없는 기준 항목: " + c.Ref
	const attest = "사람이 확인했다면 확인 기록 파일(coverage.attestations)에 근거·확인한 사람·확인일·만료일을 적어 주세요. 이 시스템에 해당하지 않는 항목이면 status: not_applicable 과 이유를 적어 주세요."
	switch c.Why {
	case WhyCheckError:
		f.Description = "이 항목에 연결된 검사가 오류로 끝나서 증거가 되지 못했어요. 사람이 확인한 기록도 없어요."
		f.Remediation = "연결된 검사가 끝까지 돌도록 먼저 고쳐 주세요. " + attest
	case WhyCheckMissing:
		f.Description = "이 항목에 연결된 검사의 결과가 게이트까지 오지 않았어요. 사람이 확인한 기록도 없어요."
		f.Remediation = "연결된 검사가 실행되고 그 결과 파일이 게이트에 전달되는지 확인해 주세요. " + attest
	case WhyPartialOnly:
		f.Description = "연결된 검사는 이 항목의 일부만 확인해요. 나머지를 사람이 확인한 기록이 없어요."
		f.Remediation = "검사가 확인하지 못하는 부분을 사람이 확인해 주세요. " + attest
	case WhyNoEvidence:
		f.Description = "이 항목에 연결된 검사가 이번 실행에서 증거를 남기지 않았어요 (건너뜀 · 해당 없음 · 아직 검증되지 않은 검사). 사람이 확인한 기록도 없어요."
		f.Remediation = "연결된 검사를 켜거나, " + attest
	default:
		f.Description = "이 항목을 확인하는 검사가 하나도 연결돼 있지 않고, 사람이 확인한 기록도 없어요."
		f.Remediation = "이 항목을 확인하는 검사를 연결하거나, " + attest
	}
	f.Description += quoted
	if len(c.Checks) == 0 {
		f.Evidence = "연결된 검사 없음"
	} else {
		parts := make([]string, 0, len(c.Checks))
		for _, e := range c.Checks {
			part := e.Provider + "/" + e.Check
			if e.Partial {
				part += " (부분 증거)"
			}
			if e.Experimental {
				part += " (검증 전)"
			}
			parts = append(parts, part+" → "+string(e.Outcome))
		}
		f.Evidence = "연결된 검사: " + fit(parts, 600)
	}
	return f
}

// summary is the one finding that stands for the controls beyond MaxFindingsPerGroup. It says how many there
// are, names as many as fit, and lists all of them in Controls.
func summary(id, standard string, total int, rest []*ControlStatus) core.Finding {
	refs := make([]string, len(rest))
	for i, c := range rest {
		refs[i] = c.Ref
	}
	f := core.Finding{
		Check: Check.ID, ID: id, Kind: core.KindCoverage, Severity: severity,
		// The count is not part of what identifies the finding: it changes with every control that is settled.
		Location: core.Location{Resource: standard}, Anchor: "beyond-the-first-" + fmt.Sprint(MaxFindingsPerGroup),
		Controls: refs, Evidence: "묶인 항목: " + fit(refs, 600),
	}
	what, title := "증거가 없는", "증거가 없는 기준 항목이 %d개 더 있어요: %s"
	if id == FindingExpired {
		what, title = "확인 기록이 만료된", "확인 기록이 만료된 기준 항목이 %d개 더 있어요: %s"
	}
	f.Title = fmt.Sprintf(title, len(rest), standard)
	f.Description = fmt.Sprintf("기준 %s 에서 %s 항목은 모두 %d개예요. 앞의 %d개는 하나씩 보고했고, 나머지 %d개를 이 한 건으로 묶었어요. 묶인 항목은 이 문제의 controls 에 빠짐없이 들어 있고, 항목마다의 상태는 커버리지 매트릭스에 있어요.", standard, what, total, MaxFindingsPerGroup, len(rest))
	f.Remediation = "항목마다 검사를 연결하거나, 사람이 확인하고 확인 기록 파일(coverage.attestations)에 적어 주세요. 항목이 줄어들면 남은 항목이 하나씩 보고돼요."
	return f
}

// fit joins as many items as fit into max characters and says how many are left unsaid.
func fit(items []string, max int) string {
	var b strings.Builder
	for i, item := range items {
		if i > 0 && utf8.RuneCountInString(b.String())+utf8.RuneCountInString(item)+2 > max {
			fmt.Fprintf(&b, " … 외 %d개", len(items)-i)
			break
		}
		if i > 0 {
			b.WriteString(", ")
		}
		b.WriteString(item)
	}
	return b.String()
}

// RunInput is what a judgement of one gate run needs.
type RunInput struct {
	// Config is the validated configuration; its coverage section says which standards, whether to enforce,
	// and where the attestations are.
	Config *config.Config
	// PolicyDir is the folder the attestations file is read from — and the only one. When a pull request is
	// examined it has to be the copy taken from the base branch (engine.Env.PolicyDir).
	PolicyDir string
	// Providers describes every provider whose results the gate expects, and Results are those results.
	Providers []engine.ProviderInfo
	Results   []*core.Result
	Now       time.Time
	// Redactor masks what is taken from the attestations file. Nil masks credential shapes only.
	Redactor *redact.Redactor
	// Catalogue is nil for the standards built into secgate.
	Catalogue *Catalogue
}

// outcome is a judgement before it is put into a result.
type outcome struct {
	matrix   *Matrix
	findings []core.Finding
	notes    []string
	// skip is set when there is nothing to judge: the configuration selects no standard.
	skip string
}

const noStandards = "설정에 coverage.standards 가 없어서 판정할 기준이 없어요"

// assess makes the judgement. An error means it could not be made; the gate must not read that as a pass.
func assess(in RunInput) (*outcome, error) {
	if in.Config == nil {
		return nil, errors.New("설정이 없어서 커버리지를 판정할 수 없어요")
	}
	cov := in.Config.Coverage
	if len(cov.Standards) == 0 {
		if cov.Enforce {
			return nil, errors.New("coverage.enforce 가 켜져 있는데 coverage.standards 에 기준이 없어요")
		}
		return &outcome{skip: noStandards}, nil
	}
	cat := in.Catalogue
	if cat == nil {
		var err error
		if cat, err = Embedded(); err != nil {
			return nil, err
		}
	}
	red := in.Redactor
	if red == nil {
		red = redact.New()
	}
	var attestations *Attestations
	if cov.Attestations != "" {
		var err error
		if attestations, err = ReadAttestations(in.PolicyDir, cov.Attestations, cat, in.Now); err != nil {
			return nil, err
		}
	}
	m, err := Evaluate(Input{
		Catalogue: cat, Standards: cov.Standards, Providers: in.Providers, Results: in.Results,
		Attestations: attestations, Now: in.Now, Mask: red.String,
	})
	if err != nil {
		return nil, err
	}
	out := &outcome{matrix: m, notes: append([]string{}, m.Notes...)}
	open := m.Summary.Unmapped + m.Summary.Expired
	switch {
	case cov.Enforce:
		out.findings = m.Findings()
		for i := range out.findings {
			f := &out.findings[i]
			f.Title, f.Remediation = red.Known(f.Title), red.Known(f.Remediation)
			f.Description, f.Evidence = red.String(f.Description), red.String(f.Evidence)
		}
		if n := len(out.findings); n < open {
			out.notes = append(out.notes, fmt.Sprintf("증거가 없거나 확인 기록이 만료된 항목 %d개를 문제 %d건으로 보고했어요. 한 기준에서 %d개를 넘는 항목은 한 건으로 묶여 있어요.", open, n, MaxFindingsPerGroup))
		}
	case open > 0:
		out.notes = append(out.notes, fmt.Sprintf("coverage.enforce 가 꺼져 있어서, 증거가 없는 항목 %d개와 확인 기록이 만료된 항목 %d개를 문제로 올리지 않았어요. 항목마다의 상태는 커버리지 매트릭스에 있어요.", m.Summary.Unmapped, m.Summary.Expired))
	}
	if cov.Attestations == "" {
		out.notes = append(out.notes, "설정에 coverage.attestations 가 없어서 사람이 확인한 기록 없이 판정했어요.")
	}
	return out, nil
}

func stats(m *Matrix, enforce bool) map[string]any {
	return map[string]any{"coverage": map[string]any{
		"enforce": enforce, "total": m.Summary.Total, "passed": m.Summary.Passed, "failed": m.Summary.Failed,
		"attested": m.Summary.Attested, "notApplicable": m.Summary.NotApplicable,
		"expired": m.Summary.Expired, "unmapped": m.Summary.Unmapped,
	}}
}

// Run judges the coverage of one gate run and returns the judgement as the result of provider "coverage" —
// complete, valid and ready for the policy — together with the matrix for the report.
//
// It is the form of the coverage judgement that works today: engine.Env does not carry the descriptions of
// the other providers or their results, so the gate calls Run with them. When the judgement cannot be made
// the result has status "error" and the matrix is nil; an error is never a pass.
func Run(in RunInput) (*core.Result, *Matrix) {
	res := core.NewResult(ProviderID, core.StageMeta)
	res.StartedAt = in.Now.UTC()
	red := in.Redactor
	if red == nil {
		red = redact.New()
	}
	failed := func(err error) (*core.Result, *Matrix) {
		res.Status, res.Skip, res.Reason = core.StatusError, "", clip(red.String(err.Error()), 2000)
		res.Findings, res.Notes, res.Stats, res.Checks = nil, nil, nil, nil
		res.SetCheck(Check.ID, core.CheckError, "커버리지를 판정하지 못했어요")
		_ = res.Finalize(nil)
		return res, nil
	}
	out, err := assess(in)
	switch {
	case err != nil:
		return failed(err)
	case out.skip != "":
		res.Status, res.Skip, res.Reason = core.StatusSkipped, core.SkipNotApplicable, out.skip
		res.SetCheck(Check.ID, core.CheckNotApplicable, out.skip)
		_ = res.Finalize(nil)
		return res, nil
	}
	res.Add(out.findings...)
	res.Notes = out.notes
	res.Stats = stats(out.matrix, in.Config.Coverage.Enforce)
	// The outcome of the check is derived from the findings, never set by hand.
	if err := res.Finalize([]string{Check.ID}); err != nil {
		return failed(fmt.Errorf("커버리지 결과를 마무리하지 못했어요: %w", err))
	}
	return res, out.matrix
}

func clip(s string, max int) string {
	r := []rune(s)
	if len(r) <= max {
		return s
	}
	return string(r[:max-1]) + "…"
}

// Source supplies what a provider cannot get through engine.Env today: the descriptions of the providers
// whose results the gate expects, and those results. Both are asked for when the provider runs.
type Source struct {
	Providers func() []engine.ProviderInfo
	Results   func() ([]*core.Result, error)
	// Matrix, when set, receives the matrix of a judgement that could be made (to store it for the report).
	Matrix func(*Matrix) error
}

// NewProvider wraps the judgement as the provider "coverage" of stage "meta". It takes the attestations from
// env.PolicyDir, the moment from env.Now and the rest from src.
func NewProvider(src Source) engine.Provider { return &provider{src: src} }

type provider struct{ src Source }

func (p *provider) Info() engine.ProviderInfo {
	return engine.ProviderInfo{
		ID: ProviderID, Title: "기준 항목 채움 판정 (커버리지)", Stage: core.StageMeta,
		Checks: []engine.CheckSpec{Check}, Timeout: 2 * time.Minute,
	}
}

func (p *provider) Applicable(_ context.Context, env *engine.Env) (bool, string, error) {
	cov := env.Config.Coverage
	if len(cov.Standards) == 0 && !cov.Enforce {
		return false, noStandards, nil
	}
	return true, "", nil
}

func (p *provider) Run(_ context.Context, env *engine.Env) (*core.Result, error) {
	// The judgement has no settings of its own: it is configured in the coverage section. A key below
	// providers.coverage would be a setting that does nothing.
	var none struct{}
	if err := env.Decode(&none); err != nil {
		return nil, fmt.Errorf("providers.coverage 에는 설정이 없어요. coverage 항목에 적어 주세요: %w", err)
	}
	if p.src.Providers == nil || p.src.Results == nil {
		return nil, errors.New("커버리지 판정에 다른 제공자의 설명과 결과가 연결되지 않았어요")
	}
	results, err := p.src.Results()
	if err != nil {
		return nil, fmt.Errorf("다른 제공자의 결과를 읽지 못했어요: %w", err)
	}
	now := time.Now()
	if env.Now != nil {
		now = env.Now()
	}
	out, err := assess(RunInput{
		Config: env.Config, PolicyDir: env.PolicyDir, Providers: p.src.Providers(), Results: results,
		Now: now, Redactor: env.Redactor,
	})
	if err != nil {
		return nil, err
	}
	res := core.NewResult(ProviderID, core.StageMeta)
	if out.skip != "" {
		res.Status, res.Skip, res.Reason = core.StatusSkipped, core.SkipNotApplicable, out.skip
		return res, nil
	}
	res.Add(out.findings...)
	res.Notes = out.notes
	res.Stats = stats(out.matrix, env.Config.Coverage.Enforce)
	if p.src.Matrix != nil {
		if err := p.src.Matrix(out.matrix); err != nil {
			return res, fmt.Errorf("커버리지 매트릭스를 남기지 못했어요: %w", err)
		}
	}
	return res, nil
}
