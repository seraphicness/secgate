package report

import (
	"sort"

	"github.com/seraphicness/secgate/internal/core"
	"github.com/seraphicness/secgate/internal/policy"
)

// DefaultSections are the parts of the summary in the order they are shown: the verdict; what stops the
// deploy; what could not be judged; what was not examined; warnings; exceptions and the baseline; the
// counts; what ran; what the providers noted.
//
// The section of what was not examined is always shown, also when it is empty and also in a summary that is
// cut to a limit: it is where "this was not looked at" reaches the reader.
func DefaultSections() []Section {
	return []Section{
		verdictSection{}, blockingSection{}, unjudgedSection{}, gapSection{}, warningSection{},
		exceptionSection{}, countSection{}, runSection{}, noteSection{},
	}
}

// Bounds on what one entry shows of each kind of text, in characters.
const (
	showTitle       = 300
	showWhere       = 300
	showID          = 120
	showName        = 80
	showReason      = 700
	showRemediation = 600
	showDescription = 500
	showEvidence    = 300
	showNote        = 600
	// listedInEntry is how many ids, checks or findings one entry lists before it says how many more there are.
	listedInEntry = 5
	// checksInEntry is how many checks the entry of a run lists.
	checksInEntry = 12
)

// ---------------------------------------------------------------- verdict

type verdictSection struct{}

func (verdictSection) Name() string { return "verdict" }

func (verdictSection) Build(in Input) Block {
	v := in.viewOf()
	var b Block
	switch v.verdict {
	case policy.VerdictPass:
		b.Heading = Static("secgate 판정: 통과")
		b.Lead = append(b.Lead, Static("배포를 막는 문제가 없어요. 경고와 검사하지 못한 곳은 아래에 있어요."))
	case policy.VerdictBlocked:
		b.Heading = Static("secgate 판정: 차단")
		b.Lead = append(b.Lead, Static("배포를 막는 문제가 있어요. 아래 목록을 고치거나, 정책(policy.ignore)에 이유와 만료일을 적은 예외를 두어야 통과해요."))
	default:
		b.Heading = Static("secgate 판정: 오류 (판정하지 못했어요)")
		b.Lead = append(b.Lead, Static("게이트가 판정을 끝내지 못했어요. 판정하지 못한 것은 통과가 아니에요."))
	}
	switch {
	case v.noDecision:
		b.Lead = append(b.Lead, Static("판정 결과가 없어요. 보고서를 만들 때 판정이 전달되지 않았어요."))
	case v.unknownVerdict != "":
		b.Lead = append(b.Lead, Join(Static("판정 값이 이 버전이 아는 값(pass, blocked, error)이 아니에요: "), CodeN(v.unknownVerdict, 40), Static(". 오류로 다뤄요.")))
	}
	if derived := v.derived(); !v.noDecision && v.unknownVerdict == "" && derived != v.verdict {
		b.Lead = append(b.Lead, Join(
			Static("**주의: 판정과 목록이 서로 맞지 않아요.** 목록대로라면 판정은 "), verdictWord(derived),
			Static(" 이에요. 판정을 만든 쪽을 확인해 주세요. 그때까지는 둘 중 더 엄격한 쪽으로 봐 주세요.")))
	}

	blockers := Join(Static("막는 것 "), Number(v.blockers()), Static("건"))
	if v.blockers() > 0 {
		blockers = Join(blockers,
			Static(" (문제 "), Number(len(v.blocking)), Static("건, 검사하지 못한 곳 "), Number(v.gapsBlocking),
			Static("건, 되지 않은 검사 "), Number(v.problemsBlocking), Static("건)"))
	}
	b.Lead = append(b.Lead, Sep(" · ",
		blockers,
		Join(Static("판정 오류 "), Number(len(v.errors)), Static("건")),
		Join(Static("검사하지 못한 곳 "), Number(len(v.gaps)), Static("건")),
		Join(Static("경고 "), Number(len(v.warnings)), Static("건")),
		Join(Static("예외 "), Number(len(v.ignored)), Static("건")),
		Join(Static("기준선 "), Number(len(v.baselined)), Static("건")),
		Join(Static("기록 "), Number(v.records), Static("건")),
	))

	var meta []Markdown
	for _, m := range []struct {
		label Markdown
		value string
	}{
		{Static("단계 "), in.Meta.Stage}, {Static("대상 "), in.Meta.Ref}, {Static("커밋 "), in.Meta.Commit},
		{Static("secgate "), in.Meta.Version},
	} {
		if m.value != "" {
			meta = append(meta, Join(m.label, CodeN(m.value, showName)))
		}
	}
	if in.Decision != nil && !in.Decision.JudgedAt.IsZero() {
		meta = append(meta, Join(Static("판정 시각 "), Code(in.Decision.JudgedAt.UTC().Format("2006-01-02 15:04:05Z"))))
	}
	if len(meta) > 0 {
		b.Lead = append(b.Lead, Sep(" · ", meta...))
	}
	return b
}

// ---------------------------------------------------------------- findings

// detail selects the lines of a finding's entry beyond the ones every entry has.
type detail uint8

const (
	withOutcome detail = 1 << iota
	withDescription
	withEvidence
)

func severityLabel(fd *policy.FindingDecision) Markdown {
	label := Join(Static("**"), severityWord(fd.Severity), Static("**"))
	if fd.OriginalSeverity != "" && fd.OriginalSeverity != fd.Severity {
		label = Join(label, Static(" (제공자가 보고한 심각도: "), severityWord(fd.OriginalSeverity), Static(")"))
	}
	return label
}

func findingEntry(fd *policy.FindingDecision, d detail) Entry {
	f := &fd.Finding
	head := []Markdown{severityLabel(fd)}
	if d&withOutcome != 0 {
		head = append(head, outcomeWord(fd.Outcome))
	}
	head = append(head, CodeN(f.Title, showTitle))
	e := Entry{Head: Sep(" · ", head...)}

	where := Join(Static("위치: "), CodeN(f.Location.String(), showWhere))
	if f.Location.Fixed != "" {
		where = Join(where, Static(" · 고친 버전: "), CodeN(f.Location.Fixed, showName))
	}
	e.Details = append(e.Details, where, Join(
		Static("ID: "), CodeN(f.ID, showID),
		Static(" · 검사: "), CodeN(f.Provider, showName), Static(" / "), CodeN(f.Check, showName),
		Static(" · 종류: "), CodeN(string(f.Kind), showName),
		Static(" · fingerprint: "), CodeN(f.Fingerprint, showName)))
	if len(f.Aliases) > 0 {
		e.Details = append(e.Details, Join(Static("다른 이름: "), codeList(f.Aliases, showName)))
	}
	e.Details = append(e.Details, Join(Static("판정: "), CodeN(fd.Reason, showReason)))
	if f.Remediation != "" {
		e.Details = append(e.Details, Join(Static("조치: "), CodeN(f.Remediation, showRemediation)))
	}
	if d&withDescription != 0 && f.Description != "" {
		e.Details = append(e.Details, Join(Static("설명: "), CodeN(f.Description, showDescription)))
	}
	if d&withEvidence != 0 && f.Evidence != "" {
		e.Details = append(e.Details, Join(Static("증거: "), CodeN(f.Evidence, showEvidence)))
	}
	return e
}

// codeList shows the first few values, each in its own code span, and says how many more there are.
func codeList(values []string, maxRunes int) Markdown {
	shown := make([]Markdown, 0, listedInEntry)
	for _, v := range values[:min(len(values), listedInEntry)] {
		shown = append(shown, CodeN(v, maxRunes))
	}
	list := Sep(", ", shown...)
	if more := len(values) - len(shown); more > 0 {
		list = Join(list, Static(" 외 "), Number(more), Static("개"))
	}
	return list
}

func findingEntries(list []*policy.FindingDecision, d detail) []Entry {
	entries := make([]Entry, 0, min(len(list), MaxEntries))
	for _, fd := range list[:min(len(list), MaxEntries)] {
		entries = append(entries, findingEntry(fd, d))
	}
	return entries
}

type blockingSection struct{}

func (blockingSection) Name() string { return "blocking" }

func (blockingSection) Build(in Input) Block {
	v := in.viewOf()
	if len(v.blocking) == 0 && v.gapsBlocking == 0 {
		return Block{}
	}
	b := Block{
		Heading: Static("배포를 막는 문제"),
		Entries: findingEntries(v.blocking, withDescription|withEvidence),
		Total:   len(v.blocking),
	}
	if len(v.blocking) > 0 {
		b.Lead = append(b.Lead, Join(Static("아래 "), Number(len(v.blocking)), Static("건을 고치기 전에는 배포할 수 없어요. 심각한 것부터 적었어요.")))
	}
	if v.gapsBlocking > 0 {
		b.Lead = append(b.Lead, Join(Static("검사하지 못한 곳 "), Number(v.gapsBlocking), Static("건도 배포를 막아요. 아래 '검사하지 못한 곳'에 있어요.")))
	}
	if v.unknownOutcomes > 0 {
		b.Lead = append(b.Lead, Join(Static("처리 방법을 알 수 없는 문제 "), Number(v.unknownOutcomes), Static("건은 막는 것으로 다뤘어요.")))
	}
	return b
}

type warningSection struct{}

func (warningSection) Name() string { return "warnings" }

func (warningSection) Build(in Input) Block {
	v := in.viewOf()
	if len(v.warnings) == 0 {
		return Block{}
	}
	return Block{
		Heading: Static("경고"),
		Lead:    []Markdown{Join(Static("배포는 막지 않지만 고쳐야 하는 문제 "), Number(len(v.warnings)), Static("건이에요."))},
		Entries: findingEntries(v.warnings, 0),
		Total:   len(v.warnings),
	}
}

type gapSection struct{}

func (gapSection) Name() string { return "gaps" }

func (gapSection) Build(in Input) Block {
	v := in.viewOf()
	b := Block{Heading: Static("검사하지 못한 곳")}
	if len(v.gaps) == 0 {
		b.Lead = append(b.Lead, Static("제공자가 '검사하지 못했다'고 알린 곳은 없어요. 건너뛰었거나 오류로 끝난 검사는 '판정하지 못한 것'과 '실행한 검사'에 있어요."))
		return b
	}
	b.Lead = append(b.Lead, Join(
		Static("아래 "), Number(len(v.gaps)), Static("곳은 검사하지 못했어요. 검사하지 못한 곳은 '문제 없음'이 아니에요. 이 가운데 "),
		Number(v.gapsBlocking), Static("건이 배포를 막아요.")))
	b.Entries = findingEntries(v.gaps, withOutcome|withDescription)
	b.Total = len(v.gaps)
	return b
}

// ---------------------------------------------------------------- what could not be judged

type unjudgedSection struct{}

func (unjudgedSection) Name() string { return "unjudged" }

func (unjudgedSection) Build(in Input) Block {
	v := in.viewOf()
	if len(v.errors) == 0 && len(v.problems) == 0 {
		return Block{}
	}
	b := Block{Heading: Static("판정하지 못한 것")}
	b.Lead = append(b.Lead, Join(
		Static("게이트가 판정하지 못한 이유 "), Number(len(v.errors)), Static("건, 하기로 한 대로 되지 않은 검사 "),
		Number(len(v.problems)), Static("건이에요. 되지 않은 검사는 '문제 없음'으로 치지 않아요.")))
	b.Total = len(v.errors) + len(v.problems)
	for _, e := range v.errors {
		if len(b.Entries) == MaxEntries {
			return b
		}
		b.Entries = append(b.Entries, Entry{Head: Join(Static("**판정 오류** · "), CodeN(e, showReason))})
	}
	for i := range v.problems {
		if len(b.Entries) == MaxEntries {
			return b
		}
		b.Entries = append(b.Entries, problemEntry(&v.problems[i]))
	}
	return b
}

func problemEntry(p *policy.ProviderProblem) Entry {
	effect := Static("**배포를 막아요**")
	if p.Outcome == policy.OutcomeWarn {
		effect = Static("**경고**")
	}
	e := Entry{Head: Sep(" · ", effect, CodeN(p.Provider, showName), problemWord(p.Kind))}
	var about []Markdown
	if p.Stage != "" {
		about = append(about, Join(Static("단계: "), CodeN(string(p.Stage), showName)))
	}
	if p.Target != "" {
		about = append(about, Join(Static("대상: "), CodeN(p.Target, showWhere)))
	}
	if p.Required {
		about = append(about, Static("필수 검사 (policy.required)"))
	}
	if p.Skip != "" {
		about = append(about, Join(Static("건너뛴 까닭: "), skipWord(p.Skip)))
	}
	if len(about) > 0 {
		e.Details = append(e.Details, Sep(" · ", about...))
	}
	e.Details = append(e.Details, Join(Static("이유: "), CodeN(p.Reason, showReason)))
	if len(p.Checks) > 0 {
		e.Details = append(e.Details, Join(Static("오류로 끝난 검사: "), codeList(p.Checks, showName)))
	}
	if p.Detail != "" {
		e.Details = append(e.Details, Join(Static("제공자가 남긴 내용: "), CodeN(p.Detail, showNote)))
	}
	return e
}

// ---------------------------------------------------------------- exceptions and the baseline

type exceptionSection struct{}

func (exceptionSection) Name() string { return "exceptions" }

// ruleUse is one exception and the findings it exempts in this run.
type ruleUse struct {
	key      contentKey
	rule     *policy.Exception
	findings []*policy.FindingDecision
}

func (exceptionSection) Build(in Input) Block {
	v := in.viewOf()
	if len(v.ignored) == 0 && len(v.baselined) == 0 && len(v.expired) == 0 && len(v.unused) == 0 {
		return Block{}
	}
	uses := map[contentKey]*ruleUse{}
	var order []*ruleUse
	for _, fd := range v.ignored {
		key := contentHash(fd.Exception) // a missing exception has a key of its own
		u := uses[key]
		if u == nil {
			u = &ruleUse{key: key, rule: fd.Exception}
			uses[key] = u
			order = append(order, u)
		}
		u.findings = append(u.findings, fd)
	}
	// By the name of the rule; a finding without a rule first, and rules of one name by their content.
	sort.SliceStable(order, func(i, j int) bool {
		a, b := order[i], order[j]
		switch {
		case (a.rule == nil) != (b.rule == nil):
			return a.rule == nil
		case a.rule != nil && a.rule.Rule != b.rule.Rule:
			return a.rule.Rule < b.rule.Rule
		}
		return a.key.before(b.key)
	})

	b := Block{Heading: Static("예외와 기준선")}
	b.Lead = append(b.Lead, Join(
		Static("예외 규칙(policy.ignore)으로 판정에서 뺀 문제 "), Number(len(v.ignored)), Static("건, 기준선에 있어 넘어간 문제 "),
		Number(len(v.baselined)), Static("건, 만료된 예외 규칙 "), Number(len(v.expired)), Static("개, 아직 유효한데 이번에 쓰이지 않은 예외 규칙 "),
		Number(len(v.unused)), Static("개예요.")))
	b.Total = len(order) + len(v.expired) + len(v.unused) + len(v.baselined)
	add := func(e Entry) bool {
		if len(b.Entries) < MaxEntries {
			b.Entries = append(b.Entries, e)
		}
		return len(b.Entries) < MaxEntries
	}
	for _, u := range order {
		e := Entry{Head: Sep(" · ", Static("**예외 사용 중**"), ruleName(u.rule), Join(Static("문제 "), Number(len(u.findings)), Static("건")))}
		e.Details = append(e.Details, ruleDetails(u.rule)...)
		shown := make([]Markdown, 0, listedInEntry)
		for _, fd := range u.findings[:min(len(u.findings), listedInEntry)] {
			shown = append(shown, Join(CodeN(fd.Finding.ID, showID), Static(" ("), CodeN(fd.Finding.Location.String(), showName), Static(")")))
		}
		list := Sep(", ", shown...)
		if more := len(u.findings) - len(shown); more > 0 {
			list = Join(list, Static(" 외 "), Number(more), Static("건"))
		}
		e.Details = append(e.Details, Join(Static("해당 문제: "), list))
		if !add(e) {
			return b
		}
	}
	for i := range v.expired {
		state := Static("만료일이 지나서 더는 예외로 치지 않아요")
		if v.idle[v.expired[i]] {
			state = Static("만료일이 지났고, 이번 실행에서 해당하는 문제도 없었어요")
		}
		e := Entry{Head: Sep(" · ", Static("**만료된 예외**"), ruleName(&v.expired[i]), state)}
		e.Details = ruleDetails(&v.expired[i])
		if !add(e) {
			return b
		}
	}
	for i := range v.unused {
		e := Entry{Head: Sep(" · ", Static("**쓰이지 않은 예외**"), ruleName(&v.unused[i]), Static("이번 실행에서 해당하는 문제가 없었어요"))}
		e.Details = ruleDetails(&v.unused[i])
		if !add(e) {
			return b
		}
	}
	for _, fd := range v.baselined {
		e := Entry{Head: Sep(" · ",
			Static("**기준선**"), severityLabel(fd), CodeN(fd.Finding.ID, showID),
			CodeN(fd.Finding.Location.String(), showName), CodeN(fd.Finding.Title, showName))}
		if !add(e) {
			return b
		}
	}
	return b
}

func ruleName(rule *policy.Exception) Markdown {
	if rule == nil {
		return Static("규칙 정보가 없어요")
	}
	return CodeN(rule.Rule, showName)
}

func ruleDetails(rule *policy.Exception) []Markdown {
	if rule == nil {
		return nil
	}
	lines := []Markdown{Join(Static("이유: "), CodeN(rule.Reason, showReason))}
	until := Join(Static("만료일: "), CodeN(rule.Expires, showName))
	if rule.Owner != "" {
		until = Join(until, Static(" · 담당: "), CodeN(rule.Owner, showName))
	}
	lines = append(lines, until)
	var about []Markdown
	for _, m := range []struct {
		label Markdown
		value string
	}{
		{Static("id "), rule.ID}, {Static("fingerprint "), rule.Fingerprint}, {Static("provider "), rule.Provider},
		{Static("check "), rule.Check}, {Static("path "), rule.Path}, {Static("component "), rule.Component},
	} {
		if m.value != "" {
			about = append(about, Join(m.label, CodeN(m.value, showID)))
		}
	}
	if len(about) > 0 {
		lines = append(lines, Join(Static("규칙의 대상: "), Sep(", ", about...)))
	}
	return lines
}

// ---------------------------------------------------------------- counts

type countSection struct{}

func (countSection) Name() string { return "counts" }

func (countSection) Build(in Input) Block {
	v := in.viewOf()
	b := Block{Heading: Static("집계")}
	other := 0
	for _, row := range v.counts {
		other += row[severityColumns-1]
	}
	if other > 0 {
		b.Table = NewTable("처리", "critical", "high", "medium", "low", "info", "알 수 없는 심각도", "합계")
	} else {
		b.Table = NewTable("처리", "critical", "high", "medium", "low", "info", "합계")
	}
	var sums [severityColumns]int
	row := func(label constant, counts [severityColumns]int) {
		numbers, total := []int{}, 0
		for i, n := range counts {
			total += n
			if i < severityColumns-1 || other > 0 {
				numbers = append(numbers, n)
			}
		}
		b.Table.Row(label, append(numbers, total)...)
	}
	for i, label := range []constant{"배포를 막아요", "경고", "기록", "예외", "기준선"} {
		row(label, v.counts[i])
		for j, n := range v.counts[i] {
			sums[j] += n
		}
	}
	row("합계", sums)

	if v.records > 0 {
		b.Lead = append(b.Lead, Join(Static("기록만 한 문제 "), Number(v.records), Static("건은 이 요약에 하나씩 적지 않아요. 결과 파일과 SARIF 에 있어요.")))
	}
	if v.unknownOutcomes > 0 {
		b.Lead = append(b.Lead, Join(Static("처리 방법을 알 수 없는 문제 "), Number(v.unknownOutcomes), Static("건은 '배포를 막아요'에 넣어 셌어요.")))
	}
	if v.countsDiffer(in.Decision) {
		b.Lead = append(b.Lead, Static("판정에 적힌 집계와 문제 목록이 서로 달라요. 이 표는 목록을 직접 센 값이에요."))
	}
	return b
}

// ---------------------------------------------------------------- what ran

type runSection struct{}

func (runSection) Name() string { return "runs" }

func (runSection) Build(in Input) Block {
	v := in.viewOf()
	b := Block{Heading: Static("실행한 검사"), Total: len(v.results)}
	if len(v.results) == 0 {
		b.Lead = append(b.Lead, Static("전달된 결과가 하나도 없어요. 아무 검사도 돌지 않았다면 통과가 아니에요."))
	} else {
		b.Lead = append(b.Lead, Join(Static("결과 "), Number(len(v.results)), Static("개를 받았어요. 제공자, 단계, 대상 순서예요.")))
	}
	if v.nilResults > 0 {
		b.Lead = append(b.Lead, Join(Static("비어 있는 결과가 "), Number(v.nilResults), Static("개 섞여 있었어요.")))
	}
	for _, r := range v.results[:min(len(v.results), MaxEntries)] {
		b.Entries = append(b.Entries, runEntry(r))
	}
	return b
}

func runEntry(r *core.Result) Entry {
	head := []Markdown{CodeN(r.Provider, showName), stageWord(r.Stage), statusWord(r)}
	if r.Target != "" {
		head = append(head, Join(Static("대상 "), CodeN(r.Target, showWhere)))
	}
	e := Entry{Head: Sep(" · ", head...)}
	if t := r.Tool; t != nil {
		tool := Join(Static("도구: "), CodeN(t.Name, showName))
		if t.Version != "" {
			tool = Join(tool, Static(" 버전 "), CodeN(t.Version, showName))
		}
		if t.Unpinned {
			tool = Join(tool, Static(" · **고정되지 않은 도구로 돌았어요**"))
		}
		e.Details = append(e.Details, tool)
	}
	if r.Reason != "" {
		e.Details = append(e.Details, Join(Static("이유: "), CodeN(r.Reason, showNote)))
	}
	if len(r.Checks) > 0 {
		shown := make([]Markdown, 0, checksInEntry)
		for _, c := range r.Checks[:min(len(r.Checks), checksInEntry)] {
			item := Join(CodeN(c.ID, showName), Static(" "), checkWord(c.Status))
			if c.Findings > 0 {
				item = Join(item, Static(" (문제 "), Number(c.Findings), Static("건)"))
			}
			shown = append(shown, item)
		}
		list := Sep(", ", shown...)
		if more := len(r.Checks) - len(shown); more > 0 {
			list = Join(list, Static(" 외 "), Number(more), Static("개"))
		}
		e.Details = append(e.Details, Join(Static("검사: "), list))
	} else {
		e.Details = append(e.Details, Static("검사: 기록된 검사가 없어요"))
	}
	return e
}

type noteSection struct{}

func (noteSection) Name() string { return "notes" }

func (noteSection) Build(in Input) Block {
	v := in.viewOf()
	var b Block
	for _, r := range v.results {
		for _, note := range r.Notes {
			b.Total++
			if len(b.Entries) < MaxEntries {
				b.Entries = append(b.Entries, Entry{Head: Join(CodeN(r.Provider, showName), Static(": "), CodeN(note, showNote))})
			}
		}
	}
	if b.Total == 0 {
		return Block{}
	}
	b.Heading = Static("제공자가 남긴 알림")
	b.Lead = append(b.Lead, Static("검사가 부분적으로만 됐거나 다른 방법으로 돌았을 때 제공자가 남긴 말이에요."))
	return b
}

// ---------------------------------------------------------------- words

// The functions below turn the fixed values of the result and the decision into the renderer's own words.
// A value that is none of the known ones is not trusted to be a word: it is shown as untrusted text.

func verdictWord(v policy.Verdict) Markdown {
	switch v {
	case policy.VerdictPass:
		return Static("통과")
	case policy.VerdictBlocked:
		return Static("차단")
	}
	return Static("오류")
}

func severityWord(s core.Severity) Markdown {
	switch s {
	case core.SeverityCritical:
		return Static("critical")
	case core.SeverityHigh:
		return Static("high")
	case core.SeverityMedium:
		return Static("medium")
	case core.SeverityLow:
		return Static("low")
	case core.SeverityInfo:
		return Static("info")
	}
	return Join(Static("알 수 없는 심각도 "), CodeN(string(s), 40))
}

func outcomeWord(o policy.Outcome) Markdown {
	switch o {
	case policy.OutcomeBlock:
		return Static("배포를 막아요")
	case policy.OutcomeWarn:
		return Static("경고")
	case policy.OutcomeRecord:
		return Static("기록")
	case policy.OutcomeIgnored:
		return Static("예외로 뺌")
	case policy.OutcomeBaselined:
		return Static("기준선")
	}
	return Join(Static("알 수 없는 처리 "), CodeN(string(o), 40), Static(" (막는 것으로 다뤄요)"))
}

func stageWord(s core.Stage) Markdown {
	switch s {
	case core.StageSource:
		return Static("source 단계")
	case core.StageArtifact:
		return Static("artifact 단계")
	case core.StageRuntime:
		return Static("runtime 단계")
	case core.StageCloud:
		return Static("cloud 단계")
	case core.StageMeta:
		return Static("meta 단계")
	}
	return Join(Static("알 수 없는 단계 "), CodeN(string(s), 40))
}

func skipWord(s core.SkipReason) Markdown {
	switch s {
	case core.SkipDisabled:
		return Static("설정에서 꺼 둠")
	case core.SkipNotApplicable:
		return Static("검사할 대상이 없음")
	case core.SkipExperimental:
		return Static("검증이 끝나지 않은 검사")
	}
	return Join(Static("알 수 없는 까닭 "), CodeN(string(s), 40))
}

func statusWord(r *core.Result) Markdown {
	switch r.Status {
	case core.StatusOK:
		return Static("끝까지 실행됨")
	case core.StatusError:
		return Static("**오류로 끝남**")
	case core.StatusSkipped:
		return Join(Static("실행하지 않음 ("), skipWord(r.Skip), Static(")"))
	}
	return Join(Static("알 수 없는 상태 "), CodeN(string(r.Status), 40))
}

func checkWord(s core.CheckStatus) Markdown {
	switch s {
	case core.CheckPass:
		return Static("통과")
	case core.CheckFail:
		return Static("문제 있음")
	case core.CheckError:
		return Static("오류")
	case core.CheckSkipped:
		return Static("건너뜀")
	case core.CheckNotApplicable:
		return Static("대상 없음")
	}
	return Join(Static("알 수 없는 상태 "), CodeN(string(s), 40))
}

func problemWord(k policy.ProblemKind) Markdown {
	switch k {
	case policy.ProblemError:
		return Static("실행이 오류로 끝났어요")
	case policy.ProblemCheckError:
		return Static("검사 일부가 오류로 끝났어요")
	case policy.ProblemMissing:
		return Static("결과가 없어요")
	case policy.ProblemSkipped:
		return Static("필수 검사인데 실행되지 않았어요")
	case policy.ProblemNoCheck:
		return Static("실제로 실행된 검사가 없어요")
	}
	return Join(Static("알 수 없는 종류 "), CodeN(string(k), 40))
}
