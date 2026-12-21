package suppressions

import (
	"errors"
	"fmt"
	"io/fs"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/seraphicness/secgate/internal/core"
)

// Bounds of what a finding shows of the tree.
const (
	// maxMarkerShown bounds the marker in the evidence, maxRulesShown the rule names in a title.
	maxMarkerShown = 160
	maxRulesShown  = 80
	// lineWindow bounds how much of a marker's line goes into the anchor.
	lineWindow = 512
	// anchorValue bounds how much of a configuration value goes into the anchor.
	anchorValue = 4096
)

// The ids of the gaps: what this provider was supposed to look at and could not.
const (
	gapTooLarge  = "gap.suppression-too-large"
	gapUndecoded = "gap.suppression-undecoded"
	gapUnparsed  = "gap.suppression-config-unparsed"
	gapUnread    = "gap.suppression-unread"
)

// severityOf is the severity table of the package documentation.
func severityOf(run runState, eff effect) core.Severity {
	switch {
	case run == notRun:
		return core.SeverityLow
	case run == planned:
		// No provider yet, so nothing is known to neutralise the marker: it counts as taking effect.
		return core.SeverityMedium
	case eff == neutralised, eff == notRead:
		return core.SeverityLow
	}
	// active, and anything that was not established.
	return core.SeverityMedium
}

// worst returns the highest severity any of the mechanisms can have in this file and mode.
func (s *scan) worst(mechs []*mechanism, lowerRel string) core.Severity {
	sev := core.SeverityLow
	for _, m := range mechs {
		if severityOf(s.cat.effectIn(m, s.honor, lowerRel)) == core.SeverityMedium {
			sev = core.SeverityMedium
		}
	}
	return sev
}

// clean makes text that comes from the tree fit to be shown: on one line, without control and format
// characters (they can redraw a terminal or reorder what a reader sees), valid UTF-8, and at most max bytes
// of it. Runs of white space become one space; what is not shown as it is becomes U+FFFD.
func clean(text string, max int) string {
	var b strings.Builder
	space := false
	for _, r := range text {
		if unicode.IsSpace(r) {
			space = true
			continue
		}
		if r == utf8.RuneError || !unicode.IsPrint(r) {
			r = utf8.RuneError
		}
		width := utf8.RuneLen(r)
		if space && b.Len() > 0 {
			width++
		}
		if b.Len()+width > max {
			return b.String() + "…"
		}
		if space && b.Len() > 0 {
			b.WriteByte(' ')
		}
		space = false
		b.WriteRune(r)
	}
	return b.String()
}

// window returns the part of a line that goes into an anchor: all of it when it is short, otherwise the
// bytes around the marker.
func window(line string, at int) string {
	if len(line) <= lineWindow {
		return line
	}
	start := at - lineWindow/2
	if start < 0 {
		start = 0
	}
	if start+lineWindow > len(line) {
		start = len(line) - lineWindow
	}
	return line[start : start+lineWindow]
}

// found is one suppression found in a file, before it is made a finding.
type found struct {
	m    *mechanism
	line int
	// marker is what the tree says, as written; shown as evidence unless shape is set.
	marker string
	// shape replaces the marker in the evidence when the marker may hold a credential.
	shape string
	// rules names what is switched off, as written ("" when the marker does not say).
	rules string
	// where is the place in a configuration document ("" for anything else).
	where string
	// key is what the anchor is made of: the mechanism, the marker and what tells it from another marker of
	// the same text in the same file. Never the line number.
	key string
}

// shapeOf describes a value without showing it.
func shapeOf(n *node) string {
	if n == nil {
		return ""
	}
	switch n.kind {
	case seqNode:
		return fmt.Sprintf("(값은 가렸어요: 항목 %d개)", len(n.items))
	case mapNode:
		keys := make([]string, 0, 8)
		for i, key := range n.keys {
			if i == 8 {
				keys = append(keys, "…")
				break
			}
			keys = append(keys, clean(key, 40))
		}
		return fmt.Sprintf("(값은 가렸어요: 키 %s)", strings.Join(keys, ", "))
	}
	return fmt.Sprintf("(값은 가렸어요: %d자)", utf8.RuneCountInString(n.text))
}

// anchorOf makes the anchor of the nth marker with this key in a file (n counts from 1).
func anchorOf(key string, n int) string {
	if n > 1 {
		key += "\x00" + strconv.Itoa(n)
	}
	return core.AnchorOf(key)
}

// finding makes the finding for one suppression.
func (s *scan) finding(rel, lowerRel string, f found, anchor string) core.Finding {
	m := f.m
	t := s.cat.tools[m.tool]
	run, eff := s.cat.effectIn(m, s.honor, lowerRel)

	title := t.name + " " + m.label
	if rules := clean(f.rules, maxRulesShown); rules != "" {
		title += " — " + rules
	}
	var desc strings.Builder
	desc.WriteString(m.disables)
	desc.WriteString(". ")
	if f.where != "" {
		desc.WriteString("설정 안의 위치는 " + clean(f.where, 120) + " 이에요. ")
	}
	desc.WriteString(s.effectText(t, m, run, eff))

	evidence := f.shape
	if evidence == "" {
		evidence = clean(f.marker, maxMarkerShown)
	} else if f.where != "" {
		evidence = clean(f.where, 120) + " " + evidence
	}
	confidence := "high"
	if m.superset != "" {
		// The rule here accepts more than the tool honours (the entry says how).
		confidence = "medium"
	}
	return core.Finding{
		Provider:    ID,
		Check:       Check.ID,
		ID:          m.findingID(),
		Kind:        core.KindConfig,
		Severity:    severityOf(run, eff),
		Title:       title,
		Location:    core.Location{Path: rel, Line: f.line},
		Description: desc.String(),
		Remediation: remediation(m),
		Evidence:    evidence,
		Confidence:  confidence,
		Anchor:      anchor,
	}
}

// effectText says, for the reader of a finding, what becomes of the marker when secgate runs the tool.
func (s *scan) effectText(t tool, m *mechanism, run runState, eff effect) string {
	mode := "deny"
	if s.honor {
		mode = "honor"
	}
	switch {
	case run == notRun:
		return fmt.Sprintf("secgate 는 %s 를 돌리지 않아서 secgate 의 결과와는 상관없어요. 이 저장소에서 %s 를 쓰는 곳에서는 결과가 가려져요.", t.name, t.name)
	case run == planned:
		return fmt.Sprintf("secgate 에는 아직 %s 검사가 없어서, 이 표식을 무력화할지 정해지지 않았어요. 정해질 때까지는 그대로 적용되는 것으로 봐요.", t.name)
	case eff == neutralised:
		return fmt.Sprintf("지금 설정(policy.suppressions: %s)에서 secgate 는 %s 를 돌릴 때 이것을 무력화해요(근거: %s). secgate 의 결과는 줄지 않지만, %s 를 따로 돌리는 곳에서는 그대로 적용돼요.", mode, t.name, m.cite.file, t.name)
	case eff == notRead:
		return fmt.Sprintf("지금 설정(policy.suppressions: honor)에서도 secgate 의 %s 검사는 이 자리에 있는 파일을 읽지 않아요(근거: %s). 이 폴더에서 %s 를 직접 돌리면 적용돼요.", t.name, m.cite.file, t.name)
	}
	return fmt.Sprintf("지금 설정(policy.suppressions: %s)에서는 secgate 가 %s 를 돌릴 때 이것이 그대로 적용돼요. 가려진 결과는 secgate 보고서에 나오지 않아요.", mode, t.name)
}

// remediation is the same advice for every suppression: take it out, or move the exception to where it has
// an owner, a reason and an end.
func remediation(m *mechanism) string {
	return "표식을 지우고, 가려져 있던 결과를 고치세요. 예외로 둘 이유가 있다면 도구의 표식 대신 secgate 설정의 policy.ignore 에 이유(reason)와 만료일(expires)을 적은 규칙으로 남기세요. " +
		"이 표식을 그대로 두기로 했다면, 이 결과(id: " + m.findingID() + ")를 policy.ignore 에 이유와 만료일을 적어서 올리세요."
}

// overflow makes the finding that stands for the markers of one mechanism in one file beyond the number
// that is listed one by one.
func (s *scan) overflow(rel, lowerRel string, m *mechanism, line, more int, atLeast bool, anchor string) core.Finding {
	t := s.cat.tools[m.tool]
	run, eff := s.cat.effectIn(m, s.honor, lowerRel)
	count := strconv.Itoa(more) + "개"
	if atLeast {
		count += " 이상"
	}
	return core.Finding{
		Provider: ID,
		Check:    Check.ID,
		ID:       m.findingID(),
		Kind:     core.KindConfig,
		Severity: severityOf(run, eff),
		Title:    fmt.Sprintf("%s %s — 이 파일에 %s 더 있어요", t.name, m.label, count),
		Location: core.Location{Path: rel, Line: line},
		Description: fmt.Sprintf("%s. 한 파일에서 같은 종류의 표식은 %d개까지만 하나씩 보여 줘요. 나머지 %s 를 이 결과 하나로 묶었어요. %s",
			m.disables, maxPerMechanism, count, s.effectText(t, m, run, eff)),
		Remediation: remediation(m),
		Anchor:      anchor,
	}
}

// labels names mechanisms for the text of a gap, a few of them.
func (s *scan) labels(mechs []*mechanism) string {
	var names []string
	seen := map[string]bool{}
	for _, m := range mechs {
		name := s.cat.tools[m.tool].name + " " + m.label
		if seen[name] {
			continue
		}
		seen[name] = true
		if len(names) == 6 {
			names = append(names, "…")
			break
		}
		names = append(names, name)
	}
	return strings.Join(names, ", ")
}

// gap makes a finding for something that could not be examined.
func (s *scan) gap(id, rel string, sev core.Severity, title, description, remediation, anchorKey string) core.Finding {
	return core.Finding{
		Provider:    ID,
		Check:       Check.ID,
		ID:          id,
		Kind:        core.KindGap,
		Severity:    sev,
		Title:       title,
		Location:    core.Location{Path: rel},
		Description: description,
		Remediation: remediation,
		Anchor:      core.AnchorOf(id + "\x00" + anchorKey),
	}
}

// reason gives the cause of a failure to read without the path the system puts into its message: a path
// could be one of the machine secgate runs on.
func reason(err error) string {
	var pathErr *fs.PathError
	if errors.As(err, &pathErr) {
		return clean(pathErr.Err.Error(), 120)
	}
	if errors.Is(err, fs.ErrNotExist) {
		return "파일이 없어요"
	}
	return "읽기 오류"
}
