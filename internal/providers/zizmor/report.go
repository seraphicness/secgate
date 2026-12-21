package zizmor

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"

	"github.com/seraphicness/secgate/internal/checks"
	"github.com/seraphicness/secgate/internal/core"
)

// rawFinding is one entry of zizmor's "json-v1" report. Every field of that format is named here and the report
// is read strictly: a field this code does not know means the report is not in the format that was verified.
type rawFinding struct {
	Ident          string         `json:"ident"`
	Desc           string         `json:"desc"`
	URL            string         `json:"url"`
	Determinations determinations `json:"determinations"`
	Locations      []rawLocation  `json:"locations"`
	// Ignored is true when a "zizmor: ignore[…]" comment sits on the finding's lines. Such a finding is only in
	// the report at all when zizmor was told not to obey those comments.
	Ignored bool     `json:"ignored"`
	Fixes   []rawFix `json:"fixes"`
}

type determinations struct {
	Confidence string `json:"confidence"`
	Severity   string `json:"severity"`
	Persona    string `json:"persona"`
}

type rawLocation struct {
	Symbolic struct {
		Key        rawKey `json:"key"`
		Annotation string `json:"annotation"`
		Route      struct {
			Route []routeStep `json:"route"`
		} `json:"route"`
		// FeatureKind is "Normal", "KeyOnly" or {"Subfeature": {"after": n, "fragment": {…}}}.
		FeatureKind json.RawMessage `json:"feature_kind"`
		// Kind is "Primary", "Related" or "Hidden".
		Kind string `json:"kind"`
	} `json:"symbolic"`
	Concrete struct {
		Location struct {
			StartPoint point `json:"start_point"`
			EndPoint   point `json:"end_point"`
			OffsetSpan struct {
				Start int `json:"start"`
				End   int `json:"end"`
			} `json:"offset_span"`
		} `json:"location"`
		// Feature is the source text the location covers. It is the file's own text and may hold anything, a
		// credential included: it is hashed for the anchor and never copied into a finding.
		Feature string `json:"feature"`
		// Comments are the comments on the feature's lines, verbatim. Not copied into a finding either.
		Comments []string `json:"comments"`
	} `json:"concrete"`
}

// rawKey names the file. Only a local file is expected: zizmor is never given anything else.
type rawKey struct {
	Local *struct {
		VerbatimPath string `json:"verbatim_path"`
	} `json:"Local"`
}

// routeStep is one step of the path from the top of the document to the spot: a key or an index.
type routeStep struct {
	Key   *string `json:"Key"`
	Index *int    `json:"Index"`
}

// point is a position in the file, both counted from zero.
type point struct {
	Row    int `json:"row"`
	Column int `json:"column"`
}

type rawFix struct {
	Title       string `json:"title"`
	Key         rawKey `json:"key"`
	Disposition string `json:"disposition"`
}

const (
	locationPrimary = "Primary"
	locationHidden  = "Hidden"
)

// parseReport reads zizmor's report. A report that cannot be read is an error, never "no findings".
func parseReport(data []byte) ([]rawFinding, error) {
	// zizmor writes an array even when it found nothing; "null" or an empty output is not a report.
	if trimmed := bytes.TrimSpace(data); len(trimmed) == 0 || trimmed[0] != '[' {
		return nil, errors.New("zizmor 가 보고서를 남기지 않았어요")
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var list []rawFinding
	if err := dec.Decode(&list); err != nil {
		return nil, fmt.Errorf("zizmor 의 보고서를 읽지 못했어요: %w", err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errors.New("zizmor 의 보고서 뒤에 다른 내용이 붙어 있어요")
	}
	for i := range list {
		if list[i].Ident == "" {
			return nil, errors.New("zizmor 의 보고서에 검사 이름이 없는 항목이 있어요")
		}
		if len(list[i].Locations) == 0 {
			return nil, fmt.Errorf("zizmor 의 보고서에 위치가 없는 항목이 있어요 (%s)", list[i].Ident)
		}
	}
	return list, nil
}

// located is a finding whose place is known: which folder of the stage, which file, which spot in it.
type located struct {
	raw     *rawFinding
	folder  string
	rel     string
	primary *rawLocation
	// resource is the route to the spot, written like "jobs.build.steps[2].run".
	resource string
	// shape is the route without its indices: it stays the same when a step is added above.
	shape string
}

// locate finds the place of a finding. zizmor marks at least one location of every finding as primary (a
// finding with a single location has it marked so); the first one is where the finding is reported.
func (st *stage) locate(raw *rawFinding) (*located, error) {
	var primary *rawLocation
	for i := range raw.Locations {
		if raw.Locations[i].Symbolic.Kind == locationPrimary {
			primary = &raw.Locations[i]
			break
		}
	}
	if primary == nil {
		return nil, fmt.Errorf("zizmor 의 보고서에 주 위치가 없는 항목이 있어요 (%s)", raw.Ident)
	}
	if primary.Symbolic.Key.Local == nil {
		return nil, fmt.Errorf("zizmor 의 보고서에 파일을 가리키지 않는 항목이 있어요 (%s)", raw.Ident)
	}
	folder, rel, ok := st.place(primary.Symbolic.Key.Local.VerbatimPath)
	if !ok {
		return nil, fmt.Errorf("zizmor 의 보고서에 검사하라고 준 적 없는 파일이 나와요 (%s)", raw.Ident)
	}
	span := primary.Concrete.Location
	if span.StartPoint.Row < 0 || span.EndPoint.Row < span.StartPoint.Row {
		return nil, fmt.Errorf("zizmor 의 보고서에 위치가 이상한 항목이 있어요 (%s)", raw.Ident)
	}
	resource, shape := routeText(primary.Symbolic.Route.Route)
	return &located{raw: raw, folder: folder, rel: rel, primary: primary, resource: resource, shape: shape}, nil
}

// routeText writes a route as "jobs.build.steps[2].run", and once more without the indices.
func routeText(route []routeStep) (full, shape string) {
	var a, b strings.Builder
	for _, step := range route {
		switch {
		case step.Key != nil:
			if a.Len() > 0 {
				a.WriteByte('.')
				b.WriteByte('.')
			}
			a.WriteString(*step.Key)
			b.WriteString(*step.Key)
		case step.Index != nil:
			a.WriteString("[" + strconv.Itoa(*step.Index) + "]")
			b.WriteString("[]")
		}
	}
	return a.String(), b.String()
}

// severityOf maps zizmor's four words onto secgate's scale. ok is false for a word this code does not know.
// Such a finding is put at the top of zizmor's own scale: what the tool reported and secgate cannot weigh must
// stop a deploy rather than slip through as something harmless.
func severityOf(word string) (sev core.Severity, ok bool) {
	switch word {
	case "High":
		return core.SeverityHigh, true
	case "Medium":
		return core.SeverityMedium, true
	case "Low":
		return core.SeverityLow, true
	case "Informational":
		return core.SeverityInfo, true
	}
	return core.SeverityHigh, false
}

// confidenceOf maps zizmor's confidence onto secgate's words; "" for a word this code does not know.
func confidenceOf(word string) string {
	switch word {
	case "High":
		return "high"
	case "Medium":
		return "medium"
	case "Low":
		return "low"
	}
	return ""
}

// maxEvidenceNotes is how many of zizmor's remarks about other spots of the same finding are quoted.
const maxEvidenceNotes = 3

// maxResource bounds the route shown as the place of a finding (keys are the file's own text).
const maxResource = 200

// findings turns what zizmor reported about the tree's files into findings.
func findings(list []*located) []core.Finding {
	anchors := anchorsOf(list)
	out := make([]core.Finding, 0, len(list))
	for i, f := range list {
		out = append(out, finding(f, anchors[i]))
	}
	return out
}

func finding(f *located, anchor string) core.Finding {
	raw := f.raw
	text, known := auditTexts[raw.Ident]
	if !known {
		text = auditText{
			title: "GitHub Actions 설정에서 약점을 찾았어요",
			what:  "zizmor 의 설명: " + raw.Desc,
			fix:   "아래 참고 링크의 설명을 따라 고치세요.",
		}
	}
	// zizmor sorts its findings into three "personas" and by default shows only the first. All are reported
	// here, with zizmor's own word for what the other two mean.
	description := []string{text.what}
	switch raw.Determinations.Persona {
	case "Pedantic":
		description = append(description, "zizmor 는 이 결과를 pedantic 등급으로 분류해요: 당장 조치할 약점이 아닐 수 있거나, 작성자가 일부러 그렇게 정한 것으로 보이는 경우예요.")
	case "Auditor":
		description = append(description, "zizmor 는 이 결과를 auditor 등급으로 분류해요: 오탐일 가능성이 높아서 사람이 직접 확인해야 하는 경우예요.")
	}
	severity, weighed := severityOf(raw.Determinations.Severity)
	if !weighed {
		description = append(description, "zizmor 가 매긴 심각도를 secgate 가 알아보지 못해서 높음으로 봤어요.")
	}
	if raw.Ignored {
		description = append(description, "이 자리에 결과를 숨기는 \"zizmor: ignore\" 주석이 있지만 인정하지 않았어요.")
	}

	span := f.primary.Concrete.Location
	end := span.EndPoint.Row + 1
	if span.EndPoint.Column == 0 && span.EndPoint.Row > span.StartPoint.Row {
		// The span ends where the next line begins: that line is not part of it.
		end = span.EndPoint.Row
	}
	var refs []string
	if strings.HasPrefix(raw.URL, "https://") {
		refs = append(refs, raw.URL)
	}
	return core.Finding{
		Check:       checks.CIWorkflow.ID,
		ID:          raw.Ident,
		Kind:        core.KindCI,
		Severity:    severity,
		Title:       text.title + " (" + raw.Ident + ")",
		Location:    core.Location{Path: f.rel, Line: span.StartPoint.Row + 1, EndLine: end, Resource: clipRunes(f.resource, maxResource)},
		Description: strings.Join(description, " "),
		Remediation: text.fix,
		Evidence:    evidence(f),
		Refs:        refs,
		Confidence:  confidenceOf(raw.Determinations.Confidence),
		Anchor:      anchor,
	}
}

// evidence quotes what zizmor says about the spot, and about the other spots it shows with it. These remarks
// are sentences of zizmor's own. Some name a thing the file names (a permission, a context, a service, the
// scheme of an address); none quotes a value of the file (read in the source of the pinned version, where every
// such remark is built).
func evidence(f *located) string {
	parts := make([]string, 0, maxEvidenceNotes+1)
	if note := strings.TrimSpace(f.primary.Symbolic.Annotation); note != "" {
		parts = append(parts, note)
	}
	notes := 0
	for i := range f.raw.Locations {
		l := &f.raw.Locations[i]
		note := strings.TrimSpace(l.Symbolic.Annotation)
		if l == f.primary || l.Symbolic.Kind == locationHidden || note == "" {
			continue
		}
		if notes == maxEvidenceNotes {
			parts = append(parts, "…")
			break
		}
		notes++
		parts = append(parts, fmt.Sprintf("%d행: %s", l.Concrete.Location.StartPoint.Row+1, note))
	}
	return strings.Join(parts, " · ")
}

// anchorsOf gives every finding of the list an anchor: what identifies it, so that the same weakness is known
// again in the next run.
//
// The anchor is a hash of the audit, the route to the spot without its indices, and the text of the spot.
// Lines, jobs or steps added elsewhere in the file leave all three alone; a change of the spot itself makes it a
// new finding. The text never leaves this process in clear: it may hold a credential.
//
// Findings that agree in all of this (the same line written twice in one job) are told apart by their order in
// the file. Every finding therefore has an anchor of its own, and none is lost when the engine drops repeats.
func anchorsOf(list []*located) []string {
	order := make([]int, len(list))
	for i := range order {
		order[i] = i
	}
	sort.SliceStable(order, func(a, b int) bool {
		x, y := list[order[a]].primary.Concrete.Location.OffsetSpan, list[order[b]].primary.Concrete.Location.OffsetSpan
		if x.Start != y.Start {
			return x.Start < y.Start
		}
		return x.End < y.End
	})
	seen := make(map[string]int)
	anchors := make([]string, len(list))
	for _, i := range order {
		f := list[i]
		base := core.AnchorOf(strings.Join([]string{
			f.raw.Ident, f.shape, f.primary.Concrete.Feature, string(f.primary.Symbolic.FeatureKind),
		}, "\x00"))
		key := f.rel + "\x00" + base
		anchors[i] = core.AnchorOf(base + "\x00" + strconv.Itoa(seen[key]))
		seen[key]++
	}
	return anchors
}

func clipRunes(s string, max int) string {
	runes := []rune(s)
	if len(runes) <= max {
		return s
	}
	return string(runes[:max-1]) + "…"
}
