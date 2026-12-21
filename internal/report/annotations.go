package report

import (
	"io"
	"strconv"
	"strings"

	"github.com/seraphicness/secgate/internal/policy"
)

// Workflow annotations: lines a step prints for the runner of GitHub Actions, which shows them on the run and
// on the lines of a pull request.
//
//	::error file={name},line={line},endLine={endLine},title={title}::{message}
//
// (GitHub Docs, "Workflow commands for GitHub Actions"; ::warning and ::notice have the same form.)
//
// What makes a line a command is where it starts and what separates its parts, so untrusted text is kept
// out of both: every line begins with the renderer's own "::error ", "::warning " or "::notice ", and every
// value is cleaned to one line and then escaped exactly as GitHub's toolkit does it (actions/toolkit,
// packages/core/src/command.ts: escapeData for the message, escapeProperty for a property). After that a
// value holds no line end, a property holds no "," and no ":", and "%" cannot be read as one of the
// runner's escapes. Each line is a complete command of the "::" form, so the runner does not go on to look
// for the legacy "##[" form in it (actions/runner, ActionCommandManager.cs); clean breaks that sequence up
// all the same.

// cmdValue is a value that has been escaped for a workflow command.
type cmdValue string

// commandData escapes the message of a command (toolkit: escapeData).
func commandData(cleaned line) cmdValue {
	return cmdValue(strings.NewReplacer("%", "%25", "\r", "%0D", "\n", "%0A").Replace(string(cleaned)))
}

// commandProperty escapes the value of a property (toolkit: escapeProperty).
func commandProperty(cleaned line) cmdValue {
	return cmdValue(strings.NewReplacer("%", "%25", "\r", "%0D", "\n", "%0A", ":", "%3A", ",", "%2C").Replace(string(cleaned)))
}

// annotationKind is the command of an annotation. Its values are the three the runner knows.
type annotationKind string

const (
	kindError   annotationKind = "error"
	kindWarning annotationKind = "warning"
	kindNotice  annotationKind = "notice"
)

// annotationKindOf maps what the gate does with a finding to the kind of its annotation: what stops the
// deploy is an error, a warning is a warning, what is only recorded is a notice. A finding that an exception
// or the baseline took out of the judgement gets no annotation (ok is false); the summary lists it.
func annotationKindOf(o policy.Outcome) (kind annotationKind, ok bool) {
	switch outcomeClass(o) {
	case policy.OutcomeWarn:
		return kindWarning, true
	case policy.OutcomeRecord:
		return kindNotice, true
	case policy.OutcomeIgnored, policy.OutcomeBaselined:
		return "", false
	}
	return kindError, true
}

// annotation is one line before it is written.
type annotation struct {
	kind    annotationKind
	file    line // a clean path in the repository, or ""
	line    int
	endLine int
	title   line
	message line
}

func (a annotation) String() string {
	var props []string
	if a.file != "" {
		props = append(props, "file="+string(commandProperty(a.file)))
		if a.line >= 1 {
			props = append(props, "line="+strconv.Itoa(a.line))
			if a.endLine >= a.line {
				props = append(props, "endLine="+strconv.Itoa(a.endLine))
			}
		}
	}
	if a.title != "" {
		props = append(props, "title="+string(commandProperty(a.title)))
	}
	command := "::" + string(a.kind)
	if len(props) > 0 {
		command += " " + strings.Join(props, ",")
	}
	return command + "::" + string(commandData(a.message)) + "\n"
}

// AnnotationReport says what Annotations wrote.
type AnnotationReport struct {
	// Written is how many lines were written, the line about what was left out included.
	Written int
	// Total is how many annotations there are to make; Omitted is how many of them were not written.
	Total   int
	Omitted int
}

// DefaultAnnotations is how many annotations a caller should ask for when it has no number of its own. GitHub
// shows only a limited number of annotations per step and kind; its documentation does not say how many (10
// is the number its users report), so the number is the caller's to give.
const DefaultAnnotations = 10

// Annotations writes at most max workflow annotations, most important first:
//
//  1. the reasons the gate could not judge (errors);
//  2. the checks that did not happen as they were supposed to (errors, or warnings for an optional provider);
//  3. the findings: what stops the deploy as errors, warnings as warnings, what is only recorded as notices,
//     each group most severe first (sortDecisions).
//
// All errors come before all warnings, and those before all notices. When there are more than max, the last
// line says how many were left out; it has the kind of the most important one left out. Nothing is written
// for max below 1.
//
// A finding in a file of the repository is attached to its line. Any other finding (an image, an address, a
// cloud resource) is written without a file, with its place in the message.
func Annotations(w io.Writer, in Input, max int) (AnnotationReport, error) {
	v := in.viewOf()
	var all []annotation

	if v.noDecision {
		all = append(all, annotation{kind: kindError, title: "secgate: 판정이 없어요", message: "판정 결과가 전달되지 않았어요. 판정하지 못한 것은 통과가 아니에요."})
	}
	for _, e := range v.errors {
		message := clean(e, showReason, 0)
		if message == "" {
			message = "오류의 내용이 비어 있어요"
		}
		all = append(all, annotation{kind: kindError, title: "secgate: 판정하지 못했어요", message: message})
	}
	for i := range v.problems {
		p := &v.problems[i]
		kind := kindError
		if p.Outcome == policy.OutcomeWarn {
			kind = kindWarning
		}
		message := clean(p.Reason, showReason, 0)
		if message == "" {
			message = "까닭이 적혀 있지 않아요"
		}
		if detail := clean(p.Detail, showEvidence, 0); detail != "" {
			message += " — " + detail
		}
		all = append(all, annotation{kind: kind, title: "secgate: 검사가 되지 않았어요 (" + clean(p.Provider, showName, 0) + ")", message: message})
	}

	var findings []*policy.FindingDecision
	if in.Decision != nil {
		for i := range in.Decision.Findings {
			if _, ok := annotationKindOf(in.Decision.Findings[i].Outcome); ok {
				findings = append(findings, &in.Decision.Findings[i])
			}
		}
	}
	sortByOutcome(findings)
	for _, fd := range findings {
		kind, _ := annotationKindOf(fd.Outcome)
		f := &fd.Finding
		a := annotation{
			kind:  kind,
			title: "secgate: " + severityText(fd.Severity) + " " + clean(f.ID, showID, 0),
		}
		message := clean(f.Title, showTitle, 0)
		if message == "" {
			message = "제목이 없는 문제예요"
		}
		if path, ok := repoFile(f); ok {
			a.file, a.line, a.endLine = path, f.Location.Line, f.Location.EndLine
		} else if where := clean(f.Location.String(), showWhere, 0); where != "" {
			message += " — 위치: " + where
		}
		if reason := clean(fd.Reason, showEvidence, 0); reason != "" {
			message += " — " + reason
		}
		a.message = message
		all = append(all, a)
	}
	// Errors, then warnings, then notices; inside each kind the order above stays.
	ordered := make([]annotation, 0, len(all))
	for _, kind := range []annotationKind{kindError, kindWarning, kindNotice} {
		for _, a := range all {
			if a.kind == kind {
				ordered = append(ordered, a)
			}
		}
	}

	report := AnnotationReport{Total: len(ordered)}
	if max < 1 {
		report.Omitted = len(ordered)
		return report, nil
	}
	shown := ordered
	if len(ordered) > max {
		shown = ordered[:max-1]
		left := ordered[max-1:]
		report.Omitted = len(left)
		shown = append(shown[:len(shown):len(shown)], annotation{
			kind:    left[0].kind,
			title:   "secgate: 주석을 다 달지 못했어요",
			message: "주석 " + number(len(ordered)) + "건 가운데 " + number(len(left)) + "건은 달지 않았어요. 중요한 것부터 달았어요. 전체 목록은 작업 요약(job summary)과 결과 파일에 있어요.",
		})
	}
	var b strings.Builder
	for _, a := range shown {
		b.WriteString(a.String())
	}
	report.Written = len(shown)
	_, err := io.WriteString(w, b.String())
	return report, err
}
