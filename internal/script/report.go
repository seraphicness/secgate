package script

import (
	"fmt"
	"regexp"
	"strings"
	"unicode/utf8"

	"go.starlark.net/starlark"

	"github.com/seraphicness/secgate/internal/core"
)

// What report() accepts. A finding that breaks one of these rules is not repaired: the script that made it
// fails (gap.script-finding), so that a broken rule shows up instead of a quietly altered finding.
const (
	maxRuleID      = 64
	maxTitle       = 300
	maxDescription = 2000
	maxRemediation = 1200
	maxEvidence    = 800
	maxAnchor      = 1000
	maxRef         = 300
	maxListItems   = 12
	maxLine        = 10_000_000
)

var (
	ruleID  = regexp.MustCompile(`^[a-z][a-z0-9]*(?:[_-][a-z0-9]+)*$`)
	cweID   = regexp.MustCompile(`^CWE-[1-9][0-9]{0,4}$`)
	refURL  = regexp.MustCompile(`^https?://[^\s]+$`)
	reasons = map[string]bool{"": true, "high": true, "medium": true, "low": true}
)

// reportKinds are the kinds a script may give a finding. The kinds that stand for a scanner of another sort
// (vuln, dast, redteam, posture, coverage) are not offered: a rule over the files of a tree finds none of them.
var reportKinds = map[core.Kind]bool{
	core.KindSAST: true, core.KindIaC: true, core.KindCI: true, core.KindConfig: true, core.KindSecret: true,
	core.KindSupplyChain: true, core.KindGap: true,
}

// findingError is a call of report() that the host refused.
type findingError struct{ msg string }

func (e *findingError) Error() string { return e.msg }

func refuse(format string, args ...any) error {
	return &findingError{msg: "report(): " + fmt.Sprintf(format, args...)}
}

// textArg checks one text of a finding.
func textArg(name, v string, max int, newline, required bool) error {
	if required && strings.TrimSpace(v) == "" {
		return refuse("%s 가 비어 있어요", name)
	}
	if !cleanText(v, newline) {
		return refuse("%s 에 제어 문자나 UTF-8 이 아닌 바이트가 있어요", name)
	}
	if n := utf8.RuneCountInString(v); n > max {
		return refuse("%s 가 %d자를 넘어요 (%d자)", name, max, n)
	}
	return nil
}

// stringList reads an optional list of strings, each of which must match pattern.
func stringList(name string, v starlark.Value, pattern *regexp.Regexp, max int) ([]string, error) {
	if v == nil || v == starlark.None {
		return nil, nil
	}
	var items []starlark.Value
	switch seq := v.(type) {
	case *starlark.List:
		for i := 0; i < seq.Len(); i++ {
			items = append(items, seq.Index(i))
		}
	case starlark.Tuple:
		items = seq
	default:
		return nil, refuse("%s 는 문자열 목록이어야 해요", name)
	}
	if len(items) > maxListItems {
		return nil, refuse("%s 는 %d개까지예요", name, maxListItems)
	}
	out := make([]string, 0, len(items))
	for _, item := range items {
		s, ok := starlark.AsString(item)
		if !ok {
			return nil, refuse("%s 는 문자열 목록이어야 해요", name)
		}
		if len(s) > max || !cleanText(s, false) || !pattern.MatchString(s) {
			return nil, refuse("%s 의 값 %q 를 쓸 수 없어요", name, shown(s, 60))
		}
		out = append(out, s)
	}
	return out, nil
}

// makeFinding turns the arguments of one report() call into a finding of the check script.custom. visible
// says whether a path is a file the script can see: a finding may only point at one.
func makeFinding(script string, args starlark.Tuple, kwargs []starlark.Tuple, visible func(string) bool) (core.Finding, error) {
	if len(args) > 0 {
		return core.Finding{}, refuse("인자에는 모두 이름을 붙여 주세요 (예: id=\"...\")")
	}
	var (
		id, severity, title, path, kind    string
		description, remediation, evidence string
		anchor, confidence                 string
		line, endLine                      int
		cwe, refs                          starlark.Value
	)
	if err := starlark.UnpackArgs("report", args, kwargs,
		"id", &id, "severity", &severity, "title", &title,
		"path?", &path, "line?", &line, "end_line?", &endLine, "kind?", &kind,
		"description?", &description, "remediation?", &remediation, "evidence?", &evidence,
		"anchor?", &anchor, "confidence?", &confidence, "cwe?", &cwe, "refs?", &refs,
	); err != nil {
		return core.Finding{}, &findingError{msg: err.Error()}
	}
	if len(id) > maxRuleID || !ruleID.MatchString(id) {
		return core.Finding{}, refuse("id %q 는 영어 소문자·숫자로 시작해 '-' '_' 로 이은 %d자 이하의 이름이어야 해요", shown(id, 80), maxRuleID)
	}
	sev := core.Severity(severity)
	if !sev.Valid() {
		return core.Finding{}, refuse("severity 는 critical · high · medium · low · info 중 하나여야 해요")
	}
	k := core.KindSAST
	if kind != "" {
		k = core.Kind(kind)
	}
	if !reportKinds[k] {
		return core.Finding{}, refuse("kind %q 는 쓸 수 없어요 (sast · iac · ci · config · secret · supply-chain · gap)", shown(kind, 40))
	}
	for _, t := range []struct {
		name, v       string
		max           int
		newline, need bool
	}{
		{"title", title, maxTitle, false, true},
		{"description", description, maxDescription, true, false},
		{"remediation", remediation, maxRemediation, true, false},
		{"evidence", evidence, maxEvidence, false, false},
	} {
		if err := textArg(t.name, t.v, t.max, t.newline, t.need); err != nil {
			return core.Finding{}, err
		}
	}
	// The anchor is never shown, only hashed into the fingerprint: any text will do, within a bound.
	if len(anchor) > maxAnchor {
		return core.Finding{}, refuse("anchor 가 %d 바이트를 넘어요", maxAnchor)
	}
	if !reasons[confidence] {
		return core.Finding{}, refuse("confidence 는 high · medium · low 중 하나여야 해요")
	}
	if path != "" && !visible(path) {
		return core.Finding{}, refuse("path %q 는 스크립트가 볼 수 있는 파일이 아니에요", shown(path, 120))
	}
	if path == "" && (line != 0 || endLine != 0) {
		return core.Finding{}, refuse("line 은 path 와 함께만 쓸 수 있어요")
	}
	if line < 0 || line > maxLine || endLine < 0 || endLine > maxLine {
		return core.Finding{}, refuse("line · end_line 은 0 이상 %d 이하여야 해요", maxLine)
	}
	if endLine != 0 && (line == 0 || endLine < line) {
		return core.Finding{}, refuse("end_line 은 line 보다 작을 수 없어요")
	}
	cwes, err := stringList("cwe", cwe, cweID, 12)
	if err != nil {
		return core.Finding{}, err
	}
	links, err := stringList("refs", refs, refURL, maxRef)
	if err != nil {
		return core.Finding{}, err
	}
	fid := script + "." + id
	if k == core.KindGap {
		fid = "gap." + fid
	}
	f := core.Finding{
		Check: CheckCustom.ID, ID: fid, Kind: k, Severity: sev, Title: title,
		Location:    core.Location{Path: path, Line: line, EndLine: endLine},
		Description: description, Remediation: remediation, Evidence: evidence,
		Refs: links, CWE: cwes, Confidence: confidence,
	}
	if anchor != "" {
		f.Anchor = core.AnchorOf(anchor)
	}
	if path == "" {
		// A finding about the whole tree is told apart from the script's other findings by its rule alone.
		f.Location.Resource = "script:" + script
	}
	return f, nil
}
