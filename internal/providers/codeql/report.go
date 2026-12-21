package codeql

import (
	"encoding/json"
	"fmt"
	"net/url"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"unicode"

	"github.com/seraphicness/secgate/internal/checks"
	"github.com/seraphicness/secgate/internal/core"
)

// srcRoot is the base CodeQL gives every path below the source root.
const srcRoot = "%SRCROOT%"

// Bounds of what is repeated from the report.
const (
	maxShownMessage = 600
	maxShownPath    = 300
	maxFlowSteps    = 6
	maxListed       = 200
)

var (
	cweTag    = regexp.MustCompile(`^external/cwe/cwe-0*([0-9]{1,6})$`)
	lineHash  = regexp.MustCompile(`^[0-9a-f]{1,64}:[0-9]{1,9}$`)
	ruleIDPat = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_./-]{0,199}$`)
)

// ruleInfo is what this provider takes from a rule's description.
type ruleInfo struct {
	name             string
	tags             []string
	securitySeverity string
	problemSeverity  string
	precision        string
	defaultLevel     string
}

func ruleOf(d descriptor) (ruleInfo, error) {
	ri := ruleInfo{}
	if d.ShortDescription != nil {
		ri.name = d.ShortDescription.Text
	}
	if d.DefaultConfiguration != nil {
		ri.defaultLevel = d.DefaultConfiguration.Level
	}
	str := func(key string, into *string) error {
		raw, ok := d.Properties[key]
		if !ok {
			return nil
		}
		if err := json.Unmarshal(raw, into); err != nil {
			return fmt.Errorf("규칙 %s 의 %s 가 문자열이 아니에요", shown(d.ID, 80), key)
		}
		return nil
	}
	for key, into := range map[string]*string{"security-severity": &ri.securitySeverity, "problem.severity": &ri.problemSeverity, "precision": &ri.precision} {
		if err := str(key, into); err != nil {
			return ri, err
		}
	}
	if raw, ok := d.Properties["tags"]; ok {
		if err := json.Unmarshal(raw, &ri.tags); err != nil {
			return ri, fmt.Errorf("규칙 %s 의 tags 가 문자열 목록이 아니에요", shown(d.ID, 80))
		}
	}
	return ri, nil
}

// severityOf rates a result. CodeQL's "security-severity" is a CVSS-like score from 0.0 to 10.0 that GitHub
// turns into a level with the cut-offs of CVSS; the same is done here. A rule without a usable score is rated
// by its "problem.severity" (error: high, warning: medium, recommendation: low); a rule with neither is high —
// nobody rated it, which is not the same as harmless.
func severityOf(ri ruleInfo) core.Severity {
	if ri.securitySeverity != "" {
		if score, err := strconv.ParseFloat(strings.TrimSpace(ri.securitySeverity), 64); err == nil && score >= 0 && score <= 10 {
			return core.SeverityFromCVSS(score)
		}
	}
	switch ri.problemSeverity {
	case "error":
		return core.SeverityHigh
	case "warning":
		return core.SeverityMedium
	case "recommendation":
		return core.SeverityLow
	}
	return core.SeverityHigh
}

// confidenceOf turns CodeQL's precision into the finding's confidence ("" when the rule gives none).
func confidenceOf(precision string) string {
	switch precision {
	case "very-high", "high":
		return "high"
	case "medium":
		return "medium"
	case "low":
		return "low"
	}
	return ""
}

// cwes lists the CWE ids of a rule's tags, as "CWE-78".
func cwes(tags []string) []string {
	var out []string
	for _, t := range tags {
		if m := cweTag.FindStringSubmatch(strings.ToLower(t)); m != nil {
			out = append(out, "CWE-"+m[1])
		}
	}
	return out
}

// place turns a SARIF location into a repository-relative path and line. ok is false when the location is not
// a file below the source root (an absolute address, another base, a path that climbs out).
func place(l *location) (rel string, line, end int, ok bool) {
	if l == nil || l.PhysicalLocation == nil || l.PhysicalLocation.ArtifactLocation == nil {
		return "", 0, 0, false
	}
	a := l.PhysicalLocation.ArtifactLocation
	if a.URIBaseID != srcRoot {
		return "", 0, 0, false
	}
	u, err := url.Parse(a.URI)
	if err != nil || u.Scheme != "" || u.Host != "" || u.RawQuery != "" || u.Fragment != "" {
		return "", 0, 0, false
	}
	rel = u.Path
	if !safeRel(rel) || len(rel) > 4096 {
		return "", 0, 0, false
	}
	if r := l.PhysicalLocation.Region; r != nil {
		if r.StartLine > 0 {
			line = r.StartLine
		}
		if r.EndLine >= line {
			end = r.EndLine
		}
	}
	return rel, line, end, true
}

// converted is what one report gives the result.
type converted struct {
	findings []core.Finding
	// extracted lists the files CodeQL says it extracted, by repository-relative path.
	extracted map[string]bool
	// canaryFound is set when the planted canary was reported as expected.
	canaryFound bool
	// informational counts notifications that report nothing missing (level note or none).
	informational int
	srcDir        string
}

// convert turns a report for one language into findings and gaps. canaryDir is the folder of the planted
// canary (its results are not findings), canaryRule the rule that must report it, srcDir the directory CodeQL
// read (left out of the text of messages, where it says nothing to the reader).
func convert(log *sarifLog, lang language, canaryDir, canaryRule string, maxResults int, srcDir string) (*converted, error) {
	run := &log.Runs[0]
	out := &converted{extracted: map[string]bool{}, srcDir: srcDir}
	rules := make(map[string]ruleInfo, len(run.Tool.Driver.Rules))
	index := make([]string, len(run.Tool.Driver.Rules))
	for i, d := range run.Tool.Driver.Rules {
		ri, err := ruleOf(d)
		if err != nil {
			return nil, err
		}
		rules[d.ID] = ri
		index[i] = d.ID
	}
	if !*run.Invocations[0].ExecutionSuccessful {
		return nil, fmt.Errorf("CodeQL 이 %s 분석을 끝까지 하지 못했다고 보고했어요 (executionSuccessful: false)", lang.Display)
	}

	inCanary := func(rel string) bool { return canaryDir != "" && strings.HasPrefix(rel, canaryDir+"/") }
	var dropped int
	for i := range run.Results {
		r := &run.Results[i]
		id := r.RuleID
		if id == "" && r.Rule != nil {
			id = r.Rule.ID
		}
		if id == "" && r.RuleIndex != nil && *r.RuleIndex >= 0 && *r.RuleIndex < len(index) {
			id = index[*r.RuleIndex]
		}
		if !ruleIDPat.MatchString(id) {
			return nil, fmt.Errorf("SARIF 결과 %d번째의 규칙 이름을 읽을 수 없어요", i+1)
		}
		ri, known := rules[id]
		if !known {
			return nil, fmt.Errorf("SARIF 결과가 보고서에 없는 규칙 %s 를 가리켜요", id)
		}
		if len(r.Locations) == 0 {
			return nil, fmt.Errorf("SARIF 결과(%s)에 위치가 없어요", id)
		}
		rel, line, end, ok := place(&r.Locations[0])
		if ok && inCanary(rel) {
			if id == canaryRule {
				out.canaryFound = true
			}
			continue
		}
		if len(out.findings) >= maxResults {
			dropped++
			continue
		}
		f := core.Finding{
			Check:       checks.SASTCode.ID,
			ID:          id,
			Kind:        core.KindSAST,
			Severity:    severityOf(ri),
			Title:       title(ri, id, lang),
			Description: out.text(r.Message.Text),
			Remediation: "CodeQL 규칙 " + id + " 의 설명을 보고, 신뢰할 수 없는 입력이 위험한 곳에 닿지 않게 고쳐 주세요. 오탐이면 secgate.yml 의 policy.ignore 에 이유와 만료일을 적어 예외로 두세요.",
			CWE:         cwes(ri.tags),
			Confidence:  confidenceOf(ri.precision),
			Evidence:    flow(r),
		}
		if ok {
			f.Location = core.Location{Path: rel, Line: line, EndLine: end}
		} else {
			f.Location = core.Location{Resource: "검사한 트리 밖의 위치"}
		}
		if h := r.PartialFingerprints["primaryLocationLineHash"]; lineHash.MatchString(h) {
			f.Anchor = "line:" + h
		}
		out.findings = append(out.findings, f)
	}
	if dropped > 0 {
		out.findings = append(out.findings, gap(gapResultsCut, core.Location{Resource: "codeql:" + lang.Name}, lang.Name,
			fmt.Sprintf("CodeQL %s 결과 가운데 %d건을 결과에 넣지 못했어요", lang.Display, dropped),
			fmt.Sprintf("결과가 providers.codeql.maxResults(%d건)를 넘어서 나머지 %d건은 결과 파일에 들어가지 않았어요. 빠진 결과는 확인되지 않은 것으로 봐야 해요.", maxResults, dropped),
			"providers.codeql.maxResults 를 늘리거나, 먼저 보고된 문제를 고쳐 결과 수를 줄여 주세요."))
	}
	out.notifications(run, lang)
	return out, nil
}

// title is the finding's one-line name: the rule's short description, then the rule id.
func title(ri ruleInfo, id string, lang language) string {
	name := shown(ri.name, 160)
	if name == "" {
		return "CodeQL " + lang.Display + ": " + id
	}
	return "CodeQL " + lang.Display + ": " + name + " (" + id + ")"
}

// flow is a short account of the first code flow: where the data came from and where it went.
func flow(r *result) string {
	if len(r.CodeFlows) == 0 || len(r.CodeFlows[0].ThreadFlows) == 0 {
		return ""
	}
	steps := r.CodeFlows[0].ThreadFlows[0].Locations
	var parts []string
	for i, s := range steps {
		if len(steps) > maxFlowSteps && i == maxFlowSteps-1 {
			parts = append(parts, fmt.Sprintf("…(%d단계 생략)", len(steps)-maxFlowSteps))
			s = steps[len(steps)-1]
		} else if len(steps) > maxFlowSteps && i >= maxFlowSteps-1 {
			continue
		}
		rel, line, _, ok := place(s.Location)
		if !ok {
			parts = append(parts, "(트리 밖)")
			continue
		}
		parts = append(parts, shown(rel, 120)+":"+strconv.Itoa(line))
	}
	if len(parts) == 0 {
		return ""
	}
	return "데이터 흐름: " + strings.Join(parts, " → ")
}

// notifications turns what CodeQL says about its own run into gaps. A notification's level, when absent, is
// "warning" (SARIF 2.1.0, 3.58.6).
func (c *converted) notifications(run *sarifRun, lang language) {
	var errorFiles, warnFiles, errorText, warnText []string
	errorCount, warnCount := 0, 0
	type other struct{ id, level, message string }
	var others []other
	for _, n := range run.Invocations[0].ToolExecutionNotifications {
		id := ""
		if n.Descriptor != nil {
			id = n.Descriptor.ID
		}
		level := n.Level
		if level == "" {
			level = "warning"
		}
		_, suffix, _ := strings.Cut(id, "/")
		switch {
		case suffix == "diagnostics/successfully-extracted-files":
			for i := range n.Locations {
				if rel, _, _, ok := place(&n.Locations[i]); ok {
					c.extracted[rel] = true
				}
			}
		case suffix == "diagnostics/extraction-errors" && level != "note" && level != "none":
			errorCount++
			errorFiles = appendFiles(errorFiles, n)
			errorText = c.appendText(errorText, n)
		case suffix == "diagnostics/extraction-warnings" && level != "note" && level != "none":
			warnCount++
			warnFiles = appendFiles(warnFiles, n)
			warnText = c.appendText(warnText, n)
		case level == "note" || level == "none":
			c.informational++
		default:
			others = append(others, other{id, level, c.text(n.Message.Text)})
		}
	}
	where := core.Location{Resource: "codeql:" + lang.Name}
	if errorCount > 0 {
		c.findings = append(c.findings, gap(gapExtractionErrors, where, lang.Name+"|errors",
			fmt.Sprintf("CodeQL 이 %s 코드를 읽다가 오류를 %d번 냈어요", lang.Display, errorCount),
			"오류가 난 파일은 일부만 분석됐을 수 있어요. 그 부분의 약점은 보고되지 않아요."+listed(" 파일: ", errorFiles)+listed(" CodeQL 의 말: ", errorText),
			"CodeQL 이 읽지 못한 문법이나 빠진 의존성이 있는지 확인해 주세요."))
	}
	if warnCount > 0 {
		f := gap(gapExtractionErrors, where, lang.Name+"|warnings",
			fmt.Sprintf("CodeQL 이 %s 코드를 읽으며 경고를 %d번 냈어요", lang.Display, warnCount),
			"경고가 난 파일은 일부가 분석되지 않았을 수 있어요."+listed(" 파일: ", warnFiles)+listed(" CodeQL 의 말: ", warnText),
			"경고 내용을 확인해 주세요.")
		f.Severity = core.SeverityMedium
		c.findings = append(c.findings, f)
	}
	sort.Slice(others, func(i, j int) bool { return others[i].id < others[j].id })
	for i, o := range others {
		if i == maxListed {
			break
		}
		f := gap(gapToolNotice, where, lang.Name+"|"+o.id+"|"+strconv.Itoa(i),
			fmt.Sprintf("CodeQL 이 %s 분석에 대해 알린 문제가 있어요: %s", lang.Display, shown(o.id, 120)),
			"CodeQL 의 알림("+o.level+"): "+o.message+" 분석이 완전하지 않았을 수 있어요.",
			"알림 내용을 확인해 주세요. 의존성을 찾지 못한 경우라면 빌드 모드를 바꾸는 것(providers.codeql.buildModes)도 방법이지만, 그러면 검사하는 저장소의 빌드 스크립트가 실행돼요.")
		if o.level != "error" {
			f.Severity = core.SeverityMedium
		}
		c.findings = append(c.findings, f)
	}
}

// text prepares a message of CodeQL for a finding: the directory it read is left out of it, the rest shown.
func (c *converted) text(s string) string {
	if c.srcDir != "" {
		for _, dir := range []string{c.srcDir, filepath.ToSlash(c.srcDir)} {
			s = strings.ReplaceAll(s, dir+"/", "")
			s = strings.ReplaceAll(s, dir+`\`, "")
			s = strings.ReplaceAll(s, dir, "(소스 폴더)")
		}
	}
	return shown(s, maxShownMessage)
}

// appendText keeps the first few distinct messages of a kind of notification.
func (c *converted) appendText(list []string, n notification) []string {
	if len(list) >= 3 {
		return list
	}
	msg := shown(c.text(n.Message.Text), 200)
	if msg == "" || slices.Contains(list, msg) {
		return list
	}
	return append(list, msg)
}

func appendFiles(list []string, n notification) []string {
	for i := range n.Locations {
		if len(list) >= 10 {
			return list
		}
		if rel, _, _, ok := place(&n.Locations[i]); ok {
			list = append(list, shown(rel, 120))
		}
	}
	return list
}

func listed(prefix string, list []string) string {
	if len(list) == 0 {
		return ""
	}
	return prefix + strings.Join(list, ", ")
}

// shown prepares text from the report or the tree for a finding: one line, no control characters and none of
// the characters that change the direction or the look of a line, a bounded length.
func shown(s string, max int) string {
	var b strings.Builder
	n := 0
	space := false
	for _, r := range s {
		if n >= max-1 {
			b.WriteRune('…')
			break
		}
		switch {
		case unicode.IsSpace(r):
			space = n > 0
			continue
		case r == unicode.ReplacementChar, unicode.IsControl(r), unicode.Is(unicode.Cf, r), !unicode.IsPrint(r):
			r = '?'
		}
		if space {
			b.WriteRune(' ')
			n++
			space = false
		}
		b.WriteRune(r)
		n++
	}
	return b.String()
}
