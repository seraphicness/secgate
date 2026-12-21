package semgrep

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/seraphicness/secgate/internal/checks"
	"github.com/seraphicness/secgate/internal/core"
)

// severities maps Semgrep's words onto secgate's scale. ERROR, WARNING and INFO are the three a rule
// traditionally declares; CRITICAL to LOW are the newer words. INVENTORY and EXPERIMENT mark rules that are not
// meant to report weaknesses; their matches are kept, at info, so that nothing a rule says is dropped.
var severities = map[string]core.Severity{
	"CRITICAL": core.SeverityCritical,
	"ERROR":    core.SeverityHigh, "HIGH": core.SeverityHigh,
	"WARNING": core.SeverityMedium, "MEDIUM": core.SeverityMedium,
	"INFO": core.SeverityLow, "LOW": core.SeverityLow,
	"INVENTORY": core.SeverityInfo, "EXPERIMENT": core.SeverityInfo,
}

var cweID = regexp.MustCompile(`^CWE-[0-9]{1,6}\b`)

// reading is the interpretation of one report.
type reading struct {
	st     *stage
	rules  *ruleSet
	honor  bool
	canary *canaryCheck

	findings []core.Finding
	gaps     []core.Finding
	scanned  map[string]bool
	skipped  map[string]bool
	partial  map[string]bool
	ignored  int // findings Semgrep marked as suppressed in the tree (reported unless honoured)
	cut      int

	content map[string][]byte // staged files read back for anchors, by path
	ordinal map[string]int
}

// interpret turns a report into findings and gaps. An error means the run does not count.
func interpret(out *output, st *stage, rules *ruleSet, c *canary, honor bool) (*reading, error) {
	r := &reading{
		st: st, rules: rules, honor: honor, canary: newCanaryCheck(c),
		scanned: make(map[string]bool), skipped: make(map[string]bool), partial: make(map[string]bool),
		content: make(map[string][]byte), ordinal: make(map[string]int),
	}
	if err := r.errors(out); err != nil {
		return r, err
	}
	if err := r.paths(out); err != nil {
		return r, err
	}
	for _, s := range out.SkippedRules {
		r.gaps = append(r.gaps, ruleSkippedGap(clean(*s.RuleID, 200), *s.Details))
	}
	for i := range out.Results {
		if err := r.match(&out.Results[i]); err != nil {
			return r, err
		}
	}
	if why := r.canary.verdict(); why != "" {
		return r, errors.New(why)
	}
	if r.cut > 0 {
		r.gaps = append(r.gaps, cutGap(r.cut))
	}
	return r, nil
}

// paths accounts for every path Semgrep says it scanned or skipped.
func (r *reading) paths(out *output) error {
	for _, p := range out.Paths.Scanned {
		rel, canary, ok := r.st.relOf(p)
		if !ok {
			return fmt.Errorf("Semgrep 이 넘기지 않은 경로를 검사했다고 해요: %s", clean(p, 200))
		}
		if canary {
			r.canary.scanned[rel] = true
			continue
		}
		r.scanned[rel] = true
	}
	var skipped []core.Finding
	for _, s := range out.Paths.Skipped {
		rel, canary, ok := r.st.relOf(*s.Path)
		if !ok {
			return fmt.Errorf("Semgrep 이 넘기지 않은 경로를 건너뛰었다고 해요: %s", clean(*s.Path, 200))
		}
		if canary {
			if rel == r.canary.c.ignored && *s.Reason == "semgrepignore_patterns_match" {
				continue
			}
			if strings.HasSuffix(rel, ".py") {
				r.canary.fail("심어 둔 파일 %s 를 Semgrep 이 건너뛰었어요 (%s)", rel, clean(*s.Reason, 60))
			}
			continue
		}
		if r.honor && *s.Reason == "semgrepignore_patterns_match" {
			// The tree's own ignore file, honoured on purpose: counted in a note, not reported.
			r.skipped[rel] = true
			continue
		}
		if r.skipped[rel] {
			continue
		}
		r.skipped[rel] = true
		if r.partial[rel] && *s.Reason == "analysis_failed_parser_or_internal_error" {
			// Already reported, with Semgrep's errors, as a file examined in part.
			continue
		}
		details := ""
		if s.Details != nil {
			details = *s.Details
		}
		skipped = append(skipped, skippedGap(rel, *s.Reason, details))
	}
	r.gaps = append(r.gaps, bounded(skipped)...)
	return nil
}

// errors sorts Semgrep's errors: those about one file become one gap per file; the rest stop the run.
func (r *reading) errors(out *output) error {
	type partial struct {
		kinds, rules map[string]bool
		line         int
	}
	perFile := make(map[string]*partial)
	for _, e := range out.Errors {
		kind, _ := errorKind(e.Type)
		where := ""
		if e.Path != nil {
			where = *e.Path
		} else if len(e.Spans) > 0 {
			where = *e.Spans[0].File
		}
		message := ""
		if e.Message != nil {
			message = *e.Message
		}
		switch {
		case fileErrors[kind] || kind == "SemgrepWarning" && where != "" && *e.Level != "error":
		case kind == "SemgrepWarning" && *e.Level != "error":
			r.gaps = append(r.gaps, warningGap(kind, message))
			continue
		default:
			return fmt.Errorf("Semgrep 이 검사를 끝까지 하지 못했어요 (%s): %s", kind, clean(message, 400))
		}
		if where == "" {
			return fmt.Errorf("Semgrep 이 어느 파일인지 말하지 않는 오류를 냈어요 (%s): %s", kind, clean(message, 400))
		}
		rel, canary, ok := r.st.relOf(where)
		if !ok {
			return fmt.Errorf("Semgrep 이 넘기지 않은 경로에 대한 오류를 냈어요: %s", clean(where, 200))
		}
		if canary {
			r.canary.fail("심어 둔 파일 %s 에서 Semgrep 이 오류를 냈어요 (%s)", rel, kind)
			continue
		}
		r.partial[rel] = true
		p := perFile[rel]
		if p == nil {
			p = &partial{kinds: map[string]bool{}, rules: map[string]bool{}}
			perFile[rel] = p
		}
		p.kinds[kind] = true
		if e.RuleID != nil {
			p.rules[clean(*e.RuleID, 200)] = true
		}
		for _, s := range e.Spans {
			if l := *s.Start.Line; p.line == 0 || l < p.line {
				p.line = l
			}
		}
	}
	files := make([]string, 0, len(perFile))
	for rel := range perFile {
		files = append(files, rel)
	}
	sort.Strings(files)
	var gaps []core.Finding
	for _, rel := range files {
		p := perFile[rel]
		gaps = append(gaps, partialGap(rel, keys(p.kinds), keys(p.rules), p.line))
	}
	r.gaps = append(r.gaps, bounded(gaps)...)
	return nil
}

func keys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// match turns one result into a finding.
func (r *reading) match(m *match) error {
	rule := *m.CheckID
	rel, canary, ok := r.st.relOf(*m.Path)
	if !ok {
		return fmt.Errorf("Semgrep 이 넘기지 않은 경로에서 문제를 찾았다고 해요: %s", clean(*m.Path, 200))
	}
	if rule == canaryRuleID {
		if !canary {
			return fmt.Errorf("확인용 규칙이 검사 대상 파일 %s 에서 걸렸어요", rel)
		}
		if *m.Start.Line != 1 {
			r.canary.fail("심어 둔 파일 %s 에서 확인용 규칙이 %d번째 줄에 걸렸어요", rel, *m.Start.Line)
		}
		r.canary.reported[rel]++
		return nil
	}
	if !r.rules.ids[rule] {
		return fmt.Errorf("Semgrep 이 실행하지 않은 규칙 %q 의 결과를 냈어요", clean(rule, 200))
	}
	if canary {
		// A configured rule that also matches the planted files: that says nothing about the tree.
		return nil
	}
	if !r.scanned[rel] {
		return fmt.Errorf("Semgrep 이 검사했다고 하지 않은 파일 %s 에서 문제를 찾았다고 해요", rel)
	}
	e := m.Extra
	if e.IsIgnored != nil && *e.IsIgnored {
		r.ignored++
		if r.honor {
			return nil
		}
	}
	md, err := readMetadata(e.Metadata)
	if err != nil {
		return err
	}
	anchor, err := r.anchor(rel, rule, m.Start.offset(), m.End.offset())
	if err != nil {
		return err
	}
	if len(r.findings) >= maxFindings {
		r.cut++
		return nil
	}
	f := core.Finding{
		Check:      checks.SASTCode.ID,
		ID:         rule,
		Kind:       core.KindSAST,
		Severity:   severities[*e.Severity],
		Title:      "정적 분석 규칙 " + rule + " 에 걸린 코드가 있어요",
		Location:   core.Location{Path: rel, Line: *m.Start.Line, EndLine: *m.End.Line},
		Confidence: md.confidence,
		Anchor:     anchor,
	}
	desc := clean(*e.Message, 1200)
	if len(md.owasp) > 0 {
		desc += " (OWASP: " + clean(strings.Join(limit(md.owasp, 4), "; "), 300) + ")"
	}
	if e.IsIgnored != nil && *e.IsIgnored {
		desc += " 코드에 이 문제를 숨기는 nosemgrep 주석이 있지만, 정책이 검사 대상 안의 예외를 인정하지 않아서 보고해요."
	}
	if *e.Severity == "INVENTORY" || *e.Severity == "EXPERIMENT" {
		desc += " 규칙의 심각도가 " + *e.Severity + " 라서 정보로만 적어요."
	}
	if r.st.transcoded[rel] != "" {
		desc += " 이 파일은 " + string(r.st.transcoded[rel]) + " 로 저장돼 있어서 UTF-8 로 바꾼 사본을 검사했어요."
	}
	f.Description = desc
	for _, c := range md.cwe {
		if id := cweID.FindString(strings.TrimSpace(c)); id != "" {
			f.CWE = append(f.CWE, id)
		}
	}
	for _, ref := range md.refs {
		ref = strings.TrimSpace(ref)
		if (strings.HasPrefix(ref, "https://") || strings.HasPrefix(ref, "http://")) && len(ref) <= 300 && clean(ref, 300) == ref && !strings.ContainsAny(ref, " <>\"") {
			f.Refs = append(f.Refs, ref)
		}
	}
	r.findings = append(r.findings, f)
	return nil
}

// anchor identifies a finding without its line number: a hash of the rule, the matched text, and how many
// earlier matches of the same rule on the same text the file has. The text never leaves the process.
func (r *reading) anchor(rel, rule string, start, end int) (string, error) {
	data, ok := r.content[rel]
	if !ok {
		var err error
		data, err = os.ReadFile(filepath.Join(r.st.dir, r.st.copy, filepath.FromSlash(rel)))
		if err != nil {
			return "", fmt.Errorf("검사한 사본 %s 를 다시 읽지 못했어요: %w", rel, err)
		}
		r.content[rel] = data
	}
	if start < 0 || end < start || end > len(data) {
		return "", fmt.Errorf("Semgrep 이 알린 위치(%d–%d 바이트)가 파일 %s (%d 바이트) 밖이에요", start, end, rel, len(data))
	}
	base := core.AnchorOf(rule + "\x00" + string(data[start:end]))
	key := rel + "\x00" + base
	n := r.ordinal[key]
	r.ordinal[key] = n + 1
	return core.AnchorOf(base + "\x00" + strconv.Itoa(n)), nil
}

// uncovered lists, per extension, the source files of the copy that Semgrep neither scanned nor skipped: no
// rule of the run was for their language. Extensions the configuration allows are left to a note.
func (r *reading) uncovered(allowed map[string]bool) (gaps []core.Finding, allowedCount int, other int) {
	byExt := make(map[string][]string)
	for rel := range r.st.files {
		if r.scanned[rel] || r.skipped[rel] {
			continue
		}
		if !isSource(rel) {
			other++
			continue
		}
		ext := extOf(rel)
		if allowed[ext] {
			allowedCount++
			continue
		}
		byExt[ext] = append(byExt[ext], rel)
	}
	exts := make([]string, 0, len(byExt))
	for ext := range byExt {
		exts = append(exts, ext)
	}
	sort.Strings(exts)
	for _, ext := range exts {
		list := byExt[ext]
		sort.Strings(list)
		gaps = append(gaps, uncoveredGap(ext, list, len(list)))
	}
	return gaps, allowedCount, other
}
