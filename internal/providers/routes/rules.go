package routes

import (
	"fmt"
	"strings"
	"unicode"

	"github.com/seraphicness/secgate/internal/core"
	"github.com/seraphicness/secgate/internal/glob"
)

// Finding ids. The rule findings name the rule of this check, not the route.
const (
	idNoRule       = "routes.no-rule"
	idGuardMissing = "routes.guard-missing"
	idRuleUnused   = "routes.rule-unused"
	idPublicAdmin  = "routes.public-admin"

	gapUnresolved  = "gap.routes-unresolved"  // a path, router or handler chain the extractor could not follow
	gapUnsupported = "gap.routes-unsupported" // a framework is declared that no extractor reads
	gapFileUnread  = "gap.routes-file-unread" // a source file that could not be read or lexed
	gapNoneFound   = "gap.routes-none-found"  // a framework with an extractor is declared and no route was found
	gapLimit       = "gap.routes-limit"       // a bound was reached
)

// matches reports whether a rule applies to a route. A rule for some methods does not apply to a route that
// answers every method: the other methods would be left undecided.
func (r rule) matches(rt Route) bool {
	if !glob.Match(r.path, rt.Path) {
		return false
	}
	if r.methods[0] == "*" {
		return true
	}
	if rt.Method == "*" {
		return false
	}
	for _, m := range r.methods {
		if m == rt.Method {
			return true
		}
	}
	return false
}

// decide returns the first rule that matches the route.
func decide(rules []rule, rt Route) (rule, bool) {
	for _, r := range rules {
		if r.matches(rt) {
			return r, true
		}
	}
	return rule{}, false
}

// proven reports whether a name of the guard appears on the route's chain.
func proven(guard map[string]bool, rt Route) bool {
	for _, g := range rt.Guards {
		if guard[g] {
			return true
		}
	}
	return false
}

// adminWords are path segments that suggest an administrative or internal surface.
var adminWords = map[string]bool{
	"internal": true, "debug": true, "manage": true, "management": true, "actuator": true, "backoffice": true,
	"staff": true, "superuser": true, "sudo": true, "ops": true, "console": true, "private": true,
}

// adminLooking reports whether a path has a segment that starts with "admin" or is one of adminWords
// (compared in lower case, path parameters ignored).
func adminLooking(path string) bool {
	for _, seg := range strings.Split(path, "/") {
		if strings.HasPrefix(seg, "{") {
			continue
		}
		s := strings.ToLower(strings.Trim(seg, "_-."))
		if strings.HasPrefix(s, "admin") || adminWords[s] {
			return true
		}
	}
	return false
}

// judge applies the rules to the routes and returns the findings.
func judge(rules []rule, guards map[string]map[string]bool, list []Route) []core.Finding {
	var out []core.Finding
	used := make([]bool, len(rules))
	for _, rt := range list {
		r, ok := decide(rules, rt)
		if !ok {
			out = append(out, routeFinding(rt, idNoRule, core.SeverityHigh,
				"접근 규칙이 없는 경로예요: "+rt.Key(),
				fmt.Sprintf("%s 경로 %s 를 누가 호출할 수 있는지 정한 규칙이 설정(providers.routes.rules)에 없어요. 규칙 없는 경로는 검사 없이 배포돼요.", rt.Framework, rt.Key()),
				"providers.routes.rules 에 이 경로를 정하는 규칙(public, authenticated, role:<이름>, guard:<이름>)을 넣어 주세요."))
			continue
		}
		used[r.index] = true
		if r.guard != "" && !proven(guards[r.guard], rt) {
			out = append(out, routeFinding(rt, idGuardMissing, core.SeverityHigh,
				fmt.Sprintf("규칙은 %s 인데 경로의 처리 사슬에서 가드 %s 를 찾지 못했어요: %s", r.access, r.guard, rt.Key()),
				fmt.Sprintf("%s 가 이 경로를 정해요. 그런데 경로에 붙은 미들웨어·레이어·추출기·의존성 어디에서도 가드 %s 의 이름(%s)이 보이지 않아요.", r, r.guard, namesOf(guards[r.guard])),
				"경로나 그 라우터에 가드를 붙여 주세요. 이미 붙어 있다면 그 이름을 providers.routes.guards."+r.guard+" 에 더해 주세요."))
		}
		if r.access == "public" && r.justification == "" && adminLooking(rt.Path) {
			out = append(out, routeFinding(rt, idPublicAdmin, core.SeverityMedium,
				"관리용으로 보이는 경로가 public 이에요: "+rt.Key(),
				fmt.Sprintf("%s 가 관리·내부용으로 보이는 경로 %s 를 누구나 호출할 수 있다고 정해요.", r, rt.Key()),
				"정말 공개해야 한다면 그 규칙에 justification 으로 사유를 적어 주세요. 아니면 접근을 좁혀 주세요."))
		}
	}
	for i, r := range rules {
		if used[i] {
			continue
		}
		out = append(out, core.Finding{
			Check: Check.ID, ID: idRuleUnused, Kind: core.KindConfig, Severity: core.SeverityLow,
			Title:       "어느 경로도 정하지 않는 규칙이에요: " + r.String(),
			Location:    core.Location{Resource: fmt.Sprintf("providers.routes.rules[%d]", r.index)},
			Description: "이 규칙에 맞는 경로가 없거나, 맞는 경로를 앞의 규칙이 모두 먼저 정해요. 경로가 없어졌거나 경로를 잘못 적었을 수 있어요.",
			Remediation: "규칙의 경로를 고치거나 규칙을 지워 주세요.",
			Anchor:      core.AnchorOf(strings.Join(r.methods, ",") + " " + r.path + " " + r.access),
			Confidence:  "high",
		})
	}
	return out
}

func routeFinding(rt Route, id string, sev core.Severity, title, description, remediation string) core.Finding {
	return core.Finding{
		Check: Check.ID, ID: id, Kind: core.KindConfig, Severity: sev,
		Title:       clean(title, 280),
		Location:    core.Location{Path: rt.File, Line: rt.Line, Resource: clean(rt.Key(), 200)},
		Description: clean(description, 1800),
		Remediation: remediation,
		Evidence:    clean(evidenceOf(rt), 700),
		Anchor:      core.AnchorOf(rt.Framework + " " + rt.Key()),
		Confidence:  "high",
	}
}

func evidenceOf(rt Route) string {
	s := "처리기: " + orDash(rt.Handler)
	if len(rt.Guards) > 0 {
		s += " · 사슬의 이름: " + strings.Join(rt.Guards, ", ")
	} else {
		s += " · 사슬의 이름: 없음"
	}
	return s
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

func namesOf(set map[string]bool) string {
	var names []string
	for n := range set {
		names = append(names, n)
	}
	sortStrings(names)
	return strings.Join(names, ", ")
}

// gapFinding turns a gap note into a finding.
func gapFinding(g gapNote) core.Finding {
	sev := core.SeverityHigh
	if g.id == gapNoneFound {
		sev = core.SeverityLow
	}
	return core.Finding{
		Check: Check.ID, ID: g.id, Kind: core.KindGap, Severity: sev,
		Title:       clean(g.title, 280),
		Location:    core.Location{Path: g.file, Line: g.line},
		Description: clean(g.detail, 1800),
		Remediation: "경로를 코드에 고정된 글자로 쓰거나, 이 경로를 따로 확인한 뒤 규칙을 적어 주세요. secgate 가 따라가지 못하는 모양이면 알려 주세요.",
		Anchor:      core.AnchorOf(g.id + " " + g.title),
		Confidence:  "high",
	}
}

// clean makes text from the tree safe to repeat in one line of a report: control, format and line-separator
// characters (ANSI escapes and bidirectional controls among them) become spaces, runs of spaces are joined,
// and the result is bounded to max runes.
func clean(s string, max int) string {
	var b strings.Builder
	space := false
	for _, r := range s {
		if r == unicode.ReplacementChar || unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || unicode.Is(unicode.Zl, r) || unicode.Is(unicode.Zp, r) || unicode.IsSpace(r) {
			space = b.Len() > 0
			continue
		}
		if space {
			b.WriteByte(' ')
			space = false
		}
		b.WriteRune(r)
		if b.Len() > 4*max+4 {
			break // enough to know the text is cut
		}
	}
	runes := []rune(b.String())
	if len(runes) <= max {
		return string(runes)
	}
	return strings.TrimSpace(string(runes[:max-1])) + "…"
}
