package zap

import (
	"fmt"
	"strings"

	"github.com/seraphicness/secgate/internal/core"
)

// The gaps this provider reports. A gap is not a weakness of the target: it is a part of the scan that did not
// happen (core.KindGap), judged like any other finding, because what was not examined cannot be called clean.
const (
	gapUnreachable   = "gap.target-unreachable"
	gapNothing       = "gap.nothing-crawled"
	gapTimeBudget    = "gap.time-budget"
	gapRequestBudget = "gap.request-budget"
	gapRuleError     = "gap.rule-error"
	gapPlanError     = "gap.plan-error"
	gapLogUnread     = "gap.log-unread"
)

func gap(check, id string, t target, anchor, title, description, remediation string) core.Finding {
	return core.Finding{
		Check:       check,
		ID:          id,
		Kind:        core.KindGap,
		Severity:    core.SeverityHigh,
		Title:       title,
		Location:    core.Location{Resource: "target:" + t.Name},
		Description: description,
		Remediation: remediation,
		Anchor:      anchor,
		Confidence:  "high",
	}
}

// scanCheck is the check a gap of the scan as a whole belongs to: the active one when the target was scanned
// actively (its passive part failed with it), else the passive one.
func scanCheck(t target) string {
	if t.Active {
		return DASTActive.ID
	}
	return DASTPassive.ID
}

// gapsFor works out, from the gate's counts and ZAP's own words, what of the scan did not happen.
func gapsFor(t target, st stats, rl runLog) []core.Finding {
	var out []core.Finding
	where := strings.Join(t.StartURLs, ", ")
	switch {
	case st.Responses == 0:
		for _, check := range checksOf(t) {
			out = append(out, gap(check, gapUnreachable, t, "",
				"실행 대상 "+t.Name+" 에 닿지 못해서 아무것도 검사하지 못했어요",
				fmt.Sprintf("대상(%s)이 요청에 한 번도 응답하지 않았어요. 보낸 요청 %d건, 응답 없음 %d건, 범위 밖이라 막은 요청 %d건이에요. 검사하지 않은 대상을 문제 없음으로 볼 수 없어요.",
					where, st.Forwarded, st.UpstreamErrors, st.OffScopeHost+st.OffScopePath),
				"대상 주소와 실행 상태, 인증서, 그리고 secgate 가 그 주소에 닿을 수 있는지 확인해 주세요."))
		}
		return out
	case st.DistinctGET <= 1:
		out = append(out, gap(scanCheck(t), gapNothing, t, "",
			"실행 대상 "+t.Name+" 에서 시작 페이지 말고는 찾은 주소가 없어요",
			fmt.Sprintf("대상은 응답했지만 크롤러가 시작 주소(%s) 밖의 주소를 하나도 찾지 못했어요 (응답한 고유 GET 주소 %d개). 링크가 JavaScript 로만 만들어지거나, 범위(경로 접두어) 밖으로만 이어지거나, 인증이 필요한 경우예요.",
				where, st.DistinctGET),
			"providers.zap.paths 와 targets 의 scope · headers 를 확인해 주세요. JavaScript 로만 그려지는 앱은 이 검사로 확인할 수 없어요."))
	}
	if len(rl.Terminated) > 0 || st.Deadline > 0 {
		jobs := strings.Join(rl.Terminated, ", ")
		if jobs == "" {
			jobs = "(없음)"
		}
		out = append(out, gap(scanCheck(t), gapTimeBudget, t, "",
			"실행 대상 "+t.Name+" 검사가 시간 제한에 걸려 끝까지 하지 못했어요",
			fmt.Sprintf("시간 제한으로 멈춘 ZAP 작업: %s. 제한 시간이 지나 프록시가 막은 요청: %d건. 남은 부분은 검사하지 않았어요.", jobs, st.Deadline),
			"providers.zap.maxDuration 을 늘리거나 providers.zap.paths 로 범위를 좁혀 주세요."))
	}
	if st.Budget > 0 {
		out = append(out, gap(scanCheck(t), gapRequestBudget, t, "",
			"실행 대상 "+t.Name+" 검사가 요청 수 한도에 걸려 끝까지 하지 못했어요",
			fmt.Sprintf("요청 %d건을 보낸 뒤 한도(limits.maxRequests)에 닿아 %d건을 막았어요. 남은 부분은 검사하지 않았어요.", t.MaxRequests, st.Budget),
			"targets."+t.Name+".limits.maxRequests 를 늘리거나 범위를 좁혀 주세요."))
	}
	for _, r := range rl.RuleErrors {
		out = append(out, gap(scanCheck(t), gapRuleError, t, r,
			"실행 대상 "+t.Name+" 검사에서 ZAP 규칙 "+r+" 이 제대로 돌지 못했어요",
			"ZAP 기록(zap.log)에 이 규칙이 건너뛰었거나 실패했다고 남았어요. 이 규칙이 찾는 약점은 확인하지 못했어요.",
			"ZAP 기록을 확인해 주세요. 규칙이 계속 실패하면 secgate 관리자에게 알려 주세요."))
	}
	if rl.PlanFailed {
		out = append(out, gap(scanCheck(t), gapPlanError, t, "",
			"실행 대상 "+t.Name+" 검사에서 ZAP 실행 계획의 일부가 실패했어요",
			"ZAP 이 계획의 작업 중 오류를 알렸어요: "+strings.Join(rl.JobErrors, " | "),
			"오류 내용을 확인해 주세요."))
	}
	if rl.LogTruncated {
		out = append(out, gap(scanCheck(t), gapLogUnread, t, "",
			"실행 대상 "+t.Name+" 검사의 ZAP 기록을 끝까지 읽지 못했어요",
			"ZAP 의 진행 출력이나 기록(zap.log)이 너무 크거나 읽을 수 없었어요. 실패한 규칙이 있었는지 확인하지 못했어요.",
			"범위를 좁혀 다시 검사해 주세요."))
	}
	return out
}

// checksOf lists the checks a target's scan was evidence for.
func checksOf(t target) []string {
	if t.Active {
		return []string{DASTPassive.ID, DASTActive.ID}
	}
	return []string{DASTPassive.ID}
}

// notesFor says what the reader of the result should know that is not a gap.
func notesFor(t target, st stats, rl runLog) []string {
	var notes []string
	if t.Active {
		var parts []string
		for _, id := range sortedIDs(activeExcluded) {
			parts = append(parts, fmt.Sprintf("%d %s", id, activeExcluded[id]))
		}
		notes = append(notes, "대상 "+t.Name+": 능동 검사에서 일부러 뺀 ZAP 규칙이에요 — "+strings.Join(parts, "; "))
	} else {
		notes = append(notes, "대상 "+t.Name+" (environment: "+t.Environment+"): 수동 검사만 했어요. 능동 검사는 authorization 과 providers.zap.active 로 허락한 staging 대상에만 해요")
	}
	if st.OffScopeHost > 0 || st.OffScopePath > 0 || st.Method > 0 {
		n := fmt.Sprintf("대상 %s: 프록시가 막은 요청 — 범위 밖 호스트 %d건, 범위 밖 경로 %d건, 허용하지 않는 메서드 %d건", t.Name, st.OffScopeHost, st.OffScopePath, st.Method)
		if len(st.RefusedOrigins) > 0 {
			shown := st.RefusedOrigins
			if len(shown) > 5 {
				shown = shown[:5]
			}
			n += " (막은 호스트: " + strings.Join(shown, ", ") + ")"
		}
		notes = append(notes, n)
	}
	if st.Truncated > 0 {
		notes = append(notes, fmt.Sprintf("대상 %s: 응답 %d건이 %d MiB 를 넘어서 잘린 채로 ZAP 에 넘겼어요", t.Name, st.Truncated, maxResponseBody>>20))
	}
	if st.Responses > 0 && st.UpstreamErrors > st.Responses {
		notes = append(notes, fmt.Sprintf("대상 %s: 요청 중 응답이 없던 것(%d건)이 응답한 것(%d건)보다 많아요", t.Name, st.UpstreamErrors, st.Responses))
	}
	if rl.OtherErrors > 0 {
		notes = append(notes, fmt.Sprintf("대상 %s: ZAP 기록에 규칙과 관계없는 오류가 %d줄 있어요", t.Name, rl.OtherErrors))
	}
	return notes
}
