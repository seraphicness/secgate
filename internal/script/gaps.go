package script

import (
	"fmt"

	"github.com/seraphicness/secgate/internal/core"
)

// Gap findings. A script that did not run to its end, and a file a script asked for and was not given, are
// holes in the examination: what was not looked at cannot be called clean.
const (
	// A script that could not be read (missing, too large, not UTF-8, in the examined tree without
	// permission).
	gapScriptUnreadable = "gap.script-unreadable"
	// A script that ended with an error: a syntax error, a run-time error, fail(), no check(), a module that
	// could not be loaded, a host function that stopped abnormally.
	gapScriptError = "gap.script-error"
	// A script that reached one of its limits (steps, time, sizes, counts).
	gapScriptLimit = "gap.script-limit"
	// A script that called report() with a finding the host does not accept.
	gapScriptFinding = "gap.script-finding"

	// A file a script asked for that was above the read bound.
	gapFileTooLarge = "gap.script-file-too-large"
	// A file a script asked for that could not be read.
	gapFileUnreadable = "gap.script-file-unreadable"
	// A file a script asked to have decoded that is not valid in the format.
	gapFileUndecodable = "gap.script-file-undecodable"
	// A file that was not shown to scripts at all because its name cannot be repeated in a finding.
	gapFileName = "gap.script-file-name"
)

// gap records a gap about a file once per script run and key.
func (st *state) gap(id string, loc core.Location, key, title string) {
	if st.gapSeen[id+"|"+key] {
		return
	}
	st.gapSeen[id+"|"+key] = true
	st.gaps = append(st.gaps, core.Finding{
		Check: CheckCustom.ID, ID: id, Kind: core.KindGap, Severity: core.SeverityMedium,
		Title:    title,
		Location: loc,
		Description: "사용자 스크립트 " + st.name + " 가 이 파일을 검사하지 못했어요. 이 파일에 있는 문제는 " +
			"스크립트가 보고하지 않았을 수 있어요.",
		Remediation: "파일이 너무 크면 나누거나 설정의 exclude 로 범위에서 빼 주세요. 형식이 잘못된 파일이면 고쳐 주세요.",
		Anchor:      core.AnchorOf(st.name + "|" + key),
	})
}

// failureGap is the finding of a script that did not run to its end. It is rated high: none of the script's
// rule was carried out to the end, so the whole rule is unproven for this tree.
func failureGap(script, file string, f *Failure) core.Finding {
	id := gapScriptError
	title := "사용자 스크립트 " + script + " 가 오류로 끝나서 끝까지 검사하지 못했어요"
	remediation := "스크립트의 오류를 고쳐 주세요. 스크립트 폴더에서 같은 스크립트를 작은 저장소에 돌려 보면 재현할 수 있어요."
	switch f.Kind {
	case FailLimit:
		id = gapScriptLimit
		title = "사용자 스크립트 " + script + " 가 실행 한도를 넘어서 끝까지 검사하지 못했어요"
		remediation = "스크립트가 보는 파일을 패턴으로 좁히거나, 설정 providers.script 의 한도를 늘려 주세요."
	case FailFinding:
		id = gapScriptFinding
		title = "사용자 스크립트 " + script + " 가 받아들일 수 없는 문제를 보고해서 멈췄어요"
		remediation = "report() 의 인자를 규칙에 맞게 고쳐 주세요 (제목은 한 줄, 정해진 길이 이하, 제어 문자 없음, " +
			"path 는 스크립트가 볼 수 있는 파일)."
	case FailHost:
		title = "사용자 스크립트 " + script + " 를 실행하던 secgate 함수가 비정상 종료했어요"
		remediation = "secgate 의 결함이에요. 스크립트와 함께 알려 주세요."
	}
	return core.Finding{
		Check: CheckCustom.ID, ID: id, Kind: core.KindGap, Severity: core.SeverityHigh,
		Title:    title,
		Location: core.Location{Resource: "script:" + script},
		Description: fmt.Sprintf("스크립트 파일 %s 의 check() 가 끝까지 돌지 않았어요. 그 전에 보고한 문제는 남겼지만, "+
			"검사하지 못한 부분의 문제는 보고되지 않았을 수 있어요.", shown(file, 120)),
		Evidence:    shown(f.Msg, 600),
		Remediation: remediation,
	}
}

// unreadableGap is the finding of a script that could not be read or may not be run.
func unreadableGap(script, file, why string) core.Finding {
	return core.Finding{
		Check: CheckCustom.ID, ID: gapScriptUnreadable, Kind: core.KindGap, Severity: core.SeverityHigh,
		Title:    "사용자 스크립트 " + script + " 를 읽지 못해서 실행하지 않았어요",
		Location: core.Location{Resource: "script:" + script},
		Description: fmt.Sprintf("설정에 적힌 스크립트 파일 %s 를 실행하지 않았어요: %s. 이 스크립트의 규칙은 검사되지 않았어요.",
			shown(file, 120), shown(why, 300)),
		Remediation: "설정 providers.script 의 dir 와 scripts 가 가리키는 파일이 있는지, 크기와 인코딩(UTF-8)이 맞는지 확인해 주세요.",
	}
}
