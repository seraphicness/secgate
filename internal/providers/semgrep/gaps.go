package semgrep

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/seraphicness/secgate/internal/checks"
	"github.com/seraphicness/secgate/internal/core"
)

// The gaps this provider reports. A gap is not a weakness: it is something that was to be examined and was not
// (core.KindGap). It is judged like any other finding, because what was not examined cannot be called clean.
const (
	// gapSkipped: Semgrep says it passed over a file (paths.skipped).
	gapSkipped = "gap.sast-skipped"
	// gapPartial: Semgrep examined a file only in part — it could not parse some of it, or a rule ran out of
	// time or memory on it (errors).
	gapPartial = "gap.sast-partial"
	// gapTooLarge: a source file above engine.MaxFileBytes, which secgate does not hand over.
	gapTooLarge = "gap.sast-too-large"
	// gapUnreadable: a source file secgate could not read.
	gapUnreadable = "gap.sast-unreadable"
	// gapName: a file whose name secgate does not hand over (control characters, invalid UTF-8, a backslash).
	gapName = "gap.sast-name"
	// gapLink: a symbolic link in the tree. Neither the engine's walk nor the copy follows it.
	gapLink = "gap.sast-link"
	// gapUncovered: source files of an extension that no rule of the run examined.
	gapUncovered = "gap.sast-uncovered"
	// gapRuleSkipped: a rule Semgrep did not run (skipped_rules).
	gapRuleSkipped = "gap.sast-rule-skipped"
	// gapWarning: a warning of Semgrep that names no file.
	gapWarning = "gap.sast-scanner-warning"
	// gapCut: more findings than one result keeps.
	gapCut = "gap.sast-findings-cut"
)

// maxListed bounds how many gaps of one kind are listed one by one; the rest are summed up in one.
const maxListed = 200

// maxFindings bounds how many findings one run reports. Beyond it one gap says how many were left out.
const maxFindings = 5000

func gap(id string, where core.Location, anchor, title, description, remediation string) core.Finding {
	return core.Finding{
		Check:       checks.SASTCode.ID,
		ID:          id,
		Kind:        core.KindGap,
		Severity:    core.SeverityHigh,
		Title:       title,
		Location:    where,
		Description: description,
		Remediation: remediation,
		Anchor:      anchor,
		Confidence:  "high",
	}
}

const excludeHint = "쓰지 않는 파일이면 지우거나 secgate.yml 의 exclude 에 넣어 주세요."

func skippedGap(rel, reason, details string) core.Finding {
	desc := fmt.Sprintf("Semgrep 이 이 파일을 건너뛰었다고 알렸어요 (이유: %s).", clean(reason, 80))
	if details != "" {
		desc += " Semgrep 의 설명: " + clean(details, 300)
	}
	desc += " 이 파일의 코드는 정적 분석을 거치지 않았어요."
	return gap(gapSkipped, core.Location{Path: rel}, "skipped",
		"Semgrep 이 파일을 건너뛰어 정적 분석을 하지 못했어요: "+rel, desc,
		"파일이 바이너리·생성물이 아닌지 확인해 주세요. "+excludeHint)
}

// partialGap sums up what went wrong on one file: kinds are Semgrep's error types, rules the rules involved.
func partialGap(rel string, kinds, rules []string, firstLine int) core.Finding {
	sort.Strings(kinds)
	sort.Strings(rules)
	desc := "Semgrep 이 이 파일을 끝까지 분석하지 못했어요 (오류 종류: " + strings.Join(limit(kinds, 8), ", ") + ")."
	if len(rules) > 0 {
		desc += " 영향을 받은 규칙: " + strings.Join(limit(rules, 8), ", ") + "."
	}
	if firstLine > 0 {
		desc += " 처음 문제가 난 곳은 " + strconv.Itoa(firstLine) + "번째 줄이에요."
	}
	desc += " 분석하지 못한 부분에 있는 약점은 보고되지 않았을 수 있어요."
	return gap(gapPartial, core.Location{Path: rel, Line: firstLine}, "partial",
		"Semgrep 이 파일의 일부를 분석하지 못했어요: "+rel, desc,
		"문법 오류라면 고쳐 주세요. 시간·메모리 초과라면 providers.semgrep.ruleTimeout 을 늘리거나 파일을 나눠 주세요. "+excludeHint)
}

func tooLargeGap(rel string, size int64, bound int64) core.Finding {
	return gap(gapTooLarge, core.Location{Path: rel}, "too-large",
		"소스 파일이 너무 커서 정적 분석을 하지 않았어요: "+rel,
		fmt.Sprintf("파일 크기가 %d 바이트로, secgate 가 한 파일에서 읽는 한도(%d 바이트)를 넘어요. Semgrep 에 넘기지 않았어요.", size, bound),
		"생성된 파일이면 저장소에서 빼 주세요. "+excludeHint)
}

func unreadableGap(rel string, err error) core.Finding {
	return gap(gapUnreadable, core.Location{Path: rel}, "unreadable",
		"소스 파일을 읽지 못해 정적 분석을 하지 않았어요: "+rel,
		fmt.Sprintf("secgate 가 이 파일을 읽지 못했어요 (%s). Semgrep 에 넘기지 않았어요.", clean(err.Error(), 300)),
		"파일을 읽을 수 있는 상태인지 확인해 주세요. "+excludeHint)
}

// nameGap names the file by an escaped form of its path: the name itself is what could not be shown.
func nameGap(rel string) core.Finding {
	shown := escapePath(rel)
	return gap(gapName, core.Location{Resource: shown}, core.AnchorOf(rel),
		"이름에 쓸 수 없는 글자가 있는 파일이라 정적 분석을 하지 않았어요: "+shown,
		"파일 이름에 제어 문자, 방향 제어 문자, UTF-8 이 아닌 바이트나 역슬래시가 있어요. 보고서에 그대로 옮기면 읽는 사람을 속일 수 있는 이름이라 Semgrep 에 넘기지 않았어요.",
		"파일 이름을 바꿔 주세요.")
}

func linkGap(rel string) core.Finding {
	return gap(gapLink, core.Location{Path: rel}, "link",
		"링크나 특수 파일이라 정적 분석을 하지 않았어요: "+rel,
		"이 경로는 일반 파일이 아니에요 (심볼릭 링크, Windows 연결 지점, 장치·파이프 같은 특수 파일). secgate 는 검사 대상 밖으로 나갈 수 있는 링크를 따라가지 않아요. 링크가 가리키는 곳이 저장소 안의 파일이면 그 파일은 따로 검사돼요. 저장소 밖을 가리키면 그 내용은 검사되지 않았어요.",
		"링크 대신 실제 파일을 두거나, 쓰지 않는 링크면 지워 주세요. "+excludeHint)
}

func uncoveredGap(ext string, paths []string, total int) core.Finding {
	shown := limit(paths, 5)
	desc := fmt.Sprintf("확장자가 %s 인 소스 파일 %d개를 이번에 실행한 규칙이 하나도 보지 않았어요 (예: %s). 이 언어의 코드는 정적 분석을 거치지 않았어요.",
		ext, total, strings.Join(shown, ", "))
	return gap(gapUncovered, core.Location{Resource: "extension " + ext}, "ext:"+ext,
		"어떤 Semgrep 규칙도 보지 않은 언어의 파일이 있어요: "+ext, desc,
		"이 언어를 보는 규칙을 providers.semgrep.rules 에 더해 주세요. 정적 분석이 필요 없는 파일이라고 판단했다면 providers.semgrep.allowUncovered 에 확장자를 적어 주세요.")
}

func ruleSkippedGap(rule, details string) core.Finding {
	return gap(gapRuleSkipped, core.Location{Resource: "rule " + rule}, "rule:"+rule,
		"Semgrep 이 규칙을 실행하지 않았어요: "+rule,
		"Semgrep 이 이 규칙을 건너뛰었다고 알렸어요. 이 규칙이 찾는 약점은 검사되지 않았어요. Semgrep 의 설명: "+clean(details, 300),
		"규칙이 이 Semgrep 버전에서 쓸 수 있는 형식인지 확인해 주세요.")
}

func warningGap(kind, message string) core.Finding {
	return gap(gapWarning, core.Location{Resource: "semgrep"}, core.AnchorOf(kind+"\x00"+message),
		"Semgrep 이 파일을 지목하지 않은 경고를 냈어요",
		"Semgrep 이 경고를 냈는데 어느 파일에 대한 것인지 말하지 않아요. 검사가 빠짐없이 됐다고 할 수 없어요. 종류: "+clean(kind, 80)+". 내용: "+clean(message, 400),
		"경고 내용을 확인해 주세요.")
}

func cutGap(left int) core.Finding {
	return gap(gapCut, core.Location{Resource: "semgrep"}, "cut",
		fmt.Sprintf("Semgrep 이 찾은 문제가 너무 많아 %d개는 적지 않았어요", left),
		fmt.Sprintf("한 번의 실행에서 문제를 %d개까지만 적어요. 나머지 %d개는 결과에 없어요.", maxFindings, left),
		"먼저 적힌 문제를 고친 뒤 다시 실행해 주세요.")
}

func limit(list []string, n int) []string {
	if len(list) <= n {
		return list
	}
	out := append([]string{}, list[:n]...)
	return append(out, fmt.Sprintf("외 %d개", len(list)-n))
}

// clean makes text from a tool or a rule fit to stand in a finding: one line, no control characters (ANSI
// escapes and Unicode direction controls included), at most max runes. It never lengthens text except by the
// one ellipsis that marks a cut.
func clean(s string, max int) string {
	out := make([]rune, 0, min(len(s), 4*max))
	space := false
	for _, r := range s {
		if r == utf8.RuneError || unsafeRune(r) || unicode.IsSpace(r) {
			// Whitespace and anything that is not shown run together into one space.
			space = len(out) > 0
			continue
		}
		if space {
			out = append(out, ' ')
			space = false
		}
		out = append(out, r)
		if len(out) > max {
			break
		}
	}
	if max < 1 {
		return ""
	}
	if len(out) > max {
		out = append(out[:max-1], '…')
	}
	return string(out)
}

// unsafeRune reports characters that must not reach a report: controls (C0, C1, DEL), format characters
// (direction controls, zero-width characters), and the line and paragraph separators.
func unsafeRune(r rune) bool {
	return unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || r == '\u2028' || r == '\u2029'
}

// usableName reports whether a repository-relative path can be handed to Semgrep and repeated in a finding as
// it is.
func usableName(rel string) bool {
	if !utf8.ValidString(rel) || strings.ContainsRune(rel, '\\') {
		return false
	}
	for _, r := range rel {
		if unsafeRune(r) {
			return false
		}
	}
	return true
}

// escapePath shows a path whose name is not usable: unsafe characters and invalid bytes as \x.. or \u.....
func escapePath(rel string) string {
	var b strings.Builder
	for i := 0; i < len(rel) && b.Len() < 300; {
		r, size := utf8.DecodeRuneInString(rel[i:])
		switch {
		case r == utf8.RuneError && size <= 1:
			fmt.Fprintf(&b, `\x%02x`, rel[i])
		case r == '\\':
			b.WriteString(`\\`)
		case unsafeRune(r):
			if r < 0x100 {
				fmt.Fprintf(&b, `\x%02x`, r)
			} else {
				fmt.Fprintf(&b, `\u%04x`, r)
			}
		default:
			b.WriteRune(r)
		}
		i += size
	}
	return b.String()
}
