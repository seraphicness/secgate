package zizmor

import (
	"fmt"
	"sort"
	"strings"

	"github.com/seraphicness/secgate/internal/checks"
	"github.com/seraphicness/secgate/internal/core"
	"github.com/seraphicness/secgate/internal/engine"
)

// The gaps this provider reports. A gap is not a weakness: it is something that was to be examined and was not
// (core.KindGap). It is judged like any other finding, because what was not examined cannot be called clean.
const (
	// gapUnreadable: a file zizmor should examine that could not be read. zizmor never saw it.
	gapUnreadable = "gap.ci-unreadable"
	// gapUnparsed: a file zizmor could not load. It examines nothing of such a file.
	gapUnparsed = "gap.ci-unparsed"
	// gapUnexamined: a file that may well be in use and that zizmor was not given or passed over.
	gapUnexamined = "gap.ci-unexamined"
	// gapPartial: a file about which a part of zizmor said that it could not do all of its work.
	gapPartial = "gap.ci-partial"
	// gapScannerWarning: something in zizmor's log that secgate does not know the meaning of.
	gapScannerWarning = "gap.scanner-warning"
)

// gap builds a finding for something that was not examined. path is empty when no file can be named.
func gap(id, path, anchor, title, description, remediation string) core.Finding {
	return core.Finding{
		Check:       checks.CIWorkflow.ID,
		ID:          id,
		Kind:        core.KindGap,
		Severity:    core.SeverityHigh,
		Title:       title,
		Location:    core.Location{Path: path},
		Description: description,
		Remediation: remediation,
		Anchor:      anchor,
		Confidence:  "high",
	}
}

// outOfScope is the advice for a file that is not what its name suggests.
const outOfScope = "쓰지 않는 파일이라면 지우거나 secgate.yml 의 exclude 에 넣어 주세요."

func unreadableGap(in input, tooLarge bool) core.Finding {
	why := "이 파일을 열 수 없었어요(권한이 없거나 읽는 중 오류)."
	fix := "검사를 실행하는 계정이 읽을 수 있게 권한을 고쳐 주세요. " + outOfScope
	if tooLarge {
		why = fmt.Sprintf("이 파일은 %d MiB 를 넘어서 읽지 않았어요.", engine.MaxFileBytes>>20)
		fix = "이런 파일이 이렇게 클 이유가 없다면 줄이거나 나눠 주세요. " + outOfScope
	}
	return gap(gapUnreadable, in.rel, "",
		"읽을 수 없어서 검사하지 못했어요: "+in.rel,
		fmt.Sprintf("%s 이름과 위치로 보면 %s 인데, zizmor 가 내용을 보지 못했어요.", why, in.kind.korean()),
		fix)
}

// Why zizmor could not load a file.
const (
	unparsedEncoding = iota // not UTF-8
	unparsedSyntax          // not valid YAML
	unparsedSchema          // YAML, but not what its place says it is
	unparsedModel           // passes the schema and still cannot be loaded; zizmor stops the whole run at it
)

// unparsedGap reports a file zizmor could not load. detail is zizmor's own message, bom whether the file starts
// with a UTF-8 byte order mark.
func unparsedGap(in input, why int, detail string, bom bool) core.Finding {
	kind := in.kind.korean()
	var description, fix string
	switch why {
	case unparsedEncoding:
		description = fmt.Sprintf("이 파일(%s)은 UTF-8 로 저장돼 있지 않아요(예: UTF-16). zizmor 는 UTF-8 이 아닌 파일을 읽지 못해요.", kind)
		fix = "파일을 BOM 없는 UTF-8 로 다시 저장해 주세요. " + outOfScope
	case unparsedSyntax:
		description = fmt.Sprintf("zizmor 가 이 파일(%s)을 YAML 로 읽지 못했어요%s. zizmor 는 이런 파일을 경고 한 줄만 남기고 건너뛰어요.", kind, told(detail))
		fix = "YAML 문법 오류를 고쳐 주세요. " + outOfScope
		if bom {
			description += " 이 파일은 UTF-8 BOM(바이트 순서 표시)으로 시작하는데, zizmor 는 BOM 이 있는 파일을 읽지 못해요."
			fix = "파일을 BOM 없는 UTF-8 로 다시 저장해 주세요. " + outOfScope
		}
	case unparsedSchema:
		description = fmt.Sprintf("이 파일은 이름과 위치로 보면 %s 인데 내용이 그 형식에 맞지 않아요(비어 있거나, 꼭 있어야 할 항목이 없거나, 다른 용도의 YAML)%s. zizmor 는 이런 파일을 경고 한 줄만 남기고 건너뛰어요.", kind, told(detail))
		fix = fmt.Sprintf("형식에 맞게 고쳐 주세요. %s 이 아닌 파일이라면 다른 위치로 옮기거나 secgate.yml 의 exclude 에 넣어 주세요.", kind)
	default:
		description = fmt.Sprintf("zizmor 가 이 파일(%s)을 읽어 들이다가 오류로 멈췄어요%s. 이 파일을 빼고 나머지를 다시 검사했어요.", kind, told(detail))
		fix = "오류가 가리키는 부분을 GitHub 문서의 형식에 맞게 고쳐 주세요. " + outOfScope
	}
	return gap(gapUnparsed, in.rel, "",
		"해석하지 못해서 검사하지 못했어요: "+in.rel,
		description+" 이 파일은 하나도 검사되지 않았어요.",
		fix)
}

// told appends a message of zizmor's to a sentence, when there is one.
func told(detail string) string {
	if detail == "" {
		return ""
	}
	return ": " + quoted(detail)
}

// nameGap reports a file that was not handed to zizmor because of its name (see unusable and lookalike).
func nameGap(u unhandled) core.Finding {
	kind := u.kind.korean()
	title := "파일 이름 때문에 검사하지 못했어요: " + u.rel
	fix := "파일 이름을 평범한 글자로 바꿔 주세요. " + outOfScope
	var description string
	switch u.why {
	case nameLookalike:
		title = "zizmor 가 검사하지 않는 이름이에요: " + u.rel
		description = fmt.Sprintf("이 파일은 대소문자를 가리지 않고 보면(또는 확장자만으로 된 이름을 인정하면) %s 의 이름·위치와 같아요. zizmor 는 이름을 글자 그대로 비교해서 이런 파일을 아무 말 없이 건너뛰어요. GitHub 이나 대소문자를 가리지 않는 파일 시스템의 러너가 이 파일을 실제로 쓰는지는 secgate 가 확인할 수 없어요.", kind)
		fix = "실제로 쓰는 파일이라면 정확한 이름과 위치(소문자 .yml·.yaml, .github/workflows 등)로 바꿔 주세요. " + outOfScope
	case nameNotUTF8:
		description = fmt.Sprintf("이 파일(%s)의 경로가 UTF-8 이 아니에요. zizmor 는 이런 경로를 만나면 실행 전체를 멈춰서, 이 파일을 빼고 검사했어요.", kind)
	case nameGit:
		description = fmt.Sprintf("이 파일(%s)의 경로에 \".git\" 과 대소문자만 다른 폴더가 있어요. 검사용 사본의 \".git\" 폴더와 겹칠 수 있어서 이 파일을 빼고 검사했어요.", kind)
	case nameNotLocal:
		description = fmt.Sprintf("이 파일(%s)의 이름은 이 운영체제에서 특별한 뜻을 가져요(예: Windows 의 NUL, CON). 검사용 사본에 같은 이름으로 둘 수 없어서 이 파일을 빼고 검사했어요.", kind)
	default:
		description = fmt.Sprintf("이 파일(%s)의 경로에 줄바꿈 같은 제어 문자나 역슬래시, 또는 zizmor 의 기록을 헷갈리게 하는 글자가 있어요. 이런 경로로는 zizmor 가 무엇을 검사했는지 확인할 수 없어서, 이 파일을 빼고 검사했어요.", kind)
	}
	return gap(gapUnexamined, u.rel, "", title, description+" 이 파일은 하나도 검사되지 않았어요.", fix)
}

// collisionGap reports a file that could not be put into the copy at its own path: the file system of the copy
// does not tell that path from one that is already there, or does not keep the name as it was written.
func collisionGap(in input) core.Finding {
	return gap(gapUnexamined, in.rel, "",
		"검사용 사본에 같은 경로로 둘 수 없어서 검사하지 못했어요: "+in.rel,
		fmt.Sprintf("이 파일(%s)을 검사용 사본에 같은 경로로 둘 수 없었어요. 사본을 두는 파일 시스템이 이 경로를 이미 있는 경로와 같은 것으로 보거나 — 대소문자만 다른 파일이나 폴더가 저장소에 또 있을 때 그래요 (예: .github 과 .GitHub) — 이름을 적힌 그대로 두지 않아요. 이 파일은 하나도 검사되지 않았어요.", in.kind.korean()),
		"대소문자만 다른 파일·폴더가 있으면 하나를 지우거나 이름을 바꿔 주세요. 없으면 파일 이름을 그대로 두는 파일 시스템에서 검사해 주세요.")
}

// passedOverGap reports a file zizmor was given and did not take up.
func passedOverGap(in input) core.Finding {
	return gap(gapUnexamined, in.rel, "",
		"zizmor 가 읽지 않아서 검사하지 못했어요: "+in.rel,
		fmt.Sprintf("이 파일(%s)을 zizmor 에 주었는데, zizmor 의 기록에 이 파일을 읽어 들였다는 말이 없어요. 이 파일은 하나도 검사되지 않았어요.", in.kind.korean()),
		"파일 이름과 위치가 맞는지 확인해 주세요. "+outOfScope)
}

// auditFailedGap reports a file on which an audit of zizmor's returned an error. zizmor stops the whole run
// there, so the file was taken out and the rest examined again.
func auditFailedGap(in input, audit, detail string) core.Finding {
	return gap(gapUnexamined, in.rel, "",
		"zizmor 의 검사가 오류로 멈춰서 검사하지 못했어요: "+in.rel,
		fmt.Sprintf("zizmor 의 %s 검사가 이 파일(%s)에서 오류를 내고 실행 전체를 멈췄어요%s. 이 파일을 빼고 나머지를 다시 검사했어요. 이 파일은 하나도 검사되지 않았어요.", quoted(audit), in.kind.korean(), told(detail)),
		"오류가 가리키는 부분을 고쳐 주세요. 파일에 문제가 없어 보이면 zizmor 의 버그일 수 있어요. "+outOfScope)
}

// maxComplaints is how many different complaints about one file are spelled out.
const maxComplaints = 6

// partialGap reports a file about which zizmor wrote warnings while it examined it. said holds them in the
// reader's words, as say gives them.
func partialGap(in input, said []string) core.Finding {
	counts := make(map[string]int)
	var order []string
	for _, s := range said {
		if counts[s] == 0 {
			order = append(order, s)
		}
		counts[s]++
	}
	sort.Strings(order)
	parts := make([]string, 0, maxComplaints+1)
	for i, s := range order {
		if i == maxComplaints {
			parts = append(parts, fmt.Sprintf("그 밖에 %d가지", len(order)-maxComplaints))
			break
		}
		if n := counts[s]; n > 1 {
			s += fmt.Sprintf(" (%d번)", n)
		}
		parts = append(parts, s)
	}
	return gap(gapPartial, in.rel, core.AnchorOf(strings.Join(order, "\n")),
		"일부 검사가 다 보지 못한 부분이 있어요: "+in.rel,
		fmt.Sprintf("zizmor 가 이 파일(%s)을 검사하면서 경고를 남겼어요. 경고가 난 부분은 해당 검사가 건너뛰었거나 짐작으로 판단했어요: %s", in.kind.korean(), strings.Join(parts, " · ")),
		"경고가 가리키는 부분을 고쳐 주세요 — 해석되지 않는 '${{ }}' 표현식은 GitHub 이 받아들이는 문법으로, 셸을 알 수 없다는 단계에는 'shell:' 을 적어 주세요. "+outOfScope)
}

// maxStrays is how many records nobody understood are quoted.
const maxStrays = 3

// strayGap reports records of zizmor's log that secgate does not know the meaning of. They may say that
// something was not examined; no file can be named for them.
func strayGap(strays []string) core.Finding {
	quotes := make([]string, 0, maxStrays+1)
	for i, s := range strays {
		if i == maxStrays {
			quotes = append(quotes, fmt.Sprintf("그 밖에 %d개", len(strays)-maxStrays))
			break
		}
		quotes = append(quotes, quoted(s))
	}
	return gap(gapScannerWarning, "", core.AnchorOf(strings.Join(strays, "\n")),
		fmt.Sprintf("zizmor 가 남긴 기록 가운데 뜻을 알 수 없는 것이 %d개 있어요", len(strays)),
		"zizmor 가 검사 중에 secgate 가 모르는 기록을 남겼어요. 어떤 파일의 일부를 검사하지 못했다는 뜻일 수 있어요. 파일 안의 글자가 그대로 기록에 찍혀서 생긴 줄일 수도 있어요: "+strings.Join(quotes, " · "),
		"기록에 나온 부분을 고쳐 주세요. 어떤 파일인지 알 수 없으면 zizmor 를 직접 실행해 같은 경고를 확인해 주세요.")
}

// quoted sets text that comes from a tool apart from the sentence around it.
func quoted(text string) string {
	return "«" + strings.TrimSpace(text) + "»"
}

// maxQuote bounds a message of zizmor's that is quoted to the reader.
const maxQuote = 160

// plain makes text that came out of zizmor fit for a sentence: its first line, without control characters and
// without the names of the stage's folders, bounded.
func (st *stage) plain(text string) string {
	text, _, _ = strings.Cut(text, "\n")
	for _, folder := range []string{st.copy, st.canary} {
		text = strings.ReplaceAll(text, folder+`\`, "")
		text = strings.ReplaceAll(text, folder+"/", "")
		text = strings.ReplaceAll(text, folder, "…")
	}
	text = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, text)
	return clipRunes(strings.Join(strings.Fields(text), " "), maxQuote)
}

// reason gives zizmor's own words for why it did not load a file: its message, and what its parts said about the
// file just before. The message for a file that does not match the schema is the same for every such file and
// says nothing the gap does not say itself; it is left out.
func (st *stage) reason(failure loadFailure, complaints []complaint) string {
	var parts []string
	if !failure.schema {
		parts = append(parts, st.plain(failure.detail))
	}
	for _, c := range complaints {
		parts = append(parts, st.plain(c.text))
	}
	return clipRunes(strings.Join(parts, " / "), 2*maxQuote)
}

// say puts a complaint of zizmor's about a file into the reader's words. A message whose meaning is known is
// not quoted, because it repeats a piece of the file; any other is, so that the reader can act on it.
func (st *stage) say(c complaint) string {
	if c.audit == "" {
		return "파일을 읽어 들이는 중: " + quoted(st.plain(c.text))
	}
	line, _, _ := strings.Cut(c.text, "\n")
	var meaning string
	switch {
	case strings.HasPrefix(line, "couldn't parse expression: "):
		meaning = "'${{ }}' 표현식을 해석하지 못해서 그 표현식은 건너뛰었어요"
	case strings.HasPrefix(line, "unexpected context component: "):
		meaning = "표현식 안의 컨텍스트를 해석하지 못했어요"
	case strings.HasSuffix(line, " shell not supported when evaluating usage of GITHUB_ENV"):
		meaning = "지원하지 않는 셸을 쓰는 단계라서 GITHUB_ENV·GITHUB_PATH 에 쓰는지 확인하지 못했어요"
	case strings.HasPrefix(line, "github-env: couldn't determine shell type for "):
		meaning = "단계가 어떤 셸로 실행되는지 알 수 없어서 bash 라고 짐작하고 검사했어요"
	case strings.HasPrefix(line, "image references ") && strings.HasSuffix(line, " but job has no matrix"):
		meaning = "컨테이너 이미지가 matrix 값을 가리키는데 작업에 matrix 가 없어서 이미지를 확인하지 못했어요"
	case strings.HasPrefix(line, "invalid looking GitHub repository URL: "), strings.HasPrefix(line, "invalid looking GitHub SCP target: "):
		meaning = "GitHub 저장소 주소의 모양이 올바르지 않아서 그 저장소는 확인하지 못했어요"
	default:
		meaning = quoted(st.plain(c.text))
	}
	return st.plain(c.audit) + ": " + meaning
}
