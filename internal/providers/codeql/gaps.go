package codeql

import (
	"fmt"
	"sort"
	"strings"

	"github.com/seraphicness/secgate/internal/checks"
	"github.com/seraphicness/secgate/internal/core"
)

// The gaps this provider reports. A gap is not a weakness: it is code that was to be examined and was not
// (core.KindGap). It is judged like any other finding, because what was not examined cannot be called clean.
const (
	// gapUnsupported: code in a language CodeQL has no extractor for.
	gapUnsupported = "gap.language-unsupported"
	// gapNeedsBuild: code in a language the pinned extractor can only read by running a build, and the
	// configuration does not allow one.
	gapNeedsBuild = "gap.language-needs-build"
	// gapNeedsProgram: code in a language whose extractor needs a program of the machine that was not given.
	gapNeedsProgram = "gap.language-needs-program"
	// gapExtractionFailed: CodeQL could not make a database of the language (or not in time, or too large).
	gapExtractionFailed = "gap.extraction-failed"
	// gapNotExtracted: a file of an examined language that CodeQL does not list among the files it extracted.
	gapNotExtracted = "gap.file-not-extracted"
	// gapExtractionErrors: files CodeQL read with errors or warnings — examined in part.
	gapExtractionErrors = "gap.extraction-errors"
	// gapToolNotice: anything else CodeQL reported about its run as a warning or an error.
	gapToolNotice = "gap.tool-notice"
	// gapResultsCut: results beyond providers.codeql.maxResults.
	gapResultsCut = "gap.results-cut"
)

const excludeHint = "이 언어를 일부러 검사하지 않기로 했다면 secgate.yml 의 providers.codeql.skipLanguages 에 적어 주세요 (결과의 메모에 남아요)."

// gap builds a finding for something that was not examined.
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

func langWhere(l language) core.Location { return core.Location{Resource: "codeql:" + l.Name} }

// example names a few of the files, for the reader.
func example(files []string) string {
	sorted := append([]string(nil), files...)
	sort.Strings(sorted)
	n := min(len(sorted), 5)
	shownList := make([]string, n)
	for i := range n {
		shownList[i] = shown(sorted[i], 120)
	}
	s := strings.Join(shownList, ", ")
	if len(sorted) > n {
		s += fmt.Sprintf(" 외 %d개", len(sorted)-n)
	}
	return s
}

func unsupportedGap(l language, files []string) core.Finding {
	return gap(gapUnsupported, langWhere(l), l.Name,
		fmt.Sprintf("CodeQL 이 분석하지 못하는 %s 코드가 있어요 (파일 %d개)", l.Display, len(files)),
		fmt.Sprintf("CodeQL 에는 %s 를 읽는 분석기가 없어서 이 코드는 정적 분석되지 않았어요. 예: %s", l.Display, example(files)),
		"이 언어를 분석하는 다른 도구(예: semgrep)가 sast.code 를 맡게 해 주세요. "+excludeHint)
}

func needsBuildGap(l language, files []string) core.Finding {
	return gap(gapNeedsBuild, langWhere(l), l.Name,
		fmt.Sprintf("%s 코드는 빌드를 실행해야 분석할 수 있어서 검사하지 않았어요 (파일 %d개)", l.Display, len(files)),
		fmt.Sprintf("고정된 CodeQL 은 %s 를 빌드 없이(build-mode none) 읽지 못해요. 빌드를 하면 검사하는 저장소의 빌드 스크립트가 실행되므로 기본으로는 하지 않아요. 예: %s", l.Display, example(files)),
		"빌드를 실행해도 된다면 providers.codeql.buildModes."+l.Name+": autobuild 와 필요한 프로그램(hostPrograms)을 적어 주세요. "+excludeHint)
}

func needsProgramGap(l language, files []string, program, why string) core.Finding {
	return gap(gapNeedsProgram, langWhere(l), l.Name,
		fmt.Sprintf("%s 코드를 분석하는 데 필요한 프로그램(%s)이 없어서 검사하지 않았어요 (파일 %d개)", l.Display, program, len(files)),
		fmt.Sprintf("CodeQL 의 %s 분석기는 이 컴퓨터의 %s 를 실행해야 해요. %s 예: %s", l.Display, program, why, example(files)),
		"providers.codeql.hostPrograms 에 "+program+" 를 적고, 그 프로그램을 PATH 에서 찾을 수 있게 해 주세요. "+excludeHint)
}

func extractionFailedGap(l language, files []string, why string) core.Finding {
	return gap(gapExtractionFailed, langWhere(l), l.Name,
		fmt.Sprintf("CodeQL 이 %s 코드를 읽지 못했어요 (파일 %d개)", l.Display, len(files)),
		fmt.Sprintf("CodeQL 데이터베이스를 만들지 못해서 이 언어는 분석되지 않았어요. 이유: %s 예: %s", why, example(files)),
		"CodeQL 의 로그를 확인해 주세요. "+excludeHint)
}

// notExtractedGaps compares the files of a language with what CodeQL says it extracted.
func notExtractedGaps(l language, expected []string, extracted map[string]bool) []core.Finding {
	var missing []string
	for _, rel := range expected {
		if !extracted[rel] {
			missing = append(missing, rel)
		}
	}
	sort.Strings(missing)
	var out []core.Finding
	for i, rel := range missing {
		if i == maxListed {
			out = append(out, gap(gapNotExtracted, langWhere(l), l.Name+"|more",
				fmt.Sprintf("CodeQL 이 읽지 않은 %s 파일이 %d개 더 있어요", l.Display, len(missing)-maxListed),
				"목록이 길어서 하나씩 적지 않았어요. 이 파일들은 분석되지 않았어요.",
				"CodeQL 이 왜 이 파일들을 건너뛰었는지 확인해 주세요."))
			break
		}
		out = append(out, gap(gapNotExtracted, core.Location{Path: rel}, l.Name,
			fmt.Sprintf("CodeQL 이 읽지 않은 %s 파일이에요: %s", l.Display, shown(rel, maxShownPath)),
			"CodeQL 이 추출한 파일 목록에 이 파일이 없어요. 크기가 크거나, 생성된 파일로 보이거나, 문법을 읽지 못한 파일은 분석기가 아무 말 없이 건너뛰어요. 이 파일의 약점은 보고되지 않아요.",
			"파일이 실제 코드라면 왜 건너뛰었는지 확인해 주세요. 쓰지 않는 파일이면 지우거나 secgate.yml 의 exclude 에 넣어 주세요."))
	}
	return out
}
