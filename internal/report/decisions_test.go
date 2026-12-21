package report

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/seraphicness/secgate/internal/core"
	"github.com/seraphicness/secgate/internal/policy"
)

// The limits are the numbers of GitHub's documentation and of its API, written out: a change to one of them
// has to be made here as well, on purpose.
func TestLimitsAreGitHubs(t *testing.T) {
	for name, pair := range map[string][2]int{
		"MaxStepSummaryBytes (1 MiB per step)":           {MaxStepSummaryBytes, 1048576},
		"MaxCommentBytes (65536 characters)":             {MaxCommentBytes, 65536},
		"MinSummaryBytes":                                {MinSummaryBytes, 8192},
		"MaxSARIFUploadBytes (10 MB)":                    {MaxSARIFUploadBytes, 10000000},
		"sarifMaxRuns (20 runs per file)":                {sarifMaxRuns, 20},
		"sarifMaxResultsPerRun (25,000 results per run)": {sarifMaxResultsPerRun, 25000},
		"sarifShownResults (5,000 results are kept)":     {sarifShownResults, 5000},
		"sarifShownTags (10 tags are shown)":             {sarifShownTags, 10},
		"DefaultAnnotations":                             {DefaultAnnotations, 10},
		"MaxEntries":                                     {MaxEntries, 2000},
		"guaranteedEntries":                              {guaranteedEntries, 3},
	} {
		if pair[0] != pair[1] {
			t.Errorf("%s is %d, want %d", name, pair[0], pair[1])
		}
	}
	if sarifMaxDescription > 1024 {
		t.Errorf("sarifMaxDescription is %d; GitHub shows 1024 characters of a description", sarifMaxDescription)
	}
}

// Comment and JobSummary are the summary with the limit of the place they are for.
func TestCommentAndJobSummaryUseTheirLimits(t *testing.T) {
	in := bulk(4000, "한 항목이에요")
	link, _ := Link("전체 보고서", "https://ci.example.com/runs/42")
	comment, report, err := Comment(in, "gate", link)
	if err != nil || len(comment) > 65536 || report.Limit != 65536 || len(report.Omitted) == 0 {
		t.Fatalf("Comment: %d bytes, %+v, %v", len(comment), report, err)
	}
	if !HasMarker(string(comment), "gate") || !bytes.Contains(comment, []byte("전체 목록: [전체 보고서](https://ci.example.com/runs/42)\n")) {
		t.Error("the comment has no marker, or does not point at the full report")
	}
	summary, report, err := JobSummary(in, link)
	if err != nil || len(summary) > 1048576 || len(summary) <= 65536 || report.Limit != 1048576 {
		t.Fatalf("JobSummary: %d bytes, %+v, %v", len(summary), report, err)
	}
	if bytes.Contains(summary, []byte("<!--")) || !bytes.HasPrefix(summary, []byte("## secgate 판정: ")) {
		t.Error("the job summary carries a marker, or does not begin with the verdict")
	}
	if _, _, err := Comment(in, "Not A Key", link); err == nil {
		t.Error("Comment accepted a key that is not one")
	}
}

// Findings that agree in everything a reader would sort by are still put in one order, whatever order they
// arrive in.
func TestOrderDoesNotDependOnTheInput(t *testing.T) {
	twin := func(description string) core.Finding {
		return numbered(1, func(f *core.Finding) { f.Description, f.Evidence = description, description })
	}
	a, b, c := twin("첫째 설명"), twin("둘째 설명"), twin("셋째 설명")
	render := func(findings ...core.Finding) (string, string, string) {
		run := okResult("trivy", "", findings...)
		in := Input{Decision: decideAll(run), Results: []*core.Result{run}}
		summary, _, err := Summary(in, SummaryOptions{Limit: MaxCommentBytes})
		if err != nil {
			t.Fatal(err)
		}
		var annotations bytes.Buffer
		if _, err := Annotations(&annotations, in, 10); err != nil {
			t.Fatal(err)
		}
		files, _, err := SARIF(in, SARIFOptions{})
		if err != nil || len(files) != 1 {
			t.Fatal(err)
		}
		return string(summary), annotations.String(), string(files[0].Data)
	}
	s1, a1, f1 := render(a, b, c)
	for _, order := range [][]core.Finding{{c, b, a}, {b, a, c}, {c, a, b}} {
		s2, a2, f2 := render(order...)
		if s1 != s2 || a1 != a2 || f1 != f2 {
			t.Fatalf("the order of findings that only differ in their description changes the output")
		}
	}
	if strings.Count(s1, "설명: `") != 3 {
		t.Error("the three findings are not all listed")
	}
}

// What could not be judged: the errors of the decision first, then the checks whose failure blocks, then
// the ones that only warn.
func TestUnjudgedOrder(t *testing.T) {
	d := &policy.Decision{
		Verdict: policy.VerdictError, JudgedAt: judgedAt, Errors: []string{"첫 오류"},
		ProviderProblems: []policy.ProviderProblem{
			{Provider: "warned-a", Kind: policy.ProblemMissing, Outcome: policy.OutcomeWarn, Reason: "선택 검사예요"},
			{Provider: "blocked-a", Kind: policy.ProblemError, Outcome: policy.OutcomeBlock, Reason: "필수 검사예요", Required: true},
			{Provider: "warned-b", Kind: policy.ProblemSkipped, Outcome: policy.OutcomeWarn, Reason: "선택 검사예요", Skip: core.SkipDisabled},
			{Provider: "blocked-b", Kind: policy.ProblemCheckError, Outcome: "unknown", Reason: "알 수 없는 처리", Checks: []string{"a", "b", "c", "d", "e", "f"}},
		},
	}
	in := Input{Decision: d}
	got, _ := render(t, in, SummaryOptions{Limit: MaxCommentBytes})
	part := section(t, got, "### 판정하지 못한 것")
	last := -1
	for _, piece := range []string{
		"- **판정 오류** · `첫 오류`", "- **배포를 막아요** · `blocked-a` · 실행이 오류로 끝났어요", "  - 필수 검사 (policy.required)",
		"- **배포를 막아요** · `blocked-b` · 검사 일부가 오류로 끝났어요", "  - 오류로 끝난 검사: `a`, `b`, `c`, `d`, `e` 외 1개",
		"- **경고** · `warned-a` · 결과가 없어요", "- **경고** · `warned-b` · 필수 검사인데 실행되지 않았어요", "  - 건너뛴 까닭: 설정에서 꺼 둠",
	} {
		at := strings.Index(part, piece)
		if at <= last {
			t.Errorf("%q is missing or out of order in:\n%s", piece, part)
		}
		last = at
	}
	if !strings.Contains(got, "막는 것 2건 (문제 0건, 검사하지 못한 곳 0건, 되지 않은 검사 2건) · 판정 오류 1건") {
		t.Errorf("the problems that warn are counted among what blocks, or the ones that block are not:\n%s", clip(got))
	}
	lines, _ := annotate(t, in, 10)
	kinds := ""
	for _, row := range lines {
		name, _, _, _ := runnerParse(row)
		kinds += name + " "
	}
	if kinds != "error error error warning warning " {
		t.Errorf("annotations of the problems: %s", kinds)
	}
}

func TestRunEntryShowsAToolThatIsNotPinned(t *testing.T) {
	loose := okResult("trivy", "")
	loose.Tool = &core.ToolInfo{Name: "trivy", Version: "0.58.1", Unpinned: true}
	pinned := okResult("grype", "")
	pinned.Tool = &core.ToolInfo{Name: "grype", Version: "0.80.0"}
	got, _ := render(t, Input{Decision: decideAll(), Results: []*core.Result{loose, pinned}}, SummaryOptions{Limit: MaxCommentBytes})
	if !strings.Contains(got, "  - 도구: `trivy` 버전 `0.58.1` · **고정되지 않은 도구로 돌았어요**\n") {
		t.Errorf("the summary does not say that a tool was not pinned:\n%s", section(t, got, "### 실행한 검사"))
	}
	if !strings.Contains(got, "  - 도구: `grype` 버전 `0.80.0`\n") {
		t.Error("a pinned tool is marked as not pinned")
	}
}

// The line numbers of an annotation: a line only when the finding has one, an end only when it is not
// before the line.
func TestAnnotationLines(t *testing.T) {
	at := func(lineNumber, end int) core.Finding {
		return numbered(lineNumber*100+end+5000, func(f *core.Finding) {
			f.Location.Path, f.Location.Line, f.Location.EndLine = "src/a.go", lineNumber, end
		})
	}
	run := okResult("trivy", "", at(5, 5), at(5, 9), at(7, 3), at(0, 9), at(-4, -2), at(12, 0))
	lines, _ := annotate(t, Input{Decision: decideAll(run), Results: []*core.Result{run}}, 10)
	checkAnnotations(t, lines)
	var got []string
	for _, row := range lines {
		_, props, _, _ := runnerParse(row)
		got = append(got, fmt.Sprintf("%s:%s-%s", props["file"], props["line"], props["endLine"]))
	}
	want := "src/a.go:-,src/a.go:-,src/a.go:5-5,src/a.go:5-9,src/a.go:7-,src/a.go:12-"
	if strings.Join(got, ",") != want {
		t.Errorf("lines of the annotations: %s, want %s", strings.Join(got, ","), want)
	}
}

// A rule never has more than the ten tags GitHub shows, however many weaknesses its findings name.
func TestSARIFTagsOfManyFindings(t *testing.T) {
	var findings []core.Finding
	for i := 0; i < 4; i++ {
		findings = append(findings, numbered(i, func(f *core.Finding) {
			f.ID = "RULE-A"
			for j := 0; j < 5; j++ {
				f.CWE = append(f.CWE, fmt.Sprintf("CWE-%d", 100+i*5+j))
			}
		}))
	}
	run := okResult("tags", "", findings...)
	files, _ := renderSARIF(t, Input{Decision: decideAll(run), Results: []*core.Result{run}}, SARIFOptions{})
	tags := list(t, allRuns(t, files)["secgate-tags secgate/tags/source/"], "tool", "driver", "rules", 0, "properties", "tags")
	want := "[security vuln sca.vuln external/cwe/cwe-100 external/cwe/cwe-101 external/cwe/cwe-102 external/cwe/cwe-103 external/cwe/cwe-104 external/cwe/cwe-105 external/cwe/cwe-106]"
	if fmt.Sprint(tags) != want {
		t.Errorf("tags: %v, want %s", tags, want)
	}
}

// A finding that was handed over in memory, not in the form the core leaves it in, is matched to the copy
// the gate judged.
func TestSARIFMatchesAFindingTheCoreHasNotSeen(t *testing.T) {
	raw := finding(func(f *core.Finding) {
		f.Title, f.ID = "  제목에\n줄바꿈  ", " CVE-2024-0001 "
		f.Aliases, f.Controls = []string{"b", "a", "b", " "}, []string{"z", "a"}
		f.Fingerprint = ""
	})
	run := okResult("trivy", "", raw)
	d := decide(t, basePolicy(), run)
	if len(d.Findings) != 1 || d.Findings[0].Finding.ID != "CVE-2024-0001" || d.Findings[0].Finding.Fingerprint == "" {
		t.Fatalf("the gate is expected to judge a normalised copy: %+v", d.Findings)
	}
	files, report := renderSARIF(t, Input{Decision: d, Results: []*core.Result{run}}, SARIFOptions{})
	if report.Results != 1 || len(report.Left) != 0 {
		t.Fatalf("the finding was not matched: %+v", report)
	}
	res := list(t, allRuns(t, files)["secgate-trivy secgate/trivy/source/"], "results")[0]
	if text(t, res, "ruleId") != "CVE-2024-0001" || text(t, res, "partialFingerprints", "primaryLocationLineHash") != d.Findings[0].Finding.Fingerprint {
		t.Errorf("the result is not written from the judged copy: %v", res)
	}
	if run.Findings[0].ID != " CVE-2024-0001 " || len(run.Findings[0].Aliases) != 4 {
		t.Error("the finding of the caller was changed")
	}
}

// A text that is empty leaves no hole behind: the annotation says that it is empty, and the SARIF texts are
// written without it.
func TestEmptyTextsLeaveNoHole(t *testing.T) {
	d := &policy.Decision{
		Verdict: policy.VerdictError, JudgedAt: judgedAt, Errors: []string{" "},
		ProviderProblems: []policy.ProviderProblem{{Provider: "trivy", Kind: policy.ProblemMissing, Outcome: policy.OutcomeBlock}},
	}
	lines, _ := annotate(t, Input{Decision: d}, 10)
	checkAnnotations(t, lines)
	if len(lines) != 2 || !strings.HasSuffix(lines[0], "::오류의 내용이 비어 있어요") || !strings.HasSuffix(lines[1], "::까닭이 적혀 있지 않아요") {
		t.Errorf("annotations of empty texts: %q", lines)
	}

	run := okResult("trivy", "", numbered(1, func(f *core.Finding) {
		f.Aliases, f.Refs = []string{" ", "GHSA-aaaa-bbbb-cccc", "", "CVE-2024-0001"}, []string{""}
	}))
	decision := decideAll(run)
	decision.Findings[0].Outcome, decision.Findings[0].Exception = policy.OutcomeIgnored, &policy.Exception{}
	files, _ := renderSARIF(t, Input{Decision: decision, Results: []*core.Result{run}}, SARIFOptions{})
	written := allRuns(t, files)["secgate-trivy secgate/trivy/source/"]
	if got := text(t, written, "results", 0, "suppressions", 0, "justification"); got != "예외 규칙 (이름 없음) (만료일 적혀 있지 않음): 까닭이 적혀 있지 않아요." {
		t.Errorf("justification of an exception without texts: %q", got)
	}
	help := text(t, written, "tool", "driver", "rules", 0, "help", "text")
	if !strings.HasSuffix(help, "\n다른 이름: GHSA-aaaa-bbbb-cccc CVE-2024-0001") || strings.Contains(help, "참고") {
		t.Errorf("help of a rule with empty names and references: %q", help)
	}
}

// Results are listed by provider, then in the order of the stages of a pipeline, whatever order they come
// in, and the stage is part of what a SARIF run is called: the upload of one stage must not close the alerts
// of another stage of the same provider.
func TestStagesKeepTheirOrderAndTheirRuns(t *testing.T) {
	late := okResult("scan", "", numbered(1, func(*core.Finding) {}))
	late.Stage = core.StageArtifact
	early := okResult("scan", "", numbered(2, func(*core.Finding) {}))
	for _, results := range [][]*core.Result{{late, early}, {early, late}} {
		in := Input{Decision: decideAll(results...), Results: results}
		files, report := renderSARIF(t, in, SARIFOptions{})
		if len(files) != 1 || report.Runs != 2 || len(report.Left) != 0 {
			t.Fatalf("two stages of one provider are not two runs: %+v", report)
		}
		var doc struct {
			Runs []struct {
				AutomationDetails struct {
					ID string `json:"id"`
				} `json:"automationDetails"`
			} `json:"runs"`
		}
		if err := json.Unmarshal(files[0].Data, &doc); err != nil {
			t.Fatal(err)
		}
		if len(doc.Runs) != 2 || doc.Runs[0].AutomationDetails.ID != "secgate/scan/source/" || doc.Runs[1].AutomationDetails.ID != "secgate/scan/artifact/" {
			t.Errorf("categories of the runs: %+v", doc.Runs)
		}
		got, _ := render(t, in, SummaryOptions{Limit: MaxCommentBytes})
		part := section(t, got, "### 실행한 검사")
		if first, second := strings.Index(part, "source 단계"), strings.Index(part, "artifact 단계"); first < 0 || second < first {
			t.Errorf("the stages are not listed in their order:\n%s", part)
		}
	}
}

// A verdict of "pass" on a decision that holds errors contradicts its own lists, and the summary says so.
func TestVerdictAgainstErrors(t *testing.T) {
	d := &policy.Decision{Verdict: policy.VerdictPass, JudgedAt: judgedAt, Errors: []string{"결과 파일을 읽지 못했어요"}}
	got, _ := render(t, Input{Decision: d}, SummaryOptions{Limit: MaxCommentBytes})
	if !strings.Contains(got, "**주의: 판정과 목록이 서로 맞지 않아요.**") {
		t.Errorf("a pass with errors is passed on without a word:\n%s", clip(got))
	}
	// The control: the same errors under the verdict they call for.
	d.Verdict = policy.VerdictError
	if got, _ := render(t, Input{Decision: d}, SummaryOptions{Limit: MaxCommentBytes}); strings.Contains(got, "서로 맞지 않아요") {
		t.Errorf("a consistent decision is reported as contradictory:\n%s", clip(got))
	}
}

// When the only thing that blocks is a place that was not examined, the summary still has its section of
// what blocks, and that section points at the place.
func TestOnlyAGapBlocks(t *testing.T) {
	run := okResult("coverage", "", numbered(1, func(f *core.Finding) { f.Kind = core.KindGap }))
	got, _ := render(t, Input{Decision: decideAll(run), Results: []*core.Result{run}}, SummaryOptions{Limit: MaxCommentBytes})
	part := section(t, got, "### 배포를 막는 문제")
	if !strings.Contains(part, "검사하지 못한 곳 1건도 배포를 막아요. 아래 '검사하지 못한 곳'에 있어요.") || strings.Contains(part, "\n- ") {
		t.Errorf("the section of what blocks does not point at the gap, or lists it itself:\n%s", part)
	}
}

// Two results that have provider, stage and target in common are still listed in one order, whichever of
// them comes first in the input.
func TestResultsOfTheSameNameKeepOneOrder(t *testing.T) {
	first := okResult("scan", "")
	first.Notes = []string{"첫째 실행의 알림"}
	second := okResult("scan", "")
	second.Notes = []string{"둘째 실행의 알림"}
	both := func(results ...*core.Result) (string, string) {
		in := Input{Decision: decideAll(results...), Results: results}
		summary, _, err := Summary(in, SummaryOptions{Limit: MaxCommentBytes})
		if err != nil {
			t.Fatal(err)
		}
		_, report, err := SARIF(in, SARIFOptions{})
		if err != nil {
			t.Fatal(err)
		}
		return string(summary), fmt.Sprint(report.Lines())
	}
	summary, left := both(first, second)
	swapped, leftSwapped := both(second, first)
	if summary != swapped || left != leftSwapped {
		t.Error("the order of two results of the same provider, stage and target changes the output")
	}
	if !strings.Contains(summary, "첫째 실행의 알림") || !strings.Contains(summary, "둘째 실행의 알림") {
		t.Errorf("the notes of both results are not in the summary:\n%s", clip(summary))
	}
}

// Only a text that is a weakness id as a whole becomes a tag of the rule: an id inside a sentence, or the
// beginning of a longer number, is not one.
func TestSARIFWeaknessTags(t *testing.T) {
	run := okResult("tags", "", numbered(1, func(f *core.Finding) {
		f.CWE = []string{"see CWE-123 for more", "CWE-1234567", "cwe-89", "CWE-79", "CWE-79"}
	}))
	files, _ := renderSARIF(t, Input{Decision: decideAll(run), Results: []*core.Result{run}}, SARIFOptions{})
	tags := list(t, allRuns(t, files)["secgate-tags secgate/tags/source/"], "tool", "driver", "rules", 0, "properties", "tags")
	if got := fmt.Sprint(tags); got != "[security vuln sca.vuln external/cwe/cwe-079 external/cwe/cwe-089]" {
		t.Errorf("tags: %s", got)
	}
}
