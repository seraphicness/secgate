package report

import (
	"fmt"
	"math/rand"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/seraphicness/secgate/internal/core"
	"github.com/seraphicness/secgate/internal/policy"
)

// render renders a summary and holds it to what every summary has to be.
func render(t testing.TB, in Input, opt SummaryOptions, links ...string) (string, SummaryReport) {
	t.Helper()
	out, report, err := Summary(in, opt)
	if err != nil {
		t.Fatalf("Summary: %v", err)
	}
	if len(out) > opt.Limit || report.Bytes != len(out) || report.Limit != opt.Limit {
		t.Fatalf("summary of %d bytes for a limit of %d (report %+v)", len(out), opt.Limit, report)
	}
	checkMarkdown(t, out, links...)
	return string(out), report
}

// headings returns the headings of a summary in their order.
func headings(summary string) []string {
	var found []string
	for _, row := range strings.Split(summary, "\n") {
		if strings.HasPrefix(row, "## ") || strings.HasPrefix(row, "### ") {
			found = append(found, row)
		}
	}
	return found
}

// section returns the part of a summary under a heading.
func section(t testing.TB, summary, heading string) string {
	t.Helper()
	_, rest, found := strings.Cut(summary, heading+"\n")
	if !found {
		t.Fatalf("the summary has no section %q", heading)
	}
	if i := strings.Index(rest, "\n### "); i >= 0 {
		rest = rest[:i+1]
	}
	return rest
}

// entryCount is how many entries a part of a summary shows.
func entryCount(part string) int {
	return strings.Count("\n"+part, "\n- ")
}

// A run in which nothing was found: the summary still says what ran and what was not examined.
func TestSummaryCleanPass(t *testing.T) {
	idle := core.NewResult("zap", core.StageRuntime)
	idle.Status, idle.Skip, idle.Reason = core.StatusSkipped, core.SkipNotApplicable, "설정에 실행 대상이 없어요."
	if err := idle.Finalize(nil); err != nil {
		t.Fatal(err)
	}
	results := []*core.Result{idle, result(t, "trivy", core.StageSource)}
	in := Input{Decision: decide(t, basePolicy(), results...), Results: results, Meta: Meta{Stage: "source"}}
	got, report := render(t, in, SummaryOptions{Limit: MaxStepSummaryBytes})
	want := strings.Join([]string{
		"## secgate 판정: 통과",
		"",
		"배포를 막는 문제가 없어요. 경고와 검사하지 못한 곳은 아래에 있어요.",
		"",
		"막는 것 0건 · 판정 오류 0건 · 검사하지 못한 곳 0건 · 경고 0건 · 예외 0건 · 기준선 0건 · 기록 0건",
		"",
		"단계 `source` · 판정 시각 `2026-12-21 09:30:00Z`",
		"",
		"### 검사하지 못한 곳",
		"",
		"제공자가 '검사하지 못했다'고 알린 곳은 없어요. 건너뛰었거나 오류로 끝난 검사는 '판정하지 못한 것'과 '실행한 검사'에 있어요.",
		"",
		"### 집계",
		"",
		"| 처리 | critical | high | medium | low | info | 합계 |",
		"| --- | ---: | ---: | ---: | ---: | ---: | ---: |",
		"| 배포를 막아요 | 0 | 0 | 0 | 0 | 0 | 0 |",
		"| 경고 | 0 | 0 | 0 | 0 | 0 | 0 |",
		"| 기록 | 0 | 0 | 0 | 0 | 0 | 0 |",
		"| 예외 | 0 | 0 | 0 | 0 | 0 | 0 |",
		"| 기준선 | 0 | 0 | 0 | 0 | 0 | 0 |",
		"| 합계 | 0 | 0 | 0 | 0 | 0 | 0 |",
		"",
		"### 실행한 검사",
		"",
		"결과 2개를 받았어요. 제공자, 단계, 대상 순서예요.",
		"",
		"- `trivy` · source 단계 · 끝까지 실행됨",
		"  - 검사: `sca.vuln` 통과",
		"- `zap` · runtime 단계 · 실행하지 않음 (검사할 대상이 없음)",
		"  - 이유: `설정에 실행 대상이 없어요.`",
		"  - 검사: 기록된 검사가 없어요",
		"",
		"",
	}, "\n")
	if got != want {
		t.Errorf("clean pass\n got:\n%s\nwant:\n%s", got, want)
	}
	if len(report.Omitted) != 0 {
		t.Errorf("nothing is left out of a short summary: %+v", report.Omitted)
	}
}

// A pass is not the end of the story: what was not examined, the warnings and the exceptions in use are shown.
func TestSummaryPassShowsGapsWarningsAndExceptions(t *testing.T) {
	in := sample(t)
	pol := basePolicy()
	pol.Block = nil
	pol.Warn = []core.Severity{core.SeverityCritical, core.SeverityHigh, core.SeverityMedium}
	in.Results = in.Results[1:2] // the dependency scan alone: nothing that blocks whatever its severity
	in.Decision = decide(t, pol, in.Results...)
	if in.Decision.Verdict != policy.VerdictPass {
		t.Fatalf("the fixture is supposed to pass, the gate says %q: %v", in.Decision.Verdict, in.Decision.Errors)
	}
	got, _ := render(t, in, SummaryOptions{Limit: MaxCommentBytes})
	want := []string{"## secgate 판정: 통과", "### 검사하지 못한 곳", "### 경고", "### 집계", "### 실행한 검사", "### 제공자가 남긴 알림"}
	if h := headings(got); strings.Join(h, "|") != strings.Join(want, "|") {
		t.Errorf("headings of a pass with warnings:\n got %q\nwant %q", h, want)
	}
	gaps := section(t, got, "### 검사하지 못한 곳")
	for _, text := range []string{"아래 1곳은 검사하지 못했어요.", "이 가운데 0건이 배포를 막아요.", "`잠금 파일을 읽지 못했어요`", "`api/Cargo.lock`", "· 경고 ·"} {
		if !strings.Contains(gaps, text) {
			t.Errorf("the section of what was not examined does not say %q:\n%s", text, gaps)
		}
	}
	if strings.Contains(got, "### 배포를 막는 문제") {
		t.Error("a pass shows a section of what blocks")
	}
}

func TestSummaryBlocked(t *testing.T) {
	in := sample(t)
	if in.Decision.Verdict != policy.VerdictBlocked {
		t.Fatalf("the fixture is supposed to be blocked, the gate says %q: %v", in.Decision.Verdict, in.Decision.Errors)
	}
	got, report := render(t, in, SummaryOptions{Limit: MaxCommentBytes, MarkerKey: "gate"})
	if len(report.Omitted) != 0 {
		t.Fatalf("left out of a short summary: %+v", report.Omitted)
	}
	if !strings.HasPrefix(got, "<!-- secgate:report:gate -->\n\n## secgate 판정: 차단\n\n") {
		t.Errorf("the summary has to begin with the marker and the verdict:\n%s", clip(got))
	}
	want := []string{
		"## secgate 판정: 차단", "### 배포를 막는 문제", "### 판정하지 못한 것", "### 검사하지 못한 곳", "### 경고",
		"### 예외와 기준선", "### 집계", "### 실행한 검사", "### 제공자가 남긴 알림",
	}
	if h := headings(got); strings.Join(h, "|") != strings.Join(want, "|") {
		t.Errorf("headings:\n got %q\nwant %q", h, want)
	}
	if !strings.Contains(got, "막는 것 5건 (문제 3건, 검사하지 못한 곳 1건, 되지 않은 검사 1건) · 판정 오류 0건 · 검사하지 못한 곳 1건 · 경고 1건 · 예외 1건 · 기준선 0건 · 기록 1건") {
		t.Errorf("the line of counts is not as expected:\n%s", clip(got))
	}

	// What blocks: most severe first, and everything somebody needs to act.
	blocking := section(t, got, "### 배포를 막는 문제")
	if n := entryCount(blocking); n != 3 {
		t.Errorf("%d entries of what blocks, want 3", n)
	}
	order := []string{"`저장소에 자격 증명이 들어 있어요`", "`openssl: 버퍼 넘침`", "`lodash: 프로토타입 오염`"}
	last := -1
	for _, title := range order {
		at := strings.Index(blocking, title)
		if at <= last {
			t.Errorf("%s is missing or out of order in:\n%s", title, blocking)
		}
		last = at
	}
	for _, text := range []string{
		"- **critical** · `저장소에 자격 증명이 들어 있어요`",
		"  - 위치: `deploy/app.env:4`",
		"ID: `generic-api-key` · 검사: `gitleaks` / `secrets.scan` · 종류: `secret` · fingerprint: `",
		"  - 조치: `키를 폐기하고 새로 발급한 뒤 기록에서도 지워 주세요.`",
		"  - 설명: `커밋에 API 키처럼 보이는 값이 있어요.`",
		"  - 증거: `API_KEY=[redacted]`",
		"  - 위치: `openssl@3.0.1 — registry.example/app:1.0` · 고친 버전: `3.0.2`",
		"  - 다른 이름: `GHSA-aaaa-bbbb-cccc`",
		"  - 판정: `",
		"검사하지 못한 곳 1건도 배포를 막아요.",
	} {
		if !strings.Contains(blocking, text) {
			t.Errorf("the section of what blocks does not hold %q:\n%s", text, blocking)
		}
	}
	if strings.Contains(blocking, "잠금 파일") {
		t.Error("a place that was not examined is listed among the findings; it belongs to its own section")
	}

	unjudged := section(t, got, "### 판정하지 못한 것")
	for _, text := range []string{"- **배포를 막아요** · `osv` · 실행이 오류로 끝났어요", "  - 제공자가 남긴 내용: `취약점 DB 를 내려받지 못했어요.`"} {
		if !strings.Contains(unjudged, text) {
			t.Errorf("the section of what could not be judged does not hold %q:\n%s", text, unjudged)
		}
	}
	gaps := section(t, got, "### 검사하지 못한 곳")
	for _, text := range []string{"이 가운데 1건이 배포를 막아요.", "- **high** · 배포를 막아요 · `잠금 파일을 읽지 못했어요`", "  - 조치: `잠금 파일을 다시 만들어 커밋해 주세요.`"} {
		if !strings.Contains(gaps, text) {
			t.Errorf("the section of what was not examined does not hold %q:\n%s", text, gaps)
		}
	}
	warnings := section(t, got, "### 경고")
	if entryCount(warnings) != 1 || !strings.Contains(warnings, "- **medium** · `minimist: 인자 주입`") {
		t.Errorf("warnings:\n%s", warnings)
	}
	exceptions := section(t, got, "### 예외와 기준선")
	for _, text := range []string{
		"예외 규칙(policy.ignore)으로 판정에서 뺀 문제 1건, 기준선에 있어 넘어간 문제 0건, 만료된 예외 규칙 1개, 아직 유효한데 이번에 쓰이지 않은 예외 규칙 1개예요.",
		"- **예외 사용 중** · `policy.ignore[0]` · 문제 1건",
		"  - 이유: `서버에서 쓰지 않는 경로예요. 다음 배포 때 올려요.`",
		"  - 만료일: `2027-03-01` · 담당: `platform`",
		"  - 해당 문제: `CVE-2024-0003` (`axios@1.6.0 — web/package-lock.json`)",
		"- **만료된 예외** · `policy.ignore[1]` · 만료일이 지났고, 이번 실행에서 해당하는 문제도 없었어요",
		"- **쓰이지 않은 예외** · `policy.ignore[2]` · 이번 실행에서 해당하는 문제가 없었어요",
	} {
		if !strings.Contains(exceptions, text) {
			t.Errorf("the section of exceptions does not hold %q:\n%s", text, exceptions)
		}
	}
	if n := entryCount(exceptions); n != 3 {
		t.Errorf("%d entries of exceptions, want 3 (a rule that is expired and unused is shown once)", n)
	}
	counts := section(t, got, "### 집계")
	for _, row := range []string{"| 배포를 막아요 | 2 | 2 | 0 | 0 | 0 | 4 |", "| 경고 | 0 | 0 | 1 | 0 | 0 | 1 |", "| 기록 | 0 | 0 | 0 | 1 | 0 | 1 |", "| 예외 | 0 | 1 | 0 | 0 | 0 | 1 |", "| 합계 | 2 | 3 | 1 | 1 | 0 | 7 |"} {
		if !strings.Contains(counts, row+"\n") {
			t.Errorf("the table of counts has no row %q:\n%s", row, counts)
		}
	}
	runs := section(t, got, "### 실행한 검사")
	if entryCount(runs) != 6 || !strings.Contains(runs, "- `trivy-image` · artifact 단계 · 끝까지 실행됨 · 대상 `registry.example/app:1.0`") ||
		!strings.Contains(runs, "- `osv` · source 단계 · **오류로 끝남**") || !strings.Contains(runs, "  - 도구: `trivy` 버전 `0.58.1`") {
		t.Errorf("runs:\n%s", runs)
	}
	if notes := section(t, got, "### 제공자가 남긴 알림"); !strings.Contains(notes, "- `trivy`: `오프라인 DB 로 검사했어요. DB 날짜는 2026-12-20 이에요.`") {
		t.Errorf("notes:\n%s", notes)
	}
}

func TestSummaryVerdicts(t *testing.T) {
	blocked := sample(t)

	t.Run("no decision", func(t *testing.T) {
		got, _ := render(t, Input{Results: blocked.Results}, SummaryOptions{Limit: MaxCommentBytes})
		for _, text := range []string{"## secgate 판정: 오류 (판정하지 못했어요)", "판정 결과가 없어요.", "판정하지 못한 것은 통과가 아니에요.", "### 실행한 검사"} {
			if !strings.Contains(got, text) {
				t.Errorf("without a decision the summary does not say %q", text)
			}
		}
	})
	t.Run("nothing at all", func(t *testing.T) {
		got, _ := render(t, Input{}, SummaryOptions{Limit: MinSummaryBytes})
		for _, text := range []string{"## secgate 판정: 오류 (판정하지 못했어요)", "전달된 결과가 하나도 없어요. 아무 검사도 돌지 않았다면 통과가 아니에요.", "### 검사하지 못한 곳"} {
			if !strings.Contains(got, text) {
				t.Errorf("an empty input does not say %q:\n%s", text, got)
			}
		}
	})
	t.Run("gate could not judge", func(t *testing.T) {
		d := policy.Judge(policy.Input{Results: blocked.Results, Now: judgedAt}) // no configuration
		got, _ := render(t, Input{Decision: d, Results: blocked.Results}, SummaryOptions{Limit: MaxCommentBytes})
		for _, text := range []string{"## secgate 판정: 오류 (판정하지 못했어요)", "### 판정하지 못한 것", "- **판정 오류** · `설정이 없어서 판정할 수 없어요.`", "판정 오류 1건"} {
			if !strings.Contains(got, text) {
				t.Errorf("a decision that failed does not say %q:\n%s", text, clip(got))
			}
		}
	})
	t.Run("verdict nobody knows", func(t *testing.T) {
		d := *blocked.Decision
		d.Verdict = "approved"
		got, _ := render(t, Input{Decision: &d, Results: blocked.Results}, SummaryOptions{Limit: MaxCommentBytes})
		for _, text := range []string{"## secgate 판정: 오류 (판정하지 못했어요)", "판정 값이 이 버전이 아는 값(pass, blocked, error)이 아니에요: `approved`. 오류로 다뤄요."} {
			if !strings.Contains(got, text) {
				t.Errorf("an unknown verdict does not say %q", text)
			}
		}
	})
	t.Run("verdict and lists disagree", func(t *testing.T) {
		d := *blocked.Decision
		d.Verdict = policy.VerdictPass
		got, _ := render(t, Input{Decision: &d, Results: blocked.Results}, SummaryOptions{Limit: MaxCommentBytes})
		for _, text := range []string{"## secgate 판정: 통과", "**주의: 판정과 목록이 서로 맞지 않아요.** 목록대로라면 판정은 차단 이에요.", "### 배포를 막는 문제"} {
			if !strings.Contains(got, text) {
				t.Errorf("a verdict that contradicts its lists does not say %q:\n%s", text, clip(got))
			}
		}
		// The control: the same decision with its own verdict has no such line.
		got, _ = render(t, blocked, SummaryOptions{Limit: MaxCommentBytes})
		if strings.Contains(got, "서로 맞지 않아요") {
			t.Error("a consistent decision is reported as contradictory")
		}
	})
	t.Run("counts and list disagree", func(t *testing.T) {
		d := *blocked.Decision
		d.Counts.Total++
		got, _ := render(t, Input{Decision: &d, Results: blocked.Results}, SummaryOptions{Limit: MaxCommentBytes})
		if !strings.Contains(got, "판정에 적힌 집계와 문제 목록이 서로 달라요. 이 표는 목록을 직접 센 값이에요.") {
			t.Error("counts that contradict the list are passed on without a word")
		}
		got, _ = render(t, blocked, SummaryOptions{Limit: MaxCommentBytes})
		if strings.Contains(got, "서로 달라요") {
			t.Error("consistent counts are reported as contradictory")
		}
	})
	t.Run("outcome and severity nobody knows", func(t *testing.T) {
		d := *blocked.Decision
		d.Findings = append([]policy.FindingDecision(nil), d.Findings...)
		for i := range d.Findings {
			if d.Findings[i].Outcome == policy.OutcomeRecord {
				d.Findings[i].Outcome, d.Findings[i].Severity, d.Findings[i].OriginalSeverity = "defer", "urgent", core.SeverityLow
			}
		}
		got, _ := render(t, Input{Decision: &d, Results: blocked.Results}, SummaryOptions{Limit: MaxCommentBytes})
		for _, text := range []string{
			"처리 방법을 알 수 없는 문제 1건은 막는 것으로 다뤘어요.", "- **알 수 없는 심각도 `urgent`** (제공자가 보고한 심각도: low) · `debug: 느린 정규식`",
			"| 처리 | critical | high | medium | low | info | 알 수 없는 심각도 | 합계 |", "| 배포를 막아요 | 2 | 2 | 0 | 0 | 0 | 1 | 5 |",
		} {
			if !strings.Contains(got, text) {
				t.Errorf("an unknown outcome is not shown as blocking; missing %q:\n%s", text, clip(got))
			}
		}
		// What cannot be read is listed first among what blocks, not last.
		blocking := section(t, got, "### 배포를 막는 문제")
		if !strings.HasPrefix(strings.TrimLeft(blocking[strings.Index(blocking, "\n- ")+1:], " "), "- **알 수 없는 심각도") {
			t.Errorf("the finding with an unknown severity is not first:\n%s", blocking)
		}
	})
}

// The same input gives the same bytes, whatever order the results and findings arrive in.
func TestSummaryIsDeterministic(t *testing.T) {
	in := bulk(400, "같은 입력")
	first, _ := render(t, in, SummaryOptions{Limit: MaxCommentBytes, MarkerKey: "gate"})
	rng := rand.New(rand.NewSource(7))
	for round := 0; round < 5; round++ {
		d := *in.Decision
		d.Findings = append([]policy.FindingDecision(nil), d.Findings...)
		d.ProviderProblems = append([]policy.ProviderProblem(nil), d.ProviderProblems...)
		rng.Shuffle(len(d.Findings), func(i, j int) { d.Findings[i], d.Findings[j] = d.Findings[j], d.Findings[i] })
		results := append([]*core.Result(nil), in.Results...)
		rng.Shuffle(len(results), func(i, j int) { results[i], results[j] = results[j], results[i] })
		again, _ := render(t, Input{Decision: &d, Results: results, Meta: in.Meta}, SummaryOptions{Limit: MaxCommentBytes, MarkerKey: "gate"})
		if again != first {
			t.Fatalf("round %d: the summary depends on the order of the input", round)
		}
	}
}

// The entries of a section come in the order of core.SortFindings.
func TestSummaryOrderIsCoreOrder(t *testing.T) {
	in := bulk(300, "순서")
	var blocking []core.Finding
	for _, fd := range in.Decision.Findings {
		if fd.Outcome == policy.OutcomeBlock && fd.Finding.Kind != core.KindGap {
			blocking = append(blocking, fd.Finding)
		}
	}
	core.SortFindings(blocking)
	got, _ := render(t, in, SummaryOptions{Limit: MaxStepSummaryBytes})
	part := section(t, got, "### 배포를 막는 문제")
	last := -1
	for i, f := range blocking {
		at := strings.Index(part, "fingerprint: `"+f.Fingerprint+"`")
		if at <= last {
			t.Fatalf("finding %d (%s %s) is missing or out of order", i, f.Severity, f.Fingerprint)
		}
		last = at
	}
	if entryCount(part) != len(blocking) {
		t.Errorf("%d entries for %d findings", entryCount(part), len(blocking))
	}
}

// bulk builds a decision of n findings spread over every outcome, severity and kind, with text as their
// title, reason and description, and the results they came from.
func bulk(n int, text string) Input {
	d := &policy.Decision{Verdict: policy.VerdictBlocked, JudgedAt: judgedAt}
	runs := map[string]*core.Result{}
	var results []*core.Result
	for i := 0; i < n; i++ {
		provider := []string{"trivy", "semgrep", "gitleaks"}[i%3]
		f := core.Finding{
			Provider: provider, Check: "check." + provider, ID: fmt.Sprintf("RULE-%04d", i%97), Kind: core.KindVuln,
			Severity: core.Severities[i%len(core.Severities)], Title: text,
			Location:    core.Location{Path: fmt.Sprintf("src/dir%03d/file%05d.go", i%23, i), Line: i%500 + 1, EndLine: i%500 + 2},
			Description: text, Remediation: text, Evidence: text, Fingerprint: fmt.Sprintf("%024x", i+1),
		}
		if i%7 == 3 {
			f.Kind = core.KindGap
		}
		fd := policy.FindingDecision{Finding: f, Outcome: policy.Outcomes[i%len(policy.Outcomes)], Severity: f.Severity, Reason: text}
		if fd.Outcome == policy.OutcomeIgnored {
			fd.Exception = &policy.Exception{Rule: fmt.Sprintf("policy.ignore[%d]", i%40), ID: f.ID, Reason: text, Owner: "platform", Expires: "2027-03-01"}
		}
		d.Findings = append(d.Findings, fd)
		run := runs[provider]
		if run == nil {
			run = &core.Result{
				Schema: core.ResultSchema, Provider: provider, Stage: core.StageSource, Status: core.StatusOK,
				Checks: []core.CheckRun{{ID: f.Check, Status: core.CheckFail}}, Notes: []string{text},
			}
			runs[provider] = run
			results = append(results, run)
		}
		run.Findings = append(run.Findings, f)
		run.Checks[0].Findings++
	}
	for i := 0; i < n/20; i++ {
		d.ProviderProblems = append(d.ProviderProblems, policy.ProviderProblem{
			Provider: fmt.Sprintf("provider-%03d", i), Stage: core.StageSource, Kind: policy.ProblemError,
			Outcome: policy.Outcomes[i%2], Reason: text, Detail: text,
		})
		d.Errors = append(d.Errors, text)
	}
	return Input{Decision: d, Results: results, Meta: Meta{Stage: "source", Version: "0.4.0"}}
}

// At every limit the summary fits, says for every section exactly how many entries it left out, and shows
// whole entries only.
func TestSummaryLimits(t *testing.T) {
	in := bulk(6000, "제한을 넘는 긴 목록의 한 항목이에요 — with some ASCII text as well")
	full, fullReport := render(t, in, SummaryOptions{Limit: 64 << 20})
	fullLines := map[string]bool{}
	for _, row := range strings.Split(full, "\n") {
		fullLines[row] = true
	}
	totals := map[string]int{}
	for _, o := range fullReport.Omitted {
		totals[o.Section] = o.Total // sections that hold more entries than any summary shows
	}
	link, ok := Link("전체 보고서", "https://ci.example.com/runs/42")
	if !ok {
		t.Fatal("the link of the test was refused")
	}
	limits := []int{
		MinSummaryBytes, MinSummaryBytes + 1, 9000, 20000, MaxCommentBytes - 1, MaxCommentBytes, MaxCommentBytes + 1,
		200000, MaxStepSummaryBytes - 1, MaxStepSummaryBytes, MaxStepSummaryBytes + 1,
	}
	for _, limit := range limits {
		for _, pointer := range []Markdown{{}, link} {
			got, report := render(t, in, SummaryOptions{Limit: limit, FullReport: pointer}, "[전체 보고서](https://ci.example.com/runs/42)")
			if !strings.HasSuffix(got, "\n") || !utf8.ValidString(got) {
				t.Fatalf("limit %d: the summary does not end with a whole line", limit)
			}
			if !strings.Contains(got, "### 검사하지 못한 곳\n\n아래 857곳은 검사하지 못했어요.") {
				t.Errorf("limit %d: the section of what was not examined is not there or does not give its count", limit)
			}
			names := map[string]string{
				"blocking": "### 배포를 막는 문제", "unjudged": "### 판정하지 못한 것", "gaps": "### 검사하지 못한 곳", "warnings": "### 경고",
				"exceptions": "### 예외와 기준선", "runs": "### 실행한 검사", "notes": "### 제공자가 남긴 알림",
			}
			omitted := map[string]Omission{}
			for _, o := range report.Omitted {
				omitted[o.Section] = o
			}
			for name, heading := range names {
				part := section(t, got, heading)
				shown := entryCount(part)
				o, cut := omitted[name]
				if !cut {
					if strings.Contains(part, "길이 제한 때문에") {
						t.Errorf("limit %d: section %s says something was left out, the report does not", limit, name)
					}
					continue
				}
				if o.Shown != shown || o.Shown >= o.Total {
					t.Errorf("limit %d: section %s shows %d entries, the report says %d of %d", limit, name, shown, o.Shown, o.Total)
				}
				where := "전체 목록은 secgate 결과 파일(JSON)에 있어요."
				if !pointer.IsZero() {
					where = "전체 목록: [전체 보고서](https://ci.example.com/runs/42)"
				}
				line := fmt.Sprintf("길이 제한 때문에 %s건 가운데 %s건은 여기에 싣지 못했어요. %s\n", grouped(o.Total), grouped(o.Total-o.Shown), where)
				if strings.Count(part, line) != 1 {
					t.Errorf("limit %d: section %s does not say %q:\n%s", limit, name, line, clip(part[max(0, len(part)-400):]))
				}
			}
			// Every line is a line of the complete summary, or says what was left out: nothing is cut inside.
			for _, row := range strings.Split(got, "\n") {
				if !fullLines[row] && !strings.HasPrefix(row, "길이 제한 때문에") {
					t.Fatalf("limit %d: a line that is not in the complete summary: %q", limit, clip(row))
				}
			}
			if limit >= MaxCommentBytes {
				for name, heading := range names {
					if n := entryCount(section(t, got, heading)); n < guaranteedEntries {
						t.Errorf("limit %d: section %s shows %d entries, every section is to get %d first", limit, name, n, guaranteedEntries)
					}
				}
			}
		}
	}
	if len(totals) == 0 {
		t.Log("no section of the fixture is longer than MaxEntries")
	}
}

// The summary uses its room: when one byte less is allowed than a complete summary needs, exactly the last
// entry of the last section that can lose one goes, and the summary says so.
func TestSummaryAtTheEdge(t *testing.T) {
	in := sample(t)
	for i := 0; i < 20; i++ { // enough text to get above the smallest limit there is
		in.Results[1].Note("알림 %d: 이 검사는 일부만 됐어요. 자세한 내용은 결과 파일의 notes 에 있어요. 요약의 길이를 채우려고 넣은 줄이에요.", i)
	}
	full, _ := render(t, in, SummaryOptions{Limit: MaxStepSummaryBytes})
	// The smallest limit at which nothing is left out.
	edge := 0
	for limit := len(full); limit < len(full)+4096; limit++ {
		_, report, err := Summary(in, SummaryOptions{Limit: limit})
		if err != nil {
			t.Fatal(err)
		}
		if len(report.Omitted) == 0 {
			edge = limit
			break
		}
	}
	if edge == 0 {
		t.Fatalf("no limit near the size of the complete summary (%d bytes) lets all of it through", len(full))
	}
	// What the edge lies above the size is the room set aside for the lines that say what was left out: a
	// line and the empty line after it for each of the seven sections of the fixture that have entries.
	reserve := 0
	for _, total := range []int{3, 1, 1, 1, 3, 6, 21} {
		reserve += len(omissionLine(total, total, Markdown{})) + 1
	}
	if edge != len(full)+reserve {
		t.Errorf("everything fits from %d bytes on; the summary is %d bytes and sets %d aside", edge, len(full), reserve)
	}
	got, report := render(t, in, SummaryOptions{Limit: edge})
	if got != full || len(report.Omitted) != 0 {
		t.Error("at the edge the summary is not the complete one")
	}
	got, report = render(t, in, SummaryOptions{Limit: edge - 1})
	// The entry that goes is the last one that was to be added: the last note.
	if len(report.Omitted) != 1 || report.Omitted[0] != (Omission{Section: "notes", Shown: 20, Total: 21}) {
		t.Fatalf("one byte below the edge: %+v", report.Omitted)
	}
	if !strings.HasSuffix(got, "\n\n길이 제한 때문에 21건 가운데 1건은 여기에 싣지 못했어요. 전체 목록은 secgate 결과 파일(JSON)에 있어요.\n\n") {
		t.Errorf("one byte below the edge the summary does not say what it left out:\n%s", got[max(0, len(got)-500):])
	}
	if strings.Contains(got, "알림 19:") || !strings.Contains(got, "알림 18:") {
		t.Error("the entry that was left out is not the last one of its section")
	}

	// Below the smallest limit nothing is rendered.
	if _, _, err := Summary(in, SummaryOptions{Limit: MinSummaryBytes - 1}); err == nil {
		t.Error("a limit below MinSummaryBytes was accepted")
	}
	if _, _, err := Summary(in, SummaryOptions{}); err == nil {
		t.Error("a summary without a limit was rendered")
	}
	if out, _, err := Summary(in, SummaryOptions{Limit: MinSummaryBytes}); err != nil || len(out) > MinSummaryBytes {
		t.Errorf("at MinSummaryBytes: %d bytes, %v", len(out), err)
	}
}

// The skeleton of the default sections — headings, leads, tables and the lines about what was left out —
// fits into MinSummaryBytes whatever the input holds. This is what makes "the section of what was not
// examined is never dropped" true at every limit a caller can ask for.
func TestSkeletonFitsTheSmallestLimit(t *testing.T) {
	worst := strings.Repeat("🚫", 5000)
	for _, in := range []Input{hostileInput(worst), bulk(3000, worst), {}} {
		in.Meta = Meta{Stage: worst, Ref: worst, Commit: worst, Version: worst}
		out, report := render(t, in, SummaryOptions{Limit: MinSummaryBytes, MarkerKey: strings.Repeat("k", 64)})
		if !strings.Contains(out, "### 검사하지 못한 곳\n\n") {
			t.Errorf("the section of what was not examined is missing at the smallest limit")
		}
		if report.Bytes > MinSummaryBytes {
			t.Errorf("%d bytes", report.Bytes)
		}
	}
}

// With the room of a comment, the first entry of what blocks, of what could not be judged and of what was
// not examined is shown even when every text of every entry is as long and as wide as it can be.
func TestFirstEntriesFitAComment(t *testing.T) {
	worst := strings.Repeat("🚫", 5000)
	in := bulk(3000, worst)
	for i := range in.Decision.Findings {
		f := &in.Decision.Findings[i].Finding
		f.ID, f.Provider, f.Check, f.Fingerprint = worst, worst, worst, worst
		f.Location = core.Location{Path: worst, Fixed: worst}
		f.Aliases = []string{worst, worst, worst, worst, worst}
		in.Decision.Findings[i].OriginalSeverity = core.Severity(worst)
	}
	for i := range in.Decision.ProviderProblems {
		p := &in.Decision.ProviderProblems[i]
		p.Provider, p.Target, p.Checks, p.Required = worst, worst, []string{worst, worst, worst, worst, worst}, true
		p.Stage, p.Skip = core.Stage(worst), core.SkipReason(worst)
	}
	got, report := render(t, in, SummaryOptions{Limit: MaxCommentBytes})
	for _, heading := range []string{"### 배포를 막는 문제", "### 판정하지 못한 것", "### 검사하지 못한 곳"} {
		if entryCount(section(t, got, heading)) < 1 {
			t.Errorf("section %q shows no entry in a comment (%+v)", heading, report.Omitted)
		}
	}
}

func TestMarker(t *testing.T) {
	good := []string{"gate", "source", "a", "0", "gate.source-1_x", strings.Repeat("k", 64)}
	for _, key := range good {
		marker, err := Marker(key)
		if err != nil || marker != "<!-- secgate:report:"+key+" -->" {
			t.Errorf("Marker(%q) = %q, %v", key, marker, err)
		}
	}
	bad := []string{"", "Gate", "gate key", "gate-->", "-gate", ".gate", "gate\n", "게이트", strings.Repeat("k", 65), "a--><b>", "a:b", "a/b"}
	for _, key := range bad {
		if marker, err := Marker(key); err == nil {
			t.Errorf("Marker(%q) was accepted: %q", key, marker)
		}
		if _, _, err := Summary(Input{}, SummaryOptions{Limit: MaxCommentBytes, MarkerKey: key}); err == nil && key != "" {
			t.Errorf("Summary accepted the marker key %q", key)
		}
		if HasMarker("<!-- secgate:report:"+key+" -->\n", key) {
			t.Errorf("HasMarker accepted the key %q", key)
		}
	}
}

func TestHasMarker(t *testing.T) {
	out, _, err := Comment(sample(t), "gate", Markdown{})
	if err != nil {
		t.Fatal(err)
	}
	body := string(out)
	cases := []struct {
		name string
		body string
		key  string
		want bool
	}{
		{"own comment", body, "gate", true},
		{"own comment after the forge turned the line ends", strings.ReplaceAll(body, "\n", "\r\n"), "gate", true},
		{"marker alone", "<!-- secgate:report:gate -->", "gate", true},
		{"other key", body, "source", false},
		{"key that only begins the same", "<!-- secgate:report:gate-2 -->\n", "gate", false},
		{"key that is a prefix", "<!-- secgate:report:gate -->\n", "gat", false},
		{"marker further down", "hello\n<!-- secgate:report:gate -->\n", "gate", false},
		{"marker behind a space", " <!-- secgate:report:gate -->\n", "gate", false},
		{"marker with text behind it", "<!-- secgate:report:gate --> x\n", "gate", false},
		{"marker quoted in a code span", "`<!-- secgate:report:gate -->`\n", "gate", false},
		{"empty", "", "gate", false},
		{"marker of a summary without marker", "## secgate 판정: 통과\n", "gate", false},
	}
	for _, c := range cases {
		if got := HasMarker(c.body, c.key); got != c.want {
			t.Errorf("%s: HasMarker = %v, want %v", c.name, got, c.want)
		}
	}
	// A finding that quotes the marker does not make a second one: only the first line is the renderer's.
	in := hostileInput("<!-- secgate:report:gate -->")
	out, _, err = Comment(in, "gate", Markdown{})
	if err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(string(out), "\n<!-- secgate:report:"); n != 0 {
		t.Errorf("%d lines of the summary begin with a marker besides the first", n)
	}
	if !HasMarker(string(out), "gate") {
		t.Error("the comment does not carry its marker")
	}
}

// Every attack text in every untrusted field, in both kinds of summary: nothing gets out of its code span,
// and the only heading with the verdict is the renderer's.
func TestSummaryHostile(t *testing.T) {
	for _, a := range attacks {
		t.Run(a.name, func(t *testing.T) {
			in := hostileInput(a.text)
			for _, opt := range []SummaryOptions{
				{Limit: MaxCommentBytes, MarkerKey: "gate"}, {Limit: MaxStepSummaryBytes}, {Limit: MinSummaryBytes},
			} {
				got, _ := render(t, in, opt)
				h := headings(got)
				if len(h) == 0 || h[0] != "## secgate 판정: 오류 (판정하지 못했어요)" {
					t.Fatalf("the first heading is not the renderer's verdict: %q", h)
				}
				for _, heading := range h[1:] {
					if !strings.HasPrefix(heading, "### ") || strings.Contains(heading, "판정:") {
						t.Errorf("a second verdict or a heading of the top level: %q", heading)
					}
				}
				// An HTML comment begins a line only where the renderer put its marker.
				if strings.Count(got, "\n<!--") != 0 || strings.HasPrefix(got, "<!--") != (opt.MarkerKey != "") {
					t.Errorf("an HTML comment at the start of a line that is not the marker")
				}
			}
		})
	}
}

// outsideSection is a section as another package would write one.
type outsideSection struct {
	name    string
	heading Markdown
	entries int
}

func (s outsideSection) Name() string { return s.name }

func (s outsideSection) Build(in Input) Block {
	b := Block{Heading: s.heading, Lead: []Markdown{Join(Static("검사 "), Number(len(in.Results)), Static("개를 봤어요."))}}
	b.Table = NewTable("단계", "한 검사", "안 한 검사")
	b.Table.Row("source", 12, 3)
	for i := 0; i < s.entries; i++ {
		b.Entries = append(b.Entries, Entry{Head: Join(Static("검사 "), Code(fmt.Sprintf("check-%d", i))), Details: []Markdown{Static("하지 않았어요")}})
	}
	return b
}

// A section of another package is laid out and cut like the package's own, without a change to the renderer.
func TestSummaryTakesSectionsFromOutside(t *testing.T) {
	in := sample(t)
	sections := append(DefaultSections()[:4:4], outsideSection{name: "coverage", heading: Static("검사 범위"), entries: 3})
	sections = append(sections, nil, outsideSection{name: "silent"}, outsideSection{name: "bad\nname ##[x]", heading: Static("둘째\n줄"), entries: 400})
	got, report := render(t, in, SummaryOptions{Limit: MinSummaryBytes + 4000, Sections: sections})
	part := section(t, got, "### 검사 범위")
	for _, text := range []string{"검사 6개를 봤어요.", "| 단계 | 한 검사 | 안 한 검사 |", "| source | 12 | 3 |", "- 검사 `check-0`\n  - 하지 않았어요\n"} {
		if !strings.Contains(part, text) {
			t.Errorf("the outside section does not hold %q:\n%s", text, part)
		}
	}
	if !strings.Contains(got, "### 둘째 줄\n") {
		t.Errorf("a line end in a heading has to become a space:\n%s", clip(got[max(0, len(got)-600):]))
	}
	found := false
	for _, o := range report.Omitted {
		if o.Section == "bad name ## [x]" {
			found = o.Total == 400 && o.Shown < 400
		}
	}
	if !found {
		t.Errorf("the long outside section is not reported as cut under its cleaned name: %+v", report.Omitted)
	}
	if strings.Contains(got, "silent") {
		t.Error("a section without heading is shown")
	}
}

func FuzzSummary(f *testing.F) {
	for _, a := range attacks {
		if len(a.text) < 2000 {
			f.Add(a.text, uint16(0))
		}
	}
	f.Fuzz(func(t *testing.T, text string, room uint16) {
		in := hostileInput(text)
		limit := MinSummaryBytes + int(room)
		got, report := render(t, in, SummaryOptions{Limit: limit, MarkerKey: "gate"})
		if h := headings(got); len(h) == 0 || h[0] != "## secgate 판정: 오류 (판정하지 못했어요)" {
			t.Fatalf("the first heading is not the renderer's verdict: %q", h)
		}
		if !HasMarker(got, "gate") || strings.Count(got, "\n<!--") != 0 {
			t.Fatalf("the marker is not the first line, or there is a second one")
		}
		if !strings.Contains(got, "\n### 검사하지 못한 곳\n\n아래 2곳은 검사하지 못했어요.") {
			t.Fatalf("the section of what was not examined is missing")
		}
		for _, o := range report.Omitted {
			if o.Shown >= o.Total {
				t.Fatalf("an omission that omits nothing: %+v", o)
			}
		}
	})
}

// edgeSection is a section with a number of entries that all have the same size.
type edgeSection struct {
	name    string
	entries int
}

func (s edgeSection) Name() string { return s.name }

func (s edgeSection) Build(Input) Block {
	b := Block{Heading: Static("가장자리")}
	for i := 0; i < s.entries; i++ {
		b.Entries = append(b.Entries, Entry{Head: CodeN(strings.Repeat("가", 1500), maxCodeRunes)})
	}
	return b
}

// The first entries, which the sections get in turn, use the room to the last byte as well: everything fits
// into the size of the summary plus the room set aside for the lines about what was left out, and with one
// byte less the entry that goes is the one added last — the third of the first section, not one of the second.
func TestSummaryAtTheEdgeOfTheFirstRound(t *testing.T) {
	opt := SummaryOptions{Limit: MaxStepSummaryBytes, Sections: []Section{edgeSection{"first", 3}, edgeSection{"second", 2}}}
	full, _ := render(t, Input{}, opt)
	edge := len(full) + len(omissionLine(3, 3, Markdown{})) + 1 + len(omissionLine(2, 2, Markdown{})) + 1
	if edge-1 < MinSummaryBytes {
		t.Fatalf("the fixture is too small to test a limit: %d bytes", edge)
	}
	opt.Limit = edge
	got, report := render(t, Input{}, opt)
	if got != full || len(report.Omitted) != 0 {
		t.Fatalf("at %d bytes, the size of the summary and of the room it sets aside, something is left out: %+v", edge, report.Omitted)
	}
	opt.Limit = edge - 1
	got, report = render(t, Input{}, opt)
	if len(report.Omitted) != 1 || report.Omitted[0] != (Omission{Section: "first", Shown: 2, Total: 3}) {
		t.Fatalf("one byte below: %+v", report.Omitted)
	}
	if !strings.Contains(got, "길이 제한 때문에 3건 가운데 1건은 여기에 싣지 못했어요.") || len(got) > edge-1 {
		t.Errorf("one byte below, the summary does not say what it left out, or is too long (%d bytes)", len(got))
	}
}

// leadSection is a section whose lead, which is never cut, is larger than a comment may be.
type leadSection struct{}

func (leadSection) Name() string { return "lead" }

func (leadSection) Build(Input) Block {
	b := Block{Heading: Static("머리말")}
	for i := 0; i < 20; i++ {
		b.Lead = append(b.Lead, CodeN(strings.Repeat("가", 2000), maxCodeRunes))
	}
	return b
}

// When the parts that are never cut do not fit, there is an error and no summary: not a summary above its
// limit, and not one without them.
func TestSummaryRefusesWhatCannotBeCut(t *testing.T) {
	opt := SummaryOptions{Limit: MaxCommentBytes, Sections: []Section{leadSection{}}}
	out, _, err := Summary(Input{}, opt)
	if err == nil || out != nil {
		t.Fatalf("a summary whose heading and lead alone are larger than the limit was written: %d bytes, %v", len(out), err)
	}
	// The refusal comes before anything is laid out and names its cause: the parts that cannot be cut.
	if !strings.Contains(err.Error(), "요약의 뼈대(") || !strings.Contains(err.Error(), "크기 제한(65536바이트)") {
		t.Errorf("the error does not name the cause and the limit: %v", err)
	}
	// The control: with room for it, the same section is written.
	opt.Limit = MaxStepSummaryBytes
	if out, _, err := Summary(Input{}, opt); err != nil || len(out) < 20*6000 || len(out) > MaxStepSummaryBytes {
		t.Errorf("with a limit of 1 MiB: %d bytes, %v", len(out), err)
	}
}
