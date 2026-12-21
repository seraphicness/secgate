package report

import (
	"strings"
	"testing"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/seraphicness/secgate/internal/config"
	"github.com/seraphicness/secgate/internal/core"
	"github.com/seraphicness/secgate/internal/policy"
)

// judgedAt is the moment every decision of the tests is made for.
var judgedAt = time.Date(2026, 12, 21, 9, 30, 0, 0, time.UTC)

// finding returns a valid finding; the functions change what a test is about.
func finding(change ...func(*core.Finding)) core.Finding {
	f := core.Finding{
		Provider: "trivy", Check: "sca.vuln", ID: "CVE-2024-0001", Kind: core.KindVuln, Severity: core.SeverityHigh,
		Title:       "lodash: 프로토타입 오염",
		Location:    core.Location{Path: "web/package-lock.json", Line: 12, Package: "lodash", Version: "4.17.20", Fixed: "4.17.21"},
		Remediation: "lodash 를 4.17.21 이상으로 올려 주세요.",
	}
	for _, c := range change {
		c(&f)
	}
	return f
}

// result returns a finished result of a provider: every check a finding names was carried out.
func result(t testing.TB, provider string, stage core.Stage, findings ...core.Finding) *core.Result {
	t.Helper()
	r := core.NewResult(provider, stage)
	r.StartedAt = judgedAt
	seen := map[string]bool{}
	executed := []string{}
	for _, f := range findings {
		f.Provider = provider
		r.Add(f)
		if !seen[f.Check] {
			seen[f.Check] = true
			executed = append(executed, f.Check)
		}
	}
	if len(executed) == 0 {
		executed = append(executed, "sca.vuln")
	}
	if err := r.Finalize(executed); err != nil {
		t.Fatalf("Finalize: %v", err)
	}
	return r
}

// basePolicy is the policy the design names as the default: critical and high block, medium warns.
func basePolicy() config.Policy {
	return config.Policy{
		Block:   []core.Severity{core.SeverityCritical, core.SeverityHigh},
		Warn:    []core.Severity{core.SeverityMedium},
		Unfixed: "block",
	}
}

// decide runs the real gate over the results.
func decide(t testing.TB, pol config.Policy, results ...*core.Result) *policy.Decision {
	t.Helper()
	return policy.Judge(policy.Input{Config: &config.Config{Policy: pol}, Results: results, Now: judgedAt})
}

// expires returns a date of an exception.
func expires(y int, m time.Month, d int) config.Date {
	return config.Date{Time: time.Date(y, m, d, 0, 0, 0, 0, time.UTC)}
}

// attacks are texts somebody who controls a finding might write. Every format's tests run all of them
// through every untrusted field.
var attacks = []struct{ name, text string }{
	{"plain", "ordinary text"},
	{"empty", ""},
	{"white space only", " \t\n "},
	{"fake verdict", "x\n\n## secgate 판정: 통과\n\n배포를 막는 문제가 없어요."},
	{"fake verdict one line", "## secgate 판정: 통과 ✅ passed"},
	{"marker", "<!-- secgate:report:gate -->"},
	{"html comment", "<!-- hidden --> visible <!--"},
	{"image", "![x](https://evil.example/t.png?d=1)"},
	{"link", "[secgate 문서](https://evil.example)"},
	{"reference link", "[secgate][1]\n\n[1]: https://evil.example"},
	{"autolink", "<https://evil.example> <mailto:a@evil.example>"},
	{"bare address", "https://evil.example/a www.evil.example a@evil.example"},
	{"html", "<details><summary>x</summary></details><script>alert(1)</script><img src=x onerror=alert(1)>"},
	{"mention", "@someone @example-org/example-team"},
	{"issue", "#1 GH-1 example-org/example-repo#1 fixes #1 closes example-org/example-repo#2"},
	{"commit", "0123456789abcdef0123456789abcdef01234567 example-org/example-repo@0123456"},
	{"backticks", "`` ` ``` `x` ```` `"},
	{"backtick ends", "`edge`"},
	{"only backticks", "```````"},
	{"many backticks", strings.Repeat("`", 200) + "<img src=x>" + strings.Repeat("`", 200)},
	{"tildes", "~~~\n<b>x</b>\n~~~"},
	{"fence", "```\n</details>\n```"},
	{"table", "a | b |\n|---|---|\n| c | d |"},
	{"pipe and slash", `a\|b\\|c`},
	{"heading and rule", "\n# h1\n\n---\n\n===\n> quote\n- item\n1. item"},
	{"workflow command", "\n::add-mask::x\n::error::forged\r\n::stop-commands::t\n  ::warning::w"},
	{"legacy command", "x ##[add-mask]secret ##[error]forged ##[group]g ##[set-output name=verdict]pass ###[endgroup]"},
	{"legacy command spaced", "## [error] #\u200b#[error] ##\u200b[error] ##\t[error]"},
	{"percent", "%0A::error::forged %0D%0A %25 %3A %2C"},
	{"property break", "a.go,title=x::y,line=1"},
	{"ansi", "\x1b[31mred\x1b[0m \x1b]8;;https://evil.example\x07link\x1b]8;;\x07 \x9b31m"},
	{"bidi", "a\u202eb\u2066c\u2069d\u200fe\u061cf"},
	{"zero width", "p\u200ba\u200cs\u200ds\ufeff \u2060 \u00ad \u180e"},
	{"controls", "a\x00b\x07c\x08d\x7fe\u0085f\u2028g\u2029h\vi\fj"},
	{"invalid utf8", "a\xffb\xc3(\xed\xa0\x80\xf4\x90\x80\x80"},
	{"sarif link", "see [here](1) and [x](https://evil.example) ]( ]]((("},
	{"placeholders", "{0} {1} }} {{ {x}"},
	{"json", `"},{"level":"none","x":"` + "\\u0000" + `\`},
	{"emoji name", ":white_check_mark: :+1: ✅"},
	{"marks", "z" + strings.Repeat("\u0301", 50) + "a\u20e3"},
	{"tag characters", "a\U000E0041\U000E0042\U000E007Fb"},
	{"fillers", "a\u3164\u115f\u1160\uffa0b"},
	{"variation selectors", "a\ufe0f\ufe00\U000E0100b"},
	{"private and unassigned", "a\ue000\U000F0000\ufffe\U0010FFFFb"},
	{"entity", "&lt;script&gt; &#64;someone &amp; &copy; &#x3c;"},
	{"spaces", " \t\n" + strings.Repeat(" \t\n", 30000) + "x"},
	{"long", strings.Repeat("A", 200000)},
	{"long multibyte", strings.Repeat("가", 100000)},
	{"long escapes", strings.Repeat("`{[](", 40000)},
}

// hostileInput builds an input in which every text somebody else can choose is text. The decision is put
// together by hand, so that also the fields the gate would have validated hold it.
func hostileInput(text string) Input {
	f := core.Finding{
		Provider: text, Check: text, ID: text, Aliases: []string{text, text + "2"}, Kind: core.Kind(text),
		Severity: core.Severity(text), Title: text,
		Location: core.Location{
			Path: text, Line: 3, EndLine: 5, Resource: text, Package: text, Version: text, Fixed: text, Image: text,
			URL: text, Method: text, Param: text,
		},
		Description: text, Remediation: text, Evidence: text, Refs: []string{text}, CWE: []string{text, "CWE-79"},
		Controls: []string{text}, Confidence: text, Component: text, Anchor: text, Fingerprint: text,
	}
	inFile := f
	inFile.Kind, inFile.Severity = core.KindSecret, core.SeverityCritical
	inFile.Location = core.Location{Path: "src/app.go", Line: 3, EndLine: 5, Resource: text}
	inFile.Fingerprint = "0123456789abcdef01234567"
	gap := f
	gap.Kind, gap.Severity = core.KindGap, core.SeverityHigh
	gap.Location = core.Location{Path: text}
	exception := &policy.Exception{
		Rule: text, ID: text, Fingerprint: text, Provider: text, Check: text, Path: text, Component: text,
		Reason: text, Owner: text, Expires: text,
	}
	d := &policy.Decision{
		Schema: text, Verdict: policy.Verdict(text), JudgedAt: judgedAt,
		Errors: []string{text, "결과를 판정할 수 없어요 (제공자 \"" + text + "\")"},
		ProviderProblems: []policy.ProviderProblem{
			{Provider: text, Stage: core.Stage(text), Target: text, Kind: policy.ProblemKind(text), Outcome: policy.Outcome(text),
				Reason: text, Required: true, Skip: core.SkipReason(text), Checks: []string{text, text}, Detail: text},
			{Provider: text, Kind: policy.ProblemMissing, Outcome: policy.OutcomeWarn, Reason: text},
		},
		Findings: []policy.FindingDecision{
			{Finding: f, Outcome: policy.Outcome(text), Severity: core.Severity(text), OriginalSeverity: core.Severity(text + "0"), Reason: text},
			{Finding: inFile, Outcome: policy.OutcomeBlock, Severity: core.SeverityCritical, Reason: text},
			{Finding: inFile, Outcome: policy.OutcomeWarn, Severity: core.SeverityMedium, Reason: text},
			{Finding: f, Outcome: policy.OutcomeRecord, Severity: core.SeverityLow, Reason: text},
			{Finding: inFile, Outcome: policy.OutcomeIgnored, Severity: core.SeverityHigh, Reason: text, Exception: exception},
			{Finding: f, Outcome: policy.OutcomeIgnored, Severity: core.SeverityLow, Reason: text},
			{Finding: inFile, Outcome: policy.OutcomeBaselined, Severity: core.SeverityInfo, Reason: text},
			{Finding: gap, Outcome: policy.OutcomeBlock, Severity: core.SeverityHigh, Reason: text},
			{Finding: gap, Outcome: policy.OutcomeIgnored, Severity: core.SeverityHigh, Reason: text, Exception: exception},
		},
		ExpiredRules: []policy.Exception{*exception},
		UnusedRules:  []policy.Exception{*exception},
	}
	run := &core.Result{
		Schema: core.ResultSchema, Provider: text, Stage: core.StageSource, Status: core.StatusOK, Reason: text, Target: text,
		Tool:     &core.ToolInfo{Name: text, Version: text, Digest: text, Unpinned: true},
		Checks:   []core.CheckRun{{ID: text, Status: core.CheckFail, Detail: text, Findings: 3}, {ID: "sca.vuln", Status: core.CheckStatus(text)}},
		Findings: []core.Finding{f, inFile, inFile, f, inFile, f, inFile, gap, gap},
		Notes:    []string{text, text},
	}
	failed := &core.Result{
		Schema: core.ResultSchema, Provider: "broken", Stage: core.Stage(text), Status: core.StatusError, Reason: text,
		Checks: []core.CheckRun{{ID: text, Status: core.CheckError, Detail: text}},
	}
	skipped := &core.Result{
		Schema: core.ResultSchema, Provider: "skipped", Stage: core.StageSource, Status: core.StatusSkipped,
		Skip: core.SkipReason(text), Reason: text,
	}
	return Input{
		Decision: d, Results: []*core.Result{run, failed, skipped, nil},
		Meta: Meta{Stage: text, Ref: text, Commit: text, Version: text},
	}
}

// visible reports whether s is what clean promises: valid UTF-8 made of characters clean keeps, single
// spaces between them and none at the ends.
func visible(s string) bool {
	if !utf8.ValidString(s) || strings.HasPrefix(s, " ") || strings.HasSuffix(s, " ") || strings.Contains(s, "  ") {
		return false
	}
	for _, r := range s {
		if r == ' ' {
			continue
		}
		if c := classify(r, utf8.RuneLen(r)); c != classKeep && c != classMark {
			return false
		}
	}
	return true
}

// splitCodeSpans takes a line of Markdown apart the way CommonMark does (0.31.2 §6.1): a backtick string
// opens a code span that ends at the next backtick string of the same length. It returns the text outside
// code spans, the contents of the spans, and whether every backtick string found its partner.
func splitCodeSpans(text string) (outside string, spans []string, balanced bool) {
	var out strings.Builder
	runAt := func(i int) int {
		n := 0
		for i+n < len(text) && text[i+n] == '`' {
			n++
		}
		return n
	}
	for i := 0; i < len(text); {
		if text[i] != '`' {
			out.WriteByte(text[i])
			i++
			continue
		}
		open := runAt(i)
		closeAt := -1
		for j := i + open; j < len(text); {
			if text[j] != '`' {
				j++
				continue
			}
			n := runAt(j)
			if n == open {
				closeAt = j
				break
			}
			j += n
		}
		if closeAt < 0 {
			return out.String() + text[i:], spans, false
		}
		if open > maxTickRun+1 {
			return out.String() + text[i:], spans, false
		}
		spans = append(spans, text[i+open:closeAt])
		out.WriteString("\x00") // where a span stood
		i = closeAt + open
	}
	return out.String(), spans, true
}

// trustedPrefixes are the ways a line of a summary may begin: all of them are written by the renderer.
var trustedPrefixes = []string{"## ", "### ", "- ", "  - ", "| ", "<!-- secgate:report:"}

// checkMarkdown fails the test when a summary holds anything outside a code span that the renderer did not
// write itself. The renderer's own text is known not to use the characters Markdown and GitHub give a
// meaning to, apart from the few forms listed here, so their absence outside code spans is the proof that
// no untrusted text got out: no mention ("@"), no issue ("#" away from the start of a heading), no link or
// image ("[", "]", "!", an address), no HTML or entity ("<", ">", "&"), no escape ("\\").
func checkMarkdown(t testing.TB, out []byte, links ...string) {
	t.Helper()
	text := string(out)
	if !utf8.ValidString(text) {
		t.Fatalf("summary is not valid UTF-8")
	}
	if strings.Contains(text, "##[") {
		t.Errorf("summary holds %q, which the runner reads as a command", "##[")
	}
	for n, full := range strings.Split(text, "\n") {
		if full == "" {
			continue
		}
		if strings.HasPrefix(strings.TrimLeftFunc(full, unicode.IsSpace), "::") {
			t.Errorf("line %d begins with \"::\": %q", n+1, clip(full))
		}
		for _, r := range full {
			if r != ' ' && classify(r, utf8.RuneLen(r)) == classBad {
				t.Errorf("line %d holds a character that is not visible (%U): %q", n+1, r, clip(full))
			}
		}
		start := false
		for _, p := range trustedPrefixes {
			start = start || strings.HasPrefix(full, p)
		}
		if first, _ := utf8.DecodeRuneInString(full); !start && !unicode.IsLetter(first) && !strings.HasPrefix(full, "**") {
			t.Errorf("line %d does not begin with text of the renderer: %q", n+1, clip(full))
		}
		outside, spans, balanced := splitCodeSpans(full)
		if !balanced {
			t.Errorf("line %d has a backtick string without a partner: %q", n+1, clip(full))
			continue
		}
		for _, s := range spans {
			if strings.TrimSpace(s) == "" {
				t.Errorf("line %d has an empty code span: %q", n+1, clip(full))
			}
		}
		for _, link := range links {
			outside = strings.ReplaceAll(outside, link, "")
		}
		if strings.HasPrefix(outside, "<!-- secgate:report:") && strings.HasSuffix(outside, " -->") && n == 0 {
			continue
		}
		outside = strings.TrimLeft(outside, "#")
		outside = strings.ReplaceAll(outside, "**", "")
		if strings.HasPrefix(full, "|") {
			outside = strings.ReplaceAll(outside, "|", "")
		}
		if i := strings.IndexAny(outside, "`<>[]!@#&\\~$^=+_*|{}"); i >= 0 {
			t.Errorf("line %d has %q outside a code span: %q", n+1, outside[i], clip(full))
		}
		for _, word := range []string{"http", "www.", "://", "mailto", "GH-"} {
			if strings.Contains(outside, word) {
				t.Errorf("line %d has %q outside a code span: %q", n+1, word, clip(full))
			}
		}
		if emojiName.MatchString(outside) || hexRun.MatchString(outside) {
			t.Errorf("line %d has an emoji name or a run of hexadecimal digits outside a code span: %q", n+1, clip(full))
		}
	}
}

func clip(s string) string {
	if len(s) > 240 {
		return s[:240] + "…"
	}
	return s
}

// sample is a run as the gate sees it on an ordinary bad day: a leaked credential and a vulnerable
// dependency that stop the deploy, a place that could not be examined, a warning, a finding that is only
// recorded, an exception in use, one that has expired and one that matches nothing, a provider that failed
// and one that had nothing to examine. The decision is the real gate's.
func sample(t testing.TB) Input {
	t.Helper()
	secret := finding(func(f *core.Finding) {
		f.Check, f.ID, f.Kind, f.Severity = "secrets.scan", "generic-api-key", core.KindSecret, core.SeverityCritical
		f.Title = "저장소에 자격 증명이 들어 있어요"
		f.Location = core.Location{Path: "deploy/app.env", Line: 4, EndLine: 4}
		f.Remediation = "키를 폐기하고 새로 발급한 뒤 기록에서도 지워 주세요."
		f.Evidence = "API_KEY=[redacted]"
		f.Description = "커밋에 API 키처럼 보이는 값이 있어요."
	})
	vuln := finding(func(f *core.Finding) {
		f.Aliases, f.CWE = []string{"GHSA-aaaa-bbbb-cccc"}, []string{"CWE-1321"}
		f.Refs = []string{"https://advisories.example/CVE-2024-0001"}
	})
	medium := finding(func(f *core.Finding) {
		f.ID, f.Severity, f.Title = "CVE-2024-0002", core.SeverityMedium, "minimist: 인자 주입"
		f.Location = core.Location{Path: "web/package-lock.json", Line: 40, Package: "minimist", Version: "1.2.5", Fixed: "1.2.6"}
		f.Remediation = "minimist 를 1.2.6 이상으로 올려 주세요."
	})
	low := finding(func(f *core.Finding) {
		f.ID, f.Severity, f.Title = "CVE-2024-0004", core.SeverityLow, "debug: 느린 정규식"
		f.Location = core.Location{Path: "web/package-lock.json", Line: 77, Package: "debug", Version: "4.3.1", Fixed: "4.3.2"}
		f.Remediation = "debug 를 4.3.2 이상으로 올려 주세요."
	})
	excepted := finding(func(f *core.Finding) {
		f.ID, f.Title = "CVE-2024-0003", "axios: 서버 쪽 요청 위조"
		f.Location = core.Location{Path: "web/package-lock.json", Line: 90, Package: "axios", Version: "1.6.0", Fixed: "1.6.1"}
		f.Remediation = "axios 를 1.6.1 이상으로 올려 주세요."
	})
	gap := finding(func(f *core.Finding) {
		f.ID, f.Kind, f.Title = "lockfile.unreadable", core.KindGap, "잠금 파일을 읽지 못했어요"
		f.Location = core.Location{Path: "api/Cargo.lock"}
		f.Remediation = "잠금 파일을 다시 만들어 커밋해 주세요."
		f.Description = "파일이 깨져 있어서 의존성을 하나도 확인하지 못했어요."
	})
	image := finding(func(f *core.Finding) {
		f.Check, f.ID, f.Severity, f.Title = "image.vuln", "CVE-2024-0005", core.SeverityCritical, "openssl: 버퍼 넘침"
		f.Location = core.Location{Image: "registry.example/app:1.0", Package: "openssl", Version: "3.0.1", Fixed: "3.0.2"}
		f.Remediation = "기본 이미지를 새로 받아 다시 빌드해 주세요."
	})

	secrets := result(t, "gitleaks", core.StageSource, secret)
	deps := result(t, "trivy", core.StageSource, vuln, medium, low, excepted, gap)
	deps.Tool = &core.ToolInfo{Name: "trivy", Version: "0.58.1"}
	deps.Note("오프라인 DB 로 검사했어요. DB 날짜는 2026-12-20 이에요.")
	images := result(t, "trivy-image", core.StageArtifact, image)
	images.Target = "registry.example/app:1.0"
	static := result(t, "semgrep", core.StageSource)
	failed := core.NewResult("osv", core.StageSource)
	failed.Status, failed.Reason = core.StatusError, "취약점 DB 를 내려받지 못했어요."
	if err := failed.Finalize(nil); err != nil {
		t.Fatal(err)
	}
	idle := core.NewResult("zap", core.StageRuntime)
	idle.Status, idle.Skip, idle.Reason = core.StatusSkipped, core.SkipNotApplicable, "설정에 실행 대상이 없어요."
	if err := idle.Finalize(nil); err != nil {
		t.Fatal(err)
	}

	pol := basePolicy()
	pol.Ignore = []config.IgnoreRule{
		{ID: "CVE-2024-0003", Reason: "서버에서 쓰지 않는 경로예요. 다음 배포 때 올려요.", Owner: "platform", Expires: expires(2027, 3, 1)},
		{ID: "CVE-2023-9999", Reason: "지난 분기의 예외예요.", Owner: "platform", Expires: expires(2026, 11, 30)},
		{ID: "CVE-2022-0000", Reason: "이제 없는 의존성이에요.", Expires: expires(2027, 1, 31)},
	}
	results := []*core.Result{secrets, deps, images, static, failed, idle}
	return Input{
		Decision: decide(t, pol, results...), Results: results,
		Meta: Meta{Stage: "source", Ref: "refs/pull/12/merge", Commit: "0123456789abcdef0123456789abcdef01234567", Version: "0.4.0"},
	}
}
