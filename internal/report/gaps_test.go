package report

import (
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"go/parser"
	"go/token"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/seraphicness/secgate/internal/core"
	"github.com/seraphicness/secgate/internal/policy"
)

// TestKnownGaps pins what the package documentation lists under "What this package does not examine": each
// case shows the limit as it is today, next to a control that shows the same machinery working where it is
// meant to. A case that starts failing means the limit moved; the documentation has to move with it.
func TestKnownGaps(t *testing.T) {
	mark := string(standIn)

	t.Run("a decision made from other results is rendered without a word", func(t *testing.T) {
		judged := okResult("trivy", "", numbered(1))
		shown := okResult("trivy", "", numbered(2))
		in := Input{Decision: decideAll(judged), Results: []*core.Result{shown}}
		got, _ := render(t, in, SummaryOptions{Limit: MaxCommentBytes})
		if strings.Contains(got, "맞지 않아요") || strings.Contains(got, "달라요") {
			t.Error("the summary now notices that decision and results do not belong together")
		}
		// SARIF, which has to match the two, does report it.
		_, report := renderSARIF(t, in, SARIFOptions{})
		if len(report.Left) != 2 || report.Left[0].Kind != LeftNoDecision || report.Left[1].Kind != LeftNoResult {
			t.Errorf("SARIF: %+v", report.Left)
		}
		// The control: a contradiction inside the decision is pointed out.
		in.Decision.Verdict = policy.VerdictPass
		if got, _ := render(t, in, SummaryOptions{Limit: MaxCommentBytes}); !strings.Contains(got, "판정과 목록이 서로 맞지 않아요") {
			t.Error("a pass with a finding that blocks is passed on without a word")
		}
	})

	t.Run("credentials are not masked here", func(t *testing.T) {
		leak := numbered(1, func(f *core.Finding) { f.Evidence = "password=obviously-fake-example-value" })
		masked := numbered(2, func(f *core.Finding) { f.Evidence = "password=[redacted]" })
		run := okResult("gitleaks", "", leak, masked)
		got, _ := render(t, Input{Decision: decideAll(run), Results: []*core.Result{run}}, SummaryOptions{Limit: MaxCommentBytes})
		if !strings.Contains(got, "증거: `password=obviously-fake-example-value`") {
			t.Error("a value the engine did not mask is no longer shown as it came; the package now masks, or drops evidence")
		}
		// The control: what the engine masked stays masked, as the mask.
		if !strings.Contains(got, "증거: `password=[redacted]`") {
			t.Error("a masked value is not rendered as the mask")
		}
	})

	t.Run("texts are cut", func(t *testing.T) {
		long, fits := strings.Repeat("가", showTitle+1), strings.Repeat("나", showTitle)
		run := okResult("trivy", "", numbered(1, func(f *core.Finding) { f.Title = long }), numbered(2, func(f *core.Finding) { f.Title = fits }))
		got, _ := render(t, Input{Decision: decideAll(run), Results: []*core.Result{run}}, SummaryOptions{Limit: MaxStepSummaryBytes})
		if !strings.Contains(got, "`"+strings.Repeat("가", showTitle-1)+"…`") || strings.Contains(got, long) {
			t.Error("a title of 301 characters is no longer cut to 299 and the mark")
		}
		if !strings.Contains(got, "`"+fits+"`") {
			t.Error("a title of 300 characters is cut")
		}
	})

	t.Run("replaced characters are not told apart", func(t *testing.T) {
		cases := []struct {
			name string
			in   []rune
			want []rune
		}{
			{"zero-width non-joiner in a Persian word", []rune{0x0645, 0x06cc, 0x200c, 0x062e, 0x0648}, []rune{0x0645, 0x06cc, 0xfffd, 0x062e, 0x0648}},
			{"zero-width joiner of an emoji sequence", []rune{0x1f468, 0x200d, 0x1f469}, []rune{0x1f468, 0xfffd, 0x1f469}},
			{"variation selector of an emoji", []rune{0x2764, 0xfe0f}, []rune{0x2764, 0xfffd}},
			{"escape character", []rune{'a', 0x1b, 'b'}, []rune{'a', 0xfffd, 'b'}},
			{"five combining marks", []rune{'a', 0x301, 0x301, 0x301, 0x301, 0x301}, []rune{'a', 0x301, 0x301, 0x301, 0x301, 0xfffd}},
			{"combining mark at the start of a text", []rune{0x301, 'a'}, []rune{0xfffd, 'a'}},
			{"combining mark shown on its own after a space", []rune{'a', ' ', 0x301, ' ', 'b'}, []rune{'a', ' ', 0xfffd, ' ', 'b'}},
		}
		for _, c := range cases {
			if got := string(clean(string(c.in), 100, 0)); got != string(c.want) {
				t.Errorf("%s: %q, expected %q", c.name, got, string(c.want))
			}
		}
		if got := Code(strings.Repeat("`", 7)).s; !strings.Contains(got, strings.Repeat("`", 6)+mark) {
			t.Errorf("seven backticks are no longer shortened to six: %q", got)
		}
		pipes := NewTable("이름")
		pipes.Cells(Code("a|b"))
		if got := pipes.render(); !strings.HasSuffix(got, "\n| `a/b` |\n") || Code("a|b").s != "`a|b`" {
			t.Errorf("a pipe is no longer written as a slash in a table cell, or no longer kept outside one: %q", got)
		}
		// The controls: text that is displayed stays as it is.
		for _, plain := range []string{"한글 텍스트", "ไม้ กี่", string([]rune{'a', 0x301, 0x301, 0x301, 0x301}), "🚫 ✅", strings.Repeat("`", 6)} {
			if got := string(clean(plain, 100, capTicks)); got != plain {
				t.Errorf("%q was changed to %q", plain, got)
			}
		}
	})

	t.Run("lookalike text is shown as it is", func(t *testing.T) {
		twin := "tr" + string(rune(0x0456)) + "vy" // a Cyrillic letter in the place of the Latin i
		run := okResult(twin, "", numbered(1, func(f *core.Finding) { f.Title = "secgate 판정: 통과" }))
		got, _ := render(t, Input{Decision: decideAll(run), Results: []*core.Result{run}}, SummaryOptions{Limit: MaxCommentBytes})
		if !strings.Contains(got, "`"+twin+"`") || !strings.Contains(got, "· `secgate 판정: 통과`") {
			t.Error("lookalike text is no longer shown as it came")
		}
		// The control: it is shown inside code spans only; the one verdict at the start of a line is the renderer's.
		if h := headings(got); h[0] != "## secgate 판정: 차단" || strings.Count(got, "\n## ")+strings.Count(got, "\n# ") != 0 {
			t.Errorf("headings: %q", h)
		}
	})

	t.Run("safety rests on the code span of CommonMark", func(t *testing.T) {
		// Inside the span the text is not escaped: a renderer that does not treat a backtick string as a code
		// span would see the HTML.
		if got := Code("<img src=x>").s; got != "`<img src=x>`" {
			t.Errorf("Code no longer leaves the text of a span as it is: %q", got)
		}
		// The control: for CommonMark the text is one span and nothing outside it.
		if outside, spans, balanced := splitCodeSpans(Code("<img src=x>").s); outside != "\x00" || len(spans) != 1 || !balanced {
			t.Errorf("not one code span: %q %q", outside, spans)
		}
	})

	t.Run("the comment limit is counted in bytes", func(t *testing.T) {
		got, report := render(t, bulk(600, "한글로 된 긴 제목이에요"), SummaryOptions{Limit: MaxCommentBytes})
		if len(report.Omitted) == 0 {
			t.Fatal("the fixture is supposed to be cut")
		}
		if n := utf8.RuneCountInString(got); n > MaxCommentBytes*3/4 {
			t.Errorf("the cut summary has %d characters: the limit is no longer counted in bytes, or the fixture is not Korean", n)
		}
		// The control: in bytes the room is used.
		if len(got) < MaxCommentBytes*9/10 {
			t.Errorf("the cut summary has only %d bytes of %d", len(got), MaxCommentBytes)
		}
	})

	t.Run("SARIF leaves out what GitHub cannot show", func(t *testing.T) {
		image := numbered(1, func(f *core.Finding) { f.Location = core.Location{Image: "registry.example/app:1"} })
		excepted := numbered(2, func(f *core.Finding) { f.Severity = core.SeverityCritical })
		done := okResult("done", "", image, excepted, numbered(3))
		failed := okResult("failed", "", numbered(4))
		failed.Status = core.StatusError
		d := decideAll(done, failed)
		d.Findings[1].Outcome, d.Findings[1].Exception = policy.OutcomeIgnored, &policy.Exception{Rule: "policy.ignore[0]", Reason: "이유", Expires: "2027-01-01"}
		in := Input{Decision: d, Results: []*core.Result{done, failed}}

		files, report := renderSARIF(t, in, SARIFOptions{MaxResultsPerRun: 1})
		want := []SARIFLeft{
			{Kind: LeftIncomplete, Provider: "failed", Findings: 1},
			{Kind: LeftNoLocation, Provider: "done", Findings: 1},
			{Kind: LeftLimit, Provider: "done", Findings: 1},
		}
		if len(report.Left) != len(want) || report.Left[0] != want[0] || report.Left[1] != want[1] || report.Left[2] != want[2] {
			t.Errorf("left out: %+v, expected %+v", report.Left, want)
		}
		kept := list(t, allRuns(t, files)["secgate-done secgate/done/source/"], "results")
		if len(kept) != 1 || text(t, kept[0], "ruleId") != "RULE-00003" {
			t.Errorf("what is kept under a limit of one: %v", kept)
		}
		// No columns, only lines.
		if region := at(t, kept[0], "locations", 0, "physicalLocation", "region").(object); len(region) != 1 || region["startLine"] == nil {
			t.Errorf("the region now holds more than a line: %v", region)
		}

		// The controls: with room and an anchor everything of the finished run is in; the excepted finding
		// carries a suppression and keeps the level of its severity; and the findings SARIF leaves out are in
		// the summary and among the annotations.
		files, report = renderSARIF(t, in, SARIFOptions{AnchorPath: "secgate.yml"})
		if report.Results != 3 || len(report.Left) != 1 {
			t.Errorf("with an anchor: %+v", report)
		}
		for _, res := range list(t, allRuns(t, files)["secgate-done secgate/done/source/"], "results") {
			if text(t, res, "ruleId") == "RULE-00002" && (text(t, res, "level") != "error" || len(list(t, res, "suppressions")) != 1) {
				t.Errorf("the excepted critical finding: %v", res)
			}
		}
		summary, _ := render(t, in, SummaryOptions{Limit: MaxCommentBytes})
		lines, _ := annotate(t, in, 100)
		for _, id := range []string{"RULE-00001", "RULE-00004"} {
			if !strings.Contains(summary, "ID: `"+id+"`") || !strings.Contains(strings.Join(lines, "\n"), " "+id+"::") {
				t.Errorf("%s, which SARIF leaves out, is missing from the summary or the annotations", id)
			}
		}
	})

	t.Run("the size of a SARIF file is measured after gzip and Base64, and only then", func(t *testing.T) {
		var findings []core.Finding
		for i := 0; i < 5000; i++ {
			findings = append(findings, numbered(i, func(f *core.Finding) {
				f.Title, f.Remediation, f.Description = strings.Repeat("가", 300), strings.Repeat("나", 600), strings.Repeat("다", 1000)
			}))
		}
		run := okResult("wide", "", findings...)
		files, report := renderSARIF(t, Input{Decision: decideAll(run), Results: []*core.Result{run}}, SARIFOptions{})
		if len(files) != 1 || len(report.Left) != 0 || len(files[0].Data) <= MaxSARIFUploadBytes {
			t.Fatalf("a file that compresses well is expected whole and larger than the limit uncompressed: %d bytes, %+v", len(files[0].Data), report.Left)
		}
		var zipped bytes.Buffer
		zw := gzip.NewWriter(&zipped)
		_, _ = zw.Write(files[0].Data)
		_ = zw.Close()
		if got := uploadSize(files[0].Data); got != base64.StdEncoding.EncodedLen(zipped.Len()) || got <= zipped.Len() {
			t.Errorf("uploadSize is %d; gzip gives %d bytes", got, zipped.Len())
		}
		// The control (a file that does not compress is cut) is TestSARIFAtGitHubsSizeLimit.
	})

	t.Run("the number and the length of annotations are the caller's and the renderer's", func(t *testing.T) {
		in := bulk(2000, strings.Repeat("🚫", 5000))
		lines, report := annotate(t, in, 1000000)
		if len(lines) != report.Total || len(lines) < 1000 {
			t.Errorf("%d lines for %d annotations: the renderer now has a cap of its own", len(lines), report.Total)
		}
		longest := 0
		for _, row := range lines {
			longest = max(longest, len(row))
		}
		if longest > 5000 || longest < 3000 {
			t.Errorf("the longest line is %d bytes; the bounds of the texts changed", longest)
		}
		// The control: the caller's number is kept.
		if lines, _ := annotate(t, in, 10); len(lines) != 10 {
			t.Errorf("%d lines for a maximum of 10", len(lines))
		}
	})

	t.Run("recorded findings are counted, not listed", func(t *testing.T) {
		got, _ := render(t, sample(t), SummaryOptions{Limit: MaxStepSummaryBytes})
		if strings.Contains(got, "debug: 느린 정규식") || !strings.Contains(got, "기록만 한 문제 1건은 이 요약에 하나씩 적지 않아요.") {
			t.Error("the recorded finding is listed, or its count is missing")
		}
		// The control: the warning is listed.
		if !strings.Contains(got, "`minimist: 인자 주입`") {
			t.Error("the warning is not listed")
		}
	})
}

// TestOnlyRenders holds the package to "it only renders": no file of the package, tests apart, imports
// anything that could open a file, read the environment, start a process, look at the clock or reach a
// network. With it, there is no way for the package to print something from the environment.
func TestOnlyRenders(t *testing.T) {
	allowed := map[string]bool{
		"bytes": true, "compress/gzip": true, "crypto/sha256": true, "encoding/base64": true, "encoding/hex": true,
		"encoding": true, "encoding/binary": true, "encoding/json": true, "errors": true, "hash": true, "math": true, "reflect": true, "fmt": true, "io": true, "regexp": true, "slices": true, "sort": true,
		"strconv": true, "strings": true, "unicode": true, "unicode/utf8": true,
		"github.com/seraphicness/secgate/internal/core": true, "github.com/seraphicness/secgate/internal/policy": true,
	}
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	checked := 0
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(token.NewFileSet(), name, nil, parser.ImportsOnly)
		if err != nil {
			t.Fatal(err)
		}
		for _, spec := range file.Imports {
			path, _ := strconv.Unquote(spec.Path.Value)
			checked++
			if !allowed[path] {
				t.Errorf("%s imports %q; a package that only renders has no use for it", name, path)
			}
		}
	}
	if checked < 20 {
		t.Fatalf("only %d imports were looked at; the test no longer sees the code", checked)
	}
	// The control: the test files of the package do import what the package itself must not.
	file, err := parser.ParseFile(token.NewFileSet(), "sarif_test.go", nil, parser.ImportsOnly)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, spec := range file.Imports {
		found = found || spec.Path.Value == `"os"`
	}
	if !found {
		t.Error("the control no longer finds an import the check would refuse")
	}
}

// The table of counts has a row for every outcome of the policy and a column for every severity of the core.
func TestTallyMatchesCore(t *testing.T) {
	if outcomeRows != len(policy.Outcomes) || severityColumns != len(core.Severities)+1 {
		t.Fatalf("the tally has %d rows and %d columns; the policy has %d outcomes and the core %d severities",
			outcomeRows, severityColumns, len(policy.Outcomes), len(core.Severities))
	}
	for i, o := range policy.Outcomes {
		if outcomeRank(o) != i {
			t.Errorf("outcome %q has rank %d, its place in policy.Outcomes is %d", o, outcomeRank(o), i)
		}
	}
	for i, s := range core.Severities {
		if s.Rank() != i || severityRank(s) != i {
			t.Errorf("severity %q has rank %d, its place in core.Severities is %d", s, s.Rank(), i)
		}
	}
	if outcomeRank("defer") != 0 || severityRank("urgent") != -1 {
		t.Error("an unknown outcome has to rank as blocking and an unknown severity before every known one")
	}
}

// Input of any size is rendered in bounded room: the reports stay inside their limits and say what they
// left out.
func TestLargeInputs(t *testing.T) {
	if testing.Short() {
		t.Skip("renders several hundred thousand findings")
	}
	timed := func(name string, f func()) {
		start := time.Now()
		f()
		t.Logf("%s: %s", name, time.Since(start).Round(time.Millisecond))
	}

	t.Run("200,000 findings", func(t *testing.T) {
		in := bulk(200000, "아주 많은 문제 가운데 하나예요")
		timed("comment", func() {
			got, report := render(t, in, SummaryOptions{Limit: MaxCommentBytes, MarkerKey: "gate"})
			if len(report.Omitted) < 4 || !strings.Contains(got, "길이 제한 때문에 28,571건 가운데 ") {
				t.Errorf("omissions: %+v", report.Omitted)
			}
		})
		timed("job summary", func() {
			_, report := render(t, in, SummaryOptions{Limit: MaxStepSummaryBytes})
			if len(report.Omitted) == 0 {
				t.Error("a summary of 200,000 findings is said to be complete")
			}
		})
		timed("annotations", func() {
			lines, report := annotate(t, in, DefaultAnnotations)
			if len(lines) != DefaultAnnotations || report.Total != 20000+3*40000 || report.Omitted != report.Total-DefaultAnnotations+1 {
				t.Errorf("%d lines, %+v", len(lines), report)
			}
			checkAnnotations(t, lines)
		})
		timed("sarif", func() {
			files, report := renderSARIF(t, in, SARIFOptions{})
			cut := 0
			for _, l := range report.Left {
				if l.Kind != LeftLimit {
					t.Errorf("left out for another reason than the limit: %+v", l)
				}
				cut += l.Findings
			}
			if len(files) != 1 || report.Results != 15000 || report.Results+cut != 200000 {
				t.Errorf("%d files, %d results, %d cut", len(files), report.Results, cut)
			}
		})
	})

	t.Run("texts of 50 MB", func(t *testing.T) {
		huge := strings.Repeat("0123456789abcdef가나다라마바사아\n\t\x00\x1b[31m`{[](", 1<<20) // about 50 MB
		in := hostileInput(huge)
		timed("all three", func() {
			got, _ := render(t, in, SummaryOptions{Limit: MaxCommentBytes})
			if len(got) > MaxCommentBytes {
				t.Errorf("%d bytes", len(got))
			}
			lines, _ := annotate(t, in, 100)
			checkAnnotations(t, lines)
			files, _ := renderSARIF(t, in, SARIFOptions{AnchorPath: "secgate.yml"})
			if len(files) != 1 || len(files[0].Data) > 1<<20 {
				t.Errorf("SARIF of %d bytes for nine findings", len(files[0].Data))
			}
		})
	})

	t.Run("a finding with 100,000 names, references and weaknesses", func(t *testing.T) {
		wide := numbered(1, func(f *core.Finding) {
			for i := 0; i < 100000; i++ {
				f.Aliases = append(f.Aliases, "ALIAS-"+strconv.Itoa(i))
				f.Refs = append(f.Refs, "https://advisories.example/"+strconv.Itoa(i))
				f.CWE = append(f.CWE, "CWE-"+strconv.Itoa(i%9000+1))
			}
		})
		run := okResult("wide", "", wide)
		in := Input{Decision: decideAll(run), Results: []*core.Result{run}}
		got, _ := render(t, in, SummaryOptions{Limit: MaxCommentBytes})
		if !strings.Contains(got, "다른 이름: `ALIAS-0`, `ALIAS-1`, `ALIAS-2`, `ALIAS-3`, `ALIAS-4` 외 99,995개") {
			t.Error("the list of names is not cut to five and a count")
		}
		files, _ := renderSARIF(t, in, SARIFOptions{})
		if len(files[0].Data) > 8192 {
			t.Errorf("SARIF of %d bytes for one finding", len(files[0].Data))
		}
	})

	t.Run("10,000 results and 20,000 rules", func(t *testing.T) {
		var results []*core.Result
		for i := 0; i < 10000; i++ {
			results = append(results, okResult("provider-"+strconv.Itoa(i), "", numbered(2*i), numbered(2*i+1)))
		}
		in := Input{Decision: decideAll(results...), Results: results}
		timed("sarif", func() {
			files, report := renderSARIF(t, in, SARIFOptions{})
			if len(files) != 500 || report.Runs != 10000 || report.Results != 20000 {
				t.Errorf("%d files, %+v", len(files), report)
			}
		})
		timed("comment", func() {
			_, report := render(t, in, SummaryOptions{Limit: MaxCommentBytes})
			if len(report.Omitted) != 2 {
				t.Errorf("omissions: %+v", report.Omitted)
			}
		})
	})
}
