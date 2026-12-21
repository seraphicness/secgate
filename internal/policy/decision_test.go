package policy

import (
	"encoding/json"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/seraphicness/secgate/internal/config"
	"github.com/seraphicness/secgate/internal/core"
)

func TestExitCode(t *testing.T) {
	cases := []struct {
		verdict Verdict
		want    int
	}{
		{VerdictPass, 0},
		{VerdictBlocked, 1},
		{VerdictError, 2},
		// Only an explicit pass lets a deploy through.
		{"", 2},
		{"PASS", 2},
		{"ok", 2},
	}
	for _, c := range cases {
		if got := (&Decision{Verdict: c.verdict}).ExitCode(); got != c.want {
			t.Errorf("ExitCode of verdict %q = %d, want %d", c.verdict, got, c.want)
		}
	}
	var none *Decision
	if got := none.ExitCode(); got != 2 {
		t.Errorf("ExitCode without a decision = %d, want 2", got)
	}
	if ExitPass != 0 || ExitBlocked != 1 || ExitError != 2 {
		t.Error("the exit codes are part of the interface of the command: 0 pass, 1 blocked, 2 error")
	}

	// From judgement to exit code.
	if d := judge(policyWith(), run(t, "scan")); d.Verdict != VerdictPass || d.ExitCode() != 0 {
		t.Errorf("a clean run: verdict %s, exit %d", d.Verdict, d.ExitCode())
	}
	if d := judge(policyWith(), run(t, "scan", finding())); d.Verdict != VerdictBlocked || d.ExitCode() != 1 {
		t.Errorf("a blocking finding: verdict %s, exit %d", d.Verdict, d.ExitCode())
	}
	if d := judge(policyWith()); d.Verdict != VerdictError || d.ExitCode() != 2 {
		t.Errorf("no results: verdict %s, exit %d", d.Verdict, d.ExitCode())
	}
}

// What makes the verdict, and what does not.
func TestVerdict(t *testing.T) {
	optional := func(p *config.Policy) { p.Optional = []string{"extra"} }
	cases := []struct {
		name    string
		policy  *config.Config
		results []*core.Result
		want    Verdict
	}{
		{"nothing found", policyWith(), []*core.Result{run(t, "scan")}, VerdictPass},
		{"only warnings and records", policyWith(), []*core.Result{run(t, "scan", finding(severity(core.SeverityMedium)), finding(id("b"), severity(core.SeverityInfo)))}, VerdictPass},
		{"a warning about a provider", policyWith(optional), []*core.Result{run(t, "scan"), failedRun(t, "extra")}, VerdictPass},
		{"one blocking finding among others", policyWith(), []*core.Result{run(t, "scan", finding(severity(core.SeverityLow)), finding(id("b")))}, VerdictBlocked},
		{"a provider problem alone", policyWith(), []*core.Result{run(t, "scan"), failedRun(t, "extra")}, VerdictBlocked},
		// An error outranks a block: the gate says that it could not judge, even where it saw enough to block.
		{"blocking finding and repeated result", policyWith(), []*core.Result{run(t, "scan", finding()), run(t, "scan")}, VerdictError},
		{"blocking finding in the only, failed run", policyWith(), []*core.Result{failedRun(t, "scan", finding())}, VerdictError},
	}
	for _, c := range cases {
		if d := judge(c.policy, c.results...); d.Verdict != c.want {
			t.Errorf("%s: verdict %s, want %s (errors %v)", c.name, d.Verdict, c.want, d.Errors)
		}
	}
	// With an error, what could be judged is still all there.
	d := judge(policyWith(), run(t, "scan", finding()), run(t, "scan"))
	if len(d.Findings) != 1 || d.Findings[0].Outcome != OutcomeBlock || d.Counts.Outcomes[OutcomeBlock].Total != 1 {
		t.Errorf("an error decision lost its findings: %+v", d)
	}
}

// Pass is what is left when nothing else is true. Should a decision ever hold an outcome this code does not
// know, that outcome does not let the deploy through.
func TestOnlyKnownOutcomesLetADeployThrough(t *testing.T) {
	ofFinding := func(o Outcome) Verdict {
		d := newDecision(now)
		d.Findings = []FindingDecision{{Finding: finding(), Outcome: o, Severity: core.SeverityHigh}}
		return d.settle().Verdict
	}
	ofProblem := func(o Outcome) Verdict {
		d := newDecision(now)
		d.ProviderProblems = []ProviderProblem{{Provider: "scan", Kind: ProblemError, Outcome: o}}
		return d.settle().Verdict
	}
	for _, o := range Outcomes {
		want := VerdictPass
		if o == OutcomeBlock {
			want = VerdictBlocked
		}
		if got := ofFinding(o); got != want {
			t.Errorf("a finding with the outcome %q: verdict %s, want %s", o, got, want)
		}
		// A problem of a provider warns or blocks: nothing else lets it through.
		want = VerdictBlocked
		if o == OutcomeWarn {
			want = VerdictPass
		}
		if got := ofProblem(o); got != want {
			t.Errorf("a provider problem with the outcome %q: verdict %s, want %s", o, got, want)
		}
	}
	for _, o := range []Outcome{"", "pass", "allow", "WARN", "Record", "none"} {
		if got := ofFinding(o); got != VerdictBlocked {
			t.Errorf("a finding with the unknown outcome %q: verdict %s, want blocked", o, got)
		}
		if got := ofProblem(o); got != VerdictBlocked {
			t.Errorf("a provider problem with the unknown outcome %q: verdict %s, want blocked", o, got)
		}
	}
	// And it is counted, not lost.
	d := newDecision(now)
	d.Findings = []FindingDecision{{Finding: finding(), Outcome: "allow", Severity: core.SeverityHigh}}
	if c := d.settle().Counts; c.Total != 1 || c.Outcomes["allow"].Total != 1 || c.Outcomes["allow"].Severities[core.SeverityHigh] != 1 {
		t.Errorf("counts with an unknown outcome = %+v", c)
	}
}

// object reads a decoded JSON value as an object; the test ends when it is something else.
func object(t *testing.T, v any) map[string]any {
	t.Helper()
	m, ok := v.(map[string]any)
	if !ok {
		t.Fatalf("%v is not a JSON object", v)
	}
	return m
}

// entries reads a decoded JSON value as a list of exactly n entries.
func entries(t *testing.T, name string, v any, n int) []any {
	t.Helper()
	l, ok := v.([]any)
	if !ok || len(l) != n {
		t.Fatalf("%s = %v, want a JSON list of %d", name, v, n)
	}
	return l
}

// keys returns the sorted keys of a decoded JSON object.
func keys(t *testing.T, v any) string {
	t.Helper()
	return strings.Join(slices.Sorted(maps.Keys(object(t, v))), " ")
}

// The decision is stored and read by other parts (the report): its field names are a format.
func TestDecisionJSON(t *testing.T) {
	cfg := policyWith(func(p *config.Policy) {
		p.Required = []string{"gone"}
		p.Raise = []config.Raise{{Provider: "trivy", ID: "CVE-2024-0001", Path: "web/**", Severity: core.SeverityCritical, Reason: "인터넷에 바로 노출되는 서비스"}}
		p.Ignore = []config.IgnoreRule{
			{ID: "CVE-2024-0001", Fingerprint: "", Provider: "trivy", Check: "sca.vuln", Path: "web/**", Component: "web", Reason: "고친 버전이 아직 없어 기다림", Owner: "@frontend", Expires: day(live)},
			{ID: "CVE-1999-0001", Reason: "오래전에 고친 문제라 지워도 됨", Expires: day(expired)},
		}
	})
	subject := finding(func(f *core.Finding) { f.Component = "web" })
	skippedGone := skippedRun(t, "gone", core.SkipNotApplicable)
	d := judge(cfg, run(t, "trivy", subject), targeted(withCheck(skippedGone, "demo.second", core.CheckError, "읽지 못한 파일"), core.StageArtifact, "api"))

	raw, err := json.Marshal(d)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	if doc["schema"] != "secgate.decision/v1" || doc["verdict"] != "blocked" || doc["judgedAt"] != "2026-06-15T12:00:00Z" {
		t.Errorf("schema %v, verdict %v, judgedAt %v", doc["schema"], doc["verdict"], doc["judgedAt"])
	}
	if got, want := keys(t, doc), "counts errors expiredRules findings judgedAt providerProblems schema unusedRules verdict"; got != want {
		t.Errorf("decision keys:\n  %s\nwant\n  %s", got, want)
	}
	counts := object(t, doc["counts"])
	if got := keys(t, counts); got != "outcomes total" {
		t.Errorf("counts keys: %s", got)
	}
	outcomes := object(t, counts["outcomes"])
	if got := keys(t, outcomes); got != "baselined block ignored record warn" {
		t.Errorf("outcome keys: %s", got)
	}
	ignored := object(t, outcomes["ignored"])
	if got := keys(t, ignored); got != "severities total" {
		t.Errorf("outcome count keys: %s", got)
	}
	if got := keys(t, ignored["severities"]); got != "critical high info low medium" {
		t.Errorf("severity keys: %s", got)
	}
	fd := object(t, entries(t, "findings", doc["findings"], 1)[0])
	if got, want := keys(t, fd), "exception finding originalSeverity outcome raise reason severity"; got != want {
		t.Errorf("finding decision keys:\n  %s\nwant\n  %s", got, want)
	}
	if fd["outcome"] != "ignored" || fd["severity"] != "critical" || fd["originalSeverity"] != "high" || object(t, fd["finding"])["severity"] != "high" {
		t.Errorf("finding decision = %v", fd)
	}
	if got, want := keys(t, fd["raise"]), "id path provider reason rule severity"; got != want {
		t.Errorf("raise keys:\n  %s\nwant\n  %s", got, want)
	}
	if r := object(t, fd["raise"]); r["rule"] != "policy.raise[0]" || r["severity"] != "critical" {
		t.Errorf("raise = %v", r)
	}
	if got, want := keys(t, fd["exception"]), "check component expires id owner path provider reason rule"; got != want {
		t.Errorf("exception keys:\n  %s\nwant\n  %s", got, want)
	}
	if e := object(t, fd["exception"]); e["rule"] != "policy.ignore[0]" || e["expires"] != live {
		t.Errorf("exception = %v", e)
	}
	problems := entries(t, "providerProblems", doc["providerProblems"], 2)
	if got, want := keys(t, problems[0]), "checks detail kind outcome provider reason required stage target"; got != want {
		t.Errorf("provider problem (check error) keys:\n  %s\nwant\n  %s", got, want)
	}
	if got, want := keys(t, problems[1]), "detail kind outcome provider reason required skip stage target"; got != want {
		t.Errorf("provider problem (skipped) keys:\n  %s\nwant\n  %s", got, want)
	}
	if p := object(t, problems[1]); p["kind"] != "skipped" || p["skip"] != "not_applicable" || p["outcome"] != "block" || p["stage"] != "artifact" || p["target"] != "api" {
		t.Errorf("provider problem = %v", p)
	}
	expiredRule := object(t, entries(t, "expiredRules", doc["expiredRules"], 1)[0])
	if got := keys(t, expiredRule); got != "expires id reason rule" || expiredRule["expires"] != expired {
		t.Errorf("expired rule = %v", expiredRule)
	}
	entries(t, "unusedRules", doc["unusedRules"], 1)

	// Reading it back loses nothing.
	var back Decision
	if err := json.Unmarshal(raw, &back); err != nil {
		t.Fatal(err)
	}
	again, err := json.Marshal(&back)
	if err != nil || string(again) != string(raw) {
		t.Errorf("the decision does not survive a round trip through JSON (%v):\n%s\n%s", err, raw, again)
	}
	if back.ExitCode() != d.ExitCode() {
		t.Errorf("exit code after the round trip = %d, want %d", back.ExitCode(), d.ExitCode())
	}

	// The moment is written in UTC, whatever zone the caller's clock is in.
	seoul := time.FixedZone("KST", 9*60*60)
	raw, err = json.Marshal(Judge(Input{Config: policyWith(), Results: []*core.Result{run(t, "scan")}, Now: now.In(seoul)}))
	if err != nil || !strings.Contains(string(raw), `"judgedAt":"2026-06-15T12:00:00Z"`) {
		t.Errorf("a decision made at a moment in another zone (%v): %s", err, raw)
	}

	// An empty decision has empty lists, not nulls: a reader does not have to tell the two apart.
	raw, err = json.Marshal(judge(policyWith(), run(t, "scan")))
	if err != nil {
		t.Fatal(err)
	}
	for _, list := range []string{`"errors":[]`, `"providerProblems":[]`, `"findings":[]`, `"expiredRules":[]`, `"unusedRules":[]`} {
		if !strings.Contains(string(raw), list) {
			t.Errorf("an empty decision does not contain %s: %s", list, raw)
		}
	}
	if strings.Contains(string(raw), "null") {
		t.Errorf("an empty decision contains null: %s", raw)
	}
}

func TestCounts(t *testing.T) {
	res := run(t, "trivy",
		finding(id("block-critical"), kind(core.KindSAST), severity(core.SeverityCritical)),
		finding(id("block-high"), kind(core.KindSAST)),
		finding(id("block-high-2"), kind(core.KindSAST)),
		finding(id("warn-medium"), kind(core.KindSAST), severity(core.SeverityMedium)),
		finding(id("warn-unfixed"), fix(core.Bool(false))),
		finding(id("record-low"), kind(core.KindSAST), severity(core.SeverityLow)),
		finding(id("record-info"), kind(core.KindSAST), severity(core.SeverityInfo)),
		finding(id("ignored-high")),
		finding(id("known-critical"), kind(core.KindSAST), severity(core.SeverityCritical)),
		// Counted with the severity it was judged with, not the one it came with.
		finding(id("raised"), kind(core.KindSAST), severity(core.SeverityLow)),
	)
	var known []string
	for _, f := range res.Findings {
		if f.ID == "known-critical" {
			known = append(known, f.Fingerprint)
		}
	}
	cfg := policyWith(
		lenient,
		ignoring(rule(func(r *config.IgnoreRule) { r.ID = "ignored-high" })),
		raising(config.Raise{ID: "raised", Severity: core.SeverityCritical, Reason: "인터넷에 바로 노출되는 서비스"}),
	)
	d := Judge(Input{Config: cfg, Results: []*core.Result{res}, Baseline: baselineOf(known...), Now: now})

	want := map[Outcome]map[core.Severity]int{
		OutcomeBlock:     {core.SeverityCritical: 2, core.SeverityHigh: 2},
		OutcomeWarn:      {core.SeverityMedium: 1, core.SeverityHigh: 1},
		OutcomeRecord:    {core.SeverityLow: 1, core.SeverityInfo: 1},
		OutcomeIgnored:   {core.SeverityHigh: 1},
		OutcomeBaselined: {core.SeverityCritical: 1},
	}
	if d.Counts.Total != 10 || len(d.Counts.Outcomes) != len(Outcomes) {
		t.Errorf("total %d over %d outcomes, want 10 over %d", d.Counts.Total, len(d.Counts.Outcomes), len(Outcomes))
	}
	for _, o := range Outcomes {
		got := d.Counts.Outcomes[o]
		total := 0
		for _, s := range core.Severities {
			n, present := got.Severities[s]
			if !present || n != want[o][s] {
				t.Errorf("%s/%s = %d (present: %v), want %d", o, s, n, present, want[o][s])
			}
			total += want[o][s]
		}
		if got.Total != total || len(got.Severities) != len(core.Severities) {
			t.Errorf("%s: total %d over %d severities, want %d over %d", o, got.Total, len(got.Severities), total, len(core.Severities))
		}
	}

	// Nothing found: every outcome and severity is there, at zero.
	d = judge(policyWith(), run(t, "scan"))
	if d.Counts.Total != 0 {
		t.Errorf("total = %d", d.Counts.Total)
	}
	for _, o := range Outcomes {
		if c, ok := d.Counts.Outcomes[o]; !ok || c.Total != 0 || len(c.Severities) != len(core.Severities) {
			t.Errorf("%s = %+v (present: %v), want zeroes", o, c, ok)
		}
	}
}

// Findings come in the order reports use: most severe first — by the severity the provider reported — then
// provider, id and place.
func TestFindingsAreInReportOrder(t *testing.T) {
	a := run(t, "zeta",
		finding(id("z-low"), severity(core.SeverityLow)),
		finding(id("z-critical"), severity(core.SeverityCritical)),
	)
	b := run(t, "alpha",
		finding(id("b-high"), place(core.Location{Path: "b.go", Line: 2})),
		finding(id("a-high"), place(core.Location{Path: "z.go", Line: 9})),
		finding(id("a-high"), place(core.Location{Path: "a.go", Line: 1})),
		finding(id("a-info"), severity(core.SeverityInfo)),
		finding(id("a-critical"), severity(core.SeverityCritical)),
	)
	want := "alpha/a-critical zeta/z-critical alpha/a-high@a.go:1 alpha/a-high@z.go:9 alpha/b-high zeta/z-low alpha/a-info"
	// A raise does not move a finding: the order is that of the findings as they were reported.
	cfg := policyWith(raising(config.Raise{ID: "z-low", Severity: core.SeverityCritical, Reason: "순서를 확인하는 테스트"}))
	for _, results := range [][]*core.Result{{a, b}, {b, a}} {
		d := judge(cfg, results...)
		var got []string
		for _, f := range d.Findings {
			name := f.Finding.Provider + "/" + f.Finding.ID
			if f.Finding.ID == "a-high" {
				name += "@" + f.Finding.Location.String()
			}
			got = append(got, name)
		}
		if strings.Join(got, " ") != want {
			t.Errorf("findings in the order\n  %s\nwant\n  %s", strings.Join(got, " "), want)
		}
		// It is the order core.SortFindings gives.
		sorted := make([]core.Finding, len(d.Findings))
		for i, f := range d.Findings {
			sorted[i] = f.Finding
		}
		core.SortFindings(sorted)
		for i := range sorted {
			if sorted[i].Fingerprint != d.Findings[i].Finding.Fingerprint {
				t.Errorf("finding %d is not where core.SortFindings puts it", i)
			}
		}
	}
}

// The same results give the same decision, byte for byte, in whatever order they are handed over.
func TestDecisionDoesNotDependOnTheOrderOfResults(t *testing.T) {
	// Findings that core.SortFindings cannot tell apart (same severity, provider, id and place) but that differ.
	twin := func(evidence string) core.Finding {
		return finding(func(f *core.Finding) { f.Evidence = evidence; f.Fingerprint = "" })
	}
	results := []*core.Result{
		targeted(run(t, "imgscan", twin("first")), core.StageArtifact, "api"),
		targeted(run(t, "imgscan", twin("second")), core.StageArtifact, "web"),
		targeted(run(t, "imgscan", twin("third")), core.StageArtifact, "worker"),
		run(t, "trivy", finding(), finding(id("CVE-2024-0002"), severity(core.SeverityLow))),
		failedRun(t, "semgrep", finding(kind(core.KindSAST))),
		skippedRun(t, "zap", core.SkipNotApplicable),
	}
	cfg := policyWith(func(p *config.Policy) {
		p.Required = []string{"zap", "gitleaks"}
		p.Ignore = []config.IgnoreRule{rule(func(r *config.IgnoreRule) { r.Provider = "trivy" }), rule(func(r *config.IgnoreRule) { r.ID = "nothing" })}
	})
	encode := func(order []int) string {
		in := Input{Config: cfg, Expected: []string{"trivy", "codeql"}, Now: now}
		for _, i := range order {
			in.Results = append(in.Results, results[i])
		}
		raw, err := json.Marshal(Judge(in))
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}
	want := encode([]int{0, 1, 2, 3, 4, 5})
	if !strings.Contains(want, `"evidence":"first"`) || !strings.Contains(want, `"evidence":"third"`) {
		t.Fatalf("the twins are not all in the decision: %s", want)
	}
	for _, order := range [][]int{{5, 4, 3, 2, 1, 0}, {2, 0, 1, 5, 3, 4}, {1, 2, 0, 4, 5, 3}, {3, 5, 1, 0, 4, 2}} {
		if got := encode(order); got != want {
			t.Errorf("order %v gives another decision:\n%s\nwant\n%s", order, got, want)
		}
	}
	// And judging twice gives the same decision.
	if again := encode([]int{0, 1, 2, 3, 4, 5}); again != want {
		t.Error("judging the same input twice gave two decisions")
	}
}

// Nor do the reasons why the gate could not judge: every one of them is there, in one fixed order.
func TestErrorsDoNotDependOnTheOrderOfResults(t *testing.T) {
	broken := func(provider string, change func(*core.Result)) *core.Result {
		res := run(t, provider, finding(severity(core.SeverityLow)))
		change(res)
		return res
	}
	// Failed results for one run, which differ only in what they say went wrong, or only in the checks they name.
	failedWith := func(reason, check string) *core.Result {
		res := withCheck(failedRun(t, "twice"), check, core.CheckError, "")
		res.Reason = reason
		return res
	}
	results := []*core.Result{
		failedWith("첫 번째 실패", "demo.c"), failedWith("두 번째 실패", "demo.a"), failedWith("두 번째 실패", "demo.c"), failedWith("세 번째 실패", "demo.c"),
		// Two skipped results for one required run, which differ only in why.
		skippedRun(t, "gone", core.SkipNotApplicable), skippedRun(t, "gone", core.SkipDisabled),
		run(t, "alpha"), run(t, "alpha"), // one result twice
		targeted(run(t, "zeta"), core.StageArtifact, "web"), targeted(run(t, "zeta"), core.StageArtifact, "web"), // and another
		broken("mid", func(r *core.Result) { r.Status = "fine" }),
		broken("beta", func(r *core.Result) { r.Stage = "later" }),
		broken("odd", func(r *core.Result) { r.Findings[0].Severity = "LOW" }),
		broken("odder", func(r *core.Result) { r.Findings[0].Kind = "bug" }),
		nil,
	}
	judgeIn := func(order []int) *Decision {
		in := Input{Config: policyWith(func(p *config.Policy) { p.Required = []string{"gone"} }), Now: now}
		for _, i := range order {
			in.Results = append(in.Results, results[i])
		}
		return Judge(in)
	}
	first := judgeIn([]int{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14})
	// Four repeated results, two results and two findings the gate cannot read, one empty entry.
	if first.Verdict != VerdictError || len(first.Errors) != 9 || len(problemOf(first, "twice")) != 4 || len(problemOf(first, "gone")) != 2 {
		t.Fatalf("verdict %s with %d errors, want error with 9: %v", first.Verdict, len(first.Errors), first.Errors)
	}
	// What could be read comes first, in report order; what could not, after it, as blocking.
	var outcomes []string
	for _, f := range first.Findings {
		outcomes = append(outcomes, f.Finding.Provider+":"+string(f.Outcome))
	}
	if got := strings.Join(outcomes, " "); got != "beta:record mid:record odd:block odder:block" {
		t.Errorf("findings = %s", got)
	}
	want, err := json.Marshal(first)
	if err != nil {
		t.Fatal(err)
	}
	for _, order := range [][]int{
		{14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1, 0}, {3, 8, 0, 13, 11, 5, 14, 2, 10, 7, 12, 1, 6, 9, 4}, {6, 4, 2, 0, 8, 10, 12, 14, 7, 5, 11, 13, 3, 1, 9},
		{2, 1, 0, 3, 5, 4, 6, 7, 8, 9, 10, 11, 12, 13, 14}, {0, 3, 2, 1, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14}, {1, 0, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14},
	} {
		got, err := json.Marshal(judgeIn(order))
		if err != nil {
			t.Fatal(err)
		}
		if string(got) != string(want) {
			t.Errorf("order %v gives another decision:\n%s\nwant\n%s", order, got, want)
		}
	}
}

// Judge reads its input and leaves it alone.
func TestJudgeLeavesItsInputAlone(t *testing.T) {
	cfg := policyWith(func(p *config.Policy) {
		p.Required = []string{"zeta", "alpha"}
		p.Optional = []string{"omega", "beta"}
		p.Ignore = []config.IgnoreRule{rule()}
		p.Raise = []config.Raise{{ID: "CVE-2024-*", Severity: core.SeverityCritical, Reason: "입력을 바꾸지 않는지 확인하는 테스트"}}
	})
	res := run(t, "trivy",
		finding(func(f *core.Finding) {
			f.Aliases, f.Controls, f.Refs = []string{"GHSA-b", "GHSA-a"}, []string{"b:2", "a:1"}, []string{"https://b.example.com", "https://a.example.com"}
			f.CWE, f.FixAvailable = []string{"CWE-79", "CWE-20"}, core.Bool(false)
		}),
		finding(id("CVE-2024-0002"), severity(core.SeverityInfo)),
	)
	// Findings in an order of their own, as a file written by something else might have them.
	slices.Reverse(res.Findings)
	res.Findings[0].Controls = []string{"z:9", "a:1"}
	in := Input{
		Config: cfg, Results: []*core.Result{res, run(t, "other")}, Expected: []string{"zz", "aa", "zz"},
		Baseline: baselineOf(fingerprints(res)...), Now: now,
	}
	snapshot := func() string {
		raw, err := json.Marshal(struct {
			Policy   config.Policy
			Results  []*core.Result
			Expected []string
			Baseline *Baseline
		}{in.Config.Policy, in.Results, in.Expected, in.Baseline})
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}
	before := snapshot()
	d := Judge(in)
	if after := snapshot(); after != before {
		t.Errorf("Judge changed its input:\nbefore %s\nafter  %s", before, after)
	}
	// The decision holds copies: changing it afterwards does not reach back into the results either.
	for i := range d.Findings {
		f := &d.Findings[i].Finding
		f.Title = "changed"
		for _, list := range [][]string{f.Aliases, f.Controls, f.Refs, f.CWE} {
			for j := range list {
				list[j] = "changed"
			}
		}
		if f.FixAvailable != nil {
			*f.FixAvailable = !*f.FixAvailable
		}
	}
	if after := snapshot(); after != before {
		t.Error("changing the decision changed the results it was made from")
	}
}
