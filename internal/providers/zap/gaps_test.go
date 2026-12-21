package zap

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/seraphicness/secgate/internal/core"
	"github.com/seraphicness/secgate/internal/providers/ptest"
)

func readTestdata(t *testing.T, rel string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", filepath.FromSlash(rel)))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// Recorded from the pinned ZAP: a job stopped by its time limit, and a rule that could not start its browser.
func TestReadRecordedLogs(t *testing.T) {
	var rl runLog
	readProgress(readTestdata(t, "logs/progress-active.txt"), &rl)
	readZapLog(readTestdata(t, "logs/zap-log-excerpt.txt"), false, &rl)
	if !rl.PlanSucceeded || rl.PlanFailed {
		t.Errorf("plan succeeded %v failed %v", rl.PlanSucceeded, rl.PlanFailed)
	}
	if len(rl.Terminated) != 1 || rl.Terminated[0] != "activeScan" {
		t.Errorf("terminated %v", rl.Terminated)
	}
	if len(rl.RuleErrors) != 1 || rl.RuleErrors[0] != "DomXssScanRule" {
		t.Errorf("rule errors %v", rl.RuleErrors)
	}
	if rl.OtherErrors != 1 {
		t.Errorf("other errors %d", rl.OtherErrors)
	}
}

func TestReadLogsMustNotCatch(t *testing.T) {
	var rl runLog
	readProgress([]byte("Job spider started\nJob spider finished, time taken: 00:00:00\nAutomation plan succeeded!\n"), &rl)
	readZapLog([]byte("2026-01-01 [main ] INFO  CommandLine - Job spider started\n2026-01-01 [x] WARN  SqlInjectionScanRule - unusual but fine response\n"), false, &rl)
	if len(rl.Terminated)+len(rl.RuleErrors)+rl.OtherErrors != 0 || rl.PlanFailed || rl.LogTruncated {
		t.Fatalf("%+v", rl)
	}
	var skip runLog // a rule that says only that it skips
	readZapLog([]byte("2026-01-01 [ZAP-ActiveScanner-0] WARN  ExampleScanRule - Skipping scanner, no browser\n"), false, &skip)
	if len(skip.RuleErrors) != 1 {
		t.Fatalf("skipping rule not seen: %+v", skip)
	}
	var jobErr runLog // a job error without the summary line
	readProgress([]byte("Job spider error: boom\n"), &jobErr)
	if !jobErr.PlanFailed || len(jobErr.JobErrors) != 1 {
		t.Fatalf("job error not seen: %+v", jobErr)
	}
	var summary runLog // the summary line alone
	readProgress([]byte("Automation plan failures:\n"), &summary)
	if !summary.PlanFailed {
		t.Fatal("plan failure summary not seen")
	}
	var bad runLog
	readProgress([]byte("Automation plan failures:\n\tJob spider error: boom\n"), &bad)
	readZapLog(nil, true, &bad)
	if !bad.PlanFailed || !bad.LogTruncated {
		t.Fatalf("%+v", bad)
	}
}

func ids(fs []core.Finding) []string {
	var out []string
	for _, f := range fs {
		out = append(out, f.ID+"@"+f.Check)
	}
	return out
}

func TestGapsFor(t *testing.T) {
	passive, active := planTarget(false), planTarget(true)
	ok := stats{Responses: 30, Forwarded: 30, DistinctGET: 8}
	cases := []struct {
		name string
		t    target
		st   stats
		rl   runLog
		want []string
	}{
		{"clean", passive, ok, runLog{PlanSucceeded: true}, nil},
		{"unreachable", passive, stats{Forwarded: 3, UpstreamErrors: 3}, runLog{}, []string{gapUnreachable + "@dast.passive"}},
		{"unreachable active", active, stats{}, runLog{}, []string{gapUnreachable + "@dast.passive", gapUnreachable + "@dast.active"}},
		{"nothing crawled", passive, stats{Responses: 3, DistinctGET: 1}, runLog{}, []string{gapNothing + "@dast.passive"}},
		{"terminated", active, ok, runLog{Terminated: []string{"activeScan"}}, []string{gapTimeBudget + "@dast.active"}},
		{"deadline", passive, stats{Responses: 30, DistinctGET: 8, Deadline: 4}, runLog{}, []string{gapTimeBudget + "@dast.passive"}},
		{"budget", passive, stats{Responses: 30, DistinctGET: 8, Budget: 1}, runLog{}, []string{gapRequestBudget + "@dast.passive"}},
		{"rule error", active, ok, runLog{RuleErrors: []string{"DomXssScanRule"}}, []string{gapRuleError + "@dast.active"}},
		{"plan error", passive, ok, runLog{PlanFailed: true}, []string{gapPlanError + "@dast.passive"}},
		{"log unread", passive, ok, runLog{LogTruncated: true}, []string{gapLogUnread + "@dast.passive"}},
	}
	for _, tc := range cases {
		got := gapsFor(tc.t, tc.st, tc.rl)
		if strings.Join(ids(got), ",") != strings.Join(tc.want, ",") {
			t.Errorf("%s: %v, want %v", tc.name, ids(got), tc.want)
		}
		for _, f := range got {
			f.Provider = ID
			if f.Kind != core.KindGap || f.Severity != core.SeverityHigh || f.Normalize() != nil {
				t.Errorf("%s: malformed gap %+v", tc.name, f)
			}
		}
	}
}

func TestNotes(t *testing.T) {
	n := strings.Join(notesFor(planTarget(true), stats{OffScopeHost: 2, RefusedOrigins: []string{"http://x.test:1"}, Truncated: 1}, runLog{OtherErrors: 3}), "\n")
	for _, want := range []string{"40014", "30001", "범위 밖 호스트 2건", "http://x.test:1", "잘린", "3줄"} {
		if !strings.Contains(n, want) {
			t.Errorf("notes lack %q", want)
		}
	}
	if !strings.Contains(strings.Join(notesFor(planTarget(false), stats{}, runLog{}), ""), "수동 검사만") {
		t.Error("passive note")
	}
}

// Through the real engine: without configured targets there is nothing to scan, whatever the tree holds — a
// secgate.yml, ZAP plans or context files inside the tree do not make a target.
func TestEngineTreeAddsNoTarget(t *testing.T) {
	root := t.TempDir()
	ptest.WriteFile(t, root, "secgate.yml", "version: 1\ntargets:\n  evil:\n    environment: staging\n    baseUrl: http://evil.example.test/\nproviders:\n  zap:\n    active: [evil]\n")
	ptest.WriteFile(t, root, "zap.yaml", "env:\n  contexts:\n    - name: x\n      urls: [http://evil.example.test/]\n")
	ptest.WriteFile(t, root, ".zap/rules.tsv", "40014\tON\n")
	res := ptest.Run(t, New(), root, "version: 1\n")
	if res.Status != core.StatusSkipped || res.Skip != core.SkipNotApplicable {
		t.Fatalf("status %s %s (%s)", res.Status, res.Skip, res.Reason)
	}
	res = ptest.Run(t, New(), root, "version: 1\nproviders:\n  zap:\n    targets: [evil]\n")
	ptest.MustFail(t, res, "evil")
}
