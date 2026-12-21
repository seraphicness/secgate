package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/seraphicness/secgate/internal/core"
	"github.com/seraphicness/secgate/internal/engine"
	"github.com/seraphicness/secgate/internal/policy"
)

// The exit status follows the decision: pass, blocked, error. Each row is one kind of run.
func TestScanExitCodes(t *testing.T) {
	cases := []struct {
		name    string
		ps      []engine.Provider
		verdict policy.Verdict
		code    int
	}{
		{"clean", []engine.Provider{&fakeProvider{id: "fake-a"}}, policy.VerdictPass, exitPass},
		{"medium only warns", []engine.Provider{&fakeProvider{id: "fake-a", findings: []core.Finding{finding("X-1", core.SeverityMedium)}}}, policy.VerdictPass, exitPass},
		{"high blocks", []engine.Provider{&fakeProvider{id: "fake-a", findings: []core.Finding{finding("X-1", core.SeverityHigh)}}}, policy.VerdictBlocked, exitBlocked},
		{"a provider that fails blocks", []engine.Provider{&fakeProvider{id: "fake-a"}, &fakeProvider{id: "fake-b", err: errFake}}, policy.VerdictBlocked, exitBlocked},
		{"nothing ran is an error", []engine.Provider{&fakeProvider{id: "fake-a", notApplicable: true}}, policy.VerdictError, exitError},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			l := newLayout(t)
			o := runApp(t, context.Background(), testApp(c.ps...), "scan", "--out", l.out, "--defaults", l.tree)
			mustCode(t, o, c.code)
			d := readDecision(t, l.out)
			if d.Verdict != c.verdict {
				t.Errorf("verdict %s, want %s", d.Verdict, c.verdict)
			}
			r := readRun(t, l.out)
			if !r.Complete || r.Interrupted || r.ExitCode != c.code || r.Verdict != string(c.verdict) {
				t.Errorf("run.json: %+v", r)
			}
			for _, f := range []string{"decision.json", "summary.md", "results/coverage.json", "results/fake-a.json"} {
				if _, err := os.Stat(filepath.Join(l.out, filepath.FromSlash(f))); err != nil {
					t.Errorf("%s: %v", f, err)
				}
			}
		})
	}
}

// Ctrl-C cancels the context: the run is marked incomplete and never ends as a pass, whatever was found.
func TestScanInterruptedIsAnError(t *testing.T) {
	l := newLayout(t)
	slow := &fakeProvider{id: "fake-slow", block: true, started: make(chan struct{})}
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		<-slow.started
		cancel()
	}()
	o := runApp(t, ctx, testApp(&fakeProvider{id: "fake-a"}, slow), "scan", "--out", l.out, "--defaults", l.tree)
	mustCode(t, o, exitError)
	d := readDecision(t, l.out)
	if d.Verdict != policy.VerdictError {
		t.Errorf("verdict %s", d.Verdict)
	}
	mustContain(t, strings.Join(d.Errors, "\n"), "취소")
	r := readRun(t, l.out)
	if r.Complete || !r.Interrupted || r.ExitCode != exitError {
		t.Errorf("run.json: %+v", r)
	}
}

// Even a run whose providers ignore the cancellation and report nothing ends with 2.
func TestScanInterruptedBeforeStartIsAnError(t *testing.T) {
	l := newLayout(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	o := runApp(t, ctx, testApp(&fakeProvider{id: "fake-a"}), "scan", "--out", l.out, "--defaults", l.tree)
	mustCode(t, o, exitError)
	if r := readRun(t, l.out); !r.Interrupted || r.Complete {
		t.Errorf("run.json: %+v", r)
	}
}

// The policy folder handed to providers is never empty (the engine would take the tree) and never in the tree.
func TestScanPolicyDirIsNeverTheTree(t *testing.T) {
	cases := []struct {
		name  string
		setup func(l layout) []string
	}{
		{"defaults", func(l layout) []string { return []string{"--defaults"} }},
		{"config outside", func(l layout) []string {
			write(t, filepath.Join(l.conf, "secgate.yml"), "version: 1\n")
			return []string{"--config", filepath.Join(l.conf, "secgate.yml")}
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			l := newLayout(t)
			var policyDir, root string
			p := &fakeProvider{id: "fake-a", seen: func(env *engine.Env) { policyDir, root = env.PolicyDir, env.Root }}
			args := append([]string{"scan", "--out", l.out}, c.setup(l)...)
			o := runApp(t, context.Background(), testApp(p), append(args, l.tree)...)
			mustCode(t, o, exitPass)
			rp, _ := resolvePath(policyDir)
			rt, _ := resolvePath(root)
			if policyDir == "" || overlaps(rp, rt) {
				t.Fatalf("policy dir %q overlaps the tree %q", policyDir, root)
			}
		})
	}
}

// Where the configuration, the policy folder and the output may be: refusals end with 2, before anything is
// written, and each says how to lift it.
func TestScanRefusals(t *testing.T) {
	cases := []struct {
		name string
		args func(t *testing.T, l layout) []string
		want string
	}{
		{"out in tree", func(t *testing.T, l layout) []string {
			return []string{"--out", filepath.Join(l.tree, "out"), "--defaults"}
		}, "--allow-out-in-tree"},
		{"out is the tree", func(t *testing.T, l layout) []string {
			return []string{"--out", l.tree, "--defaults"}
		}, "--allow-out-in-tree"},
		{"out not empty", func(t *testing.T, l layout) []string {
			write(t, filepath.Join(l.out, "old.json"), "{}")
			return []string{"--out", l.out, "--defaults"}
		}, "비어 있지 않아요"},
		{"out is a file", func(t *testing.T, l layout) []string {
			write(t, l.out, "x")
			return []string{"--out", l.out, "--defaults"}
		}, "폴더가 아니에요"},
		{"config in tree", func(t *testing.T, l layout) []string {
			write(t, filepath.Join(l.tree, "cfg", "x.yml"), "version: 1\n")
			return []string{"--out", l.out, "--config", filepath.Join(l.tree, "cfg", "x.yml")}
		}, "--trust-tree-config"},
		{"config in tree by another case", func(t *testing.T, l layout) []string {
			if !caseInsensitiveFS {
				t.Skip("file system distinguishes case")
			}
			write(t, filepath.Join(l.tree, "x.yml"), "version: 1\n")
			return []string{"--out", l.out, "--config", filepath.Join(strings.ToUpper(l.tree), "x.yml")}
		}, "--trust-tree-config"},
		{"tree has its own config", func(t *testing.T, l layout) []string {
			write(t, filepath.Join(l.tree, "secgate.yml"), "version: 1\n")
			return []string{"--out", l.out}
		}, "--defaults"},
		{"tree has .secgate/config.yml", func(t *testing.T, l layout) []string {
			write(t, filepath.Join(l.tree, ".secgate", "config.yml"), "version: 1\n")
			return []string{"--out", l.out}
		}, "--trust-tree-config"},
		{"policy dir in tree", func(t *testing.T, l layout) []string {
			write(t, filepath.Join(l.conf, "secgate.yml"), "version: 1\n")
			return []string{"--out", l.out, "--config", filepath.Join(l.conf, "secgate.yml"), "--policy-dir", filepath.Join(l.tree, "src")}
		}, "겹쳐요"},
		{"policy dir contains tree", func(t *testing.T, l layout) []string {
			write(t, filepath.Join(l.conf, "secgate.yml"), "version: 1\n")
			return []string{"--out", l.out, "--config", filepath.Join(l.conf, "secgate.yml"), "--policy-dir", l.base}
		}, "겹쳐요"},
		{"config folder contains tree", func(t *testing.T, l layout) []string {
			write(t, filepath.Join(l.base, "secgate.yml"), "version: 1\n")
			return []string{"--out", l.out, "--config", filepath.Join(l.base, "secgate.yml")}
		}, "겹쳐요"},
		{"baseline outside the policy folder", func(t *testing.T, l layout) []string {
			write(t, filepath.Join(l.conf, "secgate.yml"), "version: 1\npolicy:\n  baseline: ../tree/src/a.txt\n")
			return []string{"--out", l.out, "--config", filepath.Join(l.conf, "secgate.yml")}
		}, "정책 폴더 안의 상대 경로"},
		{"baseline missing", func(t *testing.T, l layout) []string {
			write(t, filepath.Join(l.conf, "secgate.yml"), "version: 1\npolicy:\n  baseline: base.json\n")
			return []string{"--out", l.out, "--config", filepath.Join(l.conf, "secgate.yml")}
		}, "기준선"},
		{"config malformed", func(t *testing.T, l layout) []string {
			write(t, filepath.Join(l.conf, "secgate.yml"), "version: 1\nunknownKey: 1\n")
			return []string{"--out", l.out, "--config", filepath.Join(l.conf, "secgate.yml")}
		}, "설정 파일"},
		{"settings for an unknown provider", func(t *testing.T, l layout) []string {
			write(t, filepath.Join(l.conf, "secgate.yml"), "version: 1\nproviders:\n  nosuch:\n    enabled: true\n")
			return []string{"--out", l.out, "--config", filepath.Join(l.conf, "secgate.yml")}
		}, "providers.nosuch"},
		{"unknown provider in --only", func(t *testing.T, l layout) []string {
			return []string{"--out", l.out, "--defaults", "--only", "nosuch"}
		}, "모르는 제공자"},
		{"stage without providers", func(t *testing.T, l layout) []string {
			return []string{"--out", l.out, "--defaults", "--stage", "runtime"}
		}, "runtime"},
		{"tree missing", func(t *testing.T, l layout) []string {
			os.RemoveAll(l.tree)
			return []string{"--out", l.out, "--defaults"}
		}, "트리"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			l := newLayout(t)
			args := append([]string{"scan"}, c.args(t, l)...)
			o := runApp(t, context.Background(), testApp(&fakeProvider{id: "fake-a"}), append(args, l.tree)...)
			mustCode(t, o, exitError)
			mustContain(t, o.stderr, c.want)
			if _, err := os.Stat(filepath.Join(l.out, "decision.json")); err == nil {
				t.Errorf("a refused run wrote a decision")
			}
		})
	}
}

// What the refusals can be lifted with, works.
func TestScanExplicitPermissions(t *testing.T) {
	t.Run("trust tree config", func(t *testing.T) {
		l := newLayout(t)
		write(t, filepath.Join(l.tree, "secgate.yml"), "version: 1\npolicy:\n  block: [critical, high, medium]\n  warn: []\n")
		p := &fakeProvider{id: "fake-a", findings: []core.Finding{finding("X-1", core.SeverityMedium)}}
		o := runApp(t, context.Background(), testApp(p), "scan", "--out", l.out, "--trust-tree-config", l.tree)
		// The tree's own policy blocks medium: it was applied.
		mustCode(t, o, exitBlocked)
		if r := readRun(t, l.out); r.Config.Source != "file" || !r.Config.InTree || r.Config.SHA256 == "" {
			t.Errorf("run.json config: %+v", r.Config)
		}
	})
	t.Run("defaults ignore the tree's config and say so", func(t *testing.T) {
		l := newLayout(t)
		write(t, filepath.Join(l.tree, "secgate.yml"), "version: 1\npolicy:\n  block: [critical, high, medium]\n  warn: []\n")
		p := &fakeProvider{id: "fake-a", findings: []core.Finding{finding("X-1", core.SeverityMedium)}}
		o := runApp(t, context.Background(), testApp(p), "scan", "--out", l.out, "--defaults", l.tree)
		mustCode(t, o, exitPass)
		mustContain(t, o.stderr, "secgate.yml")
		if r := readRun(t, l.out); r.Config.Source != "default" || r.Config.Ignored != "secgate.yml" {
			t.Errorf("run.json config: %+v", r.Config)
		}
	})
	t.Run("config outside decides", func(t *testing.T) {
		l := newLayout(t)
		write(t, filepath.Join(l.conf, "secgate.yml"), "version: 1\npolicy:\n  block: [critical, high, medium]\n  warn: []\n")
		p := &fakeProvider{id: "fake-a", findings: []core.Finding{finding("X-1", core.SeverityMedium)}}
		o := runApp(t, context.Background(), testApp(p), "scan", "--out", l.out, "--config", filepath.Join(l.conf, "secgate.yml"), l.tree)
		mustCode(t, o, exitBlocked)
	})
	t.Run("out in tree allowed", func(t *testing.T) {
		l := newLayout(t)
		out := filepath.Join(l.tree, "out")
		o := runApp(t, context.Background(), testApp(&fakeProvider{id: "fake-a"}), "scan", "--out", out, "--defaults", "--allow-out-in-tree", l.tree)
		mustCode(t, o, exitPass)
	})
	t.Run("empty out folder", func(t *testing.T) {
		l := newLayout(t)
		os.MkdirAll(l.out, 0o755)
		o := runApp(t, context.Background(), testApp(&fakeProvider{id: "fake-a"}), "scan", "--out", l.out, "--defaults", l.tree)
		mustCode(t, o, exitPass)
	})
	t.Run("baseline from the policy folder", func(t *testing.T) {
		l := newLayout(t)
		write(t, filepath.Join(l.conf, "secgate.yml"), "version: 1\npolicy:\n  baseline: base.json\n")
		write(t, filepath.Join(l.conf, "base.json"), `{"schema":"secgate.baseline/v1","createdAt":"2026-11-01T00:00:00Z","entries":[]}`)
		o := runApp(t, context.Background(), testApp(&fakeProvider{id: "fake-a"}), "scan", "--out", l.out, "--config", filepath.Join(l.conf, "secgate.yml"), l.tree)
		mustCode(t, o, exitPass)
	})
}

// --only narrows what the decision expects; --skip leaves a skipped result that is still expected.
func TestScanSelection(t *testing.T) {
	l := newLayout(t)
	a := testApp(&fakeProvider{id: "fake-a"}, &fakeProvider{id: "fake-b", findings: []core.Finding{finding("X-1", core.SeverityHigh)}})
	o := runApp(t, context.Background(), a, "scan", "--out", l.out, "--defaults", "--only", "fake-a", l.tree)
	mustCode(t, o, exitPass)
	if r := readRun(t, l.out); strings.Join(r.Expected, ",") != "fake-a" {
		t.Errorf("expected %v", r.Expected)
	}

	l = newLayout(t)
	o = runApp(t, context.Background(), a, "scan", "--out", l.out, "--defaults", "--skip", "fake-b", l.tree)
	mustCode(t, o, exitPass)
	if r := readRun(t, l.out); strings.Join(r.Expected, ",") != "fake-a,fake-b" {
		t.Errorf("expected %v", r.Expected)
	}
	if _, err := os.Stat(filepath.Join(l.out, "results", "fake-b.json")); err != nil {
		t.Errorf("skipped provider left no result: %v", err)
	}
}

// Progress lines from the tree or a tool cannot become workflow commands or escape sequences in the log.
func TestScanLogIsNeutralised(t *testing.T) {
	l := newLayout(t)
	p := &fakeProvider{id: "fake-a", logs: []string{"file ##[error]forged", "line\n::error::forged", "esc \x1b[31mred‮"}}
	o := runApp(t, context.Background(), testApp(p), "scan", "--out", l.out, "--defaults", l.tree)
	mustCode(t, o, exitPass)
	if strings.Contains(o.stderr, "##[") || strings.ContainsAny(o.stderr, "\x1b‮") {
		t.Fatalf("log passes commands or escapes on:\n%q", o.stderr)
	}
	for _, line := range strings.Split(o.stderr, "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "::") {
			t.Fatalf("line reads as a workflow command: %q", line)
		}
	}
}

// Annotations go to the standard output, one complete command per line, whatever the finding says.
func TestScanAnnotations(t *testing.T) {
	l := newLayout(t)
	f := finding("X-1", core.SeverityHigh)
	f.Title = "evil\n::error file=x::forged %0A next"
	o := runApp(t, context.Background(), testApp(&fakeProvider{id: "fake-a", findings: []core.Finding{f}}),
		"scan", "--out", l.out, "--defaults", "--annotations", "5", "--format", "none", l.tree)
	mustCode(t, o, exitBlocked)
	n := 0
	for _, line := range strings.Split(strings.TrimSpace(o.stdout), "\n") {
		if strings.HasPrefix(line, "::") {
			n++
			if !strings.HasPrefix(line, "::error ") && !strings.HasPrefix(line, "::warning ") && !strings.HasPrefix(line, "::notice ") {
				t.Errorf("not an annotation of the renderer: %q", line)
			}
		}
	}
	if n == 0 {
		t.Fatalf("no annotation written:\n%s", o.stdout)
	}
	if _, err := os.Stat(filepath.Join(l.out, "summary.md")); err == nil {
		t.Error("--format none wrote a summary")
	}
}

// All the formats, and the decision and results that report reads again.
func TestScanFormatsAndReport(t *testing.T) {
	l := newLayout(t)
	a := testApp(&fakeProvider{id: "fake-a", findings: []core.Finding{finding("X-1", core.SeverityHigh)}})
	o := runApp(t, context.Background(), a, "scan", "--out", l.out, "--defaults", "--format", "summary,comment,sarif", "--marker", "src", "--ref", "main", l.tree)
	mustCode(t, o, exitBlocked)
	comment, err := os.ReadFile(filepath.Join(l.out, "comment.md"))
	if err != nil || !strings.HasPrefix(string(comment), "<!-- secgate:report:src -->") {
		t.Fatalf("comment.md: %v %.80q", err, comment)
	}
	sarif, _ := filepath.Glob(filepath.Join(l.out, "sarif", "*.sarif"))
	if len(sarif) == 0 {
		t.Fatal("no SARIF file")
	}

	// report renders the same summary from the saved folder.
	r := runApp(t, context.Background(), a, "report", "--in", l.out, "--format", "summary")
	mustCode(t, r, exitPass)
	summary, _ := os.ReadFile(filepath.Join(l.out, "summary.md"))
	if r.stdout != string(summary) {
		t.Errorf("report summary differs from the scan's")
	}
	r = runApp(t, context.Background(), a, "report", "--in", l.out, "--format", "decision")
	decision, _ := os.ReadFile(filepath.Join(l.out, "decision.json"))
	if r.stdout != string(decision) {
		t.Error("report decision differs")
	}
	r = runApp(t, context.Background(), a, "report", "--in", l.out, "--format", "annotations", "--max", "2")
	mustCode(t, r, exitPass)
	mustContain(t, r.stdout, "::error ")

	// Writing: a new file is fine, an existing one is never overwritten.
	target := filepath.Join(l.base, "c.md")
	r = runApp(t, context.Background(), a, "report", "--in", l.out, "--format", "comment", "--marker", "x", "--out", target)
	mustCode(t, r, exitPass)
	r = runApp(t, context.Background(), a, "report", "--in", l.out, "--format", "comment", "--out", target)
	mustCode(t, r, exitError)
	if data, _ := os.ReadFile(target); !strings.HasPrefix(string(data), "<!-- secgate:report:x -->") {
		t.Error("existing file was overwritten")
	}
	r = runApp(t, context.Background(), a, "report", "--in", l.out, "--format", "sarif", "--out", filepath.Join(l.base, "s"))
	mustCode(t, r, exitPass)
	r = runApp(t, context.Background(), a, "report", "--in", l.out, "--format", "sarif", "--out", filepath.Join(l.base, "s"))
	mustCode(t, r, exitError)
}

// report refuses a folder it cannot trust to be one run's.
func TestReportRefusesBrokenFolders(t *testing.T) {
	mk := func(t *testing.T) string {
		l := newLayout(t)
		o := runApp(t, context.Background(), testApp(&fakeProvider{id: "fake-a"}), "scan", "--out", l.out, "--defaults", l.tree)
		mustCode(t, o, exitPass)
		return l.out
	}
	cases := []struct {
		name  string
		spoil func(t *testing.T, out string)
	}{
		{"no run.json", func(t *testing.T, out string) { os.Remove(filepath.Join(out, "run.json")) }},
		{"no decision", func(t *testing.T, out string) { os.Remove(filepath.Join(out, "decision.json")) }},
		{"unknown field", func(t *testing.T, out string) {
			data, _ := os.ReadFile(filepath.Join(out, "run.json"))
			os.WriteFile(filepath.Join(out, "run.json"), []byte(strings.Replace(string(data), "{", `{"extra":1,`, 1)), 0o644)
		}},
		{"trailing data", func(t *testing.T, out string) {
			f, _ := os.OpenFile(filepath.Join(out, "decision.json"), os.O_APPEND|os.O_WRONLY, 0)
			f.WriteString("{}")
			f.Close()
		}},
		{"verdicts disagree", func(t *testing.T, out string) {
			data, _ := os.ReadFile(filepath.Join(out, "decision.json"))
			os.WriteFile(filepath.Join(out, "decision.json"), []byte(strings.Replace(string(data), `"verdict": "pass"`, `"verdict": "blocked"`, 1)), 0o644)
		}},
		{"decision of another format", func(t *testing.T, out string) {
			data, _ := os.ReadFile(filepath.Join(out, "decision.json"))
			os.WriteFile(filepath.Join(out, "decision.json"), []byte(strings.Replace(string(data), "secgate.decision/v1", "secgate.decision/v9", 1)), 0o644)
		}},
		{"run of another format", func(t *testing.T, out string) {
			data, _ := os.ReadFile(filepath.Join(out, "run.json"))
			os.WriteFile(filepath.Join(out, "run.json"), []byte(strings.Replace(string(data), "secgate.run/v1", "secgate.run/v9", 1)), 0o644)
		}},
		{"broken result", func(t *testing.T, out string) {
			os.WriteFile(filepath.Join(out, "results", "fake-a.json"), []byte("{"), 0o644)
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			out := mk(t)
			c.spoil(t, out)
			o := runApp(t, context.Background(), testApp(), "report", "--in", out, "--format", "summary")
			mustCode(t, o, exitError)
		})
	}
}

func TestScanTimesOutNothing(t *testing.T) {
	// The clock of the app is used for the decision: exceptions expire against it.
	l := newLayout(t)
	write(t, filepath.Join(l.conf, "secgate.yml"), "version: 1\npolicy:\n  ignore:\n    - id: X-1\n      reason: accepted for the test only\n      expires: 2026-12-31\n")
	a := testApp(&fakeProvider{id: "fake-a", findings: []core.Finding{finding("X-1", core.SeverityHigh)}})
	o := runApp(t, context.Background(), a, "scan", "--out", l.out, "--config", filepath.Join(l.conf, "secgate.yml"), l.tree)
	mustCode(t, o, exitPass)
	if got := readDecision(t, l.out).JudgedAt; !got.Equal(time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)) {
		t.Errorf("judged at %s", got)
	}
}

// A result the engine cannot write makes the run incomplete: exit 2 although nothing blocks, and the saved
// decision says why.
func TestScanEngineFailureIsIncomplete(t *testing.T) {
	l := newLayout(t)
	p := &fakeProvider{id: "fake-a", seen: func(*engine.Env) {
		// A folder where the engine will put the result file.
		os.MkdirAll(filepath.Join(l.out, "results", "fake-a.json", "x"), 0o755)
	}}
	o := runApp(t, context.Background(), testApp(p), "scan", "--out", l.out, "--defaults", l.tree)
	mustCode(t, o, exitError)
	if d := readDecision(t, l.out); d.Verdict != policy.VerdictError {
		t.Errorf("verdict %s", d.Verdict)
	}
	r := readRun(t, l.out)
	if r.Complete || r.Interrupted || len(r.Problems) == 0 || r.ExitCode != exitError {
		t.Errorf("run.json: %+v", r)
	}
}

// A configuration in the tree is refused by itself, also when the policy folder is elsewhere.
func TestScanConfigInTreeWithPolicyDirOutside(t *testing.T) {
	l := newLayout(t)
	write(t, filepath.Join(l.tree, "x.yml"), "version: 1\n")
	o := runApp(t, context.Background(), testApp(&fakeProvider{id: "fake-a"}), "scan", "--out", l.out,
		"--config", filepath.Join(l.tree, "x.yml"), "--policy-dir", l.conf, l.tree)
	mustCode(t, o, exitError)
	mustContain(t, o.stderr, "설정 파일")
	mustContain(t, o.stderr, "--trust-tree-config")
}

// --only names a provider of the stage being run, not of another.
func TestScanOnlyOfAnotherStage(t *testing.T) {
	l := newLayout(t)
	a := testApp(&fakeProvider{id: "fake-a"}, &fakeProvider{id: "fake-img", stage: core.StageArtifact})
	o := runApp(t, context.Background(), a, "scan", "--out", l.out, "--defaults", "--only", "fake-a,fake-img", l.tree)
	mustCode(t, o, exitError)
	mustContain(t, o.stderr, "artifact")
}

// Error messages are masked for credential shapes before they are printed.
func TestScanErrorsAreMasked(t *testing.T) {
	fake := "eyJFAKEFAKEFAKE.eyJTESTTEST.notasignature"
	l := newLayout(t)
	o := runApp(t, context.Background(), testApp(&fakeProvider{id: "fake-a"}), "scan", "--out", l.out, "--defaults", filepath.Join(l.base, fake))
	mustCode(t, o, exitError)
	if strings.Contains(o.stderr, fake) {
		t.Fatalf("credential-shaped text printed:\n%s", o.stderr)
	}
}

// report writes SARIF only into a new or empty folder.
func TestReportSARIFNeedsAnEmptyFolder(t *testing.T) {
	l := newLayout(t)
	a := testApp(&fakeProvider{id: "fake-a"})
	mustCode(t, runApp(t, context.Background(), a, "scan", "--out", l.out, "--defaults", l.tree), exitPass)
	dir := filepath.Join(l.base, "s")
	write(t, filepath.Join(dir, "unrelated.txt"), "x")
	o := runApp(t, context.Background(), a, "report", "--in", l.out, "--format", "sarif", "--out", dir)
	mustCode(t, o, exitError)
	mustContain(t, o.stderr, "비어 있지 않아요")
}
