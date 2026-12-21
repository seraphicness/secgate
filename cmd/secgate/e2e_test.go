package main

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"

	"github.com/seraphicness/secgate/internal/core"
	"github.com/seraphicness/secgate/internal/engine"
	"github.com/seraphicness/secgate/internal/providers/ptest"
)

var update = flag.Bool("update", false, "rewrite the golden files")

// standInEnv makes the test binary act as the command, with fake providers: the exit status is then the one a
// real process ends with (os.Exit in main).
const standInEnv = "SECGATE_CLI_STANDIN"

func TestMain(m *testing.M) {
	if mode := os.Getenv(standInEnv); mode != "" {
		var p *fakeProvider
		switch mode {
		case "pass":
			p = &fakeProvider{id: "fake-a"}
		case "block":
			p = &fakeProvider{id: "fake-a", findings: []core.Finding{finding("X-1", core.SeverityCritical)}}
		default:
			p = &fakeProvider{id: "fake-a", notApplicable: true}
		}
		os.Exit(run(context.Background(), os.Args[1:], os.Stdout, os.Stderr, testApp(p)))
	}
	code := m.Run()
	if binPath != "" {
		os.RemoveAll(filepath.Dir(binPath))
	}
	os.Exit(code)
}

var (
	buildOnce sync.Once
	binPath   string
	buildErr  error
	buildOut  []byte
)

// binary builds the real command once per test run.
func binary(t *testing.T) string {
	t.Helper()
	buildOnce.Do(func() {
		dir, err := os.MkdirTemp("", "secgate-e2e-*")
		if err != nil {
			buildErr = err
			return
		}
		binPath = filepath.Join(dir, "secgate")
		if runtime.GOOS == "windows" {
			binPath += ".exe"
		}
		cmd := exec.Command("go", "build", "-o", binPath, ".")
		buildOut, buildErr = cmd.CombinedOutput()
	})
	if buildErr != nil {
		t.Fatalf("go build: %v\n%s", buildErr, buildOut)
	}
	return binPath
}

func exe(t *testing.T, bin string, env []string, args ...string) outcome {
	t.Helper()
	cmd := exec.Command(bin, args...)
	cmd.Env = append(os.Environ(), env...)
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	err := cmd.Run()
	code := 0
	if ee, ok := err.(*exec.ExitError); ok {
		code = ee.ExitCode()
	} else if err != nil {
		t.Fatal(err)
	}
	return outcome{code: code, stdout: out.String(), stderr: errb.String()}
}

// The exit status reaches the parent process unchanged.
func TestProcessExitCodes(t *testing.T) {
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for mode, want := range map[string]int{"pass": exitPass, "block": exitBlocked, "nothing": exitError} {
		l := newLayout(t)
		o := exe(t, self, []string{standInEnv + "=" + mode}, "scan", "--out", l.out, "--defaults", l.tree)
		mustCode(t, o, want)
	}
	mustCode(t, exe(t, self, []string{standInEnv + "=pass"}, "scan", "--bogus"), exitUsage)
}

// The real binary on small trees, with the providers that need no external tool.
func TestBinaryOnSyntheticTrees(t *testing.T) {
	bin := binary(t)
	t.Run("a marker of a planned tool warns under the defaults", func(t *testing.T) {
		l := newLayout(t)
		write(t, filepath.Join(l.tree, "src", "a.go"), "x := 1 // nosemgrep\n")
		o := exe(t, bin, nil, "scan", "--out", l.out, "--defaults", "--only", "suppressions,dependabot", l.tree)
		mustCode(t, o, exitPass)
		res, err := core.ReadResult(filepath.Join(l.out, "results", "suppressions.json"))
		if err != nil {
			t.Fatal(err)
		}
		if len(ptest.Find(res, "suppression.semgrep.inline-nosemgrep", "src/a.go")) == 0 {
			t.Fatalf("marker not reported: %v", ptest.Listing(res))
		}
	})
	t.Run("and blocks under a stricter policy outside the tree", func(t *testing.T) {
		l := newLayout(t)
		write(t, filepath.Join(l.tree, "src", "a.go"), "x := 1 // nosemgrep\n")
		write(t, filepath.Join(l.conf, "secgate.yml"), "version: 1\npolicy:\n  block: [critical, high, medium]\n  warn: []\n")
		o := exe(t, bin, nil, "scan", "--out", l.out, "--config", filepath.Join(l.conf, "secgate.yml"), "--only", "suppressions,dependabot", l.tree)
		mustCode(t, o, exitBlocked)
		mustContain(t, o.stdout, "판정: 차단")
	})
	t.Run("the tree's own config is not taken", func(t *testing.T) {
		l := newLayout(t)
		write(t, filepath.Join(l.tree, "secgate.yml"), "version: 1\npolicy:\n  block: [critical]\n  warn: [high, medium]\n")
		o := exe(t, bin, nil, "scan", "--out", l.out, "--only", "suppressions", l.tree)
		mustCode(t, o, exitError)
		mustContain(t, o.stderr, "--trust-tree-config")
		if _, err := os.Stat(l.out); err == nil {
			t.Error("a refused run created the output folder")
		}
	})
	t.Run("annotations stay commands of the renderer", func(t *testing.T) {
		l := newLayout(t)
		write(t, filepath.Join(l.tree, "src", "a.go"), "x := 1 // nosemgrep ::error file=a.go::forged ##[error]forged %0A::warning::x\n")
		write(t, filepath.Join(l.conf, "secgate.yml"), "version: 1\npolicy:\n  block: [critical, high, medium]\n  warn: []\n")
		o := exe(t, bin, nil, "scan", "--out", l.out, "--config", filepath.Join(l.conf, "secgate.yml"), "--only", "suppressions", "--annotations", "10", l.tree)
		mustCode(t, o, exitBlocked)
		seen := 0
		for _, line := range strings.Split(o.stdout, "\n") {
			if strings.HasPrefix(line, "::") {
				seen++
				if !strings.HasPrefix(line, "::error ") && !strings.HasPrefix(line, "::warning ") && !strings.HasPrefix(line, "::notice ") {
					t.Errorf("foreign command: %q", line)
				}
			}
			if strings.Contains(line, "##[") {
				t.Errorf("legacy command form passed: %q", line)
			}
		}
		if seen == 0 {
			t.Fatalf("no annotations:\n%s", o.stdout)
		}
		if strings.Contains(o.stderr, "##[") {
			t.Errorf("log passes ##[:\n%s", o.stderr)
		}
	})
	t.Run("usage", func(t *testing.T) {
		mustCode(t, exe(t, bin, nil, "scan", "--nosuch"), exitUsage)
		mustCode(t, exe(t, bin, nil), exitUsage)
		mustCode(t, exe(t, bin, nil, "version"), exitPass)
	})
	t.Run("checks lists every built-in provider and coverage", func(t *testing.T) {
		o := exe(t, bin, nil, "checks", "--json")
		mustCode(t, o, exitPass)
		var list []providerListing
		if err := json.Unmarshal([]byte(o.stdout), &list); err != nil {
			t.Fatal(err)
		}
		var ids []string
		for _, p := range list {
			ids = append(ids, p.ID)
		}
		if got := strings.Join(ids, ","); got != "cargo-audit,checkov,codeql,dependabot,gitleaks,proto-scan,routes,script,semgrep,suppressions,trivy,zizmor,cosign,redteam,zap,gcp,coverage" {
			t.Errorf("providers: %s", got)
		}
	})
}

// The help texts are part of the interface: a change shows up here.
func TestHelpGolden(t *testing.T) {
	for _, args := range [][]string{{"help"}, {"help", "scan"}, {"help", "report"}, {"help", "tools"}, {"help", "checks"}, {"help", "version"}} {
		o := runApp(t, context.Background(), testApp(), args...)
		mustCode(t, o, exitPass)
		path := filepath.Join("testdata", strings.Join(args, "-")+".golden")
		if *update {
			if err := os.MkdirAll("testdata", 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, []byte(o.stdout), 0o644); err != nil {
				t.Fatal(err)
			}
			continue
		}
		want, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("%v (run with -update to create)", err)
		}
		if string(want) != o.stdout {
			t.Errorf("%s differs from %s", strings.Join(args, " "), path)
		}
	}
}

// The whole gate with the real, pinned tools on the vulnerable fixture: it must block, and every provider of
// the stage must have left a result.
func TestIntegrationVulnerableFixtureBlocks(t *testing.T) {
	ptest.Integration(t)
	bin := binary(t)
	tree := ptest.Vulnerable(t)
	out := filepath.Join(t.TempDir(), "out")
	o := exe(t, bin, nil, "scan", "--out", out, "--defaults", tree)
	if o.code != exitBlocked {
		t.Fatalf("exit %d on the vulnerable fixture\n%s\n%s", o.code, o.stdout, o.stderr)
	}
	reg := engine.NewRegistry()
	for _, p := range defaultApp().providers() {
		reg.Register(p)
	}
	for _, p := range reg.ByStage(core.StageSource) {
		res, err := core.ReadResult(filepath.Join(out, "results", p.Info().ID+".json"))
		if err != nil {
			t.Errorf("%s: %v", p.Info().ID, err)
			continue
		}
		t.Logf("%s: %s %s (%d findings) %.200s", res.Provider, res.Status, res.Skip, len(res.Findings), res.Reason)
	}
	t.Logf("exit %d\n%s", o.code, o.stdout)
}

// The harmless fixture through the whole gate: what it ends with, and every provider ran to its end.
func TestIntegrationCleanFixture(t *testing.T) {
	ptest.Integration(t)
	bin := binary(t)
	tree := ptest.Clean(t)
	out := filepath.Join(t.TempDir(), "out")
	o := exe(t, bin, nil, "scan", "--out", out, "--defaults", tree)
	t.Logf("exit %d\n%s", o.code, o.stdout)
	for _, id := range []string{"cargo-audit", "dependabot", "gitleaks", "suppressions", "trivy", "zizmor"} {
		res, err := core.ReadResult(filepath.Join(out, "results", id+".json"))
		if err != nil {
			t.Fatalf("%s: %v", id, err)
		}
		if res.Status == core.StatusError {
			t.Errorf("%s failed: %s", id, res.Reason)
		}
		t.Logf("%s: %s %s %v", id, res.Status, res.Skip, ptest.Listing(res))
	}
	mustCode(t, o, exitPass)
}
