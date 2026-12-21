// Package ptest is shared support for provider tests.
//
// Provider tests come in two kinds. Parser tests read captured tool output from testdata and always run.
// Integration tests run the real, pinned tool against the fixture repositories; they need the network and
// are enabled with SECGATE_INTEGRATION=1 (the self-test workflow sets it).
package ptest

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/seraphicness/secgate/internal/config"
	"github.com/seraphicness/secgate/internal/core"
	"github.com/seraphicness/secgate/internal/engine"
	"github.com/seraphicness/secgate/internal/fixture"
	"github.com/seraphicness/secgate/internal/redact"
	"github.com/seraphicness/secgate/internal/toolchain"
)

// Integration skips the calling test unless integration tests are enabled.
func Integration(t *testing.T) {
	t.Helper()
	if os.Getenv("SECGATE_INTEGRATION") != "1" {
		t.Skip("integration test: set SECGATE_INTEGRATION=1 to run the real tool (downloads it on first use)")
	}
}

var (
	toolsOnce sync.Once
	tools     *toolchain.Toolchain
	toolsErr  error
)

// Tools returns a toolchain shared by the tests of one package. Downloads are kept in the normal cache.
func Tools(t *testing.T) *toolchain.Toolchain {
	t.Helper()
	toolsOnce.Do(func() {
		tools, toolsErr = toolchain.New(toolchain.Options{
			CacheDir:      os.Getenv("SECGATE_CACHE_DIR"),
			AllowUnpinned: os.Getenv("SECGATE_ALLOW_UNPINNED") == "1",
			Logf:          func(format string, args ...any) {},
		})
	})
	if toolsErr != nil {
		t.Fatal(toolsErr)
	}
	return tools
}

// Vulnerable builds the vulnerable fixture repository in a new temporary directory.
func Vulnerable(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := fixture.Build(dir, fixture.Options{}); err != nil {
		t.Fatal(err)
	}
	return dir
}

// Clean builds the harmless fixture repository in a new temporary directory.
func Clean(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := fixture.Build(dir, fixture.Options{Clean: true}); err != nil {
		t.Fatal(err)
	}
	return dir
}

// Run executes one provider on root through the real engine and returns its result. cfg is the text of a
// configuration file ("" for the defaults). The tree itself is named as the policy folder, so that a test can
// keep its rules beside the fixture; the engine never does this on its own (see RunWithPolicy).
func Run(t *testing.T, p engine.Provider, root, cfg string) *core.Result {
	t.Helper()
	return RunWithPolicy(t, p, root, root, cfg)
}

// RunWithPolicy is Run with the policy folder given. "" means no policy folder at all: the engine does not
// fall back to the tree, and a provider that needs a policy file has to fail.
func RunWithPolicy(t *testing.T, p engine.Provider, root, policyDir, cfg string) *core.Result {
	t.Helper()
	if cfg == "" {
		cfg = "version: 1\n"
	}
	parsed, err := config.Parse([]byte(cfg))
	if err != nil {
		t.Fatal(err)
	}
	reg := engine.NewRegistry()
	reg.Register(p)
	red := redact.New()
	var logs bytes.Buffer
	runner := &engine.Runner{
		Registry: reg, Config: parsed, Root: root, PolicyDir: policyDir, OutDir: t.TempDir(),
		Tools: Tools(t), Redactor: red, Resolver: config.NewResolver(red), Log: engine.NewLogger(&logs, red, true),
	}
	results, err := runner.Run(context.Background(), engine.Selection{Stage: p.Info().Stage})
	if err != nil {
		t.Fatalf("engine: %v\n%s", err, logs.String())
	}
	if len(results) != 1 {
		t.Fatalf("expected one result, got %d", len(results))
	}
	t.Cleanup(func() {
		if t.Failed() {
			t.Logf("provider log:\n%s", logs.String())
		}
	})
	return results[0]
}

// Find returns the findings of res with the given rule id whose location contains where ("" for any).
func Find(res *core.Result, id, where string) []core.Finding {
	var out []core.Finding
	for _, f := range res.Findings {
		if f.ID == id && strings.Contains(f.Location.String(), where) {
			out = append(out, f)
		}
	}
	return out
}

// MustFind fails the test unless res has a finding with the rule id at a location containing where.
func MustFind(t *testing.T, res *core.Result, id, where string) core.Finding {
	t.Helper()
	found := Find(res, id, where)
	if len(found) == 0 {
		t.Fatalf("%s did not report %s at %q.\nstatus: %s %s\nreported:\n  %s", res.Provider, id, where, res.Status, res.Reason, strings.Join(Listing(res), "\n  "))
	}
	return found[0]
}

// Listing describes the findings of res, one per line, for failure messages.
func Listing(res *core.Result) []string {
	var out []string
	for _, f := range res.Findings {
		out = append(out, string(f.Severity)+" "+f.ID+" @ "+f.Location.String())
	}
	return out
}

// CheckStatus returns the recorded outcome of a check.
func CheckStatus(res *core.Result, id string) core.CheckStatus {
	for _, c := range res.Checks {
		if c.ID == id {
			return c.Status
		}
	}
	return ""
}

// MustBeOK fails the test unless the run succeeded (with or without findings).
func MustBeOK(t *testing.T, res *core.Result) {
	t.Helper()
	if res.Status != core.StatusOK {
		t.Fatalf("%s: status %s (%s), want ok", res.Provider, res.Status, res.Reason)
	}
}

// MustBeClean fails the test unless the run succeeded without findings.
func MustBeClean(t *testing.T, res *core.Result) {
	t.Helper()
	MustBeOK(t, res)
	if len(res.Findings) != 0 {
		t.Fatalf("%s reported findings where none are expected:\n  %s", res.Provider, strings.Join(Listing(res), "\n  "))
	}
}

// MustFail fails the test unless the run ended as an error whose reason contains want. A check that could not
// be carried out must never be recorded as passed.
func MustFail(t *testing.T, res *core.Result, want string) {
	t.Helper()
	if res.Status != core.StatusError || !strings.Contains(res.Reason, want) {
		t.Fatalf("%s: status %s (%s); want an error mentioning %q", res.Provider, res.Status, res.Reason, want)
	}
	for _, c := range res.Checks {
		if c.Status == core.CheckPass {
			t.Fatalf("%s: check %s is recorded as passed although the run failed", res.Provider, c.ID)
		}
	}
}

// WriteFile writes a file below dir, creating directories as needed.
func WriteFile(t *testing.T, dir, rel, content string) {
	t.Helper()
	p := filepath.Join(dir, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

// Git runs a Git command in dir with an identity and configuration of its own, and returns its output.
func Git(t *testing.T, dir string, args ...string) string {
	t.Helper()
	return GitAt(t, dir, time.Time{}, args...)
}

// GitAt is Git with the clock set: commits it creates carry the given time (the zero time means now).
func GitAt(t *testing.T, dir string, when time.Time, args ...string) string {
	t.Helper()
	null := "/dev/null"
	if runtime.GOOS == "windows" {
		null = "NUL"
	}
	cmd := exec.Command("git", append([]string{
		"-c", "user.name=fixture", "-c", "user.email=fixture@example.invalid",
		"-c", "commit.gpgsign=false", "-c", "core.autocrlf=false", "-c", "protocol.file.allow=always",
	}, args...)...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL="+null, "GIT_CONFIG_NOSYSTEM=1")
	if !when.IsZero() {
		stamp := fmt.Sprintf("%d +0000", when.Unix())
		cmd.Env = append(cmd.Env, "GIT_AUTHOR_DATE="+stamp, "GIT_COMMITTER_DATE="+stamp)
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
	return strings.TrimRight(string(out), "\r\n")
}

// Commit records everything in dir as a new commit.
func Commit(t *testing.T, dir, message string) {
	t.Helper()
	Git(t, dir, "add", "-A")
	Git(t, dir, "commit", "-q", "-m", message)
}
