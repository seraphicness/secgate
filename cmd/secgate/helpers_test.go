package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/seraphicness/secgate/internal/core"
	"github.com/seraphicness/secgate/internal/engine"
	"github.com/seraphicness/secgate/internal/policy"
)

// fakeProvider stands in for a scanner in the tests of the command: it reports what it is told to.
type fakeProvider struct {
	id       string
	stage    core.Stage
	findings []core.Finding
	err      error
	// notApplicable makes Applicable say no.
	notApplicable bool
	// block makes Run wait for the cancellation of its context, after closing started.
	block   bool
	started chan struct{}
	// seen receives the environment of the run.
	seen func(*engine.Env)
	// logs are written to the engine's log of the run.
	logs []string
}

const fakeCheck = "fake.check"

func (p *fakeProvider) Info() engine.ProviderInfo {
	stage := p.stage
	if stage == "" {
		stage = core.StageSource
	}
	return engine.ProviderInfo{
		ID: p.id, Title: "가짜 " + p.id, Stage: stage, Timeout: time.Minute,
		Checks: []engine.CheckSpec{{ID: fakeCheck, Title: "가짜 검사", Kind: core.KindVuln}},
	}
}

func (p *fakeProvider) Applicable(context.Context, *engine.Env) (bool, string, error) {
	if p.notApplicable {
		return false, "볼 것이 없어요", nil
	}
	return true, "", nil
}

func (p *fakeProvider) Run(ctx context.Context, env *engine.Env) (*core.Result, error) {
	if p.seen != nil {
		p.seen(env)
	}
	for _, l := range p.logs {
		env.Log.Infof("%s", l)
	}
	if p.block {
		close(p.started)
		<-ctx.Done()
		return nil, ctx.Err()
	}
	res := core.NewResult(p.id, p.Info().Stage)
	res.Add(p.findings...)
	return res, p.err
}

func finding(id string, sev core.Severity) core.Finding {
	return core.Finding{Check: fakeCheck, ID: id, Severity: sev, Title: "가짜 문제 " + id, Location: core.Location{Path: "src/a.txt", Line: 1}}
}

// testApp is an app with the given providers and a fixed clock.
func testApp(ps ...engine.Provider) *app {
	return &app{
		providers: func() []engine.Provider { return ps },
		now:       func() time.Time { return time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC) },
		lookupEnv: func(string) (string, bool) { return "", false },
	}
}

type outcome struct {
	code           int
	stdout, stderr string
}

func runApp(t *testing.T, ctx context.Context, a *app, args ...string) outcome {
	t.Helper()
	var out, errb lockedBuffer
	code := run(ctx, args, &out, &errb, a)
	return outcome{code: code, stdout: out.String(), stderr: errb.String()}
}

type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

// layout is a work folder with a tree, a folder for the configuration outside it, and a place for the output.
type layout struct {
	base, tree, conf, out string
}

func newLayout(t *testing.T) layout {
	t.Helper()
	base := t.TempDir()
	l := layout{base: base, tree: filepath.Join(base, "tree"), conf: filepath.Join(base, "conf"), out: filepath.Join(base, "out")}
	for _, d := range []string{l.tree, l.conf} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	write(t, filepath.Join(l.tree, "src", "a.txt"), "hello\n")
	return l
}

func write(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func readDecision(t *testing.T, out string) *policy.Decision {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(out, "decision.json"))
	if err != nil {
		t.Fatal(err)
	}
	var d policy.Decision
	if err := json.Unmarshal(data, &d); err != nil {
		t.Fatal(err)
	}
	return &d
}

func readRun(t *testing.T, out string) *runRecord {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(out, "run.json"))
	if err != nil {
		t.Fatal(err)
	}
	var r runRecord
	if err := decodeStrict(data, &r); err != nil {
		t.Fatal(err)
	}
	return &r
}

func mustCode(t *testing.T, o outcome, want int) {
	t.Helper()
	if o.code != want {
		t.Fatalf("exit %d, want %d\nstdout:\n%s\nstderr:\n%s", o.code, want, o.stdout, o.stderr)
	}
}

func mustContain(t *testing.T, s, want string) {
	t.Helper()
	if !strings.Contains(s, want) {
		t.Fatalf("output does not mention %q:\n%s", want, s)
	}
}

var errFake = errors.New("가짜 도구가 죽었어요")

// linkDir makes link point at the folder target: a symbolic link, or on Windows without the privilege for one,
// a directory junction (which Go also resolves as a link). It reports false when neither can be made.
func linkDir(t *testing.T, target, link string) bool {
	t.Helper()
	if err := os.Symlink(target, link); err == nil {
		return true
	}
	if runtime.GOOS != "windows" {
		return false
	}
	out, err := exec.Command("cmd", "/c", "mklink", "/J", link, target).CombinedOutput()
	if err != nil {
		t.Logf("junction: %v %s", err, out)
		return false
	}
	return true
}
