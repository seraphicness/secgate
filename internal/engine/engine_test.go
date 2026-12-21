package engine

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/seraphicness/secgate/internal/config"
	"github.com/seraphicness/secgate/internal/core"
	"github.com/seraphicness/secgate/internal/redact"
)

// fake is a provider whose behaviour each test scripts.
type fake struct {
	info       ProviderInfo
	applicable func(env *Env) (bool, string, error)
	run        func(ctx context.Context, env *Env) (*core.Result, error)
}

func (f *fake) Info() ProviderInfo { return f.info }
func (f *fake) Applicable(_ context.Context, env *Env) (bool, string, error) {
	if f.applicable == nil {
		return true, "", nil
	}
	return f.applicable(env)
}
func (f *fake) Run(ctx context.Context, env *Env) (*core.Result, error) { return f.run(ctx, env) }

func info(id string, stage core.Stage, checks ...CheckSpec) ProviderInfo {
	if len(checks) == 0 {
		checks = []CheckSpec{{ID: "demo." + id, Title: "데모 검사", Kind: core.KindSAST}}
	}
	return ProviderInfo{ID: id, Title: "데모 " + id, Stage: stage, Checks: checks}
}

func finding(check, id, path string) core.Finding {
	return core.Finding{Check: check, ID: id, Kind: core.KindSAST, Severity: core.SeverityHigh, Title: "문제 " + id, Location: core.Location{Path: path, Line: 3}}
}

type harness struct {
	t      *testing.T
	runner *Runner
	logs   *bytes.Buffer
	red    *redact.Redactor
}

func newHarness(t *testing.T, cfgText string, providers ...Provider) *harness {
	t.Helper()
	if cfgText == "" {
		cfgText = "version: 1\n"
	}
	cfg, err := config.Parse([]byte(cfgText))
	if err != nil {
		t.Fatal(err)
	}
	reg := NewRegistry()
	for _, p := range providers {
		reg.Register(p)
	}
	red := redact.New()
	logs := &bytes.Buffer{}
	return &harness{t: t, logs: logs, red: red, runner: &Runner{
		Registry: reg, Config: cfg, Root: t.TempDir(), OutDir: t.TempDir(),
		Redactor: red, Log: NewLogger(logs, red, true),
	}}
}

func (h *harness) run(sel Selection) []*core.Result {
	h.t.Helper()
	if sel.Stage == "" {
		sel.Stage = core.StageSource
	}
	results, err := h.runner.Run(context.Background(), sel)
	if err != nil {
		h.t.Fatalf("Run failed: %v", err)
	}
	// Every result must also be readable back from its file: that is what the gate does.
	for _, res := range results {
		back, err := core.ReadResult(filepath.Join(h.runner.OutDir, "results", ResultFileName(res)))
		if err != nil {
			h.t.Fatalf("result file of %s is not valid: %v", res.Provider, err)
		}
		if back.Status != res.Status || len(back.Findings) != len(res.Findings) || len(back.Checks) != len(res.Checks) {
			h.t.Fatalf("result file of %s differs from the returned result", res.Provider)
		}
	}
	return results
}

func checks(res *core.Result) map[string]core.CheckStatus {
	out := map[string]core.CheckStatus{}
	for _, c := range res.Checks {
		out[c.ID] = c.Status
	}
	return out
}

func TestRegistryRejectsBadProviders(t *testing.T) {
	mustPanic := func(name string, fn func()) {
		t.Helper()
		defer func() {
			if recover() == nil {
				t.Errorf("%s: accepted", name)
			}
		}()
		fn()
	}
	bad := map[string]ProviderInfo{
		"uppercase id":    info("Trivy", core.StageSource),
		"no title":        {ID: "x", Stage: core.StageSource, Checks: []CheckSpec{{ID: "a.b", Title: "t", Kind: core.KindSAST}}},
		"bad stage":       {ID: "x", Title: "t", Stage: "later", Checks: []CheckSpec{{ID: "a.b", Title: "t", Kind: core.KindSAST}}},
		"no checks":       {ID: "x", Title: "t", Stage: core.StageSource},
		"bad check id":    info("x", core.StageSource, CheckSpec{ID: "nodot", Title: "t", Kind: core.KindSAST}),
		"duplicate check": info("x", core.StageSource, CheckSpec{ID: "a.b", Title: "t", Kind: core.KindSAST}, CheckSpec{ID: "a.b", Title: "t", Kind: core.KindSAST}),
		"bad kind":        info("x", core.StageSource, CheckSpec{ID: "a.b", Title: "t", Kind: "bug"}),
		"bad mode":        info("x", core.StageSource, CheckSpec{ID: "a.b", Title: "t", Kind: core.KindSAST, Mode: "loud"}),
		"check no title":  info("x", core.StageSource, CheckSpec{ID: "a.b", Kind: core.KindSAST}),
	}
	for name, pi := range bad {
		mustPanic(name, func() { NewRegistry().Register(&fake{info: pi}) })
	}
	mustPanic("registered twice", func() {
		r := NewRegistry()
		r.Register(&fake{info: info("x", core.StageSource)})
		r.Register(&fake{info: info("x", core.StageSource)})
	})
	shared := CheckSpec{ID: "sca.vuln", Title: "취약한 의존성", Kind: core.KindVuln}
	r := NewRegistry()
	r.Register(&fake{info: info("a", core.StageSource, shared)})
	r.Register(&fake{info: info("b", core.StageSource, shared)}) // the same check by two providers is fine
	mustPanic("same check described differently", func() {
		different := shared
		different.Kind = core.KindSAST
		r.Register(&fake{info: info("c", core.StageSource, different)})
	})

	ordered := NewRegistry()
	ordered.Register(&fake{info: info("zz", core.StageSource)})
	ordered.Register(&fake{info: info("rt", core.StageRuntime)})
	ordered.Register(&fake{info: info("aa", core.StageSource)})
	var ids []string
	for _, p := range ordered.All() {
		ids = append(ids, p.Info().ID)
	}
	if strings.Join(ids, ",") != "aa,zz,rt" {
		t.Errorf("All() order = %v, want stage order then id", ids)
	}
}

func TestRunSettlesFindingsAndChecks(t *testing.T) {
	p := &fake{
		info: info("demo", core.StageSource,
			CheckSpec{ID: "sast.code", Title: "코드 약점", Kind: core.KindSAST, Controls: []string{"asvs-5.0:1.2.3", "wstg:INPV-05~"}},
			CheckSpec{ID: "secret.files", Title: "파일 속 비밀 값", Kind: core.KindSecret},
			CheckSpec{ID: "iac.misconfig", Title: "IaC 설정", Kind: core.KindIaC},
			CheckSpec{ID: "exp.new", Title: "새 검사", Kind: core.KindSAST, Experimental: true},
		),
		run: func(_ context.Context, env *Env) (*core.Result, error) {
			res := core.NewResult("demo", core.StageSource)
			f := finding("sast.code", "rule-1", `backend\api\src\main.rs`)
			f.Evidence = "Authorization: Bearer abcDEF123456789xyz and my-registered-secret"
			f.Title = "cookie without Secure flag, sent with token=unregistered-value-1"
			f.Kind = "" // filled from the check
			res.Add(f)
			res.SetCheck("iac.misconfig", core.CheckNotApplicable, "IaC 파일이 없어요")
			res.Note("partial scan: my-registered-secret")
			return res, nil
		},
	}
	h := newHarness(t, "version: 1\ncomponents:\n  - {name: api, paths: [\"backend/api/**\"]}\n", p)
	h.red.Add("my-registered-secret")
	res := h.run(Selection{})[0]

	if res.Status != core.StatusOK || res.Provider != "demo" || res.Schema != core.ResultSchema || res.DurationMs < 0 {
		t.Fatalf("result = %+v", res)
	}
	want := map[string]core.CheckStatus{
		"sast.code": core.CheckFail, "secret.files": core.CheckPass,
		"iac.misconfig": core.CheckNotApplicable, "exp.new": core.CheckSkipped,
	}
	for id, status := range want {
		if got := checks(res)[id]; got != status {
			t.Errorf("check %s = %s, want %s", id, got, status)
		}
	}
	f := res.Findings[0]
	if f.Provider != "demo" || f.Kind != core.KindSAST || f.Component != "api" || f.Location.Path != "backend/api/src/main.rs" || f.Fingerprint == "" {
		t.Errorf("finding not stamped: %+v", f)
	}
	if strings.Join(f.Controls, ",") != "asvs-5.0:1.2.3,wstg:INPV-05" {
		t.Errorf("controls = %v, want them taken from the check without the partial marker", f.Controls)
	}
	if strings.Contains(f.Evidence, "abcDEF123456789xyz") || strings.Contains(f.Evidence, "my-registered-secret") {
		t.Errorf("evidence was not masked: %q", f.Evidence)
	}
	// The title is masked like the rest of the free text: a provider may have taken it from tool output.
	if f.Title != "cookie without Secure flag, sent with token=[redacted]" {
		t.Errorf("title = %q, want the credential masked and the prose kept", f.Title)
	}
	if strings.Contains(strings.Join(res.Notes, " "), "my-registered-secret") {
		t.Errorf("notes were not masked: %v", res.Notes)
	}
}

func TestProviderFailureKeepsFindingsAndFailsClosed(t *testing.T) {
	p := &fake{
		info: info("demo", core.StageSource,
			CheckSpec{ID: "a.one", Title: "하나", Kind: core.KindSAST},
			CheckSpec{ID: "a.two", Title: "둘", Kind: core.KindSAST},
		),
		run: func(_ context.Context, _ *Env) (*core.Result, error) {
			res := core.NewResult("demo", core.StageSource)
			res.Add(finding("a.one", "r1", "a.go"))
			res.SetCheck("a.one", core.CheckFail, "")
			return res, errors.New("scanner crashed: token=supersecretvalue123")
		},
	}
	res := newHarness(t, "", p).run(Selection{})[0]
	if res.Status != core.StatusError || !strings.Contains(res.Reason, "scanner crashed") {
		t.Fatalf("result = %+v", res)
	}
	if strings.Contains(res.Reason, "supersecretvalue123") {
		t.Errorf("the error text was not masked: %q", res.Reason)
	}
	if len(res.Findings) != 1 {
		t.Errorf("findings gathered before the failure must be kept, got %d", len(res.Findings))
	}
	if c := checks(res); c["a.one"] != core.CheckFail || c["a.two"] != core.CheckError {
		t.Errorf("checks = %v; a check that did not verifiably run must be 'error', never 'pass'", c)
	}
}

func TestPanicBecomesAnErrorResult(t *testing.T) {
	p := &fake{info: info("demo", core.StageSource), run: func(context.Context, *Env) (*core.Result, error) {
		var m map[string]int
		m["x"] = 1 // nil map write
		return nil, nil
	}}
	res := newHarness(t, "", p).run(Selection{})[0]
	if res.Status != core.StatusError || !strings.Contains(res.Reason, "panic") || checks(res)["demo.demo"] != core.CheckError {
		t.Fatalf("result = %+v", res)
	}
}

func TestNilResultWithoutErrorIsACleanPass(t *testing.T) {
	p := &fake{info: info("demo", core.StageSource), run: func(context.Context, *Env) (*core.Result, error) { return nil, nil }}
	res := newHarness(t, "", p).run(Selection{})[0]
	if res.Status != core.StatusOK || checks(res)["demo.demo"] != core.CheckPass {
		t.Fatalf("result = %+v", res)
	}
}

func TestTimeout(t *testing.T) {
	old := abandonGrace
	abandonGrace = 300 * time.Millisecond
	defer func() { abandonGrace = old }()

	polite := &fake{info: info("polite", core.StageSource), run: func(ctx context.Context, _ *Env) (*core.Result, error) {
		<-ctx.Done()
		return nil, ctx.Err()
	}}
	stuck := &fake{info: info("stuck", core.StageSource), run: func(context.Context, *Env) (*core.Result, error) {
		time.Sleep(5 * time.Second) // ignores cancellation
		return nil, nil
	}}
	h := newHarness(t, "version: 1\nproviders:\n  polite: {timeout: 200ms}\n  stuck: {timeout: 200ms}\n", polite, stuck)
	start := time.Now()
	results := h.run(Selection{})
	if took := time.Since(start); took > 4*time.Second {
		t.Fatalf("a provider that ignores cancellation held the run for %s", took)
	}
	for _, res := range results {
		if res.Status != core.StatusError {
			t.Errorf("%s: status %s, want error", res.Provider, res.Status)
		}
		for id, st := range checks(res) {
			if st != core.CheckError {
				t.Errorf("%s: check %s = %s, want error", res.Provider, id, st)
			}
		}
	}
	if !strings.Contains(results[1].Reason, "시간 제한") {
		t.Errorf("reason = %q", results[1].Reason)
	}
}

func TestSkipsAreRecordedWithTheirReason(t *testing.T) {
	ran := map[string]bool{}
	mk := func(id string, experimental bool, applicable bool) *fake {
		pi := info(id, core.StageSource)
		pi.Experimental = experimental
		return &fake{info: pi,
			applicable: func(*Env) (bool, string, error) { return applicable, "Cargo.lock 이 없어요", nil },
			run:        func(context.Context, *Env) (*core.Result, error) { ran[id] = true; return nil, nil },
		}
	}
	h := newHarness(t, "version: 1\nproviders:\n  off: {enabled: false}\n  forced: {enabled: true}\n  expon: {enabled: true}\n",
		mk("off", false, true), mk("na", false, false), mk("exp", true, true), mk("expon", true, true),
		mk("flag", false, true), mk("forced", false, false), mk("plain", false, true))
	byID := map[string]*core.Result{}
	for _, res := range h.run(Selection{Skip: []string{"flag"}}) {
		byID[res.Provider] = res
	}
	expect := func(id string, status core.Status, skip core.SkipReason, check core.CheckStatus) {
		t.Helper()
		res := byID[id]
		if res == nil {
			t.Fatalf("%s: no result — every selected provider must leave a record", id)
		}
		if res.Status != status || res.Skip != skip {
			t.Errorf("%s: status=%s skip=%q, want %s %q (%s)", id, res.Status, res.Skip, status, skip, res.Reason)
		}
		if got := checks(res)["demo."+id]; got != check {
			t.Errorf("%s: check = %s, want %s", id, got, check)
		}
	}
	expect("off", core.StatusSkipped, core.SkipDisabled, core.CheckSkipped)
	expect("flag", core.StatusSkipped, core.SkipDisabled, core.CheckSkipped)
	expect("na", core.StatusSkipped, core.SkipNotApplicable, core.CheckNotApplicable)
	expect("exp", core.StatusSkipped, core.SkipExperimental, core.CheckSkipped)
	expect("expon", core.StatusOK, "", core.CheckPass)
	expect("plain", core.StatusOK, "", core.CheckPass)
	// "enabled: true" is a promise that the check happens. Nothing to examine is then a failure, not a skip.
	expect("forced", core.StatusError, "", core.CheckError)
	for _, id := range []string{"off", "flag", "na", "exp", "forced"} {
		if ran[id] {
			t.Errorf("%s ran although it should not have", id)
		}
	}
	if !ran["expon"] || !ran["plain"] {
		t.Error("providers that should run did not")
	}
}

func TestApplicableErrorFailsClosed(t *testing.T) {
	p := &fake{info: info("demo", core.StageSource), applicable: func(*Env) (bool, string, error) { return false, "", errors.New("cannot list files") }}
	res := newHarness(t, "", p).run(Selection{})[0]
	if res.Status != core.StatusError || !strings.Contains(res.Reason, "cannot list files") {
		t.Fatalf("result = %+v", res)
	}
}

func TestMalformedFindingsFailTheRunButKeepTheValidOnes(t *testing.T) {
	p := &fake{info: info("demo", core.StageSource), run: func(context.Context, *Env) (*core.Result, error) {
		res := core.NewResult("demo", core.StageSource)
		res.Add(finding("demo.demo", "good", "a.go"))
		noTitle := finding("demo.demo", "no-title", "b.go")
		noTitle.Title = ""
		res.Add(noTitle)
		res.Add(finding("other.check", "undeclared", "c.go"))
		badSeverity := finding("demo.demo", "bad-sev", "d.go")
		badSeverity.Severity = "HIGH"
		res.Add(badSeverity)
		return res, nil
	}}
	res := newHarness(t, "", p).run(Selection{})[0]
	if res.Status != core.StatusError {
		t.Fatalf("a provider that produces malformed findings must not count as a clean run: %+v", res)
	}
	if len(res.Findings) != 1 || res.Findings[0].ID != "good" {
		t.Errorf("valid findings must be kept, got %+v", res.Findings)
	}
	for _, want := range []string{"undeclared", "no-title", "bad-sev"} {
		if !strings.Contains(res.Reason, want) {
			t.Errorf("reason does not mention %s: %q", want, res.Reason)
		}
	}
}

func TestUnknownNamesAreErrors(t *testing.T) {
	p := &fake{info: info("demo", core.StageSource), run: func(context.Context, *Env) (*core.Result, error) { return nil, nil }}
	cases := map[string]func(h *harness) Selection{
		"--only typo":   func(*harness) Selection { return Selection{Stage: core.StageSource, Only: []string{"dmeo"}} },
		"--skip typo":   func(*harness) Selection { return Selection{Stage: core.StageSource, Skip: []string{"dmeo"}} },
		"unknown stage": func(*harness) Selection { return Selection{Stage: "later"} },
		"empty stage":   func(*harness) Selection { return Selection{Stage: core.StageCloud} },
	}
	for name, sel := range cases {
		h := newHarness(t, "", p)
		if _, err := h.runner.Run(context.Background(), sel(h)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	h := newHarness(t, "version: 1\nproviders:\n  semgerp: {enabled: false}\n", p)
	if _, err := h.runner.Run(context.Background(), Selection{Stage: core.StageSource}); err == nil || !strings.Contains(err.Error(), "providers.semgerp") {
		t.Errorf("a settings section for a provider that does not exist must be an error: %v", err)
	}
	h = newHarness(t, "", p)
	h.runner.Root = filepath.Join(t.TempDir(), "missing")
	if _, err := h.runner.Run(context.Background(), Selection{Stage: core.StageSource}); err == nil {
		t.Error("a missing root folder must be an error")
	}
}

func TestOnlyRunsTheNamedProviders(t *testing.T) {
	var ran []string
	mk := func(id string) *fake {
		return &fake{info: info(id, core.StageSource), run: func(context.Context, *Env) (*core.Result, error) { ran = append(ran, id); return nil, nil }}
	}
	h := newHarness(t, "", mk("a"), mk("b"), mk("c"))
	h.runner.Parallel = 1
	results := h.run(Selection{Only: []string{"b"}})
	if len(results) != 1 || results[0].Provider != "b" || strings.Join(ran, ",") != "b" {
		t.Fatalf("ran %v, results %d", ran, len(results))
	}
}

func TestArtifactProvidersRunOncePerImage(t *testing.T) {
	p := &fake{info: info("imgscan", core.StageArtifact, CheckSpec{ID: "image.vuln", Title: "이미지 취약점", Kind: core.KindVuln}),
		run: func(_ context.Context, env *Env) (*core.Result, error) {
			res := core.NewResult("imgscan", core.StageArtifact)
			res.Add(core.Finding{Check: "image.vuln", ID: "CVE-1", Kind: core.KindVuln, Severity: core.SeverityHigh, Title: "x",
				Location: core.Location{Image: env.Image.Ref, Package: "openssl"}})
			return res, nil
		}}
	h := newHarness(t, "", p)
	h.runner.Images = []ImageSubject{{Name: "api", Ref: "reg.io/app/api:1"}, {Name: "Web Front", Ref: "reg.io/app/web:1"}}
	results := h.run(Selection{Stage: core.StageArtifact})
	if len(results) != 2 || results[0].Target != "Web Front" && results[0].Target != "api" {
		t.Fatalf("results = %+v", results)
	}
	names := map[string]bool{}
	for _, res := range results {
		names[ResultFileName(res)] = true
	}
	if !names["imgscan--api.json"] || !names["imgscan--web-front.json"] {
		t.Errorf("result files = %v", names)
	}
}

func TestEnvTreatsTheTreeAsUntrusted(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()
	write := func(base, rel, content string) {
		p := filepath.Join(base, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write(root, "src/app.go", "package app")
	write(root, "node_modules/lib/index.js", "x")
	write(root, "docs/guide.md", "x")
	write(root, "infra/main.tf", "x")
	write(outside, "secret.txt", "host secret")
	cfg, _ := config.Parse([]byte("version: 1\nexclude: [\"docs/**\"]\n"))
	env := &Env{Root: root, Config: cfg, Tools: testTools(t)}
	defer env.Close()

	if data, err := env.ReadFile("src/app.go"); err != nil || string(data) != "package app" {
		t.Fatalf("ReadFile = %q, %v", data, err)
	}
	for _, escape := range []string{"../" + filepath.Base(outside) + "/secret.txt", filepath.Join(outside, "secret.txt"), "src/../../" + filepath.Base(outside) + "/secret.txt"} {
		if data, err := env.ReadFile(escape); err == nil {
			t.Errorf("ReadFile(%q) escaped the tree and returned %q", escape, data)
		}
	}
	if _, err := env.ReadFile("src"); err == nil {
		t.Error("reading a directory must fail")
	}
	// Open gives the same file for reading piece by piece, under the same confinement.
	if f, err := env.Open("src/app.go"); err != nil {
		t.Fatalf("Open: %v", err)
	} else {
		head := make([]byte, 7)
		if _, err := io.ReadFull(f, head); err != nil || string(head) != "package" {
			t.Errorf("Open read %q, %v", head, err)
		}
		f.Close()
	}
	for _, bad := range []string{"src", "nope.txt", "../" + filepath.Base(outside) + "/secret.txt", filepath.Join(outside, "secret.txt")} {
		if f, err := env.Open(bad); err == nil {
			f.Close()
			t.Errorf("Open(%q) must fail", bad)
		}
	}
	// A symbolic link that points out of the tree must not be followed (needs the right to create links).
	link := filepath.Join(root, "src", "leak.txt")
	if err := os.Symlink(filepath.Join(outside, "secret.txt"), link); err == nil {
		if data, err := env.ReadFile("src/leak.txt"); err == nil {
			t.Errorf("a link out of the tree was followed: %q", data)
		}
		if env.Exists("src/leak.txt") {
			t.Error("Exists followed a link out of the tree")
		}
		if f, err := env.Open("src/leak.txt"); err == nil {
			f.Close()
			t.Error("Open followed a link out of the tree")
		}
	} else {
		t.Logf("symbolic links cannot be created here (%v): link checks skipped", err)
	}

	var seen []string
	if err := env.Walk(func(rel string, _ fs.DirEntry) error { seen = append(seen, rel); return nil }); err != nil {
		t.Fatal(err)
	}
	got := strings.Join(seen, ",")
	if got != "infra/main.tf,src/app.go" {
		t.Errorf("Walk visited %q; dependencies, excluded folders and links must be left out", got)
	}
	found, _ := env.Find("**/*.tf")
	if len(found) != 1 || found[0] != "infra/main.tf" {
		t.Errorf("Find = %v", found)
	}
	if !env.Exists("infra/main.tf") || env.Exists("infra") || env.Exists("nope.txt") {
		t.Error("Exists is wrong")
	}
	if got := env.Rel(filepath.Join(root, "src", "app.go")); got != "src/app.go" {
		t.Errorf("Rel(abs) = %q", got)
	}
	if got := env.Rel(`.\src\app.go`); got != "src/app.go" {
		t.Errorf("Rel(relative) = %q", got)
	}

	big := filepath.Join(root, "big.bin")
	f, _ := os.Create(big)
	f.Truncate(MaxFileBytes + 1)
	f.Close()
	if _, err := env.ReadFile("big.bin"); !errors.Is(err, ErrTooLarge) {
		t.Errorf("an oversized file must be refused, got %v", err)
	}
}

func TestLoggerMasksEveryLine(t *testing.T) {
	var buf bytes.Buffer
	red := redact.New()
	red.Add("hunter2-hunter2")
	log := NewLogger(&buf, red, false)
	log.With("trivy").Infof("calling with %s\nAuthorization: Bearer abcDEF123456789xyz", "hunter2-hunter2")
	log.Debugf("hidden unless verbose")
	log.Warnf("slow")
	out := buf.String()
	if strings.Contains(out, "hunter2") || strings.Contains(out, "abcDEF123456789xyz") {
		t.Errorf("log leaked a credential: %q", out)
	}
	if !strings.Contains(out, "[trivy] calling with") || !strings.Contains(out, "[trivy] Authorization:") || strings.Contains(out, "hidden") || !strings.Contains(out, "경고: slow") {
		t.Errorf("log = %q", out)
	}
	var nilLog *Logger
	nilLog.Infof("must not crash")
	nilLog.With("x").Warnf("must not crash")
}

// TestPolicyDirIsNeverTheTree: an empty PolicyDir reaches the provider empty; the engine does not put the
// examined tree (or anything else) in its place. A given one is passed on as it is.
func TestPolicyDirIsNeverTheTree(t *testing.T) {
	var got []string
	p := &fake{info: info("demo", core.StageSource), run: func(_ context.Context, env *Env) (*core.Result, error) {
		got = append(got, env.PolicyDir)
		return core.NewResult("demo", core.StageSource), nil
	}}
	h := newHarness(t, "", p)
	h.run(Selection{})
	policy := t.TempDir()
	h.runner.PolicyDir = policy
	h.runner.OutDir = t.TempDir()
	h.run(Selection{})
	if len(got) != 2 || got[0] != "" || got[1] != policy {
		t.Fatalf("policy folders seen by the provider: %q (root %q)", got, h.runner.Root)
	}
}

// TestLoggerNeutralizes: what a provider passes on from a tool cannot drive the terminal or forge a line.
func TestLoggerNeutralizes(t *testing.T) {
	var buf bytes.Buffer
	red := redact.New()
	red.Add("hunter2-hunter2")
	log := NewLogger(&buf, red, false)
	log.With("tool\x1b[2J").Infof("%s", "red \x1b[31mtext\x1b[0m, title \x1b]0;pwned\x07, csi \u009b2J, "+
		"over\rwrite, back\bspace, nul\x00, del\x7f, bidi \u202egnp.exe\u202c \u2066x\u2069 \u200f\u061c, "+
		"zero\u200bwidth \ufeffbom, soft\u00adhyphen, line\u2028para\u2029end, bad \xff\xfe byte, tab\tkept, "+
		"C:\\Users\\x, 한글 그대로, masked hunter2-hunter2\r\n[engine] forged line\r\n")
	out := buf.String()
	if strings.Contains(out, "hunter2") {
		t.Fatalf("log leaked a credential: %q", out)
	}
	lines := strings.Split(strings.TrimSuffix(out, "\n"), "\n")
	if len(lines) != 2 || !strings.HasSuffix(lines[0], "masked [redacted]") || !strings.HasPrefix(lines[1], `[tool\x1b[2J] [engine] forged line`) {
		t.Fatalf("lines = %q", lines)
	}
	for _, r := range out {
		if r == '\n' || r == '\t' {
			continue
		}
		if r == utf8.RuneError || unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || r == '\u2028' || r == '\u2029' {
			t.Fatalf("raw %U reached the log: %q", r, out)
		}
	}
	for _, want := range []string{
		`[tool\x1b[2J] red \x1b[31mtext\x1b[0m`, `\x1b]0;pwned\x07`, `csi \u{009B}2J`, `over\rwrite`, `back\x08space`,
		`nul\x00`, `del\x7f`, `bidi \u{202E}gnp.exe\u{202C} \u{2066}x\u{2069} \u{200F}\u{061C}`, `zero\u{200B}width \u{FEFF}bom`,
		`soft\u{00AD}hyphen`, `line\u{2028}para\u{2029}end`, `bad \xff\xfe byte`, "tab\tkept", `C:\Users\x`, "한글 그대로",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("log lacks %q:\n%s", want, out)
		}
	}
	// Control: plain text is written as it is.
	if got := Neutralize("plain text, 한글, C:\\x\tend"); got != "plain text, 한글, C:\\x\tend" {
		t.Errorf("plain text changed: %q", got)
	}
}

// TestRunMasksEveryTextField: every text field of a finding, and the statistics of a result, go
// through the redactor. Free text and the URL are masked fully (also an unregistered credential after a word
// like "password"), identifiers for registered values and credential shapes.
func TestRunMasksEveryTextField(t *testing.T) {
	const reg = "my-registered-secret"
	const jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2lnbmF0dXJl"
	p := &fake{
		info: info("demo", core.StageSource),
		run: func(_ context.Context, _ *Env) (*core.Result, error) {
			res := core.NewResult("demo", core.StageSource)
			res.Stats = map[string]any{
				"plain":  "password: unregistered-1",
				"nested": map[string]any{"k-" + reg: []any{"x " + reg, 3}},
				"list":   []string{jwt},
				"counts": map[string]int{reg: 2},
				"struct": struct{ Note string }{"secret=unregistered-2"},
				"n":      7,
			}
			f := finding("demo.demo", "rule-"+reg, "src/"+reg+".go")
			f.Title = "password: unregistered-3 and " + reg
			f.Remediation = "rotate api_key=unregistered-4 and " + jwt
			f.Description = "token: unregistered-5"
			f.Evidence = "Authorization: Bearer unregistered-6abcdef"
			f.Location.URL = "https://example.invalid/a?session=unregistered-7&x=" + reg
			f.Location.Resource, f.Location.Package, f.Location.Version = "res-"+reg, "pkg-"+reg, "1-"+reg
			f.Location.Fixed, f.Location.Image, f.Location.Param = "2-"+reg, "img/"+reg, "p-"+reg
			f.Location.Method = "M-" + reg
			f.Aliases, f.Refs, f.CWE, f.Controls = []string{"a-" + reg}, []string{"https://r/" + jwt}, []string{"CWE-" + reg}, []string{"c-" + reg}
			f.Anchor = "anchor-" + reg
			res.Add(f)
			return res, nil
		},
	}
	h := newHarness(t, "", p)
	h.red.Add(reg)
	res := h.run(Selection{})[0]
	if res.Status != core.StatusOK || len(res.Findings) != 1 {
		t.Fatalf("status %s (%s), %d findings", res.Status, res.Reason, len(res.Findings))
	}
	data, err := json.Marshal(res)
	if err != nil {
		t.Fatal(err)
	}
	for _, leaked := range []string{reg, jwt, "unregistered-1", "unregistered-2", "unregistered-3", "unregistered-4",
		"unregistered-5", "unregistered-6", "unregistered-7"} {
		if strings.Contains(string(data), leaked) {
			t.Errorf("%q reached the result:\n%s", leaked, data)
		}
	}
	// Control: prose and numbers stay.
	f := res.Findings[0]
	if !strings.HasPrefix(f.Title, "password: [redacted] and ") || res.Stats["n"] != 7 || res.Stats["counts"].(map[string]int)[redact.Mask] != 2 {
		t.Errorf("title %q, stats %v", f.Title, res.Stats)
	}
}

// TestRunMasksAfterNormalizing: the title's whitespace is folded when the finding is normalized, which can
// join a registered value the first pass saw apart.
func TestRunMasksAfterNormalizing(t *testing.T) {
	p := &fake{info: info("demo", core.StageSource), run: func(context.Context, *Env) (*core.Result, error) {
		res := core.NewResult("demo", core.StageSource)
		f := finding("demo.demo", "r1", "a.go")
		f.Title = "found correct \n\t horse battery here"
		res.Add(f)
		return res, nil
	}}
	h := newHarness(t, "", p)
	h.red.Add("correct horse battery")
	res := h.run(Selection{})[0]
	if len(res.Findings) != 1 || res.Findings[0].Title != "found "+redact.Mask+" here" {
		t.Fatalf("findings %+v", res.Findings)
	}
}
