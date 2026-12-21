package script

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/seraphicness/secgate/internal/config"
	"github.com/seraphicness/secgate/internal/core"
	"github.com/seraphicness/secgate/internal/engine"
	"github.com/seraphicness/secgate/internal/providers/ptest"
	"github.com/seraphicness/secgate/internal/redact"
)

// runProvider runs the provider through the real engine, with the policy folder of the test's choosing (""
// for none).
func runProvider(t *testing.T, root, policyDir, cfg string) *core.Result {
	t.Helper()
	parsed, err := config.Parse([]byte(cfg))
	if err != nil {
		t.Fatal(err)
	}
	reg := engine.NewRegistry()
	reg.Register(New())
	red := redact.New()
	var logs bytes.Buffer
	runner := &engine.Runner{
		Registry: reg, Config: parsed, Root: root, PolicyDir: policyDir, OutDir: t.TempDir(),
		Tools: ptest.Tools(t), Redactor: red, Resolver: config.NewResolver(red), Log: engine.NewLogger(&logs, red, true),
	}
	results, err := runner.Run(context.Background(), engine.Selection{Stage: core.StageSource})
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

// policy makes a policy folder with a script folder "rules" holding the given files.
func policy(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for name, src := range files {
		ptest.WriteFile(t, dir, "rules/"+name, src)
	}
	return dir
}

func config1(scripts ...string) string {
	return "version: 1\nproviders:\n  script:\n    dir: rules\n    scripts: [" + strings.Join(scripts, ", ") + "]\n"
}

func copyExample(t *testing.T, name string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", "scripts", name))
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func TestProviderInfo(t *testing.T) {
	info := New().Info()
	if info.ID != ID || info.Stage != core.StageSource || len(info.Checks) != 1 || info.Checks[0].ID != "script.custom" {
		t.Fatalf("info %+v", info)
	}
	engine.NewRegistry().Register(New()) // panics when the description is malformed
}

func TestProviderRunsScripts(t *testing.T) {
	root := t.TempDir()
	ptest.WriteFile(t, root, "src/main.go", "package main\n// TODO-SECURITY: check the token\n")
	ptest.WriteFile(t, root, "vendor/lib.go", "// TODO-SECURITY: not ours\n")
	pol := policy(t, map[string]string{"todo_security.star": copyExample(t, "todo_security.star")})
	res := runProvider(t, root, pol, config1("todo_security.star")+"exclude: [\"vendor/**\"]\n")
	ptest.MustBeOK(t, res)
	f := ptest.MustFind(t, res, "todo-security.todo-security", "src/main.go:2")
	if f.Provider != ID || f.Check != "script.custom" || f.Severity != core.SeverityMedium {
		t.Fatalf("finding %+v", f)
	}
	if len(res.Findings) != 1 {
		t.Fatalf("excluded file examined:\n%s", strings.Join(ptest.Listing(res), "\n"))
	}
	if ptest.CheckStatus(res, "script.custom") != core.CheckFail {
		t.Fatalf("check %s", ptest.CheckStatus(res, "script.custom"))
	}
}

// TestProviderNeedsPolicyFolder: without a policy folder the script folder is looked for nowhere, neither in
// the tree nor relative to the working directory.
func TestProviderNeedsPolicyFolder(t *testing.T) {
	root := t.TempDir()
	ptest.WriteFile(t, root, "src/main.go", "package main\n// TODO-SECURITY: check the token\n")
	ptest.WriteFile(t, root, "rules/todo_security.star", copyExample(t, "todo_security.star"))
	cwd := t.TempDir()
	ptest.WriteFile(t, cwd, "rules/todo_security.star", copyExample(t, "todo_security.star"))
	t.Chdir(cwd)
	res := runProvider(t, root, "", config1("todo_security.star")+"    treeScripts: true\n")
	ptest.MustFail(t, res, "정책 폴더가 정해지지 않았어요")
	if len(res.Findings) != 0 {
		t.Fatalf("scripts ran without a policy folder:\n%s", strings.Join(ptest.Listing(res), "\n"))
	}
}

func TestProviderCleanTreePasses(t *testing.T) {
	root := t.TempDir()
	ptest.WriteFile(t, root, "src/main.go", "package main\n")
	pol := policy(t, map[string]string{"todo_security.star": copyExample(t, "todo_security.star")})
	res := runProvider(t, root, pol, config1("todo_security.star"))
	ptest.MustBeClean(t, res)
	if ptest.CheckStatus(res, "script.custom") != core.CheckPass {
		t.Fatalf("check %s", ptest.CheckStatus(res, "script.custom"))
	}
}

// TestProviderFailuresAreGaps: a script that does not finish is a high gap naming it, and the check fails;
// the other scripts still run.
func TestProviderFailuresAreGaps(t *testing.T) {
	root := t.TempDir()
	ptest.WriteFile(t, root, "a.txt", "x\n")
	pol := policy(t, map[string]string{
		"broken.star":  "def check():\n    fail('stop \\x1b[31m here')\n",
		"syntax.star":  "def check(:\n",
		"endless.star": "def check():\n    for i in range(1 << 60):\n        pass\n",
		"badrep.star":  "def check():\n    report(id = 'x', severity = 'urgent', title = 't')\n",
		"good.star":    "def check():\n    report(id = 'seen', severity = 'low', title = 't', path = 'a.txt')\n",
	})
	cfg := config1("broken.star", "syntax.star", "endless.star", "badrep.star", "missing.star", "good.star") +
		"    maxSteps: 100000\n"
	res := runProvider(t, root, pol, cfg)
	ptest.MustBeOK(t, res)
	for _, c := range []struct{ id, script string }{
		{gapScriptError, "broken"}, {gapScriptError, "syntax"}, {gapScriptLimit, "endless"},
		{gapScriptFinding, "badrep"}, {gapScriptUnreadable, "missing"},
	} {
		f := ptest.MustFind(t, res, c.id, "script:"+c.script)
		if f.Kind != core.KindGap || f.Severity != core.SeverityHigh || !strings.Contains(f.Title, c.script) {
			t.Fatalf("gap %+v", f)
		}
		if strings.ContainsAny(f.Evidence, "\x1b\n\r") {
			t.Fatalf("evidence not cleaned: %q", f.Evidence)
		}
	}
	ptest.MustFind(t, res, "good.seen", "a.txt")
	if ptest.CheckStatus(res, "script.custom") == core.CheckPass {
		t.Fatal("a failed script left the check passing")
	}
}

func TestProviderNotApplicable(t *testing.T) {
	res := runProvider(t, t.TempDir(), t.TempDir(), "version: 1\n")
	if res.Status != core.StatusSkipped || res.Skip != core.SkipNotApplicable {
		t.Fatalf("status %s %s", res.Status, res.Skip)
	}
}

// TestProviderTreeScripts: the examined tree does not supply its own rules unless the configuration says so.
func TestProviderTreeScripts(t *testing.T) {
	root := t.TempDir()
	ptest.WriteFile(t, root, "rules/r.star", "def check():\n    report(id = 'x', severity = 'low', title = 't')\n")
	res := runProvider(t, root, root, config1("r.star"))
	ptest.MustFail(t, res, "검사하는 폴더 안에")
	res = runProvider(t, root, root, config1("r.star")+"    treeScripts: true\n")
	ptest.MustBeOK(t, res)
	ptest.MustFind(t, res, "r.x", "")
	// A policy folder that reaches the tree through "..": the same refusal.
	res = runProvider(t, filepath.Join(root, "rules"), root, config1("r.star"))
	ptest.MustFail(t, res, "검사하는 폴더 안에")
}

func TestProviderSettings(t *testing.T) {
	root := t.TempDir()
	pol := policy(t, map[string]string{"r.star": "def check():\n    pass\n", "a_b.star": "def check():\n    pass\n"})
	for _, c := range []struct{ cfg, fragment string }{
		{"version: 1\nproviders:\n  script:\n    scripts: [r.star]\n", "dir"},
		{"version: 1\nproviders:\n  script:\n    dir: ../x\n    scripts: [r.star]\n", "상대 경로"},
		{"version: 1\nproviders:\n  script:\n    dir: /abs\n    scripts: [r.star]\n", "상대 경로"},
		{"version: 1\nproviders:\n  script:\n    dir: rules\n    scripts: [r.star]\n    unknown: 1\n", "unknown"},
		{config1("R.star"), "파일 이름"},
		{config1("r.py"), ".star"},
		{config1("../r.star"), ".star"},
		{config1("r.star", "sub/r.star"), "두 번"},
		{config1("a_b.star", "a-b.star"), "두 번"},
		{config1("r.star") + "    maxSteps: 1000000001\n", "maxSteps"},
		{config1("r.star") + "    scriptTimeout: 11m\n", "scriptTimeout"},
		{config1("r.star") + "    maxReadBytes: 8388609\n", "maxReadBytes"},
		{config1("r.star") + "    maxFindings: 10001\n", "maxFindings"},
		{"version: 1\nproviders:\n  script:\n    dir: nope\n    scripts: [r.star]\n", "없어요"},
	} {
		res := runProvider(t, root, pol, c.cfg)
		ptest.MustFail(t, res, c.fragment)
	}
	for _, cfg := range []string{
		config1("r.star") + "    maxSteps: 1000000000\n    scriptTimeout: 10m\n    maxReadBytes: 8388608\n    maxFindings: 10000\n",
		config1("a_b.star"),
	} {
		ptest.MustBeOK(t, runProvider(t, root, pol, cfg))
	}
}

func TestProviderLimitsFromSettings(t *testing.T) {
	root := t.TempDir()
	ptest.WriteFile(t, root, "big.txt", strings.Repeat("x", 100))
	pol := policy(t, map[string]string{
		"r.star": "def check():\n    if read('big.txt') == None:\n        report(id = 'none', severity = 'info', title = 't')\n    for i in range(3):\n        report(id = 'n', severity = 'info', title = 't%d' % i)\n",
	})
	res := runProvider(t, root, pol, config1("r.star")+"    maxReadBytes: 99\n    maxFindings: 3\n")
	ptest.MustFind(t, res, gapFileTooLarge, "big.txt")
	ptest.MustFind(t, res, gapScriptLimit, "script:r")
	// maxSteps: a loop of 20000 rounds needs more than 100000 steps and far fewer than the default budget.
	loop := policy(t, map[string]string{"r.star": "def check():\n    for i in range(20000):\n        pass\n"})
	ptest.MustBeClean(t, runProvider(t, root, loop, config1("r.star")))
	ptest.MustFind(t, runProvider(t, root, loop, config1("r.star")+"    maxSteps: 100000\n"), gapScriptLimit, "script:r")
	res = runProvider(t, root, pol, config1("r.star")+"    maxReadBytes: 100\n    maxFindings: 4\n")
	if len(ptest.Find(res, gapFileTooLarge, "")) != 0 || len(ptest.Find(res, gapScriptLimit, "")) != 0 {
		t.Fatalf("limits not taken from the settings:\n%s", strings.Join(ptest.Listing(res), "\n"))
	}
}

// TestProviderModulesStayInFolder: a module is read from the script folder only, never from the tree, and a
// link out of the folder is refused.
func TestProviderModulesStayInFolder(t *testing.T) {
	root := t.TempDir()
	ptest.WriteFile(t, root, "lib.star", "X = 1\n")
	pol := policy(t, map[string]string{
		"uses.star": "load('lib.star', 'X')\ndef check():\n    pass\n",
	})
	res := runProvider(t, root, pol, config1("uses.star"))
	ptest.MustFind(t, res, gapScriptError, "script:uses")
	outside := t.TempDir()
	ptest.WriteFile(t, outside, "lib.star", "X = 1\n")
	if err := os.Symlink(filepath.Join(outside, "lib.star"), filepath.Join(pol, "rules", "lib.star")); err != nil {
		t.Logf("symbolic links cannot be made here (%v); the link case is not run", err)
		return
	}
	res = runProvider(t, root, pol, config1("uses.star"))
	ptest.MustFind(t, res, gapScriptError, "script:uses")
}

// TestProviderSymlinkInTree: a symbolic link in the tree is not shown to scripts.
func TestProviderSymlinkInTree(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()
	ptest.WriteFile(t, outside, "secret.txt", "outside\n")
	ptest.WriteFile(t, root, "a.txt", "x\n")
	if err := os.Symlink(filepath.Join(outside, "secret.txt"), filepath.Join(root, "link.txt")); err != nil {
		t.Skipf("symbolic links cannot be made here: %v", err)
	}
	pol := policy(t, map[string]string{
		"r.star": "def check():\n    if files() != ['a.txt']:\n        fail('%r' % files())\n    read('link.txt')\n",
	})
	res := runProvider(t, root, pol, config1("r.star"))
	f := ptest.MustFind(t, res, gapScriptError, "script:r")
	if !strings.Contains(f.Evidence, "link.txt") {
		t.Fatalf("evidence %q", f.Evidence)
	}
}

// TestProviderMasksScriptText: text a script took from the tree is masked in every field, the title included.
func TestProviderMasksScriptText(t *testing.T) {
	root := t.TempDir()
	ptest.WriteFile(t, root, "app.env", "password=hunter2xyz\n")
	pol := policy(t, map[string]string{
		"r.star": "def check():\n    line = lines('app.env')[0]\n    report(id = 'x', severity = 'low', title = line, remediation = line, evidence = line, description = line, path = 'app.env')\n",
	})
	res := runProvider(t, root, pol, config1("r.star"))
	f := ptest.MustFind(t, res, "r.x", "app.env")
	for _, text := range []string{f.Title, f.Remediation, f.Evidence, f.Description} {
		if strings.Contains(text, "hunter2xyz") {
			t.Fatalf("not masked: %q", text)
		}
	}
}

// TestProviderRefusesJunctionIntoTree: a policy folder outside the tree whose script folder is a junction into
// the tree is refused like a folder in the tree (filepath.EvalSymlinks leaves junctions unresolved).
func TestProviderRefusesJunctionIntoTree(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("junctions exist on Windows only")
	}
	root := t.TempDir()
	ptest.WriteFile(t, root, "src/main.go", "package main\n// TODO-SECURITY: check the token\n")
	ptest.WriteFile(t, root, "planted/todo_security.star", copyExample(t, "todo_security.star"))
	pol := t.TempDir()
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", filepath.Join(pol, "rules"), filepath.Join(root, "planted")).CombinedOutput(); err != nil {
		t.Fatalf("mklink /J: %v\n%s", err, out)
	}
	ptest.MustFail(t, runProvider(t, root, pol, config1("todo_security.star")), "검사하는 폴더 안에 있어요")
	// Control: with treeScripts the same folder is used.
	ptest.MustFind(t, runProvider(t, root, pol, config1("todo_security.star")+"    treeScripts: true\n"), "todo-security.todo-security", "src/main.go:2")
}
