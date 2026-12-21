package codeql

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/seraphicness/secgate/internal/config"
	"github.com/seraphicness/secgate/internal/core"
	"github.com/seraphicness/secgate/internal/engine"
	"github.com/seraphicness/secgate/internal/providers/ptest"
	"github.com/seraphicness/secgate/internal/redact"
	"github.com/seraphicness/secgate/internal/toolchain"
)

func cfg(body string) string { return "version: 1\nproviders:\n  codeql:\n" + body }

func TestNoLicenseIsSwitchedOff(t *testing.T) {
	// Without a licence declaration CodeQL is not even obtained.
	old := locateTool
	t.Cleanup(func() { locateTool = old })
	locateTool = func(context.Context, *engine.Env) (*toolchain.Tool, error) {
		t.Error("CodeQL was obtained without a licence declaration")
		return nil, errors.New("no")
	}
	root := t.TempDir()
	ptest.WriteFile(t, root, "a.js", "x()\n")
	res := ptest.Run(t, New(), root, "")
	if res.Status != core.StatusSkipped || res.Skip != core.SkipDisabled || !strings.Contains(res.Reason, "license") {
		t.Fatalf("%s/%s: %s", res.Status, res.Skip, res.Reason)
	}
	res = ptest.Run(t, New(), root, cfg("    enabled: true\n"))
	ptest.MustFail(t, res, "license")
}

func TestUnknownSettingIsAnError(t *testing.T) {
	root := t.TempDir()
	ptest.WriteFile(t, root, "a.js", "x()\n")
	ptest.MustFail(t, ptest.Run(t, New(), root, cfg("    license: research\n    surprise: 1\n")), "surprise")
}

func TestNotApplicableWithoutSource(t *testing.T) {
	root := t.TempDir()
	ptest.WriteFile(t, root, "README.md", "# x\n")
	ptest.WriteFile(t, root, "data.json", "{}\n")
	res := ptest.Run(t, New(), root, cfg("    license: research\n"))
	if res.Status != core.StatusSkipped || res.Skip != core.SkipNotApplicable {
		t.Fatalf("%s/%s", res.Status, res.Skip)
	}
}

// CodeQL comes from the toolchain's pinned bundle. Offline with an empty cache that fails without a download,
// and the error names the pinned release.
func TestCodeQLComesFromThePinnedBundle(t *testing.T) {
	tc, err := toolchain.New(toolchain.Options{CacheDir: t.TempDir(), Offline: true})
	if err != nil {
		t.Fatal(err)
	}
	defer tc.Close()
	_, err = locateTool(context.Background(), &engine.Env{Tools: tc})
	if err == nil || !strings.Contains(err.Error(), "2.27.7") || !strings.Contains(err.Error(), "오프라인") {
		t.Fatalf("want the offline error for the pinned bundle, got %v", err)
	}
	if _, ok := toolchain.Bundles()[toolName]; !ok {
		t.Fatal("codeql is not in the bundle list")
	}
}

// A launcher without the rest of the bundle is refused before anything runs.
func TestLauncherWithoutDistribution(t *testing.T) {
	dir := t.TempDir()
	exe := filepath.Join(dir, "codeql.exe")
	if err := os.WriteFile(exe, []byte("x"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := hasDistribution(exe); err == nil {
		t.Fatal("accepted")
	}
	for _, part := range []string{"tools/codeql.jar", "qlpacks/x", "javascript/codeql-extractor.yml"} {
		ptest.WriteFile(t, dir, part, "x")
	}
	if err := hasDistribution(exe); err != nil {
		t.Fatal(err)
	}
	old := locateTool
	t.Cleanup(func() { locateTool = old })
	locateTool = func(context.Context, *engine.Env) (*toolchain.Tool, error) {
		return &toolchain.Tool{Name: toolName, Version: "0", Path: filepath.Join(t.TempDir(), "codeql.exe")}, nil
	}
	root := t.TempDir()
	ptest.WriteFile(t, root, "a.js", "x()\n")
	ptest.MustFail(t, ptest.Run(t, New(), root, cfg("    license: research\n")), "배포본")
}

func TestSettings(t *testing.T) {
	good := settings{License: licenseResearch}
	if err := good.normalize(false); err != nil {
		t.Fatal(err)
	}
	if good.Suite != defaultSuite || good.Threads != defaultThreads || good.RAM != defaultRAM || good.LanguageTimeout.Std() != defaultLanguageTimeout ||
		good.MaxSourceBytes != defaultMaxSourceBytes || good.MaxSourceFiles != defaultMaxSourceFiles || good.MaxDatabaseByte != defaultMaxDatabaseBytes || good.MaxResults != defaultMaxResults {
		t.Errorf("defaults: %+v", good)
	}
	for _, ok := range []settings{
		{License: licenseAdvancedSecurity},
		{License: licenseOpenSourceGitHub},
		{License: licenseOpenSource, Languages: []string{"java", "cpp"}, SkipLanguages: []string{"php", "python"}},
		{License: licenseResearch, BuildModes: map[string]string{"go": "autobuild", "java": "none"}, HostPrograms: []string{"go", "node"}},
		{License: licenseResearch, HostPrograms: []string{"node", "python", "py"}, Suite: "code-scanning", Threads: 4, RAM: 2048},
	} {
		if err := ok.normalize(false); err != nil {
			t.Errorf("%+v: %v", ok, err)
		}
	}
	for name, bad := range map[string]settings{
		"no license":                {},
		"unknown license":           {License: "free"},
		"unknown language":          {License: licenseResearch, Languages: []string{"cobol"}},
		"unsupported in languages":  {License: licenseResearch, Languages: []string{"php"}},
		"unknown skip":              {License: licenseResearch, SkipLanguages: []string{"cobol"}},
		"twice":                     {License: licenseResearch, Languages: []string{"java", "java"}},
		"both lists":                {License: licenseResearch, Languages: []string{"java"}, SkipLanguages: []string{"java"}},
		"manual":                    {License: licenseResearch, BuildModes: map[string]string{"java": "manual"}},
		"none for go":               {License: licenseResearch, BuildModes: map[string]string{"go": "none"}},
		"mode for unknown":          {License: licenseResearch, BuildModes: map[string]string{"cobol": "none"}},
		"builder without autobuild": {License: licenseResearch, HostPrograms: []string{"dotnet"}},
		"builder with only none":    {License: licenseResearch, BuildModes: map[string]string{"java": "none"}, HostPrograms: []string{"go"}},
		"path as program":           {License: licenseResearch, HostPrograms: []string{"C:/bin/node"}},
		"dots":                      {License: licenseResearch, HostPrograms: []string{"no..de"}},
		"program twice":             {License: licenseResearch, HostPrograms: []string{"node", "node"}},
		"suite":                     {License: licenseResearch, Suite: "all"},
		"threads":                   {License: licenseResearch, Threads: 1000},
		"ram":                       {License: licenseResearch, RAM: 10},
		"timeout short":             {License: licenseResearch, LanguageTimeout: 1},
		"files":                     {License: licenseResearch, MaxSourceFiles: -1},
		"bytes":                     {License: licenseResearch, MaxSourceBytes: -5},
		"db":                        {License: licenseResearch, MaxDatabaseByte: 10},
		"results":                   {License: licenseResearch, MaxResults: -1},
	} {
		if err := bad.normalize(false); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// In CI only the two licences that allow automated analysis are accepted.
	for _, l := range licenses {
		s := settings{License: l}
		err := s.normalize(true)
		allowed := l == licenseAdvancedSecurity || l == licenseOpenSourceGitHub
		if (err == nil) != allowed {
			t.Errorf("CI with %s: %v", l, err)
		}
	}
}

func TestBuildMode(t *testing.T) {
	s := settings{BuildModes: map[string]string{"java": "autobuild"}}
	for name, want := range map[string]string{"java": "autobuild", "javascript": "none", "go": "", "swift": "", "cpp": "none"} {
		l, _ := lookup(name)
		if got := s.buildMode(l); got != want {
			t.Errorf("%s: %q", name, got)
		}
	}
}

func TestLanguageOf(t *testing.T) {
	for rel, want := range map[string]string{
		"src/a.js": "javascript", "a.TS": "javascript", "x/y.vue": "javascript", "m.mjs": "javascript",
		"a.py": "python", "A.java": "java", "b.kt": "java", "c.cs": "csharp", "d.go": "go", "e.rb": "ruby",
		"v.erb": "ruby", "f.rs": "rust", "g.c": "cpp", "g.h": "cpp", "h.hpp": "cpp", "i.swift": "swift",
		".github/workflows/ci.yml": "actions", ".github/workflows/ci.yaml": "actions", "sub/action.yml": "actions",
		"config.yml": "", "docs/a.md": "", "Makefile": "", "a.json": "", "a.html": "",
		"x.php": "php", "y.sh": "shell", "z.scala": "scala", "w.ps1": "powershell",
	} {
		if got := languageOf(rel); got != want {
			t.Errorf("%s: %q, want %q", rel, got, want)
		}
	}
	// No ending is claimed by two languages (except YAML, which only workflows claim).
	seen := map[string]string{}
	for _, list := range [][]language{languages, unsupported} {
		for _, l := range list {
			if l.Workflows {
				continue
			}
			for _, e := range l.Extensions {
				if prev, dup := seen[e]; dup {
					t.Errorf("%s claimed by %s and %s", e, prev, l.Name)
				}
				seen[e] = l.Name
			}
		}
	}
}

func TestIsCodeQLConfig(t *testing.T) {
	for rel, want := range map[string]bool{
		"qlpack.yml": true, "sub/codeql-pack.yml": true, "codeql-pack.lock.yml": true, "codeql-workspace.yml": true,
		".github/codeql/codeql-config.yml": true, ".github/codeql/extensions/p/models.yml": true, "svc/.github/codeql/x.yml": true,
		"q/Find.ql": true, "lib/X.qll": true, "s.qls": true, "QLPACK.YML": true,
		"src/a.js": false, ".github/workflows/ci.yml": false, "codeql.md": false, "my-qlpack.yml": false,
	} {
		if got := isCodeQLConfig(rel); got != want {
			t.Errorf("%s: %v", rel, got)
		}
	}
}

func TestSafeRel(t *testing.T) {
	for rel, want := range map[string]bool{
		"a.js": true, "a/b/c.js": true, ".github/x": true,
		"": false, "/a": false, "a//b": false, "a/./b": false, "../a": false, "a/..": false, `a\b`: false, "C:a": false, "a\x00": false, "a/": false,
	} {
		if got := safeRel(rel); got != want {
			t.Errorf("%q: %v", rel, got)
		}
	}
}

// envFor builds an environment by hand for the copy tests.
func envFor(t *testing.T, root, exclude string) *engine.Env {
	t.Helper()
	cfgText := "version: 1\n"
	if exclude != "" {
		cfgText += "exclude: [" + exclude + "]\n"
	}
	parsed, err := config.Parse([]byte(cfgText))
	if err != nil {
		t.Fatal(err)
	}
	env := &engine.Env{Root: root, Config: parsed, Tools: ptest.Tools(t), Redactor: redact.New(), WorkDir: t.TempDir()}
	t.Cleanup(env.Close)
	return env
}

func TestCopyTree(t *testing.T) {
	root := t.TempDir()
	files := map[string]string{
		"src/a.js":                              "a()\n",
		"src/b.py":                              "b()\n",
		"lib/App.java":                          "class App {}\n",
		"pom.xml":                               "<project/>\n",
		"qlpack.yml":                            "name: codeql/javascript-queries\n",
		".github/codeql/extensions/x/model.yml": "extensions: []\n",
		"queries/Find.ql":                       "select 1\n",
		"docs/skip.js":                          "skip()\n",
		"x.php":                                 "<?php\n",
	}
	for rel, body := range files {
		ptest.WriteFile(t, root, rel, body)
	}
	env := envFor(t, root, `"docs/**"`)
	s := settings{License: licenseResearch}
	if err := s.normalize(false); err != nil {
		t.Fatal(err)
	}
	dest := filepath.Join(t.TempDir(), "src")
	m, err := copyTree(env, dest, &s)
	if err != nil {
		t.Fatal(err)
	}
	for _, rel := range []string{"src/a.js", "src/b.py", "lib/App.java", "pom.xml", "x.php"} {
		if _, err := os.Stat(filepath.Join(dest, rel)); err != nil {
			t.Errorf("%s not copied", rel)
		}
	}
	for _, rel := range []string{"qlpack.yml", ".github/codeql/extensions/x/model.yml", "queries/Find.ql", "docs/skip.js"} {
		if _, err := os.Stat(filepath.Join(dest, rel)); err == nil {
			t.Errorf("%s copied", rel)
		}
	}
	if !slices.Equal(m.inv.names(), []string{"java", "javascript", "php", "python"}) || len(m.held) != 3 || m.files != 5 {
		t.Errorf("inventory %v held %v files %d", m.inv.names(), m.held, m.files)
	}
	// With treeConfig the tree's CodeQL files are copied as well.
	s.TreeConfig = true
	dest2 := filepath.Join(t.TempDir(), "src")
	if m, err = copyTree(env, dest2, &s); err != nil || len(m.held) != 0 {
		t.Fatalf("%v %v", err, m.held)
	}
	if _, err := os.Stat(filepath.Join(dest2, "qlpack.yml")); err != nil {
		t.Error("qlpack.yml not copied with treeConfig")
	}
}

func TestCopyTreeBounds(t *testing.T) {
	root := t.TempDir()
	ptest.WriteFile(t, root, "a.js", "12345")
	ptest.WriteFile(t, root, "b.js", "12345")
	env := envFor(t, root, "")
	for _, tc := range []struct {
		files int
		bytes int64
		ok    bool
	}{{2, 10, true}, {1, 10, false}, {2, 9, false}, {3, 100, true}} {
		s := settings{License: licenseResearch, MaxSourceFiles: tc.files, MaxSourceBytes: tc.bytes}
		if err := s.normalize(false); err != nil {
			t.Fatal(err)
		}
		_, err := copyTree(env, filepath.Join(t.TempDir(), "src"), &s)
		if (err == nil) != tc.ok {
			t.Errorf("%+v: %v", tc, err)
		}
	}
}

func TestPlantCanaries(t *testing.T) {
	dir := t.TempDir()
	a, _ := canaryFolder()
	b, _ := canaryFolder()
	if a == b || !strings.HasPrefix(a, "secgate-canary-") || len(a) != len("secgate-canary-")+16 {
		t.Fatalf("%q %q", a, b)
	}
	if err := plant(dir, a, []string{"javascript", "go", "java"}); err != nil {
		t.Fatal(err)
	}
	entries, _ := os.ReadDir(filepath.Join(dir, a))
	if len(entries) != 2 {
		t.Errorf("%v", entries)
	}
	if err := plant(dir, a, nil); err == nil {
		t.Error("an existing canary folder was reused")
	}
	// C/C++ must not get a canary: a planted main hides the weakness of the tree's own main (canary.go).
	if _, ok := canaries["cpp"]; ok {
		t.Error("a C/C++ canary is planted")
	}
	for name, c := range canaries {
		if l, ok := lookup(name); !ok || languageOf(c.file) != l.Name || !strings.HasPrefix(c.rule, map[string]string{"javascript": "js/", "java": "java/", "ruby": "rb/", "cpp": "cpp/"}[name]) {
			t.Errorf("canary %s: %+v", name, c)
		}
	}
}

func TestNotExtractedGaps(t *testing.T) {
	js, _ := lookup("javascript")
	gaps := notExtractedGaps(js, []string{"a.js", "b.js", "c.js"}, map[string]bool{"a.js": true, "x.js": true})
	if len(gaps) != 2 || gaps[0].Location.Path != "b.js" || gaps[1].Location.Path != "c.js" || gaps[0].ID != gapNotExtracted {
		t.Fatalf("%+v", gaps)
	}
	var many []string
	for i := range maxListed + 5 {
		many = append(many, "f"+strings.Repeat("0", 3)+string(rune('a'+i%26))+time.Duration(i).String()+".js")
	}
	gaps = notExtractedGaps(js, many, nil)
	if len(gaps) != maxListed+1 || gaps[maxListed].Location.Path != "" || !strings.Contains(gaps[maxListed].Title, "5개") {
		t.Fatalf("%d %+v", len(gaps), gaps[len(gaps)-1])
	}
}
