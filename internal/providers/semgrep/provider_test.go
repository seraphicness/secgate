package semgrep

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/seraphicness/secgate/internal/checks"
	"github.com/seraphicness/secgate/internal/core"
	"github.com/seraphicness/secgate/internal/engine"
	"github.com/seraphicness/secgate/internal/providers/ptest"
	"github.com/seraphicness/secgate/internal/toolchain"
)

const evalRule = "secgate.python.eval-exec"

func hasNote(res *core.Result, part string) bool {
	for _, n := range res.Notes {
		if strings.Contains(n, part) {
			return true
		}
	}
	return false
}

func mustNotFind(t *testing.T, res *core.Result, id, where string) {
	t.Helper()
	if found := ptest.Find(res, id, where); len(found) > 0 {
		t.Fatalf("%s reported at %q, want nothing:\n  %s", id, where, strings.Join(ptest.Listing(res), "\n  "))
	}
}

// TestHostileTree replays the real Semgrep on a tree that tries every way known to hide code from it.
func TestHostileTree(t *testing.T) {
	res := runScenario(t, "hostile")
	ptest.MustBeOK(t, res)
	// Default ignore list off (tests/, vendor/, dot-folders); in-tree .semgrepignore files and .gitignore
	// without effect; nosemgrep comments not obeyed; BOM, UTF-16 and Latin-1 files examined; minified code
	// examined; code after a syntax error examined.
	for _, where := range []string{
		"src/app.py:1", "src/nos.py:1", "src/nos_rule.py:1", "src/ignored.py:1", "tests/test_a.py:1",
		"vendor/v.py:1", ".hidden/h.py:1", "src/bom.py:1", "src/wide.py:2", "src/latin1.py:2", "src/broken.py:3",
	} {
		f := ptest.MustFind(t, res, evalRule, where)
		if f.Severity != core.SeverityHigh || f.Kind != core.KindSAST || f.Check != checks.SASTCode.ID {
			t.Errorf("%s: %s %s %s", where, f.Severity, f.Kind, f.Check)
		}
		if !slices.Equal(f.CWE, []string{"CWE-95"}) || f.Confidence != "medium" || f.Anchor == "" {
			t.Errorf("%s: cwe %v confidence %q anchor %q", where, f.CWE, f.Confidence, f.Anchor)
		}
	}
	ptest.MustFind(t, res, "secgate.js.eval", "src/app.min.js:1")
	ptest.MustFind(t, res, gapUncovered, "extension .rb")
	mustNotFind(t, res, gapUncovered, "extension .md")
	if len(res.Findings) != 13 {
		t.Errorf("got %d findings, want 13:\n  %s", len(res.Findings), strings.Join(ptest.Listing(res), "\n  "))
	}
	if !hasNote(res, ".semgrepignore 파일 2개는 쓰지 않았어요") {
		t.Errorf("notes %q do not say that the tree's ignore files were not used", res.Notes)
	}
	if !hasNote(res, "UTF-8 사본으로 검사했어요") {
		t.Errorf("notes %q do not mention the transcoded files", res.Notes)
	}
	for _, f := range res.Findings {
		if f.ID == evalRule && strings.Contains(f.Title, "eval(") {
			t.Errorf("title repeats code of the tree: %q", f.Title)
		}
	}
}

// TestHostileTreeHonor: with policy.suppressions: honor the tree's nosemgrep comments and .semgrepignore files
// take effect — and nothing else does.
func TestHostileTreeHonor(t *testing.T) {
	res := runScenario(t, "hostile-honor")
	ptest.MustBeOK(t, res)
	for _, where := range []string{"src/nos.py", "src/nos_rule.py", "src/ignored.py", "vendor/v.py"} {
		mustNotFind(t, res, evalRule, where)
		mustNotFind(t, res, gapSkipped, where)
	}
	for _, where := range []string{"src/app.py:1", "tests/test_a.py:1", ".hidden/h.py:1", "src/wide.py:2"} {
		ptest.MustFind(t, res, evalRule, where)
	}
	if !hasNote(res, "policy.suppressions: honor") {
		t.Errorf("notes %q do not say that suppressions were honoured", res.Notes)
	}
}

// TestContainerIsLockedDown: Semgrep runs with the toolchain's locked-down defaults and the flags that keep
// the tree from steering it.
func TestContainerIsLockedDown(t *testing.T) {
	for _, honor := range []bool{false, true} {
		name := "hostile"
		if honor {
			name = "hostile-honor"
		}
		t.Run(name, func(t *testing.T) {
			s := scenarioByName(t, name)
			withToken(t)
			var staged map[string]string
			data, err := os.ReadFile(storedRun(name))
			if err != nil {
				t.Fatal(err)
			}
			calls := standIn(t, func(c toolchain.Container) (*toolchain.Output, error) {
				staged = readTree(t, c.Mounts[0].Source)
				return &toolchain.Output{Stdout: data}, nil
			})
			root := t.TempDir()
			s.build(t, root)
			ptest.MustBeOK(t, ptest.Run(t, New(), root, s.cfg))
			if len(*calls) != 1 {
				t.Fatalf("%d runs of Semgrep, want 1", len(*calls))
			}
			c := (*calls)[0]
			if c.Image != imageName || c.Network != "" || c.WritableRoot || c.KeepImageUser || len(c.AddHosts) != 0 || c.Tmpfs != nil {
				t.Errorf("a default was relaxed: %+v", c)
			}
			for _, m := range c.Mounts {
				if !m.ReadOnly {
					t.Errorf("mount %s is writable", m.Target)
				}
			}
			args := strings.Join(c.Args, " ")
			for _, want := range []string{"--metrics off", "--disable-version-check", "--oss-only", "--no-git-ignore", "--max-target-bytes 0", "--no-rewrite-rule-ids", "--json", "--config /rules /src"} {
				if !strings.Contains(args, want) {
					t.Errorf("arguments %q lack %q", args, want)
				}
			}
			if strings.Contains(args, "--disable-nosem") == honor {
				t.Errorf("honor=%v but arguments are %q", honor, args)
			}
			for k := range c.Env {
				if strings.Contains(strings.ToUpper(k), "TOKEN") || strings.Contains(strings.ToUpper(k), "APP_TOKEN") {
					t.Errorf("credential-like variable %s handed to Semgrep", k)
				}
			}
			// The stage: our ignore file at the top, the tree's ignore files only when honoured, wide and BOM
			// files as UTF-8 with the same lines.
			if staged[".semgrepignore"] != "# secgate: nothing is ignored here\n" {
				t.Errorf("top ignore file = %q", staged[".semgrepignore"])
			}
			tree := "t" + fixedToken + "/"
			_, hasOwn := staged[tree+"src/.semgrepignore"]
			if hasOwn != honor {
				t.Errorf("honor=%v but the tree's .semgrepignore staged=%v", honor, hasOwn)
			}
			if staged[tree+"src/wide.py"] != "# wide\neval(x)\n" || staged[tree+"src/bom.py"] != "eval(x)\n" {
				t.Errorf("wide %q bom %q", staged[tree+"src/wide.py"], staged[tree+"src/bom.py"])
			}
			if _, ok := staged["c"+fixedToken+"/plain.py"]; !ok {
				t.Errorf("canary not staged: %v", staged)
			}
		})
	}
}

func readTree(t *testing.T, dir string) map[string]string {
	t.Helper()
	out := make(map[string]string)
	err := filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		rel, _ := filepath.Rel(dir, p)
		data, err := os.ReadFile(p)
		out[filepath.ToSlash(rel)] = string(data)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// TestTooLarge: a source file above the engine's read limit is not handed over and is reported; a large file
// that is no source code is only counted.
func TestTooLarge(t *testing.T) {
	withToken(t)
	replay(t, "hostile")
	root := t.TempDir()
	hostileTree(t, root)
	big := strings.Repeat("x = 1\n", engine.MaxFileBytes/6+2)
	ptest.WriteFile(t, root, "gen/huge.py", big)
	ptest.WriteFile(t, root, "gen/huge.bin", big)
	res := ptest.Run(t, New(), root, "")
	ptest.MustBeOK(t, res)
	ptest.MustFind(t, res, gapTooLarge, "gen/huge.py")
	mustNotFind(t, res, gapTooLarge, "gen/huge.bin")
	if !hasNote(res, "소스 코드로 치지 않는 파일") {
		t.Errorf("notes %q do not count the large file that is no source", res.Notes)
	}
	// At the limit the file is handed over.
	if err := os.WriteFile(filepath.Join(root, "gen", "huge.py"), []byte(strings.Repeat("x", engine.MaxFileBytes)), 0o644); err != nil {
		t.Fatal(err)
	}
	res = ptest.Run(t, New(), root, "")
	mustNotFind(t, res, gapTooLarge, "gen/huge.py")
	// Handed over but not in the stored report: neither scanned nor skipped, so uncovered — never silent.
	ptest.MustFind(t, res, gapUncovered, "extension .py")
}

// TestLinks: a symbolic link is reported, not passed over.
func TestLinks(t *testing.T) {
	withToken(t)
	replay(t, "hostile")
	root := t.TempDir()
	hostileTree(t, root)
	outside := t.TempDir()
	ptest.WriteFile(t, outside, "secret.py", "eval(x)\n")
	symlinkOrSkip(t, filepath.Join(outside, "secret.py"), filepath.Join(root, "src", "link.py"))
	res := ptest.Run(t, New(), root, "")
	ptest.MustBeOK(t, res)
	ptest.MustFind(t, res, gapLink, "src/link.py")
}

// TestJunctions: on Windows a directory junction can be made without privileges; Go reports it as an irregular
// entry, which the engine's walk passes over. It is reported like a link.
func TestJunctions(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("junctions exist on Windows only")
	}
	withToken(t)
	replay(t, "hostile")
	root := t.TempDir()
	hostileTree(t, root)
	outside := t.TempDir()
	ptest.WriteFile(t, outside, "secret.py", "eval(x)\n")
	out, err := exec.Command("cmd", "/c", "mklink", "/J", filepath.Join(root, "linked"), outside).CombinedOutput()
	if err != nil {
		t.Skipf("mklink /J: %v %s", err, out)
	}
	res := ptest.Run(t, New(), root, "")
	ptest.MustBeOK(t, res)
	ptest.MustFind(t, res, gapLink, "linked")
	mustNotFind(t, res, evalRule, "secret.py")
}

// TestNames: a file whose name holds characters unfit for a report is not handed over and is reported under an
// escaped name.
func TestNames(t *testing.T) {
	for _, tc := range []struct {
		name string
		ok   bool
	}{
		{"src/app.py", true}, {"src/한글.py", true}, {"src/a b.py", true},
		{"src/a\nb.py", false}, {"src/a\x1b[31mb.py", false}, {"src/a\u202eyp.exe", false}, {"src/\xff.py", false},
		{`src/a\b.py`, false}, {"src/a\u200bb.py", false}, {"src/a\x7fb.py", false}, {"src/a\u2028b.py", false},
	} {
		if got := usableName(tc.name); got != tc.ok {
			t.Errorf("usableName(%q) = %v, want %v", tc.name, got, tc.ok)
		}
		if !tc.ok {
			g := nameGap(tc.name)
			if !shown(g.Location.Resource) || !shown(g.Title) || !shown(g.Anchor) {
				t.Errorf("gap for %q shows the name unescaped: %q", tc.name, g.Title)
			}
		}
	}
	if runtime.GOOS == "windows" {
		t.Log("file names with control characters cannot be created on Windows; the walk part runs elsewhere")
		return
	}
	withToken(t)
	replay(t, "hostile")
	root := t.TempDir()
	hostileTree(t, root)
	ptest.WriteFile(t, root, "src/a\x1b[31mb.py", "eval(x)\n")
	res := ptest.Run(t, New(), root, "")
	ptest.MustBeOK(t, res)
	ptest.MustFind(t, res, gapName, `src/a\x1b[31mb.py`)
}

// TestDockerMissing: without Docker the run is an error, never a pass.
func TestDockerMissing(t *testing.T) {
	standIn(t, func(toolchain.Container) (*toolchain.Output, error) {
		return nil, errors.New("docker 데몬에 연결할 수 없어요 (실행 중이 아님)")
	})
	root := t.TempDir()
	ptest.WriteFile(t, root, "a.py", "eval(x)\n")
	ptest.MustFail(t, ptest.Run(t, New(), root, ""), "docker 데몬")
}

// TestApplicable: a tree without source code has nothing for the provider, unless rules are configured.
func TestApplicable(t *testing.T) {
	standIn(t, func(toolchain.Container) (*toolchain.Output, error) { return nil, errors.New("must not run") })
	root := t.TempDir()
	ptest.WriteFile(t, root, "README.md", "# x\n")
	res := ptest.Run(t, New(), root, "")
	if res.Status != core.StatusSkipped || res.Skip != core.SkipNotApplicable {
		t.Fatalf("status %s %s, want skipped not_applicable", res.Status, res.Skip)
	}
	// With rules configured, a tree with any file is applicable: the rules may be for any language. The
	// runner's policy folder is the tree here, so the configuration may name a file in it.
	ptest.WriteFile(t, root, "rules/r.yaml", "rules:\n  - id: my.rule\n    languages: [generic]\n    severity: INFO\n    message: m\n    pattern: x\n")
	ptest.MustFail(t, ptest.Run(t, New(), root, "version: 1\nproviders:\n  semgrep:\n    builtin: false\n    rules: [rules/r.yaml]\n"), "must not run")
}

// TestSettings: settings are read strictly.
func TestSettings(t *testing.T) {
	standIn(t, func(toolchain.Container) (*toolchain.Output, error) { return nil, errors.New("must not run") })
	root := t.TempDir()
	ptest.WriteFile(t, root, "a.py", "x = 1\n")
	for cfg, want := range map[string]string{
		"providers:\n  semgrep:\n    configs: [p/default]\n":       "configs",
		"providers:\n  semgrep:\n    ruleTimeout: 601\n":           "ruleTimeout",
		"providers:\n  semgrep:\n    ruleTimeout: -1\n":            "ruleTimeout",
		"providers:\n  semgrep:\n    allowUncovered: [sh]\n":       "allowUncovered",
		"providers:\n  semgrep:\n    allowUncovered: ['.*']\n":     "allowUncovered",
		"providers:\n  semgrep:\n    builtin: false\n":             "규칙이 하나도 없어요",
		"providers:\n  semgrep:\n    rules: [../outside.yaml]\n":   "상대 경로",
		"providers:\n  semgrep:\n    rules: [/etc/rules.yaml]\n":   "상대 경로",
		"providers:\n  semgrep:\n    rules: [missing.yaml]\n":      "missing.yaml",
		"providers:\n  semgrep:\n    rules: ['C:/x/rules.yaml']\n": "상대 경로",
		// A path of another system is refused on every system: the configuration is shared between machines.
		"providers:\n  semgrep:\n    rules: ['C:\\x\\rules.yaml']\n":         "상대 경로",
		"providers:\n  semgrep:\n    rules: ['C:rules.yaml']\n":              "상대 경로",
		"providers:\n  semgrep:\n    rules: ['\\rules.yaml']\n":              "상대 경로",
		"providers:\n  semgrep:\n    rules: ['\\\\server\\share\\r.yaml']\n": "상대 경로",
		"providers:\n  semgrep:\n    rules: ['rules\\..\\..\\x.yaml']\n":     "상대 경로",
	} {
		ptest.MustFail(t, ptest.Run(t, New(), root, "version: 1\n"+cfg), want)
	}
	// The rule timeout reaches Semgrep.
	withToken(t)
	calls := replay(t, "examples")
	copyExamples(t, root, "src/")
	ptest.Run(t, New(), root, "version: 1\nproviders:\n  semgrep:\n    ruleTimeout: 7\n")
	if args := strings.Join((*calls)[0].Args, " "); !strings.Contains(args, "--timeout 7 --timeout-threshold 0") {
		t.Errorf("arguments %q", args)
	}
}

// shown reports whether text is valid UTF-8 without characters unfit for a report.
func shown(s string) bool {
	return usableName(strings.ReplaceAll(s, `\`, "/"))
}
