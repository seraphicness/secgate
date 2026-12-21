package semgrep

import (
	"encoding/json"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/seraphicness/secgate/internal/providers/ptest"
	"github.com/seraphicness/secgate/internal/toolchain"
	"go.yaml.in/yaml/v3"
)

// TestKnownGaps pins down what the package documentation lists under "What this provider does not examine".
// Each part has a control that fails if the limit went away or the handling changed.
func TestKnownGaps(t *testing.T) {
	t.Run("one file at a time, open-source engine only", func(t *testing.T) {
		args := arguments(false, defaultRuleTimeout)
		if !slices.Contains(args, "--oss-only") || slices.Contains(args, "--pro") || slices.Contains(args, "--pro-intrafile") {
			t.Errorf("arguments %v", args)
		}
		res := runScenario(t, "examples")
		if !hasNote(res, "여러 파일에 걸친 데이터 흐름은 보지 않았어요") {
			t.Errorf("notes %q do not state the limit", res.Notes)
		}
	})

	t.Run("no registry rules: the container has no network", func(t *testing.T) {
		c := container("/a", "/b", false, 30)
		if c.Network != "" || len(c.AddHosts) != 0 {
			t.Errorf("network %q hosts %v", c.Network, c.AddHosts)
		}
		for _, a := range c.Args {
			if strings.HasPrefix(a, "p/") || strings.HasPrefix(a, "r/") || a == "auto" {
				t.Errorf("registry configuration %q in the arguments", a)
			}
		}
	})

	t.Run("the shipped rules cover few weaknesses in three languages", func(t *testing.T) {
		rs, err := loadRules("", settings{})
		if err != nil {
			t.Fatal(err)
		}
		languages := map[string]bool{}
		for _, f := range rs.files {
			var doc struct {
				Rules []struct {
					Languages []string `json:"languages"`
				} `json:"rules"`
			}
			if err := yamlToJSON(f.data, &doc); err != nil {
				t.Fatal(err)
			}
			for _, r := range doc.Rules {
				for _, l := range r.Languages {
					languages[l] = true
				}
			}
		}
		want := []string{"go", "javascript", "python", "typescript"}
		if got := keys(languages); !slices.Equal(got, want) || rs.count() != 7 {
			t.Errorf("shipped rules: %d in %v; the documentation says 7 in %v", rs.count(), got, want)
		}
	})

	t.Run("files that are not source code are only counted", func(t *testing.T) {
		res := runScenario(t, "hostile")
		mustNotFind(t, res, gapUncovered, ".md")
		if !hasNote(res, "소스 코드로 치지 않는 파일") {
			t.Errorf("notes %q do not count README.md", res.Notes)
		}
		// Control: a source extension no rule covers is a gap.
		ptest.MustFind(t, res, gapUncovered, "extension .rb")
	})

	t.Run("allowUncovered turns the gap into a note", func(t *testing.T) {
		withToken(t)
		replay(t, "hostile")
		root := t.TempDir()
		hostileTree(t, root)
		res := ptest.Run(t, New(), root, "version: 1\nproviders:\n  semgrep:\n    allowUncovered: ['.RB']\n")
		ptest.MustBeOK(t, res)
		mustNotFind(t, res, gapUncovered, ".rb")
		if !hasNote(res, "allowUncovered") {
			t.Errorf("notes %q", res.Notes)
		}
	})

	t.Run("a file counts as covered when any rule examined it", func(t *testing.T) {
		st := &stage{files: map[string]int64{"a.py": 1, "b.py": 1}}
		r := &reading{st: st, scanned: map[string]bool{"a.py": true}, skipped: map[string]bool{}}
		gaps, _, _ := r.uncovered(nil)
		if len(gaps) != 1 || !strings.Contains(gaps[0].Description, "b.py") || strings.Contains(gaps[0].Description, "a.py") {
			t.Errorf("gaps %+v", gaps)
		}
	})

	t.Run("syntax errors the parser recovers from are not reported", func(t *testing.T) {
		data, err := os.ReadFile(storedRun("hostile"))
		if err != nil {
			t.Fatal(err)
		}
		out, err := parseOutput(data)
		if err != nil {
			t.Fatal(err)
		}
		// src/broken.py starts with "def f(:" — the real Semgrep says nothing about it.
		if len(out.Errors) != 0 {
			t.Errorf("the stored run now has errors: the parser no longer recovers silently")
		}
		res := runScenario(t, "hostile")
		mustNotFind(t, res, gapPartial, "src/broken.py")
		// Control: an error Semgrep does report becomes a gap (TestGaps holds the full case).
		withToken(t)
		answerWith(t, minimal("", `[{"code":3,"level":"warn","type":"Syntax error","message":"s","path":"`+copied("a.py")+`"}]`, `"`+copied("a.py")+`"`, ""))
		root := t.TempDir()
		ptest.WriteFile(t, root, "a.py", "x = [\n")
		ptest.MustFind(t, ptest.Run(t, New(), root, ""), gapPartial, "a.py")
	})

	t.Run("links and special files are reported, their targets not examined", func(t *testing.T) {
		g := linkGap("src/link.py")
		if g.ID != gapLink || g.Severity != "high" {
			t.Errorf("link gap %+v", g)
		}
	})

	t.Run("a wide or BOM file is examined as a UTF-8 copy", func(t *testing.T) {
		// Control for the stage: without the conversion the real Semgrep finds nothing in such files
		// (experiment out2.json); with it, the stored run finds them.
		res := runScenario(t, "hostile")
		ptest.MustFind(t, res, evalRule, "src/wide.py:2")
		ptest.MustFind(t, res, evalRule, "src/bom.py:1")
	})

	t.Run("a file Semgrep neither scanned nor skipped is reported", func(t *testing.T) {
		withToken(t)
		standIn(t, func(toolchain.Container) (*toolchain.Output, error) {
			return &toolchain.Output{Stdout: []byte(minimal("", "", "", ""))}, nil
		})
		root := t.TempDir()
		ptest.WriteFile(t, root, "README.md", "x")
		ptest.WriteFile(t, root, "a.py", "x = 1\n")
		res := ptest.Run(t, New(), root, "")
		// a.py is neither scanned nor skipped in this report: reported, not passed.
		ptest.MustFind(t, res, gapUncovered, "extension .py")
	})
}

// yamlToJSON decodes YAML text into out through a generic value, for test inspection only.
func yamlToJSON(data []byte, out any) error {
	var v any
	if err := yamlUnmarshal(data, &v); err != nil {
		return err
	}
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return json.Unmarshal(b, out)
}

func yamlUnmarshal(data []byte, out any) error { return yaml.Unmarshal(data, out) }
