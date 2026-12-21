package semgrep

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/seraphicness/secgate/internal/providers/ptest"
	"github.com/seraphicness/secgate/internal/toolchain"
)

const oneRule = "rules:\n  - id: my.rule\n    languages: [python]\n    severity: ERROR\n    message: m\n    pattern: eval(...)\n"

func TestRuleIDs(t *testing.T) {
	good := map[string][]string{
		oneRule: {"my.rule"},
		"rules:\n  - id: a\n    pattern: x\n  - id: b-2_c.d\n    pattern: y\n": {"a", "b-2_c.d"},
		"rules:\n  - {id: 'quoted', pattern: x}\n":                             {"quoted"},
	}
	for text, want := range good {
		got, err := ruleIDs([]byte(text))
		if err != nil || strings.Join(got, ",") != strings.Join(want, ",") {
			t.Errorf("%q: %v %v, want %v", text, got, err, want)
		}
	}
	bad := map[string]string{
		"":                                         "empty",
		"rules: []\n":                              "empty list",
		"rules:\n  - pattern: x\n":                 "no id",
		"rules:\n  - id: ''\n":                     "empty id",
		"rules:\n  - id: 12\n":                     "id not text",
		"rules:\n  - id: [a]\n":                    "id a list",
		"rules:\n  - id: 'a b'\n":                  "space in id",
		"rules:\n  - id: \"a\\u202eb\"\n":          "direction control in id",
		"rules:\n  - id: a\n    id: b\n":           "duplicate id key",
		"rules:\n  - id: a\n    x: {k: 1, k: 2}\n": "duplicate nested key",
		"rules:\n  - &r {id: a}\n  - *r\n":         "alias",
		"base: &b {pattern: x}\nrules:\n  - id: a\n    <<: *b\n": "merge key",
		"rules:\n  - id: a\nother: 1\n":                          "second top-level key",
		"rules:\n  - id: a\n---\nrules:\n  - id: b\n":            "two documents",
		"rules: {id: a}\n":                                       "not a list",
		"rules:\n  - just text\n":                                "item not a mapping",
		"rules:\n  - id: a\n    p: [\n":                          "broken YAML",
		"rules:\n  - id: \xff\n":                                 "invalid UTF-8",
		"rules:\n  - id: " + strings.Repeat("a", 201) + "\n":     "id too long",
		"rules:\n  - id: a\n    d: " + strings.Repeat("[", maxRuleDepth+2) + strings.Repeat("]", maxRuleDepth+2) + "\n": "too deep",
	}
	for text, name := range bad {
		if _, err := ruleIDs([]byte(text)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := ruleIDs([]byte("rules:\n  - id: a\n    d: " + strings.Repeat("[", maxRuleDepth-4) + strings.Repeat("]", maxRuleDepth-4) + "\n")); err != nil {
		t.Errorf("nesting below the bound refused: %v", err)
	}
	if _, err := ruleIDs(append([]byte(oneRule), make([]byte, maxRuleFileBytes)...)); err == nil {
		t.Errorf("file above the size bound accepted")
	}
	if _, err := ruleIDs([]byte("rules:\n  - id: " + strings.Repeat("a", 200) + "\n")); err != nil {
		t.Errorf("id at the length bound refused: %v", err)
	}
}

func TestLoadRules(t *testing.T) {
	builtin, err := loadRules("", settings{})
	if err != nil {
		t.Fatal(err)
	}
	if builtin.count() != 7 {
		t.Errorf("shipped rules: %d, want 7", builtin.count())
	}
	for id := range builtin.ids {
		if !strings.HasPrefix(id, reservedPrefix) {
			t.Errorf("shipped rule %s lacks the prefix", id)
		}
	}
	off := false
	policy := t.TempDir()
	ptest.WriteFile(t, policy, "one.yaml", oneRule)
	ptest.WriteFile(t, policy, "dir/a.yml", strings.Replace(oneRule, "my.rule", "dir.a", 1))
	ptest.WriteFile(t, policy, "dir/sub/b.YAML", strings.Replace(oneRule, "my.rule", "dir.b", 1))
	ptest.WriteFile(t, policy, "dir/notes.txt", "not a rule")
	ptest.WriteFile(t, policy, "empty/readme.md", "x")
	ptest.WriteFile(t, policy, "dup/a.yaml", oneRule)
	ptest.WriteFile(t, policy, "reserved.yaml", strings.Replace(oneRule, "my.rule", "secgate.mine", 1))
	ptest.WriteFile(t, policy, "canary.yaml", strings.Replace(oneRule, "my.rule", canaryRuleID, 1))

	rs, err := loadRules(policy, settings{Builtin: &off, Rules: []string{"one.yaml", "dir"}})
	if err != nil {
		t.Fatal(err)
	}
	if rs.count() != 3 || !rs.ids["my.rule"] || !rs.ids["dir.a"] || !rs.ids["dir.b"] {
		t.Errorf("configured rules: %v", rs.ids)
	}
	rs, err = loadRules(policy, settings{Rules: []string{"one.yaml"}})
	if err != nil || rs.count() != 8 {
		t.Errorf("shipped and configured: %v %v", rs, err)
	}
	for name, cfg := range map[string]settings{
		"duplicate across files": {Rules: []string{"one.yaml", "dup"}},
		"reserved prefix":        {Rules: []string{"reserved.yaml"}},
		"canary id":              {Rules: []string{"canary.yaml"}},
		"folder without rules":   {Rules: []string{"empty"}},
		"missing":                {Rules: []string{"nope.yaml"}},
		"escape":                 {Rules: []string{"../x.yaml"}},
		"escape inside":          {Rules: []string{"dir/../../x.yaml"}},
		"absolute":               {Rules: []string{"/x.yaml"}},
		"empty path":             {Rules: []string{""}},
		"nothing":                {Builtin: &off},
	} {
		if _, err := loadRules(policy, cfg); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := loadRules("", settings{Rules: []string{"one.yaml"}}); err == nil {
		t.Errorf("configured rules without a policy folder accepted")
	}
	// A link in the policy folder is not followed.
	if err := os.Symlink(filepath.Join(policy, "one.yaml"), filepath.Join(policy, "dir", "link.yaml")); err == nil {
		if _, err := loadRules(policy, settings{Builtin: &off, Rules: []string{"dir"}}); err == nil {
			t.Errorf("a link in a rule folder was followed")
		}
		if _, err := loadRules(policy, settings{Builtin: &off, Rules: []string{"dir/link.yaml"}}); err == nil {
			t.Errorf("a link named as a rule file was followed")
		}
	} else {
		t.Logf("links not tested here: %v", err)
	}
}

// TestConfiguredRulesReachSemgrep: the rule folder Semgrep reads holds exactly the validated files and the
// canary rule; a configured rule's findings are reported under its own id.
func TestConfiguredRulesReachSemgrep(t *testing.T) {
	withToken(t)
	root := t.TempDir()
	ptest.WriteFile(t, root, "a.py", "eval(x)\n")
	ptest.WriteFile(t, root, "policy/mine.yaml", oneRule)
	var ruleFiles map[string]string
	report := minimal(strings.Replace(evalMatch("a.py", 1, 0, 7), evalRule, "my.rule", 1), "", `"`+copied("a.py")+`"`, "")
	standIn(t, func(c toolchain.Container) (*toolchain.Output, error) {
		ruleFiles = readTree(t, c.Mounts[1].Source)
		return &toolchain.Output{Stdout: []byte(report)}, nil
	})
	res := ptest.Run(t, New(), root, "version: 1\nproviders:\n  semgrep:\n    builtin: false\n    rules: [policy/mine.yaml]\n")
	ptest.MustBeOK(t, res)
	ptest.MustFind(t, res, "my.rule", "a.py:1")
	if len(ruleFiles) != 2 || ruleFiles["r0000.yaml"] != oneRule || !strings.Contains(ruleFiles["canary.yaml"], canaryRuleID) {
		t.Errorf("rule folder: %v", ruleFiles)
	}
	// Without a policy folder the configured rules are not looked for in the tree: the run fails.
	ptest.MustFail(t, ptest.RunWithPolicy(t, New(), root, "", "version: 1\nproviders:\n  semgrep:\n    builtin: false\n    rules: [policy/mine.yaml]\n"),
		"정책 폴더가 정해지지 않았어요")
}

func FuzzRuleIDs(f *testing.F) {
	f.Add([]byte(oneRule))
	for _, name := range []string{"python.yaml", "javascript.yaml", "go.yaml"} {
		if data, err := builtinRules.ReadFile("rules/" + name); err == nil {
			f.Add(data)
		}
	}
	f.Add([]byte("rules:\n  - &r {id: a}\n  - *r\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		ids, err := ruleIDs(data)
		if err != nil {
			return
		}
		if len(ids) == 0 {
			t.Fatalf("accepted a file without rules")
		}
		for _, id := range ids {
			if !ruleIDPattern.MatchString(id) {
				t.Fatalf("accepted id %q", id)
			}
		}
	})
}
