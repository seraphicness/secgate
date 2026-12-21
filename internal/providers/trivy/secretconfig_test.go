package trivy

import (
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

// trivySecretConfig is how the pinned Trivy reads a secret configuration (Config in pkg/fanal/secret): the keys
// it knows, without complaint about any other, and "skip-patterns" as a list that may be missing.
type trivySecretConfig struct {
	EnableBuiltinRules []string         `yaml:"enable-builtin-rules"`
	DisableRules       []string         `yaml:"disable-rules"`
	DisableAllowRules  []string         `yaml:"disable-allow-rules"`
	Rules              []map[string]any `yaml:"rules"`
	AllowRules         []map[string]any `yaml:"allow-rules"`
	ExcludeBlock       map[string]any   `yaml:"exclude-block"`
	SkipPatterns       *[]string        `yaml:"skip-patterns"`
}

// secretConfigAsTrivyReads decodes a secret configuration the way Trivy does.
func secretConfigAsTrivyReads(t *testing.T, text string) trivySecretConfig {
	t.Helper()
	var cfg trivySecretConfig
	if err := yaml.Unmarshal([]byte(text), &cfg); err != nil {
		t.Fatalf("the configuration is not YAML Trivy can read: %v\n%s", err, text)
	}
	return cfg
}

// thirteen are the "allow" rules built into Trivy 0.77.0 (builtin-allow-rules.go), written out here once more:
// the list in the code under test is not what the tests take their word from.
var thirteen = []string{
	"tests", "examples", "vendor", "usr-dirs", "locale-dir", "markdown", "node.js", "golang", "python",
	"rubygems", "wordpress", "anaconda-log", "dist-info",
}

// ownAllowRule is the one rule secgate adds, as Trivy reads it.
func ownAllowRule() map[string]any {
	return map[string]any{
		"id":          "secgate-aws-documentation-keys",
		"description": "The key pair AWS prints in its documentation. It is valid nowhere.",
		"regex":       "AKIA" + "IOSFODNN7" + "EXAMPLE" + "|" + "wJalrXUtnFEMI" + "/K7MDENG/" + "bPxRfiCYEXAMPLEKEY",
	}
}

// What secgate sets stays set whatever the repository's file says: all thirteen exemptions of Trivy are off,
// secgate's own rule is there, and no path is skipped that the file does not name.
func mustKeepOwnRules(t *testing.T, cfg trivySecretConfig) {
	t.Helper()
	for _, id := range thirteen {
		if !slices.Contains(cfg.DisableAllowRules, id) {
			t.Errorf("the exemption %q of Trivy is not switched off: %v", id, cfg.DisableAllowRules)
		}
	}
	if len(cfg.DisableAllowRules) != len(thirteen) {
		t.Errorf("disable-allow-rules = %v, want the thirteen of Trivy and nothing else", cfg.DisableAllowRules)
	}
	if len(cfg.AllowRules) == 0 || !reflect.DeepEqual(cfg.AllowRules[0], ownAllowRule()) {
		t.Errorf("the first allow rule is not secgate's own: %v", cfg.AllowRules)
	}
	if cfg.SkipPatterns == nil {
		t.Error("skip-patterns has no list: Trivy would skip its default patterns")
	}
}

func TestHonouredSecretRules(t *testing.T) {
	t.Run("a file that says nothing changes nothing", func(t *testing.T) {
		own := secretConfigAsTrivyReads(t, secretRules())
		mustKeepOwnRules(t, own)
		for name, text := range map[string]string{
			"empty":          "",
			"blank lines":    "\n\n",
			"a comment":      "# nothing yet\n",
			"null":           "null\n",
			"tilde":          "~\n",
			"empty mapping":  "{}\n",
			"document start": "---\n",
			"keys without values": "enable-builtin-rules:\ndisable-rules:\ndisable-allow-rules:\nrules:\nallow-rules:\n" +
				"exclude-block:\nskip-patterns:\n",
			"empty lists": "enable-builtin-rules: []\ndisable-rules: []\ndisable-allow-rules: []\nrules: []\nallow-rules: []\n",
		} {
			out, what, err := honouredSecretRules([]byte(text))
			if err != nil {
				t.Errorf("%s: %v", name, err)
				continue
			}
			got := secretConfigAsTrivyReads(t, out)
			if !reflect.DeepEqual(got, own) {
				t.Errorf("%s: the configuration is not secgate's own:\n%s", name, out)
			}
			if what != (honoured{}) || what.String() != "정한 것이 없어요" {
				t.Errorf("%s: said to set %+v (%s)", name, what, what)
			}
		}
	})

	t.Run("what the file says is taken over", func(t *testing.T) {
		out, what, err := honouredSecretRules([]byte(`
enable-builtin-rules: [aws-access-key-id, github-pat]
disable-rules: [slack-access-token]
disable-allow-rules: [markdown, generated]
rules:
  - id: internal-token
    category: internal
    title: Internal token
    severity: critical
    regex: 'int_[0-9a-f]{32}'
    keywords: [int_]
    path: '\.env$'
    secret-group-name: secret
    allow-rules:
      - id: internal-samples
        description: sample values
        regex: int_0{32}
        path: samples/
    exclude-block:
      description: generated section
      regexes: ['(?s)BEGIN GENERATED.*END GENERATED']
  - id: bare
allow-rules:
  - id: settings
    description: the settings of the service
    path: config/.*
  - id: generated
    path: gen/.*
  - id: tests
    path: e2e/.*
  - id: secgate-aws-documentation-keys
    regex: never
  - id: all
    regex: ""
exclude-block:
  description: fixtures
  regexes:
    - 'fixture-start[\s\S]*fixture-end'
skip-patterns:
  - "third_party/**"
  - '**/*.snap'
`))
		if err != nil {
			t.Fatal(err)
		}
		got := secretConfigAsTrivyReads(t, out)
		mustKeepOwnRules(t, got)
		want := trivySecretConfig{
			EnableBuiltinRules: []string{"aws-access-key-id", "github-pat"},
			DisableRules:       []string{"slack-access-token"},
			DisableAllowRules:  got.DisableAllowRules, // checked by mustKeepOwnRules
			Rules: []map[string]any{
				{
					"id": "internal-token", "category": "internal", "title": "Internal token", "severity": "critical",
					"regex": "int_[0-9a-f]{32}", "keywords": []any{"int_"}, "path": `\.env$`, "secret-group-name": "secret",
					"allow-rules": []any{map[string]any{
						"id": "internal-samples", "description": "sample values", "regex": "int_0{32}", "path": "samples/",
					}},
					"exclude-block": map[string]any{
						"description": "generated section", "regexes": []any{"(?s)BEGIN GENERATED.*END GENERATED"},
					},
				},
				{"id": "bare"},
			},
			AllowRules: []map[string]any{
				ownAllowRule(),
				{"id": "settings", "description": "the settings of the service", "path": "config/.*"},
				// "generated" is switched off by the file itself. "tests" and the rule with the name of
				// secgate's own would be switched off or mistaken by their names: they get another.
				{"id": "repository:tests", "path": "e2e/.*"},
				{"id": "repository:secgate-aws-documentation-keys", "regex": "never"},
				// An empty regular expression is one: it matches everything. It must not turn into "none".
				{"id": "all", "regex": ""},
			},
			ExcludeBlock: map[string]any{"description": "fixtures", "regexes": []any{`fixture-start[\s\S]*fixture-end`}},
			SkipPatterns: &[]string{"third_party/**", "**/*.snap"},
		}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("the merged configuration:\n%s\n got %+v\nwant %+v", out, got, want)
		}
		wantWhat := honoured{onlyRules: 2, disabledRules: 1, ownRules: 2, allowRules: 4, skipPatterns: 2, excludeBlock: true}
		if what != wantWhat {
			t.Errorf("said to set %+v, want %+v", what, wantWhat)
		}
		const said = "기본 규칙 가운데 2개만 켬, 끈 규칙 1개, 더한 규칙 2개, 통과시키는 규칙 4개, 건너뛰는 경로 패턴 2개, 검사에서 빼는 구간 지정"
		if what.String() != said {
			t.Errorf("the note says %q, want %q", what, said)
		}
	})

	t.Run("skip patterns", func(t *testing.T) {
		for _, c := range []struct {
			name, text string
			want       []string
			counted    int
		}{
			{"not there", "disable-rules: [x]\n", []string{}, 0},
			{"without a value", "skip-patterns:\n", []string{}, 0},
			{"null", "skip-patterns: null\n", []string{}, 0},
			{"tilde", "skip-patterns: ~\n", []string{}, 0},
			{"an empty list", "skip-patterns: []\n", []string{}, 0},
			{"one", "skip-patterns: ['**/x']\n", []string{"**/x"}, 1},
			{"an alias", "x: &p ['a/**', 'b/**']\nskip-patterns: *p\n", nil, 0},
		} {
			out, what, err := honouredSecretRules([]byte(c.text))
			if c.want == nil {
				// The key "x" is none Trivy knows.
				if err == nil {
					t.Errorf("%s: accepted", c.name)
				}
				continue
			}
			if err != nil {
				t.Errorf("%s: %v", c.name, err)
				continue
			}
			got := secretConfigAsTrivyReads(t, out)
			if got.SkipPatterns == nil || !slices.Equal(*got.SkipPatterns, c.want) {
				t.Errorf("%s: skip-patterns = %v, want %v\n%s", c.name, got.SkipPatterns, c.want, out)
			}
			if what.skipPatterns != c.counted {
				t.Errorf("%s: counted %d patterns, want %d", c.name, what.skipPatterns, c.counted)
			}
			// In the text itself the key has a list: a key without a value is what brings Trivy's defaults back.
			if !strings.Contains(out, "\nskip-patterns: []\n") && !strings.Contains(out, "\nskip-patterns:\n    - ") {
				t.Errorf("%s: skip-patterns is not written as a list:\n%s", c.name, out)
			}
		}
	})

	t.Run("anchors are resolved", func(t *testing.T) {
		out, _, err := honouredSecretRules([]byte("allow-rules:\n  - &r\n    id: one\n    path: a/.*\n  - *r\n  - <<: *r\n    id: two\n"))
		if err != nil {
			t.Fatal(err)
		}
		got := secretConfigAsTrivyReads(t, out)
		want := []map[string]any{ownAllowRule(), {"id": "one", "path": "a/.*"}, {"id": "one", "path": "a/.*"}, {"id": "two", "path": "a/.*"}}
		if !reflect.DeepEqual(got.AllowRules, want) {
			t.Errorf("allow-rules = %v, want %v\n%s", got.AllowRules, want, out)
		}
	})

	t.Run("no regular expression is not an empty one", func(t *testing.T) {
		out, _, err := honouredSecretRules([]byte("allow-rules:\n  - id: a\n    regex:\n    path: ~\n  - id: b\n    regex: ''\n    path: \"\"\n" +
			"rules:\n  - id: r\n    regex:\n  - id: s\n    regex: ''\n    path: ''\n"))
		if err != nil {
			t.Fatal(err)
		}
		got := secretConfigAsTrivyReads(t, out)
		wantAllow := []map[string]any{ownAllowRule(), {"id": "a"}, {"id": "b", "regex": "", "path": ""}}
		if !reflect.DeepEqual(got.AllowRules, wantAllow) {
			t.Errorf("allow-rules = %v, want %v\n%s", got.AllowRules, wantAllow, out)
		}
		wantRules := []map[string]any{{"id": "r"}, {"id": "s", "regex": "", "path": ""}}
		if !reflect.DeepEqual(got.Rules, wantRules) {
			t.Errorf("rules = %v, want %v\n%s", got.Rules, wantRules, out)
		}
	})

	t.Run("text that needs quoting survives", func(t *testing.T) {
		odd := []string{"a: b", "- x", "#no comment", "'single'", `"double"`, `back\slash`, "tab\there", "line\nbreak", " lead", "trail ", "yes", "null", "~", "0x10", "1e3", "*alias", "&anchor", "{a}", "[a]", "한글", "%percent", "@at", "`tick`", "!tag", "|", ">", "?", ""}
		var b strings.Builder
		b.WriteString("disable-rules:\n")
		for _, s := range odd {
			fmt.Fprintf(&b, "  - %q\n", s)
		}
		b.WriteString("skip-patterns:\n")
		for _, s := range odd {
			fmt.Fprintf(&b, "  - %q\n", s)
		}
		out, _, err := honouredSecretRules([]byte(b.String()))
		if err != nil {
			t.Fatal(err)
		}
		got := secretConfigAsTrivyReads(t, out)
		if !slices.Equal(got.DisableRules, odd) {
			t.Errorf("disable-rules = %q, want %q", got.DisableRules, odd)
		}
		if got.SkipPatterns == nil || !slices.Equal(*got.SkipPatterns, odd) {
			t.Errorf("skip-patterns = %q, want %q", got.SkipPatterns, odd)
		}
		mustKeepOwnRules(t, got)
	})

	t.Run("a file that cannot be taken at its word is refused", func(t *testing.T) {
		for name, c := range map[string]struct{ text, says string }{
			"a key Trivy does not know":      {"disable-rule: [github-pat]\n", "disable-rule"},
			"a key of a rule Trivy does not": {"rules:\n  - id: x\n    regexp: abc\n", "regexp"},
			"a key of an allow rule":         {"allow-rules:\n  - id: x\n    paths: a\n", "paths"},
			"a key of an exclude block":      {"exclude-block:\n  regex: [a]\n", "regex"},
			"a key twice":                    {"disable-rules: [a]\ndisable-rules: [b]\n", "disable-rules"},
			"a second document":              {"disable-rules: [a]\n---\ndisable-rules: [b]\n", "문서가 하나보다 많아요"},
			"a second, empty document":       {"disable-rules: [a]\n---\n", "문서가 하나보다 많아요"},
			"a list":                         {"- disable-rules\n", ""},
			"a text":                         {"disable-rules\n", ""},
			"a text where a list belongs":    {"disable-rules: github-pat\n", ""},
			"a mapping where a list belongs": {"skip-patterns: {a: b}\n", ""},
			"no YAML":                        {"disable-rules: [\n", ""},
			"a broken regex":                 {"allow-rules:\n  - id: x\n    regex: '('\n", "allow-rules 1번째 항목"},
			"a broken path":                  {"allow-rules:\n  - id: w\n  - id: x\n    path: '[z-a]'\n", "allow-rules 2번째 항목"},
			"a broken regex of a rule":       {"rules:\n  - id: x\n    regex: '(?<n'\n", "rules 1번째 항목"},
			"a broken path of a rule":        {"rules:\n  - id: x\n    path: '*'\n", "rules 1번째 항목"},
			"a broken regex in a rule's allow rule": {
				"rules:\n  - id: x\n    allow-rules:\n      - id: y\n        regex: ')'\n", "rules 1번째 항목의 allow-rules 1번째 항목",
			},
			"a broken regex in a rule's exclude block": {
				"rules:\n  - id: x\n    exclude-block:\n      regexes: ['(']\n", "rules 1번째 항목의 exclude-block",
			},
			"a broken regex in the exclude block":  {"exclude-block:\n  regexes: ['a', '(']\n", "exclude-block"},
			"an empty entry in the exclude block":  {"exclude-block:\n  regexes: ['a', ~]\n", "exclude-block 에 빈 항목"},
			"an empty entry in a rule's exclusion": {"rules:\n  - id: x\n    exclude-block:\n      regexes: [~]\n", "빈 항목"},
		} {
			out, _, err := honouredSecretRules([]byte(c.text))
			if err == nil {
				t.Errorf("%s: accepted:\n%s", name, out)
				continue
			}
			if !strings.Contains(err.Error(), c.says) {
				t.Errorf("%s: the error %q does not say %q", name, err, c.says)
			}
		}
	})

	// What Trivy would switch off by name must not be switched off by a name the file gives its own rules.
	t.Run("no rule of the file takes the name of a built-in one", func(t *testing.T) {
		var b strings.Builder
		b.WriteString("allow-rules:\n")
		for _, id := range thirteen {
			fmt.Fprintf(&b, "  - id: %s\n    path: kept/%s\n", id, id)
		}
		out, what, err := honouredSecretRules([]byte(b.String()))
		if err != nil {
			t.Fatal(err)
		}
		got := secretConfigAsTrivyReads(t, out)
		mustKeepOwnRules(t, got)
		if what.allowRules != len(thirteen) || len(got.AllowRules) != len(thirteen)+1 {
			t.Fatalf("%d rules of the file counted, %d written", what.allowRules, len(got.AllowRules)-1)
		}
		for i, rule := range got.AllowRules[1:] {
			id, _ := rule["id"].(string)
			if slices.Contains(got.DisableAllowRules, id) {
				t.Errorf("the rule of the file for %s has the name %q, which is switched off", rule["path"], id)
			}
			if rule["path"] != "kept/"+thirteen[i] {
				t.Errorf("rule %d is for %v, want kept/%s", i+1, rule["path"], thirteen[i])
			}
		}
	})
}

// secgate's own list of Trivy's exemptions is the list of the pinned version.
func TestBuiltinExemptions(t *testing.T) {
	got, want := slices.Clone(builtinExemptions), slices.Clone(thirteen)
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Errorf("builtinExemptions = %v, want %v", got, want)
	}
}
