package semgrep

import (
	"bufio"
	"context"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/seraphicness/secgate/internal/checks"
	"github.com/seraphicness/secgate/internal/core"
	"github.com/seraphicness/secgate/internal/providers/ptest"
	"github.com/seraphicness/secgate/internal/toolchain"
)

// The tests in this file run the pinned Semgrep image through Docker. They are enabled with
// SECGATE_INTEGRATION=1; without a Docker daemon they fail, as the provider does.

var annotation = regexp.MustCompile(`(ruleid|ok): ([A-Za-z0-9._-]+)`)

type expectation struct {
	file string
	line int
	rule string
	hit  bool
}

// annotations reads the "ruleid:" / "ok:" comments of the rule examples: each names the line after it.
func annotations(t *testing.T, dir string) []expectation {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var out []expectation
	for _, e := range entries {
		f, err := os.Open(filepath.Join(dir, e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		sc := bufio.NewScanner(f)
		for n := 1; sc.Scan(); n++ {
			if m := annotation.FindStringSubmatch(sc.Text()); m != nil {
				out = append(out, expectation{file: e.Name(), line: n + 1, rule: m[2], hit: m[1] == "ruleid"})
			}
		}
		f.Close()
	}
	return out
}

func copyExamples(t *testing.T, dst, prefix string) {
	t.Helper()
	entries, err := os.ReadDir(filepath.Join("testdata", "rules"))
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		data, err := os.ReadFile(filepath.Join("testdata", "rules", e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		ptest.WriteFile(t, dst, prefix+e.Name(), string(data))
	}
}

func findingAt(res *core.Result, rule, path string, line int) bool {
	for _, f := range res.Findings {
		if f.ID == rule && f.Location.Path == path && f.Location.Line == line {
			return true
		}
	}
	return false
}

// TestBuiltinRules: every shipped rule catches its "ruleid" examples and leaves its "ok" examples alone, with
// the real Semgrep, through the provider; and nothing else is reported about the examples.
func TestBuiltinRules(t *testing.T) {
	ptest.Integration(t)
	root := t.TempDir()
	copyExamples(t, root, "src/")
	res := ptest.Run(t, New(), root, "")
	ptest.MustBeOK(t, res)
	want := annotations(t, filepath.Join("testdata", "rules"))
	hits := 0
	for _, w := range want {
		got := findingAt(res, w.rule, "src/"+w.file, w.line)
		if got != w.hit {
			t.Errorf("%s:%d rule %s: reported=%v, want %v", w.file, w.line, w.rule, got, w.hit)
		}
		if w.hit {
			hits++
		}
	}
	if len(res.Findings) != hits {
		t.Errorf("got %d findings, want exactly the %d annotated ones:\n  %s", len(res.Findings), hits, strings.Join(ptest.Listing(res), "\n  "))
	}
	// Every shipped rule has at least one example of each kind.
	rs, err := loadRules("", settings{})
	if err != nil {
		t.Fatal(err)
	}
	for id := range rs.ids {
		var pos, neg bool
		for _, w := range want {
			if w.rule == id {
				pos = pos || w.hit
				neg = neg || !w.hit
			}
		}
		if !pos || !neg {
			t.Errorf("shipped rule %s lacks a must-catch (%v) or must-not-catch (%v) example", id, pos, neg)
		}
	}
	if ptest.CheckStatus(res, checks.SASTCode.ID) != core.CheckFail {
		t.Errorf("check status = %s, want fail", ptest.CheckStatus(res, checks.SASTCode.ID))
	}
}

// TestStoredRunsAreCurrent runs the real Semgrep on every scenario and compares its report with the stored one
// the other tests replay (timings left out). SECGATE_SEMGREP_RECORD=1 stores the new report instead.
func TestStoredRunsAreCurrent(t *testing.T) {
	ptest.Integration(t)
	record := os.Getenv("SECGATE_SEMGREP_RECORD") == "1"
	for _, s := range scenarios {
		t.Run(s.name, func(t *testing.T) {
			withToken(t)
			var got []byte
			saved := runContainer
			runContainer = func(ctx context.Context, tools *toolchain.Toolchain, c toolchain.Container) (*toolchain.Output, error) {
				out, err := saved(ctx, tools, c)
				if out != nil {
					got = out.Stdout
				}
				return out, err
			}
			t.Cleanup(func() { runContainer = saved })
			root := t.TempDir()
			s.build(t, root)
			res := ptest.Run(t, New(), root, s.cfg)
			if got == nil {
				t.Fatalf("Semgrep did not run: %s %s", res.Status, res.Reason)
			}
			ptest.MustBeOK(t, res)
			if record {
				if err := os.MkdirAll(filepath.Join("testdata", "runs"), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(storedRun(s.name), got, 0o644); err != nil {
					t.Fatal(err)
				}
				return
			}
			want, err := os.ReadFile(storedRun(s.name))
			if err != nil {
				t.Fatal(err)
			}
			if essence(t, got) != essence(t, want) {
				t.Errorf("the real Semgrep now reports something else than stored for %s:\n%s", s.name, essence(t, got))
			}
		})
	}
}

// TestCanaryCatchesMisconfiguredRuns runs the real Semgrep with one of the provider's defences taken away and
// shows that the canary notices — or, for --no-git-ignore, that the stage needs no such defence.
func TestCanaryCatchesMisconfiguredRuns(t *testing.T) {
	ptest.Integration(t)
	without := func(c toolchain.Container, flag string) toolchain.Container {
		c.Args = slices.DeleteFunc(slices.Clone(c.Args), func(a string) bool { return a == flag })
		return c
	}
	cases := []struct {
		name   string
		change func(t *testing.T, c toolchain.Container) toolchain.Container
		want   string // "" means the run must still count
	}{
		{"default ignore list back in force", func(t *testing.T, c toolchain.Container) toolchain.Container {
			if err := os.Remove(filepath.Join(c.Mounts[0].Source, ignoreFileName)); err != nil {
				t.Fatal(err)
			}
			return c
		}, "tests/test_canary.py"},
		{"nosemgrep obeyed", func(_ *testing.T, c toolchain.Container) toolchain.Container {
			return without(c, "--disable-nosem")
		}, "nosem.py"},
		{"rule ids rewritten", func(_ *testing.T, c toolchain.Container) toolchain.Container {
			return without(c, "--no-rewrite-rule-ids")
		}, "실행하지 않은 규칙"},
		{"canary rule missing", func(t *testing.T, c toolchain.Container) toolchain.Container {
			if err := os.Remove(filepath.Join(c.Mounts[1].Source, "canary.yaml")); err != nil {
				t.Fatal(err)
			}
			return c
		}, "plain.py"},
		{"git ignore files consulted", func(_ *testing.T, c toolchain.Container) toolchain.Container {
			return without(c, "--no-git-ignore")
		}, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			saved := runContainer
			runContainer = func(ctx context.Context, tools *toolchain.Toolchain, c toolchain.Container) (*toolchain.Output, error) {
				return saved(ctx, tools, tc.change(t, c))
			}
			t.Cleanup(func() { runContainer = saved })
			root := t.TempDir()
			hostileTree(t, root)
			res := ptest.Run(t, New(), root, "")
			if tc.want == "" {
				ptest.MustBeOK(t, res)
				return
			}
			ptest.MustFail(t, res, tc.want)
		})
	}
}
