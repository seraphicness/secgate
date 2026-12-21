package zizmor

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"sort"
	"strings"
	"testing"

	"github.com/seraphicness/secgate/internal/config"
	"github.com/seraphicness/secgate/internal/engine"
	"github.com/seraphicness/secgate/internal/providers/ptest"
	"github.com/seraphicness/secgate/internal/toolchain"
)

// collectionCases says for a path what zizmor takes the file for ("" when it passes it over without a word).
// TestCollectionRulesMatchZizmor checks every line against the pinned version.
var collectionCases = map[string]inputKind{
	".github/workflows/ci.yml":       kindWorkflow,
	".github/workflows/ci.yaml":      kindWorkflow,
	".github/workflows/a b (1).yml":  kindWorkflow,
	".github/workflows/..yml":        kindWorkflow,
	".github/workflows/action.yml":   kindWorkflow, // the folder decides before the name does
	".github/workflows/.yml":         "",           // a name that is only an extension has none
	".github/workflows/upper.YML":    "",
	".github/workflows/mixed.Yaml":   "",
	".github/workflows/ci.yml.bak":   "",
	".github/workflows/ci":           "",
	".github/workflows/sub/ci.yml":   "", // only directly in the folder
	".github/Workflows/ci.yml":       "",
	".GitHub/workflows/ci.yml":       "",
	"sub/.github/workflows/ci.yml":   "", // only at the top of the repository
	"action.yml":                     kindAction,
	"a/b/c/action.yaml":              kindAction,
	".github/actions/x/action.yaml":  kindAction,
	"upper/Action.yml":               "",
	"upper/action.YAML":              "",
	"a/my-action.yml":                "",
	".github/dependabot.yml":         kindDependabot,
	".github/dependabot.yaml":        kindDependabot,
	"dependabot.yml":                 "",
	"sub/.github/dependabot.yml":     "",
	".github/other/Dependabot.yml":   "",
	".pre-commit-config.yaml":        kindPreCommitConfig,
	".pre-commit-hooks.yaml":         kindPreCommitHooks,
	".pre-commit-config.yml":         "", // pre-commit itself reads only ".yaml"
	"sub/.pre-commit-config.yaml":    "",
	"sub/.pre-commit-hooks.yaml":     "",
	".github/zizmor.yml":             "",
	"zizmor.yml":                     "",
	".github/workflows/actions.lock": "",
	"README.md":                      "",
}

// TestCollectionRulesMatchZizmor runs the pinned zizmor over every path of collectionCases and compares what it
// takes each file for with what kindOf says. Each path lies in a folder of its own, because some of them are one
// and the same name to a file system that ignores case.
func TestCollectionRulesMatchZizmor(t *testing.T) {
	ptest.Integration(t)
	work := t.TempDir()
	paths := make([]string, 0, len(collectionCases))
	for rel := range collectionCases {
		paths = append(paths, rel)
	}
	sort.Strings(paths)
	folders := make([]string, 0, len(paths))
	for i, rel := range paths {
		folder := fmt.Sprintf("p%02d", i)
		// The ".git" entry makes zizmor collect the folder as the top of a repository, as it does the stage.
		if err := os.MkdirAll(filepath.Join(work, folder, ".git"), 0o755); err != nil {
			t.Fatal(err)
		}
		text := goodWorkflow
		if rel == lockFile {
			// zizmor reads a file of this name for what it is, and stops when it is something else.
			text = weakLockfile
		}
		ptest.WriteFile(t, filepath.Join(work, folder), rel, text)
		folders = append(folders, folder)
	}
	tools := ptest.Tools(t)
	tool, err := tools.Binary(context.Background(), "zizmor")
	if err != nil {
		t.Fatal(err)
	}
	vars, err := tools.Sealed()
	if err != nil {
		t.Fatal(err)
	}
	vars["RUST_LOG"] = logSelection
	out, err := tools.Run(context.Background(), tool, toolchain.Cmd{
		Args: append([]string{"--format=json-v1", "--offline", "--no-progress", "--color=never", "--no-exit-codes", "--collect=all", "--no-config"}, folders...),
		Dir:  work, Env: vars,
	})
	if err != nil {
		t.Fatal(err)
	}
	if out.ExitCode != 0 {
		t.Fatalf("exit code %d\n%s", out.ExitCode, tools.Tail(out.Stderr, 12))
	}
	got := make(map[string]inputKind)
	roots := 0
	for _, line := range strings.Split(string(out.Stderr), "\n") {
		if strings.Contains(line, "request_is_root: true") && strings.Contains(line, "performing root-aware collection") {
			roots++
		}
		_, message, found := strings.Cut(line, logInputTarget+"registering ")
		if !found {
			continue
		}
		kind, printed, ok := parseRegistering("registering " + strings.TrimSpace(message))
		if !ok {
			t.Fatalf("a record that cannot be read: %s", line)
		}
		folder, rel, _ := strings.Cut(strings.ReplaceAll(printed, `\`, "/"), "/")
		var index int
		if _, err := fmt.Sscanf(folder, "p%02d", &index); err != nil || index >= len(paths) || rel != paths[index] {
			t.Fatalf("zizmor took up %q, which nobody put there", printed)
		}
		got[rel] = kind
	}
	if roots != len(paths) {
		t.Errorf("%d of %d folders were collected as the top of a repository", roots, len(paths))
	}
	for _, rel := range paths {
		if got[rel] != collectionCases[rel] {
			t.Errorf("%s: zizmor takes it for %q, kindOf says %q", rel, got[rel], kindOf(rel))
		}
	}
}

// TestKindOf pins the mirror of zizmor's collection rules.
func TestKindOf(t *testing.T) {
	for rel, want := range collectionCases {
		if got := kindOf(rel); got != want {
			t.Errorf("kindOf(%q) = %q, want %q", rel, got, want)
		}
	}
}

func TestLookalike(t *testing.T) {
	cases := map[string]inputKind{
		".github/workflows/ci.YML":    kindWorkflow,
		".github/workflows/CI.Yaml":   kindWorkflow,
		".github/Workflows/ci.yml":    kindWorkflow,
		".GITHUB/WORKFLOWS/ci.yml":    kindWorkflow,
		".github/workflows/.yml":      kindWorkflow,
		".github/workflows/.YAML":     kindWorkflow,
		"Action.yml":                  kindAction,
		"sub/ACTION.YAML":             kindAction,
		".github/Dependabot.yml":      kindDependabot,
		".Pre-Commit-Config.yaml":     kindPreCommitConfig,
		".pre-commit-hooks.YAML":      kindPreCommitHooks,
		".github/workflows/ci.yml":    "", // collected: no lookalike
		"action.yml":                  "",
		".github/workflows/ci.txt":    "",
		".github/workflows/x/ci.YML":  "",
		"sub/dependabot.YML":          "",
		"docs/workflows/ci.YML":       "",
		".github/workflows/README.md": "",
	}
	for rel, want := range cases {
		if got := lookalike(rel); got != want {
			t.Errorf("lookalike(%q) = %q, want %q", rel, got, want)
		}
	}
}

func TestUnusable(t *testing.T) {
	cases := map[string]string{
		".github/workflows/ci.yml":                 "",
		".github/workflows/한글 이름 (1) #x%20.yml":    "",
		".github/workflows/a{b}c.yml":              "",
		"a/b/action.yml":                           "",
		".github/workflows/ok)}.yml":               "",
		".github/workflows/registering input.yml":  "",
		".github/workflows/x as workflow.yml":      "",
		".github/workflows/' is a Git root.yml":    "",
		".github/workflows/(file=x).yml":           "",
		".github/workflows/🌈 completed other.yml":  "",
		".github/workflows/trailing space .yml":    "",
		".github/workflows/ leading space.yml":     "",
		".github/workflows/semi;colon&amp.yml":     "",
		".github/workflows/dollar$(echo).yml":      "",
		".github/workflows/--no-config.yml":        "",
		"-dash-folder/action.yml":                  "",
		".github/workflows/percent%0Aencoded.yml":  "",
		".github/workflows/unicode\u2028line.yml":  "",
		".github/workflows/right\u202eto-left.yml": "",
		".github/workflows/bad\xff.yml":            nameNotUTF8,
		".github/workflows/two\nlines.yml":         nameControl,
		".github/workflows/tab\there.yml":          nameControl,
		".github/workflows/del\x7f.yml":            nameControl,
		`.github/workflows/back\slash.yml`:         nameBackslash,
		".github/workflows/x)}: y: z.yml":          nameAmbiguous,
		".GIT/hooks/action.yml":                    nameGit,
		"sub/.Git/action.yml":                      nameGit,
		"../outside/action.yml":                    nameNotLocal,
		"/abs/action.yml":                          nameNotLocal,
	}
	if runtime.GOOS != "windows" {
		// A colon cannot be part of a file name on Windows; elsewhere it is a character like any other.
		cases[".github/workflows/also fine: really.yml"] = ""
		cases[".github/workflows/zizmor: ignore[x].yml"] = ""
		cases[".github/workflows/\" }}: zizmor.yml"] = ""
	}
	for rel, want := range cases {
		if got := unusable(rel); got != want {
			t.Errorf("unusable(%q) = %q, want %q", rel, got, want)
		}
	}
}

// TestTakeInventory walks a tree and checks that every file zizmor would collect, and every file whose name
// only differs in case, is accounted for — and nothing else.
func TestTakeInventory(t *testing.T) {
	root := t.TempDir()
	files := []string{
		".github/workflows/ci.yml",
		".github/workflows/release.yaml",
		".github/workflows/notes.txt",
		".github/workflows/nested/deep.yml",
		".github/dependabot.yml",
		".github/zizmor.yml",
		".pre-commit-config.yaml",
		".pre-commit-hooks.yaml",
		"action.yml",
		"tools/x/action.yaml",
		"tools/x/other.yml",
		"sub/.github/workflows/ci.yml",
		"node_modules/pkg/action.yml",
		"README.md",
	}
	for _, rel := range files {
		ptest.WriteFile(t, root, rel, "x: 1\n")
	}
	// Names that differ only in case cannot be created next to their twin on every file system.
	lookalikes := []string{"tools/y/Action.yml", ".github/workflows/Deploy.YML"}
	for _, rel := range lookalikes {
		ptest.WriteFile(t, root, rel, "x: 1\n")
	}
	if err := os.MkdirAll(filepath.Join(root, ".github", "workflows", "folder.yml"), 0o755); err != nil {
		t.Fatal(err)
	}

	parsed, err := config.Parse([]byte("version: 1\n"))
	if err != nil {
		t.Fatal(err)
	}
	env := &engine.Env{Root: root, Config: parsed, Tools: ptest.Tools(t), WorkDir: t.TempDir()}
	t.Cleanup(env.Close)
	inv, err := takeInventory(env)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, in := range inv.inputs {
		got = append(got, in.rel+" = "+string(in.kind))
	}
	sort.Strings(got)
	want := []string{
		".github/dependabot.yml = dependabot config",
		".github/workflows/ci.yml = workflow",
		".github/workflows/release.yaml = workflow",
		".pre-commit-config.yaml = pre-commit config",
		".pre-commit-hooks.yaml = pre-commit hooks definition",
		"action.yml = action",
		"tools/x/action.yaml = action",
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("inputs:\n  %s\nwant:\n  %s", strings.Join(got, "\n  "), strings.Join(want, "\n  "))
	}
	got = nil
	for _, u := range inv.unhandled {
		got = append(got, u.rel+" = "+string(u.kind)+" ("+u.why+")")
	}
	sort.Strings(got)
	want = []string{
		".github/workflows/Deploy.YML = workflow (lookalike)",
		"tools/y/Action.yml = action (lookalike)",
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("unhandled:\n  %s\nwant:\n  %s", strings.Join(got, "\n  "), strings.Join(want, "\n  "))
	}
	if inv.empty() {
		t.Error("an inventory with files in it says it is empty")
	}
	if !(&inventory{}).empty() {
		t.Error("an inventory without files does not say it is empty")
	}
}
