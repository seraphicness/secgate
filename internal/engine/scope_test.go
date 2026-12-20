package engine

import (
	"context"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/seraphicness/secgate/internal/config"
	"github.com/seraphicness/secgate/internal/core"
	"github.com/seraphicness/secgate/internal/toolchain"
)

func needGit(t *testing.T) {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git is not installed")
	}
}

// gitDo runs a set-up command with an identity and configuration of its own.
func gitDo(t *testing.T, dir string, args ...string) string {
	t.Helper()
	null := "/dev/null"
	if runtime.GOOS == "windows" {
		null = "NUL"
	}
	cmd := exec.Command("git", append([]string{"-c", "user.name=fixture", "-c", "user.email=fixture@example.invalid", "-c", "commit.gpgsign=false", "-c", "init.defaultBranch=main", "-c", "core.autocrlf=false"}, args...)...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL="+null, "GIT_CONFIG_NOSYSTEM=1")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
	return strings.TrimRight(string(out), "\r\n")
}

func put(t *testing.T, base string, rels ...string) {
	t.Helper()
	for _, rel := range rels {
		p := filepath.Join(base, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("x\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func testTools(t *testing.T) *toolchain.Toolchain {
	t.Helper()
	tc, err := toolchain.New(toolchain.Options{CacheDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { tc.Close() })
	return tc
}

func scopeEnv(t *testing.T, root, cfgText string) *Env {
	t.Helper()
	if cfgText == "" {
		cfgText = "version: 1\n"
	}
	cfg, err := config.Parse([]byte(cfgText))
	if err != nil {
		t.Fatal(err)
	}
	env := &Env{Root: root, Config: cfg, Tools: testTools(t)}
	t.Cleanup(env.close)
	return env
}

func walked(t *testing.T, env *Env) string {
	t.Helper()
	var seen []string
	if err := env.Walk(func(rel string, _ fs.DirEntry) error { seen = append(seen, rel); return nil }); err != nil {
		t.Fatal(err)
	}
	return strings.Join(seen, "\n")
}

// scopeRepo builds a repository that has, in folders that tools fill, both what Git tracks and what it does not.
func scopeRepo(t *testing.T) string {
	t.Helper()
	needGit(t)
	root := t.TempDir()
	gitDo(t, root, "init", "-q", "-b", "main")
	put(t, root,
		"src/app.go",
		"infra/target/main.tf",           // an infrastructure definition in a folder called like build output
		"node_modules/vendored/index.js", // dependencies committed to the repository
		"deep/a/.venv/keep.cfg",
	)
	gitDo(t, root, "add", "-A")
	gitDo(t, root, "commit", "-q", "-m", "tracked")
	// A submodule mounted under the name of such a folder: an entry of the index that is a folder on disk.
	head := gitDo(t, root, "rev-parse", "HEAD")
	gitDo(t, root, "update-index", "--add", "--cacheinfo", "160000,"+head+",vendor/target")
	put(t, root,
		"vendor/target/lib.tf",
		// Not tracked: what tools left behind.
		"target/debug/app.bin",
		"node_modules/dep/index.js",
		"infra/target/generated.tf",
		"x/__pycache__/m.pyc",
		// A clone inside such a folder (a module Terraform fetched) has no say about itself.
		".terraform/modules/remote/main.tf",
		".terraform/modules/remote/target/deep.tf",
	)
	inner := filepath.Join(root, ".terraform", "modules", "remote")
	gitDo(t, inner, "init", "-q", "-b", "main")
	gitDo(t, inner, "add", "-A")
	gitDo(t, inner, "commit", "-q", "-m", "a fetched module")
	// Another checkout inside the tree decides for its own files.
	other := filepath.Join(root, "other")
	put(t, root, "other/src/a.go", "other/target/x.tf")
	gitDo(t, other, "init", "-q", "-b", "main")
	gitDo(t, other, "add", "-A")
	gitDo(t, other, "commit", "-q", "-m", "second repository")
	put(t, root, "other/target/y.bin")
	return root
}

func TestWhatGitTracksIsNeverLeftOut(t *testing.T) {
	root := scopeRepo(t)
	env := scopeEnv(t, root, "")
	if !env.Tracking() {
		t.Fatal("the tree is a repository")
	}
	files := map[string]bool{ // path → foreign
		"src/app.go":                     false,
		"infra/target/main.tf":           false,
		"node_modules/vendored/index.js": false,
		"deep/a/.venv/keep.cfg":          false,
		"vendor/target/lib.tf":           false, // below a tracked path
		"other/src/a.go":                 false,
		"other/target/x.tf":              false, // tracked by the repository it sits in
		"":                               false,

		"infra/target/generated.tf":                true,
		"target/debug/app.bin":                     true,
		"node_modules/dep/index.js":                true,
		"x/__pycache__/m.pyc":                      true,
		".terraform/modules/remote/main.tf":        true,
		".terraform/modules/remote/target/deep.tf": true,
		"other/target/y.bin":                       true,
		".git/config":                              true,
		"other/.git/HEAD":                          true,
		"sub/.git":                                 true,
		"../outside.txt":                           true,
		"src/../../outside.txt":                    true,
		"/etc/passwd":                              true,
		filepath.Join(root, "src", "app.go"):       true, // an absolute path is not a path of the tree
	}
	for rel, want := range files {
		if got := env.Foreign(rel); got != want {
			t.Errorf("Foreign(%q) = %v, want %v", rel, got, want)
		}
	}
	dirs := map[string]bool{
		"src": false, "infra": false, "infra/target": false, "node_modules": false, "node_modules/vendored": false,
		"deep/a/.venv": false, "vendor/target": false, "other": false, "other/target": false,

		"target": true, "target/debug": true, "node_modules/dep": true, "x/__pycache__": true, ".terraform": true,
		".terraform/modules/remote": true, ".git": true, "other/.git": true,
	}
	for rel, want := range dirs {
		if got := env.ForeignDir(rel); got != want {
			t.Errorf("ForeignDir(%q) = %v, want %v", rel, got, want)
		}
	}
	want := "deep/a/.venv/keep.cfg\ninfra/target/main.tf\nnode_modules/vendored/index.js\nother/src/a.go\nother/target/x.tf\nsrc/app.go\nvendor/target/lib.tf"
	if got := walked(t, env); got != want {
		t.Errorf("Walk visited\n%s\nwant\n%s", got, want)
	}
}

// On a file system that does not tell upper from lower case, the name on disk may differ from the one Git recorded.
func TestTrackedNamesAreComparedTheWayTheFileSystemDoes(t *testing.T) {
	if runtime.GOOS != "windows" && runtime.GOOS != "darwin" {
		t.Skip("the file system tells upper from lower case here")
	}
	needGit(t)
	root := t.TempDir()
	gitDo(t, root, "init", "-q", "-b", "main")
	put(t, root, "infra/target/Main.tf")
	gitDo(t, root, "add", "-A")
	gitDo(t, root, "commit", "-q", "-m", "tracked")
	env := scopeEnv(t, root, "")
	if env.Foreign("infra/target/main.tf") || env.Foreign("Infra/target/MAIN.TF") {
		t.Error("a tracked file was taken for an untracked one because of the case of its name")
	}
}

// Without a repository nothing is known to be tracked: the folder's name decides, and the result can say so.
func TestWithoutARepositoryTheFolderNameDecides(t *testing.T) {
	root := t.TempDir()
	put(t, root, "src/app.go", "infra/target/main.tf", "node_modules/dep/index.js")
	env := scopeEnv(t, root, "")
	if env.Tracking() {
		t.Fatal("a plain folder was taken for a repository")
	}
	if env.Foreign("src/app.go") || !env.Foreign("infra/target/main.tf") || !env.ForeignDir("node_modules") {
		t.Error("without a repository the folders that tools fill are left out by name")
	}
	if got := walked(t, env); got != "src/app.go" {
		t.Errorf("Walk visited %q", got)
	}
}

// A pattern for some files of a folder must not take the rest of the folder with it.
func TestWalkEntersAFolderUnlessAllOfItIsExcluded(t *testing.T) {
	root := t.TempDir()
	put(t, root, "src/a.go", "src/deep/b.go", "src/x", "docs/guide.md", "docs/deep/more.md", "gen/out/c.go", "lib/gen/d.go", "keep/e.go")
	cases := map[string]string{
		`["src/*"]`:            "docs/deep/more.md\ndocs/guide.md\ngen/out/c.go\nkeep/e.go\nlib/gen/d.go\nsrc/deep/b.go",
		`["**/x"]`:             "docs/deep/more.md\ndocs/guide.md\ngen/out/c.go\nkeep/e.go\nlib/gen/d.go\nsrc/a.go\nsrc/deep/b.go",
		`["docs/**"]`:          "gen/out/c.go\nkeep/e.go\nlib/gen/d.go\nsrc/a.go\nsrc/deep/b.go\nsrc/x",
		`["**/gen/**"]`:        "docs/deep/more.md\ndocs/guide.md\nkeep/e.go\nsrc/a.go\nsrc/deep/b.go\nsrc/x",
		`["**/*.md", "s*/**"]`: "gen/out/c.go\nkeep/e.go\nlib/gen/d.go",
		`["**"]`:               "",
	}
	for exclude, want := range cases {
		env := scopeEnv(t, root, "version: 1\nexclude: "+exclude+"\n")
		if got := walked(t, env); got != want {
			t.Errorf("exclude %s: Walk visited\n%s\nwant\n%s", exclude, got, want)
		}
	}
}

// When Git cannot say what it tracks, nothing is left out — and the run that needed the answer does not count.
func TestRunFailsWhenTheScopeCannotBeDetermined(t *testing.T) {
	needGit(t)
	asked := &fake{info: info("asks", core.StageSource), run: func(_ context.Context, env *Env) (*core.Result, error) {
		res := core.NewResult("asks", core.StageSource)
		if env.Foreign("infra/target/main.tf") || env.ForeignDir("node_modules") {
			res.Note("left out")
		}
		return res, nil
	}}
	other := &fake{info: info("other", core.StageSource), run: func(context.Context, *Env) (*core.Result, error) {
		return core.NewResult("other", core.StageSource), nil
	}}
	h := newHarness(t, "", asked, other)
	h.runner.Tools = testTools(t)
	gitDo(t, h.runner.Root, "init", "-q", "-b", "main")
	put(t, h.runner.Root, "infra/target/main.tf", "node_modules/dep/index.js")

	// With Git at hand: the untracked folders are left out and the run counts.
	for _, res := range h.run(Selection{}) {
		if res.Status != core.StatusOK {
			t.Fatalf("%s: %s (%s)", res.Provider, res.Status, res.Reason)
		}
		if res.Provider == "asks" && len(res.Notes) != 1 {
			t.Fatal("untracked content of folders that tools fill must be left out")
		}
	}

	// Git is gone: the repository cannot be asked.
	t.Setenv("PATH", t.TempDir())
	for _, res := range h.run(Selection{}) {
		switch res.Provider {
		case "asks":
			if res.Status != core.StatusError || !strings.Contains(res.Reason, "Git 이 추적하는 파일을 알아내지 못해서") {
				t.Errorf("the run that asked must fail: %s (%s)", res.Status, res.Reason)
			}
			if len(res.Notes) != 0 {
				t.Error("nothing may be left out while it is unknown what Git tracks")
			}
		case "other":
			if res.Status != core.StatusOK {
				t.Errorf("a run that did not ask is not affected: %s (%s)", res.Status, res.Reason)
			}
		}
	}
}
