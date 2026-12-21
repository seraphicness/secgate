package checkov

import (
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/seraphicness/secgate/internal/config"
	"github.com/seraphicness/secgate/internal/engine"
	"github.com/seraphicness/secgate/internal/providers/ptest"
	"github.com/seraphicness/secgate/internal/redact"
)

func TestIsCheckovDockerfile(t *testing.T) {
	// Python's re.fullmatch of DOCKERFILE_MASK, applied by hand to each name.
	for name, want := range map[string]bool{
		"Dockerfile": true, "dockerfile": true, "Dockerfile.prod": true, "prod.Dockerfile": true, "a.b.dockerfile.c": true,
		"Dockerfile.dockerignore": false, "x.Dockerignore": false, "Dockerfile-prod": false, "dockerfile_dev": false,
		"DOCKERFILE": false, "Containerfile": false, "MyDockerfile": false, ".Dockerfile": false, "Dockerfile.": false,
	} {
		if got := isCheckovDockerfile(name); got != want {
			t.Errorf("isCheckovDockerfile(%q) = %v, want %v", name, got, want)
		}
	}
	for name, want := range map[string]bool{
		"Dockerfile-prod": true, "dockerfile_dev": true, "DOCKERFILE": true, "Containerfile": true, "app.containerfile": true,
		"Dockerfile": true, "README.md": false, "dockerfiles": false,
	} {
		if got := looksLikeDockerfile.MatchString(name); got != want {
			t.Errorf("looksLikeDockerfile(%q) = %v, want %v", name, got, want)
		}
	}
}

func TestIsWorkflow(t *testing.T) {
	for rel, want := range map[string]bool{
		".github/workflows/ci.yml": true, ".github/workflows/ci.yaml": true, "sub/.github/workflows/x.yml": true,
		".github/workflows/deep/x.yml": true, ".github/ci.yml": false, ".github/workflows/README.md": false,
		"github/workflows/ci.yml": false,
	} {
		if got := isWorkflow(rel); got != want {
			t.Errorf("isWorkflow(%q) = %v, want %v", rel, got, want)
		}
	}
}

func TestWanted(t *testing.T) {
	charts := map[string]bool{"chart": true}
	for rel, want := range map[string]bool{
		"main.tf": true, "a/b.hcl": true, "x.tfvars": true, "x.tf.json": true, "x.json": true, "x.yml": true, "x.yaml": true,
		"cfn.template": true, "main.bicep": true, "Dockerfile": true, "chart/templates/_helpers.tpl": true,
		"chart/files/conf.txt": true, "README.md": false, "main.TF": false, "x.YAML": false, ".checkov.yaml": false,
		"sub/.checkov.yml": false, "chartx/a.tpl": false,
	} {
		if got := wanted(rel, charts); got != want {
			t.Errorf("wanted(%q) = %v, want %v", rel, got, want)
		}
	}
	if !wanted("templates/x.tpl", map[string]bool{"": true}) {
		t.Error("a file of a chart at the root is not wanted")
	}
}

func newEnv(t *testing.T, root, cfg string) *engine.Env {
	t.Helper()
	parsed, err := config.Parse([]byte(cfg))
	if err != nil {
		t.Fatal(err)
	}
	red := redact.New()
	env := &engine.Env{Root: root, Config: parsed, WorkDir: t.TempDir(), Redactor: red, Tools: ptest.Tools(t)}
	t.Cleanup(env.Close)
	return env
}

func TestBuildCopy(t *testing.T) {
	dir := t.TempDir()
	ptest.WriteFile(t, dir, "main.tf", "# checkov:skip=CKV_AWS_24\nmodule \"m\" {\n  source = \"hashicorp/x/aws\"\n}\n")
	ptest.WriteFile(t, dir, ".checkov.yaml", "skip-check: [CKV_AWS_24]\n")
	ptest.WriteFile(t, dir, "README.md", "not copied")
	ptest.WriteFile(t, dir, "Dockerfile", "FROM x\n")
	ptest.WriteFile(t, dir, "Containerfile", "FROM x\n")
	ptest.WriteFile(t, dir, ".github/workflows/ci.yml", "on: push\n")
	ptest.WriteFile(t, dir, "chart/Chart.yaml", "name: c\n")
	ptest.WriteFile(t, dir, "chart/templates/_h.tpl", "{{/* */}}\n")
	ptest.WriteFile(t, dir, "excluded/main.tf", "x")
	ptest.WriteFile(t, dir, "node_modules/pkg/main.tf", "x")
	big := filepath.Join(dir, "big.json")
	if err := os.WriteFile(big, make([]byte, engine.MaxFileBytes+1), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "atlimit.json"), make([]byte, engine.MaxFileBytes), 0o644); err != nil {
		t.Fatal(err)
	}
	env := newEnv(t, dir, "version: 1\nexclude:\n  - excluded/**\n")
	dst := filepath.Join(t.TempDir(), "tree")

	inv, err := buildCopy(env, dst, false)
	if err != nil {
		t.Fatal(err)
	}
	var files []string
	for rel := range inv.files {
		files = append(files, rel)
	}
	sort.Strings(files)
	if got := strings.Join(files, ","); got != ".github/workflows/ci.yml,Dockerfile,atlimit.json,chart/Chart.yaml,chart/templates/_h.tpl,main.tf" {
		t.Errorf("copied %s", got)
	}
	if strings.Join(inv.configs, ",") != ".checkov.yaml" || strings.Join(inv.misnamed, ",") != "Containerfile" ||
		strings.Join(inv.tooLarge, ",") != "big.json" || strings.Join(inv.dockerfiles, ",") != "Dockerfile" ||
		strings.Join(inv.workflows, ",") != ".github/workflows/ci.yml" || strings.Join(inv.charts, ",") != "chart" {
		t.Errorf("inventory %+v", inv)
	}
	if len(inv.modules) != 1 || inv.modules[0].source != "hashicorp/x/aws" || inv.disarmed["main.tf"] != 1 {
		t.Errorf("modules %+v disarmed %v", inv.modules, inv.disarmed)
	}
	data, err := os.ReadFile(filepath.Join(dst, "main.tf"))
	if err != nil || !strings.HasPrefix(string(data), "# checkov:SKIP=") {
		t.Errorf("copy not disarmed: %q %v", data, err)
	}
	if _, err := os.Stat(filepath.Join(dst, ".checkov.yaml")); !os.IsNotExist(err) {
		t.Errorf("the configuration file was copied")
	}

	// With honour, the copy keeps its suppressions.
	dst2 := filepath.Join(t.TempDir(), "tree")
	inv, err = buildCopy(env, dst2, true)
	if err != nil {
		t.Fatal(err)
	}
	data, _ = os.ReadFile(filepath.Join(dst2, "main.tf"))
	if !strings.HasPrefix(string(data), "# checkov:skip=") || len(inv.disarmed) != 0 {
		t.Errorf("honoured copy changed: %q", data)
	}
}

func TestLocate(t *testing.T) {
	s := &scan{canary: "canary-x"}
	for p, want := range map[string]struct {
		o   origin
		rel string
	}{
		"/tree/a/main.tf":        {inTree, "a/main.tf"},
		"/scan/tree/a/main.tf":   {inTree, "a/main.tf"},
		"/canary-x/dockerfile/D": {inCanary, "dockerfile/D"},
		"/scan/canary-x/a":       {inCanary, "a"},
		"/tree/../etc/passwd":    {inNothing, ""},
		"/tree/a//b":             {inNothing, ""},
		"/tree/":                 {inNothing, ""},
		"/scan/elsewhere/x.tf":   {inNothing, ""},
		"/tmp/x/chart/a.yaml":    {inNothing, ""},
		"tree/a":                 {inNothing, ""},
		"/canary-y/a":            {inNothing, ""},
	} {
		o, rel := s.locate(p)
		if o != want.o || rel != want.rel {
			t.Errorf("locate(%q) = %v %q, want %v %q", p, o, rel, want.o, want.rel)
		}
	}
}

func TestPlaceHelm(t *testing.T) {
	s := &scan{inv: &inventory{charts: []string{"", "charts/web", "charts/web/charts/sub"}, files: map[string]bool{
		"charts/web/templates/pod.yaml": true, "charts/web/charts/sub/templates/s.yaml": true, "templates/root.yaml": true,
	}}}
	for rel, want := range map[string]string{
		"charts/web/web/templates/pod.yaml":          "charts/web/templates/pod.yaml",
		"charts/web/charts/sub/sub/templates/s.yaml": "charts/web/charts/sub/templates/s.yaml",
		"root/templates/root.yaml":                   "templates/root.yaml",
		"charts/web/web/templates/generated.yaml":    "charts/web/Chart.yaml",
	} {
		sp, ok := s.placeHelm(rel)
		if !ok || sp.rel != want || sp.line != 0 {
			t.Errorf("placeHelm(%q) = %+v %v, want %s", rel, sp, ok, want)
		}
	}
	s.inv.charts = []string{"charts/web"}
	if _, ok := s.placeHelm("other/x.yaml"); ok {
		t.Error("a path in no chart was placed")
	}
}
