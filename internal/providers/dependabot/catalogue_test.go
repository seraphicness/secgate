package dependabot

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"testing"

	"github.com/seraphicness/secgate/internal/lockfiles"
)

// lines reads a table of testdata: its lines without comments, split at tabs.
func lines(t *testing.T, elements ...string) [][]string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(append([]string{"testdata"}, elements...)...))
	if err != nil {
		t.Fatal(err)
	}
	var out [][]string
	for _, line := range strings.Split(strings.ReplaceAll(string(data), "\r\n", "\n"), "\n") {
		if line == "" || strings.HasPrefix(line, "# ") {
			continue
		}
		out = append(out, strings.Split(line, "\t"))
	}
	return out
}

func catalogueValues() []string {
	out := make([]string, len(ecosystems))
	for i := range ecosystems {
		out[i] = ecosystems[i].value
	}
	return out
}

// The catalogue has exactly the values of the documentation's table: an ecosystem GitHub adds, or drops, makes
// this test fail until the catalogue and the copy of the table in testdata are brought in step.
func TestCatalogueMatchesTheDocs(t *testing.T) {
	var documented []string
	for _, row := range lines(t, "docs", "package-ecosystems.tsv") {
		documented = append(documented, row[0])
	}
	sort.Strings(documented)
	got := catalogueValues()
	if !sort.StringsAreSorted(got) {
		t.Errorf("the catalogue is not sorted by value: %v", got)
	}
	if !slices.Equal(got, documented) {
		t.Errorf("the catalogue and the documentation's table differ:\ncatalogue: %v\ntable:     %v", got, documented)
	}
	if len(got) != 34 {
		t.Errorf("the catalogue has %d ecosystems; the table of 2026-12-21 has 34", len(got))
	}
	wellFormed := regexp.MustCompile(`^[a-z][a-z0-9]*(-[a-z0-9]+)*$`)
	for i := range ecosystems {
		eco := &ecosystems[i]
		if !wellFormed.MatchString(eco.value) || eco.locate == nil {
			t.Errorf("ecosystem %q: a value of the documented form and a rule for its files are required", eco.value)
		}
		if found, ok := byValue(eco.value); !ok || found != eco {
			t.Errorf("byValue(%q) does not find the entry", eco.value)
		}
	}
	for _, other := range []string{"", "NPM", "npm ", "pnpm", "yarn", "poetry", "github_actions", "actions", "dockerfile", "go"} {
		if _, ok := byValue(other); ok {
			t.Errorf("byValue(%q): not a value of the table", other)
		}
	}
	for format, values := range lockEcosystems {
		for _, value := range values {
			if _, ok := byValue(value); !ok {
				t.Errorf("lockEcosystems[%s] names %q, which the catalogue does not have", format, value)
			}
		}
	}
}

// claimed writes the claims on a file as "ecosystem:folder,folder ecosystem:folder".
func claimed(rel string) string {
	var out []string
	for _, c := range claims(rel) {
		out = append(out, c.eco.value+":"+strings.Join(c.dirs, ","))
	}
	return strings.Join(out, " ")
}

// Which files each ecosystem takes for its manifests, and which folders an entry may name for them. Every
// ecosystem of the catalogue has at least one row; the rows with an empty answer are files that must not be
// taken for a manifest.
func TestCatalogueRecognises(t *testing.T) {
	cases := []struct{ rel, want string }{
		{"apm.yml", "apm:/"},
		{"WORKSPACE", "bazel:/"},
		{"tools/WORKSPACE.bazel", "bazel:/tools"},
		{"MODULE.bazel", "bazel:/"},
		{"third_party/extra.MODULE.bazel", "bazel:/third_party"},
		{"package.json", "bun:/ npm:/"},
		{"web/app/package.json", "bun:/web/app npm:/web/app"},
		{"Gemfile", "bundler:/"},
		{"gems.rb", "bundler:/"},
		{"lib/tool.gemspec", "bundler:/lib"},
		{"Cargo.toml", "cargo:/"},
		{"composer.json", "composer:/"},
		{"environment.yml", "conda:/"},
		{"envs/environment.yaml", "conda:/envs"},
		{"deno.json", "deno:/"},
		{"deno.jsonc", "deno:/"},
		{".devcontainer.json", "devcontainers:/"},
		{".devcontainer/devcontainer.json", "devcontainers:/"},
		{".devcontainer/api/devcontainer.json", "devcontainers:/"},
		{"svc/.devcontainer/devcontainer.json", "devcontainers:/svc"},
		{"svc/.devcontainer.json", "devcontainers:/svc"},
		{"Dockerfile", "docker:/"},
		{"app/Dockerfile.dev", "docker:/app"},
		{"app/api.dockerfile", "docker:/app"},
		{"build-Containerfile", "docker:/"},
		{"containerfile", "docker:/"},
		{"docker-compose.yml", "docker-compose:/"},
		{"compose.yaml", "docker-compose:/"},
		{"deploy/docker-compose.override.yml", "docker-compose:/deploy"},
		{"compose-dev.yml", "docker-compose:/"},
		{"dev.compose.yaml", "docker-compose:/"},
		{"global.json", "dotnet-sdk:/"},
		{"elm.json", "elm:/"},
		{".github/workflows/ci.yml", "github-actions:/,/.github/workflows"},
		{".github/workflows/release.yaml", "github-actions:/,/.github/workflows"},
		{".github/workflows/compose.yml", "github-actions:/,/.github/workflows"},
		{"action.yml", "github-actions:/"},
		{".github/actions/build/action.yaml", "github-actions:/.github/actions/build"},
		{".gitmodules", "gitsubmodule:/"},
		{"go.mod", "gomod:/"},
		{"tools/go.work", "gomod:/tools"},
		{"build.gradle", "gradle:/"},
		{"app/build.gradle.kts", "gradle:/app"},
		{"deps.build.gradle", "gradle:/"},
		{"gradle/libs.versions.toml", "gradle:/"},
		{"android/gradle/libs.versions.toml", "gradle:/android"},
		{"libs.versions.toml", ""},
		{"config/libs.versions.toml", ""},
		{"charts/web/Chart.yaml", "helm:/charts/web"},
		{"Project.toml", "julia:/"},
		{"JuliaProject.toml", "julia:/"},
		{"juliaproject.toml", "julia:/"},
		{"pom.xml", "maven:/"},
		{"mix.exs", "mix:/"},
		{"flake.lock", "nix:/"},
		{"App.sln", "nuget:/"},
		{"App.slnx", "nuget:/"},
		{"src/App/App.csproj", "nuget:/src/App"},
		{"src/Lib/Lib.FSPROJ", "nuget:/src/Lib"},
		{"build/all.proj", "nuget:/build"},
		{"main.tf", "opentofu:/ terraform:/"},
		{"infra/main.tofu", "opentofu:/infra"},
		{"live/terragrunt.hcl", "opentofu:/live terraform:/live"},
		{"pyproject.toml", "pip:/ uv:/"},
		{"Pipfile", "pip:/"},
		{"setup.py", "pip:/"},
		{"setup.cfg", "pip:/"},
		{"requirements.txt", "pip:/ uv:/"},
		{"requirements-dev.txt", "pip:/ uv:/"},
		{"constraints.txt", "pip:/ uv:/"},
		{"requirements.in", "pip:/ uv:/"},
		{"api/requirements/base.txt", "pip:/api/requirements,/api uv:/api/requirements,/api"},
		{"uv.lock", "uv:/"},
		{".pre-commit-config.yaml", "pre-commit:/"},
		{".pre-commit-config.yml", "pre-commit:/"},
		{".pre-commit.yaml", "pre-commit:/"},
		{"pubspec.yaml", "pub:/"},
		{"rust-toolchain.toml", "rust-toolchain:/"},
		{"rust-toolchain", "rust-toolchain:/"},
		{"build.sbt", "sbt:/"},
		{"core/build.sbt", "sbt:/core,/"},
		{"project/build.sbt", "sbt:/project"},
		{"Package.swift", "swift:/"},
		{"vcpkg.json", "vcpkg:/"},
		{"vcpkg-configuration.json", "vcpkg:/"},

		// Not manifests: lock files, documents, and names that only look alike.
		{"README.md", ""},
		{"package-lock.json", ""},
		{"yarn.lock", ""},
		{"Cargo.lock", ""},
		{"go.sum", ""},
		{"Gemfile.lock", ""},
		{"poetry.lock", ""},
		{"Chart.lock", ""},
		{"MODULE.bazel.lock", ""},
		{"notes.txt", ""},
		{"docs/about-dockerfiles.md", ""},
		{"parse_dockerfile.go", ""},
		{"mydockerfile", ""},
		{"devcontainer.json", ""},
		{"x/devcontainer/devcontainer.json", ""},
		{".github/workflows/nested/ci.yml", ""},
		{".github/workflows/README.md", ""},
		{"workflows/ci.yml", ""},
		{"sub/.github/workflows/ci.yml", ""},
		{"variables.tfvars", ""},
		{".tf", ""},
		{"tf", ""},
		{"x.hcl", ""},
		{".gemspec", ""},
		{"Package.resolved", ""},
		{"apm.yaml", ""},
		{"elm-package.json", ""},
		{"Package.json", ""},
		{"cargo.toml", ""},
		{"requirements.md", ""},
		{"flake.nix", ""},
	}
	seen := make(map[string]bool)
	for _, c := range cases {
		got := claimed(c.rel)
		if got != c.want {
			t.Errorf("claims(%q) = %q, want %q", c.rel, got, c.want)
		}
		for _, cl := range claims(c.rel) {
			seen[cl.eco.value] = true
		}
	}
	for _, value := range catalogueValues() {
		if !seen[value] {
			t.Errorf("ecosystem %q has no row in this test", value)
		}
	}
}

// A lock file tells which ecosystem keeps it only where the catalogue has one for its format.
func TestLockFormats(t *testing.T) {
	for _, c := range []struct {
		rel  string
		want []string
	}{
		{"package-lock.json", []string{"npm"}},
		{"yarn.lock", []string{"npm"}},
		{"bun.lock", []string{"bun"}},
		{"Gemfile.lock", []string{"bundler"}},
		{"Cargo.lock", []string{"cargo"}},
		{"poetry.lock", []string{"pip"}},
		{"packages.lock.json", []string{"nuget"}},
		{"Podfile.lock", nil},
		{"conan.lock", nil},
		{"pylock.toml", nil},
	} {
		format, ok := lockfiles.Recognise(c.rel)
		if !ok {
			t.Errorf("%s is no longer recognised as a lock file", c.rel)
			continue
		}
		if got := lockEcosystems[format]; !slices.Equal(got, c.want) {
			t.Errorf("lockEcosystems[%s] (%s) = %v, want %v", format, c.rel, got, c.want)
		}
	}
}

// schema reads the JSON Schema that SchemaStore publishes for dependabot.yml (testdata/README.md).
func schema(t *testing.T) map[string]any {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", "schemastore", "dependabot-2.0.json"))
	if err != nil {
		t.Fatal(err)
	}
	var root map[string]any
	if err := json.Unmarshal(data, &root); err != nil {
		t.Fatal(err)
	}
	return root
}

// at follows keys into the schema.
func at(t *testing.T, node map[string]any, keys ...string) map[string]any {
	t.Helper()
	for _, key := range keys {
		next, ok := node[key].(map[string]any)
		if !ok {
			t.Fatalf("schema: no object at %q (of %v)", key, keys)
		}
		node = next
	}
	return node
}

func enumOf(t *testing.T, node map[string]any) []string {
	t.Helper()
	list, ok := node["enum"].([]any)
	if !ok {
		t.Fatalf("schema: no enum in %v", sortedKeys(node))
	}
	var out []string
	for _, v := range list {
		out = append(out, v.(string))
	}
	sort.Strings(out)
	return out
}

// The tables of keys and values in config.go come from GitHub's documentation. The schema SchemaStore publishes
// is a second, independent description of the same file. This test walks the schema and compares the two; every
// difference is written down here, with what secgate does about it, so that neither is followed silently and a
// change of the schema is noticed.
func TestSchemaAgrees(t *testing.T) {
	root := schema(t)
	update := at(t, root, "definitions", "update")
	// differences: what only the schema has, and what only the documentation has.
	type difference struct{ schemaOnly, docsOnly []string }
	known := map[string]difference{
		// The schema knows a key "name" for an entry (3 to 100 characters). The options reference does not
		// have it. secgate reports an entry that uses it as a gap (gap.config-ambiguous), not as a mistake.
		"keys of an updates entry": {schemaOnly: []string{"name"}},
		// "cronjob" is not among the properties of schedule in the schema: it stands in the condition the
		// schema attaches to the interval "cron" (asserted below). No difference in substance.
		"keys of schedule": {docsOnly: []string{"cronjob"}},
	}
	compare := func(what string, inSchema []string, documented map[string]bool) {
		t.Helper()
		var got difference
		for _, key := range inSchema {
			if !documented[key] {
				got.schemaOnly = append(got.schemaOnly, key)
			}
		}
		for _, key := range sortedKeys(documented) {
			if !slices.Contains(inSchema, key) {
				got.docsOnly = append(got.docsOnly, key)
			}
		}
		want := known[what]
		if !slices.Equal(got.schemaOnly, want.schemaOnly) || !slices.Equal(got.docsOnly, want.docsOnly) {
			t.Errorf("%s: only in the schema %v (expected %v), only in the documentation %v (expected %v)", what, got.schemaOnly, want.schemaOnly, got.docsOnly, want.docsOnly)
		}
	}
	properties := func(node map[string]any) []string {
		t.Helper()
		return sortedKeys(at(t, node, "properties"))
	}

	values := make(map[string]bool)
	for _, value := range catalogueValues() {
		values[value] = true
	}
	compare("values of package-ecosystem", enumOf(t, at(t, root, "definitions", "package-ecosystem-values")), values)
	compare("top-level keys", properties(root), topKeys)
	compare("keys of an updates entry", properties(update), entryKeys)
	compare("keys of schedule", properties(at(t, update, "properties", "schedule")), scheduleKeys)
	compare("values of schedule.interval", enumOf(t, at(t, root, "definitions", "schedule-interval")), intervals)
	compare("values of schedule.day", enumOf(t, at(t, root, "definitions", "schedule-day")), days)
	compare("keys of an allow rule", properties(at(t, update, "properties", "allow", "items")), allowKeys)
	compare("keys of an ignore rule", properties(at(t, update, "properties", "ignore", "items")), ignoreKeys)
	compare("values of dependency-type", enumOf(t, at(t, root, "definitions", "dependency-type")), dependencyTypes)
	compare("values of update-types", enumOf(t, at(t, root, "definitions", "update-types", "items")), updateTypes)
	compare("values of versioning-strategy", enumOf(t, at(t, root, "definitions", "versioning-strategy")), strategies)
	compare("keys of commit-message", properties(at(t, update, "properties", "commit-message")), commitKeys)
	compare("keys of cooldown", properties(at(t, update, "properties", "cooldown")), cooldownKeys)
	compare("keys of pull-request-branch-name", properties(at(t, root, "definitions", "pull-request-branch-name")), branchKeys)
	compare("keys of a group", properties(at(t, update, "properties", "groups", "additionalProperties")), groupKeys)
	for key := range schemaOnlyEntryKeys {
		if entryKeys[key] {
			t.Errorf("%q is listed both as documented and as known to the schema only", key)
		}
	}

	// Differences that are not about a list of names. Each is asserted as it stands in the schema.

	// 1. The schema takes any text of at least one character for package-ecosystem ("anyOf": the list of
	// values, or minLength 1); the documentation has a fixed table. secgate: gap.ecosystem-unknown.
	alternatives, _ := at(t, update, "properties", "package-ecosystem")["anyOf"].([]any)
	open := false
	for _, alternative := range alternatives {
		if m, ok := alternative.(map[string]any); ok && m["minLength"] != nil && m["enum"] == nil && m["$ref"] == nil {
			open = true
		}
	}
	if !open {
		t.Error("the schema no longer takes any text for package-ecosystem: difference 1 may be gone")
	}
	// 2. insecure-external-code-execution: the schema has "allow" and "deny", the documentation "Supported
	// value: allow". secgate: "deny" is a gap, anything else is invalid.
	if got := enumOf(t, at(t, root, "definitions", "insecure-external-code-execution")); !slices.Equal(got, []string{"allow", "deny"}) {
		t.Errorf("insecure-external-code-execution in the schema: %v", got)
	}
	// 3. rebase-strategy: the schema has "auto" and "disabled"; the documentation describes "disabled" only
	// and names no list of values. secgate does not judge the value.
	if got := enumOf(t, at(t, update, "properties", "rebase-strategy")); !slices.Equal(got, []string{"auto", "disabled"}) {
		t.Errorf("rebase-strategy in the schema: %v", got)
	}
	// 4. The schema wants exactly one of directory and directories ("oneOf"); the documentation says
	// "directories or directory" and nothing about both together. secgate: both together is a gap.
	one := false
	for _, part := range update["allOf"].([]any) {
		if list, ok := part.(map[string]any)["oneOf"].([]any); ok && len(list) == 2 {
			one = true
		}
	}
	if !one {
		t.Error("the schema no longer asks for exactly one of directory and directories: difference 4 may be gone")
	}
	// 5. An ignore rule: the schema is content with any one of dependency-name, update-types and versions; the
	// documentation does not say what a rule without a name applies to. secgate: gap.updates-undecided.
	if list, _ := at(t, update, "properties", "ignore", "items")["anyOf"].([]any); len(list) != 3 {
		t.Errorf("an ignore rule in the schema has %d alternatives of required keys, not 3", len(list))
	}
	// 6. An allow list may be empty in the schema (no minItems); the documentation does not say what an empty
	// list allows. secgate: gap.updates-undecided.
	if at(t, update, "properties", "allow")["minItems"] != nil {
		t.Error("the schema now bounds the length of allow: difference 6 may be gone")
	}
	// 7. The types of registry: the schema's list has "goproxy-server", "helm-registry" and "pub-repository";
	// the documentation's table of types (read on 2026-12-21) has neither of the first two and writes the
	// third "pub-registry". secgate does not judge what is written under registries.
	types := enumOf(t, at(t, root, "definitions", "registry", "additionalProperties", "properties", "type"))
	for _, name := range []string{"goproxy-server", "helm-registry", "pub-repository"} {
		if !slices.Contains(types, name) {
			t.Errorf("registry type %q is no longer in the schema: difference 7 has changed", name)
		}
	}
	if slices.Contains(types, "pub-registry") {
		t.Error(`registry type "pub-registry" is now in the schema: difference 7 has changed`)
	}
	if raw, _ := json.Marshal(at(t, update, "properties", "schedule")["allOf"]); !strings.Contains(string(raw), `"cronjob"`) {
		t.Error("the schema's condition for the interval cron no longer names cronjob")
	}
	// 8. The schema requires a schedule unless multi-ecosystem-group is there, and the keys version and
	// updates at the top: as the documentation does.
	if required, _ := root["required"].([]any); len(required) != 2 {
		t.Errorf("required keys at the top of the schema: %v", required)
	}
}
