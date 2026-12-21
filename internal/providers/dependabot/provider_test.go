package dependabot

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"testing"

	"github.com/seraphicness/secgate/internal/core"
	"github.com/seraphicness/secgate/internal/providers/ptest"
)

// layout writes files into a new folder.
func layout(t *testing.T, files map[string]string) string {
	t.Helper()
	root := t.TempDir()
	for rel, content := range files {
		ptest.WriteFile(t, root, rel, content)
	}
	return root
}

// run examines a tree through the real engine.
func run(t *testing.T, files map[string]string) *core.Result {
	t.Helper()
	return ptest.Run(t, New(), layout(t, files), "")
}

// reported lists the findings as "id @ path", sorted.
func reported(res *core.Result) []string {
	out := make([]string, 0, len(res.Findings))
	for _, f := range res.Findings {
		out = append(out, f.ID+" @ "+f.Location.Path)
	}
	sort.Strings(out)
	return out
}

// expect fails unless res succeeded with exactly these findings.
func expect(t *testing.T, res *core.Result, want ...string) {
	t.Helper()
	ptest.MustBeOK(t, res)
	sort.Strings(want)
	if got := reported(res); !slices.Equal(got, want) {
		t.Errorf("reported:\n  %s\nwant:\n  %s", strings.Join(got, "\n  "), strings.Join(want, "\n  "))
	}
	for _, f := range res.Findings {
		if f.Check != Updates.ID || f.Severity != severities[f.ID] || (f.Kind == core.KindGap) != strings.HasPrefix(f.ID, "gap.") {
			t.Errorf("finding %s: check %s, severity %s, kind %s", f.ID, f.Check, f.Severity, f.Kind)
		}
		for what, text := range map[string]string{"title": f.Title, "description": f.Description, "remediation": f.Remediation} {
			if text == "" || !clean(text) {
				t.Errorf("finding %s: the %s is empty or carries characters that do not belong in a report: %q", f.ID, what, text)
			}
		}
	}
}

const configFile = ".github/dependabot.yml"

func TestInfo(t *testing.T) {
	info := New().Info()
	if info.ID != "dependabot" || info.Stage != core.StageSource || len(info.Checks) != 1 || info.Experimental {
		t.Errorf("info: %+v", info)
	}
	if check := info.Checks[0]; check.ID != "sca.updates" || check.Kind != core.KindConfig || check.Title == "" || check.Experimental {
		t.Errorf("check: %+v", check)
	}
	for id, severity := range severities {
		if !severity.Valid() {
			t.Errorf("%s has no valid severity", id)
		}
	}
	// The table of the package documentation.
	for id, want := range map[string]core.Severity{
		ruleInvalid: core.SeverityHigh, gapUnread: core.SeverityHigh, gapAmbiguous: core.SeverityHigh, gapEcosystem: core.SeverityHigh,
		ruleNoConfig: core.SeverityMedium, ruleUncovered: core.SeverityMedium, ruleLimit: core.SeverityMedium, ruleIgnore: core.SeverityMedium,
		ruleAllow: core.SeverityMedium, gapTarget: core.SeverityMedium, gapPattern: core.SeverityMedium, gapExclude: core.SeverityMedium,
		gapReach: core.SeverityMedium, gapUpdates: core.SeverityMedium, gapUnmapped: core.SeverityMedium, gapLimit: core.SeverityMedium,
		gapRegistries: core.SeverityLow, gapRenovate: core.SeverityLow,
	} {
		if severities[id] != want {
			t.Errorf("%s is rated %s, the documentation says %s", id, severities[id], want)
		}
	}
	if len(severities) != 18 {
		t.Errorf("%d findings are rated; the documentation lists 18", len(severities))
	}
}

// Without anything Dependabot could update, and without a configuration, there is nothing to examine.
func TestApplicable(t *testing.T) {
	for name, files := range map[string]map[string]string{
		"no manifest":              {"README.md": "x", "src/main.c": "int main(void) { return 0; }\n"},
		"a Renovate file only":     {"renovate.json": "{}"},
		"manifests in tool folder": {"node_modules/left-pad/package.json": "{}", "README.md": "x"},
	} {
		res := run(t, files)
		if res.Status != core.StatusSkipped || !strings.Contains(res.Reason, "매니페스트도") {
			t.Errorf("%s: status %s (%s), want skipped", name, res.Status, res.Reason)
		}
	}
	// A configuration without manifests is examined; so is a lock file on its own.
	expect(t, run(t, map[string]string{configFile: "version: 3\nupdates: []\n"}), "config-invalid @ "+configFile)
	expect(t, run(t, map[string]string{"Podfile.lock": "PODS:\n"}), "gap.manifest-unmapped @ Podfile.lock")
}

func TestNoConfig(t *testing.T) {
	res := run(t, map[string]string{"package.json": "{}", "svc/Dockerfile": "FROM scratch\n", "svc/go.mod": "module example.invalid/svc\n"})
	expect(t, res, "no-config @ "+configFile)
	f := res.Findings[0]
	for _, want := range []string{"매니페스트가 3개", "bun, docker, gomod, npm", "버전 업데이트 PR을 만들지 않아요", "저장소 설정"} {
		if !strings.Contains(f.Description, want) {
			t.Errorf("the description lacks %q:\n%s", want, f.Description)
		}
	}
	if !strings.Contains(f.Remediation, "`package.json`") || !strings.Contains(f.Remediation, `package-ecosystem: "npm"`) {
		t.Errorf("remediation: %s", f.Remediation)
	}
	if ptest.CheckStatus(res, Updates.ID) != core.CheckFail {
		t.Errorf("the check is %s, want fail", ptest.CheckStatus(res, Updates.ID))
	}
	// With a configuration that covers everything: nothing, and the check passes.
	res = run(t, map[string]string{"package.json": "{}", "svc/Dockerfile": "FROM scratch\n", "svc/go.mod": "module example.invalid/svc\n",
		configFile: entries("package-ecosystem: npm\ndirectory: /", "package-ecosystem: docker\ndirectory: /svc", "package-ecosystem: gomod\ndirectory: /svc")})
	ptest.MustBeClean(t, res)
	if ptest.CheckStatus(res, Updates.ID) != core.CheckPass {
		t.Errorf("the check is %s, want pass", ptest.CheckStatus(res, Updates.ID))
	}
	if res.Stats["manifests"] != 3 || res.Stats["covered"] != 3 || res.Stats["uncovered"] != 0 || res.Stats["entries"] != 3 {
		t.Errorf("stats: %v", res.Stats)
	}
	// The other name of the file is read as well.
	ptest.MustBeClean(t, run(t, map[string]string{"package.json": "{}", ".github/dependabot.yaml": entries("package-ecosystem: npm\ndirectory: /")}))
	// A file of that name anywhere else is not the configuration.
	expect(t, run(t, map[string]string{"package.json": "{}", "dependabot.yml": entries("package-ecosystem: npm\ndirectory: /"),
		".github/Dependabot.yml": entries("package-ecosystem: npm\ndirectory: /"), "docs/.github/dependabot.yml": entries("package-ecosystem: npm\ndirectory: /")}),
		"no-config @ "+configFile)
}

func TestUncoveredManifest(t *testing.T) {
	res := run(t, map[string]string{
		configFile:       entries("package-ecosystem: npm\ndirectory: /", "package-ecosystem: github-actions\ndirectory: /"),
		"package.json":   "{}",
		"svc/Dockerfile": "FROM scratch\n",
		"infra/main.tf":  "", "infra/vars.tf": "",
		".github/workflows/ci.yml":         "on: push\n",
		".github/actions/setup/action.yml": "name: setup\n",
	})
	expect(t, res, "uncovered-manifest @ svc/Dockerfile", "uncovered-manifest @ infra/main.tf", "uncovered-manifest @ .github/actions/setup/action.yml")
	docker := ptest.MustFind(t, res, ruleUncovered, "svc/Dockerfile")
	if docker.Kind != core.KindConfig || docker.Severity != core.SeverityMedium || !strings.Contains(docker.Title, "svc/Dockerfile") ||
		!strings.Contains(docker.Remediation, "`package-ecosystem: \"docker\"` 와 `directory: \"/svc\"`") {
		t.Errorf("finding: %+v", docker)
	}
	terraform := ptest.MustFind(t, res, ruleUncovered, "infra/main.tf")
	for _, want := range []string{"`infra/main.tf`, `infra/vars.tf`", "`terraform` 또는 `opentofu`", "`/infra`"} {
		if !strings.Contains(terraform.Description, want) {
			t.Errorf("the description lacks %q:\n%s", want, terraform.Description)
		}
	}
	if res.Stats["covered"] != 2 || res.Stats["uncovered"] != 4 || res.Stats["undecided"] != 0 {
		t.Errorf("stats: %v", res.Stats)
	}
	// The fingerprint of a finding does not depend on how many files of the folder there are.
	again := run(t, map[string]string{
		configFile:      entries("package-ecosystem: npm\ndirectory: /"),
		"infra/main.tf": "", "infra/vars.tf": "", "infra/zz.tf": "",
	})
	if a, b := terraform.Fingerprint, ptest.MustFind(t, again, ruleUncovered, "infra/main.tf").Fingerprint; a == "" || a != b {
		t.Errorf("fingerprints %q and %q", a, b)
	}
	// A folder with many files: the first few are named, the rest counted.
	many := map[string]string{configFile: entries("package-ecosystem: npm\ndirectory: /")}
	for _, name := range []string{"a", "b", "c", "d", "e", "f"} {
		many["infra/"+name+".tf"] = ""
	}
	if d := ptest.MustFind(t, run(t, many), ruleUncovered, "infra/a.tf").Description; !strings.Contains(d, "`infra/d.tf` 외 2개") || strings.Contains(d, "infra/e.tf") {
		t.Errorf("description: %s", d)
	}
	// A manifest that the exclude-paths of its own entry leave out is not covered, and the finding says why.
	left := run(t, map[string]string{configFile: entries("package-ecosystem: docker\ndirectory: /\nexclude-paths: ['Dockerfile']"), "Dockerfile": "FROM scratch\n"})
	expect(t, left, "uncovered-manifest @ Dockerfile")
	if d := left.Findings[0].Description; !strings.Contains(d, "`exclude-paths`(`Dockerfile`)가 이 파일을 대상에서 빼요") {
		t.Errorf("description: %s", d)
	}
}

// The undecided cases are gaps at the manifest, each under its own id.
func TestUndecidedManifests(t *testing.T) {
	res := run(t, map[string]string{
		configFile: entries(
			"package-ecosystem: npm\ndirectory: /",
			"package-ecosystem: docker\ndirectory: /old\ntarget-branch: release",
			"package-ecosystem: docker\ndirectories: ['/apps/*']",
			"package-ecosystem: gomod\ndirectory: /svc\nexclude-paths: ['go.mod']",
		),
		"package.json":            "{}",
		"packages/a/package.json": "{}",
		"old/Dockerfile":          "FROM scratch\n",
		"apps/Dockerfile":         "FROM scratch\n",
		"apps/web/Dockerfile":     "FROM scratch\n",
		"svc/go.mod":              "module example.invalid/svc\n",
	})
	expect(t, res, "gap.indirect-coverage @ packages/a/package.json", "gap.target-branch @ old/Dockerfile",
		"gap.directory-pattern @ apps/Dockerfile", "gap.exclude-paths @ svc/go.mod")
	if got := ptest.MustFind(t, res, gapTarget, "old/Dockerfile").Description; !strings.Contains(got, "`target-branch: release`") || !strings.Contains(got, "보안 업데이트에 적용되지 않아요") {
		t.Errorf("description: %s", got)
	}
	if got := ptest.MustFind(t, res, gapReach, "packages/a").Description; !strings.Contains(got, reachWorkspace) {
		t.Errorf("description: %s", got)
	}
	if res.Stats["covered"] != 2 || res.Stats["undecided"] != 4 || res.Stats["uncovered"] != 0 {
		t.Errorf("stats: %v", res.Stats)
	}
	if ptest.CheckStatus(res, Updates.ID) == core.CheckPass {
		t.Error("the check passed although manifests are undecided")
	}
}

func TestConfigurationFindings(t *testing.T) {
	npm := entries("package-ecosystem: npm\ndirectory: /")
	files := func(configuration string) map[string]string {
		return map[string]string{"package.json": "{}", "svc/Dockerfile": "FROM scratch\n", configFile: configuration}
	}
	// A configuration that is not valid is reported, and what it covers is still worked out.
	res := run(t, files(strings.Replace(npm, "version: 2", "version: 1", 1)))
	expect(t, res, "config-invalid @ "+configFile, "uncovered-manifest @ svc/Dockerfile")
	if f := ptest.MustFind(t, res, ruleInvalid, configFile); f.Severity != core.SeverityHigh || f.Location.Line != 1 || f.Location.Resource != "version" {
		t.Errorf("finding: %+v", f)
	}
	// A file that is not evaluated: one gap, and no word about the manifests.
	res = run(t, files(npm+"version: 2\n"))
	expect(t, res, "gap.config-unread @ "+configFile)
	if f := res.Findings[0]; f.Severity != core.SeverityHigh || f.Location.Line != 6 || !strings.Contains(f.Description, "`version`") || !strings.Contains(f.Description, "검사하지 못했어요") {
		t.Errorf("finding: %+v", f)
	}
	// Both names at once.
	both := files(npm)
	both[".github/dependabot.yaml"] = npm
	expect(t, run(t, both), "gap.config-unread @ .github/dependabot.yaml")
	// A file beyond what is read: secgate's bound for a configuration, and the engine's for any file.
	expect(t, run(t, files(npm+strings.Repeat("#", maxConfigBytes))), "gap.config-unread @ "+configFile)
	expect(t, run(t, files(npm+strings.Repeat("#", 8<<20))), "gap.config-unread @ "+configFile)
	// A configuration that secgate's own configuration puts out of scope is not read, and that is said.
	res = ptest.Run(t, New(), layout(t, files(npm)), "version: 1\nexclude:\n  - .github/dependabot.yml\n")
	expect(t, res, "gap.config-unread @ "+configFile)
	// An ecosystem the catalogue does not have: the entry is a gap, and the manifests of its folder are
	// neither covered nor uncovered.
	res = run(t, files(entries("package-ecosystem: npm\ndirectory: /", "package-ecosystem: container\ndirectory: /svc")))
	expect(t, res, "gap.ecosystem-unknown @ "+configFile)
	if f := res.Findings[0]; f.Severity != core.SeverityHigh || !strings.Contains(f.Description, `"container"`) || !strings.Contains(f.Description, "github-actions") {
		t.Errorf("finding: %+v", f)
	}
	if len(res.Notes) == 0 || !strings.Contains(strings.Join(res.Notes, "\n"), "매니페스트 1개") {
		t.Errorf("notes: %v", res.Notes)
	}
	// Registries: said once, low, and nothing of what is written there is repeated.
	res = run(t, files("version: 2\nregistries:\n  internal:\n    type: npm-registry\n    url: https://registry.example.invalid\n    token: not-a-real-token-0123456789\n"+
		"updates:\n  - package-ecosystem: npm\n    directory: /\n    schedule: {interval: daily}\n    registries: [internal, missing-registry-name]\n  - package-ecosystem: docker\n    directory: /svc\n    schedule: {interval: daily}\n    registries: '*'\n"))
	expect(t, res, "gap.registries @ "+configFile, "gap.config-ambiguous @ "+configFile)
	for _, f := range res.Findings {
		for _, secret := range []string{"not-a-real-token", "registry.example.invalid", "missing-registry-name"} {
			if strings.Contains(f.Title+f.Description+f.Remediation+f.Evidence+f.Anchor, secret) {
				t.Errorf("finding %s repeats %q from the registries", f.ID, secret)
			}
		}
	}
	if f := ptest.MustFind(t, res, gapRegistries, configFile); f.Severity != core.SeverityLow || f.Location.Line != 2 {
		t.Errorf("finding: %+v", f)
	}
	// An entry that asks for every registry, in a file that defines none: the same limit, said at the entry.
	res = run(t, files(entries("package-ecosystem: npm\ndirectory: /", "package-ecosystem: docker\ndirectory: /svc\nregistries: \"*\"")))
	expect(t, res, "gap.registries @ "+configFile)
	if f := res.Findings[0]; f.Location.Line < 6 {
		t.Errorf("finding: %+v", f)
	}
}

// switches reads a configuration with one entry and lists what its options switch off, as "id key".
func switches(t *testing.T, ecosystem, options string) []string {
	t.Helper()
	cfg, problems := read(entries("package-ecosystem: " + ecosystem + "\ndirectory: /\n" + options))
	if cfg == nil || len(problems) != 0 {
		t.Fatalf("the configuration is not valid: %v\n%s", noted(problems), options)
	}
	var out []string
	for _, f := range switchedOff(cfg) {
		out = append(out, f.ID+" "+f.Anchor[strings.LastIndex(f.Anchor, "|")+1:])
		if f.Location.Path != configFile || f.Location.Line < 3 || f.Location.Resource != "updates[0]" || !clean(f.Title+f.Description+f.Remediation) {
			t.Errorf("finding %+v", f)
		}
	}
	return out
}

// Entries that are there and open no pull requests — and entries that only narrow what is updated.
func TestSwitchedOff(t *testing.T) {
	for _, c := range []struct {
		name, ecosystem, options string
		want                     []string
	}{
		{"a limit of zero", "npm", "open-pull-requests-limit: 0", []string{"updates-disabled.pull-request-limit limit"}},
		{"a limit of zero written in another base", "npm", "open-pull-requests-limit: 0x0", []string{"updates-disabled.pull-request-limit limit"}},
		{"a limit of one", "npm", "open-pull-requests-limit: 1", nil},
		{"a limit of ten", "npm", "open-pull-requests-limit: 10", nil},
		{"no options", "npm", "labels: [deps]", nil},

		{"every dependency ignored", "npm", "ignore: [{dependency-name: '*'}]", []string{"updates-disabled.ignore whole"}},
		{"every dependency ignored, with two stars", "npm", "ignore: [{dependency-name: lodash}, {dependency-name: '**'}]", []string{"updates-disabled.ignore whole"}},
		{"one dependency ignored", "npm", "ignore: [{dependency-name: lodash}]", nil},
		{"a family of dependencies ignored", "npm", "ignore: [{dependency-name: '@types/*'}, {dependency-name: 'a*'}]", nil},
		{"major updates of every dependency ignored", "npm", "ignore: [{dependency-name: '*', update-types: ['version-update:semver-major']}]", nil},
		{"two of three levels ignored", "npm", "ignore: [{dependency-name: '*', update-types: ['version-update:semver-major', 'version-update:semver-minor']}]", nil},
		{"all three levels ignored", "npm", "ignore: [{dependency-name: '*', update-types: ['version-update:semver-major', 'version-update:semver-minor', 'version-update:semver-patch']}]", []string{"updates-disabled.ignore levels"}},
		{"all three levels ignored, in two rules", "npm", "ignore: [{dependency-name: '*', update-types: ['version-update:semver-major']}, {dependency-name: '*', update-types: ['version-update:semver-patch', 'version-update:semver-minor']}]", []string{"updates-disabled.ignore levels"}},
		{"all three levels of one dependency ignored", "npm", "ignore: [{dependency-name: lodash, update-types: ['version-update:semver-major', 'version-update:semver-minor', 'version-update:semver-patch']}]", nil},
		{"versions of every dependency ignored", "npm", "ignore: [{dependency-name: '*', versions: ['>= 0']}]", []string{"gap.updates-undecided versions"}},
		{"all three levels of every dependency, in a rule that also names versions", "npm", "ignore: [{dependency-name: '*', versions: ['>= 0'], update-types: ['version-update:semver-major', 'version-update:semver-minor', 'version-update:semver-patch']}]", []string{"gap.updates-undecided versions"}},
		{"two levels in one rule, the third in a rule that also names versions", "npm", "ignore: [{dependency-name: '*', update-types: ['version-update:semver-major', 'version-update:semver-minor']}, {dependency-name: '*', versions: ['1.x'], update-types: ['version-update:semver-patch']}]", []string{"gap.updates-undecided versions"}},
		{"versions of one dependency ignored", "npm", "ignore: [{dependency-name: lodash, versions: ['4.x']}]", nil},
		{"a rule without a name", "npm", "ignore: [{update-types: ['version-update:semver-major']}]", []string{"gap.updates-undecided nameless"}},
		{"a rule with an empty name", "npm", "ignore: [{dependency-name: '', versions: ['1']}]", []string{"gap.updates-undecided nameless"}},
		{"allowed by name, beside an ignore rule with an empty name: the rule is undecided, the allow list is not called empty", "npm", "allow: [{dependency-name: express}]\nignore: [{dependency-name: ''}]", []string{"gap.updates-undecided nameless"}},

		{"an empty allow list", "npm", "allow: []", []string{"gap.updates-undecided allow-empty"}},
		{"allowed and ignored by name", "npm", "allow: [{dependency-name: express}, {dependency-name: react}]\nignore: [{dependency-name: express}, {dependency-name: 're*'}]", []string{"updates-disabled.allow allow"}},
		{"allowed by a pattern that is ignored as written", "npm", "allow: [{dependency-name: '@types/*'}]\nignore: [{dependency-name: '@types/*'}]", []string{"updates-disabled.allow allow"}},
		{"allowed by a pattern wider than what is ignored", "npm", "allow: [{dependency-name: '@types/*'}]\nignore: [{dependency-name: '@types/node'}]", nil},
		{"allowed by a pattern narrower than what is ignored: not decided by comparing patterns", "npm", "allow: [{dependency-name: 'ab*'}]\nignore: [{dependency-name: 'a*'}]", nil},
		{"one of two allowed names is ignored", "npm", "allow: [{dependency-name: express}, {dependency-name: react}]\nignore: [{dependency-name: express}]", nil},
		{"allowed, and ignored for some versions only", "npm", "allow: [{dependency-name: express}]\nignore: [{dependency-name: express, versions: ['4.x']}]", nil},
		{"allowed, and ignored for major updates only", "npm", "allow: [{dependency-name: express}]\nignore: [{dependency-name: express, update-types: ['version-update:semver-major']}]", nil},
		{"allowed under a name that differs in case", "npm", "allow: [{dependency-name: Express}]\nignore: [{dependency-name: express}]", nil},
		{"allowed by name, everything ignored: said once", "npm", "allow: [{dependency-name: express}]\nignore: [{dependency-name: '*'}]", []string{"updates-disabled.ignore whole"}},
		{"allowed by type", "npm", "allow: [{dependency-type: production}]\nignore: [{dependency-name: express}]", nil},
		{"a type the documentation does not name for the ecosystem", "npm", "allow: [{dependency-type: indirect}]", []string{"gap.updates-undecided allow-type"}},
		{"the same type where it is named", "pip", "allow: [{dependency-type: indirect}]", nil},
		{"production for an ecosystem that is not named", "gomod", "allow: [{dependency-type: production}]", []string{"gap.updates-undecided allow-type"}},
		{"production where it is named", "maven", "allow: [{dependency-type: production}]", nil},
		{"a type for all ecosystems", "gomod", "allow: [{dependency-type: direct}, {dependency-type: all}]", nil},
		{"an unsupported type beside a rule that admits something", "npm", "allow: [{dependency-type: indirect}, {dependency-name: express}]", nil},
	} {
		if got := switches(t, c.ecosystem, c.options); !slices.Equal(got, c.want) {
			t.Errorf("%s: %v, want %v\n%s", c.name, got, c.want, c.options)
		}
	}
	// What a finding says about the two kinds of update.
	cfg, _ := read(entries("package-ecosystem: npm\ndirectories: [/, /web]\nopen-pull-requests-limit: 0\nignore: [{dependency-name: '*'}]"))
	found := switchedOff(cfg)
	if len(found) != 2 {
		t.Fatalf("%d findings", len(found))
	}
	limit, ignore := found[0], found[1]
	for _, want := range []string{"버전 업데이트가 꺼져요", "보안 업데이트는 이 옵션의 영향을 받지 않아요", "10개", "1번째 `updates` 항목", "`/`, `/web`"} {
		if !strings.Contains(limit.Description, want) {
			t.Errorf("the description of the limit lacks %q:\n%s", want, limit.Description)
		}
	}
	for _, want := range []string{"버전 업데이트 PR이 만들어지지 않아요", "자료가 서로 달라요", "ignore_condition.rb", "판단하지 못했어요"} {
		if !strings.Contains(ignore.Description, want) {
			t.Errorf("the description of the ignore rule lacks %q:\n%s", want, ignore.Description)
		}
	}
	if limit.Severity != core.SeverityMedium || limit.Kind != core.KindConfig || limit.Location.Line != 5 || !strings.Contains(limit.Title, "(npm, / /web)") {
		t.Errorf("finding: %+v", limit)
	}
	// A title names two folders of an entry at most.
	cfg, _ = read(entries("package-ecosystem: npm\ndirectories: [/, /a, /b, /c]\nopen-pull-requests-limit: 0"))
	if found := switchedOff(cfg); len(found) != 1 || !strings.Contains(found[0].Title, "(npm, / /a …)") || strings.Contains(found[0].Title, "/b") {
		t.Errorf("title: %+v", found)
	}
	// An entry without an ecosystem says nothing here: it is invalid, and reported as that.
	cfg, _ = read(entries("directory: /\nopen-pull-requests-limit: 0"))
	if found := switchedOff(cfg); len(found) != 0 {
		t.Errorf("an entry without an ecosystem: %d findings", len(found))
	}
	// Through the engine.
	res := run(t, map[string]string{"package.json": "{}", configFile: entries("package-ecosystem: npm\ndirectory: /\nopen-pull-requests-limit: 0\nallow: []")})
	expect(t, res, "updates-disabled.pull-request-limit @ "+configFile, "gap.updates-undecided @ "+configFile)
}

func TestLockFiles(t *testing.T) {
	covered := entries("package-ecosystem: npm\ndirectory: /", "package-ecosystem: nuget\ndirectory: /src/App")
	for _, c := range []struct {
		name  string
		files map[string]string
		want  []string
	}{
		{"a lock file beside its manifest", map[string]string{"package.json": "{}", "package-lock.json": "{}", "yarn.lock": ""}, nil},
		{"a lock file on its own", map[string]string{"package.json": "{}", "tools/package-lock.json": "{}"}, []string{"gap.manifest-unmapped @ tools/package-lock.json"}},
		{"a lock file beside a manifest of another ecosystem", map[string]string{"package.json": "{}", "Cargo.lock": ""}, []string{"gap.manifest-unmapped @ Cargo.lock"}},
		{"a format without an ecosystem", map[string]string{"package.json": "{}", "ios/Podfile.lock": "PODS:\n", "conan.lock": "{}"}, []string{"gap.manifest-unmapped @ ios/Podfile.lock", "gap.manifest-unmapped @ conan.lock"}},
		{"central package versions above the project", map[string]string{"package.json": "{}", "Directory.Packages.props": "<Project/>", "src/App/App.csproj": "<Project/>"}, nil},
		{"central package versions without a project", map[string]string{"package.json": "{}", "Directory.Packages.props": "<Project/>"}, []string{"gap.manifest-unmapped @ Directory.Packages.props"}},
		{"central package versions beside, not above, the project", map[string]string{"package.json": "{}", "src/App/App.csproj": "<Project/>", "src/Lib/Directory.Packages.props": "<Project/>"}, []string{"gap.manifest-unmapped @ src/Lib/Directory.Packages.props"}},
		{"a lock file above its manifest", map[string]string{"package.json": "{}", "src/App/App.csproj": "<Project/>", "src/packages.lock.json": "{}"}, []string{"gap.manifest-unmapped @ src/packages.lock.json"}},
		{"what a build writes", map[string]string{"package.json": "{}", "bin/app.deps.json": "{}"}, nil},
	} {
		c.files[configFile] = covered
		t.Run(c.name, func(t *testing.T) { expect(t, run(t, c.files), c.want...) })
	}
	res := run(t, map[string]string{"package.json": "{}", configFile: covered, "ios/Podfile.lock": "", "tools/package-lock.json": "{}"})
	if d := ptest.MustFind(t, res, gapUnmapped, "Podfile.lock").Description; !strings.Contains(d, "생태계가 없어요") {
		t.Errorf("description: %s", d)
	}
	if d := ptest.MustFind(t, res, gapUnmapped, "package-lock.json").Description; !strings.Contains(d, "`npm`") || !strings.Contains(d, "같은 폴더에") {
		t.Errorf("description: %s", d)
	}
}

func TestRenovate(t *testing.T) {
	npm := entries("package-ecosystem: npm\ndirectory: /")
	// The places Renovate's documentation lists, written out: the test must not follow the list it checks.
	names := []string{"renovate.json", "renovate.jsonc", "renovate.json5", ".github/renovate.json", ".github/renovate.jsonc", ".github/renovate.json5",
		".gitlab/renovate.json", ".gitlab/renovate.jsonc", ".gitlab/renovate.json5", ".renovaterc", ".renovaterc.json", ".renovaterc.jsonc", ".renovaterc.json5"}
	if !slices.Equal(names, renovateNames) {
		t.Errorf("the list of names is %v", renovateNames)
	}
	for _, name := range names {
		res := run(t, map[string]string{"package.json": "{}", configFile: npm, name: "{}"})
		expect(t, res, "gap.renovate @ "+name)
		if f := res.Findings[0]; f.Severity != core.SeverityLow || !strings.Contains(f.Title, name) || !strings.Contains(f.Description, "검사하지 않았어요") {
			t.Errorf("%s: %+v", name, f)
		}
	}
	// Said once, however many files there are; and with it what the other findings are worth.
	res := run(t, map[string]string{"package.json": "{}", "renovate.json": "{}", ".github/renovate.json5": "{}", ".renovaterc": "{}"})
	expect(t, res, "gap.renovate @ .github/renovate.json5", "no-config @ "+configFile)
	if d := ptest.MustFind(t, res, ruleNoConfig, "").Description; !strings.Contains(d, "Renovate") {
		t.Errorf("the finding about the missing configuration does not mention Renovate: %s", d)
	}
	if d := ptest.MustFind(t, res, gapRenovate, "").Description; !strings.Contains(d, "`.renovaterc`") || !strings.Contains(d, "`renovate.json`") {
		t.Errorf("the finding does not name the files: %s", d)
	}
	// Not a place Renovate reads.
	ptest.MustBeClean(t, run(t, map[string]string{"package.json": "{}", configFile: npm, "docs/renovate.json": "{}", "renovate.yaml": "", "config/.renovaterc": "{}"}))
}

// The findings of one rule are listed up to a bound, and the rest is counted.
func TestManyFindings(t *testing.T) {
	files := map[string]string{configFile: entries("package-ecosystem: npm\ndirectory: /")}
	for i := 0; i < maxListed+30; i++ {
		files[fmt.Sprintf("svc%03d/Dockerfile", i)] = "FROM scratch\n"
	}
	res := run(t, files)
	ptest.MustBeOK(t, res)
	if len(res.Findings) != maxListed+1 {
		t.Fatalf("%d findings, want %d and one that counts the rest", len(res.Findings), maxListed)
	}
	var rest *core.Finding
	for i := range res.Findings {
		if res.Findings[i].Anchor == "overflow" {
			rest = &res.Findings[i]
		}
	}
	if rest == nil || rest.ID != ruleUncovered || !strings.Contains(rest.Title, "30개") || rest.Location.Path != fmt.Sprintf("svc%03d/Dockerfile", maxListed) {
		t.Errorf("the finding that counts the rest: %+v", rest)
	}
	if res.Stats["uncovered"] != maxListed+30 {
		t.Errorf("stats: %v", res.Stats)
	}
}

// More manifests than are examined: the rest is reported as not examined.
func TestManifestLimit(t *testing.T) {
	old := maxManifests
	maxManifests = 3
	t.Cleanup(func() { maxManifests = old })
	files := map[string]string{configFile: entries("package-ecosystem: docker\ndirectories: ['**/*']")}
	for _, name := range []string{"a", "b", "c", "d", "e"} {
		files[name+"/Dockerfile"] = "FROM scratch\n"
	}
	res := run(t, files)
	expect(t, res, "gap.manifest-limit @ d/Dockerfile")
	if f := res.Findings[0]; !strings.Contains(f.Title, "2개") || f.Severity != core.SeverityMedium {
		t.Errorf("finding: %+v", f)
	}
	maxManifests = 5
	ptest.MustBeClean(t, run(t, files))
}

// Text from the tree is repeated without the characters that could change what a report looks like.
func TestTreeTextIsMadeSafe(t *testing.T) {
	odd := "sv\u202ec/Dockerfile"
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "sv\u202ec"), 0o755); err != nil {
		t.Skipf("this file system does not take the name: %v", err)
	}
	ptest.WriteFile(t, root, odd, "FROM scratch\n")
	ptest.WriteFile(t, root, configFile, "version: 2\nupdates:\n  - package-ecosystem: \"np\\e[31mm\\u202E\"\n    directory: \"/a`b\\nc\"\n    schedule: {interval: weekly}\n    \"od\\u2066d\\tkey\": 1\n    ignore: [{dependency-name: \"*\"}]\n")
	res := ptest.Run(t, New(), root, "")
	expect(t, res, "uncovered-manifest @ "+odd, "gap.ecosystem-unknown @ "+configFile, "config-invalid @ "+configFile, "updates-disabled.ignore @ "+configFile)
	for _, f := range res.Findings {
		for what, text := range map[string]string{"resource": f.Location.Resource, "anchor": f.Anchor} {
			if !clean(text) {
				t.Errorf("finding %s: the %s carries characters that do not belong in a report: %q", f.ID, what, text)
			}
		}
	}
	if f := ptest.MustFind(t, res, ruleUncovered, ""); !strings.Contains(f.Title, "sv?c/Dockerfile") {
		t.Errorf("title: %q", f.Title)
	}
	if f := ptest.MustFind(t, res, gapEcosystem, ""); !strings.Contains(f.Description, `"np?[31mm?"`) {
		t.Errorf("description: %q", f.Description)
	}
	// A long value is cut.
	long := strings.Repeat("x", 5000)
	res = run(t, map[string]string{"Dockerfile": "FROM scratch\n", configFile: entries("package-ecosystem: " + long + "\ndirectory: /" + long)})
	for _, f := range res.Findings {
		if strings.Contains(f.Title+f.Description+f.Remediation, strings.Repeat("x", maxShown+1)) || len(f.Anchor) > 200 {
			t.Errorf("finding %s repeats a long value in full", f.ID)
		}
	}
	// Two long values that differ only at their end still have two anchors; a short plain one is kept.
	if a, b := anchored(long+"a"), anchored(long+"b"); a == b || len(a) > 200 || !clean(a) {
		t.Errorf("anchors of two long values: %q and %q", a, b)
	}
	if got := anchored("npm|/|main"); got != "npm|/|main" {
		t.Errorf("a plain anchor became %q", got)
	}
	if a, b := anchored("a\u202eb"), anchored("a\u202ec"); a == b || !clean(a) || !strings.HasPrefix(a, "sha256:") {
		t.Errorf("anchors with characters that do not print: %q and %q", a, b)
	}
}

// Settings of the provider: there are none, and anything written there is an error.
func TestSettingsAreStrict(t *testing.T) {
	root := layout(t, map[string]string{"package.json": "{}"})
	res := ptest.Run(t, New(), root, "version: 1\nproviders:\n  dependabot:\n    renovate: true\n")
	ptest.MustFail(t, res, "renovate")
}

// What this provider does not examine, each with a control that shows the limit is where the documentation
// says it is. A test that starts to fail here means a gap was closed, or widened: the package documentation
// has to follow.
func TestKnownGaps(t *testing.T) {
	npm := entries("package-ecosystem: npm\ndirectory: /")
	with := func(files map[string]string) map[string]string {
		files["package.json"], files[configFile] = "{}", npm
		return files
	}
	t.Run("requirement files under a name of their own", func(t *testing.T) {
		ptest.MustBeClean(t, run(t, with(map[string]string{"deps/prod.txt": "requests==2.0.0\n", "deps/prod.in": "requests\n"})))
		expect(t, run(t, with(map[string]string{"deps/requirements.txt": "requests==2.0.0\n"})), "uncovered-manifest @ deps/requirements.txt")
	})
	t.Run("YAML files the docker and helm updaters read", func(t *testing.T) {
		ptest.MustBeClean(t, run(t, with(map[string]string{"k8s/deployment.yaml": "spec:\n  containers:\n    - image: example.invalid/app:1.0\n", "chart/values.yaml": "image:\n  tag: 1.0\n"})))
		expect(t, run(t, with(map[string]string{"k8s/Dockerfile": "FROM scratch\n", "chart/Chart.yaml": "name: x\n"})), "uncovered-manifest @ k8s/Dockerfile", "uncovered-manifest @ chart/Chart.yaml")
	})
	t.Run("files the docker updater takes by a word inside their name", func(t *testing.T) {
		ptest.MustBeClean(t, run(t, with(map[string]string{"build/mydockerfile.txt": "FROM scratch\n", "docs/about-dockerfiles.md": "x"})))
		expect(t, run(t, with(map[string]string{"build/Dockerfile.txt": "FROM scratch\n"})), "uncovered-manifest @ build/Dockerfile.txt")
	})
	t.Run("HCL files other than terragrunt.hcl", func(t *testing.T) {
		ptest.MustBeClean(t, run(t, with(map[string]string{"infra/root.hcl": "", "infra/.terraform.lock.hcl": ""})))
		expect(t, run(t, with(map[string]string{"infra/terragrunt.hcl": ""})), "uncovered-manifest @ infra/terragrunt.hcl")
	})
	t.Run("manifests of package managers the catalogue does not have", func(t *testing.T) {
		ptest.MustBeClean(t, run(t, with(map[string]string{"ios/Podfile": "", "c/conanfile.txt": "", "hs/stack.yaml": "", "Cartfile.resolved": ""})))
		expect(t, run(t, with(map[string]string{"ios/Podfile.lock": ""})), "gap.manifest-unmapped @ ios/Podfile.lock")
	})
	t.Run("Renovate configured inside package.json or under a name of its own", func(t *testing.T) {
		files := with(map[string]string{"config/renovate-bot.json": "{}"})
		files["package.json"] = `{"renovate": {"extends": ["config:recommended"]}}`
		ptest.MustBeClean(t, run(t, files))
		expect(t, run(t, with(map[string]string{"renovate.json": "{}"})), "gap.renovate @ renovate.json")
	})
	t.Run("references between manifests are not followed", func(t *testing.T) {
		files := with(map[string]string{"packages/a/package.json": "{}"})
		files["package.json"] = `{"workspaces": ["packages/*"]}`
		// A member of the workspace, which Dependabot reads through the entry for "/": not called covered,
		// not called uncovered.
		expect(t, run(t, files), "gap.indirect-coverage @ packages/a/package.json")
		files[configFile] = entries("package-ecosystem: npm\ndirectories: [/, /packages/a]")
		ptest.MustBeClean(t, run(t, files))
	})
	t.Run("a manifest is known by its name, not by what it holds", func(t *testing.T) {
		// A setup.cfg that only configures a linter is still what the pip updater reads.
		expect(t, run(t, with(map[string]string{"tools/setup.cfg": "[flake8]\nmax-line-length = 100\n"})), "uncovered-manifest @ tools/setup.cfg")
		ptest.MustBeClean(t, ptest.Run(t, New(), layout(t, with(map[string]string{"tools/setup.cfg": "[flake8]\n"})), "version: 1\nexclude:\n  - tools/setup.cfg\n"))
	})
	t.Run("an entry that names a folder without manifests", func(t *testing.T) {
		files := with(map[string]string{})
		files[configFile] = entries("package-ecosystem: npm\ndirectory: /", "package-ecosystem: docker\ndirectory: /nowhere")
		ptest.MustBeClean(t, run(t, files))
	})
	t.Run("workflows anywhere but in the folder at the top", func(t *testing.T) {
		ptest.MustBeClean(t, run(t, with(map[string]string{"examples/.github/workflows/ci.yml": "on: push\n", ".github/workflows/reusable/build.yml": "on: push\n"})))
		expect(t, run(t, with(map[string]string{".github/workflows/ci.yml": "on: push\n"})), "uncovered-manifest @ .github/workflows/ci.yml")
	})
	t.Run("what lies outside the examined scope", func(t *testing.T) {
		files := with(map[string]string{"third_party/lib/Dockerfile": "FROM scratch\n", "node_modules/x/Dockerfile": "FROM scratch\n"})
		// A folder tools fill is left out by its name (the tree of the test is not a Git repository) …
		res := run(t, files)
		expect(t, res, "uncovered-manifest @ third_party/lib/Dockerfile")
		if len(res.Notes) != 1 || !strings.Contains(res.Notes[0], "node_modules") {
			t.Errorf("notes: %v", res.Notes)
		}
		// … and third-party code only when the configuration of secgate says so.
		ptest.MustBeClean(t, ptest.Run(t, New(), layout(t, files), "version: 1\nexclude:\n  - third_party/**\n"))
	})
	t.Run("names that differ in letter case", func(t *testing.T) {
		if got := switches(t, "npm", "allow: [{dependency-name: Express}]\nignore: [{dependency-name: express}]"); got != nil {
			t.Errorf("reported %v", got)
		}
		if got := switches(t, "npm", "allow: [{dependency-name: express}]\nignore: [{dependency-name: express}]"); len(got) != 1 {
			t.Errorf("the control: reported %v", got)
		}
	})
	t.Run("options that narrow or delay updates without switching them off", func(t *testing.T) {
		if got := switches(t, "npm", "versioning-strategy: lockfile-only\ncooldown: {default-days: 90}\nallow: [{dependency-type: direct, update-types: ['version-update:semver-patch']}]\ngroups: {none: {patterns: []}}"); got != nil {
			t.Errorf("reported %v", got)
		}
	})
	t.Run("the values of options that do not decide what is covered", func(t *testing.T) {
		files := with(map[string]string{})
		files[configFile] = entries("package-ecosystem: npm\ndirectory: /\nlabels: 5\nassignees: someone\nmilestone: soon\nrebase-strategy: sometimes\ncommit-message: {prefix: [1]}\ncooldown: {default-days: many}\ngroups: {all: {patterns: 7}}")
		ptest.MustBeClean(t, run(t, files))
		files[configFile] = entries("package-ecosystem: npm\ndirectory: /\nvendor: 5")
		expect(t, run(t, files), "config-invalid @ "+configFile)
	})
	t.Run("a configuration that is a symbolic link", func(t *testing.T) {
		root := layout(t, map[string]string{"package.json": "{}", "ci/dependabot.yml": npm})
		if err := os.MkdirAll(filepath.Join(root, ".github"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(filepath.Join("..", "ci", "dependabot.yml"), filepath.Join(root, ".github", "dependabot.yml")); err != nil {
			t.Skipf("symbolic links cannot be made here: %v", err)
		}
		// Not followed, and said: the manifests are not called uncovered.
		expect(t, ptest.Run(t, New(), root, ""), "gap.config-unread @ "+configFile)
	})
}
