package dependabot

import (
	"encoding/base64"
	"fmt"
	"slices"
	"strings"
	"testing"
	"unicode"

	"github.com/seraphicness/secgate/internal/core"
)

// noted lists problems as "rule key where".
func noted(problems []problem) []string {
	out := make([]string, len(problems))
	for i, p := range problems {
		out[i] = strings.TrimSpace(p.rule + " " + p.key + " " + p.where)
	}
	return out
}

func read(text string) (*config, []problem) {
	return readConfig(configNames[0], []byte(text))
}

// Configurations the documented format allows: none of them is reported.
func TestConfigValid(t *testing.T) {
	for name, text := range map[string]string{
		"the smallest":                      "version: 2\nupdates:\n  - package-ecosystem: \"npm\"\n    directory: \"/\"\n    schedule:\n      interval: \"weekly\"\n",
		"no entries":                        "version: 2\nupdates: []\n",
		"windows line endings and comments": "# kept up to date\r\nversion: 2\r\nupdates:\r\n  - package-ecosystem: npm # the web app\r\n    directory: /\r\n    schedule:\r\n      interval: daily\r\n",
		"flow style":                        `{version: 2, updates: [{package-ecosystem: cargo, directory: /, schedule: {interval: monthly}}]}`,
		"every documented key of an entry": `version: 2
enable-beta-ecosystems: true
registries:
  internal:
    type: npm-registry
    url: https://registry.example.invalid
    token: ${{secrets.REGISTRY_TOKEN}}
updates:
  - package-ecosystem: npm
    directories: ["/", "/web", "/apps/*"]
    schedule: {interval: weekly, day: tuesday, time: "09:00", timezone: Asia/Seoul}
    allow:
      - dependency-type: production
      - dependency-name: "express*"
        update-types: ["version-update:semver-minor"]
    ignore:
      - dependency-name: lodash
        versions: ["4.x"]
      - dependency-name: "*"
        update-types: ["version-update:semver-major"]
    assignees: [octocat]
    commit-message: {prefix: deps, prefix-development: dev, include: scope}
    cooldown: {default-days: 5, semver-major-days: 30, semver-minor-days: 7, semver-patch-days: 3, include: ["*"], exclude: [a]}
    exclude-paths: ["vendor/**"]
    groups:
      production:
        applies-to: version-updates
        dependency-type: production
        patterns: ["*"]
        exclude-patterns: [x]
        update-types: [minor, patch]
        group-by: dependency-name
    insecure-external-code-execution: allow
    labels: [dependencies]
    milestone: 4
    open-pull-requests-limit: 10
    pull-request-branch-name: {separator: "-"}
    rebase-strategy: disabled
    registries: [internal]
    target-branch: main
    vendor: true
    versioning-strategy: lockfile-only
`,
		"a group of several ecosystems carries the schedule": `version: 2
multi-ecosystem-groups:
  infrastructure:
    schedule:
      interval: weekly
updates:
  - package-ecosystem: docker
    directory: /
    patterns: ["nginx", "redis"]
    multi-ecosystem-group: infrastructure
  - package-ecosystem: terraform
    directory: /
    patterns: ["aws"]
    multi-ecosystem-group: infrastructure
`,
		"cron with its expression":                          entries("package-ecosystem: npm\ndirectory: /\nschedule: {interval: cron, cronjob: '0 9 * * *'}"),
		"one folder, two ecosystems":                        entries("package-ecosystem: npm\ndirectory: /", "package-ecosystem: bun\ndirectory: /"),
		"one folder and ecosystem, two branches":            entries("package-ecosystem: npm\ndirectory: /", "package-ecosystem: npm\ndirectory: /\ntarget-branch: develop"),
		"folders that only share a beginning":               entries("package-ecosystem: npm\ndirectory: /app", "package-ecosystem: npm\ndirectory: /app2"),
		"all registries":                                    "version: 2\nregistries:\n  one: {type: git, url: https://example.invalid}\nupdates:\n  - package-ecosystem: npm\n    directory: /\n    schedule: {interval: daily}\n    registries: \"*\"\n",
		"a limit of zero is valid (and reported elsewhere)": entries("package-ecosystem: npm\ndirectory: /\nopen-pull-requests-limit: 0"),
		"quoted text that would be a number":                entries("package-ecosystem: npm\ndirectory: \"010\"\ntarget-branch: \"1.0\""),
		"an anchor nobody refers to":                        "version: 2\nupdates: &list []\n",
		"true in the words of YAML 1.1":                     entries("package-ecosystem: bundler\ndirectory: /\nvendor: oN"),
		"a folder whose name only looks like such a word":   entries("package-ecosystem: npm\ndirectory: /no", "package-ecosystem: docker\ndirectory: \"no\""),
	} {
		cfg, problems := read(text)
		if cfg == nil || len(problems) != 0 {
			t.Errorf("%s: reported %v", name, noted(problems))
		}
	}
}

// What the documented format does not allow (config-invalid), and what it leaves open (a gap). Each case
// names the one thing that is wrong.
func TestConfigProblems(t *testing.T) {
	top := func(lines string) string {
		return lines + entries("package-ecosystem: npm\ndirectory: /")[len("version: 2\n"):]
	}
	for _, c := range []struct{ name, text, want string }{
		{"no version", top(""), "config-invalid missing version"},
		{"version 1", top("version: 1\n"), "config-invalid value version"},
		{"version 3", top("version: 3\n"), "config-invalid value version"},
		{"version in words", top("version: two\n"), "config-invalid value version"},
		{"version without a value", top("version:\n"), "config-invalid value version"},
		{"version as text", top("version: \"2\"\n"), "gap.config-ambiguous type version"},
		{"version as a fraction", top("version: 2.0\n"), "gap.config-ambiguous type version"},
		{"no updates", "version: 2\n", "config-invalid missing updates"},
		{"updates is a mapping", "version: 2\nupdates: {package-ecosystem: npm}\n", "config-invalid shape updates"},
		{"updates without a value", "version: 2\nupdates:\n", "config-invalid shape updates"},
		{"an entry that is text", "version: 2\nupdates: [npm]\n", "config-invalid shape updates[0]"},
		{"the file is a list", "- version: 2\n", "config-invalid shape"},
		{"the file is one word", "dependabot\n", "config-invalid shape"},
		{"an unknown key at the top", top("version: 2\nupdate: []\n"), "config-invalid unknown-key update"},
		{"an unknown key in an entry", entries("package-ecosystem: npm\ndirectory: /\nreviewers: [octocat]"), "config-invalid unknown-key updates[0].reviewers"},
		{"a misspelt key in an entry", entries("package-ecosystem: npm\ndirectroy: /"), "config-invalid unknown-key updates[0].directroy"},
		{"a key only the schema knows", entries("package-ecosystem: npm\ndirectory: /\nname: web"), "gap.config-ambiguous schema-only updates[0].name"},
		{"no package-ecosystem", entries("directory: /"), "config-invalid missing updates[0].package-ecosystem"},
		{"an empty package-ecosystem", entries("package-ecosystem: \"\"\ndirectory: /"), "config-invalid shape updates[0].package-ecosystem"},
		{"a package-ecosystem that is a list", entries("package-ecosystem: [npm]\ndirectory: /"), "config-invalid shape updates[0].package-ecosystem"},
		{"an ecosystem the catalogue does not have", entries("package-ecosystem: pnpm\ndirectory: /"), "gap.ecosystem-unknown pnpm updates[0].package-ecosystem"},
		{"an ecosystem in capitals", entries("package-ecosystem: NPM\ndirectory: /"), "gap.ecosystem-unknown NPM updates[0].package-ecosystem"},
		{"neither directory nor directories", entries("package-ecosystem: npm"), "config-invalid missing updates[0].directory"},
		{"directory and directories together", entries("package-ecosystem: npm\ndirectory: /\ndirectories: [/web]"), "gap.config-ambiguous both updates[0].directories"},
		{"directory as a list", entries("package-ecosystem: npm\ndirectory: [/]"), "config-invalid shape updates[0].directory"},
		{"directories as text", entries("package-ecosystem: npm\ndirectories: /"), "config-invalid shape updates[0].directories"},
		{"directories without items", entries("package-ecosystem: npm\ndirectories: []"), "config-invalid empty updates[0].directories"},
		{"directories with a mapping in it", entries("package-ecosystem: npm\ndirectories: [{a: b}]"), "config-invalid item updates[0].directories"},
		{"no schedule", "version: 2\nupdates:\n  - package-ecosystem: npm\n    directory: /\n", "config-invalid missing updates[0].schedule"},
		{"schedule as text", entries("package-ecosystem: npm\ndirectory: /\nschedule: weekly"), "config-invalid shape updates[0].schedule"},
		{"schedule without interval", entries("package-ecosystem: npm\ndirectory: /\nschedule: {day: monday}"), "config-invalid missing updates[0].schedule.interval"},
		{"an interval that is not documented", entries("package-ecosystem: npm\ndirectory: /\nschedule: {interval: hourly}"), "config-invalid value updates[0].schedule.interval"},
		{"an interval in capitals", entries("package-ecosystem: npm\ndirectory: /\nschedule: {interval: Weekly}"), "config-invalid value updates[0].schedule.interval"},
		{"cron without cronjob", entries("package-ecosystem: npm\ndirectory: /\nschedule: {interval: cron}"), "config-invalid missing updates[0].schedule.cronjob"},
		{"a day that is not one", entries("package-ecosystem: npm\ndirectory: /\nschedule: {interval: weekly, day: someday}"), "config-invalid value updates[0].schedule.day"},
		{"an unknown key of schedule", entries("package-ecosystem: npm\ndirectory: /\nschedule: {interval: weekly, every: 2}"), "config-invalid unknown-key updates[0].schedule.every"},
		{"a member of a group without patterns", "version: 2\nmulti-ecosystem-groups:\n  infra:\n    schedule: {interval: weekly}\nupdates:\n  - package-ecosystem: docker\n    directory: /\n    multi-ecosystem-group: infra\n", "config-invalid missing updates[0].patterns"},
		{"a group that is not defined", "version: 2\nupdates:\n  - package-ecosystem: docker\n    directory: /\n    patterns: ['*']\n    multi-ecosystem-group: infra\n", "gap.config-ambiguous undefined updates[0].multi-ecosystem-group"},
		{"an empty group name", entries("package-ecosystem: npm\ndirectory: /\nmulti-ecosystem-group: \"\""), "config-invalid shape updates[0].multi-ecosystem-group"},
		{"multi-ecosystem-groups as a list", top("version: 2\nmulti-ecosystem-groups: [infra]\n"), "config-invalid shape multi-ecosystem-groups"},
		{"a group that is text", top("version: 2\nmulti-ecosystem-groups: {infra: weekly}\n"), "config-invalid shape:infra multi-ecosystem-groups"},
		{"two entries for one folder", entries("package-ecosystem: npm\ndirectory: /", "package-ecosystem: npm\ndirectory: /"), "config-invalid overlap:/ updates[1]"},
		{"two entries for one folder, spelt differently", entries("package-ecosystem: npm\ndirectory: /app", "package-ecosystem: npm\ndirectories: [app/]"), "config-invalid overlap:/app updates[1]"},
		{"two entries for one folder and branch", entries("package-ecosystem: npm\ndirectory: /\ntarget-branch: dev", "package-ecosystem: npm\ndirectory: /\ntarget-branch: dev"), "config-invalid overlap:/ updates[1]"},
		{"a limit in words", entries("package-ecosystem: npm\ndirectory: /\nopen-pull-requests-limit: five"), "config-invalid shape updates[0].open-pull-requests-limit"},
		{"a limit that is a list", entries("package-ecosystem: npm\ndirectory: /\nopen-pull-requests-limit: [1]"), "config-invalid shape updates[0].open-pull-requests-limit"},
		{"vendor that is neither true nor false", entries("package-ecosystem: bundler\ndirectory: /\nvendor: sometimes"), "config-invalid shape updates[0].vendor"},
		{"code execution: deny", entries("package-ecosystem: npm\ndirectory: /\ninsecure-external-code-execution: deny"), "gap.config-ambiguous deny updates[0].insecure-external-code-execution"},
		{"code execution: something else", entries("package-ecosystem: npm\ndirectory: /\ninsecure-external-code-execution: yes"), "config-invalid value updates[0].insecure-external-code-execution"},
		{"a versioning strategy that is not documented", entries("package-ecosystem: npm\ndirectory: /\nversioning-strategy: bump"), "config-invalid value updates[0].versioning-strategy"},
		{"ignore as a mapping", entries("package-ecosystem: npm\ndirectory: /\nignore: {dependency-name: x}"), "config-invalid shape updates[0].ignore"},
		{"an ignore rule that is text", entries("package-ecosystem: npm\ndirectory: /\nignore: [lodash]"), "config-invalid shape updates[0].ignore[0]"},
		{"an unknown key in an ignore rule", entries("package-ecosystem: npm\ndirectory: /\nignore: [{dependency-names: x}]"), "config-invalid unknown-key updates[0].ignore[0].dependency-names"},
		{"dependency-type in an ignore rule", entries("package-ecosystem: npm\ndirectory: /\nignore: [{dependency-name: x, dependency-type: direct}]"), "config-invalid unknown-key updates[0].ignore[0].dependency-type"},
		{"versions in an allow rule", entries("package-ecosystem: npm\ndirectory: /\nallow: [{dependency-name: x, versions: ['1']}]"), "config-invalid unknown-key updates[0].allow[0].versions"},
		{"a dependency-type that is not documented", entries("package-ecosystem: npm\ndirectory: /\nallow: [{dependency-type: transitive}]"), "config-invalid value updates[0].allow[0].dependency-type"},
		{"an update type that is not documented", entries("package-ecosystem: npm\ndirectory: /\nignore: [{dependency-name: x, update-types: ['version-update:semver-all']}]"), "config-invalid value:version-update:semver-all updates[0].ignore[0].update-types"},
		{"update-types as text", entries("package-ecosystem: npm\ndirectory: /\nignore: [{dependency-name: x, update-types: 'version-update:semver-major'}]"), "config-invalid shape updates[0].ignore[0].update-types"},
		{"a registry that is not defined", entries("package-ecosystem: npm\ndirectory: /\nregistries: [internal]"), "gap.config-ambiguous undefined updates[0].registries"},
		{"registries of an entry as a mapping", entries("package-ecosystem: npm\ndirectory: /\nregistries: {a: b}"), "config-invalid shape updates[0].registries"},
		{"registries of an entry as one name: the reference's sentence allows it, its examples do not show it", "version: 2\nregistries:\n  one: {type: git, url: https://example.invalid}\nupdates:\n  - package-ecosystem: npm\n    directory: /\n    schedule: {interval: daily}\n    registries: one\n", "gap.config-ambiguous scalar updates[0].registries"},
		{"registries of an entry without a value", entries("package-ecosystem: npm\ndirectory: /\nregistries: ~"), "config-invalid shape updates[0].registries"},
		{"version 2 in another spelling", top("version: 0x2\n"), "gap.config-ambiguous type version"},
		{"version 2 with a leading zero", top("version: 02\n"), "gap.config-ambiguous type version"},
		{"version 3 in another spelling", top("version: 0x3\n"), "config-invalid value version"},
		{"a limit written as text", entries("package-ecosystem: npm\ndirectory: /\nopen-pull-requests-limit: \"0\""), "config-invalid shape updates[0].open-pull-requests-limit"},
		{"a folder that a parser may read as true", entries("package-ecosystem: npm\ndirectory: tRue"), "gap.config-ambiguous untyped updates[0].directory"},
		{"a folder that a parser may read as false", entries("package-ecosystem: npm\ndirectory: Off"), "gap.config-ambiguous untyped updates[0].directory"},
		{"registries at the top as a list", top("version: 2\nregistries: [a]\n"), "config-invalid shape registries"},
		{"exclude-paths as text", entries("package-ecosystem: npm\ndirectory: /\nexclude-paths: vendor"), "config-invalid shape updates[0].exclude-paths"},
		{"exclude-paths with a mapping in it", entries("package-ecosystem: npm\ndirectory: /\nexclude-paths: [{a: b}]"), "config-invalid item updates[0].exclude-paths"},
		{"target-branch without a name", entries("package-ecosystem: npm\ndirectory: /\ntarget-branch: \"\""), "config-invalid shape updates[0].target-branch"},
		{"an unknown key of commit-message", entries("package-ecosystem: npm\ndirectory: /\ncommit-message: {suffix: x}"), "config-invalid unknown-key updates[0].commit-message.suffix"},
		{"commit-message as text", entries("package-ecosystem: npm\ndirectory: /\ncommit-message: deps"), "config-invalid shape updates[0].commit-message"},
		{"an unknown key of cooldown", entries("package-ecosystem: npm\ndirectory: /\ncooldown: {days: 3}"), "config-invalid unknown-key updates[0].cooldown.days"},
		{"an unknown key of pull-request-branch-name", entries("package-ecosystem: npm\ndirectory: /\npull-request-branch-name: {seperator: '-'}"), "config-invalid unknown-key updates[0].pull-request-branch-name.seperator"},
		{"an unknown key of a group", entries("package-ecosystem: npm\ndirectory: /\ngroups: {all: {pattern: ['*']}}"), "config-invalid unknown-key updates[0].groups.all.pattern"},
		{"groups as a list", entries("package-ecosystem: npm\ndirectory: /\ngroups: [all]"), "config-invalid shape updates[0].groups"},
		{"a folder that a parser may read as a number", entries("package-ecosystem: npm\ndirectory: 010"), "gap.config-ambiguous untyped updates[0].directory"},
		{"a folder in a list that a parser may read as a number", entries("package-ecosystem: npm\ndirectories: [1.0]"), "gap.config-ambiguous untyped updates[0].directories"},
		{"a branch that a parser may read as false", entries("package-ecosystem: npm\ndirectory: /\ntarget-branch: no"), "gap.config-ambiguous untyped updates[0].target-branch"},
		{"an alias", "version: 2\nupdates:\n  - &one {package-ecosystem: npm, directory: /, schedule: {interval: daily}}\n  - *one\n", "gap.config-ambiguous alias"},
	} {
		cfg, problems := read(c.text)
		got := noted(problems)
		if cfg == nil || !slices.Contains(got, c.want) {
			t.Errorf("%s: reported %v, want %q\n%s", c.name, got, c.want, c.text)
		}
	}
}

// Exactly what is wrong is reported, once, at its line.
func TestConfigProblemsAreExact(t *testing.T) {
	cfg, problems := read("version: 2\nupdates:\n  - package-ecosystem: npm\n    directory: /\n    schedule:\n      interval: hourly\n    reviewers: [a]\n")
	want := []string{"config-invalid unknown-key updates[0].reviewers", "config-invalid value updates[0].schedule.interval"}
	if got := noted(problems); cfg == nil || !slices.Equal(got, want) {
		t.Fatalf("reported %v, want %v", got, want)
	}
	if problems[0].line != 7 || problems[1].line != 6 {
		t.Errorf("lines %d and %d, want 7 and 6", problems[0].line, problems[1].line)
	}
	f := problemFinding(cfg.file, problems[0])
	if f.ID != ruleInvalid || f.Severity != core.SeverityHigh || f.Location.Path != configNames[0] || f.Location.Line != 7 || !strings.Contains(f.Description, "`reviewers`") {
		t.Errorf("finding: %+v", f)
	}
	// A cron interval with its expression, a group member with patterns and without a schedule, two entries
	// of one ecosystem for different folders: nothing.
	for _, text := range []string{
		entries("package-ecosystem: npm\ndirectory: /\nschedule: {interval: cron, cronjob: '0 0 * * *'}"),
		entries("package-ecosystem: npm\ndirectory: /a", "package-ecosystem: npm\ndirectories: ['/b', '/c']"),
		entries("package-ecosystem: npm\ndirectory: /a", "package-ecosystem: npm\ndirectories: ['/*']"),
		entries("package-ecosystem: npm\ndirectories: ['/a', '/a/', 'a']"),
	} {
		if _, problems := read(text); len(problems) != 0 {
			t.Errorf("reported %v for\n%s", noted(problems), text)
		}
	}
}

// What an entry says is read as written.
func TestEntryIsRead(t *testing.T) {
	cfg, problems := read(`version: 2
updates:
  - package-ecosystem: npm
    directories: ["/", "/apps/*"]
    directory: /extra
    schedule: {interval: weekly}
    target-branch: develop
    exclude-paths: ["vendor/**", docs]
    open-pull-requests-limit: 0
    ignore:
      - dependency-name: "*"
        update-types: ["version-update:semver-major", "version-update:semver-minor"]
      - dependency-name: lodash
        versions: ["4.x"]
      - versions: []
    allow:
      - dependency-type: production
  - package-ecosystem: mystery
    directory: /
    schedule: {interval: daily}
    open-pull-requests-limit: 0x0
    allow: []
`)
	if cfg == nil || len(cfg.entries) != 2 {
		t.Fatalf("entries: %+v, problems %v", cfg, noted(problems))
	}
	e := cfg.entries[0]
	var dirs []string
	for _, spec := range e.dirs {
		dirs = append(dirs, fmt.Sprintf("%s list=%v", spec.raw, spec.list))
	}
	if e.ecosystem != "npm" || e.known == nil || e.known.value != "npm" || e.index != 0 || e.line != 3 ||
		!slices.Equal(dirs, []string{"/extra list=false", "/ list=true", "/apps/* list=true"}) ||
		!e.hasTarget || e.targetBranch != "develop" || !slices.Equal(e.excludePaths, []string{"vendor/**", "docs"}) || e.excludeUnread ||
		e.limit == nil || *e.limit != 0 || e.limitLine != 9 || !e.allowSet || e.allowEmpty || len(e.allow) != 1 || e.allow[0].depType != "production" {
		t.Errorf("first entry: %+v, folders %v", e, dirs)
	}
	if len(e.ignore) != 3 || !e.ignore[0].hasName || e.ignore[0].name != "*" || len(e.ignore[0].updateTypes) != 2 || e.ignore[0].versions ||
		!e.ignore[1].versions || e.ignore[1].name != "lodash" || e.ignore[2].hasName || e.ignore[2].versions {
		t.Errorf("ignore rules: %+v", e.ignore)
	}
	other := cfg.entries[1]
	if other.ecosystem != "mystery" || other.known != nil || other.limit == nil || *other.limit != 0 || !other.allowSet || !other.allowEmpty || other.hasTarget {
		t.Errorf("second entry: %+v", other)
	}
}

// Aliases and merge keys are resolved, and the file is reported once for using them: whether GitHub resolves
// them is not documented (the open-source parser refuses them, testdata/ruby/yaml.tsv).
func TestAliasesAreResolved(t *testing.T) {
	cfg, problems := read(`version: 2
updates:
  - &base
    package-ecosystem: npm
    directory: /
    schedule: &weekly {interval: weekly}
    ignore: &pins
      - dependency-name: "*"
  - <<: *base
    directory: /web
  - package-ecosystem: docker
    directory: /
    schedule: *weekly
    ignore: *pins
  - <<: [*base, {open-pull-requests-limit: 0, directory: /ignored}]
    directory: /api
`)
	if got := noted(problems); !slices.Equal(got, []string{"gap.config-ambiguous alias"}) {
		t.Fatalf("reported %v", got)
	}
	var got []string
	for _, e := range cfg.entries {
		limit := "-"
		if e.limit != nil {
			limit = fmt.Sprint(*e.limit)
		}
		got = append(got, fmt.Sprintf("%s %s ignore=%d limit=%s", e.ecosystem, e.dirs[0].raw, len(e.ignore), limit))
	}
	want := []string{"npm / ignore=1 limit=-", "npm /web ignore=1 limit=-", "docker / ignore=1 limit=-", "npm /api ignore=1 limit=0"}
	if !slices.Equal(got, want) {
		t.Errorf("entries %v, want %v", got, want)
	}
	// A key of the mapping itself wins over a merged one, wherever it is read.
	// Here the merged interval would ask for a cronjob that the mapping's own interval does not need.
	_, own := read("version: 2\nupdates:\n  - package-ecosystem: npm\n    directory: /\n    schedule: {<<: &c {interval: cron}, interval: weekly}\n")
	if got := noted(own); !slices.Equal(got, []string{"gap.config-ambiguous alias"}) {
		t.Errorf("a merged interval was read in place of the mapping's own: reported %v", got)
	}
	// And the other way round: the merged key is used where the mapping has none.
	_, merged := read("version: 2\nupdates:\n  - package-ecosystem: npm\n    directory: /\n    schedule: {<<: &d {interval: hourly}}\n")
	if got := noted(merged); !slices.Contains(got, "config-invalid value updates[0].schedule.interval") {
		t.Errorf("a merged interval was not read: reported %v", got)
	}
	if problems[0].line != 9 {
		t.Errorf("the first alias is on line 9, reported on %d", problems[0].line)
	}
}

// Files that are not evaluated at all: the configuration is nil and one gap says why.
func TestConfigUnread(t *testing.T) {
	valid := "version: 2\nupdates: []\n"
	// The outermost list lies two levels below the document: maxDepth-1 lists reach the bound, one more passes it.
	nested := func(n int) string { return strings.Repeat("[", n) + strings.Repeat("]", n) }
	var wide, bomb strings.Builder
	wide.WriteString("version: 2\nupdates: []\nx:\n")
	for i := 0; i < maxNodes; i++ {
		wide.WriteString("- 1\n")
	}
	bomb.WriteString("version: 2\nx: &e {package-ecosystem: npm, directory: /, schedule: {interval: daily}, labels: [a], assignees: [b], milestone: 1, vendor: true, rebase-strategy: auto, allow: [{dependency-type: all}], ignore: [{dependency-name: a}]}\nupdates:\n")
	for i := 0; i < 40_000; i++ {
		bomb.WriteString("- *e\n")
	}
	for _, c := range []struct{ name, text, key string }{
		{"a key twice at the top", "version: 2\nversion: 3\nupdates: []\n", "duplicate"},
		{"a key twice in an entry", "version: 2\nupdates:\n  - package-ecosystem: npm\n    directory: /a\n    directory: /b\n", "duplicate"},
		{"a key twice, deep inside", "version: 2\nupdates:\n  - schedule: {interval: daily, interval: weekly}\n", "duplicate"},
		{"two documents", valid + "---\nversion: 2\nupdates: []\n", "documents"},
		{"a second document that is empty", valid + "---\n", "documents"},
		{"a byte order mark", "\ufeff" + valid, "bom"},
		{"UTF-16", "\xff\xfev\x00e\x00r\x00s\x00i\x00o\x00n\x00", "encoding"},
		{"bytes that are not UTF-8", "version: 2\nupdates: [] # \xc3\x28\n", "encoding"},
		{"a NUL byte", "version: 2\x00\nupdates: []\n", "encoding"},
		{"a tab for indentation", "version: 2\nupdates:\n\t- a\n", "syntax"},
		{"broken YAML", "version: 2\nupdates: [\n", "syntax"},
		{"a key that is a list", "version: 2\n? [a, b]\n: c\nupdates: []\n", "key"},
		{"nesting beyond the bound", "version: 2\nupdates: []\nx: " + nested(maxDepth) + "\n", "depth"},
		{"more values than the bound", wide.String(), "nodes"},
		{"more bytes than the bound", valid + strings.Repeat("#", maxConfigBytes), "size"},
		{"aliases that stand for more work than the bound", bomb.String(), "work"},
	} {
		cfg, problems := read(c.text)
		if cfg != nil || len(problems) != 1 || problems[0].rule != gapUnread || problems[0].key != c.key {
			t.Errorf("%s: configuration %v, problems %v; want one gap.config-unread %s", c.name, cfg != nil, noted(problems), c.key)
			continue
		}
		if f := problemFinding(configNames[0], problems[0]); f.Severity != core.SeverityHigh || f.Kind != core.KindGap {
			t.Errorf("%s: finding %s %s", c.name, f.Severity, f.Kind)
		}
	}
	// The controls: as much as the bounds allow is read.
	for name, text := range map[string]string{
		"nesting at the bound":         "version: 2\nupdates: []\nx: " + nested(maxDepth-1) + "\n",
		"bytes at the bound":           valid + strings.Repeat("#", maxConfigBytes-len(valid)),
		"the same key in two mappings": "version: 2\nupdates:\n  - {package-ecosystem: npm, directory: /a, schedule: {interval: daily}}\n  - {package-ecosystem: npm, directory: /b, schedule: {interval: daily}}\n",
	} {
		if cfg, problems := read(text); cfg == nil {
			t.Errorf("%s: not read: %v", name, noted(problems))
		}
	}
	// A file without content is read, and found to lack what is required.
	for _, text := range []string{"", "\n\n", "# nothing yet\n", "---\n"} {
		cfg, problems := read(text)
		if cfg == nil || len(problems) == 0 || problems[0].rule != ruleInvalid {
			t.Errorf("empty file %q: %v", text, noted(problems))
		}
	}
}

// The problems of one file are bounded, and the bound is said.
func TestConfigProblemsAreBounded(t *testing.T) {
	var b strings.Builder
	b.WriteString("version: 2\nupdates: []\n")
	for i := 0; i < maxProblems+25; i++ {
		fmt.Fprintf(&b, "extra%d: 1\n", i)
	}
	cfg, problems := read(b.String())
	if cfg == nil || len(problems) != maxProblems+1 {
		t.Fatalf("%d problems, want %d and one that counts the rest", len(problems), maxProblems)
	}
	if last := problems[len(problems)-1]; last.key != "overflow" || last.rule != ruleInvalid || last.more != 25 {
		t.Errorf("the last problem: %+v", last)
	}
	// The problems that are not listed are counted under their own rule: a gap is not turned into a verdict.
	b.Reset()
	b.WriteString("version: 2\nextra: 1\nupdates:\n")
	for i := 0; i < maxProblems+7; i++ {
		fmt.Fprintf(&b, "  - package-ecosystem: unknown%d\n    directory: /\n    schedule: {interval: daily}\n", i)
	}
	cfg, problems = read(b.String())
	if cfg == nil || len(problems) != maxProblems+1 {
		t.Fatalf("%d problems, want %d and one that counts the rest", len(problems), maxProblems)
	}
	last := problems[len(problems)-1]
	if last.rule != gapEcosystem || last.more != 8 {
		t.Errorf("the last problem: %+v", last)
	}
	if f := problemFinding(configNames[0], last); f.ID != gapEcosystem || f.Kind != core.KindGap || !strings.Contains(f.Title, "8개") || f.Anchor != "overflow" {
		t.Errorf("its finding: %+v", f)
	}
}

// What Ruby's YAML.safe_load — the parser of the open-source updater — makes of some files is recorded in
// testdata/ruby/yaml.tsv. GitHub's own parser is not published; where the recorded parser refuses a file, or
// reads it in a way a reader of the file would not expect, secgate must not pass the file in silence.
func TestYAMLExperiment(t *testing.T) {
	want := map[string]string{
		"plain":            "",
		"crlf":             "",
		"anchor-only":      "",
		"duplicate-key":    "gap.config-unread duplicate",                           // Ruby: the later value wins, without a word
		"duplicate-nested": "gap.config-unread duplicate",                           // Ruby: the later value wins
		"alias":            "gap.config-ambiguous alias",                            // Ruby: refused (Psych::AliasesNotEnabled)
		"merge":            "gap.config-ambiguous alias",                            // Ruby: refused
		"bom":              "gap.config-unread bom",                                 // Ruby: reads {version: 2} and loses updates
		"two-docs":         "gap.config-unread documents",                           // Ruby: the first document only
		"tab-indent":       "gap.config-unread syntax",                              // Ruby: refused
		"float-version":    "gap.config-ambiguous type version",                     // Ruby: 2.0, a Float
		"string-version":   "gap.config-ambiguous type version",                     // Ruby: "2", a String
		"empty":            "config-invalid empty",                                  // Ruby: nil
		"comment-only":     "config-invalid empty",                                  // Ruby: nil
		"list-top":         "config-invalid shape",                                  // Ruby: an Array
		"yes-key":          "gap.config-ambiguous untyped updates[0].directory",     // Ruby: directory 8, limit 0, vendor true
		"date":             "config-invalid unknown-key updates[0].d",               // Ruby: refused (a Date)
		"symbol":           "config-invalid unknown-key updates[0].d",               // Ruby: refused (a Symbol)
		"updates-null":     "config-invalid shape updates",                          // Ruby: updates is nil
		"version-null":     "config-invalid value version",                          // Ruby: version is nil
		"no-key":           "gap.config-ambiguous untyped updates[0].target-branch", // Ruby: false, and directory 1.0
	}
	rows := lines(t, "ruby", "yaml.tsv")
	if len(rows) != len(want) {
		t.Errorf("the experiment has %d cases, this test %d", len(rows), len(want))
	}
	for _, row := range rows {
		name, outcome := row[0], row[2]
		text, err := base64.StdEncoding.DecodeString(row[1])
		if err != nil {
			t.Fatal(err)
		}
		expected, listed := want[name]
		if !listed {
			t.Errorf("case %q of the experiment has no expectation here", name)
			continue
		}
		_, problems := read(string(text))
		got := noted(problems)
		if expected == "" && len(got) != 0 {
			t.Errorf("%s: reported %v, want nothing (Ruby: %s)", name, got, outcome)
		}
		if expected != "" && !slices.Contains(got, expected) {
			t.Errorf("%s: reported %v, want %q (Ruby: %s)", name, got, expected, outcome)
		}
		if strings.HasPrefix(outcome, "error") && len(got) == 0 {
			t.Errorf("%s: Ruby refuses the file (%s) and secgate reports nothing", name, outcome)
		}
	}
	// The same file as the case "yes-key": the limit written as 0x0 is the number zero to both parsers.
	cfg, _ := read("version: 2\nupdates:\n  - vendor: yes\n    open-pull-requests-limit: 0x0\n    directory: 010\n")
	if e := cfg.entries[0]; e.limit == nil || *e.limit != 0 || e.dirs[0].raw != "010" {
		t.Errorf("yes-key: %+v", e)
	}
}

// clean reports whether text is fit for a finding: no control characters, none of the characters that reorder
// or hide text, no line break.
func clean(s string) bool {
	for _, r := range s {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || r == '\u2028' || r == '\u2029' || r == unicode.ReplacementChar {
			return false
		}
	}
	return true
}

func TestShown(t *testing.T) {
	for _, c := range []struct{ in, want string }{
		{"plain", "plain"},
		{"two\nlines\r\n", "two?lines??"},
		{"tab\there", "tab?here"},
		{"\x1b[31mred\x1b[0m", "?[31mred?[0m"},
		{"left\u202eright\u2066x\u200b", "left?right?x?"},
		{"a`b", "a'b"},
		{"wide\u00a0space\u3000", "wide space "},
		{"\xff\xfe", "??"},
		{"한글 경로/파일.yml", "한글 경로/파일.yml"},
		{"line\u2028sep", "line?sep"},
	} {
		if got := shown(c.in); got != c.want {
			t.Errorf("shown(%q) = %q, want %q", c.in, got, c.want)
		}
	}
	long := shown(strings.Repeat("가", 500))
	if n := len([]rune(long)); n != maxShown || !strings.HasSuffix(long, "…") {
		t.Errorf("a long value is shown with %d characters", n)
	}
	if exact := shown(strings.Repeat("a", maxShown-1)); exact != strings.Repeat("a", maxShown-1) {
		t.Errorf("a value of %d characters is cut", maxShown-1)
	}
	if quoted("") != "(빈 값)" || quoted("x`y") != `"x'y"` {
		t.Errorf("quoted: %q, %q", quoted(""), quoted("x`y"))
	}
}

func FuzzReadConfig(f *testing.F) {
	for _, seed := range []string{
		"version: 2\nupdates:\n  - package-ecosystem: \"npm\"\n    directory: \"/\"\n    schedule:\n      interval: \"weekly\"\n",
		"version: 2\nupdates:\n  - &base\n    package-ecosystem: npm\n    directory: /\n    schedule: {interval: weekly}\n  - <<: *base\n    directory: /web\n",
		"version: 2\nregistries:\n  a: {type: git, url: https://example.invalid}\nupdates:\n  - package-ecosystem: docker\n    directories: ['**/*', '/lib-*']\n    schedule: {interval: cron, cronjob: '0 0 * * *'}\n    exclude-paths: ['src/*', '*.lock']\n    registries: [a]\n",
		"version: 2\nupdates:\n  - package-ecosystem: pip\n    directory: /\n    schedule: {interval: daily}\n    open-pull-requests-limit: 0\n    ignore: [{dependency-name: '*'}]\n    allow: [{dependency-name: x}]\n    target-branch: dev\n",
		"version: 2\nmulti-ecosystem-groups:\n  g: {schedule: {interval: weekly}}\nupdates:\n  - package-ecosystem: terraform\n    directory: /\n    patterns: ['*']\n    multi-ecosystem-group: g\n",
		"version: 2\nversion: 3\n", "\ufeffversion: 2\n", "a: &a [*a]\n", "- 1\n- 2\n", "? [a]\n: b\n", "version: 2\nupdates:\n\t- x\n", "---\n---\n",
		"version: 2\nupdates:\n  - package-ecosystem: \"\x1b[31mnpm\u202e\"\n    directory: \"`\n\"\n", "{version: 2, updates: [{<<: {a: 1}}]}", "updates: [[[[[[[[[[]]]]]]]]]]\n",
		"version: 2\nupdates:\n  - package-ecosystem: github-actions\n    directory: .\n    schedule: {interval: weekly, day: monday}\n    allow: []\n    ignore: [{versions: ['1']}, {dependency-name: '*', versions: ['>0']}]\n",
	} {
		f.Add([]byte(seed))
	}
	manifests := []manifest{}
	for _, rel := range []string{"package.json", "web/package.json", "Dockerfile", ".github/workflows/ci.yml", "lib-x/Dockerfile", "requirements/base.txt", "infra/main.tf"} {
		manifests = append(manifests, manifest{rel: rel, claims: claims(rel)})
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		cfg, problems := readConfig(configNames[0], data)
		if cfg == nil && (len(problems) != 1 || problems[0].rule != gapUnread) {
			t.Fatalf("a file that was not read must say so, once: %v", noted(problems))
		}
		if len(problems) > maxProblems+1 {
			t.Fatalf("%d problems", len(problems))
		}
		check := func(what, text string) {
			if !clean(text) {
				t.Fatalf("%s carries characters that do not belong in a report: %q", what, text)
			}
		}
		for _, p := range problems {
			if _, rated := severities[p.rule]; !rated {
				t.Fatalf("problem with the unknown rule %q", p.rule)
			}
			found := problemFinding(configNames[0], p)
			check("title", found.Title)
			check("description", found.Description)
			check("resource", found.Location.Resource)
			if found.Location.Line < 0 {
				t.Fatalf("line %d", found.Location.Line)
			}
		}
		if cfg == nil {
			return
		}
		groups, _, err := assess(t.Context(), manifests, cfg.entries)
		if err != nil {
			t.Fatal(err)
		}
		for _, g := range groups {
			if g.state.why == whyUnknown {
				continue
			}
			found := groupFinding(cfg, g)
			check("title", found.Title)
			check("description", found.Description)
			check("remediation", found.Remediation)
		}
		for _, found := range switchedOff(cfg) {
			check("title", found.Title)
			check("description", found.Description)
			if _, rated := severities[found.ID]; !rated {
				t.Fatalf("finding with the unknown rule %q", found.ID)
			}
		}
	})
}
