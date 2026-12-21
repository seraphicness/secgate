package dependabot

import (
	"context"
	"path"
	"slices"
	"sort"
	"strings"
	"testing"
)

func TestCleanDir(t *testing.T) {
	for _, c := range []struct {
		raw, want string
		ok        bool
	}{
		{"/", "/", true},
		{"", "", false},
		{".", "/", true},
		{"./", "/", true},
		{"//", "/", true},
		{"/app", "/app", true},
		{"app", "/app", true},
		{"/app/", "/app", true},
		{"/./app//x/", "/app/x", true},
		{"app/../lib", "", false},
		{"/../x", "", false},
		{"/App", "/App", true},
		{"..", "", false},
		{"../x", "", false},
		{"a/../../b", "", false},
	} {
		got, ok := cleanDir(c.raw)
		if got != c.want || ok != c.ok {
			t.Errorf("cleanDir(%q) = %q, %v; want %q, %v", c.raw, got, ok, c.want, c.ok)
		}
	}
}

func TestMatchDir(t *testing.T) {
	for _, c := range []struct {
		raw  string
		list bool
		dir  string
		want match
	}{
		// "directory" is taken as written: a wildcard in it is a character of a name.
		{"/", false, "/", yes},
		{"/app", false, "/app", yes},
		{"app/", false, "/app", yes},
		{"/app", false, "/App", no},
		{"/app", false, "/app/sub", no},
		{"/app", false, "/", no},
		{"/lib-*", false, "/lib-x", no},
		{"/lib-*", false, "/lib-*", yes},
		{"../x", false, "/x", no},
		// An item of "directories" without a wildcard is a folder too.
		{"/app", true, "/app", yes},
		{"/app", true, "/app/sub", no},
		// Patterns.
		{"/lib-*", true, "/lib-x", yes},
		{"/lib-*", true, "/lib", no},
		{"/lib-*", true, "/lib-x/y", no},
		{"/lib-*", true, "/Lib-x", no},
		{"*", true, "/a", yes},
		{"*", true, "/.hidden", yes},
		{"*", true, "/a/b", no},
		{"*", true, "/", maybe},
		{"**", true, "/a", yes},
		{"**", true, "/a/b", no},
		{"**", true, "/", maybe},
		{"**/*", true, "/", yes},
		{"/**/*", true, "/", yes},
		{"**/*", true, "/a/b/c", yes},
		{"**/", true, "/a/b", yes},
		{"**/", true, "/", maybe},
		{"libs/*", true, "/libs/one", yes},
		{"libs/*", true, "/libs", maybe},
		{"libs/*", true, "/libs/two/deep", no},
		{"libs/*", true, "/other/one", no},
		{"libs/**/*", true, "/libs/two/deep", yes},
		{"libs/**", true, "/libs/two/deep", no},
		{"a/**/c", true, "/a/c", yes},
		{"a/**/c", true, "/a/b/c", yes},
		{"a/**/c", true, "/a/b", no},
		{"/apps/?", true, "/apps/a", yes},
		{"/apps/?", true, "/apps/ab", no},
		{"/apps/*/web", true, "/apps/one/web", yes},
		{"/apps/*/web", true, "/apps/web", maybe},
		{"./lib-*/", true, "/lib-y", yes},
		// What is not evaluated is undecided, whatever the folder.
		{"{a,libs}/*", true, "/a/b", maybe},
		{"{a,libs}/*", true, "/zzz", maybe},
		{"[al]*", true, "/zzz", maybe},
		{`lib\*`, true, "/lib-x", maybe},
		{"/a/../b*", true, "/b1", maybe},
		{"//abs/*", true, "/abs/x", maybe},
		{strings.Repeat("*/", 30) + "*", true, "/a", maybe},
		{strings.Repeat("a", 600) + "*", true, "/a", maybe},
	} {
		if got := matchDir(dirSpec{raw: c.raw, list: c.list}, c.dir); got != c.want {
			t.Errorf("matchDir(%q, list=%v, %q) = %d, want %d", c.raw, c.list, c.dir, got, c.want)
		}
	}
}

// The patterns of directories are expanded by Ruby's Dir.glob. testdata/ruby/dirglob.tsv holds what it gave
// back for some three hundred patterns in a small tree. matchDir may leave a folder undecided, but it must
// never say "covered" for a folder Ruby did not give back, nor "not covered" for one it did.
func TestMatchDirAgreesWithRuby(t *testing.T) {
	rows := lines(t, "ruby", "dirglob.tsv")
	if len(rows) < 250 || rows[0][0] != "#tree" {
		t.Fatalf("testdata/ruby/dirglob.tsv: %d rows", len(rows))
	}
	folders := []string{"/"}
	for _, name := range strings.Fields(rows[0][1]) {
		folders = append(folders, "/"+strings.TrimSuffix(name, "/"))
	}
	if len(folders) != 14 {
		t.Fatalf("the tree of the experiment has %d folders, not 14", len(folders))
	}
	counts := map[match]int{}
	patterns := 0
	for _, row := range rows[1:] {
		pattern := row[0]
		if !isPattern(pattern) {
			continue
		}
		patterns++
		given := make(map[string]bool)
		if len(row) > 1 {
			for _, name := range strings.Fields(row[1]) {
				given[path.Clean("/"+name)] = true
			}
		}
		for _, spelled := range []string{pattern, "/" + pattern} {
			for _, folder := range folders {
				got := matchDir(dirSpec{raw: spelled, list: true}, folder)
				counts[got]++
				if (got == yes && !given[folder]) || (got == no && given[folder]) {
					t.Errorf("matchDir(%q, %q) = %d, but Ruby gave back %v", spelled, folder, got, sortedKeys(given))
				}
			}
		}
	}
	// The answer is worth something only if most pairs are decided.
	if patterns < 150 || counts[yes] < 300 || counts[no] < 4000 || counts[maybe]*10 > counts[yes]+counts[no] {
		t.Errorf("%d patterns; decided yes %d, no %d, undecided %d", patterns, counts[yes], counts[no], counts[maybe])
	}
}

// fnmatch is a port of Ruby's File.fnmatch?. testdata/ruby/fnmatch.tsv holds Ruby's answers under the four
// sets of flags of file_filtering.rb for 1400 chosen pairs and some 6000 made by chance.
func TestFnmatchAgreesWithRuby(t *testing.T) {
	compared, matched := 0, 0
	for _, row := range lines(t, "ruby", "fnmatch.tsv") {
		if len(row) != 6 {
			t.Fatalf("row %v", row)
		}
		pattern, name := row[0], row[1]
		if patternUnsupported(pattern) {
			continue
		}
		compared++
		got := []bool{
			fnmatch(pattern, name, false, false), // FNM_EXTGLOB
			fnmatch(pattern, name, true, false),  // FNM_EXTGLOB|FNM_PATHNAME
			fnmatch(pattern, name, true, true),   // FNM_EXTGLOB|FNM_PATHNAME|FNM_DOTMATCH
			fnmatch(pattern, name, true, false),  // FNM_PATHNAME
		}
		for i, answer := range got {
			if answer {
				matched++
			}
			if want := row[2+i] == "1"; answer != want {
				t.Errorf("fnmatch(%q, %q) under flags %d = %v, Ruby says %v", pattern, name, i, answer, want)
			}
		}
	}
	if compared < 7000 || matched < 5000 {
		t.Errorf("compared %d pairs, %d answers were matches: the table is not what it was", compared, matched)
	}
}

// The documentation's own examples of exclude-paths ("Sample patterns that can be used", options reference).
func TestDocumentedExcludes(t *testing.T) {
	for _, c := range []struct {
		pattern, rel string
		want         bool
	}{
		{"docs/*.json", "docs/foo.json", true},
		{"docs/*.json", "docs/bar.json", true},
		{"docs/*.json", "docs/a/foo.json", false},
		{"*.lock", "Gemfile.lock", true},
		{"*.lock", "package.lock", true},
		{"*.lock", "sub/dir/foo.lock", true},
		{"*.lock", "foo.lock.txt", false},
		{"test/**", "test/foo.rb", true},
		{"test/**", "test/bar/baz.rb", true},
		{"test/**", "test/any/depth/file.txt", true},
		{"test/**", "src/test/foo.rb", false},
		{"config/settings.yml", "config/settings.yml", true},
		{"config/settings.yml", "config/settings.yaml", false},
		{"**/*.md", "README.md", true},
		{"**/*.md", "docs/guide.md", true},
		{"**/*.md", "any/depth/file.md", true},
		{"src/*", "src/main.rb", true},
		{"src/*", "src/app.js", true},
		{"src/*", "src/utils/helper.rb", false},
		{"hidden/.*", "hidden/.env", true},
		{"hidden/.*", "hidden/.secret", true},
		// From the example above the samples: a folder that is named, and a file.
		{"src/test/assets", "src/test/assets/x.json", true},
		{"src/test/assets", "src/test/assets2/x.json", false},
		{"vendor/**", "vendor/a/b.rb", true},
		{"src/*.js", "src/app.js", true},
		{"src/*.js", "src/lib/app.js", false},
		{"src/test/helper.js", "src/test/helper.js", true},
		{"/vendor/", "vendor/a", true},
		{"./vendor", "vendor/a", true},
		{"", "a", false},
		{"/", "a", false},
	} {
		if got := documentedExcludes(c.pattern, c.rel); got != c.want {
			t.Errorf("documentedExcludes(%q, %q) = %v, want %v", c.pattern, c.rel, got, c.want)
		}
	}
}

// The reading of the source: exclude_path? of file_filtering.rb. Where it differs from the documentation the
// row says so.
func TestSourceExcludes(t *testing.T) {
	for _, c := range []struct {
		pattern, rel string
		want         bool
	}{
		{"config/settings.yml", "config/settings.yml", true},
		{"src/test/assets", "src/test/assets/x.json", true},
		{"src/test/assets/", "src/test/assets/x.json", true},
		{"src/test/assets", "src/test/assets2/x.json", false},
		{"vendor/**", "vendor/a/b.rb", true},
		{"vendor/**", "vendor", true},
		{"vendor/**", "vendors/a", false},
		{"test/**", "src/test/foo.rb", false},
		{"**/*.md", "README.md", true},
		{"docs/*.json", "docs/foo.json", true},
		{"hidden/.*", "hidden/.env", true},
		// The documentation says "Does NOT match"; File.fnmatch? without FNM_PATHNAME lets "*" cross "/".
		{"src/*", "src/utils/helper.rb", true},
		{"docs/*.json", "docs/a/foo.json", true},
		// The documentation says "(in any directory)"; no set of flags lets "*.lock" start below a folder
		// when the folder's name is not part of what "*" takes — here it is, so it matches.
		{"*.lock", "sub/dir/foo.lock", true},
		{"*.lock", "foo.lock.txt", false},
		{"package.json", "sub/package.json", false},
		{"./vendor", "vendor/a", true},
	} {
		if got := sourceExcludes(c.pattern, c.rel); got != c.want {
			t.Errorf("sourceExcludes(%q, %q) = %v, want %v", c.pattern, c.rel, got, c.want)
		}
	}
}

func TestExcluded(t *testing.T) {
	for _, c := range []struct {
		patterns []string
		rel, dir string
		want     match
	}{
		{nil, "package.json", "/", no},
		{[]string{"docs/**"}, "package.json", "/", no},
		// Both readings, both kinds of path: left out.
		{[]string{"sub/package.json"}, "sub/package.json", "/", yes},
		{[]string{"sub/**"}, "sub/package.json", "/", yes},
		{[]string{"sub"}, "sub/deep/package.json", "/", yes},
		{[]string{"**/package.json"}, "sub/package.json", "/sub", yes},
		{[]string{"other", "**/package.json"}, "sub/package.json", "/sub", yes},
		// The readings disagree: "*" crossing "/" …
		{[]string{"src/*"}, "src/utils/package.json", "/", maybe},
		// … and the path being relative to the folder or to the top of the tree.
		{[]string{"package.json"}, "sub/package.json", "/sub", maybe},
		{[]string{"legacy/**"}, "apps/legacy/package.json", "/apps", maybe},
		{[]string{"apps/legacy/**"}, "apps/legacy/package.json", "/apps", maybe},
		// A pattern that is not evaluated leaves everything open that nothing else settles.
		{[]string{"{a,b}/**"}, "package.json", "/", maybe},
		{[]string{"[a-z]*"}, "package.json", "/", maybe},
		{[]string{`pack\age.json`}, "package.json", "/", maybe},
		{[]string{"{a,b}/**", "package.json"}, "package.json", "/", yes},
		{[]string{strings.Repeat("a", 600)}, "package.json", "/", maybe},
		{[]string{"**/**/**/**/x"}, "package.json", "/", no},
		{[]string{"**/**/**/**/package.json"}, "a/b/package.json", "/", yes},
	} {
		e := &entry{excludePaths: c.patterns}
		if got := excluded(e, c.rel, c.dir); got != c.want {
			t.Errorf("excluded(%q, %q, %q) = %d, want %d", c.patterns, c.rel, c.dir, got, c.want)
		}
	}
	if got := excluded(&entry{excludeUnread: true}, "package.json", "/"); got != maybe {
		t.Errorf("an exclude-paths that could not be read: %d, want undecided", got)
	}
	many := make([]string, maxExcludePatterns+1)
	for i := range many {
		many[i] = "nothing"
	}
	if got := excluded(&entry{excludePaths: many}, "package.json", "/"); got != maybe {
		t.Errorf("more patterns than are evaluated: %d, want undecided", got)
	}
	if got := excluded(&entry{excludePaths: many[:maxExcludePatterns]}, "package.json", "/"); got != no {
		t.Errorf("as many patterns as are evaluated: %d, want no", got)
	}
}

func TestWildcard(t *testing.T) {
	for _, c := range []struct {
		pattern, name string
		want          bool
	}{
		{"", "", true}, {"", "a", false}, {"a", "a", true}, {"a", "b", false}, {"a", "", false},
		{"*", "", true}, {"*", "abc", true}, {"*", ".", true}, {"?", "a", true}, {"?", "", false}, {"?", "ab", false},
		{"a*", "abc", true}, {"a*", "ba", false}, {"*c", "abc", true}, {"*c", "abcd", false},
		{"a*c", "abc", true}, {"a*c", "ac", true}, {"a*c", "abd", false}, {"a**c", "abbc", true},
		{"a?c", "abc", true}, {"a?c", "ac", false}, {"*a*b*", "xxaxxbxx", true}, {"*a*b*", "xxbxxaxx", false},
		{"lib-*", "lib-", true}, {"lib-*", "lib", false}, {"*.lock", "a.lock", true}, {"*.lock", "lock", false},
		{"한*", "한글", true}, {"?", "한", true},
	} {
		if got := wildcard(c.pattern, c.name); got != c.want {
			t.Errorf("wildcard(%q, %q) = %v, want %v", c.pattern, c.name, got, c.want)
		}
	}
}

func TestStarMatch(t *testing.T) {
	for _, c := range []struct {
		pattern, name string
		want          bool
	}{
		{"express", "express", true}, {"express", "express2", false}, {"*", "anything", true}, {"*", "", true},
		{"@types/*", "@types/node", true}, {"@types/*", "types/node", false}, {"*-loader", "css-loader", true},
		{"*-loader", "loader", false}, {"a*b*c", "a1b2c", true}, {"a*b*c", "a1c2b", false}, {"a*a", "a", false},
		{"a*a", "aa", true}, {"a?c", "abc", false}, {"a?c", "a?c", true}, {"**", "x", true},
	} {
		if got := starMatch(c.pattern, c.name); got != c.want {
			t.Errorf("starMatch(%q, %q) = %v, want %v", c.pattern, c.name, got, c.want)
		}
	}
}

// decide reads a configuration and judges files against it. It returns, for every file that is not covered,
// the id of the finding about it.
func decide(t *testing.T, text string, files ...string) map[string]string {
	t.Helper()
	cfg, problems := readConfig(configNames[0], []byte(text))
	if cfg == nil {
		t.Fatalf("the configuration was not read: %+v", problems)
	}
	var manifests []manifest
	sort.Strings(files)
	for _, rel := range files {
		found := claims(rel)
		if len(found) == 0 {
			t.Fatalf("%s is not a manifest", rel)
		}
		manifests = append(manifests, manifest{rel: rel, claims: found})
	}
	groups, count, err := assess(context.Background(), manifests, cfg.entries)
	if err != nil {
		t.Fatal(err)
	}
	out := make(map[string]string)
	for _, g := range groups {
		id := "unknown-ecosystem"
		if g.state.why != whyUnknown {
			f := groupFinding(cfg, g)
			id = f.ID
			if f.Location.Path != g.files[0] {
				t.Errorf("the finding about %v is at %q", g.files, f.Location.Path)
			}
		}
		for _, rel := range g.files {
			out[rel] = id
		}
	}
	if count.covered+count.uncovered+count.undecided != len(files) || count.covered != len(files)-len(out) {
		t.Errorf("the tally %+v does not add up to %d files, %d of them not covered", count, len(files), len(out))
	}
	return out
}

// entries writes a configuration from the bodies of its entries.
func entries(bodies ...string) string {
	var b strings.Builder
	b.WriteString("version: 2\nupdates:\n")
	for _, body := range bodies {
		lines := strings.Split(strings.TrimSpace(body), "\n")
		for i, line := range lines {
			if i == 0 {
				b.WriteString("  - " + strings.TrimSpace(line) + "\n")
			} else {
				b.WriteString("    " + strings.TrimSpace(line) + "\n")
			}
		}
		if !strings.Contains(body, "schedule") {
			b.WriteString("    schedule: {interval: weekly}\n")
		}
	}
	return b.String()
}

// What the configuration means for a manifest: covered, not covered, or one of the undecided cases.
func TestCoverage(t *testing.T) {
	const (
		uncovered = ruleUncovered
		covered   = ""
	)
	for _, c := range []struct {
		name string
		text string
		want map[string]string
	}{
		{"an entry for the folder covers the manifest",
			entries("package-ecosystem: npm\ndirectory: /", "package-ecosystem: docker\ndirectory: /svc"),
			map[string]string{"package.json": covered, "svc/Dockerfile": covered}},
		{"no entry of the ecosystem at all: not covered",
			entries("package-ecosystem: docker\ndirectory: /"),
			map[string]string{"package.json": uncovered, "web/package.json": uncovered, "Dockerfile": covered}},
		{"an updater that reads the named folder only: another folder is not covered",
			entries("package-ecosystem: docker\ndirectory: /"),
			map[string]string{"Dockerfile": covered, "svc/Dockerfile": uncovered, "svc/api/Dockerfile.dev": uncovered}},
		{"an updater that follows references: another folder is undecided",
			entries("package-ecosystem: npm\ndirectory: /"),
			map[string]string{"package.json": covered, "web/package.json": gapReach}},
		{"… also when the entry names a folder without a manifest",
			entries("package-ecosystem: cargo\ndirectory: /nowhere"),
			map[string]string{"Cargo.toml": gapReach}},
		{"either ecosystem that reads a manifest covers it",
			entries("package-ecosystem: bun\ndirectory: /", "package-ecosystem: opentofu\ndirectory: /infra", "package-ecosystem: uv\ndirectory: /py"),
			map[string]string{"package.json": covered, "infra/main.tf": covered, "infra/vars.tf": covered, "py/pyproject.toml": covered}},
		{"the folder is compared exactly, letter case included",
			entries("package-ecosystem: docker\ndirectory: /Svc"),
			map[string]string{"svc/Dockerfile": uncovered}},
		{"a folder written without its leading slash, or with a trailing one, is the same folder",
			entries("package-ecosystem: docker\ndirectory: svc/", "package-ecosystem: elm\ndirectory: ./ui"),
			map[string]string{"svc/Dockerfile": covered, "ui/elm.json": covered}},
		{"GitHub Actions: / covers the workflows and the action at the top, and no other folder",
			entries("package-ecosystem: github-actions\ndirectory: /"),
			map[string]string{".github/workflows/ci.yml": covered, "action.yml": covered, ".github/actions/build/action.yml": uncovered}},
		{"GitHub Actions: the workflow folder itself covers the workflows only",
			entries("package-ecosystem: github-actions\ndirectory: /.github/workflows"),
			map[string]string{".github/workflows/ci.yml": covered, "action.yml": uncovered}},
		{"GitHub Actions: the top folder written as . is not the / the updater looks for",
			entries("package-ecosystem: github-actions\ndirectory: ."),
			map[string]string{".github/workflows/ci.yml": gapPattern, "action.yml": covered}},
		{"GitHub Actions: a pattern expands to the folder the updater looks for",
			entries("package-ecosystem: github-actions\ndirectories: ['**/*']"),
			map[string]string{".github/workflows/ci.yml": covered, "action.yml": covered, ".github/actions/build/action.yml": covered}},
		{"dev containers: the folder above .devcontainer",
			entries("package-ecosystem: devcontainers\ndirectory: /"),
			map[string]string{".devcontainer/devcontainer.json": covered, ".devcontainer/api/devcontainer.json": covered, "svc/.devcontainer.json": uncovered}},
		{"requirement files in a folder called requirements are read through the folder above",
			entries("package-ecosystem: pip\ndirectory: /"),
			map[string]string{"requirements/base.txt": covered, "requirements.txt": covered}},
		{"sbt reads the build files one level down",
			entries("package-ecosystem: sbt\ndirectory: /"),
			map[string]string{"build.sbt": covered, "core/build.sbt": covered, "core/sub/build.sbt": gapReach}},
		{"directory is never a pattern",
			entries("package-ecosystem: docker\ndirectory: /lib-*"),
			map[string]string{"lib-x/Dockerfile": uncovered}},
		{"directories: a pattern covers the folders it matches",
			entries("package-ecosystem: docker\ndirectories: ['/lib-*', /tools]"),
			map[string]string{"lib-x/Dockerfile": covered, "lib-y/Dockerfile": covered, "tools/Dockerfile": covered, "lib/Dockerfile": uncovered, "lib-x/sub/Dockerfile": uncovered}},
		{"directories: **/* covers every folder, the top one included",
			entries("package-ecosystem: docker\ndirectories: ['**/*']"),
			map[string]string{"Dockerfile": covered, "a/b/c/Dockerfile": covered, ".hidden/Dockerfile": covered}},
		{"directories: a wildcard that would have to stand for the folder itself is undecided",
			entries("package-ecosystem: docker\ndirectories: ['/apps/*']"),
			map[string]string{"apps/one/Dockerfile": covered, "apps/Dockerfile": gapPattern, "Dockerfile": uncovered, "apps/one/two/Dockerfile": uncovered}},
		{"an entry of an unknown ecosystem for the top folder: the workflows it may read are not judged",
			entries("package-ecosystem: actions\ndirectory: /"),
			map[string]string{".github/workflows/ci.yml": "unknown-ecosystem", "svc/Dockerfile": uncovered}},
		{"an entry without an ecosystem shields nothing",
			"version: 2\nupdates:\n  - directory: /\n    schedule: {interval: daily}\n",
			map[string]string{"Dockerfile": uncovered}},
		{"exclude-paths that is not a list of patterns: what it leaves out is undecided",
			entries("package-ecosystem: docker\ndirectory: /\nexclude-paths: docs", "package-ecosystem: gomod\ndirectory: /\nexclude-paths: [docs, {a: b}]"),
			map[string]string{"Dockerfile": gapExclude, "go.mod": gapExclude}},
		{"directories: * covers the folders at the top, and leaves the top folder itself undecided",
			entries("package-ecosystem: docker\ndirectories: ['*']"),
			map[string]string{"Dockerfile": gapPattern, "x/Dockerfile": covered, ".hidden/Dockerfile": covered, "x/y/Dockerfile": uncovered}},
		{"directories: syntax that is not evaluated is undecided for every folder",
			entries("package-ecosystem: docker\ndirectories: ['/{apps,libs}/*']"),
			map[string]string{"apps/one/Dockerfile": gapPattern, "elsewhere/Dockerfile": gapPattern}},
		{"an entry for another branch does not cover, and is said to be undecided",
			entries("package-ecosystem: docker\ndirectory: /\ntarget-branch: develop"),
			map[string]string{"Dockerfile": gapTarget, "svc/Dockerfile": uncovered}},
		{"… unless another entry covers the default branch",
			entries("package-ecosystem: docker\ndirectory: /\ntarget-branch: develop", "package-ecosystem: docker\ndirectory: /"),
			map[string]string{"Dockerfile": covered}},
		{"exclude-paths that leave the manifest out under every reading: not covered",
			entries("package-ecosystem: docker\ndirectory: /\nexclude-paths: [Dockerfile.dev, 'legacy/**']"),
			map[string]string{"Dockerfile": covered, "Dockerfile.dev": uncovered}},
		{"exclude-paths that the readings disagree about: undecided",
			entries("package-ecosystem: docker\ndirectory: /svc\nexclude-paths: [Dockerfile.dev]"),
			map[string]string{"svc/Dockerfile": covered, "svc/Dockerfile.dev": gapExclude}},
		{"exclude-paths in a syntax that is not evaluated: undecided for every manifest of the entry",
			entries("package-ecosystem: docker\ndirectory: /\nexclude-paths: ['{a,b}/**']"),
			map[string]string{"Dockerfile": gapExclude}},
		{"a manifest left out by the only entry of its ecosystem is not covered, references or not",
			entries("package-ecosystem: npm\ndirectory: /\nexclude-paths: [package.json]"),
			map[string]string{"package.json": uncovered}},
		{"… but another entry of the ecosystem may still reach it",
			entries("package-ecosystem: npm\ndirectory: /\nexclude-paths: [package.json]", "package-ecosystem: npm\ndirectory: /web"),
			map[string]string{"package.json": gapReach, "web/package.json": covered}},
		{"an entry of an unknown ecosystem: the manifests of its folder are not judged",
			entries("package-ecosystem: pnpm\ndirectory: /web"),
			map[string]string{"web/package.json": "unknown-ecosystem", "package.json": uncovered}},
		{"a pattern and another branch: the pattern, which may still turn out to cover, is what is reported",
			entries("package-ecosystem: docker\ndirectory: /apps\ntarget-branch: develop", "package-ecosystem: docker\ndirectories: ['/apps/*']"),
			map[string]string{"apps/Dockerfile": gapPattern}},
		{"an entry without directory covers nothing",
			entries("package-ecosystem: docker"),
			map[string]string{"Dockerfile": uncovered}},
		{"a folder that leads out of the tree names nothing",
			entries("package-ecosystem: docker\ndirectory: ../x"),
			map[string]string{"x/Dockerfile": uncovered, "Dockerfile": uncovered}},
	} {
		t.Run(c.name, func(t *testing.T) {
			got := decide(t, c.text, sortedKeys(c.want)...)
			for rel, want := range c.want {
				if got[rel] != want {
					t.Errorf("%s: %q, want %q\nconfiguration:\n%s", rel, got[rel], want, c.text)
				}
			}
		})
	}
}

// The manifests of a folder that share their ecosystems make one finding, which names the files and proposes
// the entry — with the commoner of two ecosystems first.
func TestGroups(t *testing.T) {
	cfg, _ := readConfig(configNames[0], []byte(entries("package-ecosystem: docker\ndirectory: /")))
	var manifests []manifest
	for _, rel := range []string{"infra/a.tf", "infra/b.tf", "infra/main.tf", "infra/package.json", "infra/sub/main.tf", "requirements/base.txt"} {
		manifests = append(manifests, manifest{rel: rel, claims: claims(rel)})
	}
	groups, _, err := assess(context.Background(), manifests, cfg.entries)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, g := range groups {
		f := groupFinding(cfg, g)
		got = append(got, strings.Join(g.files, "+")+" "+strings.Join(g.ecosystems, ",")+" "+f.ID)
		if f.Location.Path != g.files[0] || f.Anchor == "" || f.Check != Updates.ID {
			t.Errorf("finding of %v: at %q, anchor %q, check %q", g.files, f.Location.Path, f.Anchor, f.Check)
		}
		if want := "`package-ecosystem: \"" + g.ecosystems[0] + "\"` 와 `directory: \"" + g.dirs[0] + "\"`"; !strings.Contains(f.Remediation, want) {
			t.Errorf("the remediation of %v does not propose %s:\n%s", g.files, want, f.Remediation)
		}
	}
	want := []string{
		"infra/a.tf+infra/b.tf+infra/main.tf terraform,opentofu uncovered-manifest",
		"infra/package.json npm,bun uncovered-manifest",
		"infra/sub/main.tf terraform,opentofu uncovered-manifest",
		"requirements/base.txt pip,uv uncovered-manifest",
	}
	if !slices.Equal(got, want) {
		t.Errorf("groups:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	// The proposal for a requirement file in a folder called requirements is that folder.
	last := groups[len(groups)-1]
	if !slices.Equal(last.dirs, []string{"/requirements", "/"}) {
		t.Errorf("folders an entry may name for requirements/base.txt: %v", last.dirs)
	}
	// What a finding says an updater reads beyond the named folder is said of an ecosystem that has an entry.
	cfg, _ = readConfig(configNames[0], []byte(entries("package-ecosystem: uv\ndirectory: /other")))
	groups, _, _ = assess(context.Background(), []manifest{{rel: "svc/pyproject.toml", claims: claims("svc/pyproject.toml")}}, cfg.entries)
	if len(groups) != 1 || groups[0].state.why != whyReach || groups[0].reach != reachWorkspace {
		t.Errorf("groups: %+v", groups)
	}
}

// Patterns beyond the bounds are not evaluated.
func TestPatternBounds(t *testing.T) {
	deep := strings.Repeat("/x", maxPatternParts+1)
	if got := matchDir(dirSpec{raw: strings.Repeat("/*", maxPatternParts+1), list: true}, deep); got != maybe {
		t.Errorf("a pattern of %d parts: %v, want undecided", maxPatternParts+1, got)
	}
	if got := matchDir(dirSpec{raw: strings.Repeat("/*", maxPatternParts), list: true}, deep[:2*maxPatternParts]); got != yes {
		t.Errorf("a pattern of %d parts: %v, want a match", maxPatternParts, got)
	}
}

// Of the source's comparisons only the one with FNM_DOTMATCH lets a wildcard stand for a name that starts with a
// period.
func TestSourceExcludesHiddenFolders(t *testing.T) {
	if !sourceExcludes("*/go.mod", ".hidden/go.mod") {
		t.Error("*/go.mod does not leave out .hidden/go.mod")
	}
	if sourceExcludes("*/go.mod", ".hidden/sub/go.mod") {
		t.Error("*/go.mod leaves out .hidden/sub/go.mod")
	}
}

// A walk that is cancelled stops.
func TestAssessStopsWhenCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, _, err := assess(ctx, []manifest{{rel: "package.json", claims: claims("package.json")}}, nil); err == nil {
		t.Error("assess went on after the context was cancelled")
	}
}

func FuzzMatchers(f *testing.F) {
	for _, seed := range [][2]string{
		{"**/*", "a/b/c"}, {"src/*", "src/utils/helper.rb"}, {"*.lock", "sub/foo.lock"}, {"**/", "a/"}, {"a/**/b", "a/b"},
		{"?", "."}, {".*", ".hidden"}, {"{a,b}/*", "a/x"}, {"[al]*", "lib"}, {`a\*`, "a*"}, {"", ""}, {"/", "/"}, {"**", ""},
		{"a/../b", "b"}, {"//x", "x"}, {"*/*/*/*", "a/b/c/d"}, {"\xff*", "\xff\xfe"}, {"**/**/**/x", "x"},
	} {
		f.Add(seed[0], seed[1])
	}
	f.Fuzz(func(t *testing.T, pattern, name string) {
		if len(pattern) > 200 || len(name) > 400 {
			return
		}
		// None of them may panic or run away, whatever the input.
		for _, pathname := range []bool{false, true} {
			for _, dotmatch := range []bool{false, true} {
				fnmatch(pattern, name, pathname, dotmatch)
			}
		}
		starMatch(pattern, name)
		if !strings.ContainsAny(pattern, "*?") {
			// Without a wildcard a pattern matches itself and nothing else.
			if wildcard(pattern, name) != (pattern == name) {
				t.Errorf("wildcard(%q, %q) without a wildcard", pattern, name)
			}
			if !patternUnsupported(pattern) && fnmatch(pattern, name, false, true) != (pattern == name) {
				t.Errorf("fnmatch(%q, %q) without a wildcard", pattern, name)
			}
			if starMatch(pattern, name) != (pattern == name) {
				t.Errorf("starMatch(%q, %q) without a wildcard", pattern, name)
			}
		}
		if !wildcard("*", name) || !starMatch("*", name) {
			t.Errorf("a lone * does not match %q", name)
		}
		if !patternUnsupported(pattern) {
			documented, source := documentedExcludes(pattern, name), sourceExcludes(pattern, name)
			e := &entry{excludePaths: []string{pattern}}
			switch got := excluded(e, name, "/"); {
			case got == yes && !(documented && source), got == no && (documented || source):
				t.Errorf("excluded(%q, %q) = %d with documented=%v source=%v", pattern, name, got, documented, source)
			}
		}
		// A folder as an item of directories: a decision for a pattern never contradicts the reading that
		// lets wildcards stand for ".".
		dir, ok := cleanDir(name)
		if !ok {
			return
		}
		spec := dirSpec{raw: pattern, list: true}
		got := matchDir(spec, dir)
		if !isPattern(pattern) {
			cleaned, ok := cleanDir(pattern)
			if want := ok && cleaned == dir; (got == yes) != want || got == maybe {
				t.Errorf("matchDir(%q, %q) = %d for a plain folder", pattern, dir, got)
			}
			return
		}
		if patternUnsupported(strings.TrimPrefix(pattern, "/")) && got != maybe {
			t.Errorf("matchDir(%q, %q) = %d for a pattern that is not evaluated", pattern, dir, got)
		}
		if literal := matchDir(dirSpec{raw: pattern}, dir); literal == maybe {
			t.Errorf("matchDir(%q, %q) as a directory is undecided", pattern, dir)
		}
	})
}

// A folder that is empty or steps up covers nothing: the manifest it would cover is not counted as covered,
// and a finding stands at it.
func TestUndocumentedFolderCoversNothing(t *testing.T) {
	for _, d := range []string{`""`, `"/../"`, `"app/.."`} {
		res := run(t, map[string]string{"package.json": "{}", configFile: entries("package-ecosystem: npm\ndirectory: " + d)})
		at := 0
		for _, f := range res.Findings {
			if f.Location.Path == "package.json" {
				at++
			}
		}
		if res.Stats["covered"] != 0 || at == 0 {
			t.Errorf("directory: %s: the manifest at the top counts as covered: %v", d, res.Stats)
		}
	}
	// The control: the top folder written as documented covers it.
	res := run(t, map[string]string{"package.json": "{}", configFile: entries("package-ecosystem: npm\ndirectory: \"/\"")})
	if res.Stats["covered"] != 1 || len(res.Findings) != 0 {
		t.Errorf("directory \"/\": %v, %d findings", res.Stats, len(res.Findings))
	}
}
