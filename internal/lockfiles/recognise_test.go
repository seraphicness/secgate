package lockfiles_test

import (
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/seraphicness/secgate/internal/lockfiles"
)

// recognition is one path of the recognition tests.
type recognition struct {
	// path is relative to the tree, with forward slashes.
	path string
	// holds is the format whose content the file is given when a tree is built for Trivy, so that a path Trivy
	// reads always comes with packages.
	holds lockfiles.Format
	// want is the type of Trivy's result for the path; "" when the path is no lock file.
	want string
}

// shapes are directories every format is placed under, as "<shape>/<format>/<file name>": plain ones, the ones
// some analyzers refuse, their spellings in other cases and their look-alikes, the names other tools skip,
// and the ones Trivy's walk does not enter.
var shapes = []string{
	"plain", "deep/a/b/c",
	"node_modules", "a/node_modules", "a/node_modules/b", "node_modules/node_modules",
	".yarn", "a/.yarn", "a/.yarn/cache",
	"vendor", "a/vendor", "a/vendor/b",
	"case1/Node_Modules", "case2/NODE_MODULES", "case1/Vendor", "case2/VENDOR", "case1/.Yarn", "case2/.YARN",
	"xnode_modules", "node_modules2", "node_modules.bak", "vendor.old", "xvendor", ".yarnx", "x.yarn",
	"dev", "proc", "sys", "sub/dev", "sub/proc", "sub/sys", "case1/Dev",
	"sub/.git", ".github", "target", "dist", "build", "test", "tests", "testdata", "examples", "third_party",
	"src/it/x", "target/it/x",
	"with space", "uni\u00e7ode",
}

// refusedBelow names, for the formats that have such a rule, the directories below which the analyzer of the
// pinned Trivy does not take a file for a lock file.
var refusedBelow = map[lockfiles.Format][]string{
	lockfiles.NPM:      {"node_modules"},
	lockfiles.PNPM:     {"node_modules"},
	lockfiles.Yarn:     {"node_modules", ".yarn"},
	lockfiles.Composer: {"vendor"},
}

// namedPaths are single paths: other spellings of the file names, the rules that go by the end of a name, the
// patterns for requirements files, and the files that only accompany a lock file. What Trivy does with each
// was observed with the pinned version, and the integration test observes it again.
var namedPaths = []recognition{
	// Other spellings of names that are compared exactly.
	{"n/case1/Package-Lock.json", lockfiles.NPM, ""}, {"n/case2/PACKAGE-LOCK.JSON", lockfiles.NPM, ""},
	{"n/case1/Yarn.lock", lockfiles.Yarn, ""}, {"n/case2/YARN.LOCK", lockfiles.Yarn, ""},
	{"n/case1/PNPM-LOCK.YAML", lockfiles.PNPM, ""}, {"n/yml/pnpm-lock.yml", lockfiles.PNPM, ""},
	{"n/case1/Bun.lock", lockfiles.Bun, ""}, {"n/b/bun.lockb", lockfiles.Bun, ""},
	{"n/case1/pipfile.lock", lockfiles.Pipenv, ""}, {"n/case2/Pipfile.Lock", lockfiles.Pipenv, ""},
	{"n/case1/Poetry.lock", lockfiles.Poetry, ""},
	{"n/case1/UV.lock", lockfiles.UV, ""},
	{"n/case1/gemfile.lock", lockfiles.Bundler, ""}, {"n/alt/gems.locked", lockfiles.Bundler, ""},
	{"n/alt2/Gemfile.next.lock", lockfiles.Bundler, ""},
	{"n/case1/cargo.lock", lockfiles.Cargo, ""}, {"n/case2/CARGO.LOCK", lockfiles.Cargo, ""},
	{"n/case1/Composer.lock", lockfiles.Composer, ""},
	{"n/case1/Go.mod", lockfiles.GoMod, ""}, {"n/alt/go.work", lockfiles.GoMod, ""}, {"n/alt2/tools.mod", lockfiles.GoMod, ""},
	{"n/case1/POM.xml", lockfiles.Pom, ""}, {"n/alt/a-1.0.pom", lockfiles.Pom, ""}, {"n/alt2/pom.xml.bak", lockfiles.Pom, ""},
	{"n/case1/Build.sbt.lock", lockfiles.SBT, ""}, {"n/alt/project.sbt.lock", lockfiles.SBT, ""},
	{"n/case1/Packages.lock.json", lockfiles.NuGetLock, ""}, {"n/case1/Packages.config", lockfiles.NuGetConfig, ""},
	{"n/case1/Conan.lock", lockfiles.Conan, ""}, {"n/alt/my.conan.lock", lockfiles.Conan, ""},
	{"n/case1/podfile.lock", lockfiles.CocoaPods, ""},
	{"n/case1/package.resolved", lockfiles.Swift, ""},
	{"n/case1/Pubspec.lock", lockfiles.Pub, ""},
	{"n/case1/Mix.lock", lockfiles.Mix, ""},
	{"n/case1/manifest.toml", lockfiles.Julia, ""}, {"n/alt/JuliaManifest.toml", lockfiles.Julia, ""},
	{"n/alt2/Manifest-v1.11.toml", lockfiles.Julia, ""},
	{"n/pre/xpackage-lock.json", lockfiles.NPM, ""}, {"n/suf/package-lock.json.bak", lockfiles.NPM, ""},
	{"n/shrink/npm-shrinkwrap.json", lockfiles.NPM, ""},
	{"n/pre/xyarn.lock", lockfiles.Yarn, ""}, {"n/suf/yarn.lock.orig", lockfiles.Yarn, ""},
	{"n/pre/xCargo.lock", lockfiles.Cargo, ""}, {"n/suf/Cargo.lock.bak", lockfiles.Cargo, ""},

	// Gradle: whatever ends in "gradle.lockfile".
	{"n/g1/buildscript-gradle.lockfile", lockfiles.Gradle, "gradle"}, {"n/g2/settings-gradle.lockfile", lockfiles.Gradle, "gradle"},
	{"n/g3/xgradle.lockfile", lockfiles.Gradle, "gradle"}, {"n/g8/.gradle.lockfile", lockfiles.Gradle, "gradle"},
	{"n/g4/gradle.lockfile.bak", lockfiles.Gradle, ""}, {"n/g5/Gradle.lockfile", lockfiles.Gradle, ""},
	{"n/g6/gradle.LOCKFILE", lockfiles.Gradle, ""},
	// The lock files Gradle wrote before version 7, one for each configuration, are not read.
	{"n/g7/gradle/dependency-locks/compileClasspath.lockfile", lockfiles.Gradle, ""},

	// .NET: whatever ends in ".deps.json".
	{"n/d1/.deps.json", lockfiles.DotNetDeps, "dotnet-core"}, {"n/d4/a.b.deps.json", lockfiles.DotNetDeps, "dotnet-core"},
	{"n/d2/deps.json", lockfiles.DotNetDeps, ""}, {"n/d3/app.deps.JSON", lockfiles.DotNetDeps, ""},
	{"n/d5/app.deps.json.bak", lockfiles.DotNetDeps, ""}, {"n/d6/xdeps.json", lockfiles.DotNetDeps, ""},

	// MSBuild: whatever ends in "packages.props", in any case — also the Kelvin sign, which is 'k' in lower case.
	{"n/p1/Packages.props", lockfiles.PackagesProps, "packages-props"}, {"n/p2/packages.props", lockfiles.PackagesProps, "packages-props"},
	{"n/p3/PACKAGES.PROPS", lockfiles.PackagesProps, "packages-props"}, {"n/p4/foo.Packages.props", lockfiles.PackagesProps, "packages-props"},
	{"n/p5/xpackages.props", lockfiles.PackagesProps, "packages-props"}, {"n/p8/Directory.Packages.Props", lockfiles.PackagesProps, "packages-props"},
	{"n/p9/\u212aPAC\u212aAGES.PROPS", lockfiles.PackagesProps, "packages-props"}, {"n/p10/PAC\u212aAGES.PROPS", lockfiles.PackagesProps, "packages-props"},
	{"n/p6/Packages.props.bak", lockfiles.PackagesProps, ""}, {"n/p7/Directory.Build.props", lockfiles.PackagesProps, ""},

	// Conda: two names.
	{"n/c1/environment.yaml", lockfiles.Conda, "conda-environment"},
	{"n/c2/Environment.yml", lockfiles.Conda, ""}, {"n/c3/environment.YML", lockfiles.Conda, ""}, {"n/c4/env.yml", lockfiles.Conda, ""},
	{"n/c5/environment-dev.yml", lockfiles.Conda, ""}, {"n/c6/conda.yml", lockfiles.Conda, ""},
	{"n/c7/xenvironment.yml", lockfiles.Conda, ""}, {"n/c8/environment.yml.bak", lockfiles.Conda, ""},

	// PEP 751: "pylock.<identifier>.toml" with an identifier without a dot.
	{"n/y1/pylock.dev.toml", lockfiles.Pylock, "pylock"}, {"n/y7/pylock.DEV.toml", lockfiles.Pylock, "pylock"},
	{"n/y10/pylock.d-e_v.toml", lockfiles.Pylock, "pylock"},
	{"n/y2/pylock.a.b.toml", lockfiles.Pylock, ""}, {"n/y3/pylock..toml", lockfiles.Pylock, ""}, {"n/y4/xpylock.toml", lockfiles.Pylock, ""},
	{"n/y5/pylock.toml.bak", lockfiles.Pylock, ""}, {"n/y6/Pylock.toml", lockfiles.Pylock, ""}, {"n/y8/pylock.dev.TOML", lockfiles.Pylock, ""},
	{"n/y9/pylock-dev.toml", lockfiles.Pylock, ""},

	// Requirements files: Trivy's own name, and the patterns of TrivyFilePatterns.
	{"requirements.txt", lockfiles.Pip, "pip"}, {"constraints.txt", lockfiles.Pip, "pip"}, {"dev-requirements.txt", lockfiles.Pip, "pip"},
	{"requirements/top.txt", lockfiles.Pip, "pip"}, {"requirements-top.txt", lockfiles.Pip, "pip"},
	{"n/r1/requirements-dev.txt", lockfiles.Pip, "pip"}, {"n/r2/requirements_test.txt", lockfiles.Pip, "pip"},
	{"n/r3/requirementsXYZ.txt", lockfiles.Pip, "pip"}, {"n/r4/requirements.prod.txt", lockfiles.Pip, "pip"},
	{"n/r5/requirements/base.txt", lockfiles.Pip, "pip"}, {"n/r7/dev-requirements.txt", lockfiles.Pip, "pip"},
	{"n/r9/xrequirements.txt", lockfiles.Pip, "pip"}, {"n/r12/constraints.txt", lockfiles.Pip, "pip"},
	{"n/r18/requirements/a.b.txt", lockfiles.Pip, "pip"}, {"n/r19/reqs/requirements.txt", lockfiles.Pip, "pip"},
	{"n/r20/requirements/requirements.txt", lockfiles.Pip, "pip"}, {"n/r22/requirements.txt.txt", lockfiles.Pip, "pip"},
	{"n/r23/requirements .txt", lockfiles.Pip, "pip"},
	{"n/w1/test_requirements.txt", lockfiles.Pip, "pip"}, {"n/w2/my.requirements.dev.txt", lockfiles.Pip, "pip"},
	{"n/w5/constraints-dev.txt", lockfiles.Pip, "pip"}, {"n/w6/dev-constraints.txt", lockfiles.Pip, "pip"},
	{"n/w11/xconstraintsx.txt", lockfiles.Pip, "pip"}, {"n/w15/requirements-constraints.txt", lockfiles.Pip, "pip"},
	{"n/w17/a requirements b.txt", lockfiles.Pip, "pip"}, {"n/w18/.requirements.txt", lockfiles.Pip, "pip"},
	{"n/w19/requirements/constraints.txt", lockfiles.Pip, "pip"},
	{"n/w20/requirements\u00e9.txt", lockfiles.Pip, "pip"}, {"n/w21/\u00e9constraints.txt", lockfiles.Pip, "pip"},
	{"n/r6/requirements/sub/deep.txt", lockfiles.Pip, ""}, {"n/r8/requirements.in", lockfiles.Pip, ""},
	{"n/r10/Requirements.txt", lockfiles.Pip, ""}, {"n/r11/requirements.TXT", lockfiles.Pip, ""},
	{"n/r13/requirements/x.txt.bak", lockfiles.Pip, ""}, {"n/r14/requirementsfoo/x.txt", lockfiles.Pip, ""},
	{"n/r15/requirements.d/x.txt", lockfiles.Pip, ""}, {"n/r16/Requirements/base.txt", lockfiles.Pip, ""},
	{"n/r17/requirements/.txt", lockfiles.Pip, ""}, {"n/r21/xrequirements/base.txt", lockfiles.Pip, ""},
	{"n/w3/requirements", lockfiles.Pip, ""}, {"n/w4/requirements.txt/x", lockfiles.Pip, ""},
	{"n/w7/Constraints.txt", lockfiles.Pip, ""}, {"n/w8/constraints/base.txt", lockfiles.Pip, ""},
	{"n/w9/constraints.TXT", lockfiles.Pip, ""}, {"n/w10/constraint.txt", lockfiles.Pip, ""},
	{"n/w12/constraints.txt.bak", lockfiles.Pip, ""}, {"n/w13/requirement.txt", lockfiles.Pip, ""},
	{"n/w14/REQUIREMENTS.txt", lockfiles.Pip, ""}, {"n/w16/requirements.txt.d/base.txt", lockfiles.Pip, ""},

	// The files an analyzer reads next to its lock file are not lock files of their own.
	{"n/comp/package.json", lockfiles.NPM, ""}, {"n/comp/go.sum", lockfiles.GoMod, ""}, {"n/comp/Cargo.toml", lockfiles.Cargo, ""},
	{"n/comp/pyproject.toml", lockfiles.Poetry, ""}, {"n/comp/composer.json", lockfiles.Composer, ""},
	{"n/comp/Project.toml", lockfiles.GoMod, ""}, {"n/comp/Gemfile", lockfiles.Bundler, ""}, {"n/comp/Pipfile", lockfiles.Pipenv, ""},
	{"n/comp/pubspec.yaml", lockfiles.Pub, ""}, {"n/comp/Podfile", lockfiles.CocoaPods, ""}, {"n/comp/Package.swift", lockfiles.Swift, ""},
	{"n/comp/mix.exs", lockfiles.Mix, ""}, {"n/comp/build.gradle", lockfiles.Gradle, ""},
	{"n/comp2/installed.json", lockfiles.Composer, ""},
}

// recognitions returns every path of the recognition tests: each format at the top of the tree and under
// every shape, and the named paths.
func recognitions() []recognition {
	var all []recognition
	for _, format := range lockfiles.Formats() {
		name := canonicalName[format]
		if format != lockfiles.Pip { // "requirements.txt" at the top is among the named paths
			all = append(all, recognition{name, format, format.TrivyType()})
		}
		for _, shape := range shapes {
			want := format.TrivyType()
			for _, dir := range strings.Split(shape, "/") {
				if slices.Contains(refusedBelow[format], dir) {
					want = ""
				}
			}
			all = append(all, recognition{shape + "/" + string(format) + "/" + name, format, want})
		}
	}
	return append(all, namedPaths...)
}

// notWalked reports whether Trivy's walk never reaches the path: it does not enter a directory ".git" at any
// depth, nor "proc", "sys" and "dev" at the top of the tree.
func notWalked(rel string) bool {
	dirs := strings.Split(rel, "/")
	dirs = dirs[:len(dirs)-1]
	if len(dirs) > 0 && (dirs[0] == "proc" || dirs[0] == "sys" || dirs[0] == "dev") {
		return true
	}
	return slices.Contains(dirs, ".git")
}

func TestRecognise(t *testing.T) {
	seen := map[string]bool{}
	for _, c := range recognitions() {
		if seen[c.path] {
			t.Fatalf("%q is in the table twice", c.path)
		}
		seen[c.path] = true
		format, ok := lockfiles.Recognise(c.path)
		if got := format.TrivyType(); got != c.want || ok != (c.want != "") {
			t.Errorf("Recognise(%q) = %q (type %q), %v; Trivy reports the type %q", c.path, format, got, ok, c.want)
		}
		if ok && c.want != "" && format != c.holds {
			t.Errorf("Recognise(%q) = %q, want the format %q", c.path, format, c.holds)
		}
	}
}

// The two NuGet files share a type and are told apart by name.
func TestRecogniseNuGet(t *testing.T) {
	for name, want := range map[string]lockfiles.Format{
		"packages.lock.json": lockfiles.NuGetLock, "a/packages.config": lockfiles.NuGetConfig,
	} {
		if got, ok := lockfiles.Recognise(name); !ok || got != want || got.TrivyType() != "nuget" {
			t.Errorf("Recognise(%q) = %q, %v", name, got, ok)
		}
	}
}

// Paths that are no file names at all, and elements that only look like the refused directories.
func TestRecogniseOddPaths(t *testing.T) {
	for _, rel := range []string{"", ".", "/", "a/", "go.mod/", "node_modules", "requirements", ".txt", "a/.txt"} {
		if format, ok := lockfiles.Recognise(rel); ok {
			t.Errorf("Recognise(%q) = %q, want no lock file", rel, format)
		}
	}
	for rel, want := range map[string]lockfiles.Format{
		// Only a whole element of the path counts as the refused directory.
		"my-node_modules/package-lock.json": lockfiles.NPM,
		"node_modules.d/yarn.lock":          lockfiles.Yarn,
		".yarn-cache/yarn.lock":             lockfiles.Yarn,
		"vendors/composer.lock":             lockfiles.Composer,
		// The refusals belong to their formats: other lock files below the same directories are read.
		"node_modules/x/Cargo.lock":     lockfiles.Cargo,
		"vendor/x/go.mod":               lockfiles.GoMod,
		".yarn/x/package-lock.json":     lockfiles.NPM,
		"vendor/x/package-lock.json":    lockfiles.NPM,
		"node_modules/composer.lock":    lockfiles.Composer,
		"node_modules/x/bun.lock":       lockfiles.Bun,
		"node_modules/requirements.txt": lockfiles.Pip,
	} {
		if got, ok := lockfiles.Recognise(rel); !ok || got != want {
			t.Errorf("Recognise(%q) = %q, %v; want %q", rel, got, ok, want)
		}
	}
}

// The types are those of pkg/fanal/types/const.go in the pinned Trivy.
func TestFormats(t *testing.T) {
	want := map[lockfiles.Format]string{
		lockfiles.NPM: "npm", lockfiles.Yarn: "yarn", lockfiles.PNPM: "pnpm", lockfiles.Bun: "bun",
		lockfiles.Pip: "pip", lockfiles.Pipenv: "pipenv", lockfiles.Poetry: "poetry", lockfiles.UV: "uv", lockfiles.Pylock: "pylock",
		lockfiles.Bundler: "bundler", lockfiles.Cargo: "cargo", lockfiles.Composer: "composer", lockfiles.GoMod: "gomod",
		lockfiles.Pom: "pom", lockfiles.Gradle: "gradle", lockfiles.SBT: "sbt",
		lockfiles.NuGetLock: "nuget", lockfiles.NuGetConfig: "nuget", lockfiles.DotNetDeps: "dotnet-core",
		lockfiles.PackagesProps: "packages-props", lockfiles.Conan: "conan", lockfiles.CocoaPods: "cocoapods",
		lockfiles.Swift: "swift", lockfiles.Pub: "pub", lockfiles.Mix: "hex", lockfiles.Conda: "conda-environment",
		lockfiles.Julia: "julia",
	}
	all := lockfiles.Formats()
	if len(all) != len(want) {
		t.Fatalf("Formats lists %d formats, want %d", len(all), len(want))
	}
	seen := map[lockfiles.Format]bool{}
	for _, format := range all {
		if seen[format] {
			t.Errorf("%q is listed twice", format)
		}
		seen[format] = true
		if got := format.TrivyType(); got != want[format] || got == "" {
			t.Errorf("%q.TrivyType() = %q, want %q", format, got, want[format])
		}
		if _, ok := canonicalName[format]; !ok {
			t.Errorf("the tests have no file name for %q", format)
		}
		// Every format is reachable: its usual name is recognised as that format.
		if got, ok := lockfiles.Recognise(canonicalName[format]); !ok || got != format {
			t.Errorf("Recognise(%q) = %q, %v; want %q", canonicalName[format], got, ok, format)
		}
	}
	if len(proofFormats)+len(unprovenFormats) != len(all) {
		t.Errorf("the tests sort %d formats into those with and without a proof, of %d", len(proofFormats)+len(unprovenFormats), len(all))
	}
	if got := lockfiles.Format("no-such-format").TrivyType(); got != "" {
		t.Errorf("an unknown format has the type %q", got)
	}
	// Formats hands out a list of its own.
	all[0] = "changed"
	if lockfiles.Formats()[0] == "changed" {
		t.Error("Formats returns its internal list")
	}
}

// The provider gives Trivy exactly these values; changing one changes which files are examined.
func TestTrivyFilePatterns(t *testing.T) {
	want := []string{
		`pip:(^|/)[^/]*requirements[^/]*\.txt$`,
		`pip:(^|/)requirements/[^/]+\.txt$`,
		`pip:(^|/)[^/]*constraints[^/]*\.txt$`,
	}
	got := lockfiles.TrivyFilePatterns()
	if !slices.Equal(got, want) {
		t.Fatalf("TrivyFilePatterns() = %q, want %q", got, want)
	}
	got[0] = "changed"
	if lockfiles.TrivyFilePatterns()[0] == "changed" {
		t.Error("TrivyFilePatterns returns its internal list")
	}
}

// Recognise and TrivyFilePatterns must not drift apart: a path is a requirements file for Recognise exactly
// when it has Trivy's own name or one of the patterns handed to Trivy matches it — as Trivy matches, by
// searching for the expression anywhere in the path.
func TestRecogniseFollowsTheFilePatterns(t *testing.T) {
	var patterns []*regexp.Regexp
	for _, value := range lockfiles.TrivyFilePatterns() {
		analyzer, expression, ok := strings.Cut(value, ":")
		if !ok || analyzer != "pip" {
			t.Fatalf("%q is not a pattern for the pip analyzer", value)
		}
		patterns = append(patterns, regexp.MustCompile(expression))
	}
	byTrivy := func(rel string) bool {
		if rel == "requirements.txt" || strings.HasSuffix(rel, "/requirements.txt") {
			return true // the pip analyzer's own rule: the file name
		}
		for _, pattern := range patterns {
			if pattern.MatchString(rel) {
				return true
			}
		}
		return false
	}

	var paths []string
	for _, c := range recognitions() {
		paths = append(paths, c.path)
	}
	// Every combination of a few directories, name parts and endings.
	dirs := []string{"", "a/", "requirements/", "a/requirements/", "requirements/a/", "constraints/", "Requirements/", "xrequirements/", "requirements.txt/"}
	stems := []string{"requirements", "constraints", "requirement", "constraint", "Requirements", "CONSTRAINTS", "base", "", "x"}
	affixes := []string{"", "-dev", "dev-", ".", "_", "x"}
	endings := []string{".txt", ".TXT", ".in", "", ".txt.bak", ".txt.txt", ".toml"}
	for _, dir := range dirs {
		for _, stem := range stems {
			for _, affix := range affixes {
				for _, ending := range endings {
					paths = append(paths, dir+stem+affix+ending, dir+affix+stem+ending)
				}
			}
		}
	}
	pip := 0
	for _, rel := range paths {
		format, ok := lockfiles.Recognise(rel)
		if got, want := ok && format == lockfiles.Pip, byTrivy(rel); got != want {
			t.Errorf("Recognise(%q) = %q, %v; by its own name and the patterns given to Trivy, a requirements file: %v", rel, format, ok, want)
		} else if want {
			pip++
		}
	}
	if pip < 100 || pip > len(paths)-100 {
		t.Fatalf("the generated paths do not try both answers: %d of %d are requirements files", pip, len(paths))
	}
}
