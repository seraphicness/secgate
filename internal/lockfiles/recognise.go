package lockfiles

import (
	"regexp"
	"slices"
	"strings"
)

// Which files Trivy reads as lock files is decided by the "Required" function of each analyzer, called with
// the path of a file relative to the scanned directory, with forward slashes (pkg/fanal/walker hands every
// path over through filepath.ToSlash). The rules below are those functions for "trivy fs", one by one. Every
// comparison is exact and case sensitive unless it says otherwise.
//
// Left out on purpose, because they give no result of their own in a "trivy fs" report or are no lock files:
//
//   - the files an analyzer reads next to its lock file to complete it — package.json, go.sum, Cargo.toml,
//     pyproject.toml, composer.json, Project.toml, licence files. None of them is reported under its own path;
//   - the analyzers "trivy fs" switches off (packages installed one by one: gemspec, node_modules/*/package.json,
//     conda-meta, *.dist-info, Go and Rust binaries, JAR-like archives, composer's vendor/composer/installed.json;
//     SBOM files; licence files);
//   - Python ".egg" archives, which stay switched on but are reported together under the target "Python";
//   - operating-system package databases.

// byName holds the formats recognised by the last element of the path alone.
var byName = map[string]Format{
	"package-lock.json":  NPM,         // nodejs/npm: types.NpmPkgLock
	"yarn.lock":          Yarn,        // nodejs/yarn: types.YarnLock
	"pnpm-lock.yaml":     PNPM,        // nodejs/pnpm: types.PnpmLock
	"bun.lock":           Bun,         // nodejs/bun: types.BunLock
	"requirements.txt":   Pip,         // python/pip: types.PipRequirements
	"Pipfile.lock":       Pipenv,      // python/pipenv: types.PipfileLock
	"poetry.lock":        Poetry,      // python/poetry: types.PoetryLock
	"uv.lock":            UV,          // python/uv: types.UvLock
	"pylock.toml":        Pylock,      // python/pylock: types.PyLockFile
	"Gemfile.lock":       Bundler,     // ruby/bundler: types.GemfileLock
	"Cargo.lock":         Cargo,       // rust/cargo: types.CargoLock
	"composer.lock":      Composer,    // php/composer: types.ComposerLock
	"go.mod":             GoMod,       // golang/mod: types.GoMod
	"pom.xml":            Pom,         // java/pom: types.MavenPom
	"build.sbt.lock":     SBT,         // java/sbt: types.SbtLock
	"packages.lock.json": NuGetLock,   // dotnet/nuget: types.NuGetPkgsLock
	"packages.config":    NuGetConfig, // dotnet/nuget: types.NuGetPkgsConfig
	"conan.lock":         Conan,       // c/conan: types.ConanLock
	"Podfile.lock":       CocoaPods,   // swift/cocoapods: types.CocoaPodsLock
	"Package.resolved":   Swift,       // swift/swift: types.SwiftResolved
	"pubspec.lock":       Pub,         // dart/pub: types.PubSpecLock
	"mix.lock":           Mix,         // elixir/mix: types.MixLock
	"environment.yml":    Conda,       // conda/environment: types.CondaEnvYml
	"environment.yaml":   Conda,       // conda/environment: types.CondaEnvYaml
	"Manifest.toml":      Julia,       // julia/pkg: types.JuliaManifest
}

// pipExpressions widen what Trivy reads as a requirements file. Trivy itself takes only the name
// "requirements.txt"; with the option --file-patterns it also hands its pip analyzer every path one of these
// expressions matches. Trivy searches for the expression anywhere in the path, with Go's regexp package
// (pkg/fanal/analyzer, the file patterns of an analyzer group) — which is what Recognise does with the
// same expressions, compiled from the same constants.
//
//   - a name that holds "requirements" and ends in ".txt": requirements-dev.txt, dev-requirements.txt, …;
//   - any ".txt" file directly inside a directory named "requirements": requirements/base.txt, …;
//   - a name that holds "constraints" and ends in ".txt": constraints.txt, …
var pipExpressions = []string{
	`(^|/)[^/]*requirements[^/]*\.txt$`,
	`(^|/)requirements/[^/]+\.txt$`,
	`(^|/)[^/]*constraints[^/]*\.txt$`,
}

// pipPatterns are pipExpressions, compiled.
var pipPatterns = func() []*regexp.Regexp {
	compiled := make([]*regexp.Regexp, len(pipExpressions))
	for i, expression := range pipExpressions {
		compiled[i] = regexp.MustCompile(expression)
	}
	return compiled
}()

// TrivyFilePatterns returns the values for Trivy's --file-patterns flag that make the pinned Trivy read every
// file Recognise recognises beyond Trivy's own defaults. Trivy must be run with exactly these values, or the
// two disagree about what a lock file is.
func TrivyFilePatterns() []string {
	values := make([]string, len(pipExpressions))
	for i, expression := range pipExpressions {
		values[i] = Pip.TrivyType() + ":" + expression
	}
	return values
}

// Recognise returns the format of the lock file at a tree-relative, forward-slash path. It follows exactly the
// file-selection rules ("Required") of the analyzers of the pinned Trivy, for the formats that get a result of
// their own in a "trivy fs" report, together with the patterns of TrivyFilePatterns.
//
// rel must be a clean path such as a walk of the tree yields ("a/b/go.mod"; no "./", no "..", no doubled or
// trailing slash): Trivy's rules compare the elements of the path as they are.
//
// Recognise knows nothing of the file itself. Three things keep Trivy from reading a path this function
// recognises, and each of them is a lock file Trivy did not examine, not one that is absent:
//
//   - Trivy's walk does not enter a directory named ".git" at any depth, nor the directories "proc", "sys" and
//     "dev" at the top of the tree (pkg/fanal/walker, the default skipped directories);
//   - the walk passes over everything that is not a regular file, a symbolic link included;
//   - Julia's Manifest.toml gets a result only for the packages its neighbour Project.toml leads to, and none
//     without that neighbour.
func Recognise(rel string) (Format, bool) {
	elements := strings.Split(rel, "/")
	name, dirs := elements[len(elements)-1], elements[:len(elements)-1]

	if format, ok := byName[name]; ok {
		switch format {
		case NPM, PNPM:
			// nodejs/npm and nodejs/pnpm: not below a directory "node_modules"
			// (!xpath.Contains(filePath, "node_modules"), a comparison with every element of the path).
			if slices.Contains(dirs, "node_modules") {
				return "", false
			}
		case Yarn:
			// nodejs/yarn: not below "node_modules" or ".yarn" ("skipping yarn.lock in cache folders").
			if slices.Contains(dirs, "node_modules") || slices.Contains(dirs, ".yarn") {
				return "", false
			}
		case Composer:
			// php/composer: not below a directory "vendor".
			if slices.Contains(dirs, "vendor") {
				return "", false
			}
		}
		return format, true
	}

	switch {
	case isPylockName(name):
		return Pylock, true
	case strings.HasSuffix(rel, "gradle.lockfile"):
		// java/gradle: strings.HasSuffix(filePath, types.GradleLock) — "buildscript-gradle.lockfile" and
		// "settings-gradle.lockfile" are lock files too, and so is any other name with that ending.
		return Gradle, true
	case strings.HasSuffix(rel, ".deps.json"):
		// dotnet/deps: strings.HasSuffix(filePath, ".deps.json").
		return DotNetDeps, true
	case strings.HasSuffix(strings.ToLower(rel), "packages.props"):
		// dotnet/packagesprops: the one rule that ignores case — "Directory.Packages.props", "Packages.props".
		// strings.ToLower is Trivy's own call, so that letters outside ASCII fold exactly as they do there.
		return PackagesProps, true
	}

	for _, pattern := range pipPatterns {
		if pattern.MatchString(rel) {
			return Pip, true
		}
	}
	return "", false
}

// isPylockName reports whether name is "pylock.<identifier>.toml" with an identifier that is not empty and
// holds no dot (python/pylock, matchLockFile; "pylock.toml" itself is in byName).
func isPylockName(name string) bool {
	identifier, ok := strings.CutPrefix(name, "pylock.")
	if !ok {
		return false
	}
	identifier, ok = strings.CutSuffix(identifier, ".toml")
	if !ok {
		return false
	}
	return identifier != "" && !strings.Contains(identifier, ".")
}
