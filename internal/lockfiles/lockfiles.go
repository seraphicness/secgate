// Package lockfiles knows which files of a tree are dependency lock files for the pinned Trivy, and can prove
// that one of them lists no package.
//
// Trivy leaves a lock file out of its report in two cases that look the same from outside: the file lists no
// package, or Trivy could not read it (an analysis error is only written at debug level). Whoever compares the
// lock files of a tree with the report therefore needs two things from here:
//
//   - Recognise says whether Trivy takes a path for a lock file, following the file-selection rules of the
//     pinned version's analyzers (pkg/fanal/analyzer/language/**, function "Required") step by step;
//   - ProvablyEmpty says whether a lock file that is missing from the report may be missing because there is
//     nothing in it. It answers true only for content it can prove empty, and false for everything else.
//
// Everything here describes Trivy v0.77.0. A change of the pinned version means reading those analyzers again;
// the integration tests of this package compare both functions with the pinned binary.
package lockfiles

// Format identifies a kind of dependency lock file.
type Format string

// The formats. Each is named after its package manager or its file; TrivyType gives the name Trivy uses.
const (
	// NPM is npm's package-lock.json.
	NPM Format = "npm"
	// Yarn is yarn.lock, of Yarn 1 ("classic") and of Yarn 2 and later ("berry").
	Yarn Format = "yarn"
	// PNPM is pnpm-lock.yaml.
	PNPM Format = "pnpm"
	// Bun is bun.lock, the text lock file of Bun. The older binary bun.lockb is not read by Trivy.
	Bun Format = "bun"
	// Pip is a requirements file of pip.
	Pip Format = "pip"
	// Pipenv is Pipfile.lock.
	Pipenv Format = "pipenv"
	// Poetry is poetry.lock.
	Poetry Format = "poetry"
	// UV is uv.lock.
	UV Format = "uv"
	// Pylock is pylock.toml or pylock.<name>.toml (PEP 751).
	Pylock Format = "pylock"
	// Bundler is Gemfile.lock.
	Bundler Format = "bundler"
	// Cargo is Cargo.lock.
	Cargo Format = "cargo"
	// Composer is composer.lock.
	Composer Format = "composer"
	// GoMod is go.mod.
	GoMod Format = "gomod"
	// Pom is Maven's pom.xml.
	Pom Format = "pom"
	// Gradle is a file whose name ends in "gradle.lockfile".
	Gradle Format = "gradle"
	// SBT is build.sbt.lock, written by the sbt-dependency-lock plugin.
	SBT Format = "sbt"
	// NuGetLock is NuGet's packages.lock.json.
	NuGetLock Format = "nuget-lock"
	// NuGetConfig is NuGet's packages.config.
	NuGetConfig Format = "nuget-config"
	// DotNetDeps is a .NET "*.deps.json" file.
	DotNetDeps Format = "dotnet-deps"
	// PackagesProps is an MSBuild file whose name ends in "packages.props" (central package management).
	PackagesProps Format = "packages-props"
	// Conan is conan.lock.
	Conan Format = "conan"
	// CocoaPods is Podfile.lock.
	CocoaPods Format = "cocoapods"
	// Swift is the Package.resolved of the Swift package manager.
	Swift Format = "swift"
	// Pub is Dart's pubspec.lock.
	Pub Format = "pub"
	// Mix is Elixir's mix.lock.
	Mix Format = "mix"
	// Conda is a Conda environment.yml or environment.yaml.
	Conda Format = "conda"
	// Julia is Julia's Manifest.toml.
	Julia Format = "julia"
)

// formats lists every format with the "Type" Trivy gives its results (pkg/fanal/types/const.go, the LangType
// constants). The two NuGet files are read by one analyzer and share a type.
var formats = []struct {
	format    Format
	trivyType string
}{
	{NPM, "npm"},
	{Yarn, "yarn"},
	{PNPM, "pnpm"},
	{Bun, "bun"},
	{Pip, "pip"},
	{Pipenv, "pipenv"},
	{Poetry, "poetry"},
	{UV, "uv"},
	{Pylock, "pylock"},
	{Bundler, "bundler"},
	{Cargo, "cargo"},
	{Composer, "composer"},
	{GoMod, "gomod"},
	{Pom, "pom"},
	{Gradle, "gradle"},
	{SBT, "sbt"},
	{NuGetLock, "nuget"},
	{NuGetConfig, "nuget"},
	{DotNetDeps, "dotnet-core"},
	{PackagesProps, "packages-props"},
	{Conan, "conan"},
	{CocoaPods, "cocoapods"},
	{Swift, "swift"},
	{Pub, "pub"},
	{Mix, "hex"},
	{Conda, "conda-environment"},
	{Julia, "julia"},
}

// Formats lists every format.
func Formats() []Format {
	all := make([]Format, len(formats))
	for i, f := range formats {
		all[i] = f.format
	}
	return all
}

// TrivyType is the "Type" Trivy gives the results of this format ("npm", "gomod", "pip", …). It is empty for a
// value that is not one of Formats.
func (f Format) TrivyType() string {
	for _, known := range formats {
		if known.format == f {
			return known.trivyType
		}
	}
	return ""
}
