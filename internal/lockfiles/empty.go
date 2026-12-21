package lockfiles

// maxProofSize is the largest content ProvablyEmpty looks at. A lock file without packages is a header and a
// few lines of its own data, well below a kilobyte in every format; a megabyte of it is something else.
const maxProofSize = 1 << 20

// proofs holds the proof of each format that has one. The formats without a proof:
//
//   - Cargo, GoMod, Pom, DotNetDeps: the file names the project itself, which Trivy lists as a package, so
//     the file of a project is in the report whenever Trivy could read it, and nothing has to be proven.
//     (cargo writes the crates of the workspace as packages of the lock file, Trivy adds the module of a
//     go.mod and the project of a pom.xml, and a *.deps.json names the application as a library of type
//     "project".) A file of these formats that names nothing at all is not the lock file of a project. The
//     one a tool was seen to write is the Cargo.lock of a workspace without members — a version line and
//     nothing else —, in which cargo refuses to build anything.
//   - Bun: Bun deletes its lock file when the project has no packages ("No packages! Deleted empty lockfile"),
//     and the file is JSON with comments and trailing commas, which decodeJSON rejects on purpose.
//   - NuGetConfig, PackagesProps: XML, and for the second MSBuild with its imports and conditions; what such
//     a file means cannot be told from the file alone.
var proofs = map[Format]func(content []byte) bool{
	NPM:       npmEmpty,
	Yarn:      yarnEmpty,
	PNPM:      pnpmEmpty,
	Pip:       pipEmpty,
	Pipenv:    pipenvEmpty,
	Poetry:    poetryEmpty,
	UV:        uvEmpty,
	Pylock:    pylockEmpty,
	Bundler:   bundlerEmpty,
	Composer:  composerEmpty,
	Gradle:    gradleEmptyFile,
	SBT:       sbtEmpty,
	NuGetLock: nugetLockEmpty,
	Conan:     conanEmpty,
	CocoaPods: cocoapodsEmpty,
	Swift:     swiftEmpty,
	Pub:       pubEmpty,
	Mix:       mixEmpty,
	Conda:     condaEmpty,
	Julia:     juliaEmpty,
}

// ProvablyEmpty reports whether content — a lock file of the given format — provably lists no package.
//
// True means: the whole file was read against the grammar of a lock file without packages, as the package
// manager of the format writes one, and consists of nothing else. Neither that package manager nor Trivy
// reads a package out of such a file. False means only that no such proof was found: the file may list
// packages, be damaged, be empty in a way no proof knows, be larger than a megabyte, or be of a format that
// has no proof. A caller that found a lock file missing from Trivy's report can let it pass on true and has
// to treat it as unexamined on false.
//
// The proof is about the lock file alone. Whether the file still belongs to its manifest — an empty
// package-lock.json next to a package.json that has since gained dependencies — is not something it can see.
func ProvablyEmpty(f Format, content []byte) bool {
	if len(content) > maxProofSize {
		return false
	}
	proof, ok := proofs[f]
	return ok && proof(content)
}
