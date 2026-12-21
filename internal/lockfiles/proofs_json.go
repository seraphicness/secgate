package lockfiles

import "regexp"

// The proofs for the lock files written as JSON. Each decodes the document with decodeJSON and then accepts
// only members it knows by name: an unknown member may be where a newer version of the format, or another
// reader of it, keeps packages.

var (
	// npmVersion is a version as semver writes one: three numbers, and optionally a pre-release and a build.
	npmVersion = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$`)
	// npmArchive is the ending by which npm takes a text for the name of an archive (npm-package-arg, isFileType).
	npmArchive = regexp.MustCompile(`(?i)\.(?:tgz|tar\.gz|tar)$`)
)

// isNPMVersion reports whether v is a version of the project, and nothing npm could read as something else.
//
// In a file without "packages" npm reads the document itself the way it reads an entry of "dependencies"
// (@npmcli/arborist, lib/shrinkwrap.js, metaFromLock), and there "version" is not only a version: it is given
// to npm-package-arg, for which a text that starts with "." or "/" is a directory — npm 11 then takes that
// directory for a package the project links to —, a text with a colon or a slash an address or a repository,
// and a text that ends in ".tgz" or ".tar" an archive, even when it is a well-formed version otherwise.
func isNPMVersion(v jsonValue) bool {
	return v.kind == jsonString && npmVersion.MatchString(v.text) && !npmArchive.MatchString(v.text)
}

// npmEmpty proves a package-lock.json empty.
//
// What npm reads from the file (@npmcli/arborist, lib/shrinkwrap.js and lib/arborist/load-virtual.js): when
// the document has a member "packages", every one of its entries except the one named "" — the project itself
// — becomes a package to install, whatever the entry is called; without "packages", the member "dependencies"
// is read instead, in a file of any lockfileVersion. Trivy reads "dependencies" when lockfileVersion is 1 and
// otherwise the entries of "packages" whose name starts with "node_modules". So a file is empty for both when
//
//	{ "name": string, "version": version, "lockfileVersion": 1|2|3, "requires": boolean,
//	  "packages": {} | { "": root }, "dependencies": {} }
//	root = { "name": string, "version": version, "license", "funding", "engines", "os", "cpu", "bin",
//	         "hasInstallScript": anything,
//	         "dependencies", "devDependencies", "optionalDependencies", "peerDependencies": {} }
//	version = number "." number "." number [ "-" pre-release ] [ "+" build ]      ; see isNPMVersion
//
// with every member but "lockfileVersion" optional. The project entry may not declare a dependency: the lock
// file would then name a package without pinning it, which is not an empty lock file but a stale one. A
// project entry with "workspaces" or "bundleDependencies" is not accepted either. "requires" is true or false
// at the top of a document; as an object it is the list of what an entry of "dependencies" requires.
func npmEmpty(content []byte) bool {
	doc, ok := decodeJSON(content)
	if !ok || !doc.onlyMembers("name", "version", "lockfileVersion", "requires", "packages", "dependencies") {
		return false
	}
	if !doc.has("lockfileVersion", isNumber("1", "2", "3")) ||
		!doc.absentOr("name", isKind(jsonString)) ||
		!doc.absentOr("version", isNPMVersion) ||
		!doc.absentOr("requires", isKind(jsonBool)) ||
		!doc.absentOr("dependencies", jsonValue.emptyObject) {
		return false
	}
	packages, ok := doc.member("packages")
	if !ok {
		return true
	}
	if !packages.onlyMembers("") {
		return false
	}
	root, ok := packages.member("")
	if !ok {
		return true
	}
	return root.onlyMembers("name", "version", "license", "funding", "engines", "os", "cpu", "bin", "hasInstallScript",
		"dependencies", "devDependencies", "optionalDependencies", "peerDependencies") &&
		root.absentOr("name", isKind(jsonString)) &&
		root.absentOr("version", isNPMVersion) &&
		root.absentOr("dependencies", jsonValue.emptyObject) &&
		root.absentOr("devDependencies", jsonValue.emptyObject) &&
		root.absentOr("optionalDependencies", jsonValue.emptyObject) &&
		root.absentOr("peerDependencies", jsonValue.emptyObject)
}

// pipenvEmpty proves a Pipfile.lock empty.
//
//	{ "_meta": object, "default": {}, "develop": {} }
//
// "default" is required, the others optional. Every member of the document other than "_meta" is a category
// of packages for pipenv — "default", "develop" and, since 2022, any name a project chooses — so no other
// member is accepted. (Trivy reads "default" only: a file whose packages all stand in "develop" is missing
// from its report, and is not empty.)
func pipenvEmpty(content []byte) bool {
	doc, ok := decodeJSON(content)
	return ok && doc.onlyMembers("_meta", "default", "develop") &&
		doc.absentOr("_meta", isKind(jsonObject)) &&
		doc.has("default", jsonValue.emptyObject) &&
		doc.absentOr("develop", jsonValue.emptyObject)
}

// composerEmpty proves a composer.lock empty.
//
//	{ "packages": [], "packages-dev": [], "aliases": [], "stability-flags": [] | {},
//	  "_readme", "content-hash", "hash", "minimum-stability", "prefer-stable", "prefer-lowest",
//	  "platform", "platform-dev", "platform-overrides", "plugin-api-version": anything }
//
// "packages" and "packages-dev" are required, the others optional. They are the two lists Composer installs
// from and Trivy reads. "aliases" and "stability-flags" name packages of those lists and have to be empty with
// them; "platform" names requirements on PHP and its extensions, which are not packages Composer installs.
//
// A "packages-dev" that is null — written by "composer update --no-dev" — says the development packages are
// not locked at all, and is not accepted. Neither is a file without the member: Composer writes it into every
// lock file and reads a missing one the way it reads null (Composer\Package\Locker, getLockedRepository).
func composerEmpty(content []byte) bool {
	doc, ok := decodeJSON(content)
	return ok && doc.onlyMembers("packages", "packages-dev", "aliases", "stability-flags",
		"_readme", "content-hash", "hash", "minimum-stability", "prefer-stable", "prefer-lowest",
		"platform", "platform-dev", "platform-overrides", "plugin-api-version") &&
		doc.has("packages", jsonValue.emptyArray) &&
		doc.has("packages-dev", jsonValue.emptyArray) &&
		doc.absentOr("aliases", jsonValue.emptyArray) &&
		doc.absentOr("stability-flags", func(v jsonValue) bool { return v.emptyArray() || v.emptyObject() })
}

// nugetLockEmpty proves a packages.lock.json empty.
//
//	{ "version": 1|2, "dependencies": { target framework: { name: { "type": "Project" }, … }, … } }
//
// Both members are required. NuGet writes one member of "dependencies" for every target framework of the
// project, and in it one member for everything the project depends on. A member of type "Project" is another
// project of the same solution — source code of the repository, not a package, and passed over by Trivy too
// — and is accepted when it is nothing but that: with "dependencies" of its own it names packages, which
// then have to stand next to it as members of another type.
func nugetLockEmpty(content []byte) bool {
	doc, ok := decodeJSON(content)
	if !ok || !doc.onlyMembers("version", "dependencies") || !doc.has("version", isNumber("1", "2")) {
		return false
	}
	targets, ok := doc.member("dependencies")
	if !ok || targets.kind != jsonObject {
		return false
	}
	for _, target := range targets.members {
		if target.value.kind != jsonObject {
			return false
		}
		for _, dependency := range target.value.members {
			isProject := func(v jsonValue) bool { return v.kind == jsonString && v.text == "Project" }
			if !dependency.value.onlyMembers("type") || !dependency.value.has("type", isProject) {
				return false
			}
		}
	}
	return true
}

// sbtEmpty proves a build.sbt.lock empty (the lock file of the sbt-dependency-lock plugin, version 1).
//
//	{ "lockVersion": 1, "timestamp": string, "configurations": [ string, … ], "dependencies": [] }
//
// "lockVersion" and "dependencies" are required.
func sbtEmpty(content []byte) bool {
	doc, ok := decodeJSON(content)
	return ok && doc.onlyMembers("lockVersion", "timestamp", "configurations", "dependencies") &&
		doc.has("lockVersion", isNumber("1")) &&
		doc.absentOr("timestamp", isKind(jsonString)) &&
		doc.absentOr("configurations", isKind(jsonArray)) &&
		doc.has("dependencies", jsonValue.emptyArray)
}

// swiftEmpty proves a Package.resolved empty.
//
//	{ "version": 1, "object": { "pins": [] } }
//	{ "version": 2|3, "pins": [], "originHash": string }
//
// "originHash" is optional, the rest required. (The Swift package manager deletes the file rather than write
// one without pins; such a file is the work of a hand or of another tool.)
func swiftEmpty(content []byte) bool {
	doc, ok := decodeJSON(content)
	if !ok {
		return false
	}
	if doc.has("version", isNumber("1")) {
		object, _ := doc.member("object")
		return doc.onlyMembers("version", "object") && object.onlyMembers("pins") && object.has("pins", jsonValue.emptyArray)
	}
	return doc.onlyMembers("version", "pins", "originHash") &&
		doc.has("version", isNumber("2", "3")) &&
		doc.has("pins", jsonValue.emptyArray) &&
		doc.absentOr("originHash", isKind(jsonString))
}

// conanEmpty proves a conan.lock of Conan 2 empty.
//
//	{ "version": "0.5", "requires": [], "build_requires": [], "python_requires": [], "config_requires": [] }
//
// "version" is required, the lists are optional: Conan 2 writes the lists that hold something. (Trivy reads
// "requires" only.) The lock file of Conan 1 — a graph of nodes under "graph_lock" — has no proof: its nodes
// are numbered, and which of them is the project and which a package is told by fields that changed between
// its versions.
func conanEmpty(content []byte) bool {
	doc, ok := decodeJSON(content)
	return ok && doc.onlyMembers("version", "requires", "build_requires", "python_requires", "config_requires") &&
		doc.has("version", func(v jsonValue) bool { return v.kind == jsonString && v.text == "0.5" }) &&
		doc.absentOr("requires", jsonValue.emptyArray) &&
		doc.absentOr("build_requires", jsonValue.emptyArray) &&
		doc.absentOr("python_requires", jsonValue.emptyArray) &&
		doc.absentOr("config_requires", jsonValue.emptyArray)
}
