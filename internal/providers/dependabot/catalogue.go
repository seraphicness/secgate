package dependabot

import (
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/seraphicness/secgate/internal/lockfiles"
)

// The catalogue: every value of package-ecosystem, and which files in which folders its updater reads.
//
// Where this comes from. Read on 2026-12-21:
//
//   - [options]    https://docs.github.com/en/code-security/dependabot/working-with-dependabot/dependabot-options-reference
//     — the table of YAML values under "package-ecosystem" (34 values) and the rules under "directories or
//     directory";
//   - [ecosystems] https://docs.github.com/en/code-security/dependabot/ecosystems-supported-by-dependabot/supported-ecosystems-and-repositories
//     — the same table, and the notes on single ecosystems;
//   - [core]       the source of the updater, github.com/dependabot/dependabot-core at tag v0.409.0 (commit
//     92e3ee853f42c4ebc9cc41f631bcf97e456a7daf). The documentation names the files of an ecosystem only here and
//     there; the file fetcher of each ecosystem ("<dir>/lib/dependabot/<name>/file_fetcher.rb", cited below as
//     the directory name and a line) is the code that decides it: "required_files_in?" says which file names
//     make a folder one it can work on, and the calls of fetch_file_if_present, fetch_file_from_host and
//     repo_contents say what else it reads and from where.
//
// What an entry of the catalogue claims is therefore what the documentation says where it says something, and
// otherwise what that version of the source does. None of it could be tried against GitHub itself.
//
// Adding an ecosystem is adding an entry here and its row in TestCatalogueRecognises; TestCatalogueMatchesTheDocs
// and TestSchemaAgrees fail until the list of values is in step again.
type ecosystem struct {
	// value is what is written after "package-ecosystem:".
	value string
	// locate says whether the updater of this ecosystem takes the file called name, in the folder dir, for
	// one of its manifests — and if so which folders an updates entry may name so that the file is read. dir
	// and the folders it returns are written the way an entry writes them: "/" is the top of the tree,
	// "/a/b" a folder below it.
	locate func(dir, name string) []string
	// reach says, in the words of a finding, what else the updater reads beyond the folder an entry names:
	// manifests in other folders that a manifest refers to (the members of a workspace, the modules of a
	// build). It is empty for an updater that was read in full and found to read the named folder only. Where
	// it is set, a manifest that no entry names may still be reached through one that is named; secgate does
	// not follow such references, and says so instead of calling the manifest uncovered.
	reach string
	// second marks an ecosystem that reads the manifests of a commoner one (bun those of npm, uv those of pip,
	// opentofu those of terraform). Either covers such a manifest; a finding that proposes an entry names the
	// commoner one first.
	second bool
}

// Words for reach.
const (
	reachWorkspace = "워크스페이스 구성원·경로 의존성"
	reachModules   = "하위 모듈·하위 프로젝트"
	reachIncludes  = "다른 파일을 가리키는 참조(-r, 경로 의존성)"
	reachLocal     = "로컬 경로로 참조한 모듈"
	reachUnread    = "다른 폴더의 파일 (secgate 가 이 생태계의 수집 코드를 끝까지 확인하지 못했어요)"
)

// named: the file has one of these names, and the entry names its folder.
func named(names ...string) func(dir, name string) []string {
	return func(dir, name string) []string {
		if slices.Contains(names, name) {
			return []string{dir}
		}
		return nil
	}
}

// matching: the name of the file matches the expression, and the entry names its folder.
func matching(expression string) func(dir, name string) []string {
	re := regexp.MustCompile(expression)
	return func(dir, name string) []string {
		if re.MatchString(name) {
			return []string{dir}
		}
		return nil
	}
}

// either joins rules: the folders of the first rule that knows the file.
func either(rules ...func(dir, name string) []string) func(dir, name string) []string {
	return func(dir, name string) []string {
		for _, rule := range rules {
			if dirs := rule(dir, name); dirs != nil {
				return dirs
			}
		}
		return nil
	}
}

// parent is the folder above dir ("/" stays "/").
func parent(dir string) string { return path.Dir(dir) }

const workflowDir = "/.github/workflows"

var yamlName = regexp.MustCompile(`\.ya?ml$`)

// githubActions. [options]: "For GitHub Actions, use the value /. Dependabot will search the /.github/workflows
// directory, as well as the action.yml/action.yaml file from the root directory." [core] github_actions:162-182
// and constants.rb: with the folder "/" it reads action.yml and action.yaml there and every file matching
// /\.ya?ml$/ directly in .github/workflows; with any other folder it reads every such file directly in that
// folder and nothing else. So a workflow is read through "/" or through "/.github/workflows", and the action.yml
// of an action kept elsewhere in the tree (".github/actions/build/action.yml") only through its own folder —
// which the root entry most configurations have does not reach.
//
// Only the workflow folder at the top of the tree counts: GitHub runs no workflows from anywhere else.
func githubActions(dir, name string) []string {
	if dir == workflowDir && yamlName.MatchString(name) {
		return []string{"/", workflowDir}
	}
	if name == "action.yml" || name == "action.yaml" {
		return []string{dir}
	}
	return nil
}

// devcontainers. [options]: "For Dev containers, use the value /. Dependabot will search the .devcontainer.json,
// .devcontainer/devcontainer.json, and .devcontainer/<anything>/devcontainer.json files from the root directory."
// [core] devcontainers:26-90 does the same relative to whatever folder the entry names.
func devcontainers(dir, name string) []string {
	switch {
	case name == ".devcontainer.json":
		return []string{dir}
	case name != "devcontainer.json":
		return nil
	case path.Base(dir) == ".devcontainer":
		return []string{parent(dir)}
	case path.Base(parent(dir)) == ".devcontainer":
		return []string{parent(parent(dir))}
	}
	return nil
}

// pythonRequirements: the requirement files of pip and uv. [ecosystems]: "Dependabot supports updates to any
// .txt file." [core] python/shared_file_fetcher.rb:34-38 takes a folder that holds any file ending in ".txt" or
// ".in", or a folder called "requirements" (whose files it then reads, :197).
//
// A name ending in ".txt" says nothing about what a file is, so secgate recognises a requirement file by the
// names lockfiles.Recognise knows for pip (requirements*.txt, *constraints*.txt, requirements/*.txt) and by
// "*requirements*.in". A requirement file under another name is not seen (a known gap).
func pythonRequirements(dir, name string) []string {
	rel := strings.TrimPrefix(path.Join(dir, name), "/")
	format, ok := lockfiles.Recognise(rel)
	if !(ok && format == lockfiles.Pip) && !(strings.HasSuffix(name, ".in") && strings.Contains(name, "requirements")) {
		return nil
	}
	if path.Base(dir) == "requirements" && dir != "/" {
		return []string{dir, parent(dir)}
	}
	return []string{dir}
}

// sbtBuild. [ecosystems], "sbt": "build.sbt (root): fetched as a required file" and "{subdir}/build.sbt: scans
// root-level subdirectories (excluding project/, target/, .git, .github)". [core] sbt:16-25, :79-83. "Root" is
// the folder the entry names.
func sbtBuild(dir, name string) []string {
	if name != "build.sbt" {
		return nil
	}
	if dir == "/" || slices.Contains([]string{"project", "target", ".git", ".github"}, path.Base(dir)) {
		return []string{dir}
	}
	return []string{dir, parent(dir)}
}

// gradleBuild. [ecosystems], "Gradle": build.gradle, build.gradle.kts, gradle/libs.versions.toml. [core]
// gradle:21-22, :56-60 takes every name that ends in one of the two build file names.
func gradleBuild(dir, name string) []string {
	switch {
	case strings.HasSuffix(name, "build.gradle"), strings.HasSuffix(name, "build.gradle.kts"):
		return []string{dir}
	case name == "libs.versions.toml" && path.Base(dir) == "gradle" && dir != "/":
		return []string{parent(dir)}
	}
	return nil
}

// suffixed: the name ends in one of the suffixes, compared without regard to case when fold is set.
func suffixed(fold bool, suffixes ...string) func(dir, name string) []string {
	return func(dir, name string) []string {
		if fold {
			name = strings.ToLower(name)
		}
		for _, suffix := range suffixes {
			if strings.HasSuffix(name, suffix) && len(name) > len(suffix) {
				return []string{dir}
			}
		}
		return nil
	}
}

// ecosystems is the catalogue, sorted by value. Every value of the documentation's table has an entry.
var ecosystems = []ecosystem{
	// [ecosystems] "APM": "git dependencies declared in apm.yml manifest files". [core] apm:17, :21-22; it reads
	// apm.yml and apm.lock.yaml of the folder and nothing else (:52, :62).
	{value: "apm", locate: named("apm.yml")},
	// [core] bazel:19-20, :29-31: WORKSPACE, WORKSPACE.bazel, or a name ending in MODULE.bazel.
	{value: "bazel", locate: either(named("WORKSPACE", "WORKSPACE.bazel"), suffixed(false, "MODULE.bazel"), named("MODULE.bazel")), reach: reachUnread},
	// [core] bun:38-40: package.json; workspaces are followed (:293). [ecosystems] "Bun": bun.lock.
	{value: "bun", locate: named("package.json"), reach: reachWorkspace, second: true},
	// [options], "directories or directory": "(for example, the package.json or Gemfile)". [core] bundler:24-28:
	// Gemfile, gems.rb, or a "*.gemspec" directly in the folder; files they include are followed (:197).
	{value: "bundler", locate: either(named("Gemfile", "gems.rb"), suffixed(false, ".gemspec")), reach: reachIncludes},
	// [core] cargo:22-24: Cargo.toml; workspace members and path dependencies are followed (:114, :151).
	{value: "cargo", locate: named("Cargo.toml"), reach: reachWorkspace},
	// [core] composer:20-22 with package_manager.rb:16: composer.json; path repositories are followed (:131).
	{value: "composer", locate: named("composer.json"), reach: reachIncludes},
	// [core] conda:14-22: environment.yml or environment.yaml, and nothing else (:34-35).
	{value: "conda", locate: named("environment.yml", "environment.yaml")},
	// [ecosystems] "Deno": deno.json and deno.jsonc. [core] deno:13, :21-23.
	{value: "deno", locate: named("deno.json", "deno.jsonc"), reach: reachUnread},
	{value: "devcontainers", locate: devcontainers},
	// [options], the first example: "Look for a Dockerfile in the root directory". [core] docker:12, :25-27,
	// :56-61: every file directly in the folder whose name matches /dockerfile|containerfile/i, anywhere in the
	// name. secgate recognises less than that, on purpose: the word as the whole name, at its start or at its
	// end, set off by ".", "-" or "_" (Dockerfile, Dockerfile.dev, api.dockerfile, build-Containerfile). The
	// updater's rule also takes "dockerfile_test.go" or "about-dockerfiles.md", files that hold no base image
	// to update; calling those uncovered manifests would be a false verdict. The updater also reads the YAML
	// files of the folder that look like Kubernetes resources or Helm values (shared_file_fetcher.rb:17, :60-95)
	// — files without a name of their own. Both are known gaps.
	{value: "docker", locate: matching(`(?i)^(dockerfile|containerfile)$|^(dockerfile|containerfile)[._-]|[._-](dockerfile|containerfile)$`)},
	// [core] docker/lib/dependabot/docker_compose/file_fetcher.rb:9, :30-32: every file directly in the folder
	// whose name matches /(docker-)?compose(-[\w]+)?(?>\.[\w-]+)?\.ya?ml/i. The atomic group is written as a
	// plain one here: what follows it must start with a dot, which the group's own characters never are, so
	// giving characters back cannot make a difference.
	{value: "docker-compose", locate: matching(`(?i)(docker-)?compose(-[\w]+)?(\.[\w-]+)?\.ya?ml`)},
	// [core] dotnet_sdk:14-16, :40: global.json.
	{value: "dotnet-sdk", locate: named("global.json")},
	// [core] elm:15-17, :42 with package_manager.rb:14: elm.json.
	{value: "elm", locate: named("elm.json")},
	{value: "github-actions", locate: githubActions},
	// [core] git_submodules:17-19, :40: .gitmodules.
	{value: "gitsubmodule", locate: named(".gitmodules")},
	// [core] go_modules:16-18: go.mod or go.work.
	{value: "gomod", locate: named("go.mod", "go.work"), reach: reachIncludes},
	{value: "gradle", locate: gradleBuild, reach: reachModules},
	// [ecosystems] "Helm Charts". [core] helm:9, :32-34 reads every YAML file directly in the folder and
	// Chart.lock. Chart.yaml is the file Helm itself requires of a chart (Helm's convention, not GitHub's
	// documentation); the other YAML files of a chart have no name of their own.
	{value: "helm", locate: named("Chart.yaml")},
	// [ecosystems] "Julia": "Project.toml/Manifest.toml". [core] julia:14-16: /^(Julia)?Project\.toml$/i.
	{value: "julia", locate: matching(`(?i)^(Julia)?Project\.toml$`), reach: reachUnread},
	// [ecosystems] "Maven": "supports updates to pom.xml files". [core] maven:32-34; modules are followed (:174).
	{value: "maven", locate: named("pom.xml"), reach: reachModules},
	// [core] hex:22-24: mix.exs; umbrella applications and path dependencies are followed (:76, :85).
	{value: "mix", locate: named("mix.exs"), reach: reachWorkspace},
	// [ecosystems] "Nix": "monitors your flake.lock file". [core] nix:14-16 wants flake.nix and flake.lock, and
	// reads nothing else (:42, :51).
	{value: "nix", locate: named("flake.lock")},
	// [options], the first example: "Look for package.json and lock files in the root directory". [core]
	// npm_and_yarn:43-45; workspaces and path dependencies are followed (:526, :744).
	{value: "npm", locate: named("package.json"), reach: reachWorkspace},
	// [core] nuget/helpers/lib/NuGetUpdater/NuGetUpdater.Core/Discover/DiscoveryWorker.cs:264-275: the files of
	// the folder with one of these extensions are where discovery starts; a solution names projects elsewhere.
	// Neither page of the documentation names a file of NuGet.
	{value: "nuget", locate: suffixed(true, ".sln", ".slnx", ".proj", ".csproj", ".fsproj", ".vbproj"), reach: reachModules},
	// [ecosystems] "OpenTofu": ".tf and .tofu configuration files, including terragrunt.hcl files". [core]
	// opentofu:23-25 (".tf", ".tofu", ".hcl"); modules referred to by a local path are followed (:87). Of the
	// ".hcl" files secgate recognises terragrunt.hcl only: the ending is shared with files that are no
	// Terraform configuration.
	{value: "opentofu", locate: either(suffixed(false, ".tf", ".tofu"), named("terragrunt.hcl")), reach: reachLocal, second: true},
	// [ecosystems] "pip and pip-compile": any .txt file, and pyproject.toml. [core] python/file_fetcher.rb:18
	// (Pipfile, setup.py, setup.cfg) and shared_file_fetcher.rb:34-38; "-r" and "-c" lines are followed (:242).
	{value: "pip", locate: either(named("pyproject.toml", "Pipfile", "setup.py", "setup.cfg"), pythonRequirements), reach: reachIncludes},
	// [ecosystems] "pre-commit": ".pre-commit-config.yaml files". [core] pre_commit:13, :22-24, and nothing
	// else is read (:46, :54).
	{value: "pre-commit", locate: matching(`(?i)\.pre-commit(-config)?\.ya?ml$`)},
	// [core] pub:18-20: pubspec.yaml; every pubspec.yaml of the repository may be read (:34).
	{value: "pub", locate: named("pubspec.yaml"), reach: reachWorkspace},
	// [ecosystems] "Rust toolchain": "rust-toolchain.toml and rust-toolchain files". [core] rust_toolchain:17-22,
	// :44-47 with rust_toolchain.rb:22-24.
	{value: "rust-toolchain", locate: named("rust-toolchain.toml", "rust-toolchain")},
	{value: "sbt", locate: sbtBuild, reach: reachModules},
	// [core] swift:20-23: Package.swift (or a Package.resolved inside an Xcode project, which is a lock file).
	{value: "swift", locate: named("Package.swift"), reach: reachUnread},
	// [core] terraform:23-25 (".tf", ".hcl"). See opentofu for ".hcl".
	{value: "terraform", locate: either(suffixed(false, ".tf"), named("terragrunt.hcl")), reach: reachLocal},
	// [core] uv:19-46: "Repo must contain a requirements.txt, uv.lock, requirements.in, or pyproject.toml";
	// workspace members and path dependencies are followed.
	{value: "uv", locate: either(named("pyproject.toml", "uv.lock"), pythonRequirements), reach: reachWorkspace, second: true},
	// [ecosystems] "vcpkg": "your vcpkg.json manifest file". [core] vcpkg:17-19, :36, :44 with vcpkg.rb:36-39.
	{value: "vcpkg", locate: named("vcpkg.json", "vcpkg-configuration.json")},
}

// byValue finds an ecosystem by its YAML value. The value is compared as written: the documentation gives the
// values in lower case and says nothing of other spellings.
func byValue(value string) (*ecosystem, bool) {
	for i := range ecosystems {
		if ecosystems[i].value == value {
			return &ecosystems[i], true
		}
	}
	return nil, false
}

// claim is one ecosystem's reading of a file: an entry of that ecosystem naming one of dirs has the file read.
type claim struct {
	eco  *ecosystem
	dirs []string
}

// claims lists the ecosystems whose updater takes the file at rel (a clean, slash-separated path relative to
// the top of the tree) for a manifest. A file may belong to several: a package.json is read by "npm" and by
// "bun", a ".tf" file by "terraform" and by "opentofu". An entry of any one of them covers it.
func claims(rel string) []claim {
	dir, name := "/"+path.Dir(rel), path.Base(rel)
	if dir == "/." {
		dir = "/"
	}
	// A YAML file in the workflow folder is a workflow, whatever its name: "compose.yml" there is not what
	// docker-compose updates.
	workflow := dir == workflowDir && yamlName.MatchString(name)
	var out []claim
	for i := range ecosystems {
		if workflow && ecosystems[i].value != "github-actions" {
			continue
		}
		if dirs := ecosystems[i].locate(dir, name); len(dirs) > 0 {
			out = append(out, claim{eco: &ecosystems[i], dirs: dirs})
		}
	}
	return out
}

// lockEcosystems says which ecosystems keep the lock file formats that lockfiles.Recognise knows — the lock
// files Trivy reads. A lock file tells of dependencies whether or not the manifest it was made from is in the
// tree; where no manifest of one of these ecosystems lies beside it, secgate cannot tell from names alone which
// entry would have to cover it, and reports that.
//
// A format without an ecosystem here is one for which the documentation's table has no value (Conan, CocoaPods),
// or one whose place in it secgate has not established (pylock.toml; a ".deps.json" file, which a build writes).
var lockEcosystems = map[lockfiles.Format][]string{
	lockfiles.NPM:           {"npm"},
	lockfiles.Yarn:          {"npm"},
	lockfiles.PNPM:          {"npm"},
	lockfiles.Bun:           {"bun"},
	lockfiles.Pip:           {"pip", "uv"},
	lockfiles.Pipenv:        {"pip"},
	lockfiles.Poetry:        {"pip"},
	lockfiles.UV:            {"uv"},
	lockfiles.Bundler:       {"bundler"},
	lockfiles.Cargo:         {"cargo"},
	lockfiles.Composer:      {"composer"},
	lockfiles.GoMod:         {"gomod"},
	lockfiles.Pom:           {"maven"},
	lockfiles.Gradle:        {"gradle"},
	lockfiles.SBT:           {"sbt"},
	lockfiles.NuGetLock:     {"nuget"},
	lockfiles.NuGetConfig:   {"nuget"},
	lockfiles.PackagesProps: {"nuget"},
	lockfiles.Swift:         {"swift"},
	lockfiles.Pub:           {"pub"},
	lockfiles.Mix:           {"mix"},
	lockfiles.Conda:         {"conda"},
	lockfiles.Julia:         {"julia"},
}

// renovateNames are the places Renovate reads its configuration from, as its documentation lists them
// (https://docs.renovatebot.com/configuration-options/, "Locations for configuration filenames", read on
// 2026-12-21). Not in this list: a "renovate" section inside package.json (deprecated there), and a file a
// self-hosted Renovate was told to read under another name.
var renovateNames = []string{
	"renovate.json", "renovate.jsonc", "renovate.json5",
	".github/renovate.json", ".github/renovate.jsonc", ".github/renovate.json5",
	".gitlab/renovate.json", ".gitlab/renovate.jsonc", ".gitlab/renovate.json5",
	".renovaterc", ".renovaterc.json", ".renovaterc.jsonc", ".renovaterc.json5",
}

// configNames are the two names GitHub reads the configuration from. "You must store this file in the .github
// directory of your repository in the default branch (typically main), at .github/dependabot.yml or
// .github/dependabot.yaml." (https://docs.github.com/en/code-security/concepts/supply-chain-security/about-the-dependabot-yml-file,
// read on 2026-12-21). The page does not say which one counts when both are there.
var configNames = []string{".github/dependabot.yml", ".github/dependabot.yaml"}
