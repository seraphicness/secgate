// Package codeql examines first-party source code with CodeQL, GitHub's semantic code analysis: it builds a
// database of the code of each language and runs the security queries of the CodeQL bundle on it. It
// implements the check sast.code, which other providers (semgrep) implement as well.
//
// # Licence: nothing runs without a declaration outside the tree
//
// CodeQL is not open source. The GitHub CodeQL Terms and Conditions (LICENSE.md in the bundle) allow it for
// academic research, for demonstrating CodeQL and for testing OSI-licensed queries; for analysis only of code
// released under an OSI-approved licence ("Open Source Codebase"); and for databases made during automated
// analysis, CI or CD only when that code is also hosted and maintained on GitHub.com. Everything else — any
// private code, any CI use outside that case — needs a paid GitHub Advanced Security licence (sold today as
// GitHub Code Security), under which those two restrictions do not apply. The Terms also forbid making CodeQL
// available to others as a hosted solution.
//
// secgate cannot tell which case applies. So the provider runs only when the configuration says which one does,
// in providers.codeql.license:
//
//	advanced-security    a paid GitHub Advanced Security / Code Security licence covers this use
//	open-source-github   the code is OSI-licensed and hosted and maintained on GitHub.com (CI allowed)
//	open-source          the code is OSI-licensed, not on GitHub.com (not in CI)
//	research             academic research or a demonstration of CodeQL (not in CI)
//
// Without the key the provider is recorded as switched off (skipped, disabled) and says why; with
// "enabled: true" but without the key the run is an error. "open-source" and "research" in a CI run are an
// error. The declaration is the word of whoever writes the configuration; the result repeats it. The
// configuration is read from outside the examined tree (the base branch in a pull request), so a change
// under review cannot declare a licence for itself.
//
// # How the code is examined
//
//  1. The files in scope — the same files every other check sees: neither excluded by the configuration nor
//     in a folder tools fill that Git does not track — are copied, through the confined reader of the
//     environment, into a directory of the run (mirror.go). A symbolic link is not followed. CodeQL reads this
//     copy, never the tree. The copy is bounded by maxSourceFiles and maxSourceBytes; a tree beyond either is
//     an error.
//  2. The languages present are found by file name ending (languages.go). Each supported language gets a
//     database of its own: with one database for several languages one failing extractor ends the whole
//     run (measured). Code in a language CodeQL has no extractor for is a gap.
//  3. The build mode is "none" (buildless) wherever the pinned extractor supports it: actions, cpp, csharp,
//     java, javascript, python, ruby, rust. Go and Swift support only "autobuild" and "manual", which run the
//     tree's own build — its scripts, its Makefiles, its dependency hooks. They are examined only when the
//     configuration says buildModes.<language>: autobuild; otherwise they are a gap. "manual" is not
//     supported.
//  4. CodeQL runs sealed (toolchain.Sealed): a throw-away home, no credentials, PATH an empty directory, every
//     proxy variable at a closed local port, JAVA_TOOL_OPTIONS sending every Java connection there too, and
//     CODEQL_PROXY_HOST/PORT likewise. The machine's own JAVA_TOOL_OPTIONS, _JAVA_OPTIONS and JDK_JAVA_OPTIONS,
//     which could load an agent into CodeQL's Java runtime, never reach it (the toolchain withholds them from
//     every tool). Measured with 2.27.7, under these conditions:
//     - Java (none) asks Maven Central for dependency jars of its own accord; Java does not read *_PROXY. With
//     JAVA_TOOL_OPTIONS every connection went to the proxy address and none left the machine. The jars
//     are then missing: the analysis is poorer, and CodeQL says so (a gap, below).
//     - C# (none) looks for dotnet; failing that, it tries to download and run Microsoft's install script
//     through pwsh or powershell, which an empty PATH does not offer. With dotnet it would run a package
//     restore, that is MSBuild on the tree's project files. So C# needs "dotnet" in hostPrograms, which is
//     allowed only together with an autobuild build mode; otherwise C# is a gap.
//     - JavaScript/TypeScript needs node (the TypeScript parser runs on it), Python needs python and on
//     Windows the py launcher, GitHub Actions needs powershell. Each is a gap unless hostPrograms names
//     the program and it is found on the machine's PATH. node, python and py are allowed outright: the
//     extractors only parse with them. Any other host program requires an autobuild build mode in the
//     configuration. The directory of a named program is put on PATH — everything else in that directory
//     becomes reachable too.
//     - Ruby, Rust, C/C++ need nothing. Rust (none) did not run a build script (build.rs) of the tree.
//     This is a barrier, not a sandbox: a program can still open a socket of its own accord.
//  5. The query suite is one of the bundle's own: security-extended by default (suite: code-scanning,
//     security-and-quality or security-experimental). Only packs in the bundle are used: analyze runs with
//     --no-download, from an empty working directory, with caches in the run's directory.
//  6. The tree's own CodeQL configuration is not used: qlpack.yml, codeql-pack.yml, codeql-workspace.yml and
//     their lock files, everything below .github/codeql (code scanning's configuration file and its
//     "extensions" model packs) and QL source (.ql, .qll, .qls) are not copied, and analyze runs with
//     --no-database-extension-packs and --no-database-threat-models (the CLI otherwise applies model packs
//     from an "extensions" folder of the codebase). treeConfig: true lifts both; the result lists the files.
//  7. A canary (canary.go) is planted for every language that has one: a file with a weakness the suite is
//     known to report, in a folder with a random name. A report without it is an error.
//  8. The SARIF report is read strictly (sarif.go): UTF-8, one document, no duplicate keys, bounded nesting
//     and size, no undeclared field, exactly one run by CodeQL with one invocation.
//
// # What becomes of the report
//
//   - A result becomes a finding of sast.code with the rule id as its id. Severity: the rule's
//     "security-severity" (a CVSS-like score) with the CVSS cut-offs; without one, "problem.severity"
//     (error: high, warning: medium, recommendation: low); with neither, high. Confidence from "precision".
//     CWE ids from the "external/cwe/cwe-N" tags. The location is the primary location below the source
//     root; the anchor is CodeQL's primaryLocationLineHash (a hash of the line's text with an occurrence
//     number), so that an edit elsewhere in the file keeps the finding's identity. The message is the
//     description; the first code flow, at most six steps, is the evidence ("file:line → …").
//   - What CodeQL says about its own run is a gap: extraction errors (high) and warnings (medium) per
//     language; any other notification of level warning or error (medium, high) — the Java analysis-quality
//     warning among them; executionSuccessful false is an error. Notifications of level note or none are
//     counted (stats) and not reported.
//   - Every file of an examined language that CodeQL does not list among the files it extracted is a gap
//     (gap.file-not-extracted). Extractors skip files without a word — large ones, generated-looking ones.
//   - A language that could not be examined (no extractor, needs a build, needs a program, the database
//     could not be made, a language took longer than languageTimeout, its database grew beyond
//     maxDatabaseBytes) is a gap. A failed analysis of a database that was made is an error.
//   - Results beyond maxResults are a gap.
//
// Text repeated from the report is one line, bounded, free of control and formatting characters
// (shown); the engine masks credentials in it as in any finding.
//
// # Settings
//
// Under providers.codeql, besides enabled and timeout (default 2 hours):
//
//	license           required, see above
//	languages         examine only these (default: every supported language present)
//	skipLanguages     do not examine these, without a gap (a note says so); also accepts unsupported ones
//	buildModes        per language: none (where supported) or autobuild — autobuild runs the tree's build
//	hostPrograms      programs of the machine the extractors may start (node, python, py; others only with
//	                  an autobuild build mode)
//	suite             security-extended (default), code-scanning, security-and-quality, security-experimental
//	threads, ram      passed to CodeQL (default 2 threads, 4096 MB)
//	languageTimeout   time for one language, database and analysis (default 30m, 1m to 24h)
//	maxSourceFiles    files copied (default 200000)
//	maxSourceBytes    bytes copied (default 1 GiB)
//	maxDatabaseBytes  size of one database (default 8 GiB); measured after it is made
//	maxResults        results kept (default 20000)
//	treeConfig        let the tree's CodeQL configuration take effect (default false)
//
// Databases, the copy of the tree and the caches live in the run's own directory, removed by the engine when
// the run ends; each database is removed as soon as its language is done.
//
// # Obtaining CodeQL
//
// CodeQL is distributed as a bundle: a directory of some 1.3 GB (the launcher, a Java runtime, extractors and
// query packs; 3.1 GB on macOS), not one executable. The toolchain pins it like any tool — the release
// codeql-bundle-v2.27.7 of github/codeql-action, one SHA-256 per platform (toolchain.Bundles) — downloads it
// once into the cache, hashes the release file before every use and unpacks it into the run's private
// directory, refusing links, paths outside the bundle and anything beyond its size bounds. Every unpacked file
// is hashed, and before every CodeQL command the whole tree is compared with that record: a file added,
// removed or changed stops the run. The provider asks for it with locateTool and checks that the launcher sits
// in a CodeQL distribution. Unpacking takes a minute or two at the start of each run; a run in offline mode
// needs the release file in the cache already.
//
// # What this provider does not examine
//
// Pinned down by TestKnownGaps where a test can show it:
//
//   - files reached through a symbolic link: the walk does not follow links, so they are not copied;
//   - code in a file whose name ending is not in the language table (a script without an ending, a
//     template under another name), and HTML, JSON and YAML other than workflows, which the JavaScript
//     extractor reads as well: they count for no language and their absence from the analysis is not
//     reported;
//   - Go and Swift, without an autobuild build mode; C#, JavaScript/TypeScript, Python and GitHub Actions
//     without their host programs (each a gap, not silence);
//   - dependencies: code of libraries is not in the database in build mode "none" (and the Java extractor
//     cannot fetch them here), so flows through library code are judged by CodeQL's models alone;
//   - languages without a canary (cpp, csharp, go, python, rust, swift, actions): their analysis is not proven
//     to have worked beyond CodeQL's own report;
//   - C/C++ in build mode "none" when several files define the same function (several programs with a main
//     in one tree): measured with 2.27.7, a weakness in such a main was not reported (see canary.go);
//   - the licence declaration is not verified.
package codeql

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/seraphicness/secgate/internal/checks"
	"github.com/seraphicness/secgate/internal/config"
	"github.com/seraphicness/secgate/internal/core"
	"github.com/seraphicness/secgate/internal/engine"
	"github.com/seraphicness/secgate/internal/toolchain"
)

// ID is the provider's name in configuration and results.
const ID = "codeql"

// toolName is the name of CodeQL in the toolchain's bundle list.
const toolName = "codeql"

// errNoLicense is returned by settings.normalize when no licence is declared.
var errNoLicense = errors.New("providers.codeql.license 가 없어요")

// locateTool returns the launcher of the pinned CodeQL bundle, unpacked and verified. A variable only so that
// unit tests can run the provider without the bundle.
var locateTool = func(ctx context.Context, env *engine.Env) (*toolchain.Tool, error) {
	return env.Tools.Bundle(ctx, toolName)
}

type provider struct{}

// New returns the provider.
func New() engine.Provider { return provider{} }

func (provider) Info() engine.ProviderInfo {
	return engine.ProviderInfo{
		ID:      ID,
		Title:   "CodeQL — 소스 코드 심층 정적 분석",
		Stage:   core.StageSource,
		Checks:  []engine.CheckSpec{checks.SASTCode},
		Timeout: 2 * time.Hour,
	}
}

func (provider) Applicable(_ context.Context, env *engine.Env) (bool, string, error) {
	found := false
	err := env.Walk(func(rel string, _ os.DirEntry) error {
		if languageOf(rel) != "" {
			found = true
			return filepath.SkipAll
		}
		return nil
	})
	if err != nil {
		return false, "", err
	}
	if !found {
		return false, "분석할 소스 코드 파일이 없어요", nil
	}
	return true, "", nil
}

func (provider) Run(ctx context.Context, env *engine.Env) (*core.Result, error) {
	res := core.NewResult(ID, core.StageSource)
	var cfg settings
	if err := env.Decode(&cfg); err != nil {
		return res, err
	}
	if err := cfg.normalize(env.CI); err != nil {
		if errors.Is(err, errNoLicense) && env.Common.Enabled != config.ToggleOn {
			res.Status, res.Skip = core.StatusSkipped, core.SkipDisabled
			res.Reason = "CodeQL 은 라이선스 조건이 있어서, 설정 providers.codeql.license 로 어떤 경우인지(advanced-security, open-source-github, open-source, research) 밝혀야 실행해요"
			return res, nil
		}
		if errors.Is(err, errNoLicense) {
			return res, fmt.Errorf("설정에서 켜 두었지만(enabled: true) %w. CodeQL 이용 약관상 어떤 경우에 쓰는지 밝혀야 해요", err)
		}
		return res, err
	}
	res.Note("CodeQL 이용 조건: 설정에서 %q 로 밝혔어요 (secgate 가 확인할 수 없는 선언이에요).", cfg.License)

	tool, err := locateTool(ctx, env)
	if err != nil {
		return res, err
	}
	if err := hasDistribution(tool.Path); err != nil {
		return res, err
	}
	res.Tool = &core.ToolInfo{Name: toolName, Version: tool.Version, Digest: "sha256:" + tool.SHA256}

	s := &scan{env: env, res: res, tool: tool, cfg: &cfg}
	if err := s.setUp(); err != nil {
		return res, err
	}
	m, err := copyTree(env, filepath.Join(env.WorkDir, "src"), &cfg)
	if err != nil {
		if errors.Is(err, errBudget) {
			return res, fmt.Errorf("검사할 트리가 설정한 한도보다 커서 CodeQL 에 넘기지 못했어요: %w", err)
		}
		return res, err
	}
	s.mirror = m
	if len(m.held) > 0 {
		res.Note("트리 안의 CodeQL 설정 파일은 쓰지 않았어요 (providers.codeql.treeConfig 가 꺼져 있어요): %s", example(m.held))
	}
	todo := s.plan()
	var langs []string
	for _, l := range todo {
		langs = append(langs, l.Name)
	}
	if s.canary, err = canaryFolder(); err != nil {
		return res, err
	}
	if err := plant(m.dir, s.canary, langs); err != nil {
		return res, err
	}
	for _, l := range todo {
		if err := s.examine(ctx, l); err != nil {
			return res, err
		}
	}
	res.Stats = map[string]any{"files": m.files, "bytes": m.bytes, "languages": s.stats, "license": cfg.License, "suite": cfg.Suite}
	return res, nil
}

// hasDistribution checks that the launcher sits in a CodeQL distribution: CodeQL needs the rest of the bundle
// beside it. The pinned bundle has it; the check guards against a pin that names something else.
func hasDistribution(launcher string) error {
	dir := filepath.Dir(launcher)
	for _, part := range []string{"tools/codeql.jar", "qlpacks", "javascript/codeql-extractor.yml"} {
		if _, err := os.Stat(filepath.Join(dir, filepath.FromSlash(part))); err != nil {
			return fmt.Errorf("CodeQL 실행 파일 옆에 CodeQL 배포본(%s)이 없어요. 고정된 CodeQL 묶음이 아닌 것 같아요", part)
		}
	}
	return nil
}
