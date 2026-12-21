// Package dependabot examines whether GitHub's Dependabot is set up to keep the dependencies of the examined
// tree up to date: it reads the configuration file (.github/dependabot.yml) and the names of the files of the
// tree, and reports manifests that no entry of the configuration covers, a configuration that is not what the
// documented format asks for, and entries that are there but open no pull requests.
//
// What the claims rest on. Nothing here could be tried against GitHub: secgate creates no repository, calls no
// API and pushes nothing, and the part of Dependabot that reads and validates the configuration file is a
// service of GitHub whose code is not published. Every statement therefore rests on one of four things, and
// the comments beside the code say which:
//
//   - GitHub's documentation, read on 2026-12-21 (the addresses are in catalogue.go, findings.go and
//     disabled.go): the keys of the file and which of them are required, the values of package-ecosystem, the
//     rules for directory and directories, what an option does to version updates and to security updates;
//   - the source of the updater, github.com/dependabot/dependabot-core at tag v0.409.0 — the program that
//     works on one entry once the file has been accepted: which file names make a folder one it can work on,
//     how the folder of an entry is cleaned and a pattern of directories expanded, how exclude-paths is
//     compared. That GitHub runs this version, unchanged, is an assumption;
//   - experiments with the Ruby functions that source calls (Dir.glob, File.fnmatch?, YAML.safe_load), made
//     with Ruby 4.0.3 on Windows where the source asks for Ruby 4.0.5 on Linux. Their answers are kept in
//     testdata/ruby and the tests compare the Go code with every one of them;
//   - reasoning, where none of the three says anything. Reasoning never carries a verdict: what cannot be
//     decided is reported as a gap.
//
// The schema that SchemaStore publishes for the file is used as a second description of the format, not as an
// authority: TestSchemaAgrees walks it, and every point where it differs from the documentation is written
// down there.
//
// Manifests. The tree is walked once. A file is a manifest when the catalogue (catalogue.go: one entry for
// each of the 34 values of package-ecosystem) has an ecosystem whose updater reads a file of that name; a
// file may belong to several (a package.json to "npm" and to "bun"), and an entry of any one of them covers
// it. A manifest is known by its name alone: what it holds is not read.
//
// Coverage has three answers.
//
//   - Covered: an entry of one of the manifest's ecosystems names the folder the updater reads the file from
//     — by "directory", or by an item of "directories", which may be a pattern — the entry has no
//     "target-branch", and its "exclude-paths" do not leave the file out.
//   - Not covered (uncovered-manifest): no entry names the folder, and none could reach the file some other
//     way.
//   - Undecided, reported as a gap that says why: the only entry that names the folder describes another
//     branch (gap.target-branch); a pattern of directories may or may not match the folder
//     (gap.directory-pattern); the documentation and the source read exclude-paths differently and only one
//     reading leaves the file out (gap.exclude-paths); the manifest's ecosystem has an entry for another
//     folder, and its updater also reads manifests that the named one refers to — the members of a workspace,
//     the modules of a build — which secgate does not follow (gap.indirect-coverage).
//
// Manifests that are not covered are reported once per folder and set of ecosystems, at the first of the
// files, naming the others and the entry that would cover them.
//
// Decisions, each on the strict side:
//
//   - Every manifest in the examined scope counts, third-party code kept in the tree included: it is updated
//     by Dependabot, or it is taken out of the scope with "exclude" in secgate's own configuration.
//   - Folders are compared exactly, letter case included. "/app", "app" and "/app/" are one folder (the
//     updater cleans the path; the documentation always writes the leading slash). For GitHub Actions the
//     workflows are read through "/" or through "/.github/workflows", an action.yml only through its own
//     folder; a top folder written "." is not the "/" the updater tests for, so the workflows are undecided.
//   - "directory" is never a pattern. An item of "directories" with "*" or "?" is one; a folder counts as
//     matched only where the pattern matches it name by name. The top folder under "**/*" is covered — the
//     documentation says so and the experiment agrees. Brackets, braces, a backslash, a ".." part, and a
//     wildcard that would have to stand for the folder itself (Ruby gives back "libs" for "libs/*") are
//     undecided.
//   - A pattern of exclude-paths counts as leaving a file out, or as not leaving it out, only when the
//     documentation's reading and the source's agree, for the path relative to the entry's folder and for the
//     path relative to the top of the tree.
//   - An entry with "target-branch" covers nothing on the branch that is examined: the documentation says that
//     only the manifests of the named branch are then checked, and that the options of the entry no longer
//     apply to security updates. secgate does not know which branch it was given.
//   - A lock file is not a manifest (nix and uv, whose updaters ask for one, apart). A lock file without a
//     manifest of its ecosystem beside it, or of a format no ecosystem keeps, is reported as not mapped
//     (gap.manifest-unmapped). A manifest without a lock file is not this provider's question.
//   - The configuration is ".github/dependabot.yml" or ".github/dependabot.yaml", in exactly that spelling.
//     When both are there, when the file is a symbolic link or is excluded from the scope, or when it is
//     larger than 1 MiB, it is not evaluated, and that is one gap (gap.config-unread); nothing is then said
//     about the manifests.
//   - The file is read strictly. Not UTF-8, a byte order mark, a second document, a key written twice in one
//     mapping, a key that is not a plain value, nesting beyond 24 levels or more than 50000 values: not
//     evaluated (gap.config-unread) — the published parser takes the later of two equal keys and the first of
//     two documents without a word, and loses part of a file that starts with a byte order mark, and what
//     GitHub's own parser does is not documented. Aliases and merge keys are resolved, within a bound on the
//     work, and the file is reported once for using them (gap.config-ambiguous): the published parser
//     refuses such a file.
//   - config-invalid is what the documented format rules out: a version other than 2, a missing required key,
//     a key the options reference does not have at that place, a value of the wrong kind, a value outside a
//     list the reference gives as the supported values, two entries of one ecosystem and branch for one
//     folder. Whether GitHub then refuses the whole file is not documented, and the finding says so. Where the
//     reference is silent and the schema is not — the key "name", "deny" for
//     insecure-external-code-execution, directory and directories together, one registry name where the
//     examples have a list — and where a value is 2 or a folder only for some YAML parsers ("0x2", an
//     unquoted 010 or no), the finding is a gap (gap.config-ambiguous). What is written under "registries" is
//     not judged, and never repeated.
//   - A configuration that is not valid is still compared with the manifests: that a manifest has no entry
//     is true either way.
//   - An entry whose package-ecosystem the catalogue does not have is a gap (gap.ecosystem-unknown), and the
//     manifests in the folders it names are then neither covered nor uncovered.
//
// Entries that open no pull requests (disabled.go has the sentences of the documentation they rest on).
// "open-pull-requests-limit: 0" switches version updates off and leaves security updates alone
// (updates-disabled.pull-request-limit). An ignore rule for "*" that nothing narrows, or rules for "*" whose
// update-types add up to all three levels (rules that also name versions are left out of the sum: how the two
// combine is not documented), switch version updates off (updates-disabled.ignore); whether such
// a rule also holds back security updates the documentation and the source answer differently, and the
// finding says both. An allow list all of whose names are ignored admits nothing (updates-disabled.allow).
// What cannot be decided — versions ignored for every dependency, an ignore rule without a name, an empty
// allow list, a dependency-type the reference does not name for the ecosystem — is gap.updates-undecided.
//
// Severity. A verdict about the file as a whole is high: an invalid configuration (config-invalid) may mean
// that no entry of it is applied. A verdict about one folder or one entry is medium: uncovered-manifest,
// no-config, the three updates-disabled findings. A gap is rated like the worst it can stand for — high for
// gap.config-unread, gap.config-ambiguous and gap.ecosystem-unknown; medium for gap.target-branch,
// gap.directory-pattern, gap.exclude-paths, gap.indirect-coverage, gap.updates-undecided,
// gap.manifest-unmapped and gap.manifest-limit. Two gaps are low, because they state a limit of the
// examination and no suspicion: gap.registries (the configuration relies on private registries) and
// gap.renovate (the tree configures Renovate, which secgate does not examine yet — said once, naming the
// files).
//
// The provider has no settings of its own. It is applicable when the tree holds a manifest, a lock file that
// cannot be mapped, or a Dependabot configuration; a tree with manifests and no configuration is examined and
// reported (no-config).
//
// What a finding repeats of the tree — a path, a key, a value of the configuration — is cut to 80 characters
// and freed of control characters, of the characters that reorder or hide text, and of line breaks (shown). A
// finding names at most four files or folders and counts the rest; at most 200 findings of one rule are
// listed, and one more says how many were not; at most 60 problems of one configuration file are listed, and
// the rest counted under their own rule; at most 100000 manifests are examined (gap.manifest-limit).
//
// What this provider does not examine. TestKnownGaps pins each point that a tree can show, with a control:
//
//   - whether Dependabot is switched on at all: alerts, security updates and the dependency graph are
//     settings of the repository on GitHub, not files; nor whether its runs succeed, or whether a private
//     registry can be reached (gap.registries says so where registries are used);
//   - the branch: GitHub reads the configuration from the default branch, secgate reads the tree it is given;
//   - references between manifests (workspaces, modules, "-r" lines, path dependencies): a manifest that is
//     only reached that way is undecided, never covered;
//   - what a manifest holds: a setup.cfg that only configures a linter is still a manifest;
//   - files the updaters read that have no name of their own: requirement files under another name than
//     "requirements*.txt", "*constraints*.txt", "requirements/*.txt" and "*requirements*.in"; the Kubernetes
//     and Helm YAML files the docker and helm updaters read; ".hcl" files other than terragrunt.hcl; and a
//     file the docker updater would take because the word "dockerfile" stands somewhere inside its name;
//   - manifests of package managers the catalogue does not have (CocoaPods and Conan only by their lock
//     files), and a ".deps.json", which a build writes;
//   - Renovate: its configuration is not read; a "renovate" section inside package.json and a file a
//     self-hosted Renovate reads under another name are not even noticed;
//   - an entry that names a folder without manifests, and two entries whose patterns expand to one folder;
//   - options that narrow or delay updates without switching them off: versioning-strategy, cooldown, groups,
//     update-types of allow, a schedule; and whether a name or a dependency-type of allow matches any
//     dependency at all — dependency names are compared as written, letter case included;
//   - the values of options that do not decide what is covered or switched off: labels, assignees, milestone,
//     rebase-strategy, and what stands under commit-message, cooldown, groups and pull-request-branch-name
//     beyond the names of the keys; and everything under the top-level registries key;
//   - workflows anywhere but in ".github/workflows" at the top of the tree;
//   - what is outside the examined scope: excluded in the configuration, or in a folder that tools fill;
//   - a configuration file that is a symbolic link leading out of the tree, which looks like no file at all.
package dependabot

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	secgate "github.com/seraphicness/secgate/internal/config"
	"github.com/seraphicness/secgate/internal/core"
	"github.com/seraphicness/secgate/internal/engine"
)

// ID is the provider's name in configuration and results.
const ID = "dependabot"

// Updates is the check of this provider: whether the automatic updating of dependencies is set up for every
// manifest of the tree.
var Updates = engine.CheckSpec{ID: "sca.updates", Title: "의존성 자동 갱신(Dependabot) 설정이 모든 매니페스트를 덮는지", Kind: core.KindConfig}

type provider struct{}

// New returns the provider.
func New() engine.Provider { return provider{} }

func (provider) Info() engine.ProviderInfo {
	return engine.ProviderInfo{
		ID:      ID,
		Title:   "Dependabot — 의존성 자동 갱신 설정이 모든 매니페스트를 덮는지",
		Stage:   core.StageSource,
		Checks:  []engine.CheckSpec{Updates},
		Timeout: 5 * time.Minute,
	}
}

// settings are the keys under providers.dependabot besides the common ones: there are none. Anything else
// written there is an error.
type settings struct{}

func (provider) Applicable(ctx context.Context, env *engine.Env) (bool, string, error) {
	t, err := scan(ctx, env)
	if err != nil {
		return false, "", err
	}
	if len(t.manifests)+len(t.alone)+len(t.configs) == 0 {
		return false, "Dependabot 이 갱신하는 매니페스트도 Dependabot 설정 파일도 없어요", nil
	}
	return true, "", nil
}

func (provider) Run(ctx context.Context, env *engine.Env) (*core.Result, error) {
	res := core.NewResult(ID, core.StageSource)
	var set settings
	if err := env.Decode(&set); err != nil {
		return res, err
	}
	t, err := scan(ctx, env)
	if err != nil {
		return res, err
	}
	out := &sink{res: res, listed: map[string]int{}, more: map[string]int{}, first: map[string]string{}}
	res.Stats = map[string]any{"manifests": len(t.manifests), "configFiles": len(t.configs)}
	if !env.Tracking() {
		res.Note("검사한 폴더가 Git 저장소가 아니에요. 도구가 채우는 폴더(%s)는 이름만 보고 검사에서 뺐고, 그 안의 매니페스트는 검사하지 않았어요.", strings.Join(secgate.ToolFolders, ", "))
	}

	if len(t.renovate) > 0 {
		out.add(renovateGap(t.renovate))
	}
	for _, l := range t.alone {
		out.add(unmappedGap(l))
	}
	if t.dropped > 0 {
		out.add(limitGap(t.firstDropped, t.dropped))
	}

	switch {
	case len(t.configs) == 0:
		if len(t.manifests) > 0 {
			out.add(noConfig(t.manifests, t.renovate))
		}
	case len(t.configs) > 1:
		out.add(problemFinding(t.configs[1], problem{rule: gapUnread, key: "both",
			what: "`" + t.configs[0] + "` 과 `" + t.configs[1] + "` 이 둘 다 있어요. 문서는 두 이름 중 하나에 두라고만 하고, 둘 다 있을 때 GitHub 가 어느 파일을 읽는지는 적혀 있지 않아요."}))
	case t.outside[t.configs[0]]:
		out.add(problemFinding(t.configs[0], problem{rule: gapUnread, key: "outside",
			what: "이 파일은 있지만 secgate 가 검사하는 범위의 일반 파일이 아니에요: 심볼릭 링크이거나, secgate.yml 의 exclude 에 걸려 있어요. secgate 는 링크를 따라가지 않고 범위 밖의 파일을 읽지 않아요."}))
	default:
		if err := examine(ctx, env, t, out); err != nil {
			return res, err
		}
	}
	out.close()
	return res, nil
}

// examine reads the one configuration file and compares it with the manifests.
func examine(ctx context.Context, env *engine.Env, t *tree, out *sink) error {
	file := t.configs[0]
	data, err := env.ReadFile(file)
	switch {
	case errors.Is(err, engine.ErrTooLarge):
		out.add(problemFinding(file, problem{rule: gapUnread, key: "size", what: fmt.Sprintf("파일이 secgate 가 한 파일에서 읽는 한도(%d바이트)를 넘어요.", engine.MaxFileBytes)}))
		return nil
	case err != nil:
		return fmt.Errorf("Dependabot 설정 파일을 읽지 못했어요: %w", err)
	}
	cfg, problems := readConfig(file, data)
	for _, p := range problems {
		out.add(problemFinding(file, p))
	}
	if cfg == nil {
		return nil
	}
	groups, count, err := assess(ctx, t.manifests, cfg.entries)
	if err != nil {
		return err
	}
	unjudged := 0
	for _, g := range groups {
		if g.state.why == whyUnknown {
			// Said once, by the finding about the entry (gap.ecosystem-unknown).
			unjudged += len(g.files)
			continue
		}
		out.add(groupFinding(cfg, g))
	}
	for _, f := range switchedOff(cfg) {
		out.add(f)
	}
	if cfg.registriesLine > 0 {
		out.add(registriesGap(cfg))
	}
	out.res.Stats["entries"] = len(cfg.entries)
	out.res.Stats["covered"] = count.covered
	out.res.Stats["uncovered"] = count.uncovered
	out.res.Stats["undecided"] = count.undecided
	if unjudged > 0 {
		out.res.Note("secgate 가 모르는 package-ecosystem 값을 쓴 항목이 가리키는 폴더의 매니페스트 %d개는 덮였는지 판정하지 않았어요 (gap.ecosystem-unknown 결과를 보세요).", unjudged)
	}
	return nil
}

// sink takes the findings and bounds how many are listed under one id.
type sink struct {
	res    *core.Result
	listed map[string]int
	more   map[string]int
	// first is the place of the first finding of an id that was not listed.
	first map[string]string
}

func (s *sink) add(f core.Finding) {
	if s.listed[f.ID] >= maxListed {
		if s.more[f.ID]++; s.more[f.ID] == 1 {
			s.first[f.ID] = f.Location.Path
		}
		return
	}
	s.listed[f.ID]++
	s.res.Add(f)
}

// close says how many findings were not listed.
func (s *sink) close() {
	for _, id := range sortedKeys(s.more) {
		s.res.Add(overflow(id, s.first[id], s.more[id]))
	}
}
