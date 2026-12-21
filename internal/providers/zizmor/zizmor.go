// Package zizmor examines what GitHub runs for a repository — workflows, action definitions, Dependabot and
// pre-commit configuration — with zizmor.
//
// # How zizmor is run
//
// zizmor never reads the examined tree. The engine's walk says which files belong to the tree; kindOf sorts
// them by zizmor's own collection rules; the files zizmor would collect are copied, byte for byte, into a
// private folder (the copy) that holds nothing else of the tree. A second folder (the canary folder) lies next
// to it. Both hold a planted workflow whose weaknesses are known (the canary), and both have random names. One
// sealed process examines the two:
//
//	zizmor --format=json-v1 --offline --no-progress --color=never --no-exit-codes --persona=auditor
//	       --collect=all --no-config --no-ignores <canary folder> <copy>
//
// zizmor's report says what it found; only its log says what it looked at. The log (RUST_LOG, see
// logSelection) is read in full and has to fit, record by record, the one shape described in log.go. Every file
// of the inventory then is in exactly one state: zizmor took it up, loaded it and wrote that it completed it —
// or the file is reported as a gap (core.KindGap, severity high) — or the run is an error.
//
// # What was verified about the pinned version (1.33.1)
//
// (E) is an experiment with the pinned program, kept as the test named where there is one; (S) was read in the
// source of the release, at the path given below crates/zizmor/src.
//
// Collection:
//
//   - A folder with an entry named ".git" is collected as the top of a repository; the log says
//     "request_is_root: true". A file is then an input by its path below that top, compared letter for letter,
//     case included: ".github/workflows/<name>.yml|.yaml" directly in that folder is a workflow,
//     "action.yml|.yaml" anywhere an action, ".github/dependabot.yml|.yaml" a Dependabot configuration,
//     ".pre-commit-config.yaml" and ".pre-commit-hooks.yaml" at the top pre-commit files. A name that is only
//     an extension (".yml") has none. Anything else is passed over without a word.
//     (S registry/input.rs; E TestCollectionRulesMatchZizmor)
//   - Without a ".git" entry zizmor collects by other rules and looks for a configuration in every folder above
//     the one it was given (S config/mod.rs, discover_in_dir; E TestConfigurationAboveTheStage). The folders of
//     the stage therefore have one, and a run whose log does not say "request_is_root: true" for both does not
//     count.
//   - Files that a ".gitignore" in the collected folder names are not collected, also where there is no Git
//     repository; one switch covers that file, ".git/info/exclude" and the user's own ignore file.
//     "--collect=all" turns it off (S registry/input.rs, cli.rs; E: without the flag the canary folder comes up
//     empty, TestRunsThatMustNotCount). A ".gitignore" in a folder above the collected one and files named
//     ".ignore" are obeyed in neither mode (E, by hand: each was given a pattern that names everything; for the
//     command line used here TestConfigurationAboveTheStage keeps it).
//
// Loading:
//
//   - A file is read as UTF-8 text before anything else. One that is not valid UTF-8 stops the whole run with
//     exit code 1 (E). Such files are not handed over; they are reported (TestFilesZizmorCannotLoad).
//   - A file that is not valid YAML is skipped with " WARN … failed to parse input: <message>" — no file is
//     named, it is the one taken up in the record before. A UTF-8 byte order mark has this effect. A file that
//     is YAML but does not match the schema of its kind (an empty file too) is skipped with " WARN … failed to
//     validate file://<path> as <kind>: …". The run goes on and ends with exit code 0. (E, same test)
//   - A file that passes the schema and still cannot be turned into zizmor's model stops the whole run: exit
//     code 1, no report, "fatal: no audit was performed" and "failed to load file://<path> as <kind>". Seen
//     with a step whose "uses:" is no valid reference, with a Dependabot group that lacks "patterns", and with
//     a quoted scalar continued in the first column (E, same test). The provider takes that file out, reports
//     it, and runs zizmor again over the rest.
//   - An audit that returns an error stops the run likewise, with "'<audit>' audit failed on file://<path>"
//     (S main.rs). No file was found that makes the pinned version do this; the handling is exercised with a
//     stand-in for zizmor (TestFilesThatStopZizmor).
//
// Output:
//
//   - Exit codes: with "--no-exit-codes" 0 whatever was found, otherwise 11 to 14 by the highest severity; 1
//     when zizmor gives up, 2 for a command line it does not accept, 3 when it collected nothing (S main.rs,
//     registry.rs; E TestRunsThatMustNotCount). The report is written once, after the last audit.
//   - The report format "json-v1" is an array of objects with exactly the fields of rawFinding. Rows and
//     columns count from zero. Severity is Informational, Low, Medium or High; confidence Low, Medium or High;
//     persona Regular, Pedantic or Auditor. Only findings that were not held back are in it.
//     (S output/json/v1.rs, finding.rs, finding/location.rs; E TestStoredRunsAreCurrent)
//   - zizmor sorts findings into three personas and holds back those above the one chosen (default: regular).
//     "--persona=auditor" holds nothing back (S registry.rs; E: the canary's fourth step is reported under no
//     other persona).
//
// What changes the result:
//
//   - A configuration file: at the top of a collected folder the first that exists of ".github/zizmor.yml",
//     ".github/zizmor.yaml", "zizmor.yml", "zizmor.yaml". It can switch an audit off, hide findings by place,
//     change an audit's settings (which can also make it stricter) and give its findings another severity.
//     "--no-config" keeps it from being loaded. (S config/mod.rs; E TestTreeCannotQuietZizmor)
//   - A comment "# zizmor: ignore[<audit>,…]" on a line of a finding hides it. With "--no-ignores" the finding
//     is reported, marked "ignored": true. That flag also undoes the hiding by place of a configuration, but
//     not the rest of it: both flags are needed. (S finding/location.rs, registry.rs; E the same test)
//   - A lockfile ".github/workflows/actions.lock": the workflows it names count as pinned. The log says
//     "(actions lockfile=true)". A file of that name that is no lockfile stops the run. It is read whatever
//     "--no-config" says: what keeps it out is that it is not copied. (S registry/input.rs; E
//     TestLockfileIsReadWhateverZizmorIsTold, stored runs "honor-lockfile" and "honor-broken-lockfile")
//   - The environment: GH_TOKEN, GITHUB_TOKEN, ZIZMOR_GITHUB_TOKEN, GH_HOST, ZIZMOR_OFFLINE,
//     ZIZMOR_NO_ONLINE_AUDITS, ZIZMOR_CONFIG, ZIZMOR_RENDER_LINKS, ZIZMOR_SHOW_AUDIT_URLS, ZIZMOR_NACHES,
//     NO_COLOR, FORCE_COLOR, CLICOLOR_FORCE, CI, GIT_CEILING_DIRECTORIES and RUST_LOG are all it reads
//     (S cli.rs, main.rs, utils.rs, registry/input/root.rs). There is no variable for the persona, the
//     thresholds or the collection mode, and no configuration outside the collected folders.
//
// Network:
//
//   - With "--offline" zizmor uses no network and leaves out five audits, naming each in its log before it
//     audits anything: impostor-commit, known-vulnerable-actions, ref-confusion, ref-version-mismatch and
//     stale-action-refs (E stored runs; S registry.rs). A token in the environment is not used then (E).
//   - Without the flag and without a token it warns that it "is running in offline mode by default". A run
//     with that warning in its log does not count: the flag did not arrive.
//
// The log:
//
//   - Its shape is in log.go. An expression zizmor cannot parse is printed as it stands, line breaks included:
//     a file of the tree can add lines that look like records (E TestForgedLogLines). It cannot remove one, and
//     it cannot name a file of the stage.
//   - A warning an audit writes about a file ("couldn't parse expression", an unknown shell, …) carries the
//     audit and the file in its span (E stored run "warnings").
//
// # How the tree is kept from deciding the result
//
// By default (policy.suppressions is not "honor") nothing in the tree has a say:
//
//   - Its zizmor configuration and its lockfile are not copied, and "--no-config" is given. The canary folder
//     has a configuration of its own that switches off the audit of the canary's third step; a run in which
//     that finding is missing does not count.
//   - "--no-ignores" is given. The canary's second step carries an ignore comment; a run in which its finding
//     is missing, or not marked as ignored, does not count. Findings of the tree that carry such a comment are
//     reported like any other, and counted in a note.
//   - Its ignore files are not copied, and "--collect=all" is given. The canary folder has a ".gitignore" that
//     names everything; a run that did not take up the canary there does not count.
//   - zizmor gets the toolchain's sealed environment: none of the variables above but RUST_LOG, which the
//     provider sets; no network, no program to start, a throw-away home (TestZizmorRunsSealed).
//   - A file cannot speak for zizmor. Lines it adds to the log name no file of the stage, because the folder
//     names are random; a record that fits nothing zizmor is known to write is reported
//     ("gap.scanner-warning"). A file whose name would make the log ambiguous is not handed over and is
//     reported (see unusable).
//   - A file cannot stop the examination of the others: see "Loading" above.
//
// With policy.suppressions: honor, zizmor is run a second time over the same copy, to which the tree's own
// configuration files and lockfile were added, without "--no-config" and "--no-ignores". The findings are those
// of the second run, and a note says how many the comments and how many the configuration took away (and how
// many it reweighed or added). The canary folder then has to show the opposite: its comment and its
// configuration hide their two findings. The second run must take up and load the same files as the first.
// When it fails, the findings of the first run are reported and the run is an error.
//
// Ignore files are obeyed in neither case: which files belong to the tree is the engine's decision.
//
// # When a run does not count
//
// A run that may have been incomplete is an error (TestRunsThatMustNotCount, TestLogMustFit):
//
//   - an exit code other than 0 that cannot be put down to one file of the tree; output longer than is kept;
//   - a report that is not the verified format, or that speaks of a file the log does not say was examined;
//   - a log without the pinned version's banner; a folder not read as the top of a repository; a file taken up
//     that was not put there, or as another kind than kindOf says; a count of loaded files that does not fit
//     the records; a lockfile where none was given; an audit left out other than the five; a loaded file
//     without a record that it was completed, or such a record for a file that was not loaded;
//   - a canary that was not taken up and completed in both folders, or whose findings do not prove that the
//     audits ran, that comments and configuration were not obeyed, and that every persona was reported.
//
// A file of the inventory that zizmor did not examine is a gap: unreadable or too large
// ("gap.ci-unreadable"), not UTF-8, not YAML, not matching its schema or stopping zizmor ("gap.ci-unparsed"),
// not handed over because of its name, not fitting into the copy at its own path (on a file system that
// ignores case, a path that differs from another only in the case of the file's name or of a folder on the way;
// TestPathsThatDifferOnlyInCase), passed over by zizmor, or stopping an audit ("gap.ci-unexamined"). A file
// that was examined and about which an audit wrote a warning is reported too ("gap.ci-partial"). So is a file
// whose name differs only in case from one zizmor collects (".github/workflows/ci.YML", "Action.yml"): zizmor
// passes it over, and whether GitHub or a runner on a file system that ignores case uses it cannot be known
// here.
//
// # Findings
//
// zizmor is asked for everything and its own thresholds are never used: what matters is decided by the gate.
// A finding keeps the audit's name as its ID, zizmor's severity (a word this code does not know is rated high
// and said to be so) and confidence, the place of its primary location and a link to the audit's page. A
// finding of the pedantic or auditor persona says so in its description. The anchor is a hash of the audit, the
// route to the spot without its indices and the text of the spot; that text, like every other piece of the
// file, never leaves the process in clear. Findings about Dependabot and pre-commit files are filed under the
// same check as those about workflows.
//
// # Known gaps
//
// What this check does not see — the list TestKnownGaps pins down:
//
//   - the five audits that have to ask GitHub (above); every result says so in a note;
//   - what zizmor knows less about without the network: it cannot tell whether an action whose name looks
//     like a misspelling exists (typosquat-uses is reported with low confidence), nor which release a commit of
//     actions/checkout is (artipacked rates every commit like a release before 6, the stricter rating);
//   - what a script run by a step does, and what an action or a reusable workflow from another repository
//     does: only the reference to it is examined;
//   - workflows, Dependabot and pre-commit files anywhere but where GitHub reads them at the top of a
//     repository: the tree is taken to be that top;
//   - a file that is a symbolic link: the engine's walk neither follows nor reports links;
//   - YAML anchors and parallel steps, the support for which zizmor calls unfinished: its notice names no
//     file, so the result only carries a note;
//   - the lockfile is not applied unless suppressions are honoured, so an action pinned only there is reported
//     as not pinned;
//   - a configuration can also ask for more than zizmor does by itself (forbid an action, demand a longer
//     cooldown): the tree's own has no say either way, and there is no setting to give zizmor one that the
//     policy vouches for;
//   - an ignore file is never obeyed, so a workflow it names is examined even when suppressions are honoured.
//
// Not verified, because it cannot be here: how GitHub itself treats a workflow that is a symbolic link, that
// starts with a byte order mark, or whose name differs in case; and zizmor's behaviour on other systems than
// the one the tests ran on, beyond what its source says (the log is read with either path separator).
package zizmor

import (
	"context"
	"time"

	"github.com/seraphicness/secgate/internal/checks"
	"github.com/seraphicness/secgate/internal/core"
	"github.com/seraphicness/secgate/internal/engine"
)

// ID is the provider's name in configuration and results.
const ID = "zizmor"

type provider struct{}

// New returns the provider.
func New() engine.Provider { return provider{} }

func (provider) Info() engine.ProviderInfo {
	return engine.ProviderInfo{
		ID:      ID,
		Title:   "zizmor — GitHub Actions 워크플로의 약점",
		Stage:   core.StageSource,
		Checks:  []engine.CheckSpec{checks.CIWorkflow},
		Timeout: 10 * time.Minute,
	}
}

// settings has no keys: anything written under providers.zizmor besides the common ones is an error. zizmor is
// always run so that it reports everything it can (see arguments); what matters is decided by the gate.
type settings struct{}

func (provider) Applicable(_ context.Context, env *engine.Env) (bool, string, error) {
	inv, err := takeInventory(env)
	if err != nil {
		return false, "", err
	}
	if inv.empty() {
		return false, "GitHub Actions 워크플로·액션 정의, Dependabot·pre-commit 설정 파일이 없어요", nil
	}
	return true, "", nil
}

func (provider) Run(ctx context.Context, env *engine.Env) (*core.Result, error) {
	res := core.NewResult(ID, core.StageSource)
	var cfg settings
	if err := env.Decode(&cfg); err != nil {
		return res, err
	}
	tool, err := env.Tools.Binary(ctx, "zizmor")
	if err != nil {
		return res, err
	}
	res.Tool = &core.ToolInfo{Name: "zizmor", Version: tool.Version, Digest: "sha256:" + tool.SHA256}
	inv, err := takeInventory(env)
	if err != nil {
		return res, err
	}
	st, err := newStage(env.WorkDir)
	if err != nil {
		return res, err
	}
	s := &session{env: env, tool: tool, st: st, res: res, boms: make(map[string]bool)}
	return res, s.run(ctx, inv)
}
