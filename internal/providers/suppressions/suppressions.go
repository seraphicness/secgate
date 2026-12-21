// Package suppressions lists what the examined tree does to make security tools look away.
//
// Every scanner has a way to be told "not this one": a comment beside the code, a file of exceptions, a
// setting in its configuration. secgate's own rule is that a tree cannot switch off the checks it is judged
// by (docs/architecture.md §8): its providers run each tool with those mechanisms out of effect, unless the
// owner asks otherwise (policy.suppressions: honor), and the only exceptions that count are the rules of
// policy.ignore, which need a reason and an expiry. What remains unanswered is the question an owner has
// about any repository: which exceptions does this tree carry, where, and which of them are doing something
// right now? This provider answers it. It runs no tool. It reads the tree once and reports every marker it
// knows, one finding for each.
//
// # What is reported
//
// The knowledge is a catalogue (catalogue.go; the entries are in inline.go and files.go). An entry names a
// tool and one mechanism of it, says in which files it applies and how the tool itself recognises it — its
// own expression or the keys of its own configuration, taken from the tool's source at a named version —,
// what it switches off, what secgate's provider for that tool does about it, and where each of these facts
// comes from (an experiment with the pinned tool, a file and line of its source, or its documentation). The
// kinds of entries:
//
//   - markers inside files ("# nosec", "trivy:ignore:…", "gitleaks:allow"), found line by line;
//   - a tool's own list of exceptions (".gitleaksignore", ".trivyignore"), every entry of which is reported;
//   - settings of a tool's configuration file, named by their place in the document
//     ("advisories.ignore[]"), with one catch-all entry for each configuration of a tool secgate runs or
//     will run: every setting that is neither classified nor listed as harmless is reported as
//     "not classified", so that a setting the catalogue does not know cannot pass unseen.
//
// Dependabot's "ignore" lists are not in the catalogue: the dependabot provider reports them.
//
// A finding has the id "suppression.<tool>.<mechanism>", the path and line of the marker, a title that names
// the tool, the mechanism and — where the marker says it — the rules switched off, and as evidence the
// marker itself, as the tool's rule matches it: never what stands before it on its line (beside a marker of
// a secret scanner that is the secret), and after it only what the rule takes for part of the marker (for
// Checkov, zizmor, Semgrep, ESLint and Terrascan that includes the reason or the list written behind it).
// It is cleaned of control and format characters and bounded. A configuration value that may hold a credential (an allow-listed secret, a pattern for one, any
// value of a setting that is not classified) is not shown at all; the evidence then says what kind of value
// it is.
//
// # Severity
//
// The severity says whether the marker changes what secgate reports:
//
//	the tool is run by secgate, and in the current mode of policy.suppressions
//	  the marker takes effect in secgate's run                      medium
//	  secgate's provider takes it out of effect                     low
//	  the provider does not read a file at that place               low
//	the design plans a provider for the tool and none exists yet    medium  (nothing is known to stop it)
//	secgate does not run the tool                                   low     (an inventory)
//
// "Takes it out of effect" is a statement about another package, so every entry that makes it names the code
// it rests on, and a test reads that code (TestCitationsStillHold). What is not established counts as taking
// effect. The owner may prefer other severities; they are in one function (severityOf).
//
// A gap (kind "gap") is reported when a file could not be examined: "gap.suppression-too-large" (above the
// engine's read limit and holding the text of a marker, or a tool's own file by its name),
// "gap.suppression-undecoded" (zero bytes in it, no encoding recognised, and markers showing once the zero
// bytes are taken out), "gap.suppression-config-unparsed" (a configuration file that the strict readers of
// this package refuse) and "gap.suppression-unread". A gap is as severe as the worst of the markers it may
// hide, so at most medium: this provider reports weakened checks, not weaknesses.
//
// # Decisions
//
// Where a marker counts. A marker is reported where the tool would honour it; where that cannot be told, it
// is reported. For the tools secgate runs or will run, a marker inside a file is looked for in every file,
// whatever its name: gitleaks and Semgrep read every file, Trivy decides by content what a file is, and a
// marker in a file the tool passes over costs one finding too many, which is the cheaper mistake. For the other tools a marker
// bound to one language (gosec, Bandit, "noqa", ESLint, SpotBugs) is looked for in files of that language
// only, the others in every file. A tool's own file is known by its name and reported wherever it lies; the
// severity says whether secgate's provider reads it there.
//
// Near misses. The tool's own rule decides, including its case: "# GITLEAKS:ALLOW", "#zizmor: ignore[x]"
// and "# trivy: ignore:x" are honoured by no tool and are not reported (verified against the pinned tools,
// integration_test.go). Where the tool's rule works on something this package does not build — the comments
// of a parsed language, the annotations of a parsed manifest — the rule here is wider, the entry says how
// ("superset"), and the finding has confidence "medium". In a list of exceptions every entry is reported,
// also one the tool would drop (a malformed fingerprint, an expired date): it is one edit away from working.
//
// What is left out on purpose. "# noqa" and "eslint-disable-line" without a rule name switch everything off
// for one line and are written by the thousand for reasons of style; one of them says nothing about
// security. They are reported only when they name a security rule (a code starting with S; a rule of a
// security plugin or one of the rules listed in inline.go), or when they cover a whole file or block.
//
// The configuration's "exclude". A file the configuration excludes is still examined for the mechanisms
// that take effect there all the same: everything of gitleaks (the secret checks pass over "exclude",
// docs/architecture.md §12) and the files a provider opens by name (".trivyignore", "trivy-secret.yaml",
// ".cargo/audit.toml"). Other markers in an excluded file are not reported. Files that are not the tree's
// (Env.Foreign: untracked, ignored, a tool's folder) are not examined.
//
// Encodings. A file in UTF-16 or UTF-32 (internal/textenc) is examined as the text it is. Any other file is
// examined as bytes; lines end at a line feed, and the pieces between lone carriage returns are tried as
// lines of their own as well.
//
// Bounds. One pass over the tree; one file in memory at a time, at most the engine's read limit of it. A
// file is first searched for the literals of the catalogue with one automaton (prefilter.go); a rule is
// applied only to a line that holds a literal of its mechanism. At most 200 markers of one mechanism are
// listed for a file and at most 32 are looked for in one line; what is beyond becomes one finding that says
// so. A run that reaches 20,000 findings fails.
//
// Identity. The anchor of a finding is made of the mechanism, the marker and its line (for a setting: its
// place in the document without list positions, and its value), plus a count when a file holds the same
// twice. It does not hold the line number, so an exception written for a finding survives edits elsewhere in
// the file and ends when the marker or its line changes.
//
// Settings. There are none under providers.suppressions besides the common ones, and nothing inside the
// tree changes what this provider does.
//
// # What this provider does not examine
//
//   - The history of the repository. gitleaks, when suppressions are honoured, also honours a marker in an
//     old revision of a file; only the files as they are now are read here.
//   - Files above the examined tree. When the tree is a folder inside a repository, gitleaks' provider reads
//     ".gitleaks.toml" and ".gitleaksignore" from the top of the repository, which is not part of the tree.
//   - A tool's file reached through a symbolic link to a folder (".cargo" as a link). A link that itself
//     carries the name of such a file is followed.
//   - Mechanisms that live outside the tree: flags on a tool's command line in a workflow or a Makefile
//     ("--skip-dirs", "--severity"), environment variables, settings of a hosting service (alerts dismissed
//     in a web interface), organisation-wide configuration.
//   - Configuration under a name the tool is told on its command line, when the name is not the usual one.
//   - Formats and mechanisms the catalogue has no entry for; among those considered and left out because the
//     tool's rule could not be established from its source or documentation: an inline comment of ggshield,
//     Snyk Code's "deepcode ignore" comments, Sonar's analysis properties, "//nolint:gosec" of golangci-lint,
//     configuration in INI files (".bandit", ".flake8", "setup.cfg", "tox.ini"), VEX documents, a CodeQL
//     configuration written inline in a workflow.
//   - Configuration that is a program: better-npm-audit also reads ".nsprc.cjs" and ".nsprc.js", which would
//     have to be run to know what they say.
//
// TestKnownGaps pins the first three and a marker under a file name the catalogue does not know.
package suppressions

import (
	"context"
	"errors"
	"time"

	"github.com/seraphicness/secgate/internal/core"
	"github.com/seraphicness/secgate/internal/engine"
)

// ID is the provider's name in configuration and results.
const ID = "suppressions"

// Check is the one check of this provider.
var Check = engine.CheckSpec{
	ID:    "gate.suppression",
	Title: "도구의 검사를 끄는 표식·무시 파일·설정이 저장소 안에 없어요",
	Kind:  core.KindConfig,
}

type provider struct{}

// New returns the provider.
func New() engine.Provider { return provider{} }

func (provider) Info() engine.ProviderInfo {
	return engine.ProviderInfo{
		ID:      ID,
		Title:   "검사 무시 표식 목록",
		Stage:   core.StageSource,
		Checks:  []engine.CheckSpec{Check},
		Timeout: 10 * time.Minute,
	}
}

// settings are the keys under providers.suppressions besides the common ones: none. Anything written there
// is an error.
type settings struct{}

// Applicable: there is something to examine as soon as the tree holds one file of its own.
func (provider) Applicable(ctx context.Context, env *engine.Env) (bool, string, error) {
	any := false
	err := walkFiles(ctx, env, theCatalogue, func(string) error {
		any = true
		return errStop
	})
	if err != nil && !errors.Is(err, errStop) {
		return false, "", err
	}
	if !any {
		return false, "살펴볼 파일이 없어요", nil
	}
	return true, "", nil
}

func (provider) Run(ctx context.Context, env *engine.Env) (*core.Result, error) {
	var cfg settings
	if err := env.Decode(&cfg); err != nil {
		return nil, err
	}
	res := core.NewResult(ID, core.StageSource)
	s := newScan(env, res, theCatalogue, env.HonorSuppressions())
	err := s.run(ctx)

	res.Stats = map[string]any{"files": s.files, "suppressions": s.marked, "inEffect": s.inEffect, "unexamined": s.gaps}
	if s.marked > 0 {
		mode := "deny"
		if s.honor {
			mode = "honor"
		}
		res.Note("검사 무시 표식 %d개를 찾았어요. 그중 %d개는 지금 설정(policy.suppressions: %s)에서 적용되거나, 무력화되는지 확인되지 않은 것이에요.", s.marked, s.inEffect, mode)
	}
	if !env.Tracking() {
		res.Note("Git 저장소가 아니어서 어떤 파일이 저장소의 것인지 알 수 없어요. 도구가 채우는 폴더만 이름으로 빼고, 나머지 파일을 전부 살폈어요.")
	}
	return res, err
}
