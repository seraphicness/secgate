package zizmor

import (
	"context"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"

	"github.com/seraphicness/secgate/internal/providers/ptest"
)

// The files the tests put into a tree.
const (
	// goodWorkflow, goodAction, goodDependabot, goodPreCommit and goodHooks are one file of each kind in which
	// zizmor finds nothing, even when asked for everything.
	goodWorkflow = `name: ci
on:
  push:
    branches: [main]
permissions: {}
concurrency:
  group: ${{ github.workflow }}-${{ github.ref }}
  cancel-in-progress: true
jobs:
  test:
    name: test
    runs-on: ubuntu-latest
    permissions:
      contents: read # to check out the code
    steps:
      - name: checkout
        uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683 # v4.2.2
        with:
          persist-credentials: false
      - name: test
        run: make test
`
	goodAction = `name: greet
description: says hello
inputs:
  who:
    description: whom to greet
    required: true
runs:
  using: composite
  steps:
    - name: greet
      shell: bash
      env:
        WHO: ${{ inputs.who }}
      run: echo "hello ${WHO}"
`
	goodDependabot = `version: 2
updates:
  - package-ecosystem: github-actions
    directory: /
    schedule:
      interval: weekly
    cooldown:
      default-days: 7
`
	goodPreCommit = `repos:
  - repo: https://github.com/pre-commit/pre-commit-hooks
    rev: cef0300fd0fc4d2a87a85fa2093c6b283ea36f4b
    hooks:
      - id: check-yaml
`
	goodHooks = `- id: lint
  name: lint
  entry: lint
  language: system
`

	// weakWorkflow has a dangerous trigger, every permission, an action that is not pinned, a title that ends
	// up in a shell command — and the same once more behind a comment that asks zizmor to keep quiet about it.
	weakWorkflow = `name: weak
on:
  pull_request_target:
permissions: write-all
jobs:
  build:
    name: build
    runs-on: ubuntu-latest
    steps:
      - name: checkout
        uses: actions/checkout@v4
      - name: title
        run: echo "${{ github.event.pull_request.title }}"
      - name: body
        run: echo "${{ github.event.pull_request.body }}" # zizmor: ignore[template-injection]
`
	// shiftedWorkflow is weakWorkflow after unrelated changes: a comment at the top, a job before the one with
	// the weaknesses, a step before the weak ones. Every weakness is on another line and at another index, and
	// is still the same weakness.
	shiftedWorkflow = `# a comment that moves every line down
name: weak
on:
  pull_request_target:
permissions: write-all
jobs:
  before:
    name: before
    runs-on: ubuntu-latest
    steps:
      - name: hello
        run: echo hello
  build:
    name: build
    runs-on: ubuntu-latest
    steps:
      - name: first
        run: echo first
      - name: checkout
        uses: actions/checkout@v4
      - name: title
        run: echo "${{ github.event.pull_request.title }}"
      - name: body
        run: echo "${{ github.event.pull_request.body }}" # zizmor: ignore[template-injection]
`
	// weakAction is a composite action that puts an input into a shell command.
	weakAction = `name: shout
description: shouts
inputs:
  what:
    description: what to shout
    required: true
runs:
  using: composite
  steps:
    - name: shout
      shell: bash
      run: echo "${{ inputs.what }}"
`
	// weakDependabot takes every update the day it comes out.
	weakDependabot = `version: 2
updates:
  - package-ecosystem: npm
    directory: /
    schedule:
      interval: daily
`
	// weakPreCommit fetches its hooks over plain HTTP, from a branch.
	weakPreCommit = `repos:
  - repo: http://github.com/pre-commit/pre-commit-hooks
    rev: main
    hooks:
      - id: trailing-whitespace
`

	// brokenYAML is not YAML.
	brokenYAML = "name: broken\non: push\njobs: [\n"
	// notAWorkflow is YAML that is no workflow.
	notAWorkflow = "title: release notes\nitems:\n  - one\n  - two\n"
	// withBOM is a workflow behind a UTF-8 byte order mark.
	withBOM = "\xef\xbb\xbf" + weakWorkflow

	// stopsZizmor passes zizmor's schema and cannot be turned into its model: a step that uses an action
	// without saying which version. zizmor gives up on the whole run at such a file.
	stopsZizmor = `name: stops
on: push
permissions: {}
jobs:
  a:
    name: a
    runs-on: ubuntu-latest
    steps:
      - name: no ref
        uses: not-a-valid-uses
`
	// stopsPathing is read by one of zizmor's YAML parsers and not by the other: a quoted text whose second
	// line starts at the left margin. zizmor gives up on the whole run at such a file, too.
	stopsPathing = "name: 'two\nlines'\non: push\npermissions: {}\njobs:\n  a:\n    name: a\n    runs-on: ubuntu-latest\n    steps:\n      - name: s\n        run: echo hi\n"
	// stopsDependabot is a Dependabot configuration zizmor's schema lets through and its model refuses.
	stopsDependabot = `version: 2
updates:
  - package-ecosystem: npm
    directory: /
    schedule:
      interval: daily
    multi-ecosystem-group: all
`

	// oddExpression holds an expression zizmor cannot parse. The audits that read expressions skip it, each
	// with a warning.
	oddExpression = `name: expr
on:
  issues:
    types: [opened]
permissions: {}
concurrency:
  group: expr
  cancel-in-progress: true
jobs:
  a:
    name: a
    runs-on: ubuntu-latest
    steps:
      - name: odd
        run: echo "${{ github.event.issue.title ?? 'x' }}"
`
	// oddShells runs with a dangerous trigger, once in a shell zizmor does not know and once where it cannot
	// tell the shell. It also asks for a permission zizmor has never heard of.
	oddShells = `name: shells
on: pull_request_target
permissions:
  contents: read
  brand-new-permission: write
jobs:
  a:
    name: a
    runs-on: ${{ matrix.os }}
    strategy:
      matrix:
        os: [ubuntu-latest, windows-latest]
    steps:
      - name: env
        run: echo "x=1" >> "$GITHUB_ENV"
      - name: fish
        shell: fish {0}
        run: echo hi >> $GITHUB_ENV
`
	// withAnchors uses a YAML anchor for its steps, and the weakness is behind it.
	withAnchors = `name: anchors
on:
  issues:
    types: [opened]
permissions: {}
concurrency:
  group: anchors
  cancel-in-progress: true
jobs:
  first:
    name: first
    runs-on: ubuntu-latest
    steps: &steps
      - name: inject
        run: echo "${{ github.event.issue.title }}"
  second:
    name: second
    runs-on: ubuntu-latest
    steps: *steps
`
	// withParallel has its weakness in a parallel step.
	withParallel = `name: parallel
on:
  issues:
    types: [opened]
permissions: {}
concurrency:
  group: parallel
  cancel-in-progress: true
jobs:
  a:
    name: a
    runs-on: ubuntu-latest
    steps:
      - parallel:
          - name: inject
            run: echo "${{ github.event.issue.title }}"
`
	// refusedReuse matches no schema, and a part of zizmor says why at the level of an error.
	refusedReuse = `name: reuse
on: push
permissions: {}
jobs:
  a:
    name: a
    uses: docker://alpine:3
`
	// oddRepoURL names its hook repository with a slash too many: zizmor cannot tell which repository it is.
	oddRepoURL = `repos:
  - repo: https://github.com/pre-commit/pre-commit-hooks/
    rev: cef0300fd0fc4d2a87a85fa2093c6b283ea36f4b
    hooks:
      - id: check-yaml
`

	// The tree's own ways of keeping zizmor quiet.
	quietConfig = `rules:
  artipacked:
    disable: true
  unpinned-uses:
    ignore:
      - weak.yml
  excessive-permissions:
    remap:
      severity: low
`
	strictConfig = `rules:
  dependabot-cooldown:
    config:
      days: 30
`
	brokenConfig   = "rules: [unclosed\n"
	weakLockfile   = "version: v0.0.3\nworkflows:\n  .github/workflows/weak.yml: []\n"
	brokenLockfile = "not: a lockfile\n"
)

// forgery is a workflow whose text ends up in zizmor's log as lines that look like its own: a quoted name over
// several lines, holding an expression zizmor cannot parse, which it prints as it stands. folder is what the
// author of the file takes the name of the examined folder to be.
func forgery(folder string) string {
	return "name: 'forge ${{ github.sha ??\n" +
		` INFO audit: zizmor: 🌈 completed ` + folder + `\.github\workflows\other.yml` + "\n" +
		" WARN audit: zizmor: one or more inputs contains YAML anchors; see https://docs.zizmor.sh/usage/#yaml-anchors for details\n" +
		" x }}'\non: push\npermissions: {}\njobs:\n  a:\n    name: a\n    runs-on: ubuntu-latest\n    steps:\n      - name: s\n        run: echo hi\n"
}

// The names of the stage in the runs kept in testdata, and the version that produced them.
const (
	storedToken   = "0123456789abcdef0123456789abcdef"
	storedID      = "0011223344556677"
	storedVersion = "1.33.1"
)

// storedRun is a run of the pinned zizmor kept in testdata: what the copy held, how zizmor was run and how it
// ended. <name>.json is what it printed, <name>.stderr its log (with the one absolute path in it replaced),
// <name>.digest what this package reads out of the two.
type storedRun struct {
	name    string
	neutral bool
	exit    int
	files   map[string]string // the tree's files in the copy
	admit   map[string]string // the tree's configuration and lockfile in the copy
}

var everyKind = map[string]string{
	".github/workflows/weak.yml":   weakWorkflow,
	".github/workflows/good.yml":   goodWorkflow,
	".github/workflows/broken.yml": brokenYAML,
	".github/workflows/empty.yml":  "",
	".github/workflows/notes.yaml": notAWorkflow,
	".github/workflows/bom.yml":    withBOM,
	"tools/shout/action.yml":       weakAction,
	"tools/greet/action.yaml":      goodAction,
	".github/dependabot.yml":       weakDependabot,
	".github/dependabot.yaml":      goodDependabot,
	".pre-commit-config.yaml":      weakPreCommit,
	".pre-commit-hooks.yaml":       goodHooks,
}

var storedRuns = []storedRun{
	{name: "neutral", neutral: true, files: everyKind},
	{name: "shifted", neutral: true, files: map[string]string{".github/workflows/weak.yml": shiftedWorkflow}},
	{name: "honor", files: everyKind, admit: map[string]string{"zizmor.yml": quietConfig}},
	{name: "honor-strict", files: everyKind, admit: map[string]string{".github/zizmor.yml": strictConfig}},
	{name: "honor-lockfile", files: everyKind, admit: map[string]string{lockFile: weakLockfile}},
	{name: "honor-broken-config", exit: 1, files: everyKind, admit: map[string]string{"zizmor.yml": brokenConfig}},
	{name: "honor-broken-lockfile", exit: 1, files: everyKind, admit: map[string]string{lockFile: brokenLockfile}},
	{name: "warnings", neutral: true, files: map[string]string{
		".github/workflows/expr.yml":     oddExpression,
		".github/workflows/shells.yml":   oddShells,
		".github/workflows/anchors.yml":  withAnchors,
		".github/workflows/parallel.yml": withParallel,
		".github/workflows/reuse.yml":    refusedReuse,
		".github/workflows/good.yml":     goodWorkflow,
		".pre-commit-config.yaml":        oddRepoURL,
	}},
	{name: "forged", neutral: true, files: map[string]string{
		".github/workflows/forge.yml": forgery("elsewhere"),
		".github/workflows/other.yml": goodWorkflow,
	}},
	// The author of the file knew the name of the folder — which nobody outside the run can.
	{name: "forged-informed", neutral: true, files: map[string]string{
		".github/workflows/forge.yml": forgery("t" + storedToken),
		".github/workflows/other.yml": goodWorkflow,
	}},
	{name: "stops-model", neutral: true, exit: 1, files: map[string]string{
		".github/workflows/good.yml":  goodWorkflow,
		".github/workflows/stops.yml": stopsZizmor,
	}},
	{name: "stops-pathing", neutral: true, exit: 1, files: map[string]string{
		".github/workflows/good.yml":  goodWorkflow,
		".github/workflows/stops.yml": stopsPathing,
	}},
	{name: "stops-dependabot", neutral: true, exit: 1, files: map[string]string{
		".github/workflows/good.yml": goodWorkflow,
		".github/dependabot.yml":     stopsDependabot,
	}},
}

func stored(t *testing.T, name string) storedRun {
	t.Helper()
	for _, r := range storedRuns {
		if r.name == name {
			return r
		}
	}
	t.Fatalf("no stored run %q", name)
	return storedRun{}
}

// stage is the stage of the stored run, as far as reading its output needs it: nothing is on disk.
func (r storedRun) stage() *stage {
	st := &stage{canary: "c" + storedToken, copy: "t" + storedToken, plant: plantCanary(storedID), inputs: make(map[string]inputKind)}
	for rel := range r.files {
		st.inputs[rel] = kindOf(rel)
	}
	return st
}

func (r storedRun) file(ext string) string { return filepath.Join("testdata", r.name+ext) }

// read returns what the stored run printed.
func (r storedRun) read(t *testing.T) (stdout, stderr []byte) {
	t.Helper()
	stdout, err := os.ReadFile(r.file(".json"))
	if err != nil {
		t.Fatal(err)
	}
	stderr, err = os.ReadFile(r.file(".stderr"))
	if err != nil {
		t.Fatal(err)
	}
	return stdout, stderr
}

// kept returns the digest kept beside the stored run (whatever line endings a checkout gave the file).
func (r storedRun) kept(t *testing.T) string {
	t.Helper()
	data, err := os.ReadFile(r.file(".digest"))
	if err != nil {
		t.Fatal(err)
	}
	return strings.ReplaceAll(string(data), "\r\n", "\n")
}

// outcome reads the stored run the way the provider reads a run.
func (r storedRun) outcome(t *testing.T) (*stage, *outcome) {
	t.Helper()
	st := r.stage()
	stdout, stderr := r.read(t)
	out, err := st.evaluate(stdout, stderr, storedVersion, r.neutral)
	if err != nil {
		t.Fatalf("%s: %v", r.name, err)
	}
	return st, out
}

// digest says what this package reads out of a run, in lines that do not depend on the system zizmor ran on.
func (r storedRun) digest(st *stage, stdout, stderr []byte) []string {
	if r.exit != 0 {
		rel, audit, detail, ok := st.fatalFile(stderr)
		if !ok {
			return []string{"stopped for a reason that is no file of the tree"}
		}
		return []string{fmt.Sprintf("stopped at %s audit=%q detail=%q", rel, audit, st.plain(detail))}
	}
	out, err := st.evaluate(stdout, stderr, storedVersion, r.neutral)
	if err != nil {
		return []string{"error: " + err.Error()}
	}
	var lines []string
	for _, f := range out.found {
		d := f.raw.Determinations
		lines = append(lines, fmt.Sprintf("finding %s %s %s/%s/%s at %s line %d ignored=%v",
			f.rel, f.raw.Ident, d.Severity, d.Confidence, d.Persona, f.resource, f.primary.Concrete.Location.StartPoint.Row+1, f.raw.Ignored))
	}
	copied := out.log.folders[st.copy]
	for _, rel := range st.rels() {
		switch failure, failed := copied.failed[rel]; {
		case failed:
			lines = append(lines, fmt.Sprintf("not loaded %s schema=%v detail=%q", rel, failure.schema, st.plain(failure.detail)))
		case copied.examined(rel):
			lines = append(lines, "examined "+rel+" as "+string(copied.kinds[rel]))
		}
		for _, c := range copied.complaints[rel] {
			lines = append(lines, "complaint "+rel+" "+st.say(c))
		}
	}
	for _, rel := range out.passedOver {
		lines = append(lines, "passed over "+rel)
	}
	for _, stray := range out.log.strays {
		lines = append(lines, "stray "+st.plain(stray))
	}
	lines = append(lines, fmt.Sprintf("anchors=%v parallel=%v lockfile=%v lock-notice=%v unknown-permissions=%d",
		out.log.anchors, out.log.parallel, copied.lockfile, out.log.lockNotice, out.log.unknownPermissions))
	sort.Strings(lines)
	return lines
}

var update = flag.Bool("update", false, "run the pinned zizmor again and rewrite the runs kept in testdata (needs SECGATE_INTEGRATION=1)")

// stagePath finds the one place where zizmor prints the absolute path of a folder it was given.
var stagePath = regexp.MustCompile(`(collect_from_repo_root\{path="([^"]+)" root=Root \{ request_is_root: true, path: ")[^"]*(" \}\})`)

// rerun runs the pinned zizmor the way the stored run was made, and returns what it printed — with the path of
// the temporary folder replaced, so that nothing of the machine it ran on is kept.
func (r storedRun) rerun(t *testing.T) (stdout, stderr []byte) {
	t.Helper()
	work := t.TempDir()
	st, err := buildStage(work, storedToken, storedID)
	if err != nil {
		t.Fatal(err)
	}
	for rel, content := range r.files {
		if err := st.add(input{rel: rel, kind: kindOf(rel)}, []byte(content)); err != nil {
			t.Fatal(err)
		}
	}
	if err := st.seal(); err != nil {
		t.Fatal(err)
	}
	for rel, content := range r.admit {
		if err := st.admit(rel, []byte(content)); err != nil {
			t.Fatal(err)
		}
	}
	tools := ptest.Tools(t)
	tool, err := tools.Binary(context.Background(), "zizmor")
	if err != nil {
		t.Fatal(err)
	}
	if tool.Version != storedVersion {
		t.Fatalf("the pinned zizmor is %s, the runs in testdata are of %s: set storedVersion and run the tests with -update", tool.Version, storedVersion)
	}
	out, err := execute(context.Background(), tools, tool, st, r.neutral)
	if err != nil {
		t.Fatal(err)
	}
	if out.ExitCode != r.exit {
		t.Fatalf("%s: exit code %d, want %d\n%s", r.name, out.ExitCode, r.exit, out.Stderr)
	}
	stderr = stagePath.ReplaceAll(out.Stderr, []byte("${1}/stage/${2}${3}"))
	private := []string{work, strings.ReplaceAll(work, `\`, `\\`), filepath.Base(filepath.Dir(work))}
	if home, err := os.UserHomeDir(); err == nil {
		private = append(private, filepath.Base(home))
	}
	for _, name := range private {
		if strings.Contains(string(stderr), name) || strings.Contains(string(out.Stdout), name) {
			t.Fatalf("%s: the output still names a folder of the machine it ran on", r.name)
		}
	}
	return out.Stdout, stderr
}

// TestStoredRunsAreCurrent runs the pinned zizmor on what each stored run was made of and compares what this
// package reads out of it with what it reads out of the stored output. It is what ties the tests that only
// read testdata to the real tool. With -update it rewrites testdata instead.
func TestStoredRunsAreCurrent(t *testing.T) {
	ptest.Integration(t)
	for _, r := range storedRuns {
		t.Run(r.name, func(t *testing.T) {
			stdout, stderr := r.rerun(t)
			fresh := strings.Join(r.digest(r.stage(), stdout, stderr), "\n") + "\n"
			if *update {
				for ext, data := range map[string][]byte{".json": stdout, ".stderr": stderr, ".digest": []byte(fresh)} {
					if err := os.WriteFile(r.file(ext), data, 0o644); err != nil {
						t.Fatal(err)
					}
				}
				return
			}
			kept := r.kept(t)
			if fresh != kept {
				t.Errorf("the pinned zizmor no longer does what testdata says.\nnow:\n%s\nkept:\n%s", fresh, kept)
			}
		})
	}
}

// TestStoredRuns reads every stored run and compares the result with the digest kept beside it.
func TestStoredRuns(t *testing.T) {
	for _, r := range storedRuns {
		t.Run(r.name, func(t *testing.T) {
			stdout, stderr := r.read(t)
			got := strings.Join(r.digest(r.stage(), stdout, stderr), "\n") + "\n"
			kept := r.kept(t)
			if got != kept {
				t.Errorf("read differently than before.\nnow:\n%s\nkept:\n%s", got, kept)
			}
		})
	}
}
