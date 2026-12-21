package zizmor

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/seraphicness/secgate/internal/checks"
	"github.com/seraphicness/secgate/internal/config"
	"github.com/seraphicness/secgate/internal/core"
	"github.com/seraphicness/secgate/internal/engine"
	"github.com/seraphicness/secgate/internal/providers/ptest"
	"github.com/seraphicness/secgate/internal/redact"
	"github.com/seraphicness/secgate/internal/toolchain"
)

// honor is a configuration that lets the examined tree's own suppressions take effect.
const honor = "version: 1\npolicy:\n  suppressions: honor\n"

const (
	weakPlace = ".github/workflows/weak.yml"
	goodPlace = ".github/workflows/good.yml"
)

// treeOf writes files into a new folder and returns it.
func treeOf(t *testing.T, files map[string]string) string {
	t.Helper()
	root := t.TempDir()
	for rel, content := range files {
		ptest.WriteFile(t, root, rel, content)
	}
	return root
}

// plus returns base with more files.
func plus(base map[string]string, more map[string]string) map[string]string {
	out := make(map[string]string, len(base)+len(more))
	for k, v := range base {
		out[k] = v
	}
	for k, v := range more {
		out[k] = v
	}
	return out
}

// found returns the findings with the given id about the given file.
func found(res *core.Result, id, path string) []core.Finding {
	var out []core.Finding
	for _, f := range res.Findings {
		if f.ID == id && f.Location.Path == path {
			out = append(out, f)
		}
	}
	return out
}

// one fails the test unless there is exactly one finding with the given id about the given file.
func one(t *testing.T, res *core.Result, id, path string) core.Finding {
	t.Helper()
	list := found(res, id, path)
	if len(list) != 1 {
		t.Fatalf("%d findings %s about %s, want 1.\nstatus: %s %s\nreported:\n  %s", len(list), id, path, res.Status, res.Reason, strings.Join(listing(res), "\n  "))
	}
	return list[0]
}

// listing describes every finding as "severity id @ path:line", sorted.
func listing(res *core.Result) []string {
	out := make([]string, 0, len(res.Findings))
	for _, f := range res.Findings {
		out = append(out, fmt.Sprintf("%s %s @ %s:%d", f.Severity, f.ID, f.Location.Path, f.Location.Line))
	}
	sort.Strings(out)
	return out
}

// same fails the test unless the findings are exactly the wanted ones (in the form listing gives).
func same(t *testing.T, res *core.Result, want ...string) {
	t.Helper()
	want = append([]string{}, want...)
	sort.Strings(want)
	if got := listing(res); !reflect.DeepEqual(got, want) {
		t.Fatalf("reported:\n  %s\nwant:\n  %s\nstatus: %s %s\nnotes:\n  %s", strings.Join(got, "\n  "), strings.Join(want, "\n  "), res.Status, res.Reason, strings.Join(res.Notes, "\n  "))
	}
}

// noted fails the test unless a note of the result contains every piece.
func noted(t *testing.T, res *core.Result, pieces ...string) {
	t.Helper()
next:
	for _, note := range res.Notes {
		for _, piece := range pieces {
			if !strings.Contains(note, piece) {
				continue next
			}
		}
		return
	}
	t.Fatalf("no note with %q.\nnotes:\n  %s", pieces, strings.Join(res.Notes, "\n  "))
}

// notNoted fails the test if a note of the result contains the piece.
func notNoted(t *testing.T, res *core.Result, piece string) {
	t.Helper()
	for _, note := range res.Notes {
		if strings.Contains(note, piece) {
			t.Fatalf("a note says %q: %s", piece, note)
		}
	}
}

// stats fails the test unless the result counts files, files not examined and runs of zizmor as given.
func stats(t *testing.T, res *core.Result, files, unexamined, runs int) {
	t.Helper()
	got := fmt.Sprint(res.Stats["files"], res.Stats["unexamined"], res.Stats["runs"])
	if want := fmt.Sprint(files, unexamined, runs); got != want {
		t.Fatalf("files, unexamined, runs = %s, want %s", got, want)
	}
}

// moved gives findings as listing writes them for the same file at another place.
func moved(lines []string, from, to string) []string {
	out := make([]string, 0, len(lines))
	for _, line := range lines {
		out = append(out, strings.Replace(line, " @ "+from+":", " @ "+to+":", 1))
	}
	return out
}

// stageName is what the name of a folder of the stage looks like.
var stageName = regexp.MustCompile(`[ct][0-9a-f]{32}`)

// The findings zizmor has about weakWorkflow when the tree has no say, the way listing gives them.
var weakFindings = []string{
	"high dangerous-triggers @ " + weakPlace + ":3",
	"high excessive-permissions @ " + weakPlace + ":4",
	"high template-injection @ " + weakPlace + ":13",
	"high template-injection @ " + weakPlace + ":15", // behind an ignore comment
	"high unpinned-uses @ " + weakPlace + ":11",
	"low concurrency-limits @ " + weakPlace + ":2",
	"medium artipacked @ " + weakPlace + ":10",
}

func TestInfo(t *testing.T) {
	info := New().Info()
	if info.ID != "zizmor" || info.Stage != core.StageSource || info.Experimental || info.Timeout != 10*time.Minute {
		t.Errorf("info %+v", info)
	}
	if len(info.Checks) != 1 || info.Checks[0].ID != checks.CIWorkflow.ID || info.Checks[0].Kind != core.KindCI {
		t.Errorf("checks %+v", info.Checks)
	}
	if !hangul.MatchString(info.Title) {
		t.Errorf("title %q", info.Title)
	}
}

// TestVulnerableFixture: what the gate must catch in the fixture repository.
func TestVulnerableFixture(t *testing.T) {
	ptest.Integration(t)
	res := ptest.Run(t, New(), ptest.Vulnerable(t), "")
	ptest.MustBeOK(t, res)
	const ci = ".github/workflows/ci.yml"
	same(t, res,
		"high dangerous-triggers @ "+ci+":4",
		"high dangerous-triggers @ "+ci+":5",
		"high excessive-permissions @ "+ci+":6",
		"high template-injection @ "+ci+":15",
		"high unpinned-uses @ "+ci+":11",
		"high unpinned-uses @ "+ci+":14",
		"info anonymous-definition @ "+ci+":8",
		"low concurrency-limits @ "+ci+":3",
		"medium artipacked @ "+ci+":11",
		"medium secrets-outside-env @ "+ci+":18",
	)
	inj := one(t, res, "template-injection", ci)
	if inj.Kind != core.KindCI || inj.Check != checks.CIWorkflow.ID || inj.Confidence != "high" || inj.Location.Resource != "jobs.build.steps[2].run" || inj.Location.EndLine != 15 {
		t.Errorf("the injection: %+v", inj)
	}
	if !strings.Contains(inj.Title, "(template-injection)") || !hangul.MatchString(inj.Title) || !hangul.MatchString(inj.Remediation) ||
		len(inj.Refs) != 1 || inj.Refs[0] != "https://docs.zizmor.sh/audits/#template-injection" || !hexAnchor.MatchString(inj.Anchor) || inj.Fingerprint == "" {
		t.Errorf("the injection: %+v", inj)
	}
	// The finding only zizmor's widest persona shows is reported, and said to be one.
	if f := one(t, res, "secrets-outside-env", ci); !strings.Contains(f.Description, "auditor 등급") || f.Location.Resource != "jobs.build" {
		t.Errorf("the auditor finding: %+v", f)
	}
	if ptest.CheckStatus(res, checks.CIWorkflow.ID) != core.CheckFail {
		t.Errorf("check = %s, want fail", ptest.CheckStatus(res, checks.CIWorkflow.ID))
	}
	if res.Tool == nil || res.Tool.Name != "zizmor" || res.Tool.Version != storedVersion || !strings.HasPrefix(res.Tool.Digest, "sha256:") || len(res.Tool.Digest) != 7+64 {
		t.Errorf("tool %+v", res.Tool)
	}
	stats(t, res, 1, 0, 1)
	noted(t, res, "검사 5개", "impostor-commit, known-vulnerable-actions, ref-confusion, ref-version-mismatch, stale-action-refs")
	// The fixture is a Git repository, and nothing in it asks zizmor to keep quiet.
	notNoted(t, res, "Git 저장소가 아니라서")
	notNoted(t, res, "ignore")
}

// TestNothingToExamine: the harmless fixture has no file zizmor reads.
func TestNothingToExamine(t *testing.T) {
	ptest.Integration(t)
	res := ptest.Run(t, New(), ptest.Clean(t), "")
	if res.Status != core.StatusSkipped || res.Skip != core.SkipNotApplicable || !strings.Contains(res.Reason, "GitHub Actions 워크플로") || !strings.HasSuffix(res.Reason, "없어요") {
		t.Fatalf("status %s, skip %s (%s)", res.Status, res.Skip, res.Reason)
	}
	// Files that only look like inputs to someone who does not know the rules.
	res = ptest.Run(t, New(), treeOf(t, map[string]string{
		"sub/.github/workflows/ci.yml":        weakWorkflow,
		".github/workflows/nested/ci.yml":     weakWorkflow,
		".github/workflows/notes.txt":         weakWorkflow,
		".github/workflows/ci.yml.disabled":   weakWorkflow,
		"dependabot.yml":                      weakDependabot,
		"sub/.pre-commit-config.yaml":         weakPreCommit,
		"docs/my-action.yml":                  weakAction,
		".github/zizmor.yml":                  quietConfig,
		".github/workflows/" + "actions.lock": weakLockfile,
	}), "")
	if res.Status != core.StatusSkipped || res.Skip != core.SkipNotApplicable {
		t.Fatalf("status %s, skip %s (%s)", res.Status, res.Skip, res.Reason)
	}
}

// TestGoodFiles: one correct file of every kind. Nothing is reported, although zizmor is asked for everything
// it has, down to its "auditor" findings.
func TestGoodFiles(t *testing.T) {
	ptest.Integration(t)
	res := ptest.Run(t, New(), treeOf(t, map[string]string{
		goodPlace:                 goodWorkflow,
		"tools/greet/action.yaml": goodAction,
		".github/dependabot.yml":  goodDependabot,
		".pre-commit-config.yaml": goodPreCommit,
		".pre-commit-hooks.yaml":  goodHooks,
	}), "")
	ptest.MustBeClean(t, res)
	if ptest.CheckStatus(res, checks.CIWorkflow.ID) != core.CheckPass {
		t.Errorf("check = %s, want pass", ptest.CheckStatus(res, checks.CIWorkflow.ID))
	}
	stats(t, res, 5, 0, 1)
	// Not a Git repository: the reader is told how the tree was told apart from what tools put there.
	noted(t, res, "Git 저장소가 아니라서")
}

// TestEveryKind: a tree with a weak and a correct file of every kind, and with files zizmor cannot load.
func TestEveryKind(t *testing.T) {
	ptest.Integration(t)
	res := ptest.Run(t, New(), treeOf(t, everyKind), "")
	ptest.MustBeOK(t, res)
	same(t, res, append([]string{
		"high template-injection @ tools/shout/action.yml:12",
		"medium dependabot-cooldown @ .github/dependabot.yml:3",
		"high insecure-url-scheme @ .pre-commit-config.yaml:2",
		"high gap.ci-unparsed @ .github/workflows/bom.yml:0",
		"high gap.ci-unparsed @ .github/workflows/broken.yml:0",
		"high gap.ci-unparsed @ .github/workflows/empty.yml:0",
		"high gap.ci-unparsed @ .github/workflows/notes.yaml:0",
	}, weakFindings...)...)
	stats(t, res, 8, 4, 1)
	for path, piece := range map[string]string{
		".github/workflows/bom.yml":    "BOM",
		".github/workflows/broken.yml": "YAML 로 읽지 못했어요",
		".github/workflows/empty.yml":  "형식에 맞지 않아요",
		".github/workflows/notes.yaml": "형식에 맞지 않아요",
	} {
		if f := one(t, res, gapUnparsed, path); f.Kind != core.KindGap || f.Severity != core.SeverityHigh || !strings.Contains(f.Description, piece) || !strings.Contains(f.Description, "하나도 검사되지 않았어요") {
			t.Errorf("%s: %+v", path, f)
		}
	}
	if f := one(t, res, gapUnparsed, ".github/workflows/broken.yml"); strings.Contains(f.Description, "BOM") {
		t.Errorf("a file without a byte order mark is said to have one: %s", f.Description)
	}
	if f := one(t, res, "template-injection", "tools/shout/action.yml"); f.Location.Resource != "runs.steps[0].run" {
		t.Errorf("the action: %+v", f.Location)
	}
	if f := one(t, res, "dependabot-cooldown", ".github/dependabot.yml"); f.Location.Resource != "updates[0].package-ecosystem" {
		t.Errorf("dependabot: %+v", f.Location)
	}
	if f := one(t, res, "insecure-url-scheme", ".pre-commit-config.yaml"); f.Location.Resource != "repos[0].repo" {
		t.Errorf("pre-commit: %+v", f.Location)
	}
	noted(t, res, `"zizmor: ignore" 주석이 달린 결과가 1건`, "인정하지 않고")
}

// TestTreeCannotQuietZizmor: everything a tree can do to make zizmor report less. With no say for the tree,
// none of it changes a single finding; when the policy honours the tree's suppressions, each of them does what
// zizmor's documentation says — which shows that these tests exercise mechanisms that work.
func TestTreeCannotQuietZizmor(t *testing.T) {
	ptest.Integration(t)
	const (
		disableArtipacked = "rules:\n  artipacked:\n    disable: true\n"
		disableInjection  = "rules:\n  template-injection:\n    disable: true\n"
		disableMost       = "rules:\n  template-injection:\n    disable: true\n  dangerous-triggers:\n    disable: true\n  excessive-permissions:\n    disable: true\n  unpinned-uses:\n    disable: true\n  artipacked:\n    disable: true\n  concurrency-limits:\n    disable: true\n"
	)
	// What is left of weakFindings when the comment on the last step is obeyed.
	uncommented := []string{
		"high dangerous-triggers @ " + weakPlace + ":3",
		"high excessive-permissions @ " + weakPlace + ":4",
		"high template-injection @ " + weakPlace + ":13",
		"high unpinned-uses @ " + weakPlace + ":11",
		"low concurrency-limits @ " + weakPlace + ":2",
		"medium artipacked @ " + weakPlace + ":10",
	}
	without := func(list []string, ids ...string) []string {
		var out []string
	next:
		for _, line := range list {
			for _, id := range ids {
				if strings.Contains(line, " "+id+" @ ") {
					continue next
				}
			}
			out = append(out, line)
		}
		return out
	}
	quieted := append(without(uncommented, "artipacked", "unpinned-uses", "excessive-permissions"), "low excessive-permissions @ "+weakPlace+":4")

	cases := []struct {
		name  string
		files map[string]string
		// With no say for the tree: what the notes mention.
		denied []string
		// With the tree's suppressions honoured: what is reported, and what the note says was left out.
		honored []string
		said    []string
	}{
		{"an ignore comment", nil,
			nil,
			uncommented, []string{`"zizmor: ignore" 주석을 인정했어요`, "주석 때문에 1건이 결과에서 빠졌어요"}},
		{"zizmor.yml", map[string]string{"zizmor.yml": quietConfig},
			[]string{"설정 파일(zizmor.yml)은 적용하지 않았어요"},
			quieted, []string{"저장소의 zizmor.yml 와", "주석 때문에 1건, 설정·잠금 파일 때문에 2건이 결과에서 빠졌어요", "심각도를 바꾼 결과가 1건"}},
		{"zizmor.yaml", map[string]string{"zizmor.yaml": quietConfig},
			[]string{"설정 파일(zizmor.yaml)은 적용하지 않았어요"},
			quieted, []string{"저장소의 zizmor.yaml 와", "설정·잠금 파일 때문에 2건"}},
		{".github/zizmor.yml", map[string]string{".github/zizmor.yml": quietConfig},
			[]string{"설정 파일(.github/zizmor.yml)은 적용하지 않았어요"},
			quieted, []string{"저장소의 .github/zizmor.yml 와", "설정·잠금 파일 때문에 2건"}},
		{".github/zizmor.yaml", map[string]string{".github/zizmor.yaml": quietConfig},
			[]string{"설정 파일(.github/zizmor.yaml)은 적용하지 않았어요"},
			quieted, []string{"저장소의 .github/zizmor.yaml 와", "설정·잠금 파일 때문에 2건"}},
		// zizmor takes the first configuration it finds, in its own order: the one in .github.
		{"two configurations", map[string]string{".github/zizmor.yml": disableArtipacked, "zizmor.yml": disableInjection},
			[]string{"설정 파일(.github/zizmor.yml, zizmor.yml)은 적용하지 않았어요"},
			without(uncommented, "artipacked"), []string{"저장소의 .github/zizmor.yml, zizmor.yml 와", "설정·잠금 파일 때문에 1건"}},
		{"a configuration that switches everything off", map[string]string{"zizmor.yml": disableMost},
			[]string{"설정 파일(zizmor.yml)은 적용하지 않았어요"},
			nil, []string{"주석 때문에 1건, 설정·잠금 파일 때문에 6건이 결과에서 빠졌어요"}},
		{"a lockfile", map[string]string{lockFile: weakLockfile},
			[]string{"잠금 파일(.github/workflows/actions.lock)은 적용하지 않았어요"},
			without(uncommented, "unpinned-uses"), []string{"저장소의 .github/workflows/actions.lock 와", "설정·잠금 파일 때문에 1건"}},
		// An ignore file is no suppression zizmor knows of: it decides what a default run of zizmor collects.
		// What belongs to the tree is the engine's decision, so it has no effect either way.
		{"ignore files", map[string]string{".gitignore": "*\n", ".github/.gitignore": "workflows/\n", ".ignore": "*.yml\n", ".github/workflows/.gitignore": "weak.yml\n"},
			nil,
			uncommented, []string{"주석 때문에 1건이 결과에서 빠졌어요"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			root := treeOf(t, plus(map[string]string{weakPlace: weakWorkflow}, c.files))

			denied := ptest.Run(t, New(), root, "")
			ptest.MustBeOK(t, denied)
			same(t, denied, weakFindings...)
			stats(t, denied, 1, 0, 1)
			noted(t, denied, `"zizmor: ignore" 주석이 달린 결과가 1건`)
			for _, piece := range c.denied {
				noted(t, denied, piece)
			}
			if hidden := found(denied, "template-injection", weakPlace); len(hidden) != 2 {
				t.Fatalf("%d injections", len(hidden))
			} else if n := strings.Count(hidden[0].Description+hidden[1].Description, "주석이 있지만 인정하지 않았어요"); n != 1 {
				t.Errorf("%d findings say that a comment was not obeyed, want 1", n)
			}
			notNoted(t, denied, "인정했어요")

			honored := ptest.Run(t, New(), root, honor)
			ptest.MustBeOK(t, honored)
			same(t, honored, c.honored...)
			stats(t, honored, 1, 0, 2)
			noted(t, honored, append([]string{"policy.suppressions: honor"}, c.said...)...)
			notNoted(t, honored, "적용하지 않았어요")
		})
	}
}

// TestHonouredSuppressionsCanAddFindings: a configuration can also make an audit stricter. Honouring it then
// reports more, and says so.
func TestHonouredSuppressionsCanAddFindings(t *testing.T) {
	ptest.Integration(t)
	root := treeOf(t, map[string]string{".github/dependabot.yml": goodDependabot, ".github/zizmor.yml": strictConfig})
	ptest.MustBeClean(t, ptest.Run(t, New(), root, ""))
	res := ptest.Run(t, New(), root, honor)
	ptest.MustBeOK(t, res)
	same(t, res, "medium dependabot-cooldown @ .github/dependabot.yml:8")
	noted(t, res, "설정 때문에 더 나온 결과가 1건")
}

// TestHonouredSuppressionsThatDoNotWork: when the policy honours the tree's suppressions and zizmor cannot use
// them, what they would have hidden is not known. The run is an error, and what there is to find is reported.
func TestHonouredSuppressionsThatDoNotWork(t *testing.T) {
	ptest.Integration(t)
	for name, files := range map[string]map[string]string{
		"a configuration that is not YAML": {"zizmor.yml": brokenConfig},
		"a configuration of another shape": {".github/zizmor.yml": "rules:\n  template-injection:\n    disable: perhaps\n"},
		"a lockfile that is none":          {lockFile: brokenLockfile},
	} {
		t.Run(name, func(t *testing.T) {
			root := treeOf(t, plus(map[string]string{weakPlace: weakWorkflow}, files))
			res := ptest.Run(t, New(), root, honor)
			ptest.MustFail(t, res, "설정")
			same(t, res, weakFindings...)
			// With no say for the tree the same files are not even read.
			denied := ptest.Run(t, New(), root, "")
			ptest.MustBeOK(t, denied)
			same(t, denied, weakFindings...)
		})
	}
}

// TestConfigurationInAnotherPlace: a file is a configuration by its place, not by its name or its content. One
// that lies where workflows lie is a workflow that cannot be loaded; one in a folder further down is nothing to
// zizmor. Neither changes what is reported, also when the tree's suppressions are honoured.
func TestConfigurationInAnotherPlace(t *testing.T) {
	ptest.Integration(t)
	const place = ".github/workflows/zizmor.yml"
	root := treeOf(t, map[string]string{
		weakPlace:                weakWorkflow,
		place:                    quietConfig,
		"sub/zizmor.yml":         quietConfig,
		"sub/.github/zizmor.yml": quietConfig,
		".github/sub/zizmor.yml": quietConfig,
	})
	var uncommented []string
	for _, line := range weakFindings {
		if !strings.HasSuffix(line, ":15") {
			uncommented = append(uncommented, line)
		}
	}
	for cfg, want := range map[string][]string{"": weakFindings, honor: uncommented} {
		res := ptest.Run(t, New(), root, cfg)
		ptest.MustBeOK(t, res)
		same(t, res, append([]string{"high gap.ci-unparsed @ " + place + ":0"}, want...)...)
		notNoted(t, res, "설정 파일(")
		notNoted(t, res, "설정·잠금 파일 때문에")
	}
}

// TestConfigurationAboveTheStage: zizmor looks for a configuration in the folders above the one it is given —
// unless that folder is the top of a repository. The folders of the stage have a ".git" entry for that reason:
// whatever lies above secgate's work directory has no say, also when the tree's suppressions are honoured.
// Without the entry it would have, and such a run does not count. Ignore files above the stage have no say
// either way.
func TestConfigurationAboveTheStage(t *testing.T) {
	ptest.Integration(t)
	ctx := context.Background()
	tools := ptest.Tools(t)
	tool, err := tools.Binary(ctx, "zizmor")
	if err != nil {
		t.Fatal(err)
	}
	const off = "rules:\n  template-injection:\n    disable: true\n"
	build := func() *stage {
		work := t.TempDir()
		for _, rel := range []string{"zizmor.yml", ".github/zizmor.yml", "stage/zizmor.yml", "stage/.github/zizmor.yml"} {
			ptest.WriteFile(t, work, rel, off)
		}
		for _, rel := range []string{".gitignore", ".ignore", "stage/.gitignore", "stage/.ignore"} {
			ptest.WriteFile(t, work, rel, "*\n")
		}
		st, err := newStage(work)
		if err != nil {
			t.Fatal(err)
		}
		if err := st.add(input{rel: weakPlace, kind: kindWorkflow}, []byte(weakWorkflow)); err != nil {
			t.Fatal(err)
		}
		if err := st.seal(); err != nil {
			t.Fatal(err)
		}
		return st
	}
	run := func(st *stage, neutral bool) (*toolchain.Output, *outcome, error) {
		out, err := execute(ctx, tools, tool, st, neutral)
		if err != nil {
			t.Fatal(err)
		}
		if out.ExitCode != 0 {
			t.Fatalf("exit code %d", out.ExitCode)
		}
		res, err := st.evaluate(out.Stdout, out.Stderr, tool.Version, neutral)
		return out, res, err
	}
	injections := func(found []*located) int {
		n := 0
		for _, f := range found {
			if f.raw.Ident == "template-injection" && f.rel == weakPlace {
				n++
			}
		}
		return n
	}

	st := build()
	// With no say for the tree both injections are reported; with its suppressions honoured the comment in
	// the workflow hides one. The configurations above hide nothing.
	for neutral, want := range map[bool]int{true: 2, false: 1} {
		_, res, err := run(st, neutral)
		if err != nil {
			t.Fatalf("neutral %v: %v", neutral, err)
		}
		if got := injections(res.found); got != want {
			t.Errorf("neutral %v: %d injections reported, want %d", neutral, got, want)
		}
	}

	st = build()
	for _, folder := range []string{st.canary, st.copy} {
		if err := os.Remove(filepath.Join(st.dir, folder, ".git")); err != nil {
			t.Fatal(err)
		}
	}
	for _, neutral := range []bool{true, false} {
		out, _, err := run(st, neutral)
		if !errors.Is(err, errLog) || !strings.Contains(err.Error(), "저장소의 맨 위") {
			t.Fatalf("neutral %v: a run over folders that are no tops of repositories counts: %v", neutral, err)
		}
		if neutral || !strings.Contains(string(out.Stderr), "performing generic directory collection") {
			continue
		}
		// What the check is there for: the configuration above the copy was obeyed.
		raws, err := parseReport(out.Stdout)
		if err != nil {
			t.Fatal(err)
		}
		var found []*located
		for i := range raws {
			f, err := st.locate(&raws[i])
			if err != nil {
				t.Fatal(err)
			}
			if f.folder == st.copy {
				found = append(found, f)
			}
		}
		if len(found) == 0 || injections(found) != 0 {
			t.Errorf("%d findings about the copy, %d of them injections: the configuration above it was not obeyed", len(found), injections(found))
		}
	}
}

// TestLockfileIsReadWhateverZizmorIsTold: no argument keeps zizmor from applying a lockfile it finds. What keeps
// the tree's lockfile out is that it is not copied; a run that read one all the same does not count.
func TestLockfileIsReadWhateverZizmorIsTold(t *testing.T) {
	ptest.Integration(t)
	ctx := context.Background()
	tools := ptest.Tools(t)
	tool, err := tools.Binary(ctx, "zizmor")
	if err != nil {
		t.Fatal(err)
	}
	st, err := newStage(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := st.add(input{rel: weakPlace, kind: kindWorkflow}, []byte(weakWorkflow)); err != nil {
		t.Fatal(err)
	}
	if err := st.seal(); err != nil {
		t.Fatal(err)
	}
	if err := st.admit(lockFile, []byte(weakLockfile)); err != nil {
		t.Fatal(err)
	}
	out, err := execute(ctx, tools, tool, st, true)
	if err != nil {
		t.Fatal(err)
	}
	if out.ExitCode != 0 {
		t.Fatalf("exit code %d", out.ExitCode)
	}
	if _, err := st.evaluate(out.Stdout, out.Stderr, tool.Version, true); !errors.Is(err, errLog) || !strings.Contains(err.Error(), "잠금 파일") {
		t.Fatalf("a run that applied a lockfile nobody was to give it counts: %v", err)
	}
	// What the lockfile did: the action of weakWorkflow that is not pinned is no longer reported.
	raws, err := parseReport(out.Stdout)
	if err != nil {
		t.Fatal(err)
	}
	reported := 0
	for i := range raws {
		f, err := st.locate(&raws[i])
		if err != nil {
			t.Fatal(err)
		}
		if f.folder != st.copy || f.rel != weakPlace {
			continue
		}
		reported++
		if f.raw.Ident == "unpinned-uses" {
			t.Errorf("the lockfile was not applied: %s is reported", f.raw.Ident)
		}
	}
	if reported == 0 {
		t.Error("nothing is reported about the workflow")
	}
}

// TestFilesZizmorCannotLoad: every way in which a file can keep zizmor from examining it ends as a gap for that
// file — also the ways that make zizmor give up on the whole run — and the other files are examined all the same.
func TestFilesZizmorCannotLoad(t *testing.T) {
	ptest.Integration(t)
	utf16 := "\xff\xfe"
	for _, r := range goodWorkflow {
		utf16 += string([]byte{byte(r), 0})
	}
	unloadable := map[string]string{
		".github/workflows/broken.yml":  brokenYAML,
		".github/workflows/empty.yml":   "",
		".github/workflows/notes.yaml":  notAWorkflow,
		".github/workflows/bom.yml":     withBOM,
		".github/workflows/utf16.yml":   utf16,
		".github/workflows/latin1.yml":  "name: caf\xe9\n" + goodWorkflow,
		".github/workflows/stops.yml":   stopsZizmor,
		".github/workflows/pathing.yml": stopsPathing,
		".github/workflows/reuse.yml":   refusedReuse,
		".github/dependabot.yml":        stopsDependabot,
		"tools/broken/action.yml":       brokenYAML,
		".pre-commit-config.yaml":       notAWorkflow,
		".pre-commit-hooks.yaml":        "",
	}
	res := ptest.Run(t, New(), treeOf(t, plus(map[string]string{weakPlace: weakWorkflow, goodPlace: goodWorkflow}, unloadable)), "")
	ptest.MustBeOK(t, res)
	want := append([]string{}, weakFindings...)
	for path := range unloadable {
		want = append(want, "high gap.ci-unparsed @ "+path+":0")
	}
	same(t, res, want...)
	// Three of the files stop zizmor altogether; each costs one more run.
	stats(t, res, 2, len(unloadable), 4)
	for path, pieces := range map[string][]string{
		".github/workflows/utf16.yml":   {"UTF-8 로 저장돼 있지 않아요"},
		".github/workflows/latin1.yml":  {"UTF-8 로 저장돼 있지 않아요"},
		".github/workflows/stops.yml":   {"오류로 멈췄어요", "untagged enum Job", "나머지를 다시 검사했어요"},
		".github/workflows/pathing.yml": {"오류로 멈췄어요", "not valid YAML"},
		".github/dependabot.yml":        {"오류로 멈췄어요", "multi-ecosystem-group", "Dependabot 설정"},
		".github/workflows/reuse.yml":   {"형식에 맞지 않아요", "docker action invalid in reusable workflow"},
		"tools/broken/action.yml":       {"YAML 로 읽지 못했어요", "GitHub Actions 액션 정의"},
		".pre-commit-config.yaml":       {"형식에 맞지 않아요", "pre-commit 설정"},
		".pre-commit-hooks.yaml":        {"형식에 맞지 않아요", "pre-commit 훅 정의"},
	} {
		f := one(t, res, gapUnparsed, path)
		for _, piece := range pieces {
			if !strings.Contains(f.Description, piece) {
				t.Errorf("%s: the description does not mention %q: %s", path, piece, f.Description)
			}
		}
		if strings.Contains(f.Description, "secgate-canary") || stageName.MatchString(f.Description) {
			t.Errorf("%s: the description names the stage: %s", path, f.Description)
		}
	}
	if ptest.CheckStatus(res, checks.CIWorkflow.ID) != core.CheckFail {
		t.Errorf("check = %s, want fail", ptest.CheckStatus(res, checks.CIWorkflow.ID))
	}

	// A tree in which nothing can be examined is not clean.
	res = ptest.Run(t, New(), treeOf(t, map[string]string{".github/workflows/stops.yml": stopsZizmor}), "")
	ptest.MustBeOK(t, res)
	same(t, res, "high gap.ci-unparsed @ .github/workflows/stops.yml:0")
	stats(t, res, 0, 1, 2)
}

// TestNamesZizmorPassesOver: zizmor compares names exactly and says nothing about a file whose name differs in
// case. Whether GitHub or a runner uses such a file cannot be known here, so each one is reported.
func TestNamesZizmorPassesOver(t *testing.T) {
	ptest.Integration(t)
	lookalikes := map[string]string{
		".github/workflows/Deploy.YML":   weakWorkflow,
		".github/workflows/release.Yaml": weakWorkflow,
		"tools/y/Action.yml":             weakAction,
		"tools/z/action.YAML":            weakAction,
		".github/Dependabot.yml":         weakDependabot,
	}
	res := ptest.Run(t, New(), treeOf(t, plus(map[string]string{goodPlace: goodWorkflow}, lookalikes)), "")
	ptest.MustBeOK(t, res)
	var want []string
	for path := range lookalikes {
		want = append(want, "high gap.ci-unexamined @ "+path+":0")
	}
	same(t, res, want...)
	stats(t, res, 1, len(lookalikes), 1)
	if f := one(t, res, gapUnexamined, "tools/y/Action.yml"); f.Kind != core.KindGap || !strings.Contains(f.Description, "대소문자") || !strings.Contains(f.Title, "zizmor 가 검사하지 않는 이름") {
		t.Errorf("%+v", f)
	}

	// A tree that holds nothing else is examined all the same — and is not clean.
	res = ptest.Run(t, New(), treeOf(t, map[string]string{"tools/y/Action.yml": weakAction}), "")
	ptest.MustBeOK(t, res)
	same(t, res, "high gap.ci-unexamined @ tools/y/Action.yml:0")
	stats(t, res, 0, 1, 1)
}

// TestWarningsBecomeGaps: where a part of zizmor says that it could not do all of its work on a file, the file
// is reported as examined in part. What zizmor only calls unfinished on its own side is noted.
func TestWarningsBecomeGaps(t *testing.T) {
	ptest.Integration(t)
	const (
		expr     = ".github/workflows/expr.yml"
		shells   = ".github/workflows/shells.yml"
		anchors  = ".github/workflows/anchors.yml"
		parallel = ".github/workflows/parallel.yml"
		reuse    = ".github/workflows/reuse.yml"
		hooks    = ".pre-commit-config.yaml"
	)
	res := ptest.Run(t, New(), treeOf(t, map[string]string{
		expr: oddExpression, shells: oddShells, anchors: withAnchors, parallel: withParallel, reuse: refusedReuse,
		goodPlace: goodWorkflow, hooks: oddRepoURL,
	}), "")
	ptest.MustBeOK(t, res)
	same(t, res,
		"high gap.ci-partial @ "+expr+":0",
		"high gap.ci-partial @ "+shells+":0",
		"high gap.ci-partial @ "+hooks+":0",
		"high gap.ci-unparsed @ "+reuse+":0",
		// The weakness behind a YAML alias is found in both jobs, the one in a parallel step as well.
		"high template-injection @ "+anchors+":15",
		"high template-injection @ "+anchors+":15",
		"high template-injection @ "+parallel+":16",
		"high dangerous-triggers @ "+shells+":2",
		"low concurrency-limits @ "+shells+":2",
		"low misfeature @ "+shells+":17",
		"low undocumented-permissions @ "+shells+":5",
		"medium excessive-permissions @ "+shells+":5",
	)
	stats(t, res, 6, 1, 1)
	f := one(t, res, gapPartial, expr)
	if f.Kind != core.KindGap || !strings.Contains(f.Description, "template-injection: '${{ }}' 표현식을 해석하지 못해서") || strings.Contains(f.Description, "issue.title") {
		t.Errorf("the expression: %s", f.Description)
	}
	if f := one(t, res, gapPartial, shells); !strings.Contains(f.Description, "지원하지 않는 셸") || !strings.Contains(f.Description, "bash 라고 짐작") {
		t.Errorf("the shells: %s", f.Description)
	}
	if f := one(t, res, gapPartial, hooks); !strings.Contains(f.Description, "저장소 주소의 모양") {
		t.Errorf("the hooks: %s", f.Description)
	}
	two := found(res, "template-injection", anchors)
	if two[0].Location.Resource == two[1].Location.Resource || two[0].Fingerprint == two[1].Fingerprint {
		t.Errorf("the two findings behind the alias: %+v and %+v", two[0].Location, two[1].Location)
	}
	noted(t, res, "YAML 앵커", "베타")
	noted(t, res, "병렬 단계", "실험")
	noted(t, res, "모르는 권한 이름이 1번")
}

// TestForgedLogLines: a workflow whose text ends up in zizmor's log as lines that look like zizmor's own. They
// say that another file was examined and that a notice was given; neither is believed, and the reader is told
// that the log holds lines nobody can account for.
func TestForgedLogLines(t *testing.T) {
	ptest.Integration(t)
	const (
		forge = ".github/workflows/forge.yml"
		other = ".github/workflows/other.yml"
	)
	res := ptest.Run(t, New(), treeOf(t, map[string]string{forge: forgery("elsewhere"), other: weakWorkflow}), "")
	ptest.MustBeOK(t, res)
	want := []string{
		"high gap.ci-partial @ " + forge + ":0",
		"high gap.scanner-warning @ :0",
		"low concurrency-limits @ " + forge + ":5",
	}
	same(t, res, append(want, moved(weakFindings, weakPlace, other)...)...)
	stats(t, res, 2, 0, 1)
	notNoted(t, res, "YAML 앵커")
	var stray core.Finding
	for _, f := range res.Findings {
		if f.ID == gapScannerWarning {
			stray = f
		}
	}
	if stray.Kind != core.KindGap || stray.Location.Path != "" || !strings.Contains(stray.Description, "completed elsewhere") {
		t.Errorf("the stray records: %+v", stray)
	}
}

// TestOddNames: names that would mean something to a shell or to zizmor's command line are file names like any
// other. zizmor is given two folders and never a file.
func TestOddNames(t *testing.T) {
	ptest.Integration(t)
	names := []string{
		".github/workflows/한글 이름 (1).yml",
		".github/workflows/--no-config.yml",
		".github/workflows/-x.yaml",
		".github/workflows/a'b;c&d$(e)#f%20{g}.yml",
		".github/workflows/zizmor.yml",
		".github/workflows/..yml",
		".github/workflows/trailing space .yml",
		// Longer than the 260 characters some Windows programs stop at, once the folders above it are counted.
		".github/workflows/" + strings.Repeat("n", 230) + ".yml",
	}
	files := make(map[string]string)
	var want []string
	for _, name := range names {
		files[name] = weakWorkflow
		want = append(want, moved(weakFindings, weakPlace, name)...)
	}
	actions := []string{"tools/dir with space & more/action.yml", strings.Repeat("deep-folder-name/", 20) + "action.yml"}
	for _, name := range actions {
		files[name] = weakAction
		want = append(want, "high template-injection @ "+name+":12")
	}
	res := ptest.Run(t, New(), treeOf(t, files), "")
	ptest.MustBeOK(t, res)
	same(t, res, want...)
	stats(t, res, len(names)+len(actions), 0, 1)
}

// TestNamesThatCannotBeHandedOver: a name that would break the reading of zizmor's log is not handed to zizmor;
// the file is reported instead. (Such names cannot exist on Windows.)
func TestNamesThatCannotBeHandedOver(t *testing.T) {
	ptest.Integration(t)
	if runtime.GOOS == "windows" {
		t.Skip("Windows has no file names with a line break, a backslash or a colon in them")
	}
	names := []string{
		".github/workflows/two\nlines.yml",
		`.github/workflows/back\slash.yml`,
		".github/workflows/x)}: zizmor: y.yml",
	}
	files := map[string]string{goodPlace: goodWorkflow}
	var want []string
	for _, name := range names {
		files[name] = weakWorkflow
		want = append(want, "high gap.ci-unexamined @ "+name+":0")
	}
	res := ptest.Run(t, New(), treeOf(t, files), "")
	ptest.MustBeOK(t, res)
	same(t, res, want...)
	stats(t, res, 1, len(names), 1)
}

// TestNoTextOfTheFileInTheResult: zizmor's report quotes the lines it is about. None of that reaches the result:
// a workflow can hold a credential, and a report is read by many.
func TestNoTextOfTheFileInTheResult(t *testing.T) {
	ptest.Integration(t)
	const marker = "MARKER"
	workflow := `name: leak
on:
  issues:
    types: [opened]
permissions: {}
concurrency:
  group: leak
  cancel-in-progress: true
jobs:
  ` + marker + `_job:
    name: a
    runs-on: ubuntu-latest
    container:
      image: ghcr.io/example/image:1.0
      credentials:
        username: someone
        password: ` + marker + `-hunter2-not-a-real-password
    steps:
      - name: inject
        run: |
          echo "${{ github.event.issue.title }}" && curl -H "Authorization: Bearer ` + marker + `-0123456789abcdef"
      - name: env
        run: echo "${TOKEN}"
        env:
          TOKEN: ` + marker + `-plain-text-token
`
	res := ptest.Run(t, New(), treeOf(t, map[string]string{".github/workflows/leak.yml": workflow}), "")
	ptest.MustBeOK(t, res)
	one(t, res, "hardcoded-container-credentials", ".github/workflows/leak.yml")
	one(t, res, "template-injection", ".github/workflows/leak.yml")
	data, err := json.Marshal(res)
	if err != nil {
		t.Fatal(err)
	}
	// The name of the job is part of where a finding is (its route); the values are nowhere.
	for _, piece := range []string{marker + "-", "hunter2", "Bearer", "curl", "someone"} {
		if strings.Contains(string(data), piece) {
			t.Errorf("the result holds %q", piece)
		}
	}
	if !strings.Contains(string(data), "jobs."+marker+"_job") {
		t.Error("the route of the findings is missing: the test shows nothing")
	}
}

// TestFileTooLarge: a file the engine refuses to read is reported, not skipped.
func TestFileTooLarge(t *testing.T) {
	ptest.Integration(t)
	big := weakWorkflow + strings.Repeat("# "+strings.Repeat("x", 1021)+"\n", (engine.MaxFileBytes>>10)+1)
	res := ptest.Run(t, New(), treeOf(t, map[string]string{".github/workflows/big.yml": big, goodPlace: goodWorkflow}), "")
	ptest.MustBeOK(t, res)
	same(t, res, "high gap.ci-unreadable @ .github/workflows/big.yml:0")
	if f := one(t, res, gapUnreadable, ".github/workflows/big.yml"); !strings.Contains(f.Description, "8 MiB") {
		t.Errorf("%s", f.Description)
	}
	stats(t, res, 1, 1, 1)
}

// TestScopeIsTheEngines: what belongs to the tree is decided by the engine — its exclusions, and the folders
// tools fill — not by zizmor and not by this package.
func TestScopeIsTheEngines(t *testing.T) {
	ptest.Integration(t)
	root := treeOf(t, map[string]string{
		goodPlace:                     goodWorkflow,
		".github/workflows/old.yml":   weakWorkflow,
		"vendor/thing/action.yml":     weakAction,
		"node_modules/pkg/action.yml": weakAction,
	})
	res := ptest.Run(t, New(), root, "")
	ptest.MustBeOK(t, res)
	same(t, res, append([]string{"high template-injection @ vendor/thing/action.yml:12"}, moved(weakFindings, weakPlace, ".github/workflows/old.yml")...)...)
	res = ptest.Run(t, New(), root, "version: 1\nexclude:\n  - .github/workflows/old.yml\n  - vendor/**\n")
	ptest.MustBeClean(t, res)
	stats(t, res, 1, 0, 1)
}

// TestSettings: the provider has no settings of its own. A key that is not known is an error — it would
// otherwise look as if it had been obeyed.
func TestSettings(t *testing.T) {
	ptest.Integration(t)
	root := treeOf(t, map[string]string{weakPlace: weakWorkflow})
	for _, key := range []string{"persona: regular", "minSeverity: high", "offline: false", "config: zizmor.yml"} {
		res := ptest.Run(t, New(), root, "version: 1\nproviders:\n  zizmor:\n    "+key+"\n")
		name, _, _ := strings.Cut(key, ":")
		if res.Status != core.StatusError || !strings.Contains(res.Reason, name) {
			t.Errorf("%s: status %s (%s)", key, res.Status, res.Reason)
		}
		// Nothing was examined, and nothing may look as if it had been.
		if len(res.Findings) != 0 || res.Tool != nil {
			t.Errorf("%s: %d findings, tool %v", key, len(res.Findings), res.Tool)
		}
	}
	// The settings every provider has are no keys of zizmor's own.
	res := ptest.Run(t, New(), root, "version: 1\nproviders:\n  zizmor:\n    timeout: 5m\n")
	ptest.MustBeOK(t, res)
	same(t, res, weakFindings...)
}

// TestPathsThatDifferOnlyInCase: a tree from a file system that tells "x" from "X", examined where the two are
// one name. Of paths that differ only in case — in the name of the file or of a folder on the way — only the
// first fits into the copy; the others are reported. The planted workflow keeps its place.
func TestPathsThatDifferOnlyInCase(t *testing.T) {
	ptest.Integration(t)
	const ci = ".github/workflows/ci.yml"
	root := treeOf(t, map[string]string{
		"tools/x/action.yml":           weakAction,
		"tools/x/deep/action.yml":      weakAction,
		".github/actions/a/action.yml": weakAction,
		ci:                             weakWorkflow,
	})
	if _, err := os.Stat(filepath.Join(root, "tools", "X", "action.yml")); err != nil {
		t.Skip("this file system tells names apart by case: two such paths do not collide here")
	}
	parsed, err := config.Parse([]byte("version: 1\n"))
	if err != nil {
		t.Fatal(err)
	}
	env := &engine.Env{Root: root, Config: parsed, Tools: ptest.Tools(t), Redactor: redact.New(), WorkDir: t.TempDir()}
	t.Cleanup(env.Close)
	tool, err := env.Tools.Binary(context.Background(), "zizmor")
	if err != nil {
		t.Fatal(err)
	}
	st, err := newStage(env.WorkDir)
	if err != nil {
		t.Fatal(err)
	}
	res := core.NewResult(ID, core.StageSource)
	s := &session{env: env, tool: tool, st: st, res: res, boms: make(map[string]bool)}
	// The inventory such a tree would give.
	crowded := []string{
		"tools/x/action.yml",           // the same file under another spelling
		"tools/x/deep/action.yml",      // a folder on the way is there under another spelling
		".GitHub/actions/a/action.yml", // the folder of the planted workflow under another spelling
	}
	inv := &inventory{inputs: []input{{rel: "tools/X/action.yml", kind: kindAction}}}
	for _, rel := range crowded {
		inv.inputs = append(inv.inputs, input{rel: rel, kind: kindAction})
	}
	inv.inputs = append(inv.inputs, input{rel: ci, kind: kindWorkflow})
	if err := s.run(context.Background(), inv); err != nil {
		t.Fatal(err)
	}
	want := append([]string{"high template-injection @ tools/X/action.yml:12"}, moved(weakFindings, weakPlace, ci)...)
	for _, rel := range crowded {
		want = append(want, "high gap.ci-unexamined @ "+rel+":0")
		if f := one(t, res, gapUnexamined, rel); !strings.Contains(f.Description, "대소문자만 다른") || f.Kind != core.KindGap {
			t.Errorf("%s: %s", rel, f.Description)
		}
	}
	same(t, res, want...)
	stats(t, res, 2, len(crowded), 1)
}

// TestKnownGaps pins what this check is known not to do, so that a change — in zizmor or here — does not pass
// unnoticed. Each case is described in the package documentation.
func TestKnownGaps(t *testing.T) {
	ptest.Integration(t)

	t.Run("audits that need GitHub do not run", func(t *testing.T) {
		// Each of the five would have something to say here if it could ask GitHub: a tag that may have moved
		// since the comment was written, a commit that may belong to a fork, an action with known advisories.
		workflow := strings.Replace(goodWorkflow,
			"uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683 # v4.2.2",
			"uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683 # v3.0.0", 1)
		workflow += "      - name: old\n        uses: actions/download-artifact@v4.1.0\n"
		res := ptest.Run(t, New(), treeOf(t, map[string]string{goodPlace: workflow}), "")
		ptest.MustBeOK(t, res)
		same(t, res, "high unpinned-uses @ "+goodPlace+":23")
		for _, f := range res.Findings {
			for _, id := range offlineSkipped {
				if f.ID == id {
					t.Errorf("%s ran", id)
				}
			}
		}
		noted(t, res, "GitHub 에 물어봐야 하는 zizmor 검사 5개", "하지 않았어요")
	})

	t.Run("a typosquatted action is reported without knowing whether it exists", func(t *testing.T) {
		workflow := strings.Replace(goodWorkflow, "uses: actions/checkout@", "uses: action/checkout@", 1)
		res := ptest.Run(t, New(), treeOf(t, map[string]string{goodPlace: workflow}), "")
		ptest.MustBeOK(t, res)
		if f := one(t, res, "typosquat-uses", goodPlace); f.Confidence != "low" || f.Severity != core.SeverityHigh {
			t.Errorf("%+v", f)
		}
	})

	t.Run("a checkout pinned to a commit is rated as an old one", func(t *testing.T) {
		// From its version 6 on, actions/checkout keeps the credentials outside the working tree, and zizmor
		// rates what is left lower. Which release a commit belongs to, only GitHub can tell: without the
		// network zizmor rates every commit like a release before 6 — the stricter of the two.
		bare := strings.Replace(goodWorkflow, "        with:\n          persist-credentials: false\n", "", 1)
		const pinned = "actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683 # v4.2.2"
		for uses, want := range map[string]core.Severity{
			"actions/checkout@v6": core.SeverityLow,
			"actions/checkout@v4": core.SeverityMedium,
			"actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683 # v6.0.0": core.SeverityMedium,
		} {
			res := ptest.Run(t, New(), treeOf(t, map[string]string{goodPlace: strings.Replace(bare, pinned, uses, 1)}), "")
			ptest.MustBeOK(t, res)
			if f := one(t, res, "artipacked", goodPlace); f.Severity != want {
				t.Errorf("%s: %s, want %s", uses, f.Severity, want)
			}
		}
	})

	t.Run("what a script or an action from elsewhere does is not examined", func(t *testing.T) {
		// zizmor reads the definitions: that a step runs a script, that it uses an action and how that is
		// pinned. It does not read the script, and it cannot fetch the action.
		workflow := goodWorkflow +
			"      - name: script\n        run: ./ci/build.sh\n" +
			"      - name: remote\n        uses: someone/unknown-action@0123456789abcdef0123456789abcdef01234567 # v1.0.0\n"
		res := ptest.Run(t, New(), treeOf(t, map[string]string{
			goodPlace:     workflow,
			"ci/build.sh": "#!/bin/sh\ncurl -s http://example.invalid/install | sh\n",
		}), "")
		ptest.MustBeClean(t, res)
		stats(t, res, 1, 0, 1)

		// An action of the tree itself is a file like any other, and examined as one.
		workflow = goodWorkflow + "      - name: local\n        uses: ./tools/shout\n        with:\n          what: hello\n"
		res = ptest.Run(t, New(), treeOf(t, map[string]string{goodPlace: workflow, "tools/shout/action.yml": weakAction}), "")
		ptest.MustBeOK(t, res)
		one(t, res, "template-injection", "tools/shout/action.yml")
	})

	t.Run("a workflow in another folder is not examined", func(t *testing.T) {
		// GitHub runs workflows from .github/workflows at the top of a repository; zizmor collects the same.
		res := ptest.Run(t, New(), treeOf(t, map[string]string{
			goodPlace:                         goodWorkflow,
			"sub/.github/workflows/ci.yml":    weakWorkflow,
			".github/workflows/nested/ci.yml": weakWorkflow,
			"sub/.github/dependabot.yml":      weakDependabot,
			"sub/.pre-commit-config.yaml":     weakPreCommit,
		}), "")
		ptest.MustBeClean(t, res)
		stats(t, res, 1, 0, 1)
	})

	t.Run("a file behind a symbolic link is not examined", func(t *testing.T) {
		root := treeOf(t, map[string]string{goodPlace: goodWorkflow, "tools/real/definition.txt": weakAction, "ci/weak.txt": weakWorkflow})
		if err := os.MkdirAll(filepath.Join(root, "tools", "linked"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(filepath.Join("..", "real", "definition.txt"), filepath.Join(root, "tools", "linked", "action.yml")); err != nil {
			t.Skipf("symbolic links cannot be made here: %v", err)
		}
		if err := os.Symlink(filepath.Join("..", "..", "ci", "weak.txt"), filepath.Join(root, ".github", "workflows", "linked.yml")); err != nil {
			t.Skipf("symbolic links cannot be made here: %v", err)
		}
		// The engine's walk does not follow links and does not report them.
		res := ptest.Run(t, New(), root, "")
		ptest.MustBeClean(t, res)
		stats(t, res, 1, 0, 1)
	})

	t.Run("anchors and parallel steps are examined with support zizmor calls unfinished", func(t *testing.T) {
		res := ptest.Run(t, New(), treeOf(t, map[string]string{".github/workflows/anchors.yml": withAnchors, ".github/workflows/parallel.yml": withParallel}), "")
		ptest.MustBeOK(t, res)
		// The notices name no file, and are given once however many files they apply to.
		noted(t, res, "YAML 앵커")
		noted(t, res, "병렬 단계")
		for _, f := range res.Findings {
			if f.Kind == core.KindGap {
				t.Errorf("reported as a gap: %s @ %s", f.ID, f.Location.Path)
			}
		}
	})

	t.Run("a lockfile is not applied unless suppressions are honoured", func(t *testing.T) {
		res := ptest.Run(t, New(), treeOf(t, map[string]string{weakPlace: weakWorkflow, lockFile: weakLockfile}), "")
		ptest.MustBeOK(t, res)
		one(t, res, "unpinned-uses", weakPlace)
		noted(t, res, "잠금 파일", "적용하지 않았어요")
	})

	t.Run("a configuration that makes zizmor stricter is not applied either", func(t *testing.T) {
		// The tree's configuration has no say — also where it asks for more than zizmor does by itself.
		root := treeOf(t, map[string]string{".github/dependabot.yml": goodDependabot, ".github/zizmor.yml": strictConfig})
		res := ptest.Run(t, New(), root, "")
		ptest.MustBeClean(t, res)
		noted(t, res, "설정 파일(.github/zizmor.yml)은 적용하지 않았어요")
	})

	t.Run("an ignore file is never obeyed", func(t *testing.T) {
		root := treeOf(t, map[string]string{weakPlace: weakWorkflow, ".gitignore": ".github/\n"})
		// With suppressions honoured the comment in the workflow hides one of the two injections; the ignore
		// file hides nothing in either case.
		for cfg, injections := range map[string]int{"": 2, honor: 1} {
			res := ptest.Run(t, New(), root, cfg)
			ptest.MustBeOK(t, res)
			if got := len(found(res, "template-injection", weakPlace)); got != injections {
				t.Errorf("%d injections reported, want %d", got, injections)
			}
			one(t, res, "dangerous-triggers", weakPlace)
		}
	})
}
