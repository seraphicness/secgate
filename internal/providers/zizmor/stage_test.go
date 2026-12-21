package zizmor

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// tree lists what a folder holds: files with their content, and empty folders with a trailing slash.
func tree(t *testing.T, dir string) map[string]string {
	t.Helper()
	out := make(map[string]string)
	err := filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
		if err != nil || p == dir {
			return err
		}
		rel, err := filepath.Rel(dir, p)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		if d.IsDir() {
			entries, err := os.ReadDir(p)
			if err == nil && len(entries) == 0 {
				out[rel+"/"] = ""
			}
			return err
		}
		data, err := os.ReadFile(p)
		out[rel] = string(data)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestStageOnDisk(t *testing.T) {
	work := t.TempDir()
	st, err := buildStage(work, storedToken, storedID)
	if err != nil {
		t.Fatal(err)
	}
	plant := plantCanary(storedID)
	if st.dir != filepath.Join(work, "stage") || st.canary != inCanary || st.copy != inCopy {
		t.Fatalf("stage %+v", st)
	}
	// The canary folder: the workflow, and beside it the two files that would hide it.
	want := map[string]string{
		inCanary + "/.git/":         "",
		inCanary + "/" + plant.path: string(plant.text),
		inCanary + "/zizmor.yml":    canaryConfig,
		inCanary + "/.gitignore":    canaryIgnore,
		inCopy + "/.git/":           "",
		// Made first, so that no folder of the tree is there before it under another spelling.
		inCopy + "/" + workflowDir + "/": "",
	}
	if got := tree(t, st.dir); !reflect.DeepEqual(got, want) {
		t.Fatalf("a new stage holds %q", keys(got))
	}

	weak := input{rel: ".github/workflows/weak.yml", kind: kindWorkflow}
	action := input{rel: "tools/shout/action.yml", kind: kindAction}
	for _, in := range []input{weak, action} {
		if err := st.add(in, []byte("content of "+in.rel)); err != nil {
			t.Fatal(err)
		}
	}
	// A path that is taken is never written over.
	if err := st.add(weak, []byte("other")); !errors.Is(err, os.ErrExist) {
		t.Errorf("adding a file twice: %v", err)
	}
	if !reflect.DeepEqual(st.rels(), []string{".github/workflows/weak.yml", "tools/shout/action.yml"}) || st.inputs[action.rel] != kindAction {
		t.Errorf("inputs %q", st.inputs)
	}
	if err := st.seal(); err != nil {
		t.Fatal(err)
	}
	want[inCopy+"/"+weak.rel] = "content of " + weak.rel
	want[inCopy+"/"+action.rel] = "content of " + action.rel
	want[inCopy+"/"+plant.path] = string(plant.text)
	delete(want, inCopy+"/"+workflowDir+"/")
	if got := tree(t, st.dir); !reflect.DeepEqual(got, want) {
		t.Fatalf("the sealed stage holds %q", keys(got))
	}
	// Sealing twice would write over the planted workflow.
	if err := st.seal(); err == nil {
		t.Error("sealed twice")
	}

	// Suppression files go into the copy only, and never over anything.
	if err := st.admit("zizmor.yml", []byte("rules: {}\n")); err != nil {
		t.Fatal(err)
	}
	for name, rel := range map[string]string{"an input": weak.rel, "the planted workflow": plant.path, "a file admitted before": "zizmor.yml"} {
		if err := st.admit(rel, []byte("x")); err == nil {
			t.Errorf("admitted over %s", name)
		}
	}
	want[inCopy+"/zizmor.yml"] = "rules: {}\n"

	if err := st.remove(weak.rel); err != nil {
		t.Fatal(err)
	}
	delete(want, inCopy+"/"+weak.rel)
	if err := st.remove(weak.rel); err == nil {
		t.Error("removed a file twice")
	}
	if err := st.remove(plant.path); err == nil {
		t.Error("removed the planted workflow")
	}
	if got := tree(t, st.dir); !reflect.DeepEqual(got, want) || !reflect.DeepEqual(st.rels(), []string{action.rel}) {
		t.Fatalf("after removing: %q, inputs %q", keys(got), st.rels())
	}
}

func keys(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// TestSealNeedsItsPlace: no file of the tree can take the place of the planted workflow.
// TestAddKeepsTheSpelling: a file is in the copy at the very path the tree has it, or not at all. On a file
// system that ignores case, a path that differs from an earlier one only in the spelling of a folder would
// land in that earlier folder; zizmor would then report a path the tree does not have.
func TestAddKeepsTheSpelling(t *testing.T) {
	st, err := buildStage(t.TempDir(), storedToken, storedID)
	if err != nil {
		t.Fatal(err)
	}
	root := filepath.Join(st.dir, st.copy)
	if err := st.add(input{rel: "Tools/a/action.yml", kind: kindAction}, []byte("first")); err != nil {
		t.Fatal(err)
	}
	for rel, want := range map[string]bool{"Tools/a/action.yml": true, "tools/a/action.yml": false, "Tools/A/action.yml": false, "Tools/a/Action.yml": false, "elsewhere/action.yml": false} {
		if got, err := spelled(root, rel); err != nil || got != want {
			t.Errorf("spelled(%q) = %v, %v", rel, got, err)
		}
	}
	// Does this file system take "tools" for "Tools"?
	_, err = os.Stat(filepath.Join(root, "tools"))
	folds := err == nil
	later := []string{
		"tools/b/action.yml",           // a folder of an earlier file
		"Tools/A/sub/action.yml",       // further down
		".GitHub/actions/x/action.yml", // the folders made for the planted workflow
		".github/Workflows/action.yml",
	}
	for _, rel := range later {
		err := st.add(input{rel: rel, kind: kindAction}, []byte("later"))
		if !folds {
			if err != nil {
				t.Fatalf("%s: %v", rel, err)
			}
			continue
		}
		if !errors.Is(err, os.ErrExist) {
			t.Errorf("%s: added under another spelling (%v)", rel, err)
		}
		if _, known := st.inputs[rel]; known {
			t.Errorf("%s: counted as a file of the copy", rel)
		}
		if _, err := os.Stat(filepath.Join(root, filepath.FromSlash(rel))); err == nil {
			t.Errorf("%s: left behind in the copy", rel)
		}
	}
	if err := st.seal(); err != nil {
		t.Fatal(err)
	}
	if exact, err := spelled(root, st.plant.path); err != nil || !exact {
		t.Errorf("the planted workflow is not where zizmor looks for it (%v)", err)
	}
	want := 1
	if !folds {
		want += len(later)
	}
	if len(st.inputs) != want {
		t.Errorf("the copy counts %d files of the tree, want %d", len(st.inputs), want)
	}
}

func TestSealNeedsItsPlace(t *testing.T) {
	st, err := buildStage(t.TempDir(), storedToken, storedID)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.add(input{rel: st.plant.path, kind: kindWorkflow}, []byte(goodWorkflow)); err != nil {
		t.Fatal(err)
	}
	if err := st.seal(); err == nil {
		t.Fatal("sealed although a file of the tree sits where the planted workflow belongs")
	}
}

func TestNewStageNames(t *testing.T) {
	name := regexp.MustCompile(`^[ct][0-9a-f]{32}$`)
	seen := make(map[string]bool)
	for range 3 {
		st, err := newStage(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		if !name.MatchString(st.canary) || !name.MatchString(st.copy) || st.canary[1:] != st.copy[1:] || st.canary[0] != 'c' || st.copy[0] != 't' {
			t.Fatalf("folders %q and %q", st.canary, st.copy)
		}
		if seen[st.canary] || seen[st.plant.path] {
			t.Fatal("two stages share a name")
		}
		seen[st.canary], seen[st.plant.path] = true, true
		// The planted workflow is something zizmor collects, under a name no tree has.
		if kindOf(st.plant.path) != kindWorkflow || unusable(st.plant.path) != "" || !regexp.MustCompile(`^\.github/workflows/secgate-canary-[0-9a-f]{16}\.yml$`).MatchString(st.plant.path) {
			t.Errorf("planted at %q", st.plant.path)
		}
		if !strings.Contains(string(st.plant.text), "\n  "+st.plant.job+":\n") {
			t.Errorf("the planted workflow has no job %q", st.plant.job)
		}
	}
}

func TestPlace(t *testing.T) {
	st := stored(t, "neutral").stage()
	for printed, want := range map[string][2]string{
		inCopy + "/.github/workflows/ci.yml":   {inCopy, ".github/workflows/ci.yml"},
		inCopy + `\.github\workflows\ci.yml`:   {inCopy, ".github/workflows/ci.yml"},
		inCanary + `\.github\workflows/x.yml`:  {inCanary, ".github/workflows/x.yml"},
		inCopy + "/action.yml":                 {inCopy, "action.yml"},
		inCopy:                                 {},
		inCopy + "/":                           {},
		"":                                     {},
		"/" + inCopy + "/action.yml":           {},
		"./" + inCopy + "/action.yml":          {},
		"elsewhere/action.yml":                 {},
		inCopy + "x/action.yml":                {},
		"x" + inCopy + "/action.yml":           {},
		"t0123456789ABCDEF0123456789ABCDEF/ci": {},
	} {
		folder, rel, ok := st.place(printed)
		if folder != want[0] || rel != want[1] || ok != (want[0] != "") {
			t.Errorf("place(%q) = %q, %q, %v", printed, folder, rel, ok)
		}
	}
}

// proofs reads what a stored run shows about the two planted workflows.
func proofs(t *testing.T, name string) (canary, copied proof) {
	t.Helper()
	r := stored(t, name)
	st := r.stage()
	stdout, _ := r.read(t)
	var inCanaryFolder, inCopyFolder []*located
	for _, f := range locateAll(t, st, stdout) {
		switch {
		case f.rel != st.plant.path:
		case f.folder == st.canary:
			inCanaryFolder = append(inCanaryFolder, f)
		default:
			inCopyFolder = append(inCopyFolder, f)
		}
	}
	return st.plant.weigh(inCanaryFolder), st.plant.weigh(inCopyFolder)
}

// TestCanaryInRealRuns: what the pinned zizmor reports about the planted workflow, with and without a say for
// configuration and comments.
func TestCanaryInRealRuns(t *testing.T) {
	everything := proof{plain: true, commented: true, marked: true, unpinned: true, audited: true}
	canary, copied := proofs(t, "neutral")
	if canary != everything || copied != everything {
		t.Errorf("no say for the tree: canary %+v, copy %+v", canary, copied)
	}
	if err := checkCanary(canary, copied, true); err != nil {
		t.Error(err)
	}

	// The canary's own comment and configuration hide what they are there to hide.
	canary, copied = proofs(t, "honor")
	if want := (proof{plain: true, audited: true}); canary != want {
		t.Errorf("suppressions honoured: canary %+v", canary)
	}
	// In the copy the tree's configuration is in force: it does not switch the audit of the third step off.
	if want := (proof{plain: true, unpinned: true, audited: true}); copied != want {
		t.Errorf("suppressions honoured: copy %+v", copied)
	}
	if err := checkCanary(canary, copied, false); err != nil {
		t.Error(err)
	}
	// The run that honoured suppressions is no proof for a run that must not.
	if err := checkCanary(canary, copied, true); err == nil {
		t.Error("a run that obeyed comments and configuration passes for one that did not")
	}
}

func TestCheckCanary(t *testing.T) {
	all := proof{plain: true, commented: true, marked: true, unpinned: true, audited: true}
	without := func(alter func(*proof)) proof {
		p := all
		alter(&p)
		return p
	}
	cases := []struct {
		name           string
		canary, copied proof
		neutral        bool
		want           string // a piece of the error; "" when the run counts
	}{
		{"everything reported", all, all, true, ""},
		{"nothing reported", proof{}, proof{}, true, "약점을 보고하지 않았어요"},
		{"canary: no finding at all", without(func(p *proof) { p.plain = false }), all, true, "약점을 보고하지 않았어요"},
		{"canary: the auditor finding is missing", without(func(p *proof) { p.audited = false }), all, true, "auditor"},
		{"copy: the auditor finding is missing", all, without(func(p *proof) { p.audited = false }), true, "auditor"},
		{"canary: the comment was obeyed", without(func(p *proof) { p.commented, p.marked = false, false }), all, true, "주석을 따르지 말라는"},
		{"copy: the comment was obeyed", all, without(func(p *proof) { p.commented, p.marked = false, false }), true, "주석을 따르지 말라는"},
		{"canary: the comment is not recognised as one", without(func(p *proof) { p.marked = false }), all, true, "주석을 따르지 말라는"},
		{"copy: the comment is not recognised as one", all, without(func(p *proof) { p.marked = false }), true, "주석을 따르지 말라는"},
		{"canary: the configuration was obeyed", without(func(p *proof) { p.unpinned = false }), all, true, "설정 파일을 읽지 말라는"},
		{"copy: no finding at all", all, without(func(p *proof) { p.plain = false }), true, "사본"},
		{"copy: the third step is missing", all, without(func(p *proof) { p.unpinned = false }), true, "사본"},

		{"honoured: the canary's suppressions took effect", proof{plain: true, audited: true}, proof{plain: true, audited: true}, false, ""},
		{"honoured: whatever the tree hides in the copy", proof{plain: true, audited: true}, proof{}, false, ""},
		{"honoured: no finding at all", proof{}, proof{}, false, "약점을 보고하지 않았어요"},
		{"honoured: the auditor finding is missing", proof{plain: true}, all, false, "auditor"},
		{"honoured: the comment had no effect", proof{plain: true, audited: true, commented: true, marked: true}, all, false, "숨겨져야 할"},
		{"honoured: the configuration had no effect", proof{plain: true, audited: true, unpinned: true}, all, false, "숨겨져야 할"},
	}
	for _, c := range cases {
		err := checkCanary(c.canary, c.copied, c.neutral)
		switch {
		case c.want == "" && err != nil:
			t.Errorf("%s: %v", c.name, err)
		case c.want != "" && err == nil:
			t.Errorf("%s: the run counts", c.name)
		case c.want != "" && (!strings.Contains(err.Error(), c.want) || !strings.Contains(err.Error(), "통과로 볼 수 없어요")):
			t.Errorf("%s: %v", c.name, err)
		}
	}
}

func TestWeigh(t *testing.T) {
	st := stored(t, "neutral").stage()
	c := st.plant
	path := inCanary + "/" + c.path
	at := func(ident string, route []any, ignored bool, persona string) entry {
		return entry{Ident: ident, Severity: "High", Confidence: "High", Persona: persona, Ignored: ignored,
			Spots: []spot{{Path: path, Route: route}}}
	}
	step := func(n int, key string) []any { return []any{"jobs", c.job, "steps", n, key} }
	weigh := func(entries ...entry) proof {
		t.Helper()
		return c.weigh(locateAll(t, st, report(t, entries...)))
	}
	if got := weigh(); got != (proof{}) {
		t.Errorf("nothing reported: %+v", got)
	}
	if got := weigh(at(canaryInjection, step(0, "run"), false, "Regular")); got != (proof{plain: true}) {
		t.Errorf("the first step: %+v", got)
	}
	// A finding that zizmor itself marks as ignored does not prove that the audit speaks up.
	if got := weigh(at(canaryInjection, step(0, "run"), true, "Regular")); got != (proof{}) {
		t.Errorf("the first step, ignored: %+v", got)
	}
	if got := weigh(at(canaryInjection, step(1, "run"), true, "Regular")); got != (proof{commented: true, marked: true}) {
		t.Errorf("the second step: %+v", got)
	}
	if got := weigh(at(canaryInjection, step(1, "run"), false, "Regular")); got != (proof{commented: true}) {
		t.Errorf("the second step, not marked: %+v", got)
	}
	if got := weigh(at(canaryUnpinned, step(2, "uses"), false, "Regular")); got != (proof{unpinned: true}) {
		t.Errorf("the third step: %+v", got)
	}
	if got := weigh(at(canarySecret, []any{"jobs", c.job}, false, "Auditor")); got != (proof{audited: true}) {
		t.Errorf("the auditor finding: %+v", got)
	}
	// The same audit under another persona shows nothing about what the auditor persona brings.
	if got := weigh(at(canarySecret, []any{"jobs", c.job}, false, "Regular")); got != (proof{}) {
		t.Errorf("the secret finding as a regular one: %+v", got)
	}
	// Findings of other audits, at other steps or in another job prove nothing.
	if got := weigh(
		at("artipacked", step(2, "uses"), false, "Regular"),
		at(canaryInjection, step(2, "run"), false, "Regular"),
		at(canaryUnpinned, step(0, "uses"), false, "Regular"),
		at(canaryInjection, []any{"jobs", "other", "steps", 0, "run"}, false, "Regular"),
		at(canarySecret, []any{"jobs", "other"}, false, "Auditor"),
	); got != (proof{}) {
		t.Errorf("unrelated findings: %+v", got)
	}
}

func TestRoute(t *testing.T) {
	c := plantCanary("abc")
	for step, want := range map[int]string{
		stepPlain: "jobs.canary_abc.steps[0].run", stepCommented: "jobs.canary_abc.steps[1].run", stepUnpinned: "jobs.canary_abc.steps[2].uses",
	} {
		if got := c.route(step); got != want {
			t.Errorf("route(%d) = %q, want %q", step, got, want)
		}
	}
	// What the planted workflow needs to say for each proof.
	text := string(c.text)
	for _, piece := range []string{
		"# zizmor: ignore[template-injection]", "uses: actions/checkout@v4", "${{ secrets.CANARY }}", "permissions: {}", "on: push",
	} {
		if !strings.Contains(text, piece) {
			t.Errorf("the planted workflow lacks %q", piece)
		}
	}
	if strings.Count(text, "${{ github.event.head_commit.message }}") != 2 {
		t.Error("the planted workflow does not have its weakness twice")
	}
	if !strings.Contains(canaryConfig, "unpinned-uses:\n    disable: true") || !strings.HasSuffix(canaryIgnore, "\n*\n") {
		t.Error("the files beside the canary would hide nothing")
	}
}
