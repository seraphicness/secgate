package zizmor

import (
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/seraphicness/secgate/internal/engine"
	"github.com/seraphicness/secgate/internal/providers/ptest"
)

func TestArguments(t *testing.T) {
	st := stored(t, "neutral").stage()
	always := []string{"--format=json-v1", "--offline", "--no-progress", "--color=never", "--no-exit-codes", "--persona=auditor", "--collect=all"}
	// No say for the tree: no configuration, no ignore comment.
	want := append(append([]string{}, always...), "--no-config", "--no-ignores", inCanary, inCopy)
	if got := arguments(st, true); !reflect.DeepEqual(got, want) {
		t.Errorf("neutral: %q", got)
	}
	// The tree's suppressions honoured: the same run without those two.
	want = append(append([]string{}, always...), inCanary, inCopy)
	if got := arguments(st, false); !reflect.DeepEqual(got, want) {
		t.Errorf("honoured: %q", got)
	}
	for _, neutral := range []bool{true, false} {
		for _, arg := range arguments(st, neutral) {
			// zizmor's own thresholds, its token and its fixes are never used; the planted folder comes first.
			for _, never := range []string{"--min-severity", "--min-confidence", "--gh-token", "--gh-hostname", "--fix", "--strict-collection", "--config", "--cache-dir"} {
				if strings.HasPrefix(arg, never) {
					t.Errorf("zizmor is run with %s", arg)
				}
			}
		}
	}
}

// TestCheckStage takes what the log of a real run says and changes one thing at a time.
func TestCheckStage(t *testing.T) {
	r := stored(t, "neutral")
	read := func() (*stage, *runLog) {
		t.Helper()
		st := r.stage()
		_, stderr := r.read(t)
		log, err := st.readLog(stderr, storedVersion)
		if err != nil {
			t.Fatal(err)
		}
		return st, log
	}
	st, log := read()
	if err := st.checkStage(log, true); err != nil {
		t.Fatalf("the unchanged run: %v", err)
	}
	plant := st.plant.path
	const weak = ".github/workflows/weak.yml"
	cases := []struct {
		name    string
		alter   func(st *stage, log *runLog)
		neutral bool
		want    string
	}{
		{"the canary folder was not read", func(st *stage, log *runLog) { log.folders[st.canary].order = nil }, true, ".gitignore"},
		{"the canary folder holds more", func(st *stage, log *runLog) {
			log.folders[st.canary].order = append(log.folders[st.canary].order, "action.yml")
		}, true, ".gitignore"},
		{"the canary folder holds something else", func(st *stage, log *runLog) { log.folders[st.canary].order = []string{"action.yml"} }, true, ".gitignore"},
		{"the planted workflow is read as something else", func(st *stage, log *runLog) { log.folders[st.canary].kinds[plant] = kindAction }, true, "끝까지 검사하지"},
		{"the planted workflow was not loaded", func(st *stage, log *runLog) { log.folders[st.canary].failed[plant] = loadFailure{} }, true, "끝까지 검사하지"},
		{"the planted workflow was not finished", func(st *stage, log *runLog) { delete(log.folders[st.canary].completed, plant) }, true, "끝까지 검사하지"},
		{"an audit complained about the planted workflow", func(st *stage, log *runLog) {
			log.folders[st.canary].complaints[plant] = []complaint{{audit: "x", text: "y"}}
		}, true, "끝까지 검사하지"},
		{"the planted workflow of the copy was not taken up", func(st *stage, log *runLog) { delete(log.folders[st.copy].kinds, plant) }, true, "끝까지 검사하지"},
		{"the planted workflow of the copy was not finished", func(st *stage, log *runLog) { delete(log.folders[st.copy].completed, plant) }, true, "끝까지 검사하지"},
		{"an audit complained about the planted workflow of the copy", func(st *stage, log *runLog) {
			log.folders[st.copy].complaints[plant] = []complaint{{audit: "x", text: "y"}}
		}, true, "끝까지 검사하지"},
		{"a file nobody gave", func(st *stage, log *runLog) { delete(st.inputs, weak) }, true, "준 적 없는 파일"},
		{"a file read as another kind", func(st *stage, log *runLog) { log.folders[st.copy].kinds[weak] = kindAction }, true, "다른 종류"},
		{"a lockfile in the canary folder", func(st *stage, log *runLog) { log.folders[st.canary].lockfile = true }, false, "잠금 파일"},
		{"a lockfile in the copy although the tree has no say", func(st *stage, log *runLog) { log.folders[st.copy].lockfile = true }, true, "잠금 파일"},
		{"a lockfile in the copy when the tree has a say", func(st *stage, log *runLog) { log.folders[st.copy].lockfile = true }, false, ""},
	}
	for _, c := range cases {
		st, log := read()
		c.alter(st, log)
		err := st.checkStage(log, c.neutral)
		switch {
		case c.want == "" && err != nil:
			t.Errorf("%s: %v", c.name, err)
		case c.want != "" && err == nil:
			t.Errorf("%s: the run counts", c.name)
		case c.want != "" && !strings.Contains(err.Error(), c.want):
			t.Errorf("%s: %v", c.name, err)
		}
	}
}

// rewritten writes entries of a report as a report again.
func rewritten(t *testing.T, list []rawFinding) []byte {
	t.Helper()
	if list == nil {
		list = []rawFinding{}
	}
	data, err := json.Marshal(list)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// TestEvaluateRefusesFindingsItCannotPlace: a report that speaks about a file the log does not show as examined
// is not the report of the run the log describes.
func TestEvaluateRefusesFindingsItCannotPlace(t *testing.T) {
	r := stored(t, "neutral")
	stdout, stderr := r.read(t)
	with := func(path string) []byte {
		t.Helper()
		list, err := parseReport(stdout)
		if err != nil {
			t.Fatal(err)
		}
		e := injection(3, 40, "echo x")
		e.Spots[0].Path = path
		extra, err := parseReport(report(t, e))
		if err != nil {
			t.Fatal(err)
		}
		return rewritten(t, append(list, extra...))
	}
	for name, path := range map[string]string{
		"a file that was not loaded":   inCopy + "/.github/workflows/broken.yml",
		"a file that was never given":  inCopy + "/.github/workflows/ghost.yml",
		"a file of the canary folder":  inCanary + "/.github/workflows/weak.yml",
		"a file outside the stage":     "elsewhere/.github/workflows/weak.yml",
		"the tree's file, absolutely":  "/" + inCopy + "/.github/workflows/weak.yml",
		"a suppression file":           inCopy + "/zizmor.yml",
		"the canary's own config file": inCanary + "/zizmor.yml",
	} {
		if _, err := r.stage().evaluate(with(path), stderr, storedVersion, true); err == nil {
			t.Errorf("%s: the run counts", name)
		}
	}
	// The same entry about a file that was examined is a finding like any other.
	out, err := r.stage().evaluate(with(inCopy+"/.github/workflows/good.yml"), stderr, storedVersion, true)
	if err != nil {
		t.Fatal(err)
	}
	if _, base := r.outcome(t); len(out.found) != len(base.found)+1 {
		t.Errorf("%d findings, want one more than %d", len(out.found), len(base.found))
	}
}

// TestEvaluateNeedsBothProofs: the report without the findings about the planted workflow, or with those of
// only one folder, does not count — whatever else it holds.
func TestEvaluateNeedsBothProofs(t *testing.T) {
	r := stored(t, "neutral")
	stdout, stderr := r.read(t)
	st := r.stage()
	keep := func(want func(f *located) bool) []byte {
		t.Helper()
		raws, err := parseReport(stdout)
		if err != nil {
			t.Fatal(err)
		}
		var kept []rawFinding
		for i := range raws {
			f, err := st.locate(&raws[i])
			if err != nil {
				t.Fatal(err)
			}
			if want(f) {
				kept = append(kept, raws[i])
			}
		}
		return rewritten(t, kept)
	}
	planted := func(f *located) bool { return f.rel == st.plant.path }
	whole, err := st.evaluate(keep(func(f *located) bool { return true }), stderr, storedVersion, true)
	if err != nil {
		t.Fatalf("the whole report, written again: %v", err)
	}
	if _, base := r.outcome(t); len(whole.found) != len(base.found) {
		t.Fatalf("the report written again has %d findings, the report itself %d", len(whole.found), len(base.found))
	}
	cases := map[string]func(f *located) bool{
		"no finding about either planted workflow": func(f *located) bool { return !planted(f) },
		"none about the one in the canary folder":  func(f *located) bool { return !(planted(f) && f.folder == st.canary) },
		"none about the one in the copy":           func(f *located) bool { return !(planted(f) && f.folder == st.copy) },
		"the commented step is missing":            func(f *located) bool { return !(planted(f) && f.raw.Ignored) },
		"the unpinned step is missing":             func(f *located) bool { return !(planted(f) && f.raw.Ident == canaryUnpinned) },
		"the auditor finding is missing":           func(f *located) bool { return !(planted(f) && f.raw.Ident == canarySecret) },
		"an empty report":                          func(f *located) bool { return false },
	}
	for name, want := range cases {
		if _, err := st.evaluate(keep(want), stderr, storedVersion, true); err == nil || !strings.Contains(err.Error(), "통과로 볼 수 없어요") {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// TestSameReading: a run that honours the tree's suppressions has to read what the run before it read.
func TestSameReading(t *testing.T) {
	copyOf := func(name string) *folderLog {
		st, out := stored(t, name).outcome(t)
		return out.log.folders[st.copy]
	}
	neutral := copyOf("neutral")
	if err := sameReading(neutral, copyOf("honor"), false); err != nil {
		t.Errorf("the same files, a configuration: %v", err)
	}
	if err := sameReading(neutral, copyOf("honor-lockfile"), true); err != nil {
		t.Errorf("the same files, a lockfile: %v", err)
	}
	for name, err := range map[string]error{
		"a lockfile was read that nobody handed over": sameReading(neutral, copyOf("honor-lockfile"), false),
		"the lockfile handed over was not read":       sameReading(neutral, copyOf("honor"), true),
		"other files":                                 sameReading(neutral, copyOf("warnings"), false),
		"fewer files":                                 sameReading(neutral, copyOf("shifted"), false),
		"more files":                                  sameReading(copyOf("shifted"), neutral, false),
	} {
		if !errors.Is(err, errLog) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// A file that was loaded in one run and not in the other.
	changed := copyOf("honor")
	changed.failed[".github/workflows/good.yml"] = loadFailure{}
	delete(changed.failed, ".github/workflows/broken.yml")
	if err := sameReading(neutral, changed, false); !errors.Is(err, errLog) {
		t.Errorf("another file failed to load: %v", err)
	}
	// A file that was taken up in one run and another one in the other.
	changed = copyOf("honor")
	delete(changed.kinds, ".github/workflows/good.yml")
	changed.kinds[".github/workflows/ghost.yml"] = kindWorkflow
	if err := sameReading(neutral, changed, false); !errors.Is(err, errLog) {
		t.Errorf("another file was taken up: %v", err)
	}
}

func TestCompare(t *testing.T) {
	_, neutral := stored(t, "neutral").outcome(t)
	for name, want := range map[string]tally{
		// The comment hides one injection; the configuration switches artipacked off and ignores unpinned-uses in
		// one file (two findings gone), and rates excessive-permissions lower (one finding weighed differently).
		"honor": {byComment: 1, byConfig: 2, reweighed: 1},
		// A stricter setting for one audit brings a finding that was not there before.
		"honor-strict": {byComment: 1, added: 1},
		// The lockfile covers one workflow: its unpinned action is no longer reported.
		"honor-lockfile": {byComment: 1, byConfig: 1},
	} {
		_, honored := stored(t, name).outcome(t)
		if got := compare(neutral.found, honored.found); got != want {
			t.Errorf("%s: %+v, want %+v", name, got, want)
		}
		for _, f := range honored.found {
			if f.raw.Ignored {
				t.Errorf("%s: a finding behind an ignore comment is reported although comments are obeyed", name)
			}
		}
	}
	if got := compare(nil, nil); got != (tally{}) {
		t.Errorf("nothing compared with nothing: %+v", got)
	}
}

// TestTail: what is quoted from zizmor's error output explains the failure and names no folder of the stage.
func TestTail(t *testing.T) {
	r := stored(t, "stops-model")
	_, stderr := r.read(t)
	s := &session{env: &engine.Env{Tools: ptest.Tools(t)}, st: r.stage()}
	got := s.tail(stderr)
	for _, piece := range []string{"fatal: no audit was performed", "failed to load file://.github\\workflows\\stops.yml as workflow", "data did not match any variant"} {
		if !strings.Contains(got, piece) {
			t.Errorf("the tail lacks %q:\n%s", piece, got)
		}
	}
	for _, piece := range []string{storedToken, "DEBUG", "/stage/", "request_is_root"} {
		if strings.Contains(got, piece) {
			t.Errorf("the tail holds %q:\n%s", piece, got)
		}
	}
	if n := strings.Count(got, "\n") + 1; n > 12 {
		t.Errorf("a tail of %d lines", n)
	}
	// The span of a record written while a folder is read carries the folder's absolute path.
	_, stderr = stored(t, "warnings").read(t)
	if got := s.tail(stderr); strings.Contains(got, storedToken) || strings.Contains(got, "/stage/") {
		t.Errorf("the tail names the stage:\n%s", got)
	}
	e := &stopped{code: 3, tail: "error: no inputs collected"}
	if e.Error() != "zizmor 가 실패했어요 (종료 코드 3): error: no inputs collected" || !errors.As(error(e), new(*stopped)) {
		t.Errorf("error %q", e.Error())
	}
	// A run that says nothing but what it did.
	_, stderr = stored(t, "neutral").read(t)
	if got := s.tail(stderr); strings.Contains(got, "completed") || strings.Contains(got, "INFO") {
		t.Errorf("the tail of a log without a complaint:\n%s", got)
	}
	if e := (&stopped{code: 14}); e.Error() != "zizmor 가 실패했어요 (종료 코드 14). 이유는 남기지 않았어요" {
		t.Errorf("error %q", e.Error())
	}
}
