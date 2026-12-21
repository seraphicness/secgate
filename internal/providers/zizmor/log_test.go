package zizmor

import (
	"errors"
	"reflect"
	"strings"
	"testing"
)

func TestSplitLog(t *testing.T) {
	text := "usage: not a record\n" +
		" INFO zizmor: one\n" +
		"DEBUG two\n" +
		"  second line of two\n" +
		"\n" +
		"INFO not a record: the level is five characters wide\n" +
		" WARN three\r\n" +
		"ERROR four\n" +
		"TRACE five\n" +
		" NOTE not a level\n"
	records, stray := splitLog([]byte(text))
	want := []record{
		{"INFO", "zizmor: one"},
		{"DEBUG", "two\n  second line of two\n\nINFO not a record: the level is five characters wide"},
		{"WARN", "three"},
		{"ERROR", "four"},
		{"TRACE", "five\n NOTE not a level"},
	}
	if !reflect.DeepEqual(records, want) {
		t.Errorf("records:\n%q\nwant:\n%q", records, want)
	}
	if !reflect.DeepEqual(stray, []string{"usage: not a record"}) {
		t.Errorf("stray: %q", stray)
	}
	if records, stray := splitLog(nil); records != nil || stray != nil {
		t.Errorf("an empty log has records %q or stray lines %q", records, stray)
	}
}

// storedLog returns the log of a stored run, line by line.
func storedLog(t *testing.T, name string) []string {
	t.Helper()
	_, stderr := stored(t, name).read(t)
	return strings.Split(strings.TrimSuffix(string(stderr), "\n"), "\n")
}

// at finds the n-th line (from 0) of the log that contains all of the given pieces.
func at(t *testing.T, lines []string, n int, pieces ...string) int {
	t.Helper()
next:
	for i, line := range lines {
		for _, piece := range pieces {
			if !strings.Contains(line, piece) {
				continue next
			}
		}
		if n == 0 {
			return i
		}
		n--
	}
	t.Fatalf("no line with %q", pieces)
	return -1
}

func without(lines []string, i int) []string {
	return append(append([]string{}, lines[:i]...), lines[i+1:]...)
}

func with(lines []string, i int, added ...string) []string {
	out := append([]string{}, lines[:i]...)
	return append(append(out, added...), lines[i:]...)
}

func changed(lines []string, i int, old, new string) []string {
	out := append([]string{}, lines...)
	out[i] = strings.Replace(out[i], old, new, 1)
	return out
}

func logOf(lines []string) []byte {
	if len(lines) == 0 {
		return nil
	}
	return []byte(strings.Join(lines, "\n") + "\n")
}

const (
	inCanary = "c" + storedToken
	inCopy   = "t" + storedToken
)

// TestLogMustFit takes the log of a real run and changes one thing at a time. A log that no longer says that
// every step was taken must make the run count for nothing.
func TestLogMustFit(t *testing.T) {
	r := stored(t, "neutral")
	good := storedLog(t, "neutral")
	stdout, _ := r.read(t)
	if _, err := r.stage().evaluate(stdout, logOf(good), storedVersion, true); err != nil {
		t.Fatalf("the unchanged log is refused: %v", err)
	}
	skip := "DEBUG zizmor::registry: skipping "
	cases := []struct {
		name string
		log  []string
		want string // a piece of the error
	}{
		{"no banner", without(good, 0), "시작 표시"},
		{"another version", changed(good, 0, "v"+storedVersion, "v0.0.1"), "시작 표시"},
		{"a line before the first record", with(good, 0, "error: unexpected argument"), "기록이 아닌 줄"},
		{"an empty log", nil, "시작 표시"},
		{"an empty line first", with(good, 0, ""), "기록이 아닌 줄"},
		{"canary folder not opened", without(good, at(t, good, 0, "collecting all eligible inputs under '"+inCanary)), "읽기 시작했다는 기록"},
		{"copy not opened", without(good, at(t, good, 0, "collecting all eligible inputs under '"+inCopy)), "읽기 시작했다는 기록"},
		{"copy not read as the top of a repository", without(good, at(t, good, 0, "performing root-aware collection because '"+inCopy)), "저장소의 맨 위"},
		{"canary folder not read as the top of a repository", without(good, at(t, good, 0, "performing root-aware collection because '"+inCanary)), "저장소의 맨 위"},
		{"copy not finished", without(good, at(t, good, 1, "collected a group with")), "다 읽었다는 기록"},
		{"count does not match", changed(good, at(t, good, 1, "collected a group with"), "collected a group with ", "collected a group with 1"), "파일 수"},
		{"a skipped audit is missing", without(good, at(t, good, 0, skip+"ref-confusion")), "ref-confusion"},
		{"one more audit is skipped", with(good, at(t, good, 0, skip), skip+"template-injection: "+skipReason), "건너뛴 검사가 1개"},
		{"an audit is skipped twice", with(good, at(t, good, 0, skip), good[at(t, good, 0, skip)]), "알아볼 수 없어요"},
		{"an audit is skipped for another reason", changed(good, at(t, good, 0, skip), skipReason, "disabled"), "알아볼 수 없어요"},
		{"a file is not finished", without(good, at(t, good, 0, "completed "+inCopy, "weak.yml")), "마쳤다는 기록이 없어요"},
		{"the canary is not finished", without(good, at(t, good, 0, "completed "+inCanary)), "마쳤다는 기록이 없어요"},
		{"a file is finished twice", with(good, at(t, good, 0, "completed "+inCopy, "weak.yml"), good[at(t, good, 0, "completed "+inCopy, "weak.yml")]), "기록이 맞지 않아요"},
		{"a file that was not loaded is finished", with(good, len(good), " INFO audit: zizmor: 🌈 completed "+inCopy+`\.github\workflows\broken.yml`), "기록이 맞지 않아요"},
		{"a file that was never taken up is finished", with(good, len(good), " INFO audit: zizmor: 🌈 completed "+inCopy+`\.github\workflows\ghost.yml`), "읽어 들인 적 없는"},
		{"not told to stay offline", with(good, len(good), " WARN audit: zizmor: zizmor is running in offline mode by default; some audits and auto-fixes will not be available. see https://docs.zizmor.sh/usage/#operating-modes for details"), "오프라인"},
		{"a file is taken up twice", with(good, at(t, good, 0, "registering", inCopy, "weak.yml"), good[at(t, good, 0, "registering", inCopy, "weak.yml")]), "두 번"},
		{"a file outside the stage is taken up", changed(good, at(t, good, 0, "registering", inCopy, "weak.yml"), "file://"+inCopy, "file://elsewhere"), "준 적 없는 파일"},
		{"a file of the other folder is taken up", changed(good, at(t, good, 0, "registering", inCopy, "weak.yml"), "file://"+inCopy, "file://"+inCanary), "준 적 없는 파일"},
		{"something else is taken up", changed(good, at(t, good, 0, "registering workflow input", inCopy, "weak.yml"), "registering workflow input", "registering mystery input"), "알아볼 수 없어요"},
		{"a schema failure names another file", changed(good, at(t, good, 0, "failed to validate", "empty.yml"), `empty.yml as workflow`, `good.yml as workflow`), "방금 읽어 들인 파일"},
		{"a schema failure names another kind", changed(good, at(t, good, 0, "failed to validate", "empty.yml"), `empty.yml as workflow`, `empty.yml as action`), "방금 읽어 들인 파일"},
		{"a failure before any file", with(good, at(t, good, 0, "performing root-aware collection because '"+inCopy)+1, good[at(t, good, 0, "failed to parse input")]), "어느 파일"},
		{"an unknown record while the files are collected", with(good, at(t, good, 0, "registering", inCopy, "weak.yml"), " WARN zizmor::elsewhere: something new"), "다 읽었다는 기록"},
		{"a lockfile where none can be", changed(good, at(t, good, 1, "collected a group with"), "lockfile=false", "lockfile=true"), "잠금 파일"},
		{"a lockfile notice without a lockfile", with(good, at(t, good, 1, "collected a group with")+1, " WARN "+logLockNotice), "잠금 파일"},
		{"the folders in another order", append(append(append([]string{}, good[:1]...), good[at(t, good, 0, "collecting all eligible inputs under '"+inCopy):at(t, good, 0, skip)]...),
			append(append([]string{}, good[1:at(t, good, 0, "collecting all eligible inputs under '"+inCopy)]...), good[at(t, good, 0, skip):]...)...), "읽기 시작했다는 기록"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, err := r.stage().evaluate(stdout, logOf(c.log), storedVersion, true)
			if err == nil {
				t.Fatal("the run counts")
			}
			if !errors.Is(err, errLog) {
				t.Errorf("not reported as a log that does not fit: %v", err)
			}
			if !strings.Contains(err.Error(), c.want) {
				t.Errorf("error %q does not mention %q", err, c.want)
			}
		})
	}
}

// TestLogWithoutRootMark: a folder that zizmor did not take for the top of a repository is collected by other
// rules, and its configuration is looked for in every folder above it. The log has to say that this was not so.
func TestLogWithoutRootMark(t *testing.T) {
	r := stored(t, "neutral")
	lines := storedLog(t, "neutral")
	for i := range lines {
		lines[i] = strings.ReplaceAll(lines[i], "request_is_root: true", "request_is_root: false")
	}
	if _, err := r.stage().readLog(logOf(lines), storedVersion); err == nil || !strings.Contains(err.Error(), "저장소의 맨 위") {
		t.Fatalf("a folder that is not read as the top of a repository is accepted: %v", err)
	}
}

// TestLogRecordsNobodyKnows: what does not fit while zizmor audits is kept as a warning nobody understood; what
// a part of zizmor says while a file is loaded is a complaint about that file.
func TestLogRecordsNobodyKnows(t *testing.T) {
	r := stored(t, "neutral")
	st := r.stage()
	good := storedLog(t, "neutral")

	odd := []string{
		" WARN audit: zizmor: something new",
		"ERROR audit: zizmor: 🌈 completed " + inCopy + `\.github\workflows\good.yml`, // the wrong level
		" INFO audit: zizmor: 🌈 completed elsewhere/.github/workflows/ci.yml",
		" WARN audit:audit{ident=\"x\" input=Workflow(file://elsewhere/ci.yml)}: zizmor::audit::x: about a file nobody gave",
		" WARN audit:audit{ident=\"x\" input=Workflow(file://" + inCopy + `\.github\workflows\broken.yml)}: zizmor::audit::x: about a file that was not loaded`,
		" WARN audit:audit{ident=\"x\" no input",
		"DEBUG zizmor::registry: skipping template-injection: " + skipReason, // too late to be believed
		"TRACE whatever",
	}
	log, err := st.readLog(logOf(with(good, len(good), odd...)), storedVersion)
	if err != nil {
		t.Fatal(err)
	}
	if len(log.strays) != len(odd) {
		t.Errorf("strays: %q", log.strays)
	}

	// A complaint in the span of the folder belongs to the file taken up last.
	span := good[at(t, good, 0, "registering", inCopy, "weak.yml")]
	span = span[len("DEBUG "):strings.Index(span, "zizmor::registry::input: ")]
	i := at(t, good, 0, "registering", inCopy, "weak.yml") + 1
	log, err = st.readLog(logOf(with(good, i, "ERROR "+span+`some::module: msg="does not like it"`, " WARN "+span+"zizmor::registry::input: something new")), storedVersion)
	if err != nil {
		t.Fatal(err)
	}
	got := log.folders[st.copy].complaints[".github/workflows/weak.yml"]
	want := []complaint{{text: `some::module: msg="does not like it"`}, {text: "zizmor::registry::input: something new"}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("complaints: %q, want %q", got, want)
	}
	if len(log.strays) != 0 {
		t.Errorf("strays: %q", log.strays)
	}
}

// TestLogPassedOver: a file of the copy that zizmor never took up is not an error of the run — it is reported
// for that file.
func TestLogPassedOver(t *testing.T) {
	r := stored(t, "neutral")
	st := r.stage()
	lines := storedLog(t, "neutral")
	lines = without(lines, at(t, lines, 0, "registering", inCopy, "good.yml"))
	lines = without(lines, at(t, lines, 0, "completed "+inCopy, "good.yml"))
	i := at(t, lines, 1, "collected a group with")
	lines = changed(lines, i, "collected a group with 9 inputs", "collected a group with 8 inputs")
	stdout, _ := r.read(t)
	out, err := st.evaluate(stdout, logOf(lines), storedVersion, true)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(out.passedOver, []string{".github/workflows/good.yml"}) {
		t.Errorf("passed over: %q", out.passedOver)
	}
}

// TestLogWarnings reads the warnings of a real run: which become complaints about a file, and which are known
// to leave nothing out.
func TestLogWarnings(t *testing.T) {
	st, out := stored(t, "warnings").outcome(t)
	log := out.log
	if !log.anchors || !log.parallel || log.unknownPermissions != 1 || log.lockNotice {
		t.Errorf("anchors=%v parallel=%v unknown permissions=%d lock notice=%v", log.anchors, log.parallel, log.unknownPermissions, log.lockNotice)
	}
	copied := log.folders[st.copy]
	for rel, want := range map[string]int{
		".github/workflows/expr.yml":     6, // one from each audit that reads expressions
		".github/workflows/shells.yml":   2, // the shell that is not known, and the shell that cannot be told
		".github/workflows/reuse.yml":    1,
		".pre-commit-config.yaml":        1,
		".github/workflows/anchors.yml":  0, // said once for the whole run, about no file in particular
		".github/workflows/parallel.yml": 0,
		".github/workflows/good.yml":     0,
	} {
		if got := len(copied.complaints[rel]); got != want {
			t.Errorf("%s: %d complaints, want %d: %q", rel, got, want, copied.complaints[rel])
		}
	}
	// The message about the shell that cannot be told runs over many lines; it is one record.
	for _, c := range copied.complaints[".github/workflows/shells.yml"] {
		if c.audit != "github-env" {
			t.Errorf("complaint of %q", c.audit)
		}
	}
	if len(log.strays) != 0 {
		t.Errorf("strays: %q", log.strays)
	}
	if failure, failed := copied.failed[".github/workflows/reuse.yml"]; !failed || !failure.schema {
		t.Errorf("reuse.yml: %+v", failure)
	}
}

// TestLogForgery: a workflow can put lines into zizmor's log (an expression zizmor cannot parse is printed as
// it stands). Such lines must not be taken for zizmor's own word that a file was examined.
func TestLogForgery(t *testing.T) {
	// The author did not know the name of the folder: the lines fit nothing and are reported as such.
	st, out := stored(t, "forged").outcome(t)
	if len(out.log.strays) == 0 {
		t.Fatal("the forged lines went unnoticed")
	}
	for _, stray := range out.log.strays {
		if !strings.Contains(stray, "elsewhere") && !strings.Contains(stray, "YAML anchors") {
			t.Errorf("unexpected stray: %q", stray)
		}
	}
	if out.log.anchors {
		t.Error("a forged notice was believed")
	}
	if !out.log.folders[st.copy].examined(".github/workflows/other.yml") || len(out.log.folders[st.copy].complaints[".github/workflows/forge.yml"]) == 0 {
		t.Error("the real records were not read")
	}

	// Had the author known it — which the random name rules out — the forged line would say that a file was
	// finished before zizmor says so itself. The run does not count.
	r := stored(t, "forged-informed")
	stdout, stderr := r.read(t)
	if _, err := r.stage().evaluate(stdout, stderr, storedVersion, true); !errors.Is(err, errLog) {
		t.Fatalf("a log with a forged record was accepted: %v", err)
	}
}

func TestFatalFile(t *testing.T) {
	st := stored(t, "neutral").stage()
	const head = " INFO zizmor: 🌈 zizmor v1.33.1\n"
	const fatal = "fatal: no audit was performed\n"
	weak, action := inCopy+`\.github\workflows\weak.yml`, inCopy+"/tools/shout/action.yml"
	cases := []struct {
		name              string
		stderr            string
		rel, audit, cause string
	}{
		{"a file that cannot be modelled", head + fatal + "error: failed to load file://" + weak + " as workflow\n |\n = help: this typically indicates a bug in zizmor; please report it\n\nCaused by:\n    0: failed to load file://" + weak + " as workflow\n    1: couldn't turn input into a an appropriate model\n    2: jobs: data did not match\n",
			".github/workflows/weak.yml", "", "jobs: data did not match"},
		{"a file that cannot be read", head + fatal + "failed to load file://" + action + " as action\n\nCaused by:\n    0: I/O error: nope\n    1: nope\n",
			"tools/shout/action.yml", "", "nope"},
		{"a single cause is not numbered", head + fatal + "failed to load file://" + weak + " as workflow\n\nCaused by:\n    the only cause\n",
			".github/workflows/weak.yml", "", "the only cause"},
		{"no cause at all", head + fatal + "failed to load file://" + weak + " as workflow\n",
			".github/workflows/weak.yml", "", ""},
		// Not reproduced with the pinned version: the form is the one its source gives to an audit's error.
		{"an audit that failed", head + fatal + "'template-injection' audit failed on file://" + weak + "\n\nCaused by:\n    something broke\n",
			".github/workflows/weak.yml", "template-injection", "something broke"},
		{"only the last block counts", head + fatal + "failed to load file://" + action + " as action\n" + fatal + "failed to load file://" + weak + " as workflow\n",
			".github/workflows/weak.yml", "", ""},

		{"another kind than the file has", head + fatal + "failed to load file://" + weak + " as action\n", "", "", ""},
		{"a file nobody gave", head + fatal + "failed to load file://" + inCopy + `\.github\workflows\ghost.yml as workflow` + "\n", "", "", ""},
		{"a file outside the stage", head + fatal + "failed to load file://elsewhere/.github/workflows/weak.yml as workflow\n", "", "", ""},
		{"the planted workflow", head + fatal + "failed to load file://" + inCanary + "/" + plantCanary(storedID).path + " as workflow\n", "", "", ""},
		{"the planted workflow in the copy", head + fatal + "failed to load file://" + inCopy + "/" + plantCanary(storedID).path + " as workflow\n", "", "", ""},
		{"a broken configuration", head + fatal + "error: configuration error in " + inCopy + "\n |\n = help: check your configuration file for syntax errors\n", "", "", ""},
		{"no inputs", head + fatal + "error: no inputs collected\n", "", "", ""},
		{"nothing after the line", head + fatal, "", "", ""},
		{"no such line", head + "failed to load file://" + weak + " as workflow\n", "", "", ""},
		{"an audit that failed on a file nobody gave", head + fatal + "'x' audit failed on file://elsewhere/ci.yml\n", "", "", ""},
		// The canary folder holds no file of the tree: a path there is no reason to take one out of the copy.
		{"a file of the copy, said to be in the canary folder", head + fatal + "failed to load file://" + inCanary + "/.github/workflows/weak.yml as workflow\n", "", "", ""},
		{"an audit that failed on a file of the copy, said to be in the canary folder", head + fatal + "'x' audit failed on file://" + inCanary + `\.github\workflows\weak.yml` + "\n", "", "", ""},
		{"empty", "", "", "", ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			rel, audit, cause, ok := st.fatalFile([]byte(c.stderr))
			if ok != (c.rel != "") || rel != c.rel || audit != c.audit || cause != c.cause {
				t.Errorf("got %q audit %q cause %q ok=%v; want %q audit %q cause %q", rel, audit, cause, ok, c.rel, c.audit, c.cause)
			}
		})
	}
}
