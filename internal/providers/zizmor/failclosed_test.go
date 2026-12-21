package zizmor

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"testing"

	"github.com/seraphicness/secgate/internal/core"
	"github.com/seraphicness/secgate/internal/providers/ptest"
)

// TestStandInPassesThrough: with nothing to get wrong, the stand-in changes nothing. The tests below therefore
// fail for the fault they name and for no other reason.
func TestStandInPassesThrough(t *testing.T) {
	im := newImpostor(t)
	root := treeOf(t, map[string]string{weakPlace: weakWorkflow, goodPlace: goodWorkflow, "zizmor.yml": quietConfig})
	res := im.run(t, root, "")
	ptest.MustBeOK(t, res)
	same(t, res, weakFindings...)
	stats(t, res, 2, 0, 1)

	res = im.run(t, root, honor)
	ptest.MustBeOK(t, res)
	same(t, res,
		"high dangerous-triggers @ "+weakPlace+":3",
		"high template-injection @ "+weakPlace+":13",
		"low concurrency-limits @ "+weakPlace+":2",
		"low excessive-permissions @ "+weakPlace+":4",
	)
	stats(t, res, 2, 0, 2)
}

// TestRunsThatMustNotCount: every way in which a run of zizmor can be less than the run that was asked for.
// None of them may end as a result the gate could take for "examined, nothing found".
func TestRunsThatMustNotCount(t *testing.T) {
	im := newImpostor(t)
	root := treeOf(t, map[string]string{weakPlace: weakWorkflow, goodPlace: goodWorkflow, "zizmor.yml": quietConfig})
	// Small enough that the stand-in can go over them, large enough for everything a real run prints here.
	oldReport, oldLog := maxReport, maxLog
	maxReport, maxLog = 512<<10, 512<<10
	t.Cleanup(func() { maxReport, maxLog = oldReport, oldLog })

	code := func(n int) *int { return &n }
	const skipping = "DEBUG zizmor::registry: skipping impostor-commit: " + skipReason
	cases := []struct {
		name string
		f    fault
		cfg  string
		want string // a piece of the reason
	}{
		// zizmor does not do what an argument asks for.
		{"zizmor is not told to stay offline", fault{DropArgs: []string{"--offline"}}, "", "오프라인"},
		{"ignore comments are obeyed", fault{DropArgs: []string{"--no-ignores"}}, "", "주석을 따르지 말라는 지시가 통하지 않았어요"},
		{"configuration is loaded", fault{DropArgs: []string{"--no-config"}}, "", "설정 파일을 읽지 말라는 지시가 통하지 않았어요"},
		{"ignore files are obeyed", fault{DropArgs: []string{"--collect=all"}}, "", ".gitignore"},
		{"findings are held back", fault{DropArgs: []string{"--persona=auditor"}}, "", "auditor"},
		{"findings become an exit code", fault{DropArgs: []string{"--no-exit-codes"}}, "", "종료 코드"},

		// zizmor ends in a way that is not success.
		{"exit code 1", fault{Exit: code(1)}, "", "종료 코드 1). 이유는 남기지 않았어요"},
		{"exit code 2", fault{Exit: code(2)}, "", "종료 코드 2)"},
		{"exit code 3", fault{Exit: code(3)}, "", "종료 코드 3)"},
		{"exit code 14", fault{Exit: code(14)}, "", "종료 코드 14)"},
		{"exit code 137", fault{Exit: code(137)}, "", "종료 코드 137)"},
		{"it stops at a file that is not there", fault{FatalAt: ".github/workflows/ghost.yml", FatalAlways: true}, "", "종료 코드 1"},

		// The report is not the report of a whole run.
		{"no report", fault{Report: "none"}, "", "보고서를 남기지 않았어요"},
		{"null for a report", fault{Report: "null"}, "", "보고서를 남기지 않았어요"},
		{"an empty report", fault{Report: "empty"}, "", "약점을 보고하지 않았어요"},
		{"half a report", fault{Report: "half"}, "", "보고서를 읽지 못했어요"},
		{"nothing about the canary", fault{Report: "no-canary"}, "", "약점을 보고하지 않았어요"},
		{"nothing about the canary in the copy", fault{Report: "no-copy-canary"}, "", "사본"},
		{"a report longer than is kept", fault{PadReport: 1 << 20}, "", "너무 길어서"},

		// The log does not show that everything was examined.
		{"a log longer than is kept", fault{Flood: 1 << 20}, "", "너무 길어서"},
		{"no log", fault{DropLines: [][]string{{""}}}, "", "실행 기록"},
		{"another version", fault{Replace: [][2]string{{"zizmor v", "zizmor v9."}}}, "", "시작 표시"},
		{"a folder is not read as the top of a repository", fault{Replace: [][2]string{{"request_is_root: true", "request_is_root: false"}}}, "", "저장소의 맨 위"},
		{"a file is taken up and not finished", fault{DropLines: [][]string{{"completed {copy}", "weak.yml"}}}, "", "마쳤다는 기록이 없어요"},
		{"the canary is not finished", fault{DropLines: [][]string{{"completed {canary}"}}}, "", "마쳤다는 기록이 없어요"},
		{"a file is finished and was never taken up", fault{DropLines: [][]string{{"registering", "{copy}", "weak.yml"}}}, "", "파일 수"},
		{"the canary of the copy is not taken up", fault{DropLines: [][]string{{"registering", "{copy}", "secgate-canary"}}}, "", "파일 수"},
		{"the copy is not read", fault{DropLines: [][]string{{"{copy}"}}}, "", "실행 기록"},
		{"an audit more is left out", fault{Replace: [][2]string{{skipping, "DEBUG zizmor::registry: skipping template-injection: " + skipReason + "\n" + skipping}}}, "", "건너뛴 검사가 1개"},
		{"an audit less is left out", fault{DropLines: [][]string{{"skipping ref-confusion"}}}, "", "ref-confusion"},
		{"an audit is left out for another reason", fault{Replace: [][2]string{{skipping, "DEBUG zizmor::registry: skipping impostor-commit: disabled"}}}, "", "건너뛴다는 기록"},
		{"zizmor says it was not told to stay offline", fault{AddLines: []string{" WARN audit: zizmor: zizmor is running in offline mode by default; some audits will not be available"}}, "", "오프라인"},
		{"a lockfile nobody gave", fault{Replace: [][2]string{{"lockfile=false", "lockfile=true"}}}, "", "잠금 파일"},
		{"a file nobody gave is finished", fault{AddLines: []string{" INFO audit: zizmor: 🌈 completed {copy}/.github/workflows/ghost.yml"}}, "", "읽어 들인 적 없는"},
		{"a file is finished twice", fault{AddLines: []string{" INFO audit: zizmor: 🌈 completed {copy}/.github/workflows/weak.yml"}}, "", "기록이 맞지 않아요"},

		// The tree's suppressions are honoured, and zizmor does not treat them the way that was verified.
		{"honoured: configuration is not loaded", fault{HonorArgs: []string{"--no-config"}}, honor, "숨겨져야 할 결과가 나왔어요"},
		{"honoured: ignore comments are not obeyed", fault{HonorArgs: []string{"--no-ignores"}}, honor, "숨겨져야 할 결과가 나왔어요"},
		{"honoured: findings are held back", fault{HonorDropArgs: []string{"--persona=auditor"}}, honor, "auditor"},
		{"honoured: zizmor is not told to stay offline", fault{HonorDropArgs: []string{"--offline"}}, honor, "오프라인"},
		{"honoured: ignore files are obeyed", fault{HonorDropArgs: []string{"--collect=all"}}, honor, ".gitignore"},
		{"honoured: the second run fails", fault{HonorArgs: []string{"--no-such-option"}}, honor, "종료 코드 2"},
		{"honoured: the second run examines fewer files", fault{HonorHide: []string{goodPlace}}, honor, "다른 파일을 읽었어요"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			im.set(t, c.f)
			res := im.run(t, root, c.cfg)
			ptest.MustFail(t, res, c.want)
			if c.cfg == honor {
				// What there is to find was found before the tree's suppressions were tried; it is reported.
				same(t, res, weakFindings...)
			}
			// The folders of the stage have names that mean nothing to a reader.
			if stageName.MatchString(res.Reason) {
				t.Errorf("the reason names a folder of the stage: %s", res.Reason)
			}
		})
	}
}

// TestHonouredRunThatFails: the run that honours the tree's suppressions fails although the tree has no
// configuration that could be blamed. The run is an error; what the first run found is reported.
func TestHonouredRunThatFails(t *testing.T) {
	im := newImpostor(t)
	root := treeOf(t, map[string]string{weakPlace: weakWorkflow})
	im.set(t, fault{HonorArgs: []string{"--no-such-option"}})
	res := im.run(t, root, honor)
	ptest.MustFail(t, res, `"zizmor: ignore" 주석을 인정하는 실행이 실패했어요: zizmor 가 실패했어요 (종료 코드 2)`)
	same(t, res, weakFindings...)
	if strings.Contains(res.Reason, "설정 파일") {
		t.Errorf("a configuration is blamed that the tree does not have: %s", res.Reason)
	}
}

// TestRecordsNobodyUnderstands: a line in zizmor's log that fits nothing known does not fail the run, and is
// not passed over either.
func TestRecordsNobodyUnderstands(t *testing.T) {
	im := newImpostor(t)
	root := treeOf(t, map[string]string{weakPlace: weakWorkflow})
	im.set(t, fault{AddLines: []string{
		" WARN audit: zizmor: a new kind of warning about {copy}/.github/workflows/weak.yml",
		"ERROR zizmor::somewhere: something else",
	}})
	res := im.run(t, root, "")
	ptest.MustBeOK(t, res)
	same(t, res, append([]string{"high gap.scanner-warning @ :0"}, weakFindings...)...)
	var stray core.Finding
	for _, f := range res.Findings {
		if f.ID == gapScannerWarning {
			stray = f
		}
	}
	if !strings.Contains(stray.Title, "2개") || !strings.Contains(stray.Description, "«WARN audit: zizmor: a new kind of warning about .github/workflows/weak.yml»") ||
		!strings.Contains(stray.Description, "«ERROR zizmor::somewhere: something else»") {
		t.Errorf("%s / %s", stray.Title, stray.Description)
	}

	// The same from an audit, about a file: reported for that file.
	im.set(t, fault{AddLines: []string{
		` WARN audit:audit{ident="new-audit" input=Workflow(file://{copy}/.github/workflows/weak.yml)}: zizmor::audit::new_audit: could not look at half of it`,
	}})
	res = im.run(t, root, "")
	ptest.MustBeOK(t, res)
	same(t, res, append([]string{"high gap.ci-partial @ " + weakPlace + ":0"}, weakFindings...)...)
	if f := one(t, res, gapPartial, weakPlace); !strings.Contains(f.Description, "new-audit: «could not look at half of it»") {
		t.Errorf("%s", f.Description)
	}
}

// TestFileZizmorDoesNotTakeUp: zizmor is given a file and says nothing about it — no record that it was taken
// up, none that it was skipped. kindOf mirrors zizmor's rules, so the pinned version does not do this; a version
// with other rules would. The file is reported as not examined, the others are examined.
func TestFileZizmorDoesNotTakeUp(t *testing.T) {
	im := newImpostor(t)
	const action = "tools/shout/action.yml"
	root := treeOf(t, map[string]string{weakPlace: weakWorkflow, goodPlace: goodWorkflow, action: weakAction})
	im.set(t, fault{Hide: []string{action}})
	res := im.run(t, root, "")
	ptest.MustBeOK(t, res)
	same(t, res, append([]string{"high gap.ci-unexamined @ " + action + ":0"}, weakFindings...)...)
	stats(t, res, 2, 1, 1)
	if f := one(t, res, gapUnexamined, action); !strings.Contains(f.Description, "읽어 들였다는 말이 없어요") || f.Kind != core.KindGap {
		t.Errorf("%+v", f)
	}
}

// TestFilesThatStopZizmor: zizmor gives up on a whole run at one file. That file is reported and taken out, and
// the others are examined in a run of their own.
func TestFilesThatStopZizmor(t *testing.T) {
	im := newImpostor(t)
	root := treeOf(t, map[string]string{weakPlace: weakWorkflow, goodPlace: goodWorkflow, "tools/shout/action.yml": weakAction})
	action := "high template-injection @ tools/shout/action.yml:12"

	// While it is loaded (the form zizmor was seen to use).
	im.set(t, fault{FatalAt: weakPlace})
	res := im.run(t, root, "")
	ptest.MustBeOK(t, res)
	same(t, res, "high gap.ci-unparsed @ "+weakPlace+":0", action)
	stats(t, res, 2, 1, 2)
	if f := one(t, res, gapUnparsed, weakPlace); !strings.Contains(f.Description, "오류로 멈췄어요: «the stand-in does not like it»") {
		t.Errorf("%s", f.Description)
	}

	// By an audit (the form zizmor's source gives; no file was found that makes the pinned version do it).
	im.set(t, fault{FatalAt: weakPlace, FatalAudit: "template-injection"})
	res = im.run(t, root, "")
	ptest.MustBeOK(t, res)
	same(t, res, "high gap.ci-unexamined @ "+weakPlace+":0", action)
	stats(t, res, 2, 1, 2)
	if f := one(t, res, gapUnexamined, weakPlace); !strings.Contains(f.Description, "«template-injection» 검사가") || !strings.Contains(f.Description, "«something broke»") {
		t.Errorf("%s", f.Description)
	}

	// A zizmor that keeps failing at a file that is no longer there: the run is an error, not a loop.
	im.set(t, fault{FatalAt: weakPlace, FatalAlways: true})
	res = im.run(t, root, "")
	ptest.MustFail(t, res, "종료 코드 1")
	same(t, res, "high gap.ci-unparsed @ "+weakPlace+":0")
}

// TestWhatZizmorIsGiven: the folders zizmor reads hold the files it is to examine and the planted ones — and of
// everything in the tree that could change what it reports, nothing, unless the tree's suppressions are honoured.
func TestWhatZizmorIsGiven(t *testing.T) {
	im := newImpostor(t)
	const action = "tools/shout/action.yml"
	suppressions := map[string]string{
		".github/zizmor.yml":           quietConfig,
		".github/zizmor.yaml":          quietConfig,
		"zizmor.yml":                   quietConfig,
		"zizmor.yaml":                  quietConfig,
		lockFile:                       weakLockfile,
		".gitignore":                   "*\n",
		".ignore":                      "*\n",
		".github/.gitignore":           "workflows/\n",
		".github/workflows/.gitignore": "*\n",
	}
	others := map[string]string{
		"README.md":                    "# readme\n",
		"ci/build.sh":                  "#!/bin/sh\n",
		"docs/notes.yml":               "a: 1\n",
		".github/workflows/notes.txt":  "notes\n",
		".github/CODEOWNERS":           "# owners\n",
		"sub/.github/workflows/ci.yml": weakWorkflow,
		"tools/other/Action.yml":       weakAction, // reported, not handed over
	}
	inputs := map[string]string{weakPlace: weakWorkflow, action: weakAction, ".github/dependabot.yml": goodDependabot, ".pre-commit-config.yaml": goodPreCommit, ".pre-commit-hooks.yaml": goodHooks}
	root := treeOf(t, plus(plus(inputs, suppressions), others))

	planted := regexp.MustCompile(`^\.github/workflows/secgate-canary-[0-9a-f]{16}\.yml$`)
	// check compares what a folder holds with the files wanted in it, apart from folders and the planted workflow.
	check := func(what string, got []string, want ...string) {
		t.Helper()
		var files []string
		plants := 0
		for _, p := range got {
			switch {
			case planted.MatchString(p):
				plants++
			case strings.HasSuffix(p, "/"):
			default:
				files = append(files, p)
			}
		}
		sort.Strings(want)
		if plants != 1 || !slices.Equal(files, want) || !slices.Contains(got, ".git/") {
			t.Errorf("%s holds:\n  %s\nwant one planted workflow, .git/ and:\n  %s", what, strings.Join(got, "\n  "), strings.Join(want, "\n  "))
		}
		for _, p := range got {
			if strings.HasPrefix(p, ".git/") && p != ".git/" {
				t.Errorf("%s: the .git folder holds %s", what, p)
			}
		}
	}
	given := []string{weakPlace, action, ".github/dependabot.yml", ".pre-commit-config.yaml", ".pre-commit-hooks.yaml"}
	admitted := []string{".github/zizmor.yml", ".github/zizmor.yaml", "zizmor.yml", "zizmor.yaml", lockFile}

	for _, cfg := range []string{"", honor} {
		rec := filepath.Join(t.TempDir(), "calls.jsonl")
		im.set(t, fault{Record: rec})
		res := im.run(t, root, cfg)
		ptest.MustBeOK(t, res)
		one(t, res, gapUnexamined, "tools/other/Action.yml")
		list := calls(t, rec)
		if want := map[string]int{"": 1, honor: 2}[cfg]; len(list) != want {
			t.Fatalf("zizmor was started %d times, want %d", len(list), want)
		}
		for i, c := range list {
			what := fmt.Sprintf("run %d (suppressions honoured: %v)", i, cfg == honor)
			check(what+": the canary folder", c.Canary, ".gitignore", "zizmor.yml")
			if i == 0 {
				check(what+": the copy", c.Copy, given...)
			} else {
				check(what+": the copy", c.Copy, append(append([]string{}, given...), admitted...)...)
			}
			if len(c.Around) != 0 {
				t.Errorf("%s: next to the two folders lies %q", what, c.Around)
			}
		}
	}
}

// TestZizmorRunsSealed: what zizmor is started with. It reads files nobody vouches for, so it gets no program
// to start, no network to reach, no token — and nothing of the environment secgate itself runs in, where
// zizmor's own variables could change what it reports.
func TestZizmorRunsSealed(t *testing.T) {
	im := newImpostor(t)
	root := treeOf(t, map[string]string{weakPlace: weakWorkflow, "zizmor.yml": quietConfig})
	// Everything the pinned zizmor reads from its environment (its cli.rs, main.rs, utils.rs and
	// registry/input/root.rs), and a few names that carry credentials on a build machine.
	never := []string{
		"GH_TOKEN", "GITHUB_TOKEN", "ZIZMOR_GITHUB_TOKEN", "GH_HOST",
		"ZIZMOR_OFFLINE", "ZIZMOR_NO_ONLINE_AUDITS", "ZIZMOR_CONFIG",
		"ZIZMOR_RENDER_LINKS", "ZIZMOR_SHOW_AUDIT_URLS", "ZIZMOR_NACHES",
		"GIT_CEILING_DIRECTORIES", "CI", "NO_COLOR", "FORCE_COLOR", "CLICOLOR_FORCE",
		"AWS_SECRET_ACCESS_KEY", "GOOGLE_APPLICATION_CREDENTIALS", "ACTIONS_ID_TOKEN_REQUEST_TOKEN",
	}
	for _, name := range never {
		t.Setenv(name, "set-by-the-test")
	}
	home, err := os.UserHomeDir()
	if err != nil {
		t.Fatal(err)
	}

	for _, cfg := range []string{"", honor} {
		rec := filepath.Join(t.TempDir(), "calls.jsonl")
		im.set(t, fault{Record: rec})
		res := im.run(t, root, cfg)
		ptest.MustBeOK(t, res)
		list := calls(t, rec)
		if want := map[string]int{"": 1, honor: 2}[cfg]; len(list) != want {
			t.Fatalf("zizmor was started %d times, want %d", len(list), want)
		}
		for i, c := range list {
			neutral := i == 0
			st := &stage{canary: c.Args[len(c.Args)-2], copy: c.Args[len(c.Args)-1]}
			if !slices.Equal(c.Args, arguments(st, neutral)) || !stageName.MatchString(st.canary) || !stageName.MatchString(st.copy) || st.canary[1:] != st.copy[1:] {
				t.Errorf("run %d: arguments %q", i, c.Args)
			}
			if neutral != slices.Contains(c.Args, "--no-config") || neutral != slices.Contains(c.Args, "--no-ignores") || !slices.Contains(c.Args, "--offline") {
				t.Errorf("run %d: arguments %q", i, c.Args)
			}
			for _, name := range never {
				if slices.Contains(c.Env, name) {
					t.Errorf("run %d: zizmor sees %s", i, name)
				}
			}
			for _, name := range c.Env {
				upper := strings.ToUpper(name)
				if strings.HasPrefix(upper, "ZIZMOR_") || strings.Contains(upper, "TOKEN") || strings.Contains(upper, "SECRET") || strings.Contains(upper, "PASSWORD") {
					t.Errorf("run %d: zizmor sees %s", i, name)
				}
			}
			if c.Programs != 0 {
				t.Errorf("run %d: PATH leads to %d programs", i, c.Programs)
			}
			if c.DeadProxies != 6 {
				t.Errorf("run %d: %d of 6 proxy variables point nowhere", i, c.DeadProxies)
			}
			if c.RustLog != logSelection {
				t.Errorf("run %d: RUST_LOG is %q", i, c.RustLog)
			}
			if c.Dir != "stage" {
				t.Errorf("run %d: zizmor runs in %q", i, c.Dir)
			}
			if c.Home == "" || c.Home == hashOf(home) {
				t.Errorf("run %d: zizmor is shown the user's own home folder", i)
			}
		}
	}
}
