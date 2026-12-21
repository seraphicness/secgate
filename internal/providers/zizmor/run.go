package zizmor

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"regexp"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/seraphicness/secgate/internal/config"
	"github.com/seraphicness/secgate/internal/core"
	"github.com/seraphicness/secgate/internal/engine"
	"github.com/seraphicness/secgate/internal/toolchain"
)

// logSelection is what zizmor is asked to log: everything from the level it uses for what it did to a file, and
// from the part that collects the files and picks the audits also the level at which it names each file it
// takes up and each audit it leaves out.
const logSelection = "info,zizmor::registry=debug"

// maxReport and maxLog bound how much of zizmor's report and of its log is kept. The report says what was found
// and the log what was examined, so a run of which either was cut counts for nothing. (Variables so that a test
// can make them small.)
var (
	maxReport int64 = 256 << 20
	maxLog    int64 = 64 << 20
)

// arguments builds zizmor's command line.
//
// neutral: the examined tree has no say — no configuration is loaded and no ignore comment obeyed. Without it,
// the configuration and the comments of the tree take effect (policy.suppressions: honor).
//
//   - "--offline": no network and no token, whatever the environment holds.
//   - "--persona=auditor": every finding. The other personas hold findings back.
//   - "--collect=all": every kind of input, and no ignore file decides what is collected.
//   - "--no-exit-codes": findings are data, not failure. Any exit code but 0 then means that zizmor failed.
//
// zizmor's own thresholds (--min-severity, --min-confidence) are never used: the gate decides what matters.
func arguments(st *stage, neutral bool) []string {
	args := []string{
		"--format=json-v1",
		"--offline",
		"--no-progress",
		"--color=never",
		"--no-exit-codes",
		"--persona=auditor",
		"--collect=all",
	}
	if neutral {
		args = append(args, "--no-config", "--no-ignores")
	}
	// The canary folder comes first: it is read before any file of the tree.
	return append(args, st.canary, st.copy)
}

// session is one run of the provider.
type session struct {
	env  *engine.Env
	tool *toolchain.Tool
	st   *stage
	res  *core.Result
	runs int
	// boms are the files of the copy that start with a UTF-8 byte order mark.
	boms map[string]bool
}

// outcome is one run of zizmor over the stage, read and checked.
type outcome struct {
	log *runLog
	// found is what zizmor reported about the tree's files.
	found []*located
	// passedOver are the tree's files in the copy that zizmor did not take up.
	passedOver []string
}

// stopped is the error of a run that zizmor ended with an exit code other than 0.
type stopped struct {
	code   int
	stderr []byte
	tail   string
}

func (e *stopped) Error() string {
	if e.tail == "" {
		return fmt.Sprintf("zizmor 가 실패했어요 (종료 코드 %d). 이유는 남기지 않았어요", e.code)
	}
	return fmt.Sprintf("zizmor 가 실패했어요 (종료 코드 %d): %s", e.code, e.tail)
}

// execute runs zizmor once over the stage.
//
// zizmor reads files whose content is not trusted, so it gets no network and no other program to start; and it
// sees nothing of secgate's own environment, where a token for GitHub may well be.
func execute(ctx context.Context, tools *toolchain.Toolchain, tool *toolchain.Tool, st *stage, neutral bool) (*toolchain.Output, error) {
	sealed, err := tools.Sealed()
	if err != nil {
		return nil, err
	}
	vars := make(map[string]string, len(sealed)+1)
	for k, v := range sealed {
		vars[k] = v
	}
	vars["RUST_LOG"] = logSelection
	return tools.Run(ctx, tool, toolchain.Cmd{
		Args:      arguments(st, neutral),
		Dir:       st.dir,
		Env:       vars,
		MaxStdout: maxReport,
		MaxStderr: maxLog,
	})
}

// scan runs zizmor once over the stage and checks that the run did what it was asked to do.
func (s *session) scan(ctx context.Context, neutral bool) (*outcome, error) {
	s.runs++
	out, err := execute(ctx, s.env.Tools, s.tool, s.st, neutral)
	if err != nil {
		return nil, err
	}
	if out.StdoutTruncated || out.StderrTruncated {
		return nil, errors.New("zizmor 의 출력이 너무 길어서 끝까지 받지 못했어요. 무엇을 검사했는지 확인할 수 없어 결과를 통과로 볼 수 없어요")
	}
	if out.ExitCode != 0 {
		return nil, &stopped{code: out.ExitCode, stderr: out.Stderr, tail: s.tail(out.Stderr)}
	}
	return s.st.evaluate(out.Stdout, out.Stderr, s.tool.Version, neutral)
}

// evaluate reads what a run of zizmor left behind — its report and its log — and checks that the run did what
// it was asked to do: that it was the pinned version, read both folders as tops of repositories, took up the
// planted workflows, left out only the audits known to need the network, finished every file it had loaded,
// and reported the planted weaknesses.
func (st *stage) evaluate(stdout, stderr []byte, version string, neutral bool) (*outcome, error) {
	raws, err := parseReport(stdout)
	if err != nil {
		return nil, err
	}
	log, err := st.readLog(stderr, version)
	if err != nil {
		return nil, err
	}
	res := &outcome{log: log}
	var inCanary, inCopy []*located
	copied := log.folders[st.copy]
	for i := range raws {
		f, err := st.locate(&raws[i])
		if err != nil {
			return nil, err
		}
		switch {
		case f.rel == st.plant.path && f.folder == st.canary:
			inCanary = append(inCanary, f)
		case f.rel == st.plant.path:
			inCopy = append(inCopy, f)
		case f.folder == st.copy && copied.examined(f.rel):
			res.found = append(res.found, f)
		default:
			return nil, logError("검사를 마쳤다는 기록이 없는 파일의 결과가 보고서에 있어요")
		}
	}
	if err := st.checkStage(log, neutral); err != nil {
		return nil, err
	}
	if err := checkCanary(st.plant.weigh(inCanary), st.plant.weigh(inCopy), neutral); err != nil {
		return nil, err
	}
	for _, rel := range st.rels() {
		if _, taken := copied.kinds[rel]; !taken {
			res.passedOver = append(res.passedOver, rel)
		}
	}
	return res, nil
}

// checkStage compares what the log says zizmor took up with what the stage holds.
func (st *stage) checkStage(log *runLog, neutral bool) error {
	plant := st.plant.path
	canary, copied := log.folders[st.canary], log.folders[st.copy]
	// The canary folder holds one workflow, behind an ignore file that hides everything. If zizmor did not
	// take it up, the ignore file had its way — and so would one in the examined tree.
	if len(canary.order) != 1 || canary.order[0] != plant {
		return errors.New("zizmor 가 확인용으로 심어 둔 워크플로를 읽지 않았어요. 무시 파일(.gitignore)을 따르지 말라는 지시가 통하지 않았을 수 있어 결과를 통과로 볼 수 없어요")
	}
	for _, f := range []*folderLog{canary, copied} {
		if f.kinds[plant] != kindWorkflow || !f.examined(plant) || len(f.complaints[plant]) > 0 {
			return errors.New("zizmor 가 확인용으로 심어 둔 워크플로를 끝까지 검사하지 않았어요. 검사가 제대로 됐는지 알 수 없어 결과를 통과로 볼 수 없어요")
		}
	}
	for _, rel := range copied.order {
		if rel == plant {
			continue
		}
		kind, known := st.inputs[rel]
		if !known {
			return logError("검사하라고 준 적 없는 파일을 읽어 들였어요")
		}
		if kind != copied.kinds[rel] {
			return logError("zizmor 가 파일을 예상과 다른 종류로 읽었어요: %s", rel)
		}
	}
	// A lockfile makes zizmor treat workflows as pinned. Neither folder has one unless secgate put the tree's
	// own there, which it does only when the tree's suppressions are honoured.
	if canary.lockfile || (copied.lockfile && neutral) {
		return logError("있을 수 없는 잠금 파일을 읽었어요")
	}
	return nil
}

// checkCanary decides from the findings about the planted workflows whether the run did what it was asked to.
func checkCanary(canary, copied proof, neutral bool) error {
	const void = " 결과를 통과로 볼 수 없어요."
	const unexamined = "zizmor 가 검사 대상 사본에 심어 둔 확인용 워크플로의 약점을 보고하지 않았어요. 사본의 검사가 실제로 이뤄지지 않은 것으로 봐요."
	if !canary.plain {
		return errors.New("zizmor 가 확인용으로 심어 둔 워크플로의 약점을 보고하지 않았어요. 검사가 실제로 이뤄지지 않은 것으로 봐요." + void)
	}
	if neutral && !copied.plain {
		return errors.New(unexamined + void)
	}
	if !canary.audited || (neutral && !copied.audited) {
		return errors.New("zizmor 가 가장 넓은 등급(auditor)에서만 나오는 확인용 결과를 보고하지 않았어요. 모든 결과를 보고하라는 지시가 통하지 않았어요." + void)
	}
	if !neutral {
		// The tree's suppressions are honoured, and so are the canary's own: its comment and its configuration
		// must have hidden the two findings they are there to hide. Otherwise zizmor does not treat suppressions
		// the way that was verified, and what the result says about them could not be relied upon.
		if canary.commented || canary.unpinned {
			return errors.New("zizmor 가 설정 파일과 ignore 주석을 확인해 둔 대로 다루지 않았어요 (확인용 워크플로에서 숨겨져야 할 결과가 나왔어요)." + void)
		}
		return nil
	}
	switch {
	case !canary.commented || !canary.marked || !copied.commented || !copied.marked:
		return errors.New("zizmor 가 \"zizmor: ignore\" 주석이 달린 확인용 약점을 보고하지 않았어요. 주석을 따르지 말라는 지시가 통하지 않았어요." + void)
	case !canary.unpinned:
		return errors.New("zizmor 가 확인용 설정 파일이 끈 검사의 결과를 보고하지 않았어요. 설정 파일을 읽지 말라는 지시가 통하지 않았어요." + void)
	case !copied.unpinned:
		return errors.New(unexamined + void)
	}
	return nil
}

var (
	// quietLine is a record that only says what zizmor did; it explains no failure.
	quietLine = regexp.MustCompile(`(?m)^(DEBUG| INFO) .*\n?`)
	// rootSpan is the description of a folder in a record's span. It carries the absolute path of the stage.
	rootSpan = regexp.MustCompile(`root=Root \{[^}]*\}`)
)

// tail is the end of zizmor's error output, for an error message: what explains the failure, without the paths
// of the stage, credentials masked.
func (s *session) tail(stderr []byte) string {
	text := quietLine.ReplaceAllString(string(stderr), "")
	text = rootSpan.ReplaceAllString(text, "root=…")
	for _, folder := range []string{s.st.copy, s.st.canary} {
		text = strings.ReplaceAll(text, folder+`\`, "")
		text = strings.ReplaceAll(text, folder+"/", "")
		text = strings.ReplaceAll(text, folder, "…")
	}
	return s.env.Tools.Tail([]byte(text), 12)
}

// run examines the tree's files and fills the result. An error means that the run does not count; what was
// found until then stays in the result.
func (s *session) run(ctx context.Context, inv *inventory) error {
	for _, u := range inv.unhandled {
		s.res.Add(nameGap(u))
	}
	unexamined := len(inv.unhandled)
	for _, in := range inv.inputs {
		data, err := s.env.ReadFile(in.rel)
		switch {
		case err != nil:
			s.res.Add(unreadableGap(in, errors.Is(err, engine.ErrTooLarge)))
		case !utf8.Valid(data):
			// zizmor stops the whole run at such a file.
			s.res.Add(unparsedGap(in, unparsedEncoding, "", false))
		default:
			err := s.st.add(in, data)
			if err == nil {
				if bytes.HasPrefix(data, []byte("\xef\xbb\xbf")) {
					s.boms[in.rel] = true
				}
				continue
			}
			if !errors.Is(err, os.ErrExist) {
				return err
			}
			s.res.Add(collisionGap(in))
		}
		unexamined++
	}
	if err := s.st.seal(); err != nil {
		return err
	}

	// The first run gives the tree no say, whatever the policy: it shows what there is to find.
	var neutral *outcome
	for neutral == nil {
		out, err := s.scan(ctx, true)
		var stop *stopped
		if errors.As(err, &stop) {
			// zizmor gives up on the whole run at a file it cannot turn into its model. That file is reported
			// as not examined and taken out, and the rest is examined again.
			if rel, audit, detail, ok := s.st.fatalFile(stop.stderr); ok {
				in := input{rel: rel, kind: s.st.inputs[rel]}
				if audit != "" {
					s.res.Add(auditFailedGap(in, s.st.plain(audit), s.st.plain(detail)))
				} else {
					s.res.Add(unparsedGap(in, unparsedModel, s.st.plain(detail), false))
				}
				unexamined++
				if err := s.st.remove(rel); err != nil {
					return err
				}
				continue
			}
		}
		if err != nil {
			return err
		}
		neutral = out
	}

	reported := neutral
	var honorErr error
	if s.env.HonorSuppressions() {
		honored, admitted, err := s.honor(ctx, neutral)
		if err != nil {
			// What the tree would hide is not known; what there is to find is, and it is reported. The run does
			// not count.
			honorErr = err
		} else {
			reported = honored
			s.noteHonored(neutral, honored, admitted)
		}
	} else {
		s.noteDenied(neutral)
	}

	copied := reported.log.folders[s.st.copy]
	for _, rel := range s.st.rels() {
		in := input{rel: rel, kind: s.st.inputs[rel]}
		if failure, failed := copied.failed[rel]; failed {
			why := unparsedSyntax
			if failure.schema {
				why = unparsedSchema
			}
			s.res.Add(unparsedGap(in, why, s.st.reason(failure, copied.complaints[rel]), s.boms[rel]))
			unexamined++
			continue
		}
		if complaints := copied.complaints[rel]; len(complaints) > 0 {
			said := make([]string, 0, len(complaints))
			for _, c := range complaints {
				said = append(said, s.st.say(c))
			}
			s.res.Add(partialGap(in, said))
		}
	}
	for _, rel := range reported.passedOver {
		s.res.Add(passedOverGap(input{rel: rel, kind: s.st.inputs[rel]}))
		unexamined++
	}
	if strays := reported.log.strays; len(strays) > 0 {
		cleaned := make([]string, 0, len(strays))
		for _, stray := range strays {
			cleaned = append(cleaned, s.st.plain(stray))
		}
		s.res.Add(strayGap(cleaned))
	}
	s.res.Add(findings(reported.found)...)

	examined := 0
	for _, rel := range s.st.rels() {
		if copied.examined(rel) {
			examined++
		}
	}
	s.res.Stats = map[string]any{"files": examined, "unexamined": unexamined, "runs": s.runs}
	s.noteLimits(reported.log)
	return honorErr
}

// honor runs zizmor once more, this time with the tree's own configuration, lockfile and ignore comments in
// force. admitted names the files of the tree that were put into the copy for it.
func (s *session) honor(ctx context.Context, neutral *outcome) (honored *outcome, admitted []string, err error) {
	// zizmor takes the first configuration file that exists, in its own order. All of them are handed over, so
	// that the choice stays zizmor's.
	for _, rel := range append(append([]string{}, configFiles...), lockFile) {
		if !s.env.Exists(rel) {
			continue
		}
		data, err := s.env.ReadFile(rel)
		if err != nil {
			return nil, nil, fmt.Errorf("저장소의 %s 를 읽지 못해서 인정할 수 없어요: %w", rel, err)
		}
		if err := s.st.admit(rel, data); err != nil {
			return nil, nil, err
		}
		admitted = append(admitted, rel)
	}
	locked := len(admitted) > 0 && admitted[len(admitted)-1] == lockFile
	honored, err = s.scan(ctx, false)
	var stop *stopped
	if errors.As(err, &stop) {
		if len(admitted) == 0 {
			return nil, nil, fmt.Errorf("저장소의 \"zizmor: ignore\" 주석을 인정하는 실행이 실패했어요: %w", err)
		}
		// The same files were loaded a moment ago without the tree's configuration: what stops zizmor now is
		// in the files that were added.
		return nil, nil, fmt.Errorf("저장소의 zizmor 설정(%s)을 적용한 실행이 실패했어요. 설정 파일이나 잠금 파일에 오류가 있는지 확인해 주세요: %w", strings.Join(admitted, ", "), err)
	}
	if err != nil {
		return nil, nil, err
	}
	if err := sameReading(neutral.log.folders[s.st.copy], honored.log.folders[s.st.copy], locked); err != nil {
		return nil, nil, err
	}
	return honored, admitted, nil
}

// sameReading checks that the run that honoured the tree's suppressions (after) took up and loaded the files
// the neutral run did (before): a configuration decides what is reported, not what is examined. locked says
// whether the tree's lockfile was handed over; zizmor has to have read it then, and only then.
func sameReading(before, after *folderLog, locked bool) error {
	if after.lockfile != locked {
		return logError("저장소의 잠금 파일을 읽었는지가 예상과 달라요")
	}
	if len(before.order) != len(after.order) || len(before.failed) != len(after.failed) {
		return logError("저장소의 설정을 적용한 실행이 다른 파일을 읽었어요")
	}
	for _, rel := range before.order {
		_, failedBefore := before.failed[rel]
		_, failedAfter := after.failed[rel]
		if _, taken := after.kinds[rel]; !taken || failedBefore != failedAfter {
			return logError("저장소의 설정을 적용한 실행이 다른 파일을 읽었어요")
		}
	}
	return nil
}

// tally says what honouring the tree's own suppressions changed.
type tally struct {
	byComment int // findings an ignore comment hid
	byConfig  int // findings the configuration or the lockfile hid
	reweighed int // findings whose severity the configuration changed
	added     int // findings only the configuration brings up (it can also make an audit stricter)
}

// compare sets the findings of the neutral run against those of the run that honoured the tree's suppressions.
// Both read the same bytes, so the same finding is at the same place in both.
func compare(neutral, honored []*located) tally {
	key := func(f *located) string {
		span := f.primary.Concrete.Location.OffsetSpan
		return fmt.Sprintf("%s\x00%s\x00%s\x00%d\x00%d\x00%s", f.rel, f.raw.Ident, f.resource, span.Start, span.End, f.primary.Symbolic.FeatureKind)
	}
	left := make(map[string][]*located)
	for _, f := range honored {
		left[key(f)] = append(left[key(f)], f)
	}
	var t tally
	for _, f := range neutral {
		k := key(f)
		switch same := left[k]; {
		case f.raw.Ignored:
			t.byComment++
		case len(same) == 0:
			t.byConfig++
		default:
			if same[0].raw.Determinations.Severity != f.raw.Determinations.Severity {
				t.reweighed++
			}
			left[k] = same[1:]
		}
	}
	for _, rest := range left {
		t.added += len(rest)
	}
	return t
}

// noteDenied says which of the tree's suppressions were there and had no effect.
func (s *session) noteDenied(neutral *outcome) {
	commented := 0
	for _, f := range neutral.found {
		if f.raw.Ignored {
			commented++
		}
	}
	if commented > 0 {
		s.res.Note("결과를 숨기는 \"zizmor: ignore\" 주석이 달린 결과가 %d건 있어요. 주석을 인정하지 않고 그대로 보고했어요.", commented)
	}
	var present []string
	for _, rel := range configFiles {
		if s.env.Exists(rel) {
			present = append(present, rel)
		}
	}
	if len(present) > 0 {
		s.res.Note("저장소의 zizmor 설정 파일(%s)은 적용하지 않았어요. zizmor 의 기본 규칙으로 검사했어요.", strings.Join(present, ", "))
	}
	if s.env.Exists(lockFile) {
		s.res.Note("워크플로 잠금 파일(%s)은 적용하지 않았어요. 잠금 파일로 고정한 액션도 고정되지 않은 것으로 보고될 수 있어요.", lockFile)
	}
}

// noteHonored says what honouring the tree's suppressions hid.
func (s *session) noteHonored(neutral, honored *outcome, admitted []string) {
	t := compare(neutral.found, honored.found)
	what := "\"zizmor: ignore\" 주석"
	if len(admitted) > 0 {
		what = "저장소의 " + strings.Join(admitted, ", ") + " 와 " + what
	}
	parts := []string{fmt.Sprintf("주석 때문에 %d건", t.byComment)}
	if len(admitted) > 0 {
		parts = append(parts, fmt.Sprintf("설정·잠금 파일 때문에 %d건", t.byConfig))
	}
	note := fmt.Sprintf("%s을 인정했어요 (policy.suppressions: honor). %s이 결과에서 빠졌어요.", what, strings.Join(parts, ", "))
	if t.reweighed > 0 {
		note += fmt.Sprintf(" 설정이 심각도를 바꾼 결과가 %d건 있어요.", t.reweighed)
	}
	if t.added > 0 {
		note += fmt.Sprintf(" 설정 때문에 더 나온 결과가 %d건 있어요.", t.added)
	}
	s.res.Note("%s", note)
}

// noteLimits says what this run could not look into, where zizmor itself says so.
func (s *session) noteLimits(log *runLog) {
	skipped := append([]string{}, offlineSkipped...)
	sort.Strings(skipped)
	s.res.Note("네트워크 없이 실행해서, GitHub 에 물어봐야 하는 zizmor 검사 %d개(%s)는 하지 않았어요.", len(skipped), strings.Join(skipped, ", "))
	if log.anchors {
		s.res.Note("YAML 앵커(&이름, *이름)를 쓰는 파일이 있어요. zizmor 는 앵커 지원이 아직 베타라고 밝히고 있어요.")
	}
	if log.parallel {
		s.res.Note("병렬 단계(parallel:)를 쓰는 워크플로가 있어요. zizmor 는 병렬 단계 지원이 아직 실험 단계라고 밝히고 있어요.")
	}
	if log.unknownPermissions > 0 {
		s.res.Note("zizmor 가 모르는 권한 이름이 %d번 나왔어요. 그 권한에 대한 결과는 zizmor 가 심각도를 중간으로 매겼어요.", log.unknownPermissions)
	}
	if !s.env.Tracking() {
		s.res.Note("Git 저장소가 아니라서 어떤 파일이 프로젝트의 것인지 Git 에 물어볼 수 없었어요. 도구가 채우는 폴더(%s)는 이름만 보고 검사에서 뺐어요.", strings.Join(config.ToolFolders, ", "))
	}
}
