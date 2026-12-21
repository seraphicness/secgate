package zizmor

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// zizmor's report says what it found; only its log says what it looked at. The log is therefore read in full
// and has to fit the one shape that was verified for the pinned version (see the package documentation):
//
//	 INFO zizmor: 🌈 zizmor v1.33.1
//	DEBUG collect_inputs: zizmor::registry::input: collecting all eligible inputs under '<folder>'
//	DEBUG collect_inputs:collect_from_dir{…}:collect_from_repo_root{… root=Root { request_is_root: true, … }}: zizmor::registry::input: performing root-aware collection because '<folder>' is a Git root
//	DEBUG <the same span>: zizmor::registry::input: registering workflow input with key file://<folder>/<path>
//	 WARN <the same span>: zizmor::registry::input: failed to parse input: <message>
//	 WARN <the same span>: zizmor::registry::input: failed to validate file://<folder>/<path> as workflow: <message>
//	DEBUG collect_inputs: zizmor::registry::input: collected a group with 2 inputs (actions lockfile=false)
//	DEBUG zizmor::registry: skipping impostor-commit: can't run without a GitHub API token
//	 WARN audit:audit{ident="<audit>" input=Workflow(file://<folder>/<path>)}: zizmor::audit::<module>: <message>
//	 INFO audit: zizmor: 🌈 completed <folder>/<path>
//
// A record starts at the beginning of a line with its level; a message may run over several lines.
//
// Text of an examined file can end up in the log: an expression zizmor cannot parse is printed as it stands,
// line breaks included, so a file can add lines that look like records. It cannot take a line away, and it
// cannot name a file of the stage, because it does not know the stage's folder names. Reading is therefore
// strict where zizmor says what it did (a record that does not fit is an error) and suspicious where a file
// may be speaking (a record that fits nothing is reported as a warning nobody understood).

// record is one entry of the log.
type record struct {
	level string // INFO, WARN, DEBUG, ERROR or TRACE
	text  string // what follows the level, further lines included
}

// The levels as zizmor's log writes them: five characters wide, then a space.
var levelMarks = map[string]string{
	" INFO ": "INFO", " WARN ": "WARN", "DEBUG ": "DEBUG", "ERROR ": "ERROR", "TRACE ": "TRACE",
}

// splitLog cuts the log into records. stray holds the lines before the first record, which belong to none.
func splitLog(stderr []byte) (records []record, stray []string) {
	lines := strings.Split(string(stderr), "\n")
	if n := len(lines); n > 0 && lines[n-1] == "" {
		lines = lines[:n-1]
	}
	for _, line := range lines {
		line = strings.TrimSuffix(line, "\r")
		if len(line) >= 6 {
			if level, ok := levelMarks[line[:6]]; ok {
				records = append(records, record{level: level, text: line[6:]})
				continue
			}
		}
		if len(records) == 0 {
			stray = append(stray, line)
			continue
		}
		records[len(records)-1].text += "\n" + line
	}
	return records, stray
}

// Messages of zizmor that are read word for word.
const (
	logBanner      = "zizmor: 🌈 zizmor v"
	logCollecting  = "collect_inputs: zizmor::registry::input: collecting all eligible inputs under '"
	logCollected   = "collect_inputs: zizmor::registry::input: collected a group with "
	logLockNotice  = "collect_inputs: zizmor::registry::input: one or more inputs uses a GitHub Actions workflow lockfile; see https://docs.zizmor.sh/usage/#workflow-lockfiles for details"
	logInputTarget = "zizmor::registry::input: "
	logSkipping    = "zizmor::registry: skipping "
	logAudit       = "audit: zizmor: "
	logCompleted   = "🌈 completed "
	logAnchors     = "one or more inputs contains YAML anchors; see https://docs.zizmor.sh/usage/#yaml-anchors for details"
	// logOfflineByDefault is what zizmor says when it was not told to stay offline and merely has no token.
	logOfflineByDefault = "zizmor is running in offline mode by default;"
	logAuditSpan        = `audit:audit{ident="`
	// logParallel is said once for a whole run, inside the audit of the first file it applies to.
	logParallel = "one or more inputs contains parallel steps;"
	// logUnknownPermission comes with a finding of its own (zizmor rates a permission it does not know as
	// medium), so nothing is left out where it appears.
	logUnknownPermission = "unknown permission: "
)

// spanEnd closes the description of the folder in the span of a record written while a folder is collected.
const spanEnd = `" }}: `

// auditSpanEnd closes the name of the file in the span of a record written while a file is audited. No file of
// the stage has it in its name (see unusable).
const auditSpanEnd = ")}: "

// runLog is what the log of one run says.
type runLog struct {
	folders map[string]*folderLog
	// anchors and parallel: zizmor said that some file uses YAML anchors (support for which it calls beta) or
	// parallel steps (experimental). It says so once, without naming every file.
	anchors, parallel bool
	// lockNotice: zizmor said that a lockfile covers some workflow.
	lockNotice bool
	// unknownPermissions counts the permissions zizmor did not know.
	unknownPermissions int
	// strays are records that fit nothing zizmor is known to write at that point.
	strays []string
}

// folderLog is what the log says about one folder of the stage.
type folderLog struct {
	order      []string // the files zizmor took up, in its order
	kinds      map[string]inputKind
	printed    map[string]string // how zizmor spells the file
	failed     map[string]loadFailure
	completed  map[string]bool
	complaints map[string][]complaint
	lockfile   bool // zizmor loaded a lockfile for this folder
}

// loadFailure is why zizmor did not load a file it took up. It examines nothing of such a file.
type loadFailure struct {
	schema bool   // the file is YAML but not what its place says it is; otherwise it is not valid YAML
	detail string // zizmor's message
}

// complaint is a warning or an error zizmor wrote about a file it went on to examine.
type complaint struct {
	audit string // the audit that wrote it; "" when it was written while the file was loaded
	text  string // the message
}

func newFolderLog() *folderLog {
	return &folderLog{
		kinds:      make(map[string]inputKind),
		printed:    make(map[string]string),
		failed:     make(map[string]loadFailure),
		completed:  make(map[string]bool),
		complaints: make(map[string][]complaint),
	}
}

// examined reports whether zizmor loaded the file and ran its audits on it.
func (f *folderLog) examined(rel string) bool {
	_, failed := f.failed[rel]
	return f.completed[rel] && !failed
}

// errLog wraps every way in which the log does not fit.
var errLog = errors.New("zizmor 의 실행 기록이 확인해 둔 모습과 달라요. 검사가 빠짐없이 됐는지 알 수 없어서 결과를 통과로 볼 수 없어요")

func logError(format string, args ...any) error {
	return fmt.Errorf("%w (%s)", errLog, fmt.Sprintf(format, args...))
}

// readLog reads the log of a run that ended without an error, and checks it against what the stage holds.
func (st *stage) readLog(stderr []byte, version string) (*runLog, error) {
	records, stray := splitLog(stderr)
	if len(stray) > 0 {
		return nil, logError("기록이 아닌 줄로 시작해요")
	}
	if len(records) == 0 || records[0].level != "INFO" || records[0].text != logBanner+version {
		return nil, logError("버전 %s 의 시작 표시가 없어요", version)
	}
	log := &runLog{folders: make(map[string]*folderLog)}
	next := 1
	for _, folder := range []string{st.canary, st.copy} {
		var err error
		if next, err = st.readFolder(log, records, next, folder); err != nil {
			return nil, err
		}
	}
	next, err := readSkips(records, next)
	if err != nil {
		return nil, err
	}
	for _, rec := range records[next:] {
		if err := st.readAuditRecord(log, rec); err != nil {
			return nil, err
		}
	}
	for _, folder := range []string{st.canary, st.copy} {
		f := log.folders[folder]
		for _, rel := range f.order {
			if _, failed := f.failed[rel]; !failed && !f.completed[rel] {
				return nil, logError("읽어 들인 파일의 검사를 마쳤다는 기록이 없어요")
			}
		}
	}
	return log, nil
}

// readFolder reads the records zizmor writes while it collects one folder, starting at records[next].
func (st *stage) readFolder(log *runLog, records []record, next int, folder string) (int, error) {
	f := newFolderLog()
	log.folders[folder] = f
	if next >= len(records) || records[next].level != "DEBUG" || records[next].text != logCollecting+folder+"'" {
		return 0, logError("폴더를 읽기 시작했다는 기록이 없어요")
	}
	next++
	// "request_is_root: true" says that zizmor took the folder for the top of a repository. Only then does it
	// collect by the rules this package mirrors, and look for a configuration in that folder alone.
	span := `collect_inputs:collect_from_dir{path="` + folder + `"}:collect_from_repo_root{path="` + folder +
		`" root=Root { request_is_root: true, path: "`
	rootAware := false
	for ; next < len(records) && strings.HasPrefix(records[next].text, span); next++ {
		rec := records[next]
		rest := rec.text[len(span):]
		end := strings.Index(rest, spanEnd)
		if end < 0 {
			return 0, logError("폴더를 읽는 중의 기록을 알아볼 수 없어요")
		}
		body := rest[end+len(spanEnd):]
		message, own := strings.CutPrefix(body, logInputTarget)
		last := ""
		if n := len(f.order); n > 0 {
			last = f.order[n-1]
		}
		switch {
		case own && rec.level == "DEBUG" && message == "performing root-aware collection because '"+folder+"' is a Git root":
			if rootAware || last != "" {
				return 0, logError("폴더를 읽는 순서가 달라요")
			}
			rootAware = true
		case !rootAware:
			return 0, logError("폴더를 저장소의 맨 위로 보고 읽었다는 기록이 없어요")
		case own && rec.level == "DEBUG" && strings.HasPrefix(message, "registering "):
			kind, printed, ok := parseRegistering(message)
			if !ok {
				return 0, logError("파일을 읽어 들였다는 기록을 알아볼 수 없어요")
			}
			where, rel, ok := st.place(printed)
			if !ok || where != folder {
				return 0, logError("검사하라고 준 적 없는 파일을 읽어 들였어요")
			}
			if _, twice := f.kinds[rel]; twice {
				return 0, logError("같은 파일을 두 번 읽어 들였어요")
			}
			f.order = append(f.order, rel)
			f.kinds[rel], f.printed[rel] = kind, printed
		case last == "":
			return 0, logError("어느 파일에 대한 것인지 알 수 없는 경고가 있어요")
		case own && rec.level == "WARN" && strings.HasPrefix(message, "failed to parse input: "):
			// The message does not name the file: it is the one zizmor has just taken up.
			if _, twice := f.failed[last]; twice {
				return 0, logError("한 파일을 읽지 못했다는 기록이 두 번 있어요")
			}
			f.failed[last] = loadFailure{detail: strings.TrimPrefix(message, "failed to parse input: ")}
		case own && rec.level == "WARN" && strings.HasPrefix(message, "failed to validate "):
			detail, ok := strings.CutPrefix(message, "failed to validate file://"+f.printed[last]+" as "+string(f.kinds[last])+": ")
			if _, twice := f.failed[last]; !ok || twice {
				return 0, logError("형식이 맞지 않는다는 기록이 방금 읽어 들인 파일의 것이 아니에요")
			}
			f.failed[last] = loadFailure{schema: true, detail: detail}
		default:
			// Anything else said while a file is loaded: a part of zizmor objecting to something in it.
			f.complaints[last] = append(f.complaints[last], complaint{text: body})
		}
	}
	if !rootAware {
		return 0, logError("폴더를 저장소의 맨 위로 보고 읽었다는 기록이 없어요")
	}
	if next >= len(records) || records[next].level != "DEBUG" {
		return 0, logError("폴더를 다 읽었다는 기록이 없어요")
	}
	count, lockfile, ok := parseCollected(records[next].text)
	if !ok {
		return 0, logError("폴더를 다 읽었다는 기록이 없어요")
	}
	if count != len(f.order)-len(f.failed) {
		return 0, logError("읽어 들였다는 파일 수가 기록과 맞지 않아요")
	}
	f.lockfile = lockfile
	next++
	if next < len(records) && records[next].level == "WARN" && records[next].text == logLockNotice {
		if !lockfile {
			return 0, logError("잠금 파일이 없는 폴더에 잠금 파일 안내가 있어요")
		}
		log.lockNotice = true
		next++
	}
	return next, nil
}

// parseRegistering reads "registering <kind> input with key file://<path>".
func parseRegistering(message string) (kind inputKind, printed string, ok bool) {
	for _, k := range inputKinds {
		if printed, ok = strings.CutPrefix(message, "registering "+string(k)+" input with key file://"); ok {
			return k, printed, true
		}
	}
	return "", "", false
}

// parseCollected reads "collect_inputs: … collected a group with <n> inputs (actions lockfile=<bool>)".
func parseCollected(text string) (count int, lockfile, ok bool) {
	rest, ok := strings.CutPrefix(text, logCollected)
	if !ok {
		return 0, false, false
	}
	number, rest, ok := strings.Cut(rest, " inputs (actions lockfile=")
	if !ok {
		return 0, false, false
	}
	count, err := strconv.Atoi(number)
	if err != nil || count < 0 {
		return 0, false, false
	}
	switch rest {
	case "true)":
		return count, true, true
	case "false)":
		return count, false, true
	}
	return 0, false, false
}

// readSkips reads which audits zizmor left out. It names each one before it audits anything. The run only
// counts when these are exactly the audits known to need the network: one more would be an audit that silently
// did not run.
func readSkips(records []record, next int) (int, error) {
	skipped := make(map[string]bool)
	for ; next < len(records) && records[next].level == "DEBUG" && strings.HasPrefix(records[next].text, logSkipping); next++ {
		audit, reason, ok := strings.Cut(strings.TrimPrefix(records[next].text, logSkipping), ": ")
		if !ok || reason != skipReason || skipped[audit] {
			return 0, logError("검사를 건너뛴다는 기록을 알아볼 수 없어요")
		}
		skipped[audit] = true
	}
	for _, audit := range offlineSkipped {
		if !skipped[audit] {
			return 0, logError("오프라인에서 건너뛴다고 확인해 둔 검사 %s 를 건너뛰었다는 기록이 없어요", audit)
		}
		delete(skipped, audit)
	}
	if len(skipped) > 0 {
		return 0, logError("확인해 둔 것 말고도 건너뛴 검사가 %d개 있어요", len(skipped))
	}
	return next, nil
}

// readAuditRecord reads one record written while zizmor audits the files.
func (st *stage) readAuditRecord(log *runLog, rec record) error {
	if message, ok := strings.CutPrefix(rec.text, logAudit); ok {
		switch {
		case rec.level == "INFO" && strings.HasPrefix(message, logCompleted):
			folder, rel, ok := st.place(strings.TrimPrefix(message, logCompleted))
			if !ok {
				break // not a file of the stage: nothing zizmor would write
			}
			f := log.folders[folder]
			if _, known := f.kinds[rel]; !known {
				return logError("읽어 들인 적 없는 파일의 검사를 마쳤다고 해요")
			}
			if _, failed := f.failed[rel]; failed || f.completed[rel] {
				return logError("한 파일의 검사를 마쳤다는 기록이 맞지 않아요")
			}
			f.completed[rel] = true
			return nil
		case rec.level == "WARN" && message == logAnchors:
			log.anchors = true
			return nil
		case rec.level == "WARN" && strings.HasPrefix(message, logOfflineByDefault):
			return logError("zizmor 가 오프라인으로 실행하라는 지시를 받지 못했다고 해요")
		}
	} else if rest, ok := strings.CutPrefix(rec.text, logAuditSpan); ok {
		if audit, folder, rel, body, ok := st.parseAuditSpan(rest); ok {
			f := log.folders[folder]
			_, known := f.kinds[rel]
			// zizmor audits only what it loaded: a record about any other file is none of its own.
			if _, failed := f.failed[rel]; known && !failed {
				// body is "<module>: <message>".
				_, message, _ := strings.Cut(body, ": ")
				switch {
				case rec.level == "WARN" && strings.HasPrefix(message, logParallel):
					log.parallel = true
				case rec.level == "WARN" && strings.HasPrefix(message, logUnknownPermission):
					log.unknownPermissions++
				default:
					f.complaints[rel] = append(f.complaints[rel], complaint{audit: audit, text: message})
				}
				return nil
			}
		}
	}
	log.strays = append(log.strays, rec.level+" "+rec.text)
	return nil
}

// parseAuditSpan reads what follows `audit:audit{ident="`: the audit, the file it was looking at, and the rest
// of the record: `<audit>" input=<Kind>(file://<path>)}: <rest>`.
func (st *stage) parseAuditSpan(text string) (audit, folder, rel, rest string, ok bool) {
	audit, text, ok = strings.Cut(text, `" input=`)
	if !ok {
		return "", "", "", "", false
	}
	_, text, ok = strings.Cut(text, "(file://")
	if !ok {
		return "", "", "", "", false
	}
	printed, rest, ok := strings.Cut(text, auditSpanEnd)
	if !ok {
		return "", "", "", "", false
	}
	folder, rel, ok = st.place(printed)
	if !ok {
		return "", "", "", "", false
	}
	return audit, folder, rel, rest, true
}

// fatalFile reads the end of what zizmor printed when it gave up without auditing anything: which file of the
// tree stopped it, and why. ok is false when it gave up for any other reason.
//
// zizmor stops the whole run at a file that passes its schema and still cannot be turned into its model:
//
//	fatal: no audit was performed
//	error: failed to load file://<folder>/<path> as workflow
//	…
//	Caused by:
//	    0: failed to load file://<folder>/<path> as workflow
//	    1: couldn't turn input into a an appropriate model
//	    2: jobs: data did not match any variant of untagged enum Job at line 4 column 3
//
// and, going by its source, at a file on which an audit returns an error:
//
//	fatal: no audit was performed
//	'<audit>' audit failed on file://<folder>/<path>
func (st *stage) fatalFile(stderr []byte) (rel, audit, detail string, ok bool) {
	const fatal = "fatal: no audit was performed"
	lines := strings.Split(strings.ReplaceAll(string(stderr), "\r\n", "\n"), "\n")
	at := -1
	for i, line := range lines {
		if line == fatal {
			at = i
		}
	}
	if at < 0 || at+1 >= len(lines) {
		return "", "", "", false
	}
	block := lines[at+1:]
	head := strings.TrimPrefix(block[0], "error: ")
	printed := ""
	if rest, found := strings.CutPrefix(head, "failed to load file://"); found {
		for _, kind := range inputKinds {
			if p, found := strings.CutSuffix(rest, " as "+string(kind)); found {
				if _, r, found := st.place(p); found && st.inputs[r] == kind {
					printed = p
				}
			}
		}
	} else if rest, found := strings.CutPrefix(head, "'"); found {
		audit, printed, _ = strings.Cut(rest, "' audit failed on file://")
	}
	folder, rel, found := st.place(printed)
	if _, known := st.inputs[rel]; !found || folder != st.copy || !known {
		return "", "", "", false
	}
	// The last cause in the chain is the one that says what is wrong with the file. Causes are numbered when
	// there are several.
	causes := false
	for _, line := range block[1:] {
		line = strings.TrimSpace(line)
		switch {
		case line == "Caused by:":
			causes = true
		case causes && line != "":
			detail = line
			if number, text, found := strings.Cut(line, ": "); found {
				if _, err := strconv.Atoi(number); err == nil {
					detail = text
				}
			}
		}
	}
	return rel, audit, detail, true
}
