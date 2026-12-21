package script

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"go.starlark.net/starlark"
	"go.starlark.net/syntax"

	"github.com/seraphicness/secgate/internal/core"
)

// Limits bound one run of one script. Every bound that is reached ends the script with a failure of kind
// FailLimit; none of them is ever passed over quietly.
type Limits struct {
	// MaxSteps is the interpreter's step budget (Thread.SetMaxExecutionSteps). What one step is may change
	// between versions of the library; the number is a budget, not a promise.
	MaxSteps uint64
	// Timeout bounds the wall-clock time of the script. The interpreter notices it between two calls of
	// built-in functions; the host's own functions also watch it.
	Timeout time.Duration
	// MaxSourceBytes bounds one script or module file; MaxModules the number of modules one script loads.
	MaxSourceBytes int
	MaxModules     int
	// MaxReadBytes bounds one file of the tree handed to the script. A larger file is not handed over: the
	// script gets None and the host reports the file as not examined.
	MaxReadBytes int
	// MaxTotalRead bounds the bytes of all files one script reads.
	MaxTotalRead int64
	// MaxFindings bounds the findings one script may report.
	MaxFindings int
	// MaxListItems bounds every list the host returns (files, lines, matches).
	MaxListItems int
	// MaxArgBytes bounds every string the host accepts from the script (a pattern, a text to decode or to
	// search).
	MaxArgBytes int
	// MaxPatterns bounds the different regular expressions and path patterns of one script.
	MaxPatterns int
	// MaxPrintBytes bounds what print() keeps.
	MaxPrintBytes int
}

// DefaultLimits are the bounds a script runs with unless the configuration lowers or raises them.
func DefaultLimits() Limits {
	return Limits{
		MaxSteps:       50_000_000,
		Timeout:        60 * time.Second,
		MaxSourceBytes: 64 << 10,
		MaxModules:     16,
		MaxReadBytes:   1 << 20,
		MaxTotalRead:   256 << 20,
		MaxFindings:    1000,
		MaxListItems:   100_000,
		MaxArgBytes:    1 << 20,
		MaxPatterns:    256,
		MaxPrintBytes:  16 << 10,
	}
}

// Tree is what a script can see of the examined tree. Files lists the files it may see, in a stable order;
// ReadFile reads one of them and refuses with errTooLarge a file above max bytes.
type Tree interface {
	Files() ([]string, error)
	ReadFile(rel string, max int) ([]byte, error)
}

// errTooLarge is returned by Tree.ReadFile for a file above the bound it was given.
var errTooLarge = errors.New("파일이 한도보다 커요")

// Modules gives the source of a module a script loads, by the name written in load().
type Modules func(name string) ([]byte, error)

// FailKind says how a script ended without finishing.
type FailKind string

const (
	FailError   FailKind = "error"   // a syntax error, a run-time error, fail(), a missing check() or module
	FailLimit   FailKind = "limit"   // a step, time, size or count bound was reached
	FailFinding FailKind = "finding" // report() was called with a finding the host does not accept
	FailHost    FailKind = "host"    // a function of the host stopped abnormally (a panic)
)

// Failure is why a script did not run to its end.
type Failure struct {
	Kind FailKind
	// Msg is the interpreter's or the host's message. It may repeat text of the script or of the tree, so it
	// is shown only through shown(): one line, no hidden characters, bounded.
	Msg string
}

func (f *Failure) Error() string { return string(f.Kind) + ": " + f.Msg }

// Outcome is what one script run produced.
type Outcome struct {
	// Findings are the findings the script reported, each validated (check script.custom).
	Findings []core.Finding
	// Gaps are files the script asked for and could not be given (too large, unreadable, not decodable).
	Gaps []core.Finding
	// Failure is nil when check() returned.
	Failure *Failure
	// Steps is the number of interpreter steps used.
	Steps uint64
	// Output is what the script printed, one sanitised line per call, bounded by MaxPrintBytes.
	Output []string
}

// limitError is a bound of Limits that a host function reached.
type limitError struct{ msg string }

func (e *limitError) Error() string { return e.msg }

func overLimit(format string, args ...any) error {
	return &limitError{msg: fmt.Sprintf(format, args...)}
}

// panicError is a host function that panicked.
type panicError struct{ msg string }

func (e *panicError) Error() string { return e.msg }

// dialect is the language a script is written in: every option of the library is off. In particular
// recursion is refused (a recursive call is an error at once, instead of half a gigabyte of frames before the
// library's own guard), there are no while loops, the top level holds no if or for, and globals cannot be
// reassigned, so every global is frozen once the module has run.
var dialect = &syntax.FileOptions{}

// moduleName is a name a script may load: a file of the script folder, possibly in a sub-folder, ending in
// ".star". ".." and absolute paths cannot match.
var moduleName = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_-]*(?:\.[A-Za-z0-9_-]+)*(?:/[A-Za-z0-9_][A-Za-z0-9_-]*(?:\.[A-Za-z0-9_-]+)*)*\.star$`)

const maxModuleName = 200

// Exec runs one script against a tree. name identifies the script in its findings; it must be a valid rule
// name (see scriptName). The script must define a function check() without parameters; Exec runs the module
// and then calls it.
//
// Exec never panics and never returns a partial success: when the script does not reach the end of check(),
// Outcome.Failure says why, and the findings it reported until then are kept.
func Exec(ctx context.Context, name string, source []byte, modules Modules, tree Tree, lim Limits) (out Outcome) {
	return ExecWith(ctx, name, source, modules, tree, lim, nil)
}

// HostFunc is a function a caller of ExecWith adds to what scripts can call. ctx is the script's run (with its
// time bound); it is cancelled when the script must stop.
type HostFunc func(ctx context.Context, thread *starlark.Thread, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error)

// Extension names the functions a caller adds. A name the host already declares is refused (the script does
// not run), so an extension can never replace a function of the host.
type Extension map[string]HostFunc

// ExecWith is Exec with functions of the caller's added. They are guarded like the host's own: a panic or a
// missing result ends the script as a host failure, and a cancelled run is not called into.
func ExecWith(ctx context.Context, name string, source []byte, modules Modules, tree Tree, lim Limits, ext Extension) (out Outcome) {
	st := &state{ctx: ctx, name: name, tree: tree, lim: lim, modules: modules, ext: ext,
		loaded: make(map[string]*loadEntry), regexps: make(map[string]*regexp.Regexp), globs: make(map[string]bool),
		gapSeen: make(map[string]bool)}
	defer func() {
		if rec := recover(); rec != nil {
			out = st.outcome(&Failure{Kind: FailHost, Msg: fmt.Sprintf("스크립트 실행기가 비정상 종료했어요: %v", rec)})
		}
	}()
	if !scriptName.MatchString(name) {
		return st.outcome(&Failure{Kind: FailError, Msg: fmt.Sprintf("스크립트 이름 %q 를 쓸 수 없어요", shown(name, 80))})
	}
	if err := st.checkSource(name, source); err != nil {
		return st.outcome(err.(*Failure))
	}
	thread := &starlark.Thread{Name: "script " + name, Load: st.load, Print: st.print}
	thread.SetMaxExecutionSteps(lim.MaxSteps)
	st.thread = thread

	runCtx := ctx
	var cancel context.CancelFunc
	if lim.Timeout > 0 {
		runCtx, cancel = context.WithTimeout(ctx, lim.Timeout)
		defer cancel()
	}
	st.parent, st.ctx = ctx, runCtx
	stop := make(chan struct{})
	var watcher sync.WaitGroup
	watcher.Add(1)
	go func() {
		defer watcher.Done()
		select {
		case <-runCtx.Done():
			thread.Cancel(cancelReason)
		case <-stop:
		}
	}()
	defer func() { close(stop); watcher.Wait() }()

	if f := st.extensionProblem(); f != nil {
		return st.outcome(f)
	}
	predeclared := st.predeclared()
	st.globals = predeclared
	globals, err := starlark.ExecFileOptions(dialect, thread, name+".star", string(source), predeclared)
	if err != nil {
		return st.outcome(st.failure(err))
	}
	check, ok := globals["check"].(*starlark.Function)
	if !ok {
		return st.outcome(&Failure{Kind: FailError, Msg: "스크립트에 check() 함수가 없어요"})
	}
	if check.NumParams() != 0 {
		return st.outcome(&Failure{Kind: FailError, Msg: "check() 함수는 인자를 받지 않아야 해요"})
	}
	if _, err := starlark.Call(thread, check, nil, nil); err != nil {
		return st.outcome(st.failure(err))
	}
	return st.outcome(nil)
}

// scriptName is the name of a script: it becomes the first part of the ids of its findings.
var scriptName = regexp.MustCompile(`^[a-z][a-z0-9]*(?:-[a-z0-9]+)*$`)

const cancelReason = "secgate: time limit"

type loadEntry struct {
	globals starlark.StringDict
	err     error
	done    bool
}

// state is one run of one script.
type state struct {
	parent  context.Context // the caller's context; ctx adds the time bound to it
	ctx     context.Context
	ext     Extension
	name    string
	tree    Tree
	lim     Limits
	modules Modules
	thread  *starlark.Thread
	globals starlark.StringDict

	loaded map[string]*loadEntry

	files    []string
	fileSet  map[string]bool
	filesErr error
	listed   bool

	readBytes int64
	regexps   map[string]*regexp.Regexp
	globs     map[string]bool

	findings []core.Finding
	gaps     []core.Finding
	gapSeen  map[string]bool

	output     []string
	printBytes int
}

func (st *state) outcome(f *Failure) Outcome {
	out := Outcome{Findings: st.findings, Gaps: st.gaps, Failure: f, Output: st.output}
	if st.thread != nil {
		out.Steps = st.thread.ExecutionSteps()
	}
	return out
}

// checkSource refuses a source the interpreter should not be given: above the size bound (compiling a long
// chain of operators can take seconds or end the process before the first step is counted), or not UTF-8.
func (st *state) checkSource(name string, src []byte) error {
	if len(src) > st.lim.MaxSourceBytes {
		return &Failure{Kind: FailLimit, Msg: fmt.Sprintf("%s: 스크립트 파일이 %d 바이트를 넘어요", name, st.lim.MaxSourceBytes)}
	}
	if !utf8.Valid(src) {
		return &Failure{Kind: FailError, Msg: fmt.Sprintf("%s: 스크립트 파일이 UTF-8 이 아니에요", name)}
	}
	return nil
}

// failure classifies an error that ended the script.
func (st *state) failure(err error) *Failure {
	var (
		lim *limitError
		fe  *findingError
		pe  *panicError
		f   *Failure
	)
	switch {
	case errors.As(err, &f):
		return f
	case errors.As(err, &fe):
		return &Failure{Kind: FailFinding, Msg: fe.msg}
	case errors.As(err, &pe):
		return &Failure{Kind: FailHost, Msg: pe.msg}
	case errors.As(err, &lim):
		return &Failure{Kind: FailLimit, Msg: lim.msg}
	}
	msg := err.Error()
	switch {
	case st.parent != nil && st.parent.Err() != nil:
		return &Failure{Kind: FailLimit, Msg: "실행이 취소됐어요"}
	case strings.Contains(msg, "Starlark computation cancelled: too many steps"):
		return &Failure{Kind: FailLimit, Msg: fmt.Sprintf("실행 단계 한도(%d)를 넘었어요", st.lim.MaxSteps)}
	case strings.Contains(msg, "Starlark computation cancelled: "+cancelReason),
		errors.Is(err, context.DeadlineExceeded) && st.ctx.Err() != nil:
		return &Failure{Kind: FailLimit, Msg: fmt.Sprintf("시간 한도(%s)를 넘었어요", st.lim.Timeout)}
	}
	var ee *starlark.EvalError
	if errors.As(err, &ee) {
		msg = ee.Backtrace()
	}
	return &Failure{Kind: FailError, Msg: msg}
}

// load gives a module of the script folder. Modules are run once per script run, in the same thread, so their
// steps count against the same budget; a module that loads itself, directly or not, is an error.
func (st *state) load(thread *starlark.Thread, module string) (starlark.StringDict, error) {
	if len(module) > maxModuleName || !moduleName.MatchString(module) || strings.Contains(module, "..") {
		return nil, fmt.Errorf("모듈 이름 %q 를 쓸 수 없어요 (스크립트 폴더 안의 .star 파일 이름만 돼요)", shown(module, 80))
	}
	if e, ok := st.loaded[module]; ok {
		if !e.done {
			return nil, fmt.Errorf("모듈 %s 를 불러오는 중에 다시 불러요 (순환)", module)
		}
		return e.globals, e.err
	}
	if len(st.loaded) >= st.lim.MaxModules {
		return nil, overLimit("모듈은 %d개까지 불러올 수 있어요", st.lim.MaxModules)
	}
	if st.modules == nil {
		return nil, errors.New("이 스크립트에는 불러올 수 있는 모듈이 없어요")
	}
	e := &loadEntry{}
	st.loaded[module] = e
	src, err := st.modules(module)
	if err != nil {
		e.err, e.done = fmt.Errorf("모듈 %s 를 읽지 못했어요: %w", module, err), true
		return nil, e.err
	}
	if err := st.checkSource(module, src); err != nil {
		e.err, e.done = err, true
		return nil, err
	}
	e.globals, e.err = starlark.ExecFileOptions(dialect, thread, module, string(src), st.globals)
	e.done = true
	return e.globals, e.err
}

// print keeps what the script prints, one sanitised line per call, up to MaxPrintBytes.
func (st *state) print(_ *starlark.Thread, msg string) {
	if st.printBytes >= st.lim.MaxPrintBytes {
		return
	}
	if len(msg) > 2000 {
		msg = msg[:2000]
	}
	line := shown(msg, 500)
	st.printBytes += len(line)
	st.output = append(st.output, line)
}
