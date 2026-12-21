package script

import (
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"

	"go.starlark.net/starlark"
	"go.starlark.net/starlarkstruct"

	"github.com/seraphicness/secgate/internal/core"
	"github.com/seraphicness/secgate/internal/glob"
)

// The functions a script is given. Nothing else of the host is reachable: the interpreter's own universe has
// no input or output, the libraries for time, JSON and mathematics are not offered, and load() reads only the
// script folder.
//
//	files(*patterns)          the paths of the files the script may see, sorted; with patterns, those that match
//	                          one of them ("**/Dockerfile", "src/*.go"; the syntax of secgate's exclude patterns)
//	exists(path)              whether path is one of those files
//	read(path)                the content of a file as a string; None when it is above the read bound or
//	                          unreadable, and the host then reports the file as not examined
//	lines(path)               the lines of a file (line ends removed), or None as with read()
//	grep(pattern, path)       the lines of a file that match a regular expression, as structs with .line
//	                          (counted from 1) and .text; or None as with read()
//	re_search(pattern, text)  the first match in text as a tuple (whole match, groups...), or None
//	re_findall(pattern, text) every match in text, as a list of strings
//	decode(format, text)      a JSON, YAML or TOML document as values ("json", "yaml", "toml"); an error ends the
//	                          script
//	read_json(path), read_yaml(path), read_toml(path)
//	                          a file of the tree decoded; None when it cannot be read or decoded, and the host
//	                          then reports the file as not examined
//	safe_text(text, max=200) text of the tree made fit for a finding: one line, control and hidden characters
//	                          replaced by spaces, cut to max characters (1 to 800)
//	report(id=, severity=, title=, ...)
//	                          a finding (report.go has the rules)
//
// Regular expressions are Go's (RE2 syntax), whose matching time grows linearly with the text.
func (st *state) predeclared() starlark.StringDict {
	fns := map[string]func(*starlark.Thread, *starlark.Builtin, starlark.Tuple, []starlark.Tuple) (starlark.Value, error){
		"files":      st.fnFiles,
		"exists":     st.fnExists,
		"read":       st.fnRead,
		"lines":      st.fnLines,
		"grep":       st.fnGrep,
		"re_search":  st.fnSearch,
		"re_findall": st.fnFindAll,
		"decode":     st.fnDecode,
		"read_json":  st.readDoc(formatJSONName),
		"read_yaml":  st.readDoc(formatYAMLName),
		"read_toml":  st.readDoc(formatTOMLName),
		"report":     st.fnReport,
		"safe_text":  st.fnSafeText,
	}
	for name, fn := range testBuiltins {
		fns[name] = fn
	}
	d := make(starlark.StringDict, len(fns)+len(st.ext))
	for name, fn := range fns {
		d[name] = starlark.NewBuiltin(name, guard(st, fn))
	}
	for name, fn := range st.ext {
		if _, taken := d[name]; taken || fn == nil {
			continue // refused before the script runs (see extensionProblem)
		}
		d[name] = starlark.NewBuiltin(name, guard(st, func(t *starlark.Thread, _ *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
			return fn(st.ctx, t, args, kwargs)
		}))
	}
	d.Freeze()
	return d
}

// extensionProblem says why the functions a caller adds cannot be used: one takes a name of the host, has no
// name a script could call, or is nil.
func (st *state) extensionProblem() *Failure {
	if len(st.ext) == 0 {
		return nil
	}
	saved := st.ext
	st.ext = nil
	host := st.predeclared()
	st.ext = saved
	for name, fn := range st.ext {
		switch {
		case fn == nil:
			return &Failure{Kind: FailHost, Msg: fmt.Sprintf("엔진이 더한 함수 %s 가 비어 있어요", shown(name, 80))}
		case !extensionName.MatchString(name):
			return &Failure{Kind: FailHost, Msg: fmt.Sprintf("엔진이 더한 함수 이름 %q 를 쓸 수 없어요", shown(name, 80))}
		case host[name] != nil:
			return &Failure{Kind: FailHost, Msg: fmt.Sprintf("엔진이 더한 함수 %s 가 기본 함수와 이름이 같아요", name)}
		}
	}
	return nil
}

// extensionName is a name an added function may have.
var extensionName = regexp.MustCompile(`^[a-z][a-z0-9_]{0,39}$`)

// testBuiltins lets the tests of this package add functions that misbehave (panic, return nil).
var testBuiltins map[string]func(*starlark.Thread, *starlark.Builtin, starlark.Tuple, []starlark.Tuple) (starlark.Value, error)

// guard wraps a host function: a panic becomes an error that ends the script (and is reported as a failure
// of the host, never as a finding of the script), a nil result becomes an error, and a cancelled run is
// noticed before any work is done.
func guard(st *state, fn func(*starlark.Thread, *starlark.Builtin, starlark.Tuple, []starlark.Tuple) (starlark.Value, error)) func(*starlark.Thread, *starlark.Builtin, starlark.Tuple, []starlark.Tuple) (starlark.Value, error) {
	return func(t *starlark.Thread, b *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (v starlark.Value, err error) {
		defer func() {
			if rec := recover(); rec != nil {
				v, err = nil, &panicError{msg: fmt.Sprintf("엔진 함수 %s() 가 비정상 종료했어요: %v", b.Name(), rec)}
			}
		}()
		if err := st.ctx.Err(); err != nil {
			return nil, err
		}
		v, err = fn(t, b, args, kwargs)
		if err == nil && v == nil {
			return nil, &panicError{msg: fmt.Sprintf("엔진 함수 %s() 가 값을 돌려주지 않았어요", b.Name())}
		}
		return v, err
	}
}

// text reads a string argument and applies the bound on arguments.
func (st *state) text(fn, name string, v starlark.Value) (string, error) {
	s, ok := v.(starlark.String)
	if !ok {
		return "", fmt.Errorf("%s(): %s 는 문자열이어야 해요 (%s)", fn, name, v.Type())
	}
	if len(s) > st.lim.MaxArgBytes {
		return "", overLimit("%s(): %s 가 %d 바이트를 넘어요", fn, name, st.lim.MaxArgBytes)
	}
	return string(s), nil
}

// listing returns the files the script may see. It is asked once per script run. A file whose name holds a
// hidden character or is not UTF-8 is not listed: its name could not be repeated in a finding as it is. It is
// reported as not examined instead.
func (st *state) listing() ([]string, error) {
	if st.listed {
		return st.files, st.filesErr
	}
	st.listed = true
	all, err := st.tree.Files()
	if err != nil {
		st.filesErr = fmt.Errorf("파일 목록을 만들지 못했어요: %w", err)
		return nil, st.filesErr
	}
	st.fileSet = make(map[string]bool, len(all))
	for _, rel := range all {
		if !cleanText(rel, false) {
			st.gap(gapFileName, core.Location{Resource: quotedPath(rel)}, rel,
				"이름에 쓸 수 없는 글자가 있는 파일이라 스크립트에 보여 주지 않았어요: "+quotedPath(rel))
			continue
		}
		st.files = append(st.files, rel)
		st.fileSet[rel] = true
	}
	sort.Strings(st.files)
	if len(st.files) > st.lim.MaxListItems {
		st.filesErr = overLimit("스크립트가 볼 파일이 %d개를 넘어요 (%d개)", st.lim.MaxListItems, len(st.files))
		return nil, st.filesErr
	}
	return st.files, nil
}

func (st *state) visible(rel string) bool {
	if _, err := st.listing(); err != nil {
		return false
	}
	return st.fileSet[rel]
}

// pattern counts a pattern against MaxPatterns.
func (st *state) pattern(seen bool) error {
	if seen {
		return nil
	}
	if len(st.regexps)+len(st.globs) >= st.lim.MaxPatterns {
		return overLimit("서로 다른 패턴은 %d개까지 쓸 수 있어요", st.lim.MaxPatterns)
	}
	return nil
}

func (st *state) fnFiles(_ *starlark.Thread, b *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	if len(kwargs) > 0 {
		return nil, fmt.Errorf("files(): 이름 붙인 인자는 받지 않아요")
	}
	var patterns []string
	for _, a := range args {
		p, err := st.text("files", "pattern", a)
		if err != nil {
			return nil, err
		}
		if p == "" || len(p) > 1024 || !cleanText(p, false) {
			return nil, fmt.Errorf("files(): 패턴 %q 를 쓸 수 없어요", shown(p, 80))
		}
		if err := st.pattern(st.globs[p]); err != nil {
			return nil, err
		}
		st.globs[p] = true
		patterns = append(patterns, p)
	}
	all, err := st.listing()
	if err != nil {
		return nil, err
	}
	var out []starlark.Value
	for i, rel := range all {
		if i%4096 == 0 {
			if err := st.ctx.Err(); err != nil {
				return nil, err
			}
		}
		if len(patterns) == 0 || glob.Any(patterns, rel) {
			out = append(out, starlark.String(rel))
		}
	}
	return starlark.NewList(out), nil
}

func (st *state) fnExists(_ *starlark.Thread, b *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var path starlark.Value
	if err := starlark.UnpackPositionalArgs(b.Name(), args, kwargs, 1, &path); err != nil {
		return nil, err
	}
	rel, err := st.text("exists", "path", path)
	if err != nil {
		return nil, err
	}
	if _, err := st.listing(); err != nil {
		return nil, err
	}
	return starlark.Bool(st.fileSet[rel]), nil
}

// content reads a file the script may see. ok is false when the file is not handed over (too large,
// unreadable): the host has then reported it as not examined. A path the script may not see is an error that
// ends the script: it is a mistake of the rule, or an attempt to read what is outside its view.
func (st *state) content(fn string, path starlark.Value) (data []byte, rel string, ok bool, err error) {
	rel, err = st.text(fn, "path", path)
	if err != nil {
		return nil, "", false, err
	}
	if _, err := st.listing(); err != nil {
		return nil, rel, false, err
	}
	if !st.fileSet[rel] {
		return nil, rel, false, fmt.Errorf("%s(): %q 는 스크립트가 볼 수 있는 파일이 아니에요", fn, shown(rel, 120))
	}
	data, err = st.tree.ReadFile(rel, st.lim.MaxReadBytes)
	switch {
	case errors.Is(err, errTooLarge):
		st.gap(gapFileTooLarge, core.Location{Path: rel}, rel,
			fmt.Sprintf("파일이 스크립트에 건네는 한도(%d 바이트)보다 커서 스크립트 %s 가 보지 못했어요: %s", st.lim.MaxReadBytes, st.name, rel))
		return nil, rel, false, nil
	case err != nil:
		st.gap(gapFileUnreadable, core.Location{Path: rel}, rel,
			fmt.Sprintf("파일을 읽지 못해서 스크립트 %s 가 보지 못했어요: %s (%s)", st.name, rel, shown(err.Error(), 200)))
		return nil, rel, false, nil
	}
	st.readBytes += int64(len(data))
	if st.readBytes > st.lim.MaxTotalRead {
		return nil, rel, false, overLimit("스크립트가 읽은 파일이 모두 %d 바이트를 넘어요", st.lim.MaxTotalRead)
	}
	return data, rel, true, nil
}

func (st *state) fnRead(_ *starlark.Thread, b *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var path starlark.Value
	if err := starlark.UnpackPositionalArgs(b.Name(), args, kwargs, 1, &path); err != nil {
		return nil, err
	}
	data, _, ok, err := st.content("read", path)
	if err != nil || !ok {
		return starlark.None, err
	}
	return starlark.String(data), nil
}

// splitLines splits text at line feeds and drops a carriage return before each; a final line feed does not
// start another line.
func splitLines(s string) []string {
	if s == "" {
		return nil
	}
	parts := strings.Split(strings.TrimSuffix(s, "\n"), "\n")
	for i, p := range parts {
		parts[i] = strings.TrimSuffix(p, "\r")
	}
	return parts
}

func (st *state) fnLines(_ *starlark.Thread, b *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var path starlark.Value
	if err := starlark.UnpackPositionalArgs(b.Name(), args, kwargs, 1, &path); err != nil {
		return nil, err
	}
	data, _, ok, err := st.content("lines", path)
	if err != nil || !ok {
		return starlark.None, err
	}
	parts := splitLines(string(data))
	if len(parts) > st.lim.MaxListItems {
		return nil, overLimit("lines(): 줄이 %d개를 넘어요", st.lim.MaxListItems)
	}
	out := make([]starlark.Value, len(parts))
	for i, p := range parts {
		out[i] = starlark.String(p)
	}
	return starlark.NewList(out), nil
}

// compile returns a compiled regular expression, counted against MaxPatterns and cached for the run.
func (st *state) compile(fn string, v starlark.Value) (*regexp.Regexp, error) {
	p, err := st.text(fn, "pattern", v)
	if err != nil {
		return nil, err
	}
	if re, ok := st.regexps[p]; ok {
		return re, nil
	}
	if len(p) > 4096 {
		return nil, overLimit("%s(): 정규식이 4096 바이트를 넘어요", fn)
	}
	if err := st.pattern(false); err != nil {
		return nil, err
	}
	re, err := regexp.Compile(p)
	if err != nil {
		return nil, fmt.Errorf("%s(): 정규식을 읽지 못했어요: %s", fn, shown(err.Error(), 200))
	}
	st.regexps[p] = re
	return re, nil
}

var matchFields = []string{"line", "text"}

func (st *state) fnGrep(_ *starlark.Thread, b *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var pattern, path starlark.Value
	if err := starlark.UnpackPositionalArgs(b.Name(), args, kwargs, 2, &pattern, &path); err != nil {
		return nil, err
	}
	re, err := st.compile("grep", pattern)
	if err != nil {
		return nil, err
	}
	data, _, ok, err := st.content("grep", path)
	if err != nil || !ok {
		return starlark.None, err
	}
	var out []starlark.Value
	for i, line := range splitLines(string(data)) {
		if i%4096 == 0 {
			if err := st.ctx.Err(); err != nil {
				return nil, err
			}
		}
		if !re.MatchString(line) {
			continue
		}
		if len(out) == st.lim.MaxListItems {
			return nil, overLimit("grep(): 맞는 줄이 %d개를 넘어요", st.lim.MaxListItems)
		}
		out = append(out, starlarkstruct.FromKeywords(starlarkstruct.Default, []starlark.Tuple{
			{starlark.String(matchFields[0]), starlark.MakeInt(i + 1)},
			{starlark.String(matchFields[1]), starlark.String(line)},
		}))
	}
	return starlark.NewList(out), nil
}

func (st *state) fnSearch(_ *starlark.Thread, b *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var pattern, text starlark.Value
	if err := starlark.UnpackPositionalArgs(b.Name(), args, kwargs, 2, &pattern, &text); err != nil {
		return nil, err
	}
	re, err := st.compile("re_search", pattern)
	if err != nil {
		return nil, err
	}
	s, err := st.text("re_search", "text", text)
	if err != nil {
		return nil, err
	}
	m := re.FindStringSubmatchIndex(s)
	if m == nil {
		return starlark.None, nil
	}
	groups := make(starlark.Tuple, 0, len(m)/2)
	for i := 0; i+1 < len(m); i += 2 {
		if m[i] < 0 {
			groups = append(groups, starlark.None)
			continue
		}
		groups = append(groups, starlark.String(s[m[i]:m[i+1]]))
	}
	return groups, nil
}

func (st *state) fnFindAll(_ *starlark.Thread, b *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var pattern, text starlark.Value
	if err := starlark.UnpackPositionalArgs(b.Name(), args, kwargs, 2, &pattern, &text); err != nil {
		return nil, err
	}
	re, err := st.compile("re_findall", pattern)
	if err != nil {
		return nil, err
	}
	s, err := st.text("re_findall", "text", text)
	if err != nil {
		return nil, err
	}
	found := re.FindAllString(s, st.lim.MaxListItems+1)
	if len(found) > st.lim.MaxListItems {
		return nil, overLimit("re_findall(): 맞는 곳이 %d개를 넘어요", st.lim.MaxListItems)
	}
	out := make([]starlark.Value, len(found))
	for i, f := range found {
		out[i] = starlark.String(f)
	}
	return starlark.NewList(out), nil
}

func (st *state) fnDecode(_ *starlark.Thread, b *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var name, text starlark.Value
	if err := starlark.UnpackPositionalArgs(b.Name(), args, kwargs, 2, &name, &text); err != nil {
		return nil, err
	}
	f, err := st.text("decode", "format", name)
	if err != nil {
		return nil, err
	}
	s, err := st.text("decode", "text", text)
	if err != nil {
		return nil, err
	}
	if len(s) > st.lim.MaxReadBytes {
		return nil, overLimit("decode(): 문서가 %d 바이트를 넘어요", st.lim.MaxReadBytes)
	}
	v, err := decodeDoc(st.ctx, format(f), []byte(s))
	if err != nil {
		return nil, fmt.Errorf("decode(): %s", shown(err.Error(), 300))
	}
	return v, nil
}

func (st *state) readDoc(f format) func(*starlark.Thread, *starlark.Builtin, starlark.Tuple, []starlark.Tuple) (starlark.Value, error) {
	fn := "read_" + string(f)
	return func(_ *starlark.Thread, b *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
		var path starlark.Value
		if err := starlark.UnpackPositionalArgs(b.Name(), args, kwargs, 1, &path); err != nil {
			return nil, err
		}
		data, rel, ok, err := st.content(fn, path)
		if err != nil || !ok {
			return starlark.None, err
		}
		v, err := decodeDoc(st.ctx, f, data)
		if err != nil {
			if st.ctx.Err() != nil {
				return nil, st.ctx.Err()
			}
			st.gap(gapFileUndecodable, core.Location{Path: rel}, rel+"|"+string(f),
				fmt.Sprintf("스크립트 %s 가 파일을 %s 로 읽지 못했어요: %s (%s)", st.name, strings.ToUpper(string(f)), rel, shown(err.Error(), 200)))
			return starlark.None, nil
		}
		return v, nil
	}
}

func (st *state) fnReport(_ *starlark.Thread, b *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	if len(st.findings) >= st.lim.MaxFindings {
		return nil, overLimit("report(): 문제는 %d개까지 보고할 수 있어요", st.lim.MaxFindings)
	}
	if _, err := st.listing(); err != nil {
		return nil, err
	}
	f, err := makeFinding(st.name, args, kwargs, st.visible)
	if err != nil {
		return nil, err
	}
	st.findings = append(st.findings, f)
	return starlark.None, nil
}

func (st *state) fnSafeText(_ *starlark.Thread, b *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var text starlark.Value
	max := 200
	if err := starlark.UnpackArgs(b.Name(), args, kwargs, "text", &text, "max?", &max); err != nil {
		return nil, err
	}
	s, err := st.text("safe_text", "text", text)
	if err != nil {
		return nil, err
	}
	if max < 1 || max > maxEvidence {
		return nil, fmt.Errorf("safe_text(): max 는 1 이상 %d 이하여야 해요", maxEvidence)
	}
	return starlark.String(shown(s, max)), nil
}
