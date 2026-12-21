package routes

import (
	"bytes"
	"context"
	"path"
	"strings"
)

// The Python extractor follows FastAPI and Flask applications through the imports of the tree. The libraries
// are tables (pyLib) registered by their own files: extract_python_fastapi.go, extract_python_flask.go.
//
// It reads a file one logical line at a time (lex_python.go ends each with a tNL token) and does not track
// indentation: the lines of a function body are read where they stand, with the names of the file. That is
// enough for the usual shapes — routers made at module level, decorators on view functions, an application
// factory ("def create_app(): app = Flask(__name__) … return app") — and is why a router a function returns is
// remembered under the function's name. Imports are resolved inside the tree: relative imports from the
// importing file's folder, absolute ones by the dotted path, which must end exactly one file of the tree.
// Anything else is a package outside the tree.

type pyValue struct {
	obj   *object
	mod   *pyModule
	ext   string // "fastapi.APIRouter", "flask.Blueprint"
	str   string
	strs  []string
	isStr bool
}

func (v pyValue) empty() bool { return v.obj == nil && v.mod == nil && v.ext == "" && !v.isStr }

type pyModule struct {
	file      *pyFile
	vars      map[string]pyValue
	aliases   map[string][]string // NAME = <expression that is no router>: the identifiers of the expression
	funcs     map[string]pyValue  // routers returned by functions, by function name
	evaluated bool
	running   bool
}

type pyFile struct {
	rel string
	x   *toks
	mod *pyModule
}

// pyLib describes one library.
type pyLib struct {
	id       string
	packages []string // top-level import names
	// construct makes a router of a call of a package value ("fastapi.APIRouter"); it reads the keyword
	// arguments it needs.
	construct func(ev *pyEval, f *pyFile, ext string, open int) (*object, bool)
	// method handles recv.name(args) on a router of the library.
	method func(ev *pyEval, f *pyFile, o *object, name string, open int) bool
	// decorator handles @recv.name(args) on a router of the library, decorating the function or class def
	// whose name and parameter span are given. It reports false for a decorator that is not the library's.
	decorator func(ev *pyEval, f *pyFile, o *object, name string, open int, def pyDef) bool
}

// pyDef is a decorated definition.
type pyDef struct {
	name   string
	params span
	others []string // identifiers of the other decorators of the definition
	line   int
}

var pyLibs []pyLib

func registerPyLib(l pyLib) { pyLibs = append(pyLibs, l) }

func init() {
	registerExtractor(extractor{
		id:    "python",
		wants: func(rel string) bool { return strings.HasSuffix(rel, ".py") },
		relevant: func(data []byte) bool {
			return bytes.Contains(data, []byte("import")) || bytes.Contains(data, []byte("@")) || bytes.Contains(data, []byte("("))
		},
		run: runPython,
	})
}

type pyEval struct {
	ctx   context.Context
	p     *project
	files map[string]*pyFile
}

func runPython(ctx context.Context, files []source, p *project) error {
	ev := &pyEval{ctx: ctx, p: p, files: map[string]*pyFile{}}
	var order []*pyFile
	for _, f := range files {
		x, ok := lexFile(p, f, lexPython)
		if !ok {
			continue
		}
		pf := &pyFile{rel: f.rel, x: x}
		pf.mod = &pyModule{file: pf, vars: map[string]pyValue{}, aliases: map[string][]string{}, funcs: map[string]pyValue{}}
		ev.files[f.rel] = pf
		order = append(order, pf)
	}
	for _, f := range order {
		if err := ctx.Err(); err != nil {
			return err
		}
		ev.module(f)
	}
	return nil
}

func (ev *pyEval) module(f *pyFile) *pyModule {
	m := f.mod
	if m.evaluated || m.running {
		return m
	}
	m.running = true
	ev.lines(f)
	m.running, m.evaluated = false, true
	return m
}

// findModule resolves a dotted module name (with leading dots for a relative import) to a file of the tree.
func (ev *pyEval) findModule(from *pyFile, dotted string) (*pyFile, bool) {
	if strings.HasPrefix(dotted, ".") {
		dir := path.Dir(from.rel)
		rest := strings.TrimLeft(dotted, ".")
		for i := 1; i < len(dotted)-len(rest); i++ {
			dir = path.Dir(dir)
		}
		base := path.Join(dir, strings.ReplaceAll(rest, ".", "/"))
		if rest == "" {
			base = dir
		}
		for _, c := range []string{base + ".py", base + "/__init__.py"} {
			if f, ok := ev.files[path.Clean(c)]; ok {
				return f, true
			}
		}
		return nil, false
	}
	suffix := strings.ReplaceAll(dotted, ".", "/")
	var found *pyFile
	n := 0
	for rel, f := range ev.files {
		if rel == suffix+".py" || strings.HasSuffix(rel, "/"+suffix+".py") || rel == suffix+"/__init__.py" || strings.HasSuffix(rel, "/"+suffix+"/__init__.py") {
			found = f
			n++
		}
	}
	return found, n == 1
}

// importFrom is "from MOD import NAME": a submodule, or a name of the module, or a package value.
func (ev *pyEval) importFrom(f *pyFile, mod, name string, line int) pyValue {
	sub := mod + "." + name
	if strings.Trim(mod, ".") == "" {
		sub = mod + name
	}
	if target, ok := ev.findModule(f, sub); ok {
		return pyValue{mod: ev.module(target)}
	}
	if target, ok := ev.findModule(f, mod); ok {
		m := ev.module(target)
		if v, ok := m.vars[name]; ok {
			return v
		}
		if v, ok := m.funcs[name]; ok {
			return v
		}
		return pyValue{}
	}
	if strings.HasPrefix(mod, ".") {
		ev.p.gap(gapUnresolved, f.rel, line, "가져오는 모듈을 찾지 못했어요: "+clean(mod, 120),
			"이 파일이 가져오는 모듈을 트리에서 찾지 못했어요. 그 모듈이 만드는 경로는 목록에 없어요.")
		return pyValue{}
	}
	return pyValue{ext: mod + "." + name}
}

// lines reads the logical lines of a file in order.
func (ev *pyEval) lines(f *pyFile) {
	x := f.x
	m := f.mod
	var pending []span // decorators waiting for their definition
	currentFn := ""
	for i := 0; i < len(x.t); {
		if ev.ctx.Err() != nil {
			return
		}
		end := i
		for end < len(x.t) && x.t[end].k != tNL {
			if x.pair[end] > end {
				end = x.pair[end]
			}
			end++
		}
		ln := span{i, end}
		i = end + 1
		if ln.empty() {
			continue
		}
		s := ln.from
		switch {
		case x.is(s, "@"):
			pending = append(pending, span{s + 1, ln.to})
		case x.ident(s, "def") || x.ident(s, "async") && x.ident(s+1, "def") || x.ident(s, "class"):
			k := s
			if x.ident(k, "async") {
				k++
			}
			if !x.ident(k+1, "") {
				pending = nil
				continue
			}
			def := pyDef{name: x.t[k+1].s, line: x.line(k)}
			if x.is(k+2, "(") {
				def.params = span{k + 3, x.pair[k+2]}
			}
			if !x.ident(k, "class") {
				currentFn = def.name
			}
			ev.decorate(f, pending, def)
			pending = nil
		case x.ident(s, "import"):
			for _, part := range splitCommas(x, s+1, ln.to) {
				if !x.ident(part.from, "") {
					continue
				}
				dotted, j := pyDotted(x, part.from, part.to)
				local := strings.SplitN(dotted, ".", 2)[0]
				v := pyValue{ext: local}
				if x.ident(j, "as") && x.ident(j+1, "") {
					local = x.t[j+1].s
					v = pyValue{ext: dotted}
					if target, ok := ev.findModule(f, dotted); ok {
						v = pyValue{mod: ev.module(target)}
					}
				}
				m.vars[local] = v
			}
		case x.ident(s, "from"):
			j := s + 1
			mod := ""
			for x.is(j, ".") || x.is(j, "..") || x.is(j, "...") {
				mod += x.t[j].s
				j++
			}
			if x.ident(j, "") && !x.ident(j, "import") {
				d, next := pyDotted(x, j, ln.to)
				mod += d
				j = next
			}
			if !x.ident(j, "import") {
				continue
			}
			j++
			if x.is(j, "(") {
				j++
			}
			for _, part := range splitCommas(x, j, ln.to) {
				if !x.ident(part.from, "") {
					continue
				}
				name, local := x.t[part.from].s, x.t[part.from].s
				if x.ident(part.from+1, "as") && x.ident(part.from+2, "") {
					local = x.t[part.from+2].s
				}
				m.vars[local] = ev.importFrom(f, mod, name, x.line(part.from))
				if target, ok := ev.findModule(f, mod); ok && strings.Trim(mod, ".") != "" {
					if ids, ok := ev.module(target).aliases[name]; ok {
						m.aliases[local] = ids
					}
				}
			}
		case x.ident(s, "return") && currentFn != "":
			if v, _ := ev.expr(f, s+1, ln.to, 0); v.obj != nil {
				m.funcs[currentFn] = v
			}
		case x.ident(s, "") && (x.is(s+1, "=") || x.is(s+1, ":")):
			eq := s + 1
			if x.is(eq, ":") { // an annotated assignment
				for eq < ln.to && !x.is(eq, "=") {
					eq++
				}
				if eq >= ln.to {
					continue
				}
			}
			v, _ := ev.expr(f, eq+1, ln.to, 0)
			name := x.t[s].s
			if !v.empty() {
				m.vars[name] = v
			} else {
				delete(m.vars, name)
			}
			if v.obj == nil {
				m.aliases[name] = x.idents(span{eq + 1, ln.to})
			} else {
				delete(m.aliases, name)
			}
		default:
			ev.expr(f, s, ln.to, 0)
		}
	}
}

// splitCommas splits a range at its top-level commas.
func splitCommas(x *toks, from, to int) []span {
	var out []span
	start := from
	for i := from; i < to; i++ {
		if x.pair[i] > i {
			i = x.pair[i]
			continue
		}
		if x.is(i, ",") || x.is(i, ")") {
			if i > start {
				out = append(out, span{start, i})
			}
			start = i + 1
		}
	}
	if to > start {
		out = append(out, span{start, to})
	}
	return out
}

// pyDotted reads "a.b.c" at i.
func pyDotted(x *toks, i, limit int) (string, int) {
	var parts []string
	for i < limit && x.ident(i, "") {
		parts = append(parts, x.t[i].s)
		if x.is(i+1, ".") && x.ident(i+2, "") {
			i += 2
			continue
		}
		i++
		break
	}
	return strings.Join(parts, "."), i
}

// expr evaluates the expression at i: a name, a string, attribute accesses and calls.
func (ev *pyEval) expr(f *pyFile, i, limit, depth int) (pyValue, int) {
	x := f.x
	m := f.mod
	if depth > maxExprDepth || i >= limit {
		return pyValue{}, limit
	}
	for x.ident(i, "await") {
		i++
	}
	var v pyValue
	end := i + 1
	switch {
	case x.str(i):
		v = pyValue{isStr: true, str: x.t[i].s, strs: []string{x.t[i].s}}
	case x.is(i, "[") || x.is(i, "("):
		var strs []string
		all := true
		for _, part := range x.args(i) {
			e, _ := ev.expr(f, part.from, part.to, depth+1)
			if e.isStr {
				strs = append(strs, e.strs...)
			} else {
				all = false
			}
		}
		if all && len(strs) > 0 {
			v = pyValue{isStr: true, str: strs[0], strs: strs}
		}
		end = x.pair[i] + 1
	case x.ident(i, ""):
		v = m.vars[x.t[i].s]
		if fv, ok := m.funcs[x.t[i].s]; ok && v.empty() && x.is(i+1, "(") {
			v = fv
			end = x.pair[i+1] + 1
			ev.callArgs(f, i+1, depth)
			return ev.postfix(f, v, i, end, limit, depth)
		}
	default:
		if x.pair[i] > i {
			end = x.pair[i] + 1
		}
	}
	return ev.postfix(f, v, i, end, limit, depth)
}

func (ev *pyEval) postfix(f *pyFile, v pyValue, start, i, limit, depth int) (pyValue, int) {
	x := f.x
	for i < limit {
		switch {
		case x.is(i, ".") && x.ident(i+1, ""):
			name := x.t[i+1].s
			if x.is(i+2, "(") {
				v = ev.method(f, v, name, i+2, depth)
				i = x.pair[i+2] + 1
				continue
			}
			v = ev.member(v, name)
			i += 2
		case x.is(i, "("):
			v = ev.call(f, v, i, depth)
			i = x.pair[i] + 1
		default:
			// The rest of the line: calls in it are still performed.
			for j := i; j < limit; j++ {
				if x.ident(j, "") && !x.is(j-1, ".") {
					ev.expr(f, j, limit, depth+1)
					break
				}
			}
			return v, limit
		}
	}
	return v, i
}

func (ev *pyEval) member(v pyValue, name string) pyValue {
	switch {
	case v.mod != nil:
		if r, ok := v.mod.vars[name]; ok {
			return r
		}
		return v.mod.funcs[name]
	case v.ext != "":
		return pyValue{ext: v.ext + "." + name}
	}
	return pyValue{}
}

func (ev *pyEval) libOf(ext string) (pyLib, bool) {
	top := strings.SplitN(ext, ".", 2)[0]
	for _, l := range pyLibs {
		for _, p := range l.packages {
			if top == p {
				return l, true
			}
		}
	}
	return pyLib{}, false
}

func (ev *pyEval) call(f *pyFile, v pyValue, open, depth int) pyValue {
	if v.ext != "" {
		if l, ok := ev.libOf(v.ext); ok {
			if o, ok := l.construct(ev, f, v.ext, open); ok {
				return pyValue{obj: o}
			}
		}
	}
	ev.callArgs(f, open, depth)
	return pyValue{}
}

// callArgs evaluates the arguments of a call that is not followed; a router among them is a gap.
func (ev *pyEval) callArgs(f *pyFile, open, depth int) {
	x := f.x
	for _, a := range x.args(open) {
		from := a.from
		if x.ident(from, "") && x.is(from+1, "=") {
			from += 2
		}
		if v, _ := ev.expr(f, from, a.to, depth+1); v.obj != nil {
			ev.p.gap(gapUnresolved, f.rel, x.line(a.from), "라우터를 따라가지 못하는 함수에 넘겼어요",
				"이 함수는 저장소 밖에 있거나 secgate 가 따라가지 못해요. 이 함수가 라우터에 경로를 더한다면 그 경로는 목록에 없어요.")
		}
	}
}

func (ev *pyEval) method(f *pyFile, recv pyValue, name string, open, depth int) pyValue {
	x := f.x
	switch {
	case recv.obj != nil:
		for _, l := range pyLibs {
			if l.id == recv.obj.framework && l.method(ev, f, recv.obj, name, open) {
				return pyValue{}
			}
		}
		ev.callArgs(f, open, depth)
		ev.p.gap(gapUnresolved, f.rel, x.line(open), "라우터의 메서드를 알지 못해요: "+name,
			"secgate 가 모르는 라우터 메서드예요. 이 호출이 더하는 경로는 목록에 없어요.")
		return pyValue{}
	case recv.mod != nil:
		if fv, ok := recv.mod.funcs[name]; ok {
			ev.callArgs(f, open, depth)
			return fv
		}
	case recv.ext != "":
		return ev.call(f, pyValue{ext: recv.ext + "." + name}, open, depth)
	}
	ev.callArgs(f, open, depth)
	return pyValue{}
}

// decorate applies the decorators of a definition.
func (ev *pyEval) decorate(f *pyFile, decorators []span, def pyDef) {
	x := f.x
	type routeDec struct {
		o    *object
		lib  pyLib
		name string
		open int
	}
	var routes []routeDec
	for _, d := range decorators {
		recv, j := pyDotted(x, d.from, d.to)
		parts := strings.Split(recv, ".")
		if len(parts) >= 2 {
			v := f.mod.vars[parts[0]]
			for _, p := range parts[1 : len(parts)-1] {
				v = ev.member(v, p)
			}
			if v.obj != nil {
				for _, l := range pyLibs {
					if l.id == v.obj.framework {
						open := -1
						if x.is(j, "(") {
							open = j
						}
						routes = append(routes, routeDec{o: v.obj, lib: l, name: parts[len(parts)-1], open: open})
					}
				}
				continue
			}
		}
		def.others = append(def.others, x.idents(d)...)
	}
	for _, r := range routes {
		if !r.lib.decorator(ev, f, r.o, r.name, r.open, def) {
			ev.p.gap(gapUnresolved, f.rel, def.line, "라우터의 데코레이터를 알지 못해요: "+r.name,
				"secgate 가 모르는 데코레이터예요. 이 정의가 더하는 경로는 목록에 없어요.")
		}
	}
}

// kwargs reads the keyword arguments of a call: name → span of the value.
func kwargs(x *toks, open int) (positional []span, named map[string]span) {
	named = map[string]span{}
	if open < 0 {
		return nil, named
	}
	for _, a := range x.args(open) {
		if x.ident(a.from, "") && x.is(a.from+1, "=") {
			named[x.t[a.from].s] = span{a.from + 2, a.to}
			continue
		}
		positional = append(positional, a)
	}
	return positional, named
}

// strOf evaluates a span as a string (or strings); a value that is not known is a gap and "{?}".
func (ev *pyEval) strOf(f *pyFile, s span) []string {
	v, _ := ev.expr(f, s.from, s.to, 1)
	if v.isStr && len(v.strs) > 0 {
		return v.strs
	}
	ev.p.gap(gapUnresolved, f.rel, f.x.line(s.from), "경로가 고정된 글자가 아니라 실행해 봐야 알 수 있어요",
		"이 경로는 코드를 실행해야 정해져요. 목록에는 {?} 로 넣었어요. 이 자리의 실제 경로는 규칙 검사에서 빠질 수 있어요.")
	return []string{"{?}"}
}

// paramGuards returns the identifiers of a definition's parameters, with the identifiers of module-level
// aliases they use, one level deep ("CurrentUser = Annotated[User, Depends(get_user)]").
func (ev *pyEval) paramGuards(f *pyFile, def pyDef) []string {
	ids := f.x.idents(def.params)
	out := append([]string(nil), ids...)
	for _, id := range ids {
		out = append(out, f.mod.aliases[id]...)
	}
	return mergeNames(nil, out, def.others)
}

// pyPath writes FastAPI's "{p:path}" and Flask's "<conv:name>" parameters in the inventory's form.
func pyPath(p string) string {
	var b strings.Builder
	for i := 0; i < len(p); i++ {
		c := p[i]
		if c != '<' && c != '{' {
			b.WriteByte(c)
			continue
		}
		closeCh := byte('>')
		if c == '{' {
			closeCh = '}'
		}
		j := strings.IndexByte(p[i:], closeCh)
		if j < 0 {
			b.WriteString(p[i:])
			break
		}
		inner := p[i+1 : i+j]
		conv, name, has := strings.Cut(inner, ":")
		if c == '{' {
			// FastAPI: {name} or {name:path}
			name, conv = conv, name
			if !has {
				name, conv = inner, ""
			}
		} else if !has {
			name, conv = inner, ""
		}
		if conv == "path" {
			b.WriteString("{*" + name + "}")
		} else {
			b.WriteString("{" + name + "}")
		}
		i += j
	}
	return b.String()
}
