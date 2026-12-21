package routes

import (
	"bytes"
	"context"
	"fmt"
	"math"
	"path"
	"sort"
	"strconv"
	"strings"
)

// The JavaScript and TypeScript extractor follows Express and Fastify applications through the module
// system of the tree: require() and import of relative paths, module.exports, exports.name and export. The
// libraries are tables (jsLib) registered by their own files: extract_js_express.go, extract_js_fastify.go.
//
// It is an evaluator of a small part of the language, over the tokens of lex_js.go: bindings (const, let,
// var, assignments), member access and calls, function declarations, function expressions and arrow
// functions, object literals (for module.exports and options), await, new, and the import forms. A function
// is evaluated when the code calls it, with the values of its arguments; a function nobody calls is evaluated
// at the end with its parameters unknown, so routes it registers on a router passed to it are still listed.
// What the evaluator cannot follow is a gap where it is met.
//
// The work stays near linear in the size of the code:
//   - a call that changed nothing outside itself (no router, route or export; no binding of a scope older than
//     the call; nothing cut short) is remembered with the values it was called with, and a call of
//     the same function with the same values while nothing has changed since gets the remembered result instead
//     of evaluating the body again (the same body, run again from the same state, does the same) — else helpers
//     calling helpers a few times each cost the product of their call counts. "Nothing has changed" counts every
//     new value of a binding some function can see (a scope a function was made in, jsEnv.captured), so a
//     function reading a variable that was assigned since is evaluated again;
//   - each evaluation of a body makes its function literals anew, and a function nobody calls makes more when it
//     is evaluated at the end. A literal is evaluated there once per scope content (jsEval.closureKey): the
//     literal made again in a scope holding the same values is the same function. Otherwise a closure that calls
//     the function that made it (a listener that runs its setup again) is made and evaluated without end.

// jsValue is what an expression evaluates to, as far as routing goes.
type jsValue struct {
	obj   *object            // a router, application or Fastify instance
	fn    *jsFunc            // a function
	mod   *jsModule          // a module of the tree (its namespace)
	ext   string             // a value of a package outside the tree: "express", "express.Router", "fastify"
	props map[string]jsValue // an object literal
	route *jsRouteBuilder    // Express app.route(path)
	list  []jsValue          // an array literal
	strs  []string           // string literals (an array of them, or one)
	plug  string             // a plugin of a package outside the tree
	isStr bool
}

func (v jsValue) empty() bool {
	return v.obj == nil && v.fn == nil && v.mod == nil && v.ext == "" && v.props == nil && v.route == nil && v.list == nil && !v.isStr
}

type jsRouteBuilder struct {
	obj  *object
	path string
}

type jsFunc struct {
	file   *jsFile
	name   string
	params []string
	body   span // block body: inside the braces; expression body: the expression
	expr   bool // the body is an expression
	called bool
	env    *jsEnv // where it was defined
}

type jsModule struct {
	file      *jsFile
	exports   map[string]jsValue
	def       jsValue // module.exports or export default
	hasDef    bool
	evaluated bool
	running   bool
}

type jsFile struct {
	rel string
	x   *toks
	mod *jsModule
}

type jsEnv struct {
	vars   map[string]jsValue
	parent *jsEnv
	serial int // order of creation: a scope with a lower serial is older; 0 for a module's scope
	// captured: a function was made in this scope or a scope inside it, so code outside the evaluation that
	// made the scope can read its bindings. A module's scope is captured.
	captured bool
}

func (e *jsEnv) get(name string) (jsValue, bool) {
	for s := e; s != nil; s = s.parent {
		if v, ok := s.vars[name]; ok {
			return v, true
		}
	}
	return jsValue{}, false
}

// jsLib describes one library.
type jsLib struct {
	id       string
	packages []string // module names that bring it
	// construct turns a call of a value of the package ("express", "express.Router", "fastify") into a router.
	construct func(ext string, isNew bool) bool
	// method handles a method call on a router of the library.
	method func(ev *jsEval, o *object, name string, f *jsFile, open int, env *jsEnv) (jsValue, bool)
}

var jsLibs []jsLib

func registerJSLib(l jsLib) { jsLibs = append(jsLibs, l) }

var jsExts = []string{".js", ".mjs", ".cjs", ".jsx", ".ts", ".mts", ".cts", ".tsx"}

func init() {
	registerExtractor(extractor{
		id: "js",
		wants: func(rel string) bool {
			if strings.HasSuffix(rel, ".d.ts") || strings.HasSuffix(rel, ".min.js") {
				return false
			}
			for _, e := range jsExts {
				if strings.HasSuffix(rel, e) {
					return true
				}
			}
			return false
		},
		relevant: func(data []byte) bool {
			for _, m := range []string{"require", "import", "export", "express", "fastify", "Router", ".get(", ".post(", ".use(", ".register("} {
				if bytes.Contains(data, []byte(m)) {
					return true
				}
			}
			return false
		},
		run: runJS,
	})
}

type jsEval struct {
	ctx    context.Context
	p      *project
	files  map[string]*jsFile
	funcs  []*jsFunc
	depth  int
	active map[*jsFunc]bool
	// writes counts the changes other code can see: a new value of a binding of a captured scope, an export
	// written by a function (module.exports.x = …). (An export statement runs only in its module's evaluation,
	// which binds in the module's scope too.) lowWrite is the serial of the oldest scope written since the
	// innermost call began (0 for an export or a module's scope). cuts counts evaluations cut short (recursion,
	// depth).
	writes, cuts int
	lowWrite     int
	envs         int // scopes made
	memo         map[string]jsMemo
	unknown      map[string]*object // the routers unknownReceiver made, by key
}

func (ev *jsEval) newEnv(parent *jsEnv) *jsEnv {
	ev.envs++
	return &jsEnv{vars: map[string]jsValue{}, parent: parent, serial: ev.envs}
}

// capture marks the scopes a function made in e can read.
func capture(e *jsEnv) {
	for ; e != nil && !e.captured; e = e.parent {
		e.captured = true
	}
}

// touch records a change other code can see, in the scope with the serial (0: not a scope).
func (ev *jsEval) touch(serial int) {
	ev.writes++
	ev.lowWrite = min(ev.lowWrite, serial)
}

// bind binds name in scope e.
func (ev *jsEval) bind(e *jsEnv, name string, v jsValue) {
	if e.captured {
		if old, ok := e.vars[name]; !ok || !ev.sameValue(old, v) {
			ev.touch(e.serial)
		}
	}
	e.vars[name] = v
}

// jsState is what a call can change that an evaluation can see. Gaps are not in it: a gap noted again is one
// gap (project.gap), so evaluating again what noted a gap adds nothing.
type jsState struct {
	objects, entries, writes, cuts int
	full                           bool
}

func (ev *jsEval) state() jsState {
	return jsState{len(ev.p.objects), ev.p.entries, ev.writes, ev.cuts, ev.p.full}
}

// jsMemo is the result of a call that changed nothing outside itself, and the state it left.
type jsMemo struct {
	at     jsState
	result jsValue
}

// Bounds of the evaluation.
const (
	maxKeyBytes    = 4096 // a description of values (jsKey); a longer one is not remembered
	maxKeyDepth    = 4    // values nested in values, described
	maxUncalledRun = 256  // evaluations at the end of one function literal, in scopes of different content
)

// jsSite is where a function literal is written.
type jsSite struct {
	file *jsFile
	from int
}

func runJS(ctx context.Context, files []source, p *project) error {
	ev := &jsEval{ctx: ctx, p: p, files: map[string]*jsFile{}, active: map[*jsFunc]bool{}, memo: map[string]jsMemo{}, unknown: map[string]*object{},
		lowWrite: math.MaxInt}
	var order []*jsFile
	for _, f := range files {
		x, ok := lexFile(p, f, lexJS)
		if !ok {
			continue
		}
		jf := &jsFile{rel: f.rel, x: x}
		jf.mod = &jsModule{file: jf, exports: map[string]jsValue{}}
		ev.files[f.rel] = jf
		order = append(order, jf)
	}
	for _, f := range order {
		if err := ctx.Err(); err != nil {
			return err
		}
		ev.module(f)
	}
	// Functions nobody called: evaluate once with unknown parameters, once per literal and scope content.
	seen := map[string]bool{}
	runs := map[jsSite]int{}
	for i := 0; i < len(ev.funcs); i++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		fn := ev.funcs[i]
		if fn.called {
			continue
		}
		if key, ok := ev.closureKey(fn); ok {
			if seen[key] {
				continue
			}
			seen[key] = true
		}
		site := jsSite{fn.file, fn.body.from}
		if runs[site] >= maxUncalledRun { // noted once: the same gap again is one gap
			ev.p.gap(gapLimit, fn.file.rel, fn.file.x.line(fn.body.from), "부르는 곳이 없는 함수를 너무 여러 번 따라가 나머지는 살피지 못했어요",
				fmt.Sprintf("이 함수는 부르는 곳을 찾지 못해 마지막에 따로 따라가는데, 서로 다른 값을 가진 자리에서 %d번 넘게 만들어졌어요. 나머지는 살피지 않았어요.", maxUncalledRun))
			continue
		}
		runs[site]++
		ev.callFunc(fn, nil, fn.file, fn.body.from)
	}
	return nil
}

// closureKey describes a function literal with the content of the scopes it was made in (the module's own
// scope left out: it is one per file). Two literals with the same key evaluate alike.
func (ev *jsEval) closureKey(fn *jsFunc) (string, bool) {
	k := jsKey{content: true}
	fmt.Fprintf(&k.b, "%p:%d", fn.file, fn.body.from)
	if !k.scope(fn.env) {
		return "", false
	}
	return k.b.String(), true
}

// callKey describes a call: the function and the values bound to its parameters.
func (ev *jsEval) callKey(fn *jsFunc, args []jsValue) (string, bool) {
	var k jsKey
	fmt.Fprintf(&k.b, "%p(", fn)
	for i := range fn.params {
		var v jsValue
		if i < len(args) {
			v = args[i]
		}
		if !k.value(v, maxKeyDepth) {
			return "", false
		}
	}
	return k.b.String(), true
}

// sameValue reports whether two values evaluate alike (false when that cannot be told).
func (ev *jsEval) sameValue(a, b jsValue) bool {
	var ka, kb jsKey
	return ka.value(a, maxKeyDepth) && kb.value(b, maxKeyDepth) && ka.b.String() == kb.b.String()
}

// jsKey describes values: values with the same description evaluate alike. Routers, route builders and
// modules are told apart by identity, the rest by content. A function is its literal and its scope: the scope
// itself (content false, for calls: exact), or what the scope holds (content true, for literals made again).
// In content, each scope is described once and then referred to by its number, so functions holding the scope
// they are in (a recursive arrow function, helpers beside each other) are described in the size of the scopes
// they reach, and the description ends.
type jsKey struct {
	b       strings.Builder
	content bool
	scopes  map[*jsEnv]int
}

// scope describes the scopes from e outwards, without the module's.
func (k *jsKey) scope(e *jsEnv) bool {
	k.b.WriteByte('{')
	for ; e != nil && e.parent != nil; e = e.parent {
		if n, ok := k.scopes[e]; ok {
			fmt.Fprintf(&k.b, "#%d", n) // described with its parents
			break
		}
		if k.scopes == nil {
			k.scopes = map[*jsEnv]int{}
		}
		k.scopes[e] = len(k.scopes)
		names := make([]string, 0, len(e.vars))
		for n := range e.vars {
			names = append(names, n)
		}
		sort.Strings(names)
		for _, n := range names {
			k.str(n)
			if !k.value(e.vars[n], maxKeyDepth) {
				return false
			}
		}
		k.b.WriteByte('|')
	}
	k.b.WriteByte('}')
	return true
}

// value describes v, with objects and arrays depth deep. It reports false when the description would be too
// long or too deep.
func (k *jsKey) value(v jsValue, depth int) bool {
	b := &k.b
	if v.obj != nil {
		fmt.Fprintf(b, "o%p", v.obj)
	}
	if v.route != nil {
		fmt.Fprintf(b, "r%p", v.route)
	}
	if v.mod != nil {
		fmt.Fprintf(b, "m%p", v.mod)
	}
	if v.fn != nil {
		fmt.Fprintf(b, "f%p:%d", v.fn.file, v.fn.body.from)
		if !k.content {
			fmt.Fprintf(b, "@%p", v.fn.env)
		} else if !k.scope(v.fn.env) {
			return false
		}
	}
	if v.ext != "" {
		b.WriteByte('e')
		k.str(v.ext)
	}
	if v.plug != "" {
		b.WriteByte('g')
		k.str(v.plug)
	}
	if v.isStr {
		b.WriteByte('s')
	}
	if v.strs != nil {
		b.WriteByte('t')
		for _, s := range v.strs {
			k.str(s)
		}
	}
	if v.props != nil || v.list != nil {
		if depth <= 0 {
			return false
		}
	}
	if v.props != nil {
		names := make([]string, 0, len(v.props))
		for n := range v.props {
			names = append(names, n)
		}
		sort.Strings(names)
		b.WriteString("p{")
		for _, n := range names {
			k.str(n)
			if !k.value(v.props[n], depth-1) {
				return false
			}
		}
		b.WriteByte('}')
	}
	if v.list != nil {
		b.WriteString("l[")
		for _, e := range v.list {
			if !k.value(e, depth-1) {
				return false
			}
		}
		b.WriteByte(']')
	}
	b.WriteByte(';')
	return b.Len() <= maxKeyBytes
}

func (k *jsKey) str(s string) {
	k.b.WriteString(strconv.Itoa(len(s)))
	k.b.WriteByte(':')
	k.b.WriteString(s)
}

// module evaluates a file once and returns its module.
func (ev *jsEval) module(f *jsFile) *jsModule {
	m := f.mod
	if m.evaluated || m.running {
		return m
	}
	m.running = true
	// A module's scope outlives the call that may have made it (a require inside a function), and evaluating
	// that call again does not make it again: it counts as older than every call.
	env := &jsEnv{vars: map[string]jsValue{}, captured: true}
	ev.block(f, span{0, len(f.x.t)}, env, nil)
	m.running, m.evaluated = false, true
	return m
}

// resolve finds the file a relative module specifier names.
func (ev *jsEval) resolve(from *jsFile, spec string) (*jsFile, bool) {
	base := path.Join(path.Dir(from.rel), spec)
	cands := []string{base}
	for _, e := range jsExts {
		cands = append(cands, base+e)
	}
	for _, e := range jsExts {
		cands = append(cands, base+"/index"+e)
	}
	// TypeScript sources imported with the extension of their output ("./users.js" for users.ts).
	if strings.HasSuffix(spec, ".js") {
		stem := strings.TrimSuffix(base, ".js")
		cands = append(cands, stem+".ts", stem+".tsx")
	}
	for _, c := range cands {
		if f, ok := ev.files[c]; ok {
			return f, true
		}
	}
	return nil, false
}

// importValue is the value of require(spec) or of an import's default.
func (ev *jsEval) importValue(f *jsFile, spec string, line int) jsValue {
	if !strings.HasPrefix(spec, ".") && !strings.HasPrefix(spec, "/") {
		return jsValue{ext: strings.TrimPrefix(spec, "node:")}
	}
	target, ok := ev.resolve(f, spec)
	if !ok {
		ev.p.gap(gapUnresolved, f.rel, line, "가져오는 모듈을 찾지 못했어요: "+clean(spec, 120),
			"이 파일이 가져오는 모듈 파일을 트리에서 찾지 못했어요 (살피지 않은 파일이거나 경로가 실행 중에 정해져요). 그 모듈이 만드는 경로는 목록에 없어요.")
		return jsValue{}
	}
	return jsValue{mod: ev.module(target)}
}

// asDefault is what a module stands for when it is used as a value.
func asDefault(v jsValue) jsValue {
	if v.mod != nil {
		if v.mod.hasDef {
			return v.mod.def
		}
		return jsValue{props: v.mod.exports}
	}
	return v
}

// member is v.name.
func (ev *jsEval) member(v jsValue, name string) jsValue {
	switch {
	case v.mod != nil:
		if v.mod.hasDef {
			if d := v.mod.def; d.props != nil {
				return d.props[name]
			}
			if name == "default" {
				return v.mod.def
			}
		}
		return v.mod.exports[name]
	case v.props != nil:
		return v.props[name]
	case v.ext != "":
		return jsValue{ext: v.ext + "." + name}
	}
	return jsValue{}
}

var jsDeclWords = map[string]bool{"const": true, "let": true, "var": true}

// block evaluates the statements of a span in order. fn is the function being evaluated (nil for a module);
// the value of its return statement is returned.
func (ev *jsEval) block(f *jsFile, s span, env *jsEnv, fn *jsFunc) jsValue {
	x := f.x
	var result jsValue
	for i := s.from; i < s.to; {
		if ev.ctx.Err() != nil {
			return result
		}
		t := x.t[i]
		switch {
		case t.k == tIdent && t.s == "import" && !x.is(i+1, "(") && !x.is(i+1, "."):
			i = ev.importStmt(f, i, s.to, env)
			continue
		case t.k == tIdent && t.s == "export":
			i = ev.exportStmt(f, i, s.to, env)
			continue
		case t.k == tIdent && jsDeclWords[t.s]:
			i = ev.declStmt(f, i+1, s.to, env)
			continue
		case t.k == tIdent && (t.s == "function" || t.s == "async" && x.ident(i+1, "function")):
			j := i
			if t.s == "async" {
				j++
			}
			if fnv, end, ok := ev.funcLit(f, j, s.to, env); ok {
				if fnv.fn.name != "" {
					ev.bind(env, fnv.fn.name, fnv)
				}
				i = end
				continue
			}
		case t.k == tIdent && t.s == "class":
			// Classes are passed over: a router built inside a method is met as an unknown "this".
			j := i + 1
			for j < s.to && !x.is(j, "{") {
				j++
			}
			if j < s.to {
				i = x.pair[j] + 1
				continue
			}
		case t.k == tIdent && t.s == "return" && fn != nil:
			v, end := ev.expr(f, i+1, s.to, env, 0)
			if !v.empty() {
				result = v
			}
			i = max(end, i+1)
			continue
		case t.k == tIdent || x.is(i, "(") && i > s.from && x.is(i-1, ";"):
			if t.k == tIdent && jsKeywords[t.s] {
				break
			}
			end := ev.exprStmt(f, i, s.to, env)
			if end > i {
				i = end
				continue
			}
		}
		i++
	}
	return result
}

// jsKeywords never start an expression statement this evaluator cares about.
var jsKeywords = map[string]bool{
	"if": true, "else": true, "for": true, "while": true, "do": true, "switch": true, "case": true, "default": true,
	"try": true, "catch": true, "finally": true, "throw": true, "break": true, "continue": true, "typeof": true,
	"interface": true, "type": true, "enum": true, "declare": true, "namespace": true, "of": true, "in": true,
	"instanceof": true, "void": true, "delete": true, "yield": true, "true": true, "false": true, "null": true,
	"undefined": true, "this": false,
}

// exprStmt evaluates an expression statement, including an assignment, and returns where it ends.
func (ev *jsEval) exprStmt(f *jsFile, i, limit int, env *jsEnv) int {
	x := f.x
	// module.exports = …, module.exports.name = …, exports.name = …
	if x.ident(i, "module") && x.is(i+1, ".") && x.ident(i+2, "exports") {
		if x.is(i+3, "=") {
			v, end := ev.expr(f, i+4, limit, env, 0)
			f.mod.def, f.mod.hasDef = v, true
			ev.touch(0)
			return end
		}
		if x.is(i+3, ".") && x.ident(i+4, "") && x.is(i+5, "=") {
			v, end := ev.expr(f, i+6, limit, env, 0)
			f.mod.exports[x.t[i+4].s] = v
			ev.touch(0)
			return end
		}
	}
	if x.ident(i, "exports") && x.is(i+1, ".") && x.ident(i+2, "") && x.is(i+3, "=") {
		v, end := ev.expr(f, i+4, limit, env, 0)
		f.mod.exports[x.t[i+2].s] = v
		ev.touch(0)
		return end
	}
	if x.ident(i, "") && x.is(i+1, "=") {
		v, end := ev.expr(f, i+2, limit, env, 0)
		ev.assign(env, x.t[i].s, v)
		return end
	}
	_, end := ev.expr(f, i, limit, env, 0)
	return end
}

// assign binds name in the nearest scope that has it, else in env.
func (ev *jsEval) assign(env *jsEnv, name string, v jsValue) {
	for s := env; s != nil; s = s.parent {
		if _, ok := s.vars[name]; ok {
			ev.bind(s, name, v)
			return
		}
	}
	ev.bind(env, name, v)
}

// declStmt reads "NAME = expr", "{ a, b: c } = expr" or "[a, b] = expr", separated by commas.
func (ev *jsEval) declStmt(f *jsFile, i, limit int, env *jsEnv) int {
	x := f.x
	for i < limit {
		switch {
		case x.ident(i, ""):
			name := x.t[i].s
			i++
			if x.is(i, ":") { // a TypeScript annotation
				i = ev.skipType(x, i+1, limit)
			}
			if x.is(i, "=") {
				v, end := ev.expr(f, i+1, limit, env, 0)
				ev.bind(env, name, v)
				i = end
			} else {
				ev.bind(env, name, jsValue{})
			}
		case x.is(i, "{") && x.is(x.pair[i]+1, "="):
			open := i
			v, end := ev.expr(f, x.pair[i]+2, limit, env, 0)
			for _, part := range x.args(open) {
				key, local := "", ""
				if x.ident(part.from, "") {
					key, local = x.t[part.from].s, x.t[part.from].s
				}
				if x.is(part.from+1, ":") && x.ident(part.from+2, "") {
					local = x.t[part.from+2].s
				}
				if key != "" {
					ev.bind(env, local, ev.member(v, key))
				}
			}
			i = end
		default:
			return i
		}
		if !x.is(i, ",") {
			return i
		}
		i++
	}
	return i
}

// skipType skips a TypeScript type annotation up to "=", ",", ";" or ")" of its depth.
func (ev *jsEval) skipType(x *toks, i, limit int) int {
	angle := 0
	for ; i < limit; i++ {
		switch {
		case x.pair[i] > i:
			i = x.pair[i]
		case x.is(i, "<"):
			angle++
		case x.is(i, ">") && angle > 0:
			angle--
		case angle == 0 && (x.is(i, "=") || x.is(i, ",") || x.is(i, ";") || x.is(i, "=>")):
			return i
		case x.pair[i] >= 0 && x.pair[i] < i:
			return i
		}
	}
	return i
}

// importStmt reads the forms of import and binds the names it brings.
func (ev *jsEval) importStmt(f *jsFile, i, limit int, env *jsEnv) int {
	x := f.x
	start := i
	from := -1
	for j := i + 1; j < limit && j < i+4096; j++ {
		if x.str(j) && (x.ident(j-1, "from") || j == i+1) {
			from = j
			break
		}
		if x.pair[j] > j {
			j = x.pair[j]
		}
	}
	if from < 0 {
		return i + 1
	}
	mod := ev.importValue(f, x.t[from].s, x.line(from))
	for j := start + 1; j < from; j++ {
		switch {
		case x.ident(j, "type"):
		case x.is(j, "*") && x.ident(j+1, "as") && x.ident(j+2, ""):
			ev.bind(env, x.t[j+2].s, mod)
			j += 2
		case x.is(j, "{"):
			for _, part := range x.args(j) {
				p := part.from
				if x.ident(p, "type") && x.ident(p+1, "") {
					p++
				}
				if !x.ident(p, "") {
					continue
				}
				key, local := x.t[p].s, x.t[p].s
				if x.ident(p+1, "as") && x.ident(p+2, "") {
					local = x.t[p+2].s
				}
				if key == "default" {
					ev.bind(env, local, asDefault(mod))
				} else {
					ev.bind(env, local, ev.member(mod, key))
				}
			}
			j = x.pair[j]
		case x.ident(j, "") && !x.ident(j, "from"):
			ev.bind(env, x.t[j].s, asDefault(mod))
		}
	}
	return from + 1
}

// exportStmt reads export default, export const/let/var/function, export { … }.
func (ev *jsEval) exportStmt(f *jsFile, i, limit int, env *jsEnv) int {
	x := f.x
	switch {
	case x.ident(i+1, "default"):
		v, end := ev.expr(f, i+2, limit, env, 0)
		f.mod.def, f.mod.hasDef = v, true
		return max(end, i+2)
	case x.ident(i+1, "") && jsDeclWords[x.t[i+1].s]:
		end := ev.declStmt(f, i+2, limit, env)
		for j := i + 2; j < end; j++ {
			if x.ident(j, "") && (x.is(j+1, "=") || x.is(j+1, ":")) && (x.ident(j-1, "") || x.is(j-1, ",")) {
				f.mod.exports[x.t[j].s] = env.vars[x.t[j].s]
			}
		}
		return end
	case x.ident(i+1, "function") || x.ident(i+1, "async") && x.ident(i+2, "function"):
		j := i + 1
		if x.ident(j, "async") {
			j++
		}
		if fnv, end, ok := ev.funcLit(f, j, limit, env); ok {
			if fnv.fn.name != "" {
				ev.bind(env, fnv.fn.name, fnv)
				f.mod.exports[fnv.fn.name] = fnv
			}
			return end
		}
	case x.is(i+1, "{"):
		open := i + 1
		end := x.pair[open] + 1
		if x.ident(end, "from") && x.str(end+1) { // a re-export
			mod := ev.importValue(f, x.t[end+1].s, x.line(end+1))
			for _, part := range x.args(open) {
				if x.ident(part.from, "") {
					key, out := x.t[part.from].s, x.t[part.from].s
					if x.ident(part.from+1, "as") && x.ident(part.from+2, "") {
						out = x.t[part.from+2].s
					}
					f.mod.exports[out] = ev.member(mod, key)
				}
			}
			return end + 2
		}
		for _, part := range x.args(open) {
			if x.ident(part.from, "") {
				key, out := x.t[part.from].s, x.t[part.from].s
				if x.ident(part.from+1, "as") && x.ident(part.from+2, "") {
					out = x.t[part.from+2].s
				}
				v, _ := env.get(key)
				if out == "default" {
					f.mod.def, f.mod.hasDef = v, true
				} else {
					f.mod.exports[out] = v
				}
			}
		}
		return end
	}
	return i + 1
}

// funcLit reads "function name(params) { body }" at i (after any "async").
func (ev *jsEval) funcLit(f *jsFile, i, limit int, env *jsEnv) (jsValue, int, bool) {
	x := f.x
	if !x.ident(i, "function") {
		return jsValue{}, i, false
	}
	j := i + 1
	if x.is(j, "*") {
		j++
	}
	name := ""
	if x.ident(j, "") {
		name = x.t[j].s
		j++
	}
	if x.is(j, "<") { // TypeScript generics
		for j < limit && !x.is(j, "(") {
			j++
		}
	}
	if !x.is(j, "(") {
		return jsValue{}, i, false
	}
	params := ev.params(x, j)
	k := x.pair[j] + 1
	for k < limit && !x.is(k, "{") { // a return type
		if x.pair[k] > k {
			k = x.pair[k]
		}
		k++
	}
	if !x.is(k, "{") {
		return jsValue{}, i, false
	}
	fn := &jsFunc{file: f, name: name, params: params, body: span{k + 1, x.pair[k]}, env: env}
	capture(env)
	ev.funcs = append(ev.funcs, fn)
	return jsValue{fn: fn}, x.pair[k] + 1, true
}

// params lists the names of the parameters in the brackets that open at open (destructured ones as "").
func (ev *jsEval) params(x *toks, open int) []string {
	var out []string
	for _, p := range x.args(open) {
		i := p.from
		for x.ident(i, "public") || x.ident(i, "private") || x.ident(i, "readonly") || x.is(i, "...") {
			i++
		}
		if x.ident(i, "") {
			out = append(out, x.t[i].s)
		} else {
			out = append(out, "")
		}
	}
	return out
}

// arrowAt reads an arrow function at i: "(a, b) => …", "a => …", "async (a) => …".
func (ev *jsEval) arrowAt(f *jsFile, i, limit int, env *jsEnv) (jsValue, int, bool) {
	x := f.x
	if x.ident(i, "async") && (x.is(i+1, "(") || x.ident(i+1, "")) {
		if v, end, ok := ev.arrowAt(f, i+1, limit, env); ok {
			return v, end, ok
		}
	}
	var params []string
	j := -1
	switch {
	case x.ident(i, "") && x.is(i+1, "=>"):
		params, j = []string{x.t[i].s}, i+2
	case x.is(i, "("):
		k := x.pair[i] + 1
		if x.is(k, ":") { // a return type
			k = ev.skipType(x, k+1, limit)
		}
		if !x.is(k, "=>") {
			return jsValue{}, i, false
		}
		params, j = ev.params(x, i), k+1
	default:
		return jsValue{}, i, false
	}
	fn := &jsFunc{file: f, params: params, env: env}
	capture(env)
	if x.is(j, "{") {
		fn.body = span{j + 1, x.pair[j]}
		ev.funcs = append(ev.funcs, fn)
		return jsValue{fn: fn}, x.pair[j] + 1, true
	}
	_, end := ev.skipExpr(f, j, limit)
	fn.body, fn.expr = span{j, end}, true
	ev.funcs = append(ev.funcs, fn)
	return jsValue{fn: fn}, end, true
}

// skipExpr finds the end of an expression without evaluating it: a ",", ";" or closing bracket of its depth.
func (ev *jsEval) skipExpr(f *jsFile, i, limit int) (int, int) {
	x := f.x
	start := i
	for ; i < limit; i++ {
		if x.pair[i] > i {
			i = x.pair[i]
			continue
		}
		if x.pair[i] >= 0 && x.pair[i] < i || x.is(i, ",") || x.is(i, ";") {
			return start, i
		}
		if i > start && x.t[i].line > x.t[i-1].line && !jsContinues(x, i) {
			return start, i
		}
	}
	return start, limit
}

// jsContinues reports whether a token at the start of a line continues the expression of the line before
// (a member access, an operator), as automatic semicolon insertion decides.
func jsContinues(x *toks, i int) bool {
	if x.t[i].k == tPunct {
		switch x.t[i].s {
		case ".", "?.", "+", "-", "*", "/", "%", "&&", "||", "?", ":", "==", "!=", "<", ">", "<=", ">=", "|", "&", "^", "=>", "??":
			return true
		}
	}
	if p := x.t[i-1]; p.k == tPunct {
		switch p.s {
		case "=", ",", "(", "[", "{", ".", "?.", "+", "-", "*", "/", "&&", "||", "?", ":", "=>", "!", "??":
			return true
		}
	}
	return false
}

// expr evaluates the expression at i and returns its value and where it ends. Only the first operand of an
// operator is evaluated as a value; calls in the rest are still performed.
func (ev *jsEval) expr(f *jsFile, i, limit int, env *jsEnv, depth int) (jsValue, int) {
	x := f.x
	if depth > maxExprDepth {
		ev.cuts++
		ev.p.gap(gapUnresolved, f.rel, x.line(i), "식이 너무 깊게 겹쳐 있어요", "이 식이 더하는 경로는 목록에 없어요.")
		return jsValue{}, limit
	}
	v, end := ev.unary(f, i, limit, env, depth)
	// The rest of the expression: operators and their operands (calls in them are performed).
	for end < limit && !(x.is(end, ",") || x.is(end, ";") || x.pair[end] >= 0 && x.pair[end] < end) {
		if x.t[end].line > x.t[end-1].line && !jsContinues(x, end) {
			break
		}
		if x.t[end].k == tPunct && x.pair[end] < 0 {
			_, next := ev.unary(f, end+1, limit, env, depth+1)
			end = max(next, end+1)
			continue
		}
		if x.ident(end, "as") || x.ident(end, "satisfies") { // TypeScript
			end = ev.skipType(x, end+1, limit)
			continue
		}
		break
	}
	return v, end
}

// unary evaluates a primary expression with its prefixes and postfixes.
func (ev *jsEval) unary(f *jsFile, i, limit int, env *jsEnv, depth int) (jsValue, int) {
	x := f.x
	if i >= limit {
		return jsValue{}, limit
	}
	for x.ident(i, "await") || x.ident(i, "void") || x.ident(i, "typeof") || x.is(i, "!") || x.is(i, "...") {
		i++
	}
	isNew := false
	if x.ident(i, "new") {
		isNew = true
		i++
	}
	var v jsValue
	end := i + 1
	switch {
	case i >= limit:
		return jsValue{}, limit
	case x.ident(i, "function") || x.ident(i, "async") && x.ident(i+1, "function"):
		j := i
		if x.ident(j, "async") {
			j++
		}
		fv, e, ok := ev.funcLit(f, j, limit, env)
		if !ok {
			return jsValue{}, i + 1
		}
		v, end = fv, e
	case x.ident(i, "async") || x.is(i, "(") || x.ident(i, "") && x.is(i+1, "=>"):
		if fv, e, ok := ev.arrowAt(f, i, limit, env); ok {
			return fv, e
		}
		if x.is(i, "(") {
			inner, _ := ev.expr(f, i+1, x.pair[i], env, depth+1)
			v, end = inner, x.pair[i]+1
		} else {
			v, _ = env.get(x.t[i].s)
		}
	case x.ident(i, "require") && x.is(i+1, "(") && x.str(i+2) && x.pair[i+1] == i+3:
		v, end = ev.importValue(f, x.t[i+2].s, x.line(i)), i+4
	case x.ident(i, "import") && x.is(i+1, "("):
		ev.p.gap(gapUnresolved, f.rel, x.line(i), "동적으로 가져오는 모듈은 따라가지 못해요",
			"import(…) 로 가져오는 모듈은 secgate 가 따라가지 않아요. 그 모듈이 만드는 경로는 목록에 없어요.")
		v, end = jsValue{}, x.pair[i+1]+1
	case x.ident(i, ""):
		v, _ = env.get(x.t[i].s)
		if v.empty() && x.t[i].s == "this" {
			v = jsValue{}
		}
	case x.t[i].k == tStr && !x.t[i].interp && !x.t[i].regex:
		v = jsValue{isStr: true, strs: []string{x.t[i].s}}
	case x.is(i, "["):
		var list []jsValue
		var strs []string
		allStr := true
		for _, part := range x.args(i) {
			e, _ := ev.expr(f, part.from, part.to, env, depth+1)
			list = append(list, e)
			if e.isStr {
				strs = append(strs, e.strs...)
			} else {
				allStr = false
			}
		}
		v, end = jsValue{list: list}, x.pair[i]+1
		if allStr && len(strs) > 0 {
			v.isStr, v.strs = true, strs
		}
	case x.is(i, "{"):
		props := map[string]jsValue{}
		for _, part := range x.args(i) {
			p := part.from
			switch {
			case x.ident(p, "") && p+1 == part.to:
				props[x.t[p].s], _ = env.get(x.t[p].s)
			case (x.ident(p, "") || x.str(p)) && x.is(p+1, ":"):
				props[x.t[p].s], _ = ev.expr(f, p+2, part.to, env, depth+1)
			case x.ident(p, "") && x.is(p+1, "("): // a method
				if fn, _, ok := ev.arrowAt(f, p+1, part.to, env); ok {
					props[x.t[p].s] = fn
				}
			default:
				ev.expr(f, p, part.to, env, depth+1)
			}
		}
		v, end = jsValue{props: props}, x.pair[i]+1
	default:
		if x.pair[i] > i {
			end = x.pair[i] + 1
		}
	}
	return ev.postfix(f, v, i, end, limit, env, depth, isNew)
}

// postfix applies member accesses and calls.
func (ev *jsEval) postfix(f *jsFile, v jsValue, start, i, limit int, env *jsEnv, depth int, isNew bool) (jsValue, int) {
	x := f.x
	for i < limit {
		switch {
		case (x.is(i, ".") || x.is(i, "?.")) && x.ident(i+1, ""):
			name := x.t[i+1].s
			if x.is(i+2, "(") || x.is(i+2, "?.") && x.is(i+3, "(") {
				open := i + 2
				if x.is(open, "?.") {
					open++
				}
				v = ev.method(f, v, name, open, env, depth, start)
				i = x.pair[open] + 1
				continue
			}
			v = ev.member(v, name)
			i += 2
		case x.is(i, "!"): // a TypeScript non-null assertion
			i++
		case x.is(i, "<") && x.ident(i+1, "") && x.is(i+2, ">") && x.is(i+3, "("): // a type argument
			i += 3
		case x.is(i, "("):
			v = ev.callValue(f, v, i, env, depth, isNew)
			isNew = false
			i = x.pair[i] + 1
		case x.is(i, "[") && x.pair[i] > i:
			inner, _ := ev.expr(f, i+1, x.pair[i], env, depth+1)
			if inner.isStr && len(inner.strs) == 1 {
				v = ev.member(v, inner.strs[0])
			} else {
				v = jsValue{}
			}
			i = x.pair[i] + 1
		default:
			if isNew && v.ext != "" {
				v = ev.construct(f, v, i, true)
			}
			return v, i
		}
	}
	return v, i
}

// construct makes a router of a package value, when a library knows it.
func (ev *jsEval) construct(f *jsFile, v jsValue, at int, isNew bool) jsValue {
	for _, l := range jsLibs {
		for _, p := range l.packages {
			if v.ext == p || strings.HasPrefix(v.ext, p+".") {
				if l.construct(strings.Replace(v.ext, p, l.id, 1), isNew) {
					return jsValue{obj: ev.p.newObject(l.id, v.ext, f.rel, f.x.line(at))}
				}
			}
		}
	}
	return jsValue{}
}

// callValue calls v with the arguments in the brackets at open.
func (ev *jsEval) callValue(f *jsFile, v jsValue, open int, env *jsEnv, depth int, isNew bool) jsValue {
	x := f.x
	v = asDefault(v)
	switch {
	case v.ext != "":
		if c := ev.construct(f, v, open, isNew); !c.empty() {
			ev.evalArgs(f, open, env, depth, false, "")
			return c
		}
		ev.evalArgs(f, open, env, depth, true, v.ext)
		return jsValue{ext: v.ext + "()"}
	case v.fn != nil:
		args := ev.evalArgs(f, open, env, depth, false, "")
		return ev.callFunc(v.fn, args, f, open)
	}
	ev.evalArgs(f, open, env, depth, false, "")
	_ = x
	return jsValue{}
}

// evalArgs evaluates the arguments of a call. When the callee is not followed (warn), a router among them is a
// gap: the callee may add routes to it.
func (ev *jsEval) evalArgs(f *jsFile, open int, env *jsEnv, depth int, warn bool, callee string) []jsValue {
	x := f.x
	var out []jsValue
	for _, a := range x.args(open) {
		v, _ := ev.expr(f, a.from, a.to, env, depth+1)
		if warn && v.obj != nil {
			ev.p.gap(gapUnresolved, f.rel, x.line(a.from), "라우터를 따라가지 못하는 함수에 넘겼어요: "+clean(callee, 80),
				"이 함수는 저장소 밖에 있거나 secgate 가 따라가지 못해요. 이 함수가 라우터에 경로를 더한다면 그 경로는 목록에 없어요.")
		}
		out = append(out, v)
	}
	return out
}

// callFunc evaluates a function of the tree with argument values.
func (ev *jsEval) callFunc(fn *jsFunc, args []jsValue, at *jsFile, pos int) jsValue {
	fn.called = true
	if ev.active[fn] || ev.depth >= maxCallDepth {
		ev.cuts++
		ev.p.gap(gapUnresolved, at.rel, at.x.line(pos), "함수가 자기 자신을 부르거나 너무 깊이 불려 끝까지 따라가지 못했어요",
			"이 호출이 더하는 경로는 목록에 없어요.")
		return jsValue{}
	}
	key, remember := ev.callKey(fn, args)
	if remember {
		if m, ok := ev.memo[key]; ok && m.at == ev.state() {
			return m.result
		}
	}
	ev.active[fn] = true
	ev.depth++
	defer func() { ev.active[fn] = false; ev.depth-- }()
	before, first, outerLow := ev.state(), ev.envs+1, ev.lowWrite
	ev.lowWrite = math.MaxInt
	result := ev.evalCall(fn, args)
	low := ev.lowWrite
	ev.lowWrite = min(outerLow, low)
	// Only the call's own scopes changed: evaluated again from the state it left, it does the same.
	after := ev.state()
	if remember && low >= first && after.objects == before.objects && after.entries == before.entries &&
		after.cuts == before.cuts && after.full == before.full && ev.ctx.Err() == nil {
		ev.memo[key] = jsMemo{at: after, result: result}
	}
	return result
}

// evalCall evaluates the body of a function with argument values.
func (ev *jsEval) evalCall(fn *jsFunc, args []jsValue) jsValue {
	env := ev.newEnv(fn.env)
	for k, name := range fn.params {
		if name == "" {
			continue
		}
		if k < len(args) {
			ev.bind(env, name, args[k])
		} else {
			ev.bind(env, name, jsValue{})
		}
	}
	if fn.expr {
		v, _ := ev.expr(fn.file, fn.body.from, fn.body.to, env, 0)
		return v
	}
	return ev.block(fn.file, fn.body, env, fn)
}

// method evaluates recv.name(args).
func (ev *jsEval) method(f *jsFile, recv jsValue, name string, open int, env *jsEnv, depth int, start int) jsValue {
	x := f.x
	recv = asDefault(recv)
	switch {
	case recv.obj != nil:
		for _, l := range jsLibs {
			if l.id == recv.obj.framework {
				if v, ok := l.method(ev, recv.obj, name, f, open, env); ok {
					return v
				}
			}
		}
		ev.evalArgs(f, open, env, depth, false, "")
		ev.p.gap(gapUnresolved, f.rel, x.line(open), "라우터의 메서드를 알지 못해요: "+name,
			"secgate 가 모르는 라우터 메서드예요. 이 호출이 더하는 경로는 목록에 없어요.")
		return jsValue{}
	case recv.route != nil:
		return expressRouteBuilder(ev, recv.route, name, f, open, env)
	case recv.ext != "":
		mv := jsValue{ext: recv.ext + "." + name}
		if c := ev.construct(f, mv, open, false); !c.empty() {
			ev.evalArgs(f, open, env, depth, false, "")
			return c
		}
		ev.evalArgs(f, open, env, depth, true, mv.ext)
		return jsValue{ext: mv.ext + "()"}
	case recv.mod != nil || recv.props != nil:
		return ev.callValue(f, ev.member(recv, name), open, env, depth, false)
	}
	// An unknown receiver. A route registration on it is listed under a router of its own, and a gap.
	if v, ok := ev.unknownReceiver(f, name, open, env, start); ok {
		return v
	}
	ev.evalArgs(f, open, env, depth, false, "")
	return jsValue{}
}

// unknownReceiver handles recv.get('/path', …) and the like on a value the evaluator does not know.
func (ev *jsEval) unknownReceiver(f *jsFile, name string, open int, env *jsEnv, start int) (jsValue, bool) {
	x := f.x
	args := x.args(open)
	if len(args) < 2 {
		return jsValue{}, false
	}
	first, ok := args[0].single()
	if !ok || !x.str(first) || !strings.HasPrefix(x.t[first].s, "/") {
		return jsValue{}, false
	}
	var lib *jsLib
	for k := range jsLibs {
		if jsLibs[k].id == "express" {
			lib = &jsLibs[k]
		}
	}
	if lib == nil || !expressVerb(name) {
		return jsValue{}, false
	}
	key := "unknown:" + f.rel + ":" + x.t[start].s
	o := ev.unknown[key]
	if o == nil {
		n := len(ev.p.objects)
		o = ev.p.newObject("js", key, f.rel, x.line(start))
		if len(ev.p.objects) > n { // recorded
			ev.unknown[key] = o
		}
		ev.p.gap(gapUnresolved, f.rel, x.line(start), "라우터가 어디서 오는지 따라가지 못했어요: "+clean(x.t[start].s, 60),
			"이 값에 경로를 더하는데, 그 값이 어떤 라우터인지 secgate 가 알아내지 못했어요. 더한 경로는 목록에 넣었지만, 그 앞에 붙는 접두사와 미들웨어는 알 수 없어요.")
	}
	return lib.method(ev, o, name, f, open, env)
}
