package routes

import (
	"bytes"
	"context"
	"strings"
)

// The axum extractor (axum 0.8; sources read at tag axum-v0.8.4, see the package documentation for lines).
//
// An axum Router is a value: every method takes the router and returns a new one. A binding ("let app =
// Router::new()…"), a function that returns a Router, and a router passed to a function as a parameter are
// followed; every step of a method chain becomes an entry of a new object that first mounts the value it
// starts from, so a router used in two places keeps the layers each place gives it and no other.
//
//	.route(path, method_router)     routes, one per method; get/post/…/any/on(MethodFilter::…, h)
//	.nest(path, router)             the router's routes under path (path_router.rs path_for_nested_route:
//	                                "/api" + "/" is "/api", otherwise prefix + path)
//	.merge(router)                  the router's routes as they are
//	.layer(x) / .route_layer(x)     the names in x on every route added before it — only those
//	                                (docs/routing/layer.md: "only applied to existing routes")
//	.nest_service(path, s)          one route for any method at path/{*rest}
//	.route_service(path, s)         one route for any method at path
//	.fallback(h) / .fallback_service any method at /{*fallback} below the router
//
// The names on a route's chain are those of its layers, of the method router's own layers, and the
// identifiers in the parameters of its handler function (its extractors, such as an authenticated-user type).
// A handler is found by its name among the functions of the crate; when several functions have the name,
// only identifiers all of them share count.
//
// Paths of axum 0.7 (":id", "*rest") are read as the 0.8 forms ("{id}", "{*rest}").

func init() {
	registerFramework(framework{id: "axum", ecosystem: "cargo", packages: []string{"axum"}, extractor: true})
	registerExtractor(extractor{
		id:    "axum",
		wants: func(rel string) bool { return strings.HasSuffix(rel, ".rs") },
		relevant: func(data []byte) bool {
			return bytes.Contains(data, []byte("fn ")) || bytes.Contains(data, []byte("Router"))
		},
		run: runAxum,
	})
}

const axumFramework = "axum"

// Bounds of the evaluation.
const (
	maxCallDepth = 16
	maxExprDepth = 64
)

type rsFile struct {
	rel    string
	x      *toks
	mod    []string          // module path of the file ("src/api/users.rs" → api, users)
	consts map[string]string // const NAME: &str = "…";
	used   map[int]bool      // token indices of router methods the evaluation consumed
}

type rsFn struct {
	file          *rsFile
	name          string
	params        span
	body          span // the tokens between the braces
	returnsRouter bool
	routerParams  []string // names of parameters whose type mentions Router
	paramIdents   []string
}

type axumEval struct {
	ctx    context.Context
	p      *project
	files  []*rsFile
	fns    map[string][]*rsFn
	memo   map[*rsFn]*object
	active map[*rsFn]bool
	called map[*rsFn]bool
	depth  int
}

func runAxum(ctx context.Context, files []source, p *project) error {
	a := &axumEval{ctx: ctx, p: p, fns: map[string][]*rsFn{}, memo: map[*rsFn]*object{}, active: map[*rsFn]bool{}, called: map[*rsFn]bool{}}
	for _, f := range files {
		x, ok := lexFile(p, f, lexRust)
		if !ok {
			continue
		}
		rf := &rsFile{rel: f.rel, x: x, mod: rustModule(f.rel), consts: map[string]string{}, used: map[int]bool{}}
		a.files = append(a.files, rf)
		a.index(rf)
	}
	// Functions that do not return a router (main, a server set-up) are run first; what they build and do
	// not hand to another router is served as it is. Router functions nobody called are run last.
	for _, f := range a.files {
		for _, fn := range a.fnsOf(f) {
			if err := ctx.Err(); err != nil {
				return err
			}
			if !fn.returnsRouter && len(fn.routerParams) == 0 {
				a.evalBody(fn, map[string]*object{})
			}
		}
	}
	for _, f := range a.files {
		for _, fn := range a.fnsOf(f) {
			if (fn.returnsRouter || len(fn.routerParams) > 0) && !a.called[fn] {
				a.callFn(fn, nil, fn.file, 0)
			}
		}
	}
	for _, f := range a.files {
		a.unconsumed(f)
	}
	return nil
}

func (a *axumEval) fnsOf(f *rsFile) []*rsFn {
	var out []*rsFn
	for _, list := range a.fns {
		for _, fn := range list {
			if fn.file == f {
				out = append(out, fn)
			}
		}
	}
	// Source order, so that results do not depend on map order.
	for i := 1; i < len(out); i++ {
		for j := i; j > 0 && out[j].body.from < out[j-1].body.from; j-- {
			out[j], out[j-1] = out[j-1], out[j]
		}
	}
	return out
}

// rustModule derives a file's module path from its place: src/lib.rs and src/main.rs are the crate root,
// mod.rs stands for its folder.
func rustModule(rel string) []string {
	parts := strings.Split(strings.TrimSuffix(rel, ".rs"), "/")
	for i, p := range parts {
		if p == "src" {
			parts = parts[i+1:]
			break
		}
	}
	if n := len(parts); n > 0 && (parts[n-1] == "mod" || parts[n-1] == "lib" || parts[n-1] == "main") {
		parts = parts[:n-1]
	}
	return parts
}

// index finds the functions and string constants of a file.
func (a *axumEval) index(f *rsFile) {
	x := f.x
	for i := 0; i < len(x.t); i++ {
		if x.ident(i, "const") || x.ident(i, "static") {
			// const NAME: &str = "…";
			if x.ident(i+1, "") && x.is(i+2, ":") {
				for j := i + 3; j < len(x.t) && j < i+12; j++ {
					if x.is(j, "=") {
						if x.str(j+1) && x.is(j+2, ";") {
							f.consts[x.t[i+1].s] = x.t[j+1].s
						}
						break
					}
				}
			}
		}
		if !x.ident(i, "fn") || !x.ident(i+1, "") {
			continue
		}
		fn := &rsFn{file: f, name: x.t[i+1].s}
		j := i + 2
		if x.is(j, "<") { // generics: up to the matching '>' (angle brackets are not paired by newToks)
			depth := 0
			for ; j < len(x.t); j++ {
				if x.is(j, "<") {
					depth++
				} else if x.is(j, ">") {
					depth--
					if depth == 0 {
						j++
						break
					}
				} else if x.is(j, "->") || x.is(j, "(") && depth == 0 {
					break
				}
			}
		}
		if !x.is(j, "(") {
			continue
		}
		fn.params = span{j + 1, x.pair[j]}
		j = x.pair[j] + 1
		retFrom := -1
		for ; j < len(x.t); j++ {
			if x.is(j, "->") {
				retFrom = j + 1
				continue
			}
			if x.is(j, "{") || x.is(j, ";") {
				break
			}
			if x.pair[j] > j {
				j = x.pair[j]
			}
		}
		if !x.is(j, "{") {
			continue // a declaration without a body
		}
		if retFrom >= 0 {
			for k := retFrom; k < j; k++ {
				if x.ident(k, "Router") {
					fn.returnsRouter = true
				}
			}
		}
		fn.body = span{j + 1, x.pair[j]}
		fn.paramIdents = x.idents(fn.params)
		for _, p := range x.args(fn.params.from - 1) {
			colon := -1
			for k := p.from; k < p.to; k++ {
				if x.is(k, ":") {
					colon = k
					break
				}
			}
			if colon < 0 {
				continue
			}
			typeHasRouter := false
			for k := colon + 1; k < p.to; k++ {
				if x.ident(k, "Router") {
					typeHasRouter = true
				}
			}
			name := ""
			for k := p.from; k < colon; k++ {
				if x.ident(k, "") && x.t[k].s != "mut" {
					name = x.t[k].s
					break
				}
			}
			if typeHasRouter && name != "" {
				fn.routerParams = append(fn.routerParams, name)
			}
		}
		a.fns[fn.name] = append(a.fns[fn.name], fn)
	}
}

// callFn evaluates a router function. args are the routers passed for its router parameters, in order; a
// parameter without one is a fresh, empty router. Functions without router parameters are evaluated once.
func (a *axumEval) callFn(fn *rsFn, args []*object, at *rsFile, line int) *object {
	a.called[fn] = true
	if len(fn.routerParams) == 0 {
		if o, ok := a.memo[fn]; ok {
			return o
		}
	}
	if a.active[fn] || a.depth >= maxCallDepth {
		a.p.gap(gapUnresolved, at.rel, line, "라우터 함수가 자기 자신을 부르거나 너무 깊이 불려 끝까지 따라가지 못했어요: "+fn.name,
			"이 호출이 만드는 라우터의 경로는 목록에 없어요.")
		return nil
	}
	a.active[fn] = true
	a.depth++
	defer func() { a.active[fn] = false; a.depth-- }()
	env := map[string]*object{}
	for i, name := range fn.routerParams {
		if i < len(args) && args[i] != nil {
			env[name] = args[i]
		} else {
			env[name] = a.p.newObject(axumFramework, name, fn.file.rel, fn.file.x.line(fn.body.from))
		}
	}
	result := a.evalBody(fn, env)
	if result == nil && fn.returnsRouter {
		a.p.gap(gapUnresolved, fn.file.rel, fn.file.x.line(fn.body.from), "라우터를 돌려주는 함수의 결과를 따라가지 못했어요: "+fn.name,
			"이 함수가 돌려주는 라우터를 secgate 가 이해하는 모양으로 읽지 못했어요. 이 함수가 만드는 경로가 목록에서 빠졌을 수 있어요.")
	}
	if len(fn.routerParams) == 0 {
		a.memo[fn] = result
	}
	return result
}

// evalBody walks a function body in order: bindings and assignments of router values, return statements,
// router chains written anywhere, and the tail expression. It returns the router the function returns.
func (a *axumEval) evalBody(fn *rsFn, env map[string]*object) *object {
	f, x := fn.file, fn.file.x
	var result *object
	body := fn.body
	tail := a.tail(x, body)
	for i := body.from; i < tail.from; i++ {
		if a.ctx.Err() != nil {
			return result
		}
		switch {
		case x.ident(i, "let"):
			j := i + 1
			if x.ident(j, "mut") {
				j++
			}
			if !x.ident(j, "") {
				continue
			}
			name := x.t[j].s
			eq, end := a.statement(x, j+1, body.to)
			if eq < 0 {
				continue
			}
			if o := a.expr(f, span{eq + 1, end}, env, 0); o != nil {
				env[name] = o
			} else {
				delete(env, name)
			}
			i = end
		case x.ident(i, "") && x.is(i+1, "=") && env[x.t[i].s] != nil && !x.is(i-1, "."):
			_, end := a.statement(x, i+1, body.to)
			if o := a.expr(f, span{i + 2, end}, env, 0); o != nil {
				env[x.t[i].s] = o
			}
			i = end
		case x.ident(i, "return"):
			_, end := a.statement(x, i+1, body.to)
			if o := a.expr(f, span{i + 1, end}, env, 0); o != nil {
				result = o
			}
			i = end
		case a.routerNewAt(x, i) >= 0:
			end := a.exprEnd(x, i, body.to)
			a.expr(f, span{i, end}, env, 0)
			i = end - 1
		}
	}
	if !tail.empty() {
		if o := a.expr(f, tail, env, 0); o != nil {
			result = o
		}
	}
	return result
}

// statement finds the "=" of a binding (or -1) and the end of the statement: the ";" at the same depth, or
// the end of the enclosing block.
func (a *axumEval) statement(x *toks, from, limit int) (eq, end int) {
	eq = -1
	for i := from; i < limit; i++ {
		if x.pair[i] > i {
			i = x.pair[i]
			continue
		}
		if x.pair[i] >= 0 && x.pair[i] < i { // a closing bracket of an enclosing block
			return eq, i
		}
		if x.is(i, "=") && eq < 0 {
			eq = i
		}
		if x.is(i, ";") {
			return eq, i
		}
	}
	return eq, limit
}

// exprEnd finds where an expression that starts at from ends: at a ",", ";" or "=>" of its depth, or at
// the closing bracket that encloses it.
func (a *axumEval) exprEnd(x *toks, from, limit int) int {
	for i := from; i < limit; i++ {
		if x.pair[i] > i {
			i = x.pair[i]
			continue
		}
		if x.pair[i] >= 0 && x.pair[i] < i {
			return i
		}
		if x.is(i, ",") || x.is(i, ";") || x.is(i, "=>") {
			return i
		}
	}
	return limit
}

// tail returns the tail expression of a block: the tokens after the last statement, when they do not end
// with a semicolon.
func (a *axumEval) tail(x *toks, body span) span {
	start := body.from
	for i := body.from; i < body.to; i++ {
		if x.pair[i] > i {
			closeAt := x.pair[i]
			// A block statement (if, for, while, loop, match, unsafe, a bare block) ends at its brace unless
			// the expression goes on.
			if x.is(i, "{") && !x.is(closeAt+1, ".") && !x.is(closeAt+1, "?") && !x.ident(closeAt+1, "else") && !x.ident(closeAt+1, "as") && a.blockStatement(x, start, i) {
				start = closeAt + 1
			}
			i = closeAt
			continue
		}
		if x.is(i, ";") {
			start = i + 1
		}
	}
	return span{start, body.to}
}

func (a *axumEval) blockStatement(x *toks, start, brace int) bool {
	if start == brace {
		return true
	}
	switch {
	case x.ident(start, "if"), x.ident(start, "for"), x.ident(start, "while"), x.ident(start, "loop"), x.ident(start, "match"), x.ident(start, "unsafe"):
		return true
	}
	return false
}

// routerNewAt recognises "Router::new()" (with any path before it, a turbofish, or "default" for "new") at
// index i and returns the index after it, or -1.
func (a *axumEval) routerNewAt(x *toks, i int) int {
	if x.is(i-1, "::") || !x.ident(i, "") {
		return -1 // not the first segment of a path
	}
	segs, j := pathAt(x, i)
	n := len(segs)
	if n >= 1 && segs[n-1] == "Router" && x.is(j, "::") && x.is(j+1, "<") {
		depth := 0
		for j++; j < len(x.t); j++ {
			if x.is(j, "<") {
				depth++
			} else if x.is(j, ">") {
				depth--
				if depth == 0 {
					j++
					break
				}
			}
		}
		if x.is(j, "::") && (x.ident(j+1, "new") || x.ident(j+1, "default")) {
			segs, n, j = append(segs, x.t[j+1].s), n+1, j+2
		}
	}
	if n >= 2 && segs[n-2] == "Router" && (segs[n-1] == "new" || segs[n-1] == "default") && x.is(j, "(") && x.pair[j] == j+1 {
		return j + 2
	}
	return -1
}

// pathAt reads a path "a::b::c" at i. It returns the segments and the index after it.
func pathAt(x *toks, i int) ([]string, int) {
	var segs []string
	for x.ident(i, "") {
		segs = append(segs, x.t[i].s)
		if x.is(i+1, "::") && x.ident(i+2, "") {
			i += 2
			continue
		}
		i++
		break
	}
	return segs, i
}

// routerMethods are the methods of Router this extractor understands; others (with_state, into_make_service,
// clone, …) leave the routes as they are.
var routerMethods = map[string]bool{
	"route": true, "nest": true, "merge": true, "layer": true, "route_layer": true, "nest_service": true,
	"route_service": true, "fallback": true, "fallback_service": true,
}

// expr evaluates an expression that may be a router.
func (a *axumEval) expr(f *rsFile, s span, env map[string]*object, depth int) *object {
	x := f.x
	if depth > maxExprDepth {
		a.p.gap(gapUnresolved, f.rel, x.line(s.from), "라우터 식이 너무 깊게 겹쳐 있어요", "이 식이 만드는 경로는 목록에 없어요.")
		return nil
	}
	i := s.from
	for x.is(i, "&") || x.ident(i, "mut") || x.ident(i, "move") {
		i++
	}
	var base *object
	line := x.line(i)
	switch {
	case a.routerNewAt(x, i) >= 0:
		base = a.p.newObject(axumFramework, "Router", f.rel, line)
		i = a.routerNewAt(x, i)
	case x.ident(i, ""):
		segs, j := pathAt(x, i)
		if j < s.to && x.is(j, "::") && x.is(j+1, "<") { // a turbofish on a call
			for j++; j < s.to && !x.is(j, "("); j++ {
			}
		}
		switch {
		case len(segs) == 1 && env[segs[0]] != nil && !x.is(j, "("):
			base = env[segs[0]]
			i = j
		case x.is(j, "("):
			base = a.call(f, segs, j, env, depth)
			if base == nil && !a.knownFn(segs) {
				return a.unknownBase(f, s, j, env, depth)
			}
			i = x.pair[j] + 1
		default:
			return a.unknownBase(f, s, j, env, depth)
		}
	default:
		return nil
	}
	if base == nil {
		return nil
	}
	return a.chain(f, base, i, s.to, env, depth)
}

// knownFn reports whether a path names a router function of the crate.
func (a *axumEval) knownFn(segs []string) bool {
	for _, fn := range a.fns[segs[len(segs)-1]] {
		if fn.returnsRouter || len(fn.routerParams) > 0 {
			return true
		}
	}
	return false
}

// unknownBase handles a chain that starts from something this extractor cannot follow (a method of some
// value, a parameter of an unknown type). If the chain goes on with router methods, its routes are still
// listed, under a fresh router, and the start is a gap.
func (a *axumEval) unknownBase(f *rsFile, s span, i int, env map[string]*object, depth int) *object {
	x := f.x
	// Skip to the first ".route(" or similar method of this expression.
	for j := i; j < s.to; j++ {
		if x.pair[j] > j {
			j = x.pair[j]
			continue
		}
		if x.is(j, ".") && x.ident(j+1, "") && routerMethods[x.t[j+1].s] && x.is(j+2, "(") {
			if !strings.HasPrefix(x.t[j+1].s, "route") && !strings.HasPrefix(x.t[j+1].s, "nest") {
				return nil
			}
			a.p.gap(gapUnresolved, f.rel, x.line(s.from), "라우터가 어디서 오는지 따라가지 못했어요",
				"이 식은 secgate 가 따라가지 못하는 값에 경로를 더해요. 더한 경로는 목록에 넣었지만, 그 앞에 붙는 접두사·레이어와 그 값이 원래 가진 경로는 알 수 없어요.")
			base := a.p.newObject(axumFramework, "?", f.rel, x.line(s.from))
			return a.chainFrom(f, base, j, s.to, env, depth)
		}
	}
	return nil
}

// chain applies the router methods that follow index i to a copy of base.
func (a *axumEval) chain(f *rsFile, base *object, i, end int, env map[string]*object, depth int) *object {
	x := f.x
	if !(x.is(i, ".") && x.ident(i+1, "") && x.is(i+2, "(")) {
		return base
	}
	o := a.p.newObject(axumFramework, base.name, f.rel, x.line(i))
	a.p.add(o, entry{kind: eMount, child: base, file: f.rel, line: x.line(i)})
	return a.chainFrom(f, o, i, end, env, depth)
}

func (a *axumEval) chainFrom(f *rsFile, o *object, i, end int, env map[string]*object, depth int) *object {
	x := f.x
	for i < end {
		switch {
		case x.is(i, "?"):
			i++
			continue
		case x.is(i, ".") && x.ident(i+1, "await"):
			i += 2
			continue
		}
		if !(x.is(i, ".") && x.ident(i+1, "") && x.is(i+2, "(")) {
			break
		}
		name, open := x.t[i+1].s, i+2
		args := x.args(open)
		line := x.line(i + 1)
		f.used[i+1] = true
		switch name {
		case "route", "route_service":
			if len(args) != 2 {
				a.p.gap(gapUnresolved, f.rel, line, "."+name+"(…) 의 인자를 읽지 못했어요", "이 호출이 더하는 경로는 목록에 없어요.")
				break
			}
			p, ok := a.pathArg(f, args[0])
			if !ok {
				p = "{?}"
			}
			if name == "route_service" {
				a.p.add(o, entry{kind: eRoute, route: routeDecl{methods: []string{"*"}, path: p, handler: "service", guards: x.idents(args[1])}, file: f.rel, line: line})
				break
			}
			for _, d := range a.methodRouter(f, args[1], p, env) {
				a.p.add(o, entry{kind: eRoute, route: d, file: f.rel, line: line})
			}
		case "nest", "nest_service":
			if len(args) != 2 {
				a.p.gap(gapUnresolved, f.rel, line, "."+name+"(…) 의 인자를 읽지 못했어요", "이 호출이 붙이는 경로는 목록에 없어요.")
				break
			}
			p, ok := a.pathArg(f, args[0])
			if !ok {
				p = "{?}"
			}
			if name == "nest_service" {
				a.p.add(o, entry{kind: eRoute, route: routeDecl{methods: []string{"*"}, path: joinPath(p, "{*rest}"), handler: "service", guards: x.idents(args[1])}, file: f.rel, line: line})
				break
			}
			child := a.expr(f, args[1], env, depth+1)
			if child == nil {
				a.p.gap(gapUnresolved, f.rel, line, "nest 로 붙인 라우터를 따라가지 못했어요: "+p,
					"이 자리에 붙인 라우터가 어디서 오는지 secgate 가 알아내지 못했어요. 그 라우터의 경로는 목록에 없어요.")
				break
			}
			a.p.add(o, entry{kind: eMount, prefix: p, child: child, file: f.rel, line: line})
		case "merge":
			if len(args) != 1 {
				break
			}
			child := a.expr(f, args[0], env, depth+1)
			if child == nil {
				a.p.gap(gapUnresolved, f.rel, line, "merge 로 합친 라우터를 따라가지 못했어요",
					"이 자리에 합친 라우터가 어디서 오는지 secgate 가 알아내지 못했어요. 그 라우터의 경로는 목록에 없어요.")
				break
			}
			a.p.add(o, entry{kind: eMount, child: child, file: f.rel, line: line})
		case "layer", "route_layer":
			if len(args) == 1 {
				a.p.add(o, entry{kind: eLayer, guards: x.idents(args[0]), file: f.rel, line: line})
			}
		case "fallback", "fallback_service":
			var g []string
			if len(args) == 1 {
				g = x.idents(args[0])
			}
			a.p.add(o, entry{kind: eRoute, route: routeDecl{methods: []string{"*"}, path: "/{*fallback}", handler: "fallback", guards: g}, file: f.rel, line: line})
		}
		i = x.pair[open] + 1
	}
	return o
}

// call evaluates a call of a router function at the path segs, with the argument list opening at open.
func (a *axumEval) call(f *rsFile, segs []string, open int, env map[string]*object, depth int) *object {
	name := segs[len(segs)-1]
	var cands []*rsFn
	for _, fn := range a.fns[name] {
		if fn.returnsRouter || len(fn.routerParams) > 0 {
			cands = append(cands, fn)
		}
	}
	if len(cands) == 0 {
		return nil
	}
	if len(cands) > 1 {
		cands = narrow(cands, segs[:len(segs)-1], f)
	}
	line := f.x.line(open)
	if len(cands) != 1 {
		a.p.gap(gapUnresolved, f.rel, line, "같은 이름의 라우터 함수가 여럿이라 어느 것인지 정하지 못했어요: "+strings.Join(segs, "::"),
			"이 호출이 가리키는 함수를 하나로 정하지 못했어요. 이 호출이 만드는 경로는 목록에 없어요.")
		return nil
	}
	fn := cands[0]
	var args []*object
	for _, arg := range f.x.args(open) {
		if o := a.expr(f, arg, env, depth+1); o != nil {
			args = append(args, o)
		}
	}
	if len(fn.routerParams) > 0 && len(args) < len(fn.routerParams) {
		a.p.gap(gapUnresolved, f.rel, line, "라우터 함수에 넘긴 라우터를 따라가지 못했어요: "+name,
			"이 함수에 넘긴 라우터가 어디서 오는지 알아내지 못했어요. 함수가 더하는 경로는 목록에 넣었지만, 넘긴 라우터가 원래 가진 경로와 접두사는 알 수 없어요.")
	}
	return a.callFn(fn, args, f, line)
}

// narrow picks the candidates whose module path ends with the qualifier of the call; without one, those in
// the calling file.
func narrow(cands []*rsFn, qual []string, from *rsFile) []*rsFn {
	var q []string
	for _, s := range qual {
		switch s {
		case "crate", "self", "super", "Self":
			continue
		}
		q = append(q, s)
	}
	var out []*rsFn
	for _, fn := range cands {
		if len(q) == 0 {
			if fn.file == from {
				out = append(out, fn)
			}
			continue
		}
		mod := fn.file.mod
		if len(mod) >= len(q) && strings.Join(mod[len(mod)-len(q):], "/") == strings.Join(q, "/") {
			out = append(out, fn)
		}
	}
	return out
}

// pathArg reads a path argument: a string literal, or a string constant of the same file.
func (a *axumEval) pathArg(f *rsFile, s span) (string, bool) {
	x := f.x
	if i, ok := s.single(); ok {
		if x.str(i) {
			return axumPath(x.t[i].s), true
		}
		if x.ident(i, "") {
			if v, ok := f.consts[x.t[i].s]; ok {
				return axumPath(v), true
			}
		}
	}
	a.p.gap(gapUnresolved, f.rel, x.line(s.from), "경로가 고정된 글자가 아니라 실행해 봐야 알 수 있어요",
		"이 경로는 코드를 실행해야 정해져요. 목록에는 {?} 로 넣었어요. 이 자리의 실제 경로는 규칙 검사에서 빠질 수 있어요.")
	return "", false
}

// axumPath turns the 0.7 parameter forms into the 0.8 ones.
func axumPath(p string) string { return colonParams(p) }

// colonParams rewrites ":name" segments as "{name}" and "*name" segments as "{*name}" (axum 0.7, Express,
// gin).
func colonParams(p string) string {
	segs := strings.Split(p, "/")
	for i, s := range segs {
		switch {
		case strings.HasPrefix(s, ":") && len(s) > 1:
			segs[i] = "{" + s[1:] + "}"
		case strings.HasPrefix(s, "*"):
			segs[i] = "{*" + s[1:] + "}"
		}
	}
	return strings.Join(segs, "/")
}

// axumMethodFns maps the functions of axum::routing to methods.
var axumMethodFns = map[string]string{
	"get": "GET", "post": "POST", "put": "PUT", "delete": "DELETE", "patch": "PATCH", "head": "HEAD",
	"options": "OPTIONS", "trace": "TRACE", "connect": "CONNECT", "any": "*",
}

// methodRouter reads a method router: get(h).post(h2).layer(x), on(MethodFilter::GET, h), any(h),
// get_service(s). Something it cannot read becomes a route for every method, and a gap.
func (a *axumEval) methodRouter(f *rsFile, s span, p string, env map[string]*object) []routeDecl {
	x := f.x
	segs, i := pathAt(x, s.from)
	var out []routeDecl
	var shared []string
	add := func(name string, args []span) bool {
		base := strings.TrimSuffix(name, "_service")
		if base == "on" {
			if len(args) != 2 {
				return false
			}
			var ms []string
			for _, id := range x.idents(args[0]) {
				if m, ok := axumMethodFns[strings.ToLower(id)]; ok && id == strings.ToUpper(id) {
					ms = append(ms, m)
				}
			}
			if len(ms) == 0 {
				return false
			}
			out = append(out, routeDecl{methods: methodsOf(ms...), path: p, handler: handlerName(x, args[1]), guards: a.handlerGuards(x, args[1])})
			return true
		}
		m, ok := axumMethodFns[base]
		if !ok || len(args) != 1 {
			return false
		}
		out = append(out, routeDecl{methods: []string{m}, path: p, handler: handlerName(x, args[0]), guards: a.handlerGuards(x, args[0])})
		return true
	}
	ok := len(segs) > 0 && x.is(i, "(") && add(segs[len(segs)-1], x.args(i))
	if ok {
		i = x.pair[i] + 1
		for i < s.to && ok {
			if !(x.is(i, ".") && x.ident(i+1, "") && x.is(i+2, "(")) {
				ok = false
				break
			}
			name, open := x.t[i+1].s, i+2
			switch name {
			case "layer", "route_layer":
				shared = append(shared, x.idents(span{open + 1, x.pair[open]})...)
			case "with_state", "fallback", "fallback_service", "handle_error":
			default:
				ok = add(name, x.args(open))
			}
			i = x.pair[open] + 1
		}
	}
	if !ok {
		a.p.gap(gapUnresolved, f.rel, x.line(s.from), "경로의 메서드와 처리기를 읽지 못했어요: "+p,
			"이 경로의 메서드 라우터를 secgate 가 이해하는 모양으로 읽지 못했어요. 모든 메서드를 받는 경로로 목록에 넣었어요.")
		return []routeDecl{{methods: []string{"*"}, path: p, handler: "?", guards: x.idents(s)}}
	}
	for k := range out {
		out[k].guards = mergeNames(out[k].guards, shared)
	}
	return out
}

// handlerName names a handler argument: the last segment of a path, or what kind of expression it is.
func handlerName(x *toks, s span) string {
	switch {
	case x.is(s.from, "|"), x.is(s.from, "||"), x.ident(s.from, "move"), x.ident(s.from, "async"):
		return "closure"
	}
	for i := s.from; i < s.to; i++ {
		if !(x.ident(i, "") || x.is(i, "::")) {
			return "expression"
		}
	}
	return x.lastIdent(s)
}

// handlerGuards returns the names written on a handler: the identifiers of the handler expression, and the
// identifiers of the parameters of the handler function (its extractors). With several functions of the name,
// only what they all share counts.
func (a *axumEval) handlerGuards(x *toks, s span) []string {
	names := x.idents(s)
	h := handlerName(x, s)
	if h == "closure" {
		return names
	}
	var shared map[string]bool
	for _, fn := range a.fns[h] {
		set := map[string]bool{}
		for _, id := range fn.paramIdents {
			set[id] = true
		}
		if shared == nil {
			shared = set
			continue
		}
		for id := range shared {
			if !set[id] {
				delete(shared, id)
			}
		}
	}
	for id := range shared {
		names = append(names, id)
	}
	return mergeNames(nil, names)
}

// unconsumed reports router calls with a literal path that no evaluation reached: code this extractor does
// not follow (a macro, a closure called later, a trait method).
func (a *axumEval) unconsumed(f *rsFile) {
	x := f.x
	for i := 1; i+2 < len(x.t); i++ {
		if !x.is(i-1, ".") || !x.ident(i, "") || !x.is(i+1, "(") || f.used[i] {
			continue
		}
		switch x.t[i].s {
		case "route", "nest", "route_service", "nest_service":
		default:
			continue
		}
		args := x.args(i + 1)
		if len(args) != 2 {
			continue
		}
		if j, ok := args[0].single(); !ok || !x.str(j) {
			continue
		}
		a.p.gap(gapUnresolved, f.rel, x.line(i), "따라가지 못한 경로 등록이 있어요: ."+x.t[i].s+"(\""+clean(x.t[args[0].from].s, 120)+"\", …)",
			"이 호출은 secgate 가 따라가는 코드(함수 본문의 let·대입·반환·꼬리 식, 라우터를 돌려주는 함수) 밖에 있어요. 이 경로는 목록에 없어요.")
	}
}
