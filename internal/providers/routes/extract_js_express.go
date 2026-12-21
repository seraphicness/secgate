package routes

import "strings"

// Express 5 (express 5.1.0 with router 2.2.0; lines in the package documentation). Requests pass one stack
// of layers in the order they were added (router/index.js 235-236, 406, 440): app.use(mw) reaches the routes
// added after it and not those before. app.use(path, …) mounts what follows under path, a prefix match
// (362-410); a router given to it is followed by reference, so routes added to it later are included as Express
// includes them. app.METHOD(path, …handlers), app.all, app.route(path).METHOD(…). The methods are those of
// node:http, lower case (express/lib/utils.js 15, 27). Path parameters ":id" and "*name" are written "{id}"
// and "{*name}". express.static under a path is a route for GET and HEAD below it.

func init() {
	registerFramework(framework{id: "express", ecosystem: "npm", packages: []string{"express"}, extractor: true})
	registerJSLib(jsLib{
		id:       "express",
		packages: []string{"express"},
		construct: func(ext string, isNew bool) bool {
			return ext == "express" || ext == "express()" && false || ext == "express.Router" || ext == "express.default.Router"
		},
		method: expressMethod,
	})
}

// expressVerbs are the lower-case methods of node:http that Express exposes, and "all".
var expressVerbs = map[string]bool{
	"get": true, "post": true, "put": true, "delete": true, "patch": true, "head": true, "options": true, "all": true,
	"trace": true, "connect": true, "search": true, "purge": true, "lock": true, "unlock": true, "copy": true,
	"move": true, "mkcol": true, "propfind": true, "proppatch": true, "report": true, "query": true,
}

func expressVerb(name string) bool { return expressVerbs[name] }

// expressIgnored are methods of an application or router that add no route and no middleware.
var expressIgnored = map[string]bool{
	"listen": true, "set": true, "enable": true, "disable": true, "enabled": true, "disabled": true, "engine": true,
	"param": true, "render": true, "on": true, "emit": true, "close": true, "address": true, "path": true,
}

func expressMethod(ev *jsEval, o *object, name string, f *jsFile, open int, env *jsEnv) (jsValue, bool) {
	x := f.x
	args := x.args(open)
	line := x.line(open)
	switch {
	case name == "get" && len(args) == 1:
		ev.evalArgs(f, open, env, 0, false, "") // app.get(setting)
		return jsValue{}, true
	case expressVerbs[name]:
		if len(args) == 0 {
			return jsValue{}, true
		}
		paths := ev.jsPaths(f, args[0], env)
		method := strings.ToUpper(name)
		if name == "all" {
			method = "*"
		}
		ev.jsRoute(f, o, []string{method}, paths, args[1:], env, line)
		return jsValue{obj: o}, true
	case name == "route":
		if len(args) == 1 {
			paths := ev.jsPaths(f, args[0], env)
			return jsValue{route: &jsRouteBuilder{obj: o, path: paths[0]}}, true
		}
		return jsValue{}, true
	case name == "use":
		prefix := ""
		rest := args
		if len(args) > 0 {
			if first, _ := ev.expr(f, args[0].from, args[0].to, env, 1); first.isStr {
				prefix = colonParams(first.strs[0])
				rest = args[1:]
			}
		}
		var pending []string
		for _, a := range rest {
			v, _ := ev.expr(f, a.from, a.to, env, 1)
			v = asDefault(v)
			switch {
			case v.obj != nil:
				ev.p.add(o, entry{kind: eMount, prefix: prefix, guards: pending, child: v.obj, file: f.rel, line: line})
			case v.ext == "express.static()" || v.ext == "express.default.static()":
				ev.p.add(o, entry{kind: eRoute, route: routeDecl{methods: []string{"GET", "HEAD"}, path: joinPath(prefix, "{*}"), handler: "static", guards: pending}, file: f.rel, line: line})
			case v.fn != nil && len(v.fn.params) >= 1 && len(v.fn.params) <= 3 || v.ext != "" || v.empty():
				pending = mergeNames(pending, x.idents(a))
			default:
				pending = mergeNames(pending, x.idents(a))
			}
		}
		if len(pending) > 0 {
			ev.p.add(o, entry{kind: eUse, prefix: prefix, guards: pending, file: f.rel, line: line})
		}
		return jsValue{obj: o}, true
	case expressIgnored[name]:
		ev.evalArgs(f, open, env, 0, false, "")
		return jsValue{obj: o}, true
	}
	return jsValue{}, false
}

// expressRouteBuilder handles app.route(path).get(…).post(…).
func expressRouteBuilder(ev *jsEval, b *jsRouteBuilder, name string, f *jsFile, open int, env *jsEnv) jsValue {
	x := f.x
	if !expressVerbs[name] {
		ev.evalArgs(f, open, env, 0, false, "")
		return jsValue{}
	}
	method := strings.ToUpper(name)
	if name == "all" {
		method = "*"
	}
	ev.jsRoute(f, b.obj, []string{method}, []string{b.path}, x.args(open), env, x.line(open))
	return jsValue{route: b}
}

// jsPaths reads a path argument: a string, or an array of strings. Anything else is a gap and "{?}".
func (ev *jsEval) jsPaths(f *jsFile, s span, env *jsEnv) []string {
	v, _ := ev.expr(f, s.from, s.to, env, 1)
	if v.isStr && len(v.strs) > 0 {
		out := make([]string, len(v.strs))
		for i, p := range v.strs {
			out[i] = colonParams(p)
		}
		return out
	}
	ev.p.gap(gapUnresolved, f.rel, f.x.line(s.from), "경로가 고정된 글자가 아니라 실행해 봐야 알 수 있어요",
		"이 경로는 코드를 실행해야 정해지거나 정규식이에요. 목록에는 {?} 로 넣었어요. 이 자리의 실제 경로는 규칙 검사에서 빠질 수 있어요.")
	return []string{"{?}"}
}

// jsRoute records routes with the handler arguments: every name in them is on the chain; the last one names
// the handler. Function arguments are evaluated (a router may be built inside one).
func (ev *jsEval) jsRoute(f *jsFile, o *object, methods, paths []string, handlers []span, env *jsEnv, line int) {
	x := f.x
	var guards []string
	h := "?"
	for k, a := range handlers {
		v, _ := ev.expr(f, a.from, a.to, env, 1)
		guards = mergeNames(guards, x.idents(a))
		if k == len(handlers)-1 {
			h = x.lastIdent(a)
			if v.fn != nil && v.fn.name == "" {
				h = "function"
			}
		}
	}
	for _, p := range paths {
		ev.p.add(o, entry{kind: eRoute, route: routeDecl{methods: methods, path: p, handler: h, guards: guards}, file: f.rel, line: line})
	}
}
