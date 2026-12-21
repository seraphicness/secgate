package routes

import "strings"

// Fastify 5 (fastify v5.4.0; lines in the package documentation). fastify.METHOD(url, [options], handler)
// and fastify.route({ method, url, handler, … }) (fastify.js 262-293); register(plugin, { prefix }) runs the
// plugin with a new instance whose routes get the prefix (lib/pluginOverride.js buildRoutePrefix 76-90,
// lib/route.js 225-254). The hooks onRequest, preParsing, preValidation and preHandler, added with addHook,
// reach every route of the instance and of the plugins registered in it — also routes added before the hook,
// because a route's hooks are fixed when the server gets ready (lib/route.js 350-366, fastify.js 688-701).
// The same hooks given in a route's options are on that route's chain.
//
// A plugin from a package outside the tree is not followed. Those known to add no route are passed over; any
// other is a gap.

func init() {
	registerFramework(framework{id: "fastify", ecosystem: "npm", packages: []string{"fastify"}, extractor: true})
	registerJSLib(jsLib{
		id:       "fastify",
		packages: []string{"fastify"},
		construct: func(ext string, isNew bool) bool {
			return ext == "fastify" || ext == "fastify.fastify" || ext == "fastify.default"
		},
		method: fastifyMethod,
	})
}

var fastifyVerbs = map[string]string{
	"get": "GET", "post": "POST", "put": "PUT", "delete": "DELETE", "patch": "PATCH", "head": "HEAD", "options": "OPTIONS",
	"trace": "TRACE", "all": "*", "search": "SEARCH", "propfind": "PROPFIND", "proppatch": "PROPPATCH", "mkcol": "MKCOL",
	"copy": "COPY", "move": "MOVE", "lock": "LOCK", "unlock": "UNLOCK",
}

// fastifyGuardHooks are the hooks that run before the handler and can refuse a request.
var fastifyGuardHooks = map[string]bool{"onRequest": true, "preParsing": true, "preValidation": true, "preHandler": true}

// fastifyQuietPlugins are plugins of packages outside the tree known to register no route.
var fastifyQuietPlugins = map[string]bool{
	"@fastify/cors": true, "@fastify/helmet": true, "@fastify/jwt": true, "@fastify/cookie": true, "@fastify/rate-limit": true,
	"@fastify/formbody": true, "@fastify/multipart": true, "@fastify/sensible": true, "@fastify/auth": true,
	"@fastify/compress": true, "@fastify/env": true, "@fastify/redis": true, "@fastify/postgres": true,
	"@fastify/mongodb": true, "@fastify/websocket": true, "@fastify/session": true, "@fastify/csrf-protection": true,
	"@fastify/etag": true, "@fastify/accepts": true, "@fastify/under-pressure": true, "@fastify/request-context": true,
}

var fastifyIgnored = map[string]bool{
	"listen": true, "ready": true, "close": true, "decorate": true, "decorateRequest": true, "decorateReply": true,
	"setErrorHandler": true, "setValidatorCompiler": true, "setSerializerCompiler": true, "addSchema": true,
	"addContentTypeParser": true, "inject": true, "after": true, "log": true, "printRoutes": true, "setReplySerializer": true,
}

func fastifyMethod(ev *jsEval, o *object, name string, f *jsFile, open int, env *jsEnv) (jsValue, bool) {
	x := f.x
	args := x.args(open)
	line := x.line(open)
	switch {
	case fastifyVerbs[name] != "":
		if len(args) < 2 {
			return jsValue{obj: o}, true
		}
		paths := ev.jsPaths(f, args[0], env)
		var guards []string
		var handlers []span
		for _, a := range args[1:] {
			v, _ := ev.expr(f, a.from, a.to, env, 1)
			if v.props != nil {
				guards = mergeNames(guards, fastifyHookNames(f, a))
				continue
			}
			handlers = append(handlers, a)
		}
		ev.jsRoute(f, o, []string{fastifyVerbs[name]}, paths, handlers, env, line)
		addGuards(o, guards, len(paths))
		return jsValue{obj: o}, true
	case name == "route":
		if len(args) != 1 {
			return jsValue{obj: o}, true
		}
		opts, _ := ev.expr(f, args[0].from, args[0].to, env, 1)
		if opts.props == nil {
			ev.p.gap(gapUnresolved, f.rel, line, "route(…) 의 옵션을 읽지 못했어요", "이 경로는 목록에 없어요.")
			return jsValue{obj: o}, true
		}
		var methods []string
		if m := opts.props["method"]; m.isStr {
			methods = methodsOf(m.strs...)
		}
		url := opts.props["url"]
		if !url.isStr {
			url = opts.props["path"]
		}
		if len(methods) == 0 || !url.isStr {
			ev.p.gap(gapUnresolved, f.rel, line, "route(…) 의 메서드나 경로가 고정된 글자가 아니에요",
				"이 경로는 코드를 실행해야 정해져요. 목록에는 모든 메서드의 {?} 로 넣었어요.")
			methods, url = []string{"*"}, jsValue{isStr: true, strs: []string{"{?}"}}
		}
		h := "?"
		if hv := opts.props["handler"]; hv.fn != nil && hv.fn.name != "" {
			h = hv.fn.name
		}
		for _, p := range url.strs {
			ev.p.add(o, entry{kind: eRoute, route: routeDecl{methods: methods, path: colonParams(p), handler: h, guards: mergeNames(fastifyHookNames(f, args[0]), x.idents(args[0]))}, file: f.rel, line: line})
		}
		return jsValue{obj: o}, true
	case name == "register":
		if len(args) == 0 {
			return jsValue{obj: o}, true
		}
		prefix := ""
		if len(args) > 1 {
			if opts, _ := ev.expr(f, args[1].from, args[1].to, env, 1); opts.props != nil {
				if p := opts.props["prefix"]; p.isStr {
					prefix = colonParams(p.strs[0])
				} else if _, has := opts.props["prefix"]; has {
					ev.p.gap(gapUnresolved, f.rel, line, "플러그인의 prefix 가 고정된 글자가 아니에요",
						"이 플러그인의 경로 앞에 붙는 접두사를 알 수 없어요. 목록에는 {?} 로 넣었어요.")
					prefix = "{?}"
				}
			}
		}
		plugin, _ := ev.expr(f, args[0].from, args[0].to, env, 1)
		plugin = asDefault(plugin)
		if plugin.fn == nil && plugin.ext != "" && strings.HasSuffix(plugin.ext, "()") {
			plugin.ext = strings.TrimSuffix(plugin.ext, "()")
		}
		// fastify-plugin's fp(fn) returns fn.
		if plugin.fn == nil && plugin.ext == "" && len(args) > 0 {
			if inner := fpInner(ev, f, args[0], env); inner.fn != nil {
				plugin = inner
			}
		}
		switch {
		case plugin.fn != nil:
			child := ev.p.newObject("fastify", "plugin", f.rel, line)
			ev.p.add(o, entry{kind: eMount, prefix: prefix, child: child, file: f.rel, line: line})
			ev.callFunc(plugin.fn, []jsValue{{obj: child}}, f, open)
		case plugin.ext != "" && fastifyQuietPlugins[strings.SplitN(plugin.ext, ".", 2)[0]]:
		default:
			name := plugin.ext
			if name == "" {
				name = clean(x.t[args[0].from].s, 60)
			}
			ev.p.gap(gapUnresolved, f.rel, line, "등록한 플러그인을 따라가지 못했어요: "+name,
				"이 플러그인은 저장소 밖에 있거나 secgate 가 따라가지 못해요. 이 플러그인이 더하는 경로는 목록에 없어요.")
		}
		return jsValue{obj: o}, true
	case name == "addHook":
		if len(args) == 2 {
			if hv, _ := ev.expr(f, args[0].from, args[0].to, env, 1); hv.isStr && fastifyGuardHooks[hv.strs[0]] {
				ev.p.add(o, entry{kind: eUseAll, guards: x.idents(args[1]), file: f.rel, line: line})
			}
			ev.expr(f, args[1].from, args[1].to, env, 1)
		}
		return jsValue{obj: o}, true
	case name == "setNotFoundHandler":
		ev.jsRoute(f, o, []string{"*"}, []string{"/{*fallback}"}, args, env, line)
		return jsValue{obj: o}, true
	case fastifyIgnored[name]:
		ev.evalArgs(f, open, env, 0, false, "")
		return jsValue{obj: o}, true
	}
	return jsValue{}, false
}

// fpInner unwraps fp(fn) / fastifyPlugin(fn): the function given to the wrapper.
func fpInner(ev *jsEval, f *jsFile, s span, env *jsEnv) jsValue {
	x := f.x
	if x.ident(s.from, "") && x.is(s.from+1, "(") {
		callee, _ := env.get(x.t[s.from].s)
		if strings.HasPrefix(callee.ext, "fastify-plugin") {
			if a := x.args(s.from + 1); len(a) > 0 {
				v, _ := ev.expr(f, a[0].from, a[0].to, env, 1)
				return asDefault(v)
			}
		}
	}
	return jsValue{}
}

// fastifyHookNames returns the names written as values of the guard hooks in an options object.
func fastifyHookNames(f *jsFile, s span) []string {
	x := f.x
	if !x.is(s.from, "{") {
		return nil
	}
	var out []string
	for _, part := range x.args(s.from) {
		if x.ident(part.from, "") && fastifyGuardHooks[x.t[part.from].s] && x.is(part.from+1, ":") {
			out = append(out, x.idents(span{part.from + 2, part.to})...)
		}
		if x.ident(part.from, "") && fastifyGuardHooks[x.t[part.from].s] && part.to == part.from+1 {
			out = append(out, x.t[part.from].s)
		}
	}
	return out
}

// addGuards puts names on the last n routes added to o.
func addGuards(o *object, guards []string, n int) {
	if len(guards) == 0 {
		return
	}
	for i := len(o.entries) - 1; i >= 0 && n > 0; i-- {
		if o.entries[i].kind == eRoute {
			o.entries[i].route.guards = mergeNames(o.entries[i].route.guards, guards)
			n--
		}
	}
}
