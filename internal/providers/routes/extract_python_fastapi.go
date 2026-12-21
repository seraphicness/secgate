package routes

import "strings"

// FastAPI (0.115.12, fastapi/routing.py; lines in the package documentation). FastAPI(dependencies=…) and
// APIRouter(prefix=…, dependencies=…): the dependencies reach every route of the router (add_api_route puts
// self.dependencies first, 924-926). @router.get/post/put/delete/patch/options/head/trace(path, …),
// @router.api_route(path, methods=…) (GET when methods is not given, 492-494), @router.websocket(path),
// router.add_api_route(path, endpoint, methods=…). include_router(router, prefix=…, dependencies=…) mounts the
// router under the prefix (prefix + route.path, 1303). mount(path, app) mounts another application.
// app.add_middleware(…) and @app.middleware("http") reach every route.
//
// The names on a route's chain are those of the router's and the include's dependencies, of the decorator's
// arguments, of the endpoint's parameters (Depends(…), Security(…), and type aliases defined in the module),
// and of the endpoint's other decorators.
//
// include_router copies the routes that exist when it is called (1272); the extractor follows the router by
// reference and so also lists routes added to it after the include, which FastAPI does not serve.

func init() {
	registerFramework(framework{id: "fastapi", ecosystem: "pypi", packages: []string{"fastapi"}, extractor: true})
	registerPyLib(pyLib{id: "fastapi", packages: []string{"fastapi"}, construct: fastapiConstruct, method: fastapiMethod, decorator: fastapiDecorator})
}

var fastapiVerbs = map[string]string{
	"get": "GET", "post": "POST", "put": "PUT", "delete": "DELETE", "patch": "PATCH", "options": "OPTIONS",
	"head": "HEAD", "trace": "TRACE", "websocket": "GET",
}

func fastapiConstruct(ev *pyEval, f *pyFile, ext string, open int) (*object, bool) {
	switch strings.TrimPrefix(ext, "fastapi.") {
	case "FastAPI", "APIRouter", "routing.APIRouter", "applications.FastAPI":
	default:
		return nil, false
	}
	x := f.x
	o := ev.p.newObject("fastapi", ext, f.rel, x.line(open))
	_, kw := kwargs(x, open)
	if s, ok := kw["prefix"]; ok {
		o.prefix = pyPath(ev.strOf(f, s)[0])
	}
	if s, ok := kw["dependencies"]; ok {
		ev.p.add(o, entry{kind: eUseAll, guards: x.idents(s), file: f.rel, line: x.line(open)})
	}
	return o, true
}

func fastapiMethod(ev *pyEval, f *pyFile, o *object, name string, open int) bool {
	x := f.x
	pos, kw := kwargs(x, open)
	line := x.line(open)
	switch name {
	case "include_router":
		if len(pos) == 0 {
			return true
		}
		child, _ := ev.expr(f, pos[0].from, pos[0].to, 1)
		if child.obj == nil {
			ev.p.gap(gapUnresolved, f.rel, line, "include_router 로 붙인 라우터를 따라가지 못했어요",
				"이 자리에 붙인 라우터가 어디서 오는지 secgate 가 알아내지 못했어요. 그 라우터의 경로는 목록에 없어요.")
			return true
		}
		prefix := ""
		if s, ok := kw["prefix"]; ok {
			prefix = pyPath(ev.strOf(f, s)[0])
		}
		var guards []string
		if s, ok := kw["dependencies"]; ok {
			guards = x.idents(s)
		}
		ev.p.add(o, entry{kind: eMount, prefix: prefix, guards: guards, child: child.obj, file: f.rel, line: line})
	case "add_api_route", "add_api_websocket_route":
		if len(pos) == 0 {
			return true
		}
		paths := ev.strOf(f, pos[0])
		methods := []string{"GET"}
		if s, ok := kw["methods"]; ok {
			methods = methodsOf(ev.strOf(f, s)...)
		}
		var guards []string
		for _, a := range pos[1:] {
			guards = append(guards, x.idents(a)...)
		}
		if s, ok := kw["dependencies"]; ok {
			guards = append(guards, x.idents(s)...)
		}
		h := "?"
		if len(pos) > 1 {
			h = x.lastIdent(pos[1])
		} else if s, ok := kw["endpoint"]; ok {
			h = x.lastIdent(s)
			guards = append(guards, x.idents(s)...)
		}
		for _, p := range paths {
			ev.p.add(o, entry{kind: eRoute, route: routeDecl{methods: methods, path: pyPath(p), handler: h, guards: mergeNames(nil, guards)}, file: f.rel, line: line})
		}
	case "mount":
		if len(pos) < 1 {
			return true
		}
		p := pyPath(ev.strOf(f, pos[0])[0])
		var app pyValue
		if len(pos) > 1 {
			app, _ = ev.expr(f, pos[1].from, pos[1].to, 1)
		} else if s, ok := kw["app"]; ok {
			app, _ = ev.expr(f, s.from, s.to, 1)
		}
		if app.obj != nil {
			ev.p.add(o, entry{kind: eMount, prefix: p, child: app.obj, file: f.rel, line: line})
		} else {
			ev.p.add(o, entry{kind: eRoute, route: routeDecl{methods: []string{"*"}, path: joinPath(p, "{*}"), handler: "mount", guards: x.idents(span{open + 1, x.pair[open]})}, file: f.rel, line: line})
		}
	case "add_middleware":
		ev.p.add(o, entry{kind: eUseAll, guards: x.idents(span{open + 1, x.pair[open]}), file: f.rel, line: line})
	case "add_exception_handler", "on_event", "openapi", "add_event_handler":
	default:
		return false
	}
	return true
}

func fastapiDecorator(ev *pyEval, f *pyFile, o *object, name string, open int, def pyDef) bool {
	x := f.x
	if name == "middleware" {
		ev.p.add(o, entry{kind: eUseAll, guards: []string{def.name}, file: f.rel, line: def.line})
		return true
	}
	if name == "exception_handler" || name == "on_event" {
		return true
	}
	methods := []string{fastapiVerbs[name]}
	if name == "api_route" {
		methods = []string{"GET"}
	} else if methods[0] == "" {
		return false
	}
	pos, kw := kwargs(x, open)
	if len(pos) == 0 {
		if s, ok := kw["path"]; ok {
			pos = []span{s}
		} else {
			ev.p.gap(gapUnresolved, f.rel, def.line, "경로가 없는 데코레이터예요: "+name, "이 정의가 더하는 경로는 목록에 없어요.")
			return true
		}
	}
	if s, ok := kw["methods"]; ok && name == "api_route" {
		methods = methodsOf(ev.strOf(f, s)...)
	}
	guards := ev.paramGuards(f, def)
	if open >= 0 {
		guards = mergeNames(guards, x.idents(span{open + 1, x.pair[open]}))
	}
	for _, p := range ev.strOf(f, pos[0]) {
		ev.p.add(o, entry{kind: eRoute, route: routeDecl{methods: methods, path: pyPath(p), handler: def.name, guards: guards}, file: f.rel, line: def.line})
	}
	return true
}
