package routes

import "strings"

// Flask (3.1.1, src/flask/sansio; lines in the package documentation). Flask(…) and Blueprint(name, …,
// url_prefix=…). @bp.route(rule, methods=…) — GET when methods is not given (app.py 621-622; Werkzeug adds
// HEAD and Flask OPTIONS, which the inventory does not list) — and @bp.get/post/put/delete/patch(rule);
// bp.add_url_rule(rule, endpoint, view_func, methods=…). register_blueprint(bp, url_prefix=…) mounts a
// blueprint; a url_prefix given there replaces the blueprint's own (blueprints.py 72-77), and the two are
// joined with one slash (98-102). @bp.before_request (and bp.before_request(f)) runs before every request the
// blueprint handles (scaffold.py 478-483), whatever the order of the code.
//
// The names on a route's chain are those of the view function's other decorators (login_required, a role
// check), of its route decorator's arguments, and of the before_request functions of its blueprints.

func init() {
	registerFramework(framework{id: "flask", ecosystem: "pypi", packages: []string{"flask"}, extractor: true})
	registerPyLib(pyLib{id: "flask", packages: []string{"flask"}, construct: flaskConstruct, method: flaskMethod, decorator: flaskDecorator})
}

var flaskVerbs = map[string]string{"get": "GET", "post": "POST", "put": "PUT", "delete": "DELETE", "patch": "PATCH"}

func flaskConstruct(ev *pyEval, f *pyFile, ext string, open int) (*object, bool) {
	kind := strings.TrimPrefix(ext, "flask.")
	if kind != "Flask" && kind != "Blueprint" {
		return nil, false
	}
	x := f.x
	o := ev.p.newObject("flask", ext, f.rel, x.line(open))
	if kind == "Blueprint" {
		if _, kw := kwargs(x, open); kw["url_prefix"] != (span{}) {
			o.prefix = pyPath(ev.strOf(f, kw["url_prefix"])[0])
		}
	}
	return o, true
}

func flaskMethod(ev *pyEval, f *pyFile, o *object, name string, open int) bool {
	x := f.x
	pos, kw := kwargs(x, open)
	line := x.line(open)
	switch name {
	case "register_blueprint":
		if len(pos) == 0 {
			return true
		}
		child, _ := ev.expr(f, pos[0].from, pos[0].to, 1)
		if child.obj == nil {
			ev.p.gap(gapUnresolved, f.rel, line, "register_blueprint 로 붙인 블루프린트를 따라가지 못했어요",
				"이 자리에 붙인 블루프린트가 어디서 오는지 secgate 가 알아내지 못했어요. 그 블루프린트의 경로는 목록에 없어요.")
			return true
		}
		e := entry{kind: eMount, child: child.obj, file: f.rel, line: line}
		if s, ok := kw["url_prefix"]; ok {
			e.prefix, e.replaceOwn = pyPath(ev.strOf(f, s)[0]), true
		}
		ev.p.add(o, e)
	case "add_url_rule":
		if len(pos) == 0 {
			return true
		}
		methods := []string{"GET"}
		if s, ok := kw["methods"]; ok {
			methods = methodsOf(ev.strOf(f, s)...)
		}
		view := span{}
		if len(pos) >= 3 {
			view = pos[2]
		} else if s, ok := kw["view_func"]; ok {
			view = s
		}
		for _, p := range ev.strOf(f, pos[0]) {
			ev.p.add(o, entry{kind: eRoute, route: routeDecl{methods: methods, path: pyPath(p), handler: x.lastIdent(view), guards: x.idents(view)}, file: f.rel, line: line})
		}
	case "before_request":
		ev.p.add(o, entry{kind: eUseAll, guards: x.idents(span{open + 1, x.pair[open]}), file: f.rel, line: line})
	case "run", "after_request", "teard_request", "teardown_request", "errorhandler", "register_error_handler",
		"context_processor", "app_context", "test_client", "config", "template_filter", "add_template_filter", "cli":
	default:
		return false
	}
	return true
}

func flaskDecorator(ev *pyEval, f *pyFile, o *object, name string, open int, def pyDef) bool {
	x := f.x
	switch name {
	case "before_request", "before_app_request":
		ev.p.add(o, entry{kind: eUseAll, guards: []string{def.name}, file: f.rel, line: def.line})
		return true
	case "after_request", "teardown_request", "errorhandler", "app_errorhandler", "context_processor",
		"app_context_processor", "template_filter", "app_template_filter", "url_value_preprocessor", "url_defaults":
		return true
	}
	methods := []string{"GET"}
	if m, ok := flaskVerbs[name]; ok {
		methods = []string{m}
	} else if name != "route" {
		return false
	}
	pos, kw := kwargs(x, open)
	if len(pos) == 0 {
		ev.p.gap(gapUnresolved, f.rel, def.line, "경로가 없는 데코레이터예요: "+name, "이 정의가 더하는 경로는 목록에 없어요.")
		return true
	}
	if s, ok := kw["methods"]; ok && name == "route" {
		methods = methodsOf(ev.strOf(f, s)...)
	}
	guards := mergeNames(nil, def.others, x.idents(span{open + 1, x.pair[open]}))
	for _, p := range ev.strOf(f, pos[0]) {
		ev.p.add(o, entry{kind: eRoute, route: routeDecl{methods: methods, path: pyPath(p), handler: def.name, guards: guards}, file: f.rel, line: def.line})
	}
	return true
}
