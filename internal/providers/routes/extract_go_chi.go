package routes

import (
	"go/ast"
	"strings"
)

// chi v5 (github.com/go-chi/chi, mux.go at v5.2.2): Get/Post/…(pattern, h), Method(m, pattern, h),
// Handle/HandleFunc(pattern, h) for every method, Use(mw…) for the routes after it (chi panics when Use
// follows a route, lines 100-104), With(mw…) an inline router sharing the tree (240-262), Group(fn) (266-272),
// Route(pattern, fn) a new router mounted at pattern (276-284), Mount(pattern, h) (293-345).
// Path parameters "{id}" and "{id:regexp}" are written "{id}", a "*" segment "{*}".

func init() {
	registerFramework(framework{id: "chi", ecosystem: "go", packages: []string{"github.com/go-chi/chi"}, extractor: true})
	registerGoLib(goLib{
		id:        "chi",
		imports:   []string{"github.com/go-chi/chi"},
		construct: func(fn string) bool { return fn == "NewRouter" || fn == "NewMux" },
		method:    chiMethod,
		routerType: func(_, name string) bool {
			return name == "Router" || name == "Mux" || name == "Routes"
		},
	})
}

var chiVerbs = map[string]string{
	"Get": "GET", "Post": "POST", "Put": "PUT", "Patch": "PATCH", "Delete": "DELETE", "Head": "HEAD",
	"Options": "OPTIONS", "Connect": "CONNECT", "Trace": "TRACE",
}

func chiMethod(g *goEval, o *object, name string, c *ast.CallExpr, env *goEnv) (*object, bool) {
	if o == nil {
		return nil, false
	}
	a := c.Args
	switch {
	case chiVerbs[name] != "":
		if len(a) >= 2 {
			p, _ := g.strArg(a[0], env)
			g.route(o, env, c.Pos(), []string{chiVerbs[name]}, chiPath(p), a[1:])
		}
	case name == "Method" || name == "MethodFunc":
		if len(a) >= 3 {
			m, _ := g.strArg(a[0], env)
			p, _ := g.strArg(a[1], env)
			g.route(o, env, c.Pos(), methodsOf(m), chiPath(p), a[2:])
		}
	case name == "Handle" || name == "HandleFunc":
		if len(a) >= 2 {
			p, _ := g.strArg(a[0], env)
			g.route(o, env, c.Pos(), []string{"*"}, chiPath(p), a[1:])
		}
	case name == "Use":
		g.p.add(o, entry{kind: eUse, guards: names(a...), file: env.file.rel, line: g.line(env.file, c.Pos())})
	case name == "With":
		return g.child(o, "", names(a...), nil, env, c.Pos()), true
	case name == "Group":
		var fn ast.Expr
		if len(a) == 1 {
			fn = a[0]
		}
		return g.child(o, "", nil, fn, env, c.Pos()), true
	case name == "Route":
		if len(a) == 2 {
			p, _ := g.strArg(a[0], env)
			return g.child(o, chiPath(p), nil, a[1], env, c.Pos()), true
		}
	case name == "Mount":
		if len(a) == 2 {
			p, _ := g.strArg(a[0], env)
			if child := g.eval(a[1], env, 1); child != nil {
				g.p.add(o, entry{kind: eMount, prefix: chiPath(p), guards: names(a[1]), child: child, file: env.file.rel, line: g.line(env.file, c.Pos())})
			} else {
				g.route(o, env, c.Pos(), []string{"*"}, joinPath(chiPath(p), "{*}"), a[1:])
			}
		}
	case name == "NotFound" || name == "MethodNotAllowed":
		g.route(o, env, c.Pos(), []string{"*"}, "/{*fallback}", a)
	case name == "ServeHTTP" || name == "Routes" || name == "Middlewares" || name == "Match" || name == "Find":
	default:
		return nil, false
	}
	return nil, true
}

// chiPath drops the regular expressions of parameters and writes a "*" segment as "{*}".
func chiPath(p string) string {
	var b strings.Builder
	depth := 0
	skip := false
	for _, r := range p {
		switch {
		case r == '{':
			depth++
			if depth == 1 {
				skip = false
				b.WriteRune(r)
				continue
			}
		case r == '}':
			depth--
			if depth == 0 {
				skip = false
				b.WriteRune(r)
				continue
			}
		case r == ':' && depth == 1:
			skip = true
		}
		if !skip {
			b.WriteRune(r)
		}
	}
	segs := strings.Split(b.String(), "/")
	for i, s := range segs {
		if s == "*" {
			segs[i] = "{*}"
		}
	}
	return strings.Join(segs, "/")
}
