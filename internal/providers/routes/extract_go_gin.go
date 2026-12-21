package routes

import "go/ast"

// gin (github.com/gin-gonic/gin, v1.10.1): GET/POST/…(path, handlers…), Any (anyMethods, routergroup.go
// 18-23), Handle(method, path, …), Match(methods, path, …), Use(mw…) — combined into a route's handlers when
// the route is registered (combineHandlers, 241-248), so it reaches only the routes after it —, Group(path,
// mw…) (72-78), Static/StaticFS/StaticFile, NoRoute. Path parameters ":id" and "*path" are written "{id}" and
// "{*path}".

func init() {
	registerFramework(framework{id: "gin", ecosystem: "go", packages: []string{"github.com/gin-gonic/gin"}, extractor: true})
	registerGoLib(goLib{
		id:        "gin",
		imports:   []string{"github.com/gin-gonic/gin"},
		construct: func(fn string) bool { return fn == "New" || fn == "Default" },
		method:    ginMethod,
		routerType: func(_, name string) bool {
			return name == "Engine" || name == "RouterGroup" || name == "IRouter" || name == "IRoutes"
		},
	})
}

var ginVerbs = map[string]string{
	"GET": "GET", "POST": "POST", "PUT": "PUT", "PATCH": "PATCH", "DELETE": "DELETE", "HEAD": "HEAD", "OPTIONS": "OPTIONS",
	"Any": "*",
}

func ginMethod(g *goEval, o *object, name string, c *ast.CallExpr, env *goEnv) (*object, bool) {
	if o == nil {
		return nil, false
	}
	a := c.Args
	switch {
	case ginVerbs[name] != "":
		if len(a) >= 1 {
			p, _ := g.strArg(a[0], env)
			g.route(o, env, c.Pos(), []string{ginVerbs[name]}, colonParams(p), a[1:])
		}
	case name == "Handle":
		if len(a) >= 2 {
			m, _ := g.strArg(a[0], env)
			p, _ := g.strArg(a[1], env)
			g.route(o, env, c.Pos(), methodsOf(m), colonParams(p), a[2:])
		}
	case name == "Match":
		if len(a) >= 2 {
			var ms []string
			if lit, ok := a[0].(*ast.CompositeLit); ok {
				for _, el := range lit.Elts {
					m, _ := g.strArg(el, env)
					ms = append(ms, m)
				}
			} else {
				ms = []string{"*"}
				g.strArg(a[0], env) // records the gap: the methods are not known
			}
			p, _ := g.strArg(a[1], env)
			g.route(o, env, c.Pos(), methodsOf(ms...), colonParams(p), a[2:])
		}
	case name == "Use":
		g.p.add(o, entry{kind: eUse, guards: names(a...), file: env.file.rel, line: g.line(env.file, c.Pos())})
	case name == "Group":
		if len(a) >= 1 {
			p, _ := g.strArg(a[0], env)
			return g.child(o, colonParams(p), names(a[1:]...), nil, env, c.Pos()), true
		}
	case name == "Static" || name == "StaticFS":
		if len(a) >= 1 {
			p, _ := g.strArg(a[0], env)
			g.route(o, env, c.Pos(), []string{"GET", "HEAD"}, joinPath(p, "{*filepath}"), nil)
		}
	case name == "StaticFile" || name == "StaticFileFS":
		if len(a) >= 1 {
			p, _ := g.strArg(a[0], env)
			g.route(o, env, c.Pos(), []string{"GET", "HEAD"}, p, nil)
		}
	case name == "NoRoute" || name == "NoMethod":
		g.route(o, env, c.Pos(), []string{"*"}, "/{*fallback}", a)
	case name == "Run" || name == "RunTLS" || name == "ServeHTTP" || name == "Routes" || name == "SetTrustedProxies" ||
		name == "LoadHTMLGlob" || name == "LoadHTMLFiles" || name == "SetFuncMap" || name == "BasePath" || name == "Handler":
	default:
		return nil, false
	}
	return nil, true
}
