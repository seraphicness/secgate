package routes

import (
	"go/ast"
	"strings"
)

// net/http of the standard library, with the patterns of Go 1.22 and later (net/http/pattern.go of Go 1.26,
// parsePattern lines 84-120 and 130-180): "[METHOD ][HOST]/PATH"; "{name}" is one segment, "{name...}" the
// rest of the path, "{$}" the end of the path; a path ending in "/" matches everything below it. A pattern
// without a method matches every method. A handler that is itself a ServeMux (directly, or through
// http.StripPrefix) is followed as a mounted router.
//
// The host part of a pattern is dropped: rules are written against paths.

func init() {
	registerGoLib(goLib{
		id:         "net/http",
		imports:    []string{"net/http"},
		construct:  func(fn string) bool { return fn == "NewServeMux" || fn == "DefaultServeMux" },
		method:     netHTTPMethod,
		routerType: func(_, name string) bool { return name == "ServeMux" },
	})
}

func netHTTPMethod(g *goEval, o *object, name string, c *ast.CallExpr, env *goEnv) (*object, bool) {
	if o == nil {
		switch name {
		case "Handle", "HandleFunc":
			o = g.defaultObject(goLibByID("net/http"), "DefaultServeMux", env.file)
		case "StripPrefix", "TimeoutHandler", "MaxBytesHandler", "AllowQuerySemicolons":
			idx := 0
			if name == "StripPrefix" {
				idx = 1
			}
			if len(c.Args) > idx {
				return g.eval(c.Args[idx], env, 1), true
			}
			return nil, true
		default:
			return nil, false
		}
	}
	switch name {
	case "Handle", "HandleFunc":
	default:
		return nil, false
	}
	if len(c.Args) != 2 {
		return nil, true
	}
	pattern, _ := g.strArg(c.Args[0], env)
	method, p := splitGoPattern(pattern)
	if child := g.eval(c.Args[1], env, 1); child != nil {
		g.p.add(o, entry{kind: eMount, prefix: strings.TrimSuffix(p, "/"), guards: names(c.Args[1]), child: child,
			file: env.file.rel, line: g.line(env.file, c.Pos())})
		return nil, true
	}
	g.route(o, env, c.Pos(), []string{method}, goPath(p), c.Args[1:])
	return nil, true
}

func goLibByID(id string) goLib {
	for _, l := range goLibs {
		if l.id == id {
			return l
		}
	}
	return goLib{id: id}
}

// splitGoPattern splits "GET example.com/x" into the method ("*" when absent) and the path.
func splitGoPattern(s string) (method, p string) {
	method = "*"
	if i := strings.IndexAny(s, " \t"); i >= 0 {
		method, s = strings.ToUpper(s[:i]), strings.TrimLeft(s[i+1:], " \t")
	}
	if i := strings.IndexByte(s, '/'); i > 0 {
		s = s[i:] // drop the host
	}
	return method, s
}

// goPath writes a Go pattern path in the inventory's form.
func goPath(p string) string {
	if strings.HasSuffix(p, "/{$}") {
		return strings.TrimSuffix(p, "{$}")
	}
	if strings.HasSuffix(p, "/") {
		p += "{*}"
	}
	segs := strings.Split(p, "/")
	for i, s := range segs {
		if strings.HasPrefix(s, "{") && strings.HasSuffix(s, "...}") {
			segs[i] = "{*" + strings.TrimSuffix(s[1:], "...}") + "}"
		}
	}
	return strings.Join(segs, "/")
}
