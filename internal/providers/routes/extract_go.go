package routes

import (
	"bytes"
	"context"
	"go/ast"
	"go/parser"
	"go/token"
	"path"
	"strconv"
	"strings"
)

// The Go extractor reads Go source with the standard library's own parser and follows routers of net/http
// (Go 1.22 patterns), chi v5 and gin. The libraries are described by tables (goLib) that each register in a
// file of their own: extract_go_nethttp.go, extract_go_chi.go, extract_go_gin.go.
//
// Go routers are values reached through pointers or interfaces: a function that is given a router adds to
// that same router. The evaluation therefore binds a router parameter to the router the caller passes, and
// entries land in the caller's router at the point of the call, which keeps the order Use and Group depend on.
// Functions are found by name in their package (the folder), or in another package of the same module through
// its import path; a function that returns a router is evaluated once.

// goLib describes one routing library.
type goLib struct {
	id      string
	imports []string // import paths; a longer path below one matches (".../v5")
	// construct recognises a call of a package function that makes a router (pkg is the function's name).
	construct func(fn string) bool
	// method handles a method call on a router of this library. It returns a router when the call yields
	// one (gin Group, chi With and Route), and handled false for a method the table does not know.
	method func(g *goEval, o *object, name string, call *ast.CallExpr, env *goEnv) (result *object, handled bool)
	// routerType recognises the type of a parameter that carries a router of this library ("chi.Router").
	routerType func(pkg, name string) bool
}

var goLibs []goLib

func registerGoLib(l goLib) { goLibs = append(goLibs, l) }

func init() {
	registerExtractor(extractor{
		id:    "go",
		wants: func(rel string) bool { return strings.HasSuffix(rel, ".go") || path.Base(rel) == "go.mod" },
		relevant: func(data []byte) bool {
			return bytes.Contains(data, []byte("module ")) || bytes.Contains(data, []byte("func "))
		},
		run: runGo,
	})
}

type goFile struct {
	rel     string
	dir     string
	fset    *token.FileSet
	file    *ast.File
	imports map[string]string // local name → import path
}

type goFunc struct {
	file *goFile
	decl *ast.FuncDecl
}

type goPkg struct {
	dir    string
	funcs  map[string][]*goFunc
	consts map[string]string
	vars   map[string]*object
}

type goEval struct {
	ctx     context.Context
	p       *project
	modules map[string]string // module path → folder
	pkgs    map[string]*goPkg // folder → package
	memo    map[*ast.FuncDecl]*object
	active  map[*ast.FuncDecl]bool
	called  map[*ast.FuncDecl]bool
	depth   int
	files   []*goFile
}

// goEnv is the routers bound to names in one function, with the package's variables behind it.
type goEnv struct {
	vars map[string]*object
	pkg  *goPkg
	file *goFile
}

func (e *goEnv) get(name string) *object {
	if o, ok := e.vars[name]; ok {
		return o
	}
	return e.pkg.vars[name]
}

func runGo(ctx context.Context, files []source, p *project) error {
	g := &goEval{ctx: ctx, p: p, modules: map[string]string{}, pkgs: map[string]*goPkg{},
		memo: map[*ast.FuncDecl]*object{}, active: map[*ast.FuncDecl]bool{}, called: map[*ast.FuncDecl]bool{}}
	for _, f := range files {
		if path.Base(f.rel) == "go.mod" {
			for _, line := range strings.Split(string(f.data), "\n") {
				if rest, ok := strings.CutPrefix(strings.TrimSpace(line), "module "); ok {
					g.modules[strings.Trim(strings.TrimSpace(rest), `"`)] = path.Dir(f.rel)
				}
			}
		}
	}
	for _, f := range files {
		if !strings.HasSuffix(f.rel, ".go") {
			continue
		}
		fset := token.NewFileSet()
		file, err := parser.ParseFile(fset, f.rel, f.data, parser.SkipObjectResolution)
		if err != nil {
			p.gap(gapFileUnread, f.rel, 0, "Go 소스 파일을 해석하지 못해 그 안의 경로를 찾지 못했어요: "+f.rel, "이 파일은 살피지 않았어요 ("+clean(err.Error(), 300)+").")
			continue
		}
		gf := &goFile{rel: f.rel, dir: path.Dir(f.rel), fset: fset, file: file, imports: map[string]string{}}
		for _, imp := range file.Imports {
			ip, err := strconv.Unquote(imp.Path.Value)
			if err != nil {
				continue
			}
			name := path.Base(ip)
			if strings.HasPrefix(name, "v") && len(name) > 1 && strings.Trim(name[1:], "0123456789") == "" {
				name = path.Base(path.Dir(ip)) // ".../chi/v5" is package chi
			}
			if imp.Name != nil {
				name = imp.Name.Name
			}
			gf.imports[name] = ip
		}
		g.files = append(g.files, gf)
		pkg := g.pkg(gf.dir)
		for _, d := range file.Decls {
			switch d := d.(type) {
			case *ast.FuncDecl:
				if d.Body != nil {
					pkg.funcs[d.Name.Name] = append(pkg.funcs[d.Name.Name], &goFunc{file: gf, decl: d})
				}
			case *ast.GenDecl:
				for _, s := range d.Specs {
					vs, ok := s.(*ast.ValueSpec)
					if !ok {
						continue
					}
					for i, n := range vs.Names {
						if i < len(vs.Values) {
							if lit, ok := vs.Values[i].(*ast.BasicLit); ok && lit.Kind == token.STRING && d.Tok == token.CONST {
								if v, err := strconv.Unquote(lit.Value); err == nil {
									pkg.consts[n.Name] = v
								}
							}
						}
					}
				}
			}
		}
	}
	// Package-level router variables ("var r = chi.NewRouter()").
	for _, gf := range g.files {
		env := &goEnv{vars: map[string]*object{}, pkg: g.pkg(gf.dir), file: gf}
		for _, d := range gf.file.Decls {
			if gd, ok := d.(*ast.GenDecl); ok && gd.Tok == token.VAR {
				for _, s := range gd.Specs {
					vs := s.(*ast.ValueSpec)
					for i, n := range vs.Names {
						if i < len(vs.Values) {
							if o := g.eval(vs.Values[i], env, 0); o != nil {
								env.pkg.vars[n.Name] = o
							}
						}
					}
				}
			}
		}
	}
	var withParams []*goFunc
	for _, gf := range g.files {
		for _, d := range gf.file.Decls {
			fd, ok := d.(*ast.FuncDecl)
			if !ok || fd.Body == nil {
				continue
			}
			if err := ctx.Err(); err != nil {
				return err
			}
			fn := &goFunc{file: gf, decl: fd}
			if g.routerParams(gf, fd.Type) > 0 {
				withParams = append(withParams, fn)
				continue
			}
			g.callFunc(fn, nil, gf, fd.Pos())
		}
	}
	for _, fn := range withParams {
		if !g.called[fn.decl] {
			g.callFunc(fn, nil, fn.file, fn.decl.Pos())
		}
	}
	return nil
}

func (g *goEval) pkg(dir string) *goPkg {
	p := g.pkgs[dir]
	if p == nil {
		p = &goPkg{dir: dir, funcs: map[string][]*goFunc{}, consts: map[string]string{}, vars: map[string]*object{}}
		g.pkgs[dir] = p
	}
	return p
}

func (g *goEval) line(f *goFile, pos token.Pos) int { return f.fset.Position(pos).Line }

// lib returns the library a package name of a file stands for.
func (g *goEval) lib(f *goFile, name string) (goLib, bool) {
	ip, ok := f.imports[name]
	if !ok {
		return goLib{}, false
	}
	for _, l := range goLibs {
		for _, want := range l.imports {
			if ip == want || strings.HasPrefix(ip, want+"/") {
				return l, true
			}
		}
	}
	return goLib{}, false
}

// routerParams counts the parameters whose type is a router of a known library.
func (g *goEval) routerParams(f *goFile, ft *ast.FuncType) int {
	n := 0
	if ft.Params == nil {
		return 0
	}
	for _, field := range ft.Params.List {
		if g.isRouterType(f, field.Type) {
			n += max(1, len(field.Names))
		}
	}
	return n
}

func (g *goEval) isRouterType(f *goFile, t ast.Expr) bool {
	if s, ok := t.(*ast.StarExpr); ok {
		t = s.X
	}
	sel, ok := t.(*ast.SelectorExpr)
	if !ok {
		return false
	}
	pkg, ok := sel.X.(*ast.Ident)
	if !ok {
		return false
	}
	l, ok := g.lib(f, pkg.Name)
	return ok && l.routerType != nil && l.routerType(pkg.Name, sel.Sel.Name)
}

// callFunc evaluates a function declaration with the routers passed to it (nil for none).
func (g *goEval) callFunc(fn *goFunc, args []*object, at *goFile, pos token.Pos) *object {
	d := fn.decl
	g.called[d] = true
	memo := len(args) == 0
	if memo {
		if o, ok := g.memo[d]; ok {
			return o
		}
	}
	if g.active[d] || g.depth >= maxCallDepth {
		g.p.gap(gapUnresolved, at.rel, g.line(at, pos), "함수가 자기 자신을 부르거나 너무 깊이 불려 라우터를 끝까지 따라가지 못했어요: "+d.Name.Name,
			"이 호출이 더하는 경로는 목록에 없어요.")
		return nil
	}
	g.active[d] = true
	g.depth++
	defer func() { g.active[d] = false; g.depth-- }()
	env := &goEnv{vars: map[string]*object{}, pkg: g.pkg(fn.file.dir), file: fn.file}
	g.bindParams(fn.file, d.Type, args, env)
	result := g.block(d.Body, env)
	if memo {
		g.memo[d] = result
	}
	return result
}

// bindParams binds the router parameters of a function, in order, to the routers passed; a router
// parameter nothing was passed for gets a fresh router (the function is then read on its own).
func (g *goEval) bindParams(f *goFile, ft *ast.FuncType, args []*object, env *goEnv) {
	if ft.Params == nil {
		return
	}
	k := 0
	for _, field := range ft.Params.List {
		names := field.Names
		if len(names) == 0 {
			names = []*ast.Ident{{Name: "_"}}
		}
		for _, n := range names {
			var o *object
			if k < len(args) {
				o = args[k]
			}
			k++
			if o == nil && g.isRouterType(f, field.Type) {
				o = g.p.newObject(g.typeLib(f, field.Type), n.Name, f.rel, g.line(f, n.Pos()))
			}
			if o != nil {
				env.vars[n.Name] = o
			}
		}
	}
}

func (g *goEval) typeLib(f *goFile, t ast.Expr) string {
	if s, ok := t.(*ast.StarExpr); ok {
		t = s.X
	}
	if sel, ok := t.(*ast.SelectorExpr); ok {
		if pkg, ok := sel.X.(*ast.Ident); ok {
			if l, ok := g.lib(f, pkg.Name); ok {
				return l.id
			}
		}
	}
	return "go"
}

// block walks the statements of a body in order and returns the router a return statement gives back.
func (g *goEval) block(body *ast.BlockStmt, env *goEnv) *object {
	var result *object
	ast.Inspect(body, func(n ast.Node) bool {
		if g.ctx.Err() != nil {
			return false
		}
		switch n := n.(type) {
		case *ast.AssignStmt:
			for i, rhs := range n.Rhs {
				o := g.eval(rhs, env, 0)
				if i < len(n.Lhs) {
					if id, ok := n.Lhs[i].(*ast.Ident); ok {
						if o != nil {
							env.vars[id.Name] = o
						} else if n.Tok == token.DEFINE {
							delete(env.vars, id.Name)
						}
					}
				}
			}
			return false
		case *ast.ValueSpec:
			for i, v := range n.Values {
				if o := g.eval(v, env, 0); o != nil && i < len(n.Names) {
					env.vars[n.Names[i].Name] = o
				}
			}
			return false
		case *ast.ReturnStmt:
			for _, r := range n.Results {
				if o := g.eval(r, env, 0); o != nil {
					result = o
				}
			}
			return false
		case *ast.CallExpr:
			g.eval(n, env, 0)
			return false
		case *ast.FuncLit:
			// A closure that is not an argument of a router call: read with the same names.
			g.block(n.Body, env)
			return false
		}
		return true
	})
	return result
}

// eval evaluates an expression; it returns the router the expression yields, if any. Calls are performed:
// a route registration is recorded when it is evaluated.
func (g *goEval) eval(e ast.Expr, env *goEnv, depth int) *object {
	if depth > maxExprDepth {
		g.p.gap(gapUnresolved, env.file.rel, g.line(env.file, e.Pos()), "식이 너무 깊게 겹쳐 있어요", "이 식이 더하는 경로는 목록에 없어요.")
		return nil
	}
	switch e := e.(type) {
	case *ast.Ident:
		return env.get(e.Name)
	case *ast.ParenExpr:
		return g.eval(e.X, env, depth+1)
	case *ast.UnaryExpr:
		return g.eval(e.X, env, depth+1)
	case *ast.SelectorExpr:
		// http.DefaultServeMux and the like.
		if pkg, ok := e.X.(*ast.Ident); ok && env.get(pkg.Name) == nil {
			if l, ok := g.lib(env.file, pkg.Name); ok && l.construct != nil && l.construct(e.Sel.Name) {
				return g.defaultObject(l, e.Sel.Name, env.file)
			}
		}
		return nil
	case *ast.FuncLit:
		g.block(e.Body, env)
		return nil
	case *ast.CompositeLit:
		for _, el := range e.Elts {
			if kv, ok := el.(*ast.KeyValueExpr); ok {
				g.eval(kv.Value, env, depth+1)
			} else {
				g.eval(el, env, depth+1)
			}
		}
		return nil
	case *ast.CallExpr:
		return g.call(e, env, depth)
	}
	return nil
}

// defaults holds objects that exist once per program (http.DefaultServeMux).
var _ = 0

func (g *goEval) defaultObject(l goLib, name string, f *goFile) *object {
	key := "default:" + l.id + ":" + name
	for _, o := range g.p.objects {
		if o.name == key {
			return o
		}
	}
	return g.p.newObject(l.id, key, f.rel, 1)
}

// goSinks are calls that take a router and serve it as it is; passing a router to them adds no route.
var goSinks = map[string]bool{
	"ListenAndServe": true, "ListenAndServeTLS": true, "Serve": true, "ServeTLS": true, "Run": true, "RunTLS": true,
	"RunListener": true, "Fatal": true, "Fatalf": true, "Println": true, "Printf": true, "Print": true, "NewServer": true,
	"NewUnstartedServer": true, "NewTLSServer": true, "ServeHTTP": true, "Shutdown": true, "Close": true,
}

func (g *goEval) call(c *ast.CallExpr, env *goEnv, depth int) *object {
	f := env.file
	line := g.line(f, c.Pos())
	switch fun := c.Fun.(type) {
	case *ast.SelectorExpr:
		name := fun.Sel.Name
		if pkg, ok := fun.X.(*ast.Ident); ok && env.get(pkg.Name) == nil {
			if l, ok := g.lib(f, pkg.Name); ok {
				if l.construct != nil && l.construct(name) {
					return g.p.newObject(l.id, pkg.Name+"."+name, f.rel, line)
				}
				// A package function of the library called with a router-less meaning (http.HandleFunc on the
				// default mux, http.StripPrefix): the table decides.
				if res, handled := l.method(g, nil, name, c, env); handled {
					return res
				}
				g.args(c, env, depth, name)
				return nil
			}
			if ip, ok := f.imports[pkg.Name]; ok {
				if dir, ok := g.importDir(ip); ok {
					return g.callNamed(g.pkg(dir), name, c, env, depth)
				}
				g.args(c, env, depth, name)
				return nil
			}
		}
		if o := g.eval(fun.X, env, depth+1); o != nil {
			for _, l := range goLibs {
				if l.id == o.framework {
					if res, handled := l.method(g, o, name, c, env); handled {
						return res
					}
				}
			}
			if !goSinks[name] {
				g.p.gap(gapUnresolved, f.rel, line, "라우터의 메서드를 알지 못해요: "+name,
					"secgate 가 모르는 라우터 메서드예요. 이 호출이 더하는 경로는 목록에 없어요.")
			}
			return nil
		}
		// A method of some other value: look for a function of that name in the package.
		if fns := env.pkg.funcs[name]; len(fns) > 0 {
			return g.callNamed(env.pkg, name, c, env, depth)
		}
		g.args(c, env, depth, name)
		return nil
	case *ast.Ident:
		if fns := env.pkg.funcs[fun.Name]; len(fns) > 0 {
			return g.callNamed(env.pkg, fun.Name, c, env, depth)
		}
		g.args(c, env, depth, fun.Name)
		return nil
	case *ast.FuncLit:
		g.block(fun.Body, env)
		return nil
	}
	g.args(c, env, depth, "")
	return nil
}

// args evaluates the arguments of a call this extractor does not follow. A router among them is a gap: the
// callee may add routes to it.
func (g *goEval) args(c *ast.CallExpr, env *goEnv, depth int, callee string) {
	for _, a := range c.Args {
		if o := g.eval(a, env, depth+1); o != nil && !goSinks[callee] {
			g.p.gap(gapUnresolved, env.file.rel, g.line(env.file, a.Pos()), "라우터를 따라가지 못하는 함수에 넘겼어요: "+callee,
				"이 함수는 저장소 안에서 찾지 못했어요. 이 함수가 라우터에 경로를 더한다면 그 경로는 목록에 없어요.")
		}
	}
}

// callNamed calls a function of a package by name, with the routers among the arguments.
func (g *goEval) callNamed(pkg *goPkg, name string, c *ast.CallExpr, env *goEnv, depth int) *object {
	fns := pkg.funcs[name]
	line := g.line(env.file, c.Pos())
	if len(fns) != 1 {
		if len(fns) > 1 {
			g.p.gap(gapUnresolved, env.file.rel, line, "같은 이름의 함수가 여럿이라 어느 것인지 정하지 못했어요: "+name,
				"이 호출이 가리키는 함수를 하나로 정하지 못했어요. 이 호출이 더하는 경로는 목록에 없어요.")
		}
		g.args(c, env, depth, name)
		return nil
	}
	fn := fns[0]
	var args []*object
	any := false
	for _, a := range c.Args {
		o := g.eval(a, env, depth+1)
		if lit, ok := a.(*ast.FuncLit); ok && o == nil {
			_ = lit
		}
		if o != nil {
			any = true
		}
		args = append(args, o)
	}
	if !any {
		args = nil
	}
	return g.callFunc(fn, args, env.file, c.Pos())
}

// importDir finds the folder of an import path inside a module of the tree.
func (g *goEval) importDir(ip string) (string, bool) {
	best := ""
	for mod := range g.modules {
		if (ip == mod || strings.HasPrefix(ip, mod+"/")) && len(mod) > len(best) {
			best = mod
		}
	}
	if best == "" {
		return "", false
	}
	dir := path.Join(g.modules[best], strings.TrimPrefix(ip, best))
	if dir == "" {
		dir = "."
	}
	return path.Clean(dir), true
}

// --- helpers shared by the library tables ---

// strArg reads a string argument: a literal or a constant of the package. Anything else is a gap and "{?}".
func (g *goEval) strArg(e ast.Expr, env *goEnv) (string, bool) {
	switch e := e.(type) {
	case *ast.BasicLit:
		if e.Kind == token.STRING {
			if v, err := strconv.Unquote(e.Value); err == nil {
				return v, true
			}
		}
	case *ast.Ident:
		if v, ok := env.pkg.consts[e.Name]; ok {
			return v, true
		}
	case *ast.SelectorExpr:
		// http.MethodGet and the like, and a string constant of another package of the module.
		if id, ok := e.X.(*ast.Ident); ok {
			ip := env.file.imports[id.Name]
			if m, ok := strings.CutPrefix(e.Sel.Name, "Method"); ok && ip == "net/http" && m != "" {
				return strings.ToUpper(m), true
			}
			if dir, ok := g.importDir(ip); ok && ip != "" {
				if v, ok := g.pkg(dir).consts[e.Sel.Name]; ok {
					return v, true
				}
			}
		}
	}
	g.p.gap(gapUnresolved, env.file.rel, g.line(env.file, e.Pos()), "경로가 고정된 글자가 아니라 실행해 봐야 알 수 있어요",
		"이 경로는 코드를 실행해야 정해져요. 목록에는 {?} 로 넣었어요. 이 자리의 실제 경로는 규칙 검사에서 빠질 수 있어요.")
	return "{?}", false
}

// names returns the identifiers written in expressions: the material guards are looked for in.
func names(list ...ast.Expr) []string {
	var out []string
	for _, e := range list {
		ast.Inspect(e, func(n ast.Node) bool {
			if id, ok := n.(*ast.Ident); ok {
				out = append(out, id.Name)
			}
			return true
		})
	}
	return mergeNames(nil, out)
}

// handlerOf names the handler of a registration: the last identifier of the last argument.
func handlerOf(e ast.Expr) string {
	switch e := e.(type) {
	case *ast.Ident:
		return e.Name
	case *ast.SelectorExpr:
		return e.Sel.Name
	case *ast.CallExpr:
		if len(e.Args) > 0 {
			return handlerOf(e.Args[len(e.Args)-1])
		}
		return handlerOf(e.Fun)
	case *ast.FuncLit:
		return "closure"
	}
	return "expression"
}

// route records a route on o.
func (g *goEval) route(o *object, env *goEnv, pos token.Pos, methods []string, p string, handlers []ast.Expr) {
	h := "?"
	if len(handlers) > 0 {
		h = handlerOf(handlers[len(handlers)-1])
	}
	for _, hd := range handlers {
		if fl, ok := hd.(*ast.FuncLit); ok {
			g.block(fl.Body, env)
		}
	}
	g.p.add(o, entry{kind: eRoute, route: routeDecl{methods: methods, path: p, handler: h, guards: names(handlers...)},
		file: env.file.rel, line: g.line(env.file, pos)})
}

// child evaluates a function literal or a named function value with its first parameter bound to a new
// router, which is mounted on o under prefix with guards. It returns the new router.
func (g *goEval) child(o *object, prefix string, guards []string, fnExpr ast.Expr, env *goEnv, pos token.Pos) *object {
	c := g.p.newObject(o.framework, o.name, env.file.rel, g.line(env.file, pos))
	g.p.add(o, entry{kind: eMount, prefix: prefix, guards: guards, child: c, file: env.file.rel, line: g.line(env.file, pos)})
	if fnExpr == nil {
		return c
	}
	switch fn := fnExpr.(type) {
	case *ast.FuncLit:
		inner := &goEnv{vars: map[string]*object{}, pkg: env.pkg, file: env.file}
		for k, v := range env.vars {
			inner.vars[k] = v
		}
		if fn.Type.Params != nil && len(fn.Type.Params.List) > 0 && len(fn.Type.Params.List[0].Names) > 0 {
			inner.vars[fn.Type.Params.List[0].Names[0].Name] = c
		}
		g.block(fn.Body, inner)
	default:
		name := handlerOf(fnExpr)
		pkg := env.pkg
		if sel, ok := fnExpr.(*ast.SelectorExpr); ok {
			if id, ok := sel.X.(*ast.Ident); ok {
				if ip, ok := env.file.imports[id.Name]; ok {
					if dir, ok := g.importDir(ip); ok {
						pkg = g.pkg(dir)
					}
				}
			}
		}
		fns := pkg.funcs[name]
		if len(fns) != 1 {
			g.p.gap(gapUnresolved, env.file.rel, g.line(env.file, pos), "라우터를 채우는 함수를 찾지 못했어요: "+name,
				"이 자리에 넘긴 함수를 저장소 안에서 하나로 찾지 못했어요. 그 함수가 더하는 경로는 목록에 없어요.")
			return c
		}
		g.callFunc(fns[0], []*object{c}, env.file, pos)
	}
	return c
}
