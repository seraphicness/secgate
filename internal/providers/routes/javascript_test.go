package routes

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"testing"
	"time"
)

func TestExpressSample(t *testing.T) {
	list, gaps := extract(t, readTestdata(t, "express"))
	mustNoGaps(t, gaps)
	mustRoutes(t, list, "GET /health", "GET /static/{*}", "HEAD /static/{*}",
		"GET /api/users", "POST /api/users", "GET /api/users/{id}", "GET /api/users/by-name/{name}",
		"DELETE /api/admin/users/{id}", "GET /api/books/{id}", "PUT /api/books/{id}", "* /legacy/{*rest}")
	for _, r := range list {
		before := r.Path == "/health" || r.Path == "/static/{*}"
		if hasGuard(r, "requireLogin") == before {
			t.Errorf("%s: requireLogin on chain = %v (guards %v)", r.Key(), before, r.Guards)
		}
	}
	if r, _ := findRoute(list, "DELETE /api/admin/users/{id}"); !hasGuard(r, "requireRole") {
		t.Errorf("mount middleware missing: %v", r.Guards)
	}
	if r, _ := findRoute(list, "GET /api/users"); hasGuard(r, "requireRole") {
		t.Errorf("mount middleware leaked: %v", r.Guards)
	}
}

func TestFastifySample(t *testing.T) {
	list, gaps := extract(t, readTestdata(t, "fastify"))
	mustNoGaps(t, gaps)
	mustRoutes(t, list, "GET /health", "GET /v1/accounts", "GET /v1/accounts/{id}", "GET /v1/reports", "POST /v1/reports")
	for _, k := range []string{"GET /v1/accounts", "GET /v1/accounts/{id}"} {
		if r, _ := findRoute(list, k); !hasGuard(r, "verifySession") {
			t.Errorf("%s: hook added after the route missing: %v", k, r.Guards)
		}
	}
	if r, _ := findRoute(list, "GET /v1/accounts"); !hasGuard(r, "authenticate") {
		t.Errorf("route option hook missing: %v", r.Guards)
	}
	if r, _ := findRoute(list, "GET /v1/reports"); !hasGuard(r, "verifyStaff") || hasGuard(r, "verifySession") {
		t.Errorf("reports guards wrong: %v", r.Guards)
	}
	if r, _ := findRoute(list, "GET /health"); hasGuard(r, "verifySession") {
		t.Errorf("plugin hook leaked to parent: %v", r.Guards)
	}
}

// extractJS runs the JavaScript extractor over in-memory files and fails when it does not finish within the
// time given.
func extractJS(t *testing.T, files map[string]string, within time.Duration) ([]Route, []gapNote) {
	t.Helper()
	names := make([]string, 0, len(files))
	for n := range files {
		names = append(names, n)
	}
	sort.Strings(names)
	var src []source
	for _, n := range names {
		src = append(src, source{rel: n, data: []byte(files[n])})
	}
	ctx, cancel := context.WithTimeout(context.Background(), within)
	defer cancel()
	p := &project{}
	start := time.Now()
	if err := runJS(ctx, src, p); err != nil {
		t.Fatalf("the extractor did not finish within %v: %v", within, err)
	}
	t.Logf("extracted in %v", time.Since(start))
	return p.flatten(), p.gaps
}

func mustNoGap(t *testing.T, gaps []gapNote, id string) {
	t.Helper()
	for _, g := range gaps {
		if g.id == id {
			t.Errorf("unexpected gap %s at %s:%d: %s", g.id, g.file, g.line, g.title)
		}
	}
}

// A closure that calls the function that made it (a listener that runs its setup again) is made anew by every
// evaluation of that function. Nobody calls it, so it is evaluated at the end, which made it again: the
// evaluator never finished.
func TestJSClosureMadeAgainByItsMaker(t *testing.T) {
	var b strings.Builder
	b.WriteString("const express = require('express')\nconst app = express()\n")
	for i := range 8 {
		fmt.Fprintf(&b, `let state%[1]d = 'new'
function setup%[1]d() {
  state%[1]d = 'ready'
  process.on('reload', () => {
    state%[1]d = 'stale'
    setup%[1]d()
    listeners%[1]d.forEach((f) => f())
  })
}
export function settings%[1]d() {
  setup%[1]d()
  return state%[1]d
}
`, i)
	}
	b.WriteString("app.get('/health', health)\napp.listen(8080)\n")
	list, gaps := extractJS(t, map[string]string{"server.js": b.String()}, 10*time.Second)
	mustRoutes(t, list, "GET /health")
	mustNoGap(t, gaps, gapLimit)
}

// Helpers calling helpers a few times each: the calls multiply along the chain (5^15 here), each evaluated
// again although nothing other code can see changed in between (local variables; a variable given the value it
// has).
func TestJSHelperCallsMultiply(t *testing.T) {
	const n = 16 // maxCallDepth: the deepest helper is still evaluated
	var b strings.Builder
	b.WriteString("const express = require('express')\nconst app = express()\nconst base = '/v1'\nlet last = null\n")
	fmt.Fprintf(&b, "function f%d(r) {\n  const t = base\n  last = base\n  import('./plugins.js')\n  return r\n}\n", n-1)
	for i := n - 2; i >= 0; i-- {
		fmt.Fprintf(&b, "function f%[1]d(r) {\n  let c = f%[2]d(r)\n  c = base\n  c = f%[2]d(r)\n  c = base\n  c = f%[2]d(r)\n  c = base\n  c = f%[2]d(r)\n  c = base\n  return f%[2]d(r)\n}\n", i, i+1)
	}
	b.WriteString("const r = f0(app)\nr.get('/x', h)\n")
	list, gaps := extractJS(t, map[string]string{"server.js": b.String()}, 10*time.Second)
	mustRoutes(t, list, "GET /x")
	mustNoGap(t, gaps, gapLimit)
	if len(gaps) != 1 || gaps[0].id != gapUnresolved {
		t.Errorf("want the dynamic import once, got %v", gapIDs(gaps))
	}
}

// What is remembered of a call is used again only while it holds: a variable assigned since (of the module, of
// an enclosing function), a call that assigns outside itself, adds a route, makes a router, or was cut short.
func TestJSRememberedCallsSeeChanges(t *testing.T) {
	// cut() calls d3 at depth 1, …, d16 calls g at depth 14, g runs at depth 15 and the leaf it calls is cut.
	var deep strings.Builder
	for i := 3; i < maxCallDepth; i++ {
		fmt.Fprintf(&deep, "function d%d(x) { return d%d(x) }\n", i, i+1)
	}
	fmt.Fprintf(&deep, "function d%d(x) { return g(x) }\n", maxCallDepth)
	src := `const express = require('express')
const app = express()
const other = express.Router()
` + deep.String() + `function leaf(x) { return x }
function g(x) { return leaf(x) }
function mk() { return express.Router() }
const shared = require('./shared')
function getR() { return shared.r }
function getS() { return shared.s }
const whole = require('./whole')
function getD() { return whole.d }
let r = null
function pick(x) { r = x }
function current() { return r }
function swap(x) {
  const old = r
  r = x
  return old
}
function wswap(x) { return swap(x) }
function reg(x) { x.get('/twice', h) }
function setup() {
  pick(app)
  const a = current()
  pick(other)
  const b = current()
  a.get('/a', h)
  b.get('/b', h)
  pick(app)
  const c = swap(other)
  const d = swap(other)
  c.get('/c', h)
  d.get('/d', h)
  pick(app)
  const c2 = wswap(other)
  const d2 = wswap(other)
  c2.get('/c2', h)
  d2.get('/d2', h)
  reg(app)
  reg(app)
  const r1 = mk()
  const r2 = mk()
  r1.get('/g', h)
  r2.get('/h', h)
  app.use('/one', r1)
  app.use('/two', r2)
}
function closures() {
  let cur = app
  const get = () => cur
  const a = get()
  cur = other
  const b = get()
  a.get('/e', h)
  b.get('/f', h)
}
function viaExports() {
  shared.setR(app)
  const x = getR()
  shared.setR(other)
  const x2 = getR()
  x.get('/r1', h)
  x2.get('/r2', h)
}
function viaExportsName() {
  shared.setS(app)
  const y = getS()
  shared.setS(other)
  const y2 = getS()
  y.get('/s1', h)
  y2.get('/s2', h)
}
function viaModuleExports() {
  whole.setD(app)
  const z = getD()
  whole.setD(other)
  const z2 = getD()
  z.get('/d1', h)
  z2.get('/d2', h)
}
function cut() {
  const x = d3(other)
  const y = d3(other)
  const z = g(other)
  z.get('/z', h)
}
setup()
closures()
viaExports()
viaExportsName()
viaModuleExports()
cut()
app.use('/o', other)
`
	list, gaps := extractJS(t, map[string]string{"server.js": src, "shared.js": `function setR(x) { module.exports.r = x }
function setS(x) { exports.s = x }
module.exports.setR = setR
exports.setS = setS
`, "whole.js": `function setD(x) { module.exports = { d: x, setD } }
module.exports = { setD }
`}, 10*time.Second)
	gLine := strings.Count(src[:strings.Index(src, "function g(")], "\n") + 1
	mustGap(t, gaps, gapUnresolved, "server.js")
	for _, g := range gaps {
		if g.id != gapUnresolved || g.file != "server.js" || g.line != gLine {
			t.Errorf("unexpected gap %s at %s:%d: %s", g.id, g.file, g.line, g.title)
		}
	}
	mustRoutes(t, list, "GET /a", "GET /o/b", "GET /c", "GET /o/d", "GET /twice", "GET /twice", "GET /one/g", "GET /two/h",
		"GET /e", "GET /o/f", "GET /o/z", "GET /c2", "GET /o/d2", "GET /r1", "GET /s1", "GET /o/r2", "GET /o/s2", "GET /d1", "GET /o/d2")
}

// The same, in a scope holding many functions, which all hold that scope: the scope is described once.
func TestJSClosureMadeAgainAmongManyFunctions(t *testing.T) {
	var b strings.Builder
	b.WriteString("const express = require('express')\nconst app = express()\nlet mode = 'a'\nexport function build(list) {\n")
	for i := range 12 {
		fmt.Fprintf(&b, "  const h%d = (x) => h%d(x)\n", i, (i+1)%12)
	}
	b.WriteString(`  const has = (e, d) => {
    mode = 'b'
    list.some((c) => {
      mode = 'a'
      return has(c, d)
    })
    return h0(e)
  }
  return has
}
app.get('/health', health)
`)
	list, gaps := extractJS(t, map[string]string{"server.js": b.String()}, 10*time.Second)
	mustRoutes(t, list, "GET /health")
	mustNoGap(t, gaps, gapLimit)
}

// A closure made again in a scope that holds a new value each time is a new function each time; how many such
// are evaluated at the end is bounded.
func TestJSClosureInGrowingScopes(t *testing.T) {
	src := `const lib = require('somelib')
function grow(x) {
  process.on('e', () => grow(x.next))
}
grow(lib)
`
	_, gaps := extractJS(t, map[string]string{"a.js": src}, 10*time.Second)
	mustGap(t, gaps, gapLimit, "a.js")
}

// The description of values is bounded in size and depth; a scope is described once, also when the functions
// in it hold it.
func TestJSValueKeyBounds(t *testing.T) {
	ev := &jsEval{}
	key := func(v jsValue, content bool) bool {
		k := jsKey{content: content}
		return k.value(v, maxKeyDepth)
	}
	big := map[string]jsValue{}
	for i := range maxKeyBytes / 4 {
		big[fmt.Sprint("k", i)] = jsValue{}
	}
	if key(jsValue{props: big}, false) {
		t.Error("a description longer than maxKeyBytes accepted")
	}
	small := jsValue{props: map[string]jsValue{"a": {isStr: true, strs: []string{"x"}}}}
	if !key(small, false) {
		t.Error("a small object refused")
	}
	nested := jsValue{}
	for range maxKeyDepth + 1 {
		nested = jsValue{list: []jsValue{nested}}
	}
	if key(nested, false) {
		t.Error("a value nested deeper than maxKeyDepth accepted")
	}
	// Scopes whose functions hold them: a recursive arrow function, and twenty helpers beside each other, in a
	// function's scope inside another's.
	file := &jsFile{rel: "a.js"}
	module := &jsEnv{vars: map[string]jsValue{}}
	outer := &jsEnv{vars: map[string]jsValue{}, parent: module}
	scope := &jsEnv{vars: map[string]jsValue{}, parent: outer}
	self := &jsFunc{file: file, body: span{1, 2}, env: scope}
	scope.vars["h"] = jsValue{fn: self}
	for i := range 20 {
		scope.vars[fmt.Sprint("g", i)] = jsValue{fn: &jsFunc{file: file, body: span{10 + i, 11 + i}, env: scope}}
		outer.vars[fmt.Sprint("o", i)] = jsValue{fn: &jsFunc{file: file, body: span{40 + i, 41 + i}, env: outer}}
	}
	if !key(jsValue{fn: self}, true) {
		t.Error("a recursive closure refused")
	}
	k, ok := ev.closureKey(self)
	if !ok {
		t.Fatal("closureKey refused a closure among many functions")
	}
	if len(k) > 2048 {
		t.Errorf("closureKey is %d bytes for 42 bindings", len(k))
	}
	// Literals made again in scopes of the same content have the same key; another value, another key.
	again := &jsEnv{vars: map[string]jsValue{}, parent: outer}
	selfAgain := &jsFunc{file: file, body: span{1, 2}, env: again}
	again.vars["h"] = jsValue{fn: selfAgain}
	for i := range 20 {
		again.vars[fmt.Sprint("g", i)] = jsValue{fn: &jsFunc{file: file, body: span{10 + i, 11 + i}, env: again}}
	}
	if k2, _ := ev.closureKey(selfAgain); k2 != k {
		t.Errorf("same content, different keys:\n %s\n %s", k, k2)
	}
	again.vars["g3"] = jsValue{isStr: true, strs: []string{"/x"}}
	if k3, _ := ev.closureKey(selfAgain); k3 == k {
		t.Error("different content, same key")
	}
}

// Routes added to the same value of unknown origin go to one router, with one gap.
func TestJSUnknownReceiverOneRouter(t *testing.T) {
	list, gaps := extractJS(t, map[string]string{"routes.js": "api.get('/a', h)\napi.post('/b', h)\napi.put('/c', h)\n"}, 10*time.Second)
	mustRoutes(t, list, "GET /a", "POST /b", "PUT /c")
	if len(gaps) != 1 || gaps[0].id != gapUnresolved {
		t.Errorf("want one gap for the unknown router, got %v", gapIDs(gaps))
	}
}

// A module first evaluated inside a call (zlazy.js comes after server.js) outlives the call: a call that changes
// the module's variables changed something, also when it evaluated the module itself.
func TestJSModuleEvaluatedInsideACall(t *testing.T) {
	list, gaps := extractJS(t, map[string]string{
		"server.js": `const express = require('express')
const app = express()
const { one, two } = require('./routers')
app.use('/one', one)
app.use('/two', two)
function useLazy() { return require('./zlazy').flip() }
function lazySetup() {
  const p = useLazy()
  const q = useLazy()
  p.get('/p', h)
  q.get('/q', h)
}
lazySetup()
`,
		"routers.js": "const express = require('express')\nexports.one = express.Router()\nexports.two = express.Router()\n",
		"zlazy.js": `import { one, two } from './routers'
let cur = one
let nxt = two
export function flip() {
  const old = cur
  cur = nxt
  nxt = old
  return cur
}
`}, 10*time.Second)
	mustNoGaps(t, gaps)
	mustRoutes(t, list, "GET /two/p", "GET /one/q")
}
