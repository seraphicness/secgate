package routes

import (
	"fmt"
	"sort"
	"strings"
)

// The extractors do not produce routes directly. They describe what the code builds — routers and what is
// done to them, in source order — and flatten turns that description into the list of routes a server
// answers, with their full paths and the names written on each route's chain. The description is the same
// for every framework:
//
//	object   one router (an axum Router value, an Express router, a chi mux, a FastAPI APIRouter, a Flask
//	         blueprint, a Fastify plugin context); it has a list of entries in the order the code adds them
//	entry    a route; a middleware that applies to the routes added after it (Express, gin, chi); a
//	         middleware that applies to every route of the object (Flask before_request, FastAPI router
//	         dependencies, Fastify hooks); a layer that applies to the routes added before it (axum); or a
//	         child object mounted under a prefix
//
// How each framework maps onto this is documented in its extractor, with the source of the framework it
// rests on.

// entryKind says what an entry is.
type entryKind uint8

const (
	eRoute  entryKind = iota + 1
	eUse              // applies to entries after it
	eUseAll           // applies to every entry of the object
	eLayer            // applies to the routes emitted before it by this object
	eMount            // a child object under a prefix
)

// entry is one step in building a router.
type entry struct {
	kind   entryKind
	route  routeDecl // eRoute
	guards []string  // eUse, eUseAll, eLayer, eMount
	// prefix is the mount path of eMount, or the path an eUse is limited to (Express "app.use('/p', mw)").
	prefix string
	// replaceOwn: the mount's prefix replaces the child's own prefix (Flask register_blueprint url_prefix).
	replaceOwn bool
	child      *object // eMount
	file       string
	line       int
}

// routeDecl is a route as written: methods, path relative to its object, handler name and the names written
// on its own chain.
type routeDecl struct {
	methods []string // upper case; "*" for any method
	path    string
	handler string
	guards  []string
}

// object is one router.
type object struct {
	framework string
	name      string // what the code calls it, for messages
	file      string
	line      int
	// prefix is the object's own prefix (FastAPI APIRouter(prefix=…), Flask Blueprint(url_prefix=…)).
	prefix  string
	entries []entry
	mounted int // how many entries of other objects mount it
}

// Route is one route of the inventory: what a request can reach, and the names written on its chain.
type Route struct {
	Framework string   `json:"framework"`
	Method    string   `json:"method"` // upper case; "*" for any method
	Path      string   `json:"path"`
	Handler   string   `json:"handler,omitempty"`
	File      string   `json:"file"`
	Line      int      `json:"line"`
	Guards    []string `json:"guards,omitempty"`
}

// Key is the route's method and path, as rules are matched against it.
func (r Route) Key() string { return r.Method + " " + r.Path }

// gapNote is something an extractor could not resolve.
type gapNote struct {
	id     string // gap finding id
	file   string
	line   int
	title  string // Korean, one line
	detail string // Korean
}

// Bounds of the model.
const (
	maxObjects    = 50_000
	maxEntries    = 500_000
	maxRoutes     = 50_000
	maxMountDepth = 32
	maxGuards     = 64 // names kept per route
)

// project is everything the extractors found in one tree.
type project struct {
	objects  []*object
	entries  int
	gaps     []gapNote
	gapsSeen map[gapNote]bool // a gap noted again (the same code evaluated again) is one gap
	full     bool             // a bound was reached; the description is incomplete
}

func (p *project) newObject(framework, name, file string, line int) *object {
	o := &object{framework: framework, name: name, file: file, line: line}
	if len(p.objects) >= maxObjects {
		p.limit(file, line, "라우터 객체")
		return o // not recorded
	}
	p.objects = append(p.objects, o)
	return o
}

func (p *project) add(o *object, e entry) {
	if o == nil {
		return
	}
	if p.entries >= maxEntries {
		p.limit(e.file, e.line, "라우터 항목")
		return
	}
	p.entries++
	if e.kind == eMount && e.child != nil {
		e.child.mounted++
	}
	o.entries = append(o.entries, e)
}

func (p *project) gap(id, file string, line int, title, detail string) {
	note := gapNote{id: id, file: file, line: line, title: title, detail: detail}
	if p.gapsSeen[note] {
		return
	}
	if len(p.gaps) >= maxGapNotes {
		if !p.full {
			p.full = true
			p.gaps = append(p.gaps, gapNote{id: gapLimit, file: file, line: line,
				title:  "풀지 못한 곳이 너무 많아 나머지는 하나씩 적지 않았어요",
				detail: fmt.Sprintf("풀지 못한 곳이 %d개를 넘었어요. 나머지는 목록에 없어요.", maxGapNotes)})
		}
		return
	}
	if p.gapsSeen == nil {
		p.gapsSeen = map[gapNote]bool{}
	}
	p.gapsSeen[note] = true
	p.gaps = append(p.gaps, note)
}

func (p *project) limit(file string, line int, what string) {
	if p.full {
		return
	}
	p.full = true
	p.gaps = append(p.gaps, gapNote{id: gapLimit, file: file, line: line,
		title:  what + " 수가 한도를 넘어 나머지는 살피지 못했어요",
		detail: "이 저장소의 " + what + " 수가 secgate 의 한도를 넘었어요. 한도를 넘은 부분의 경로는 목록에 없어요."})
}

const maxGapNotes = 5000

// flatten lists every route reachable from the objects that no other object mounts.
func (p *project) flatten() []Route {
	var out []Route
	for _, o := range p.objects {
		if o.mounted > 0 {
			continue
		}
		p.walk(o, "", nil, 0, map[*object]bool{}, &out)
	}
	return out
}

func (p *project) walk(o *object, prefix string, inherited []string, depth int, onPath map[*object]bool, out *[]Route) {
	if depth > maxMountDepth {
		p.gap(gapUnresolved, o.file, o.line, "라우터가 너무 깊게 겹쳐 있어 경로를 끝까지 따라가지 못했어요",
			fmt.Sprintf("라우터를 %d단계 넘게 안쪽으로 붙였어요. 그보다 안쪽의 경로는 목록에 없어요.", maxMountDepth))
		return
	}
	if onPath[o] {
		p.gap(gapUnresolved, o.file, o.line, "라우터가 자기 자신을 안쪽에 붙이고 있어 경로를 끝까지 따라가지 못했어요",
			"라우터를 붙이는 관계가 원을 이뤄요. 원을 이루는 곳부터는 경로를 목록에 넣지 않았어요.")
		return
	}
	onPath[o] = true
	defer delete(onPath, o)

	var all []string
	for _, e := range o.entries {
		if e.kind == eUseAll {
			all = append(all, e.guards...)
		}
	}
	type scoped struct {
		prefix string
		guards []string
	}
	var active []scoped
	start := len(*out)
	for _, e := range o.entries {
		switch e.kind {
		case eUse:
			active = append(active, scoped{e.prefix, e.guards})
		case eLayer:
			for i := start; i < len(*out); i++ {
				(*out)[i].Guards = mergeNames((*out)[i].Guards, e.guards)
			}
		case eRoute:
			rel := joinPath(o.prefix, e.route.path)
			guards := mergeNames(nil, inherited, all, e.route.guards)
			for _, a := range active {
				if underPrefix(rel, a.prefix) {
					guards = mergeNames(guards, a.guards)
				}
			}
			full := joinPath(prefix, rel)
			for _, m := range e.route.methods {
				if len(*out) >= maxRoutes {
					p.limit(e.file, e.line, "경로")
					return
				}
				*out = append(*out, Route{Framework: o.framework, Method: m, Path: full, Handler: e.route.handler,
					File: e.file, Line: e.line, Guards: guards})
			}
		case eMount:
			if e.child == nil {
				continue
			}
			rel := joinPath(o.prefix, e.prefix)
			guards := mergeNames(nil, inherited, all, e.guards)
			for _, a := range active {
				if underPrefix(rel, a.prefix) {
					guards = mergeNames(guards, a.guards)
				}
			}
			child := e.child
			next := joinPath(prefix, rel)
			if e.replaceOwn && child.prefix != "" {
				// The mount's prefix stands instead of the child's own: walk the child without it.
				saved := child.prefix
				child.prefix = ""
				p.walk(child, next, guards, depth+1, onPath, out)
				child.prefix = saved
				continue
			}
			p.walk(child, next, guards, depth+1, onPath, out)
		}
	}
}

// underPrefix reports whether a path lies under a prefix a middleware is limited to ("" and "/" for all).
func underPrefix(path, prefix string) bool {
	if prefix == "" || prefix == "/" {
		return true
	}
	prefix = strings.TrimSuffix(prefix, "/")
	return path == prefix || strings.HasPrefix(path, prefix+"/")
}

// mergeNames returns the union of name lists, sorted, bounded to maxGuards.
func mergeNames(base []string, more ...[]string) []string {
	seen := make(map[string]bool, len(base))
	var out []string
	for _, list := range append([][]string{base}, more...) {
		for _, n := range list {
			if n != "" && !seen[n] {
				seen[n] = true
				out = append(out, n)
			}
		}
	}
	sort.Strings(out)
	if len(out) > maxGuards {
		out = out[:maxGuards]
	}
	return out
}

// joinPath joins a prefix and a path the way every framework here does for the purpose of access rules: one
// slash between them, a path of "/" or "" under a prefix is the prefix itself, and the result starts with a
// slash. The frameworks differ in whether "/api" and "/api/" are both served (see the extractors); a rule is
// written against the form without the trailing slash.
func joinPath(prefix, path string) string {
	prefix = strings.TrimRight(prefix, "/")
	path = strings.TrimLeft(path, "/")
	switch {
	case path == "" && prefix == "":
		return "/"
	case path == "":
		return ensureSlash(prefix)
	default:
		return ensureSlash(prefix) + "/" + path
	}
}

func ensureSlash(p string) string {
	if p == "" || p == "/" {
		return ""
	}
	if !strings.HasPrefix(p, "/") {
		return "/" + p
	}
	return p
}

// methodsOf normalises method names: upper case, "ANY"/"ALL"/"*" as "*", duplicates removed.
func methodsOf(names ...string) []string {
	var out []string
	seen := map[string]bool{}
	for _, n := range names {
		n = strings.ToUpper(strings.TrimSpace(n))
		if n == "ANY" || n == "ALL" {
			n = "*"
		}
		if n == "" || seen[n] {
			continue
		}
		seen[n] = true
		out = append(out, n)
	}
	return out
}
