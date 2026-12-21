package routes

import (
	"strings"
	"testing"
)

func TestRuleMatches(t *testing.T) {
	for _, c := range []struct {
		methods []string
		path    string
		route   Route
		want    bool
	}{
		{[]string{"*"}, "/v1/**", Route{Method: "GET", Path: "/v1/orders/{id}"}, true},
		{[]string{"*"}, "/v1/**", Route{Method: "GET", Path: "/v1"}, false},
		{[]string{"*"}, "/v1/*", Route{Method: "GET", Path: "/v1/orders/{id}"}, false},
		{[]string{"*"}, "/v1/*", Route{Method: "GET", Path: "/v1/orders"}, true},
		{[]string{"*"}, "/health", Route{Method: "GET", Path: "/healthz"}, false},
		{[]string{"*"}, "/users/*/posts", Route{Method: "GET", Path: "/users/{id}/posts"}, true},
		{[]string{"GET"}, "/x", Route{Method: "GET", Path: "/x"}, true},
		{[]string{"GET"}, "/x", Route{Method: "POST", Path: "/x"}, false},
		{[]string{"GET", "POST"}, "/x", Route{Method: "POST", Path: "/x"}, true},
		{[]string{"GET"}, "/x", Route{Method: "*", Path: "/x"}, false},
		{[]string{"*"}, "/x", Route{Method: "*", Path: "/x"}, true},
	} {
		r := rule{methods: c.methods, path: c.path}
		if got := r.matches(c.route); got != c.want {
			t.Errorf("%v %s vs %s: %v, want %v", c.methods, c.path, c.route.Key(), got, c.want)
		}
	}
}

func TestAdminLooking(t *testing.T) {
	for path, want := range map[string]bool{
		"/admin": true, "/v1/admin/users": true, "/administrator": true, "/_admin": true, "/internal/x": true,
		"/debug/vars": true, "/v1/users": false, "/{admin}": false, "/badminton": false, "/Admin": true,
	} {
		if adminLooking(path) != want {
			t.Errorf("%s: want %v", path, want)
		}
	}
}

func TestJoinPath(t *testing.T) {
	for _, c := range [][3]string{
		{"", "", "/"}, {"", "/", "/"}, {"/api", "/", "/api"}, {"/api/", "/x", "/api/x"}, {"api", "x", "/api/x"},
		{"/", "/x", "/x"}, {"/a", "", "/a"},
	} {
		if got := joinPath(c[0], c[1]); got != c[2] {
			t.Errorf("joinPath(%q, %q) = %q, want %q", c[0], c[1], got, c[2])
		}
	}
}

func TestClean(t *testing.T) {
	if got := clean("a\u202eb\x1b[31m\nc\u2028d", 100); got != "a b [31m c d" && strings.ContainsAny(got, "\u202e\x1b\n\u2028") {
		t.Errorf("%q", got)
	}
	if got := clean("0 0", 2); got != "0…" {
		t.Errorf("%q", got)
	}
	if got := clean(strings.Repeat("가", 50), 10); len([]rune(got)) != 10 {
		t.Errorf("%q", got)
	}
}

// TestMountCycle: a router mounted inside itself is reported as a cycle, not followed until a depth bound.
func TestMountCycle(t *testing.T) {
	_, gaps := extract(t, map[string]string{"a.js": "const express = require('express')\nconst app = express()\nconst r = express.Router()\nr.use('/a', r)\nr.get('/x', h)\napp.use(r)\n"})
	found := false
	for _, g := range gaps {
		if g.id == gapUnresolved && strings.Contains(g.title, "자기 자신을 안쪽에") {
			found = true
		}
		if strings.Contains(g.title, "너무 깊게") {
			t.Errorf("the cycle ran into the depth bound: %s", g.title)
		}
	}
	if !found {
		t.Errorf("no cycle gap: %v", gapIDs(gaps))
	}
}

// TestPrefixedUse: middleware limited to a path does not reach routes outside it.
func TestPrefixedUse(t *testing.T) {
	list, _ := extract(t, map[string]string{"a.js": "const app = require('express')()\napp.use('/admin', requireAdmin)\napp.get('/admin/x', h)\napp.get('/public', h)\napp.get('/administrator', h)\n"})
	if r, _ := findRoute(list, "GET /admin/x"); !hasGuard(r, "requireAdmin") {
		t.Errorf("missing under the prefix: %v", r.Guards)
	}
	for _, k := range []string{"GET /public", "GET /administrator"} {
		if r, _ := findRoute(list, k); hasGuard(r, "requireAdmin") {
			t.Errorf("%s: leaked: %v", k, r.Guards)
		}
	}
}
