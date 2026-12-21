package routes

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/seraphicness/secgate/internal/core"
	"github.com/seraphicness/secgate/internal/engine"
	"github.com/seraphicness/secgate/internal/providers/ptest"
)

func tree(t *testing.T, files map[string]string) string {
	t.Helper()
	root := t.TempDir()
	for rel, content := range files {
		ptest.WriteFile(t, root, rel, content)
	}
	return root
}

func run(t *testing.T, root, settings string) *core.Result {
	t.Helper()
	cfg := "version: 1\n"
	if settings != "" {
		cfg += "providers:\n  routes:\n" + indent(settings, "    ")
	}
	return ptest.Run(t, New(), root, cfg)
}

func indent(s, pre string) string {
	lines := strings.Split(strings.TrimRight(s, "\n"), "\n")
	for i, l := range lines {
		lines[i] = pre + l
	}
	return strings.Join(lines, "\n") + "\n"
}

const goApp = `package main

import "net/http"

func main() {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /health", health)
	mux.HandleFunc("GET /v1/orders", requireAuth(orders))
	mux.HandleFunc("POST /v1/orders", orders)
	mux.HandleFunc("GET /admin/stats", requireAuth(orders))
	http.ListenAndServe(":9", mux)
}

func requireAuth(h http.HandlerFunc) http.HandlerFunc { return h }
func health(http.ResponseWriter, *http.Request)        {}
func orders(http.ResponseWriter, *http.Request)        {}
`

func goTree(t *testing.T) string {
	return tree(t, map[string]string{"go.mod": "module example.invalid/app\n\ngo 1.23\n", "main.go": goApp})
}

const goRules = `guards:
  auth: [requireAuth]
rules:
  - path: /health
    methods: [GET]
    access: public
  - path: /v1/**
    access: authenticated
    guard: auth
  - path: /admin/**
    access: role:admin
    guard: auth
`

func TestRulesClean(t *testing.T) {
	root := goTree(t)
	res := run(t, root, strings.Replace(goRules, "  - path: /v1/**\n", "  - path: /v1/orders\n    methods: [POST]\n    access: public\n  - path: /v1/**\n", 1))
	ptest.MustBeClean(t, res)
	if ptest.CheckStatus(res, Check.ID) != core.CheckPass {
		t.Errorf("check status %s", ptest.CheckStatus(res, Check.ID))
	}
	if n, _ := res.Stats["routeCount"].(int); n != 4 {
		t.Errorf("routeCount %v", res.Stats["routeCount"])
	}
}

func TestRuleFindings(t *testing.T) {
	root := goTree(t)
	t.Run("no rule", func(t *testing.T) {
		res := run(t, root, "rules:\n  - path: /health\n    access: public\n")
		ptest.MustBeOK(t, res)
		f := ptest.MustFind(t, res, idNoRule, "main.go")
		if f.Severity != core.SeverityHigh || f.Location.Resource != "GET /v1/orders" && f.Location.Resource != "POST /v1/orders" && f.Location.Resource != "GET /admin/stats" {
			t.Errorf("finding %+v", f)
		}
		if len(ptest.Find(res, idNoRule, "")) != 3 {
			t.Errorf("want 3 routes without a rule: %v", ptest.Listing(res))
		}
		if ptest.CheckStatus(res, Check.ID) != core.CheckFail {
			t.Errorf("check status %s", ptest.CheckStatus(res, Check.ID))
		}
	})
	t.Run("guard missing", func(t *testing.T) {
		res := run(t, root, goRules)
		got := ptest.Find(res, idGuardMissing, "")
		if len(got) != 1 || got[0].Location.Resource != "POST /v1/orders" || got[0].Severity != core.SeverityHigh {
			t.Errorf("guard-missing: %v", ptest.Listing(res))
		}
	})
	t.Run("a rule for some methods does not cover the others", func(t *testing.T) {
		res := run(t, root, "rules:\n  - path: /**\n    methods: [GET]\n    access: public\n    justification: synthetic\n")
		got := ptest.Find(res, idNoRule, "")
		if len(got) != 1 || got[0].Location.Resource != "POST /v1/orders" {
			t.Errorf("no-rule: %v", ptest.Listing(res))
		}
	})
	t.Run("a rule for some methods does not decide an any-method route", func(t *testing.T) {
		root := tree(t, map[string]string{"go.mod": "module m\n", "main.go": "package main\nimport \"net/http\"\nfunc main(){ m := http.NewServeMux(); m.HandleFunc(\"/any\", h); http.ListenAndServe(\":9\", m) }\nfunc h(http.ResponseWriter, *http.Request) {}\n"})
		res := run(t, root, "rules:\n  - path: /any\n    methods: [GET, POST]\n    access: public\n")
		ptest.MustFind(t, res, idNoRule, "main.go")
		ptest.MustFind(t, res, idRuleUnused, "")
		ptest.MustBeClean(t, run(t, root, "rules:\n  - path: /any\n    access: public\n"))
	})
	t.Run("unused rule", func(t *testing.T) {
		res := run(t, root, goRules+"  - path: /gone/**\n    access: public\n  - path: /v1/orders\n    access: public\n")
		got := ptest.Find(res, idRuleUnused, "")
		if len(got) != 2 || got[0].Severity != core.SeverityLow {
			t.Errorf("unused: %v", ptest.Listing(res))
		}
	})
	t.Run("public admin", func(t *testing.T) {
		res := run(t, root, "rules:\n  - path: /**\n    access: public\n")
		got := ptest.Find(res, idPublicAdmin, "")
		if len(got) != 1 || got[0].Location.Resource != "GET /admin/stats" || got[0].Severity != core.SeverityMedium {
			t.Errorf("public-admin: %v", ptest.Listing(res))
		}
		res = run(t, root, "rules:\n  - path: /**\n    access: public\n    justification: a synthetic public statistics page\n")
		ptest.MustBeClean(t, res)
	})
}

func TestConfigErrors(t *testing.T) {
	root := goTree(t)
	for name, c := range map[string]struct{ settings, want string }{
		"unknown key":          {"rulez: []\n", "rulez"},
		"unknown rule key":     {"rules:\n  - path: /x\n    access: public\n    acess: x\n", "acess"},
		"bad access":           {"rules:\n  - path: /x\n    access: anyone\n", "access"},
		"unknown guard":        {"rules:\n  - path: /x\n    access: authenticated\n    guard: nope\n", "nope"},
		"guard access unknown": {"rules:\n  - path: /x\n    access: guard:nope\n", "nope"},
		"path without slash":   {"rules:\n  - path: x\n    access: public\n", "path"},
		"empty path":           {"rules:\n  - access: public\n", "path"},
		"lower-case method":    {"rules:\n  - path: /x\n    methods: [get]\n    access: public\n", "get"},
		"star with others":     {"rules:\n  - path: /x\n    methods: ['*', GET]\n    access: public\n", "*"},
		"duplicate rule":       {"rules:\n  - path: /x\n    access: public\n  - path: /x\n    access: authenticated\n", "rules[0]"},
		"guard on public":      {"guards:\n  a: [x]\nrules:\n  - path: /x\n    access: public\n    guard: a\n", "public"},
		"justify non-public":   {"rules:\n  - path: /x\n    access: authenticated\n    justification: y\n", "justification"},
		"empty guard":          {"guards:\n  a: []\n", "a"},
		"guard ident dotted":   {"guards:\n  a: [mw.auth]\n", "mw.auth"},
		"bad role":             {"rules:\n  - path: /x\n    access: 'role:'\n", "access"},
		"duplicate yaml key":   {"rules:\n  - path: /x\n    path: /y\n    access: public\n", "path"},
	} {
		t.Run(name, func(t *testing.T) {
			ptest.MustFail(t, run(t, root, c.settings), c.want)
		})
	}
}

func TestFrameworkGaps(t *testing.T) {
	t.Run("unsupported framework", func(t *testing.T) {
		res := run(t, tree(t, map[string]string{"package.json": `{"dependencies": {"koa": "^2"}}`}), "")
		f := ptest.MustFind(t, res, gapUnsupported, "package.json")
		if f.Kind != core.KindGap || f.Severity != core.SeverityHigh {
			t.Errorf("%+v", f)
		}
	})
	t.Run("framework without routes", func(t *testing.T) {
		res := run(t, tree(t, map[string]string{"requirements.txt": "flask==3.1\n", "app.py": "x = 1\n"}), "")
		f := ptest.MustFind(t, res, gapNoneFound, "requirements.txt")
		if f.Severity != core.SeverityLow {
			t.Errorf("%+v", f)
		}
	})
	t.Run("a sentence is no requirement", func(t *testing.T) {
		res := run(t, tree(t, map[string]string{"pyproject.toml": "[project]\ndescription = \"Django admin helpers\"\ndependencies = [\"requests\"]\n"}), "")
		if len(ptest.Find(res, gapUnsupported, "")) != 0 {
			t.Errorf("%v", ptest.Listing(res))
		}
	})
	t.Run("indirect go requirement", func(t *testing.T) {
		res := run(t, tree(t, map[string]string{"go.mod": "module m\n\nrequire (\n\tgithub.com/labstack/echo/v4 v4.0.0 // indirect\n)\n"}), "")
		if len(ptest.Find(res, gapUnsupported, "")) != 0 {
			t.Errorf("%v", ptest.Listing(res))
		}
		res = run(t, tree(t, map[string]string{"go.mod": "module m\n\nrequire github.com/labstack/echo/v4 v4.0.0\n"}), "")
		ptest.MustFind(t, res, gapUnsupported, "go.mod")
	})
	t.Run("broken package.json", func(t *testing.T) {
		res := run(t, tree(t, map[string]string{"package.json": `{"dependencies": `}), "")
		ptest.MustFind(t, res, gapFileUnread, "package.json")
	})
}

func TestNotApplicable(t *testing.T) {
	res := run(t, tree(t, map[string]string{"README.md": "nothing\n"}), "")
	if res.Status != core.StatusSkipped || res.Skip != core.SkipNotApplicable {
		t.Errorf("status %s/%s", res.Status, res.Skip)
	}
	// With rules, the run happens and every rule is stale.
	res = run(t, tree(t, map[string]string{"README.md": "nothing\n"}), "rules:\n  - path: /x\n    access: public\n")
	ptest.MustFind(t, res, idRuleUnused, "")
}

func TestHostileFiles(t *testing.T) {
	t.Run("too large", func(t *testing.T) {
		root := goTree(t)
		big := make([]byte, engine.MaxFileBytes+1)
		for i := range big {
			big[i] = ' '
		}
		if err := os.WriteFile(filepath.Join(root, "big.go"), big, 0o644); err != nil {
			t.Fatal(err)
		}
		res := run(t, root, "")
		ptest.MustFind(t, res, gapFileUnread, "big.go")
	})
	t.Run("deep nesting", func(t *testing.T) {
		res := run(t, tree(t, map[string]string{"package.json": `{"dependencies":{"express":"5"}}`, "a.js": "require('express')\n" + strings.Repeat("(", 5000) + strings.Repeat(")", 5000)}), "")
		ptest.MustFind(t, res, gapFileUnread, "a.js")
	})
	t.Run("unterminated", func(t *testing.T) {
		res := run(t, tree(t, map[string]string{"a.rs": "fn main() { let s = \"open"}), "")
		ptest.MustFind(t, res, gapFileUnread, "a.rs")
	})
	t.Run("utf-16 source", func(t *testing.T) {
		src := "const express = require('express')\nconst app = express()\napp.get('/wide', h)\n"
		wide := []byte{0xFF, 0xFE}
		for _, r := range src {
			wide = append(wide, byte(r), 0)
		}
		root := tree(t, map[string]string{"package.json": `{"dependencies":{"express":"5"}}`})
		if err := os.WriteFile(filepath.Join(root, "app.js"), wide, 0o644); err != nil {
			t.Fatal(err)
		}
		res := run(t, root, "")
		ptest.MustFind(t, res, idNoRule, "app.js")
	})
	t.Run("invalid utf-8 is examined and reported", func(t *testing.T) {
		res := run(t, tree(t, map[string]string{"package.json": `{"dependencies":{"express":"5"}}`,
			"app.js": "const app = require('express')()\n// \xff\xfe\napp.get('/x', h)\n"}), "")
		ptest.MustFind(t, res, gapFileUnread, "app.js")
		ptest.MustFind(t, res, idNoRule, "app.js")
	})
	t.Run("control characters in a path", func(t *testing.T) {
		res := run(t, tree(t, map[string]string{"package.json": `{"dependencies":{"express":"5"}}`,
			"app.js": "const app = require('express')()\napp.get('/x\\u202e\\u001b[31m', h)\n"}), "")
		f := ptest.MustFind(t, res, idNoRule, "app.js")
		data, _ := json.Marshal(f)
		if strings.ContainsAny(f.Title+f.Location.Resource, "‮\x1b") {
			t.Errorf("control characters kept: %s", data)
		}
	})
	t.Run("symbolic link is not followed", func(t *testing.T) {
		outside := tree(t, map[string]string{"app.js": "const app = require('express')()\napp.get('/outside', h)\n"})
		root := tree(t, map[string]string{"package.json": `{"dependencies":{"express":"5"}}`, "real.js": "const app = require('express')()\napp.get('/inside', h)\n"})
		if err := os.Symlink(filepath.Join(outside, "app.js"), filepath.Join(root, "link.js")); err != nil {
			t.Skipf("cannot create a symbolic link here: %v", err)
		}
		res := run(t, root, "")
		for _, f := range res.Findings {
			if strings.Contains(f.Location.Resource, "/outside") {
				t.Errorf("followed a link: %v", ptest.Listing(res))
			}
		}
	})
}

func TestInventoryInStats(t *testing.T) {
	res := run(t, goTree(t), "")
	data, err := json.Marshal(res.Stats["routes"])
	if err != nil {
		t.Fatal(err)
	}
	var list []Route
	if err := json.Unmarshal(data, &list); err != nil || len(list) != 4 {
		t.Fatalf("routes %s (%v)", data, err)
	}
	if list[0].File != "main.go" || list[0].Line == 0 || list[0].Framework != "net/http" {
		t.Errorf("%+v", list[0])
	}
}
