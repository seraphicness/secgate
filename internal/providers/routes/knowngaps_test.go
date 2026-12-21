package routes

import "testing"

// TestKnownGaps pins every limit listed under "What this provider does not examine" in the package
// documentation. Each case has a control: the nearest shape that is examined, so that the test notices when a
// limit goes away (and the documentation must change) or when the control breaks.
func TestKnownGaps(t *testing.T) {
	// 1. Routes that only test code registers are not listed.
	t.Run("test files", func(t *testing.T) {
		src := "const app = require('express')()\napp.get('/only-in-tests', h)\n"
		list, _ := extract(t, map[string]string{"src/app.test.js": src})
		mustRoutes(t, list)
		list, _ = extract(t, map[string]string{"src/app.js": src})
		mustRoutes(t, list, "GET /only-in-tests")
	})

	// 2. A Go router kept in a struct field is not followed, and nothing says so.
	t.Run("go router in a struct field", func(t *testing.T) {
		const head = "package main\nimport \"github.com/go-chi/chi/v5\"\ntype server struct{ r *chi.Mux }\n"
		list, gaps := extract(t, map[string]string{"main.go": head + "func (s *server) routes() { s.r.Get(\"/hidden\", h) }\n"})
		mustRoutes(t, list)
		mustNoGaps(t, gaps)
		list, _ = extract(t, map[string]string{"main.go": head + "func routes() { r := chi.NewRouter(); r.Get(\"/seen\", h) }\n"})
		mustRoutes(t, list, "GET /seen")
	})

	// 3. JavaScript class bodies are passed over.
	t.Run("javascript class", func(t *testing.T) {
		list, gaps := extract(t, map[string]string{"a.js": "const express = require('express')\nclass Api { constructor() { this.r = express.Router(); this.r.get('/hidden', h) } }\n"})
		mustRoutes(t, list)
		mustNoGaps(t, gaps)
		list, _ = extract(t, map[string]string{"a.js": "const express = require('express')\nfunction api() { const r = express.Router(); r.get('/seen', h); return r }\napi()\n"})
		mustRoutes(t, list, "GET /seen")
	})

	// 4. A method named by a computed member is not followed.
	t.Run("computed member", func(t *testing.T) {
		list, gaps := extract(t, map[string]string{"a.js": "const app = require('express')()\napp['get']('/hidden', h)\n"})
		mustRoutes(t, list)
		mustNoGaps(t, gaps)
		list, _ = extract(t, map[string]string{"a.js": "const app = require('express')()\napp.get('/seen', h)\n"})
		mustRoutes(t, list, "GET /seen")
	})

	// 5. The methods a framework adds by itself (HEAD for GET in Flask, axum, Express, Go) are not listed.
	t.Run("implicit HEAD", func(t *testing.T) {
		list, _ := extract(t, map[string]string{"app.py": "from flask import Flask\napp = Flask(__name__)\n@app.route('/x')\ndef x():\n    pass\n"})
		mustRoutes(t, list, "GET /x")
		list, _ = extract(t, map[string]string{"app.py": "from flask import Flask\napp = Flask(__name__)\n@app.route('/x', methods=['GET', 'HEAD'])\ndef x():\n    pass\n"})
		mustRoutes(t, list, "GET /x", "HEAD /x")
	})

	// 6. A guard counts as proven when its name is written anywhere on the chain, also inside an inline
	// handler where it does not guard anything.
	t.Run("guard name inside a handler", func(t *testing.T) {
		list, _ := extract(t, map[string]string{"a.js": "const app = require('express')()\napp.get('/x', (req, res) => { const f = requireAuth; res.end() })\n"})
		if r, _ := findRoute(list, "GET /x"); !hasGuard(r, "requireAuth") {
			t.Errorf("the limit went away: %v", r.Guards)
		}
		list, _ = extract(t, map[string]string{"a.js": "const app = require('express')()\napp.get('/x', (req, res) => { res.end() })\n"})
		if r, _ := findRoute(list, "GET /x"); hasGuard(r, "requireAuth") {
			t.Errorf("control: %v", r.Guards)
		}
	})

	// 7. FastAPI's include_router copies the routes of the moment; the extractor follows the router by
	// reference and also lists routes added after the include.
	t.Run("fastapi include by reference", func(t *testing.T) {
		src := "from fastapi import FastAPI, APIRouter\napp = FastAPI()\nr = APIRouter()\n@r.get('/before')\ndef a():\n    pass\napp.include_router(r)\n@r.get('/after')\ndef b():\n    pass\n"
		list, _ := extract(t, map[string]string{"app.py": src})
		mustRoutes(t, list, "GET /before", "GET /after")
	})

	// 8. The host part of a Go pattern is dropped.
	t.Run("go host pattern", func(t *testing.T) {
		list, _ := extract(t, map[string]string{"main.go": "package main\nimport \"net/http\"\nfunc main(){ m := http.NewServeMux(); m.HandleFunc(\"GET admin.example.invalid/x\", h) }\n"})
		mustRoutes(t, list, "GET /x")
	})

	// 9. Python indentation is not tracked: a route inside a branch that never runs is listed (one too many).
	t.Run("python branches", func(t *testing.T) {
		list, _ := extract(t, map[string]string{"app.py": "from flask import Flask\napp = Flask(__name__)\nif False:\n    @app.route('/never')\n    def n():\n        pass\n"})
		mustRoutes(t, list, "GET /never")
	})
}

// TestCommentTricks: a route inside a comment or a string does not count; a real route next to
// comment-looking text counts.
func TestCommentTricks(t *testing.T) {
	cases := []struct {
		name, file, src string
		want            []string
	}{
		{"rust string with comment start", "src/main.rs", "fn main() { let s = \"/*\"; let app = Router::new().route(\"/real\", get(h)); serve(app); } // */\n", []string{"GET /real"}},
		{"rust raw string", "src/main.rs", "fn main() { let s = r#\".route(\"/fake\", get(h))\"#; let app = Router::new(); serve(app); }\n", nil},
		{"rust nested comment", "src/main.rs", "fn main() { /* /* */ Router::new().route(\"/fake\", get(h)); */ let app = Router::new().route(\"/real\", get(h)); serve(app); }\n", []string{"GET /real"}},
		{"rust lifetime is no char", "src/main.rs", "fn f<'a>(x: &'a str) {} fn main() { let app = Router::new().route(\"/real\", get(h)); serve(app); }\n", []string{"GET /real"}},
		{"js regex with comment start", "a.js", "const app = require('express')()\nconst re = /\\/*/\napp.get('/real', h) // */\n", []string{"GET /real"}},
		{"js division is no regex", "a.js", "const app = require('express')()\nconst x = a / b; app.get('/real', h) // /\n", []string{"GET /real"}},
		{"js template", "a.js", "const app = require('express')()\nconst t = `app.get('/fake', h) ${`nested ${1}`}`\napp.get('/real', h)\n", []string{"GET /real"}},
		{"js block comment", "a.js", "const app = require('express')()\n/* app.get('/fake', h) */ app.get('/real', h)\n", []string{"GET /real"}},
		{"python hash in string", "app.py", "from flask import Flask\napp = Flask(__name__)\nx = '#'; app.add_url_rule('/real', 'r', v)\n", []string{"GET /real"}},
		{"python triple quote", "app.py", "from flask import Flask\napp = Flask(__name__)\n'''\n@app.route('/fake')\ndef f(): pass\n'''\n@app.route('/real')\ndef r():\n    pass\n", []string{"GET /real"}},
		{"go raw string", "main.go", "package main\nimport \"net/http\"\nfunc main(){ m := http.NewServeMux(); _ = `m.HandleFunc(\"/fake\", h)`; m.HandleFunc(\"/real\", h) }\n", []string{"* /real"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			list, _ := extract(t, map[string]string{c.file: c.src})
			mustRoutes(t, list, c.want...)
		})
	}
}

// TestUnresolvedIsGap: what cannot be resolved statically is a gap with its location, never silent.
func TestUnresolvedIsGap(t *testing.T) {
	for _, c := range []struct{ name, file, src string }{
		{"axum runtime path", "src/main.rs", "fn main() { let app = Router::new().route(&format!(\"/{}\", x), get(h)); serve(app); }\n"},
		{"axum unknown nested router", "src/main.rs", "fn main() { let app = Router::new().nest(\"/a\", make()); serve(app); }\n"},
		{"axum unreached route", "src/main.rs", "macro_rules! m { () => { Router::new().route(\"/m\", get(h)) } }\n"},
		{"axum unknown method router", "src/main.rs", "fn main() { let mr = get(h); let app = Router::new().route(\"/a\", mr); serve(app); }\n"},
		{"express template path", "a.js", "const app = require('express')()\napp.get(`/v${n}/x`, h)\n"},
		{"express regex path", "a.js", "const app = require('express')()\napp.get(/^\\/x/, h)\n"},
		{"express missing module", "a.js", "const app = require('express')()\napp.use('/a', require('./missing'))\n"},
		{"express router to unknown function", "a.js", "const app = require('express')()\nconst lib = require('somelib')\nlib.mount(app)\n"},
		{"js dynamic import", "a.js", "const app = require('fastify')()\napp.register(import('./x.js'))\n"},
		{"js dynamic import of a router", "a.js", "const app = require('express')()\nconst m = await import('./routes.js')\napp.use('/r', m.default)\n"},
		{"fastify unknown plugin", "a.js", "const app = require('fastify')()\napp.register(require('fastify-swagger-ui'))\n"},
		{"go runtime path", "main.go", "package main\nimport \"net/http\"\nfunc main(){ m := http.NewServeMux(); m.HandleFunc(prefix+\"/x\", h) }\n"},
		{"go router to unknown function", "main.go", "package main\nimport (\"net/http\"; \"example.invalid/lib\")\nfunc main(){ m := http.NewServeMux(); lib.Register(m) }\n"},
		{"python f-string", "app.py", "from flask import Flask\napp = Flask(__name__)\n@app.route(f'/{x}')\ndef v():\n    pass\n"},
		{"python unknown router method", "app.py", "from flask import Flask\napp = Flask(__name__)\napp.route('/x')(view)\n"},
	} {
		t.Run(c.name, func(t *testing.T) {
			_, gaps := extract(t, map[string]string{c.file: c.src})
			mustGap(t, gaps, gapUnresolved, c.file)
			for _, g := range gaps {
				if g.file == "" {
					t.Errorf("gap without a location: %+v", g)
				}
			}
		})
	}
}
