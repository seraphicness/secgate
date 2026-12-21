// Package routes lists every HTTP route of a project from its source and checks that each one has an access
// rule in the configuration, and that the guard a rule asks for is written on the route's chain
// (docs/architecture.md §5 "routes", §7.4 "API 경로 전수 확인"). It runs no tool.
//
// # What is examined
//
// One pass over the project's files (engine.Env.Walk: what is foreign or excluded is not visited, symbolic
// links are not followed). Two kinds of files are read:
//
//   - manifests of direct dependencies — Cargo.toml, go.mod (requirements marked "// indirect" left out),
//     package.json (all four dependency maps), requirements*.txt / requirements/*.txt, pyproject.toml, Pipfile —
//     to learn which web frameworks the project declares (frameworks.go). A declared framework without an
//     extractor is a gap finding: its routes are in no list. A declared framework with an extractor of which no
//     route was found is a low gap finding;
//   - the source files of the languages an extractor reads: Rust (axum), Go (net/http, chi, gin),
//     JavaScript/TypeScript (Express, Fastify), Python (FastAPI, Flask).
//
// Each extractor describes the routers the code builds (model.go): routers, the routes added to them, the
// middleware and layers, and which router is mounted where under which prefix, in source order. flatten turns
// that into the inventory: for every route its method, full path, handler name, file and line, and every name
// written on its chain (middleware, layers, extractor types of the handler, FastAPI dependencies, Flask
// decorators and before_request functions, Fastify hooks). How each framework composes paths and middleware
// is documented in its extractor file with the framework's source at a pinned version: axum-v0.8.4, Express
// 5.1.0 with router 2.2.0, Fastify v5.4.0, chi v5.2.2, gin v1.10.1, FastAPI 0.115.12, Flask 3.1.1, and
// net/http of Go 1.26.2.
//
// Source is read with hand-written lexers (lex_*.go) that know exactly enough of each language to tell code
// from comments and strings (nested Rust block comments, raw strings, lifetimes; JavaScript template literals
// with nested substitutions and regular-expression literals; Python triple-quoted and prefixed strings) — and
// Go source with the standard library's parser. A route written inside a comment or a string does not count.
//
// # Rules
//
// Settings under providers.routes, read strictly (unknown keys, duplicate keys and every inconsistency are
// errors); they live in the configuration outside the tree, so the tree cannot declare its own routes public:
//
//	guards:            name → identifiers whose presence on a chain proves the guard   (default: none)
//	  auth: [require_auth, AuthUser]
//	rules:             in order; the first rule that matches a route decides it        (default: none)
//	  - path: /v1/admin/**      glob of internal/glob over the full path ("{id}" for parameters)
//	    methods: [GET, POST]    default every method ("*"); a rule for some methods does not decide a route
//	                            that answers every method
//	    access: role:admin      public | authenticated | role:<name> | guard:<name>
//	    guard: auth             optional (implied by guard:<name>): the guard must be on the chain
//	    justification: "…"      public rules only; required to declare an admin-looking path public
//
// Findings (check access.routes):
//
//	routes.no-rule        high    a route no rule decides
//	routes.guard-missing  high    the deciding rule names a guard and none of its identifiers is on the chain
//	routes.public-admin   medium  a public rule without justification decides a path with a segment that starts
//	                              with "admin" or is internal, debug, manage(ment), actuator, backoffice, staff,
//	                              superuser, sudo, ops, console or private
//	routes.rule-unused    low     a rule that decides no route (no match, or shadowed by earlier rules)
//	gap.routes-unresolved high    a path, router, plugin or call the extractor could not follow, at its place;
//	                              a route with a path not known statically is listed as "{?}"
//	gap.routes-unsupported high   a declared framework no extractor reads
//	gap.routes-file-unread high   a file not read: too large, not lexable, invalid UTF-8 (still examined)
//	gap.routes-limit      high    a bound was reached
//	gap.routes-none-found low     a declared framework with an extractor and no route
//
// A non-public rule without a guard is not proven; the result says how many there are. The inventory is in
// the result's stats ("routes", the first 5000, and "routeCount") and, complete, in routes.json in the run's
// work folder.
//
// # Decisions
//
//   - The first matching rule decides, as in a firewall; the alternative (the most specific rule) is harder to
//     read in review.
//   - A guard is proven by name: one of its identifiers among the names on the chain. Where a handler function
//     is found by name and several functions share it (axum), only names all of them have count.
//   - What cannot be decided is listed rather than dropped: an unknown method router is a route for every
//     method, a router whose origin is unknown still contributes the routes written on it, a router nothing
//     mounts is served at its own paths.
//   - Paths are joined with one slash and without a trailing slash ("/api" + "/" is "/api"); parameters are
//     written "{name}", the rest of a path "{*name}" ("{*}" without a name).
//   - Test code is not read (files and folders named by the usual conventions: _test.go, test_*.py,
//     *_test.py, conftest.py, *.test.*, *.spec.*, test/, tests/, __tests__/, testdata/, spec/, e2e/,
//     __mocks__/); the result says how many such files there were.
//   - A source file whose content has none of its language's markers (for JavaScript "require", "import",
//     "export", "express", "fastify", "Router", ".get(", ".post(", ".use(", ".register("; for Go "func " or
//     "module "; for Rust "fn " or "Router"; for Python "import", "@" or "(") cannot build a route in the forms
//     followed, and is not kept in memory.
//   - Fastify hooks added with fastify-plugin's fp() are treated like those of an ordinary plugin (they reach
//     the plugin's own routes only), which proves fewer guards rather than more.
//
// # Bounds
//
// One file at most engine.MaxFileBytes; at most 768 MiB of source kept for the extractors; per file at most
// 1,000,000 tokens and bracket nesting of 512; expressions evaluated 64 deep and function calls 16 deep;
// mounts followed 32 deep with cycles detected; at most 50,000 routers, 500,000 router entries, 50,000 routes
// and 5,000 gap findings listed one by one (the same gap noted again at the same place is one); a JavaScript
// function nobody calls evaluated at the end at most 256 times (once per content of the scopes it was made in).
// Reaching a bound is a gap finding. The JavaScript evaluator does not evaluate a call again when nothing it
// can see has changed since the same call with the same values (extract_javascript.go), so the work stays near
// linear in the size of the code. Text from the tree in findings is one line, without control, format or
// bidirectional characters, and bounded.
//
// # What this provider does not examine
//
//   - Routes that only test code registers (TestKnownGaps "test files").
//   - A Go router kept in a struct field ("s.router.Get(…)"), and routers reached through interfaces the
//     extractor does not know (TestKnownGaps "go router in a struct field").
//   - JavaScript class bodies ("this.router.get(…)") (TestKnownGaps "javascript class").
//   - A method named by a computed member ("app['get'](…)") (TestKnownGaps "computed member").
//   - Methods a framework adds by itself: HEAD for GET (axum, Express, Flask through Werkzeug, Go), OPTIONS
//     (Flask) (TestKnownGaps "implicit HEAD").
//   - Whether a guard named on the chain actually guards: a name written anywhere on the chain counts, also
//     inside an inline handler (TestKnownGaps "guard name inside a handler").
//   - The order FastAPI's include_router copies routes in: routes added to a router after it was included are
//     listed although FastAPI does not serve them (TestKnownGaps "fastapi include by reference").
//   - The host part of Go patterns (TestKnownGaps "go host pattern").
//   - Python control flow: indentation is not tracked, so a route inside a branch that never runs is listed
//     (TestKnownGaps "python branches").
//   - Frameworks without an extractor (reported as gap findings, frameworks.go), routing configured outside
//     code (OpenAPI-generated servers are read only as the code they generate), file-system routing (Next.js,
//     SvelteKit, React Router), and Python's setup.py.
//   - Inline Rust modules ("mod a { … }") and Rust paths through "use" renames: a router function is found by
//     its name and the module path of its file.
//   - Python 3.12 f-strings that nest the same quotes inside a replacement field: the file is then reported as
//     not lexable.
//   - Express 5 optional groups ("/a{/:b}") are kept as written.
package routes
