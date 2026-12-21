package routes

import "testing"

func TestAxumSample(t *testing.T) {
	list, gaps := extract(t, readTestdata(t, "axum"))
	mustNoGaps(t, gaps)
	mustRoutes(t, list,
		"GET /health", "GET /version",
		"GET /v1/users", "POST /v1/users", "GET /v1/users/{id}", "DELETE /v1/users/{id}",
		"GET /v1/admin/stats", "POST /v1/admin/reindex", "PUT /v1/admin/reindex",
		"* /v1/ping",
	)
	for _, r := range list {
		protected := r.Path != "/health" && r.Path != "/version"
		if hasGuard(r, "require_auth") != protected {
			t.Errorf("%s: require_auth on chain = %v, want %v (guards %v)", r.Key(), !protected, protected, r.Guards)
		}
	}
	if r, _ := findRoute(list, "GET /v1/admin/stats"); !hasGuard(r, "AdminUser") {
		t.Errorf("extractor type not on chain: %v", r.Guards)
	}
	if r, _ := findRoute(list, "GET /v1/users"); hasGuard(r, "AdminUser") {
		t.Errorf("extractor type of another handler on chain: %v", r.Guards)
	}
}

// TestAxumLayerOrder: a layer reaches the routes added before it, not those after (layer.md 6-8).
func TestAxumLayerOrder(t *testing.T) {
	list, gaps := extract(t, map[string]string{"src/main.rs": "fn main() {\n    let app = Router::new()\n        .route(\"/before\", get(a))\n        .layer(from_fn(require_auth))\n        .route(\"/after\", get(b));\n    serve(app);\n}\n"})
	mustNoGaps(t, gaps)
	if r, _ := findRoute(list, "GET /before"); !hasGuard(r, "require_auth") {
		t.Errorf("before: %v", r.Guards)
	}
	if r, _ := findRoute(list, "GET /after"); hasGuard(r, "require_auth") {
		t.Errorf("after: %v", r.Guards)
	}
}

// TestAxumSameNamedHandlers: when two handler functions share a name, only names both have count.
func TestAxumSameNamedHandlers(t *testing.T) {
	files := map[string]string{
		"src/main.rs":  "fn main() { let app = Router::new().route(\"/x\", get(show)); serve(app); }\n",
		"src/a.rs":     "pub async fn show(AdminUser(u): AdminUser, s: State) {}\n",
		"src/b/mod.rs": "pub async fn show(s: State) {}\n",
	}
	list, _ := extract(t, files)
	r, _ := findRoute(list, "GET /x")
	if hasGuard(r, "AdminUser") || !hasGuard(r, "State") {
		t.Errorf("guards %v", r.Guards)
	}
	delete(files, "src/b/mod.rs")
	list, _ = extract(t, files)
	if r, _ := findRoute(list, "GET /x"); !hasGuard(r, "AdminUser") {
		t.Errorf("control: %v", r.Guards)
	}
}
