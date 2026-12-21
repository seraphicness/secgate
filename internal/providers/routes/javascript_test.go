package routes

import "testing"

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
