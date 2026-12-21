package routes

import "testing"

func TestGoChiSample(t *testing.T) {
	list, gaps := extract(t, readTestdata(t, "gochi"))
	mustNoGaps(t, gaps)
	mustRoutes(t, list,
		"GET /healthz", "GET /api/orders", "GET /api/orders/{orderID}", "DELETE /api/orders/{orderID}",
		"GET /api/account", "PUT /api/account", "POST /api/admin/refunds", "POST /api/login")
	for _, r := range list {
		want := r.Path != "/healthz" && r.Path != "/api/login" && r.Path != "/api/admin/refunds"
		if hasGuard(r, "RequireSession") != want {
			t.Errorf("%s: RequireSession = %v, want %v (%v)", r.Key(), !want, want, r.Guards)
		}
		if hasGuard(r, "Logger") != true {
			t.Errorf("%s: Logger missing (%v)", r.Key(), r.Guards)
		}
	}
	if r, _ := findRoute(list, "POST /api/admin/refunds"); !hasGuard(r, "RequireStaff") {
		t.Errorf("With middleware missing: %v", r.Guards)
	}
	if r, _ := findRoute(list, "POST /api/login"); hasGuard(r, "RequireStaff") {
		t.Errorf("With middleware leaked: %v", r.Guards)
	}
}

func TestGoGinSample(t *testing.T) {
	list, gaps := extract(t, readTestdata(t, "gogin"))
	mustNoGaps(t, gaps)
	mustRoutes(t, list, "GET /ping", "GET /v1/posts", "POST /v1/posts/{id}/comments", "DELETE /v1/admin/posts/{*path}",
		"GET /late", "GET /assets/{*filepath}", "HEAD /assets/{*filepath}")
	r, _ := findRoute(list, "DELETE /v1/admin/posts/{*path}")
	if !hasGuard(r, "authRequired") || !hasGuard(r, "adminOnly") {
		t.Errorf("group guards missing: %v", r.Guards)
	}
	if r, _ := findRoute(list, "GET /v1/posts"); hasGuard(r, "adminOnly") || hasGuard(r, "lateMiddleware") {
		t.Errorf("later middleware leaked: %v", r.Guards)
	}
	if r, _ := findRoute(list, "GET /late"); !hasGuard(r, "lateMiddleware") {
		t.Errorf("middleware before the route missing: %v", r.Guards)
	}
}

func TestGoNetHTTPSample(t *testing.T) {
	list, gaps := extract(t, readTestdata(t, "gohttp"))
	mustNoGaps(t, gaps)
	mustRoutes(t, list, "GET /api/items/{id}", "POST /api/items", "GET /", "* /static/{*}", "* /debug/vars")
	if r, _ := findRoute(list, "GET /api/items/{id}"); !hasGuard(r, "withAuth") {
		t.Errorf("wrapper missing: %v", r.Guards)
	}
}
