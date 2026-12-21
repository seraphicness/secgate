package routes

import "testing"

func TestFastAPISample(t *testing.T) {
	list, gaps := extract(t, readTestdata(t, "fastapi"))
	if len(gaps) != 1 || gaps[0].id != gapUnresolved || gaps[0].file != "app/main.py" {
		t.Errorf("want exactly the f-string prefix gap, got %v", gapIDs(gaps))
	}
	mustRoutes(t, list, "GET /health", "GET /api/items", "GET /api/items/{item_id}", "PUT /api/items/{item_id}",
		"GET /api/items/files/{*file_path}", "POST /{?}/admin/reindex", "* /static/{*}")
	if r, _ := findRoute(list, "GET /api/items"); !hasGuard(r, "get_current_user") {
		t.Errorf("dependency through an alias missing: %v", r.Guards)
	}
	if r, _ := findRoute(list, "POST /{?}/admin/reindex"); !hasGuard(r, "require_admin") {
		t.Errorf("include dependency missing: %v", r.Guards)
	}
	if r, _ := findRoute(list, "GET /health"); hasGuard(r, "require_admin") || hasGuard(r, "get_current_user") {
		t.Errorf("guard leaked: %v", r.Guards)
	}
}

func TestFlaskSample(t *testing.T) {
	list, gaps := extract(t, readTestdata(t, "flask"))
	mustNoGaps(t, gaps)
	mustRoutes(t, list, "GET /", "GET /account/profile", "POST /account/profile", "GET /account/orders/{order_id}",
		"GET /shop/p/{*slug}")
	for _, k := range []string{"GET /account/profile", "GET /account/orders/{order_id}"} {
		if r, _ := findRoute(list, k); !hasGuard(r, "load_session") {
			t.Errorf("%s: before_request declared after the route missing: %v", k, r.Guards)
		}
	}
	if r, _ := findRoute(list, "GET /account/profile"); !hasGuard(r, "login_required") {
		t.Errorf("decorator missing: %v", r.Guards)
	}
	if r, _ := findRoute(list, "GET /account/orders/{order_id}"); hasGuard(r, "login_required") {
		t.Errorf("decorator leaked: %v", r.Guards)
	}
}
