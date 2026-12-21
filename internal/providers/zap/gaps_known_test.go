package zap

import (
	"crypto/x509"
	"net/http/httptest"
	"strings"
	"testing"
)

// TestKnownGaps pins each limit listed under "What this provider does not examine" in the package
// documentation. Every case has a control that shows the test would notice the limit going away.
func TestKnownGaps(t *testing.T) {
	t.Run("forms sent with POST are not submitted by the crawler", func(t *testing.T) {
		for _, active := range []bool{false, true} {
			sp := jobsOf(decodePlan(t, planTarget(active)), "spider")[0]
			if sp.Parameters["postForm"] != false {
				t.Fatal("the crawler submits POST forms: update the documentation")
			}
			if sp.Parameters["processForm"] != true { // control: GET forms are processed
				t.Fatal("control: GET forms are not processed")
			}
		}
	})
	t.Run("PUT, PATCH, DELETE and upgrades never reach the target", func(t *testing.T) {
		var h hits
		srv := countingServer(t, &h)
		_, c := startGate(t, testTarget(t, srv.URL, true), nil)
		for _, m := range []string{"PUT", "PATCH", "DELETE"} {
			if do(t, c, m, srv.URL+"/app/x") != 405 {
				t.Fatalf("%s passes: update the documentation", m)
			}
		}
		if do(t, c, "GET", srv.URL+"/app/x", "Upgrade", "websocket", "Connection", "Upgrade") != 403 {
			t.Fatal("upgrades pass: update the documentation")
		}
		if do(t, c, "GET", srv.URL+"/app/x") != 200 { // control
			t.Fatal("control: GET does not pass")
		}
	})
	t.Run("no browser: no Ajax crawl and no DOM XSS", func(t *testing.T) {
		p := decodePlan(t, planTarget(true))
		if len(jobsOf(p, "spiderAjax")) != 0 {
			t.Fatal("an Ajax crawl runs: update the documentation")
		}
		if _, ok := activeExcluded[40026]; !ok {
			t.Fatal("DOM XSS runs: update the documentation")
		}
		if _, ok := activeAllowed[40012]; !ok { // control: reflected XSS is tried
			t.Fatal("control: reflected XSS is not tried")
		}
	})
	t.Run("stored XSS, time-based injection, denial of service and out-of-band attacks are left out", func(t *testing.T) {
		for _, id := range []int{40014, 40016, 40017, 40019, 40020, 40021, 40022, 40027, 90036, 90037, 10048, 30001, 30002, 40044, 20015, 7, 40043} {
			if _, ok := activeExcluded[id]; !ok {
				t.Errorf("rule %d is no longer excluded: update the documentation", id)
			}
		}
		if _, ok := activeAllowed[40018]; !ok { // control: error-based SQL injection is tried
			t.Fatal("control: SQL injection is not tried")
		}
	})
	t.Run("no login: the plan has no authentication, only the gate's headers", func(t *testing.T) {
		data, err := buildPlan(planTarget(true))
		if err != nil {
			t.Fatal(err)
		}
		p := decodePlan(t, planTarget(true))
		for _, typ := range []string{"authentication", "requestor"} {
			if len(jobsOf(p, typ)) != 0 {
				t.Fatal("the plan logs in: update the documentation")
			}
		}
		if strings.Contains(string(data), "authentication") {
			t.Fatal("the plan carries authentication")
		}
		var h hits // control: the configured header is added by the gate
		srv := countingServer(t, &h)
		_, c := startGate(t, testTarget(t, srv.URL, false), nil)
		do(t, c, "GET", srv.URL+"/app/")
		if h.auth.Load() != 1 {
			t.Fatal("control: the gate does not add the configured header")
		}
	})
	t.Run("double encoding is decoded once", func(t *testing.T) {
		var h hits
		srv := countingServer(t, &h)
		_, c := startGate(t, testTarget(t, srv.URL, false), nil)
		if do(t, c, "GET", srv.URL+"/app/%252e%252e/admin/") != 200 {
			t.Fatal("double-encoded dot segments are refused: update the documentation")
		}
		if do(t, c, "GET", srv.URL+"/app/%2e%2e/admin/") != 403 { // control
			t.Fatal("control: single-encoded dot segments pass")
		}
	})
	t.Run("the container is on the bridge network: only ZAP's configuration keeps it to the gate", func(t *testing.T) {
		c := containerSpec(t.TempDir(), &plan{ProxyHost: defaultProxyHost}, planTarget(false))
		if c.Network != "bridge" {
			t.Fatalf("network %q: update the documentation", c.Network)
		}
		if c.Network == "host" { // control: never the host's network
			t.Fatal("host network")
		}
	})
	t.Run("a certificate the system does not accept makes the target unreachable", func(t *testing.T) {
		var h hits
		srv := httptest.NewTLSServer(countingHandler(&h))
		defer srv.Close()
		_, c := startGate(t, testTarget(t, srv.URL, false), nil)
		if do(t, c, "GET", srv.URL+"/app/") != 502 {
			t.Fatal("an untrusted certificate is accepted: update the documentation")
		}
		roots := x509.NewCertPool()
		roots.AddCert(srv.Certificate())
		_, c2 := startGate(t, testTarget(t, srv.URL, false), roots)
		if do(t, c2, "GET", srv.URL+"/app/") != 200 { // control
			t.Fatal("control: a trusted certificate is refused")
		}
	})
}
