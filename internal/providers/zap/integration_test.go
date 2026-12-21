package zap

import (
	"encoding/json"
	"net"
	"os"
	"strings"
	"sync"
	"testing"

	"github.com/seraphicness/secgate/internal/core"
	"github.com/seraphicness/secgate/internal/providers/ptest"
)

// The integration tests run the pinned ZAP image against servers the tests start on this machine, on random
// local ports. They need Docker and are enabled with SECGATE_INTEGRATION=1.

var setTokenOnce sync.Once

func runZAP(t *testing.T, cfg string) *core.Result {
	t.Helper()
	ptest.Integration(t)
	// Process-wide, once: t.Setenv cannot be used by parallel tests. The value is the same for all of them.
	setTokenOnce.Do(func() { os.Setenv("ZAPTEST_TOKEN", fakeToken) })
	if ok, why := ptest.Tools(t).DockerAvailable(t.Context()); !ok {
		t.Fatalf("docker: %s", why)
	}
	res := ptest.Run(t, New(), t.TempDir(), cfg)
	t.Cleanup(func() {
		if t.Failed() {
			stats, _ := json.Marshal(res.Stats)
			t.Logf("status %s %s\nstats %s\nnotes %q\nfindings %v", res.Status, res.Reason, stats, res.Notes, ptest.Listing(res))
		}
	})
	return res
}

// mustNotLeak fails when the configured credential appears anywhere in the result file.
func mustNotLeak(t *testing.T, res *core.Result) {
	t.Helper()
	data, err := json.Marshal(res)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), fakeToken) || strings.Contains(string(data), fakeToken[:20]) {
		t.Fatalf("the target's credential appears in the result")
	}
}

func checkOf(res *core.Result, id string) core.CheckRun {
	for _, c := range res.Checks {
		if c.ID == id {
			return c
		}
	}
	return core.CheckRun{}
}

func hasGap(res *core.Result, id string) bool {
	for _, f := range res.Findings {
		if f.ID == id && f.Kind == core.KindGap {
			return true
		}
	}
	return false
}

// A production target is crawled and read, nothing more: only GET and HEAD reach it, only addresses it linked
// to (or robots.txt and sitemap.xml) are requested, nothing outside the path prefix or on another server is
// touched, every request carries the configured credential, and the credential is nowhere in the result.
func TestIntegrationPassiveProduction(t *testing.T) {
	t.Parallel()
	other := newOther(t)
	app := newVulnerable(t, other.srv.URL)
	res := runZAP(t, `version: 1
authorization:
  confirmed: true
  by: test-owner
targets:
  prod:
    environment: production
    baseUrl: `+app.srv.URL+`/app/
    limits: {rps: 50}
    headers:
      X-Test-Auth: ${ZAPTEST_TOKEN}
providers:
  zap:
    maxDuration: 2m
`)
	ptest.MustBeOK(t, res)
	mustNotLeak(t, res)
	reqs := app.all()
	if len(reqs) == 0 {
		t.Fatal("the target received no request")
	}
	linked := map[string]bool{"/app/": true, "/app/search?q=hello": true, "/app/item?id=3": true, "/app/echo": true,
		"/robots.txt": true, "/app": true, // the crawler also asks for the folder of the start URL without its slash, which lies under the prefix
		"/sitemap.xml": true, "/app/robots.txt": true, "/app/sitemap.xml": true}
	for _, r := range reqs {
		if r.Method != "GET" && r.Method != "HEAD" {
			t.Errorf("a production target received %s %s", r.Method, r.Path)
		}
		key := r.Path
		if r.Query != "" {
			key += "?" + r.Query
		}
		if !linked[key] {
			t.Errorf("a production target received a request for %q, which it never linked to", key)
		}
		if !r.Auth {
			t.Errorf("request %s %s did not carry the configured credential: it did not come through the gate", r.Method, key)
		}
	}
	if n := len(other.all()); n != 0 {
		t.Errorf("the off-scope server received %d requests", n)
	}
	if c := checkOf(res, DASTActive.ID); c.Status != core.CheckNotApplicable {
		t.Errorf("dast.active: %s, want not_applicable", c.Status)
	}
	f := ptest.MustFind(t, res, "zap.10021", "/app/")
	if f.Check != DASTPassive.ID || f.Kind != core.KindDAST {
		t.Errorf("X-Content-Type-Options finding: check %s kind %s", f.Check, f.Kind)
	}
	for _, f := range res.Findings {
		if f.Check == DASTActive.ID {
			t.Errorf("a passive-only scan reported an active finding: %s", f.ID)
		}
		if f.Kind == core.KindGap {
			t.Errorf("unexpected gap %s: %s", f.ID, f.Description)
		}
	}
}

// An authorised staging target is attacked with the allowlisted rules: the reflected XSS and the SQL error are
// found, no method that changes data reaches the server, and every request came through the gate.
func TestIntegrationActiveStaging(t *testing.T) {
	t.Parallel()
	other := newOther(t)
	app := newVulnerable(t, other.srv.URL)
	res := runZAP(t, `version: 1
authorization:
  confirmed: true
  by: test-owner
targets:
  stage:
    environment: staging
    baseUrl: `+app.srv.URL+`/app/
    limits: {rps: 50, concurrency: 4}
    headers:
      X-Test-Auth: ${ZAPTEST_TOKEN}
providers:
  zap:
    active: [stage]
    proofSha256: {stage: `+testEnvDigest()+`}
    maxDuration: 4m
`)
	ptest.MustBeOK(t, res)
	if app.proofs.Load() < 2 {
		t.Errorf("the proof was asked for %d times; want before and after the scan", app.proofs.Load())
	}
	mustNotLeak(t, res)
	xss := ptest.MustFind(t, res, "zap.40012", "/app/search")
	if xss.Check != DASTActive.ID || xss.Severity != core.SeverityHigh {
		t.Errorf("XSS: check %s severity %s", xss.Check, xss.Severity)
	}
	ptest.MustFind(t, res, "zap.40018", "/app/item")
	for _, r := range app.all() {
		switch r.Method {
		case "GET", "HEAD", "POST", "OPTIONS":
		default:
			t.Errorf("the target received %s %s", r.Method, r.Path)
		}
		if !r.Auth {
			t.Errorf("request %s %s did not come through the gate", r.Method, r.Path)
		}
		if r.Path == "/admin/" {
			t.Errorf("a path outside the prefix was requested")
		}
	}
	if n := len(other.all()); n != 0 {
		t.Errorf("the off-scope server received %d requests", n)
	}
	if c := checkOf(res, DASTActive.ID); c.Status != core.CheckFail {
		t.Errorf("dast.active: %s, want fail", c.Status)
	}
}

// A staging target that does not prove it is a security test environment is not scanned actively: the run is
// an error and the target receives nothing but the request for the proof.
func TestIntegrationActiveWithoutProof(t *testing.T) {
	t.Parallel()
	app := newVulnerable(t, "http://other.invalid")
	app.noProof.Store(true)
	res := runZAP(t, `version: 1
authorization:
  confirmed: true
  by: test-owner
targets:
  stage:
    environment: staging
    baseUrl: `+app.srv.URL+`/app/
providers:
  zap:
    active: [stage]
    proofSha256: {stage: `+testEnvDigest()+`}
    maxDuration: 4m
`)
	if res.Status != core.StatusError {
		t.Errorf("status %s, want error", res.Status)
	}
	if n := len(app.all()); n != 0 {
		t.Errorf("the target received %d requests without the proof", n)
	}
	if app.proofs.Load() == 0 {
		t.Error("the proof was never asked for")
	}
}

// A target that answers nothing is a gap, not a pass.
func TestIntegrationUnreachable(t *testing.T) {
	t.Parallel()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()
	res := runZAP(t, `version: 1
targets:
  gone:
    environment: production
    baseUrl: http://`+addr+`/
providers:
  zap:
    maxDuration: 2m
`)
	if !hasGap(res, gapUnreachable) {
		t.Fatalf("no %s; findings: %v (status %s %s)", gapUnreachable, ptest.Listing(res), res.Status, res.Reason)
	}
	if c := checkOf(res, DASTPassive.ID); c.Status == core.CheckPass {
		t.Fatal("dast.passive passed although nothing was reached")
	}
}

// A request budget that runs out is a gap: the rest of the target was not examined.
func TestIntegrationRequestBudget(t *testing.T) {
	t.Parallel()
	other := newOther(t)
	app := newVulnerable(t, other.srv.URL)
	res := runZAP(t, `version: 1
targets:
  small:
    environment: production
    baseUrl: `+app.srv.URL+`/app/
    limits: {maxRequests: 2}
providers:
  zap:
    maxDuration: 2m
`)
	if !hasGap(res, gapRequestBudget) {
		t.Fatalf("no %s; findings: %v", gapRequestBudget, ptest.Listing(res))
	}
	if n := len(app.all()); n > 2 {
		t.Fatalf("the target received %d requests, the budget was 2", n)
	}
}
