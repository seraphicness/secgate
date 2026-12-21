package zap

import (
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const testProxyPass = "run-local-proxy-password-for-tests"

// testTarget is a target over one test server with the prefix /app/.
func testTarget(t *testing.T, srvURL string, active bool) target {
	t.Helper()
	u, err := url.Parse(srvURL)
	if err != nil {
		t.Fatal(err)
	}
	return target{
		Name: "t", Environment: "staging", Active: active,
		StartURLs: []string{srvURL + "/app/"}, Scope: []endpoint{endpointOf(u)}, Prefixes: []string{"/app/"},
		Headers: map[string]string{"X-Test-Auth": fakeToken},
		RPS:     1000, Concurrency: 4, MaxRequests: 1000, ReqTimeout: 5 * time.Second, Budget: time.Minute,
	}
}

// startGate starts a gate for tg and returns it with a client that sends everything through it, accepting any
// certificate the gate shows (as ZAP does).
func startGate(t *testing.T, tg target, roots *x509.CertPool) (*gate, *http.Client) {
	t.Helper()
	g, err := newGate(tg, proxyUser, testProxyPass, tg.Budget, roots)
	if err != nil {
		t.Fatal(err)
	}
	if err := g.start(netip.MustParseAddr("127.0.0.1")); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(g.close)
	proxyURL := &url.URL{Scheme: "http", User: url.UserPassword(proxyUser, testProxyPass), Host: g.ln.Addr().String()}
	client := &http.Client{
		Transport: &http.Transport{
			Proxy:             http.ProxyURL(proxyURL),
			TLSClientConfig:   &tls.Config{InsecureSkipVerify: true},
			DisableKeepAlives: true,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Timeout:       20 * time.Second,
	}
	return g, client
}

type hits struct {
	n    atomic.Int64
	auth atomic.Int64
	last atomic.Value
}

func countingServer(t *testing.T, h *hits) *httptest.Server {
	srv := httptest.NewServer(countingHandler(h))
	t.Cleanup(srv.Close)
	return srv
}

func countingHandler(h *hits) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h.n.Add(1)
		if r.Header.Get("X-Test-Auth") == fakeToken {
			h.auth.Add(1)
		}
		h.last.Store(r.Header.Clone())
		io.WriteString(w, "ok "+r.Method+" "+r.URL.Path)
	})
}

func do(t *testing.T, c *http.Client, method, u string, hdr ...string) int {
	t.Helper()
	req, err := http.NewRequest(method, u, nil)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i+1 < len(hdr); i += 2 {
		req.Header.Set(hdr[i], hdr[i+1])
	}
	resp, err := c.Do(req)
	if err != nil {
		return -1
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	return resp.StatusCode
}

func TestGateForwardsInScopeWithCredentials(t *testing.T) {
	var h hits
	srv := countingServer(t, &h)
	g, c := startGate(t, testTarget(t, srv.URL, false), nil)
	if got := do(t, c, "GET", srv.URL+"/app/page?x=1"); got != 200 {
		t.Fatalf("status %d", got)
	}
	if h.n.Load() != 1 || h.auth.Load() != 1 {
		t.Fatalf("hits %d, with credential %d", h.n.Load(), h.auth.Load())
	}
	last := h.last.Load().(http.Header)
	if last.Get("Proxy-Authorization") != "" {
		t.Fatal("the proxy credential was passed on to the target")
	}
	st := g.stats.snapshot()
	if st.Forwarded != 1 || st.Responses != 1 || st.DistinctGET != 1 {
		t.Fatalf("stats %+v", st)
	}
}

func TestGateRequiresProxyCredentials(t *testing.T) {
	var h hits
	srv := countingServer(t, &h)
	g, _ := startGate(t, testTarget(t, srv.URL, false), nil)
	for _, pass := range []string{"", "wrong-password"} {
		proxyURL := &url.URL{Scheme: "http", Host: g.ln.Addr().String()}
		if pass != "" {
			proxyURL.User = url.UserPassword(proxyUser, pass)
		}
		c := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)}}
		if got := do(t, c, "GET", srv.URL+"/app/"); got != http.StatusProxyAuthRequired {
			t.Fatalf("password %q: status %d, want 407", pass, got)
		}
	}
	if h.n.Load() != 0 {
		t.Fatal("an unauthenticated request reached the target")
	}
}

func TestGateScope(t *testing.T) {
	var h, other hits
	srv := countingServer(t, &h)
	off := countingServer(t, &other)
	g, c := startGate(t, testTarget(t, srv.URL, true), nil)
	cases := []struct {
		url  string
		want int
	}{
		{srv.URL + "/app/", 200},
		{srv.URL + "/app", 200},
		{srv.URL + "/app/deep/x?y=1", 200},
		{srv.URL + "/admin/", 403},
		{srv.URL + "/application", 403},
		{srv.URL + "/", 403},
		{srv.URL + "/app/../admin/", 403},
		{srv.URL + "/app/%2e%2e/admin/", 403},
		{srv.URL + "/app/%2E%2E%2Fadmin", 403},
		{srv.URL + "/app/..%5Cadmin", 403},
		{off.URL + "/app/", 403},
		{strings.Replace(srv.URL, "127.0.0.1", "localhost", 1) + "/app/", 403},
	}
	for _, tc := range cases {
		if got := do(t, c, "GET", tc.url); got != tc.want {
			t.Errorf("GET %s: %d, want %d", tc.url, got, tc.want)
		}
	}
	if other.n.Load() != 0 {
		t.Fatal("the other server was reached")
	}
	if h.n.Load() != 3 {
		t.Fatalf("the target received %d requests, want 3", h.n.Load())
	}
	st := g.stats.snapshot()
	if st.OffScopeHost != 2 || st.OffScopePath != 7 {
		t.Fatalf("refused host %d path %d", st.OffScopeHost, st.OffScopePath)
	}
	if len(st.RefusedOrigins) != 2 {
		t.Fatalf("refused origins %v", st.RefusedOrigins)
	}
}

func TestGateMethods(t *testing.T) {
	var h hits
	srv := countingServer(t, &h)
	for _, active := range []bool{false, true} {
		_, c := startGate(t, testTarget(t, srv.URL, active), nil)
		for _, m := range []string{"GET", "HEAD", "POST", "OPTIONS", "PUT", "PATCH", "DELETE", "TRACE", "PROPFIND"} {
			want := 405
			if m == "GET" || m == "HEAD" || (active && (m == "POST" || m == "OPTIONS")) {
				want = 200
			}
			if got := do(t, c, m, srv.URL+"/app/x"); got != want {
				t.Errorf("active=%v %s: %d, want %d", active, m, got, want)
			}
		}
		if got := do(t, c, "GET", srv.URL+"/app/ws", "Upgrade", "websocket", "Connection", "Upgrade"); got != 403 {
			t.Errorf("active=%v upgrade: %d, want 403", active, got)
		}
	}
}

func TestGateRequestBudget(t *testing.T) {
	var h hits
	srv := countingServer(t, &h)
	tg := testTarget(t, srv.URL, false)
	tg.MaxRequests = 2
	g, c := startGate(t, tg, nil)
	got := []int{do(t, c, "GET", srv.URL+"/app/1"), do(t, c, "GET", srv.URL+"/app/2"), do(t, c, "GET", srv.URL+"/app/3")}
	if got[0] != 200 || got[1] != 200 || got[2] != 503 {
		t.Fatalf("statuses %v", got)
	}
	if h.n.Load() != 2 || g.stats.snapshot().Budget != 1 {
		t.Fatalf("hits %d budget refusals %d", h.n.Load(), g.stats.snapshot().Budget)
	}
}

func TestGateDeadline(t *testing.T) {
	var h hits
	srv := countingServer(t, &h)
	g, err := newGate(testTarget(t, srv.URL, false), proxyUser, testProxyPass, -time.Second, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := g.start(netip.MustParseAddr("127.0.0.1")); err != nil {
		t.Fatal(err)
	}
	defer g.close()
	c := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(&url.URL{Scheme: "http", User: url.UserPassword(proxyUser, testProxyPass), Host: g.ln.Addr().String()})}}
	if got := do(t, c, "GET", srv.URL+"/app/"); got != 503 {
		t.Fatalf("status %d, want 503", got)
	}
	if h.n.Load() != 0 || g.stats.snapshot().Deadline != 1 {
		t.Fatal("a request passed after the deadline")
	}
}

func TestGateRate(t *testing.T) {
	var h hits
	srv := countingServer(t, &h)
	tg := testTarget(t, srv.URL, false)
	tg.RPS = 5
	_, c := startGate(t, tg, nil)
	start := time.Now()
	for i := 0; i < 6; i++ {
		do(t, c, "GET", srv.URL+"/app/")
	}
	// Six requests at five per second: the sixth may leave no earlier than one second after the first.
	if el := time.Since(start); el < 950*time.Millisecond {
		t.Fatalf("six requests took %s at 5/s", el)
	}
}

func TestGateConcurrency(t *testing.T) {
	var inFlight, peak atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := inFlight.Add(1)
		for {
			p := peak.Load()
			if n <= p || peak.CompareAndSwap(p, n) {
				break
			}
		}
		time.Sleep(50 * time.Millisecond)
		inFlight.Add(-1)
	}))
	defer srv.Close()
	tg := testTarget(t, srv.URL, false)
	tg.Concurrency = 1
	_, c := startGate(t, tg, nil)
	done := make(chan struct{})
	for i := 0; i < 6; i++ {
		go func() { do(t, c, "GET", srv.URL+"/app/"); done <- struct{}{} }()
	}
	for i := 0; i < 6; i++ {
		<-done
	}
	if peak.Load() != 1 {
		t.Fatalf("peak concurrency at the target %d, want 1", peak.Load())
	}
}

func TestGateUpstreamFailureIsCounted(t *testing.T) {
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	addr := ln.Addr().String()
	ln.Close()
	g, c := startGate(t, testTarget(t, "http://"+addr, false), nil)
	if got := do(t, c, "GET", "http://"+addr+"/app/"); got != 502 {
		t.Fatalf("status %d, want 502", got)
	}
	st := g.stats.snapshot()
	if st.Responses != 0 || st.UpstreamErrors != 1 {
		t.Fatalf("stats %+v", st)
	}
}

func TestGateTLSTunnel(t *testing.T) {
	var h, other hits
	srv := httptest.NewTLSServer(countingHandler(&h))
	defer srv.Close()
	off := httptest.NewTLSServer(countingHandler(&other))
	defer off.Close()
	roots := x509.NewCertPool()
	roots.AddCert(srv.Certificate())
	g, c := startGate(t, testTarget(t, srv.URL, true), roots)
	if got := do(t, c, "GET", srv.URL+"/app/x"); got != 200 {
		t.Fatalf("in scope over TLS: %d", got)
	}
	if got := do(t, c, "GET", srv.URL+"/admin/"); got != 403 {
		t.Fatalf("path outside the prefix over TLS: %d", got)
	}
	if got := do(t, c, "DELETE", srv.URL+"/app/x"); got != 405 {
		t.Fatalf("DELETE over TLS: %d", got)
	}
	if got := do(t, c, "GET", off.URL+"/app/"); got != -1 {
		t.Fatalf("CONNECT outside the scope: %d, want a refused tunnel", got)
	}
	if h.n.Load() != 1 || h.auth.Load() != 1 || other.n.Load() != 0 {
		t.Fatalf("hits %d (auth %d), other %d", h.n.Load(), h.auth.Load(), other.n.Load())
	}
	if g.stats.snapshot().OffScopeHost != 1 {
		t.Fatal("the refused tunnel was not counted")
	}
}

// Inside a tunnel the Host header must name the tunnel's endpoint: a request cannot be re-aimed by its header.
func TestGateTunnelHostMismatch(t *testing.T) {
	var h hits
	srv := httptest.NewTLSServer(countingHandler(&h))
	defer srv.Close()
	roots := x509.NewCertPool()
	roots.AddCert(srv.Certificate())
	_, c := startGate(t, testTarget(t, srv.URL, true), roots)
	req, _ := http.NewRequest("GET", srv.URL+"/app/", nil)
	req.Host = "elsewhere.invalid"
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 403 || h.n.Load() != 0 {
		t.Fatalf("status %d, hits %d", resp.StatusCode, h.n.Load())
	}
}

func TestGateRefusesPlainRequestForms(t *testing.T) {
	var h hits
	srv := countingServer(t, &h)
	g, _ := startGate(t, testTarget(t, srv.URL, false), nil)
	conn, err := net.Dial("tcp", g.ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	io.WriteString(conn, "GET /app/ HTTP/1.1\r\nHost: "+strings.TrimPrefix(srv.URL, "http://")+"\r\nProxy-Authorization: "+basicAuth(proxyUser, testProxyPass)+"\r\nConnection: close\r\n\r\n")
	data, _ := io.ReadAll(conn)
	if !strings.HasPrefix(string(data), "HTTP/1.1 400") || h.n.Load() != 0 {
		t.Fatalf("origin-form request through the proxy: %q", strings.SplitN(string(data), "\r\n", 2)[0])
	}
}

// The concurrency limit holds across all endpoints of a target, not per host.
func TestGateConcurrencyAcrossHosts(t *testing.T) {
	var inFlight, peak atomic.Int64
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := inFlight.Add(1)
		for {
			p := peak.Load()
			if n <= p || peak.CompareAndSwap(p, n) {
				break
			}
		}
		time.Sleep(60 * time.Millisecond)
		inFlight.Add(-1)
	})
	a, b := httptest.NewServer(h), httptest.NewServer(h)
	defer a.Close()
	defer b.Close()
	tg := testTarget(t, a.URL, false)
	ub, _ := url.Parse(b.URL)
	tg.Scope = append(tg.Scope, endpointOf(ub))
	tg.Concurrency = 1
	_, c := startGate(t, tg, nil)
	done := make(chan struct{})
	for i := 0; i < 8; i++ {
		u := a.URL
		if i%2 == 1 {
			u = b.URL
		}
		go func() { do(t, c, "GET", u+"/app/"); done <- struct{}{} }()
	}
	for i := 0; i < 8; i++ {
		<-done
	}
	if peak.Load() != 1 {
		t.Fatalf("peak concurrency %d over two hosts, want 1", peak.Load())
	}
}

// An absolute https:// request sent to the proxy in plain text is refused: https goes through CONNECT only.
func TestGateRefusesPlainHTTPS(t *testing.T) {
	var h hits
	srv := httptest.NewTLSServer(countingHandler(&h))
	defer srv.Close()
	roots := x509.NewCertPool()
	roots.AddCert(srv.Certificate())
	g, _ := startGate(t, testTarget(t, srv.URL, true), roots)
	conn, err := net.Dial("tcp", g.ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	host := strings.TrimPrefix(srv.URL, "https://")
	io.WriteString(conn, "GET "+srv.URL+"/app/ HTTP/1.1\r\nHost: "+host+"\r\nProxy-Authorization: "+basicAuth(proxyUser, testProxyPass)+"\r\nConnection: close\r\n\r\n")
	data, _ := io.ReadAll(conn)
	if !strings.HasPrefix(string(data), "HTTP/1.1 400") || h.n.Load() != 0 {
		t.Fatalf("plain https request: %q, hits %d", strings.SplitN(string(data), "\r\n", 2)[0], h.n.Load())
	}
}
