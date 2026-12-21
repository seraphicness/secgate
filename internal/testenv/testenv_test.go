package testenv

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const goodToken = "0123456789abcdef0123456789abcdef-test-environment"

func digest(token string) string {
	d := sha256.Sum256([]byte(token))
	return hex.EncodeToString(d[:])
}

// target is a test server that proves itself (while prove is set) and counts the other requests it gets.
type target struct {
	srv     *httptest.Server
	prove   atomic.Bool
	body    atomic.Value // string: the proof document
	status  atomic.Int32
	others  atomic.Int32
	handler atomic.Value // http.HandlerFunc for other paths
}

func newTarget(t *testing.T, tlsServer bool) *target {
	t.Helper()
	tg := &target{}
	tg.prove.Store(true)
	tg.body.Store(fmt.Sprintf(`{"schema":%q,"token":%q}`, Schema, goodToken))
	tg.status.Store(200)
	tg.handler.Store(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "ok") }))
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == ProofPath {
			if !tg.prove.Load() {
				http.NotFound(w, r)
				return
			}
			w.WriteHeader(int(tg.status.Load()))
			io.WriteString(w, tg.body.Load().(string))
			return
		}
		tg.others.Add(1)
		tg.handler.Load().(http.HandlerFunc)(w, r)
	})
	if tlsServer {
		tg.srv = httptest.NewTLSServer(h)
	} else {
		tg.srv = httptest.NewServer(h)
	}
	t.Cleanup(tg.srv.Close)
	return tg
}

func (tg *target) port(t *testing.T) int {
	_, p, _ := net.SplitHostPort(tg.srv.Listener.Addr().String())
	n, err := strconv.Atoi(p)
	if err != nil {
		t.Fatal(err)
	}
	return n
}

// resolver answers from a map and counts the questions.
type resolver struct {
	mu    sync.Mutex
	names map[string]string
	any   string // the answer for every other name, when set
	calls int
}

func (r *resolver) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.calls++
	a, ok := r.names[host]
	if !ok && r.any != "" {
		a, ok = r.any, true
	}
	if !ok {
		return nil, fmt.Errorf("no such host %q", host)
	}
	return []netip.Addr{netip.MustParseAddr(a)}, nil
}

func (r *resolver) set(host, addr string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.names[host] = addr
}

func (r *resolver) count() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.calls
}

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *clock) advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

const host = "staging.secgate.test"

func spec(t *testing.T, tg *target) Spec {
	return Spec{
		Name: "app", Environment: "staging", ProofSHA256: digest(goodToken),
		Scope:  []Endpoint{{Scheme: "http", Host: host, Port: tg.port(t)}},
		Limits: Limits{RPS: 1000},
	}
}

func options(r *resolver) Options {
	return Options{Resolver: r}
}

func newResolver() *resolver {
	return &resolver{names: map[string]string{host: "127.0.0.1"}}
}

func get(l *Lock, u string) (*http.Response, error) {
	resp, err := l.Client().Get(u)
	if err == nil {
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
	}
	return resp, err
}

func url1(t *testing.T, tg *target, path string) string {
	return "http://" + net.JoinHostPort(host, strconv.Itoa(tg.port(t))) + path
}

func TestRequestsReachAProvedTarget(t *testing.T) {
	tg := newTarget(t, false)
	l, err := Open(context.Background(), spec(t, tg), options(newResolver()))
	if err != nil {
		t.Fatal(err)
	}
	resp, err := get(l, url1(t, tg, "/x"))
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("%v %v", resp, err)
	}
	if l.Sent() != 1 || tg.others.Load() != 1 {
		t.Errorf("sent %d, target got %d", l.Sent(), tg.others.Load())
	}
	if err := l.Close(context.Background()); err != nil {
		t.Errorf("close: %v", err)
	}
	if _, err := get(l, url1(t, tg, "/x")); err == nil {
		t.Error("a closed lock sent a request")
	}
}

func TestEnvironmentNames(t *testing.T) {
	tg := newTarget(t, false)
	for _, env := range []string{"production", "Prod", " live ", "prd", "", "stage", "dev", "qa"} {
		s := spec(t, tg)
		s.Environment = env
		if _, err := Open(context.Background(), s, options(newResolver())); err == nil {
			t.Errorf("environment %q was accepted", env)
		}
	}
	for _, env := range []string{"staging", "TEST", " security-test "} {
		s := spec(t, tg)
		s.Environment = env
		if _, err := Open(context.Background(), s, options(newResolver())); err != nil {
			t.Errorf("environment %q: %v", env, err)
		}
	}
	if n := tg.others.Load(); n != 0 {
		t.Errorf("%d requests other than the proof", n)
	}
}

func TestSpecIsChecked(t *testing.T) {
	tg := newTarget(t, false)
	cases := map[string]func(*Spec){
		"short hash":     func(s *Spec) { s.ProofSHA256 = "abcd" },
		"not hex":        func(s *Spec) { s.ProofSHA256 = strings.Repeat("z", 64) },
		"no scope":       func(s *Spec) { s.Scope = nil },
		"twice":          func(s *Spec) { s.Scope = append(s.Scope, s.Scope[0]) },
		"wildcard":       func(s *Spec) { s.Scope[0].Host = "*.secgate.test" },
		"upper case":     func(s *Spec) { s.Scope[0].Host = "Staging.secgate.test" },
		"ftp":            func(s *Spec) { s.Scope[0].Scheme = "ftp" },
		"port 0":         func(s *Spec) { s.Scope[0].Port = 0 },
		"negative limit": func(s *Spec) { s.Limits.MaxRequests = -1 },
	}
	// Every name resolves here, so that each case is refused by the check of the specification alone.
	everything := func() *resolver { r := newResolver(); r.any = "127.0.0.1"; return r }
	for name, change := range cases {
		s := spec(t, tg)
		s.Scope = append([]Endpoint(nil), s.Scope...)
		change(&s)
		if _, err := Open(context.Background(), s, options(everything())); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := Open(context.Background(), spec(t, tg), options(everything())); err != nil {
		t.Errorf("control: %v", err)
	}
	// A name that does not resolve refuses the target.
	s := spec(t, tg)
	s.Scope = []Endpoint{{Scheme: "http", Host: "elsewhere.secgate.test", Port: tg.port(t)}}
	if _, err := Open(context.Background(), s, options(newResolver())); err == nil {
		t.Error("a name that does not resolve was accepted")
	}
}

// document is a proof document for a token, written as JSON writes it.
func document(token string) string {
	b, err := json.Marshal(map[string]string{"schema": Schema, "token": token})
	if err != nil {
		panic(err)
	}
	return string(b)
}

func TestProofMustBeExact(t *testing.T) {
	long := strings.Repeat("a", maxTokenLength+1)
	short := strings.Repeat("s", minTokenLength-1)
	spaced := strings.Replace(goodToken, "-", " ", 1)
	padded := fmt.Sprintf(`{"schema":%q,"token":%q}`, Schema, goodToken) + strings.Repeat(" ", maxProofBody)
	cases := map[string]struct {
		status int
		body   string
		off    bool
		token  string // the token whose digest the policy holds, when not goodToken
	}{
		"missing":          {off: true},
		"other token":      {status: 200, body: fmt.Sprintf(`{"schema":%q,"token":%q}`, Schema, goodToken+"x")},
		"other schema":     {status: 200, body: fmt.Sprintf(`{"schema":"secgate.test-environment/v2","token":%q}`, goodToken)},
		"more fields":      {status: 200, body: fmt.Sprintf(`{"schema":%q,"token":%q,"extra":1}`, Schema, goodToken)},
		"two documents":    {status: 200, body: fmt.Sprintf(`{"schema":%q,"token":%q}{}`, Schema, goodToken)},
		"trailing text":    {status: 200, body: fmt.Sprintf(`{"schema":%q,"token":%q} x`, Schema, goodToken)},
		"not json":         {status: 200, body: goodToken},
		"redirect":         {status: 302, body: ""},
		"server error":     {status: 500, body: fmt.Sprintf(`{"schema":%q,"token":%q}`, Schema, goodToken)},
		"too short":        {status: 200, body: fmt.Sprintf(`{"schema":%q,"token":%q}`, Schema, short), token: short},
		"too long":         {status: 200, body: fmt.Sprintf(`{"schema":%q,"token":%q}`, Schema, long), token: long},
		"space in token":   {status: 200, body: fmt.Sprintf(`{"schema":%q,"token":%q}`, Schema, spaced), token: spaced},
		"control in token": {status: 200, body: document(goodToken + "\x7f"), token: goodToken + "\x7f"},
		"non-ascii token":  {status: 200, body: document(goodToken + "\u00e9"), token: goodToken + "\u00e9"},
		"too large":        {status: 200, body: padded},
		"token is number":  {status: 200, body: fmt.Sprintf(`{"schema":%q,"token":1}`, Schema)},
		"schema elsewhere": {status: 200, body: fmt.Sprintf(`{"token":%q}`, goodToken)},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			tg := newTarget(t, false)
			tg.prove.Store(!c.off)
			tg.status.Store(int32(c.status))
			tg.body.Store(c.body)
			sp := spec(t, tg)
			if c.token != "" {
				sp.ProofSHA256 = digest(c.token)
			}
			if _, err := Open(context.Background(), sp, options(newResolver())); err == nil {
				t.Fatal("accepted")
			}
			if n := tg.others.Load(); n != 0 {
				t.Errorf("%d requests other than the proof", n)
			}
		})
	}
	// The control: the same document as the cases change is accepted.
	tg := newTarget(t, false)
	if _, err := Open(context.Background(), spec(t, tg), options(newResolver())); err != nil {
		t.Fatalf("control: %v", err)
	}
}

// Every host of the scope proves itself: one that does not refuses the target.
func TestEveryHostProves(t *testing.T) {
	a, b := newTarget(t, false), newTarget(t, false)
	b.prove.Store(false)
	s := spec(t, a)
	s.Scope = append(s.Scope, Endpoint{Scheme: "http", Host: host, Port: b.port(t)})
	if _, err := Open(context.Background(), s, options(newResolver())); err == nil {
		t.Fatal("a scope with a host that does not prove itself was accepted")
	}
	b.prove.Store(true)
	if _, err := Open(context.Background(), s, options(newResolver())); err != nil {
		t.Fatalf("control: %v", err)
	}
}

func TestOutsideTheScopeNothingIsSent(t *testing.T) {
	tg, other := newTarget(t, false), newTarget(t, false)
	l, err := Open(context.Background(), spec(t, tg), options(newResolver()))
	if err != nil {
		t.Fatal(err)
	}
	for _, u := range []string{
		other.srv.URL + "/x", // another port, by address
		"http://" + net.JoinHostPort(host, strconv.Itoa(other.port(t))) + "/x", // the same name, another port
		"https://" + net.JoinHostPort(host, strconv.Itoa(tg.port(t))) + "/x",   // another scheme
		"http://127.0.0.1:" + strconv.Itoa(tg.port(t)) + "/x",                  // the address of the name
		"http://user:pw@" + net.JoinHostPort(host, strconv.Itoa(tg.port(t))) + "/x",
	} {
		if _, err := get(l, u); err == nil {
			t.Errorf("%s: sent", u)
		}
	}
	if n := other.others.Load() + tg.others.Load(); n != 0 {
		t.Errorf("%d requests reached a server", n)
	}
	if l.Sent() != 0 {
		t.Errorf("sent %d", l.Sent())
	}
}

func TestRedirectsAreNotFollowed(t *testing.T) {
	tg, other := newTarget(t, false), newTarget(t, false)
	for _, to := range []string{other.srv.URL + "/stolen", "/inside"} {
		tg.handler.Store(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/inside" {
				io.WriteString(w, "inside")
				return
			}
			http.Redirect(w, r, to, http.StatusFound)
		}))
		l, err := Open(context.Background(), spec(t, tg), options(newResolver()))
		if err != nil {
			t.Fatal(err)
		}
		resp, err := get(l, url1(t, tg, "/go"))
		if err != nil {
			t.Fatal(err)
		}
		if resp.StatusCode != http.StatusFound || l.Sent() != 1 {
			t.Errorf("to %s: status %d, sent %d", to, resp.StatusCode, l.Sent())
		}
	}
	if n := other.others.Load(); n != 0 {
		t.Errorf("the redirect was followed out of the scope (%d requests)", n)
	}
}

// The name is resolved once, when the target proves itself; a later answer does not move the requests.
func TestAddressesArePinned(t *testing.T) {
	tg := newTarget(t, false)
	r := newResolver()
	l, err := Open(context.Background(), spec(t, tg), options(r))
	if err != nil {
		t.Fatal(err)
	}
	calls := r.count()
	r.set(host, "192.0.2.1") // TEST-NET-1: nothing answers there
	for i := 0; i < 3; i++ {
		resp, err := get(l, url1(t, tg, "/x"))
		if err != nil || resp.StatusCode != 200 {
			t.Fatalf("request %d: %v %v", i, resp, err)
		}
	}
	if r.count() != calls {
		t.Errorf("the name was resolved again (%d calls, then %d)", calls, r.count())
	}
	if tg.others.Load() != 3 {
		t.Errorf("target got %d", tg.others.Load())
	}
}

func TestUnusableAddressesAreRefused(t *testing.T) {
	tg := newTarget(t, false)
	for _, a := range []string{"0.0.0.0", "::", "224.0.0.1", "ff02::1"} {
		r := newResolver()
		r.set(host, a)
		if _, err := Open(context.Background(), spec(t, tg), options(r)); err == nil {
			t.Errorf("%s was accepted", a)
		}
	}
}

// A proxy in the environment does not carry the requests: they go to the pinned address.
func TestProxyIsIgnored(t *testing.T) {
	tg := newTarget(t, false)
	closed, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	proxy := "http://" + closed.Addr().String()
	closed.Close()
	pu, err := url.Parse(proxy)
	if err != nil {
		t.Fatal(err)
	}
	// A transport that would send everything to a proxy that is not there.
	tr := &http.Transport{Proxy: http.ProxyURL(pu)}
	o := options(newResolver())
	o.Transport = tr
	l, err := Open(context.Background(), spec(t, tg), o)
	if err != nil {
		t.Fatal(err)
	}
	if resp, err := get(l, url1(t, tg, "/x")); err != nil || resp.StatusCode != 200 {
		t.Fatalf("%v %v", resp, err)
	}
}

func TestProofIsCheckedAgain(t *testing.T) {
	tg := newTarget(t, false)
	c := &clock{t: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)}
	o := options(newResolver())
	o.Now = c.now
	s := spec(t, tg)
	s.Limits.Recheck = time.Minute
	l, err := Open(context.Background(), s, o)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := get(l, url1(t, tg, "/a")); err != nil {
		t.Fatal(err)
	}
	// Within the interval the proof is not fetched: its loss is not seen yet.
	tg.prove.Store(false)
	c.advance(30 * time.Second)
	if _, err := get(l, url1(t, tg, "/b")); err != nil {
		t.Fatalf("within the interval: %v", err)
	}
	c.advance(31 * time.Second)
	if _, err := get(l, url1(t, tg, "/c")); !errors.Is(err, ErrStopped) {
		t.Fatalf("after the interval: %v, want ErrStopped", err)
	}
	// The proof back does not start the lock again.
	tg.prove.Store(true)
	if _, err := get(l, url1(t, tg, "/d")); !errors.Is(err, ErrStopped) {
		t.Fatalf("after a stop: %v", err)
	}
	if !errors.Is(l.Err(), ErrStopped) || l.Context().Err() == nil {
		t.Errorf("err %v, context %v", l.Err(), l.Context().Err())
	}
	if n := tg.others.Load(); n != 2 {
		t.Errorf("target got %d requests, want 2", n)
	}
	// A clock that goes back also fetches the proof again.
	tg2 := newTarget(t, false)
	c2 := &clock{t: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)}
	o2 := options(newResolver())
	o2.Now = c2.now
	l2, err := Open(context.Background(), spec(t, tg2), o2)
	if err != nil {
		t.Fatal(err)
	}
	tg2.prove.Store(false)
	c2.advance(-time.Second)
	if _, err := get(l2, url1(t, tg2, "/a")); !errors.Is(err, ErrStopped) {
		t.Errorf("a clock that went back: %v", err)
	}
}

func TestCloseProvesAgain(t *testing.T) {
	tg := newTarget(t, false)
	l, err := Open(context.Background(), spec(t, tg), options(newResolver()))
	if err != nil {
		t.Fatal(err)
	}
	tg.prove.Store(false)
	if err := l.Close(context.Background()); !errors.Is(err, ErrStopped) {
		t.Errorf("close without the proof: %v", err)
	}
}

func TestMaxRequests(t *testing.T) {
	tg := newTarget(t, false)
	s := spec(t, tg)
	s.Limits.MaxRequests = 3
	l, err := Open(context.Background(), s, options(newResolver()))
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 5; i++ {
		get(l, url1(t, tg, "/x"))
	}
	if tg.others.Load() != 3 || l.Sent() != 3 {
		t.Errorf("target got %d, sent %d, want 3", tg.others.Load(), l.Sent())
	}
}

func TestPace(t *testing.T) {
	tg := newTarget(t, false)
	s := spec(t, tg)
	s.Limits.RPS = 20
	l, err := Open(context.Background(), s, options(newResolver()))
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	for i := 0; i < 6; i++ {
		if _, err := get(l, url1(t, tg, "/x")); err != nil {
			t.Fatal(err)
		}
	}
	// Five gaps of 50 ms.
	if d := time.Since(start); d < 240*time.Millisecond {
		t.Errorf("6 requests at 20 per second took %v", d)
	}
}

func TestRunTimeout(t *testing.T) {
	tg := newTarget(t, false)
	release := make(chan struct{})
	tg.handler.Store(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-release:
		case <-r.Context().Done():
		}
	}))
	defer close(release)
	s := spec(t, tg)
	s.Limits.Timeout = 200 * time.Millisecond
	l, err := Open(context.Background(), s, options(newResolver()))
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	if _, err := get(l, url1(t, tg, "/slow")); err == nil {
		t.Error("a request outlived the run")
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Errorf("the request ended after %v", d)
	}
	if _, err := get(l, url1(t, tg, "/x")); !errors.Is(err, ErrStopped) {
		t.Errorf("after the run's time: %v", err)
	}
}

// Over TLS the name is checked against the certificate while the connection goes to the pinned address.
func TestTLS(t *testing.T) {
	tg := newTarget(t, true)
	pool := x509.NewCertPool()
	pool.AddCert(tg.srv.Certificate())
	tr := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}}
	// httptest's certificate is for example.com and 127.0.0.1.
	r := &resolver{names: map[string]string{"example.com": "127.0.0.1", host: "127.0.0.1"}}
	o := Options{Resolver: r, Transport: tr}
	s := Spec{Name: "app", Environment: "test", ProofSHA256: digest(goodToken), Limits: Limits{RPS: 1000},
		Scope: []Endpoint{{Scheme: "https", Host: "example.com", Port: tg.port(t)}}}
	l, err := Open(context.Background(), s, o)
	if err != nil {
		t.Fatal(err)
	}
	u := "https://" + net.JoinHostPort("example.com", strconv.Itoa(tg.port(t))) + "/x"
	if resp, err := get(l, u); err != nil || resp.StatusCode != 200 {
		t.Fatalf("%v %v", resp, err)
	}
	// A name the certificate does not hold fails, even though the address is the same.
	s.Scope[0].Host = host
	if _, err := Open(context.Background(), s, o); err == nil {
		t.Error("a certificate for another name was accepted")
	}
}

func TestEndpointOf(t *testing.T) {
	for raw, want := range map[string]string{
		"http://A.example":       "http://a.example:80",
		"https://a.example":      "https://a.example:443",
		"https://a.example:8443": "https://a.example:8443",
		"http://[::1]:8080/x":    "http://[::1]:8080",
	} {
		u, _ := url.Parse(raw)
		e, err := EndpointOf(u)
		if err != nil || e.Origin() != want {
			t.Errorf("%s: %s %v, want %s", raw, e.Origin(), err, want)
		}
	}
	for _, raw := range []string{"ftp://a.example", "http://", "http://a.example:0", "http://a.example:70000"} {
		u, _ := url.Parse(raw)
		if u == nil {
			continue
		}
		if _, err := EndpointOf(u); err == nil {
			t.Errorf("%s: accepted", raw)
		}
	}
}

func TestBurst(t *testing.T) {
	tg := newTarget(t, false)
	// The target holds every request until all of a burst have arrived: they only all finish if they were in
	// flight at the same time.
	const n = 5
	var arrived atomic.Int32
	all := make(chan struct{})
	tg.handler.Store(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if arrived.Add(1) == n {
			close(all)
		}
		select {
		case <-all:
			io.WriteString(w, "ok")
		case <-time.After(5 * time.Second):
			w.WriteHeader(504)
		}
	}))
	s := spec(t, tg)
	s.Limits.RPS = 1 // paced, five requests would take four seconds and never be in flight together
	s.Limits.MaxRequests = n + 1
	l, err := Open(context.Background(), s, options(newResolver()))
	if err != nil {
		t.Fatal(err)
	}
	ctx, err := l.Burst(context.Background(), n)
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	codes := make([]int, n+1)
	for i := 0; i <= n; i++ { // one more than the burst holds
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			req, _ := http.NewRequestWithContext(ctx, "GET", url1(t, tg, "/race"), nil)
			resp, err := l.Client().Do(req)
			if err != nil {
				return
			}
			io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
			codes[i] = resp.StatusCode
		}(i)
	}
	wg.Wait()
	ok := 0
	for _, c := range codes {
		if c == 200 {
			ok++
		}
	}
	if ok != n || arrived.Load() != n {
		t.Errorf("%d answered 200, %d arrived; want %d and %d", ok, arrived.Load(), n, n)
	}
	if l.Sent() != n {
		t.Errorf("sent %d", l.Sent())
	}
	// The burst counts towards the limit: one request is left, two do not fit.
	if _, err := l.Burst(context.Background(), 2); err == nil {
		t.Error("a burst over the request limit was admitted")
	}
	// Sizes outside 1..MaxBurst are refused even where the request limit would allow them.
	s.Limits.MaxRequests = 1000
	s.Limits.RPS = 1000
	big, err := Open(context.Background(), s, options(newResolver()))
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []int{0, -1, MaxBurst + 1} {
		if _, err := big.Burst(context.Background(), bad); err == nil {
			t.Errorf("a burst of %d was admitted", bad)
		}
	}
	if _, err := big.Burst(context.Background(), MaxBurst); err != nil {
		t.Errorf("a burst of MaxBurst: %v", err)
	}
}

// A burst's allowance ends when the lock stops, and belongs to its own lock only.
func TestBurstStops(t *testing.T) {
	tg := newTarget(t, false)
	l, err := Open(context.Background(), spec(t, tg), options(newResolver()))
	if err != nil {
		t.Fatal(err)
	}
	ctx, err := l.Burst(context.Background(), 3)
	if err != nil {
		t.Fatal(err)
	}
	other, err := Open(context.Background(), spec(t, tg), options(newResolver()))
	if err != nil {
		t.Fatal(err)
	}
	// The other lock does not take this burst for its own: its request is paced and counted as usual.
	req, _ := http.NewRequestWithContext(ctx, "GET", url1(t, tg, "/x"), nil)
	if resp, err := other.Client().Do(req); err != nil {
		t.Fatal(err)
	} else {
		resp.Body.Close()
	}
	if other.Sent() != 1 {
		t.Errorf("the other lock counted %d", other.Sent())
	}
	tg.prove.Store(false)
	if err := l.Close(context.Background()); err == nil {
		t.Fatal("close without the proof")
	}
	req, _ = http.NewRequestWithContext(ctx, "GET", url1(t, tg, "/x"), nil)
	if _, err := l.Client().Do(req); err == nil {
		t.Error("a burst request went out after the lock stopped")
	}
}
