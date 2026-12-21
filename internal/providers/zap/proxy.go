package zap

import (
	"context"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/textproto"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// The gate is a forward proxy inside secgate through which ZAP sends every request. It is where the rules of a
// scan are enforced in code rather than left to ZAP's configuration: only the target's scope (scheme, host,
// port and path prefix) is reached, only the methods of the scan mode are let through, requests are spaced out
// to the target's rate, limited in number and in concurrency, nothing passes after the time budget, and the
// target's credentials are added here, so that they never enter the container. What was refused and what the
// target answered is counted, so that a scan that reached nothing cannot pass for a clean one.

var (
	hostName   = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?$`)
	headerName = regexp.MustCompile(`^[A-Za-z0-9!#$%&'*+.^_|~-]{1,64}$`)
)

// Bounds of what one request may carry through the gate.
const (
	maxRequestBody  = 4 << 20
	maxResponseBody = 16 << 20
	maxDistinct     = 20_000
	dialTimeout     = 10 * time.Second
)

// passiveMethods may be sent to a passive-only target; activeMethods to an authorised staging target. Methods
// that change or remove resources by their meaning (PUT, PATCH, DELETE) and TRACE never pass.
var (
	passiveMethods = map[string]bool{http.MethodGet: true, http.MethodHead: true}
	activeMethods  = map[string]bool{http.MethodGet: true, http.MethodHead: true, http.MethodPost: true, http.MethodOptions: true}
)

// gateStats counts what passed and what was refused. Read with snapshot.
type gateStats struct {
	Forwarded      atomic.Int64 // requests sent on to the target
	Responses      atomic.Int64 // answers received from the target
	UpstreamErrors atomic.Int64 // requests the target did not answer (connection refused, timeout, TLS failure)
	Status5xx      atomic.Int64
	OffScopeHost   atomic.Int64
	OffScopePath   atomic.Int64
	Method         atomic.Int64
	Budget         atomic.Int64
	Deadline       atomic.Int64
	Truncated      atomic.Int64
	Malformed      atomic.Int64
	AuthFailed     atomic.Int64

	mu       sync.Mutex
	distinct map[string]bool // "METHOD origin/path" of answered requests
	refused  map[string]bool // origins refused for being off scope (bounded)
	methods  map[string]int  // methods seen at the gate
}

// stats is a plain copy of gateStats.
type stats struct {
	Forwarded, Responses, UpstreamErrors, Status5xx                 int64
	OffScopeHost, OffScopePath, Method, Budget, Deadline, Truncated int64
	Malformed, AuthFailed                                           int64
	Distinct                                                        int
	DistinctGET                                                     int
	RefusedOrigins                                                  []string
	Methods                                                         map[string]int
}

func (s *gateStats) snapshot() stats {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := stats{
		Forwarded: s.Forwarded.Load(), Responses: s.Responses.Load(), UpstreamErrors: s.UpstreamErrors.Load(),
		Status5xx: s.Status5xx.Load(), OffScopeHost: s.OffScopeHost.Load(), OffScopePath: s.OffScopePath.Load(),
		Method: s.Method.Load(), Budget: s.Budget.Load(), Deadline: s.Deadline.Load(), Truncated: s.Truncated.Load(),
		Malformed: s.Malformed.Load(), AuthFailed: s.AuthFailed.Load(), Distinct: len(s.distinct),
		Methods: make(map[string]int, len(s.methods)),
	}
	for k := range s.distinct {
		if strings.HasPrefix(k, "GET ") {
			out.DistinctGET++
		}
	}
	for k, v := range s.methods {
		out.Methods[k] = v
	}
	for o := range s.refused {
		out.RefusedOrigins = append(out.RefusedOrigins, o)
	}
	sortStrings(out.RefusedOrigins)
	return out
}

func (s *gateStats) note(set *map[string]bool, key string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if *set == nil {
		*set = map[string]bool{}
	}
	if len(*set) < maxDistinct {
		(*set)[key] = true
	}
}

func (s *gateStats) method(m string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.methods == nil {
		s.methods = map[string]int{}
	}
	if len(s.methods) < 32 {
		s.methods[m]++
	} else {
		s.methods["(other)"]++
	}
}

// gate is one target's proxy.
type gate struct {
	t        target
	methods  map[string]bool
	authUser string
	authPass string
	// window is how long requests pass, counted from the first request ZAP sends: ZAP's own start-up, which
	// takes minutes on a slow machine, does not eat into the scan's time.
	window    time.Duration
	startOnce sync.Once
	deadline  time.Time
	upstream  http.RoundTripper
	ca        *mitmCA
	sem       chan struct{}
	interval  time.Duration
	used      atomic.Int64
	stats     gateStats

	rateMu sync.Mutex
	next   time.Time

	ln     net.Listener
	srv    *http.Server
	wg     sync.WaitGroup
	closed chan struct{}
}

// newGate prepares the proxy for a target. Requests pass for window after the first one. roots, when not nil,
// replaces the system's certificate authorities for the connections to the target (tests only).
func newGate(t target, user, pass string, window time.Duration, roots *x509.CertPool) (*gate, error) {
	ca, err := newMITMCA()
	if err != nil {
		return nil, err
	}
	g := &gate{
		t: t, authUser: user, authPass: pass, window: window, ca: ca,
		sem:      make(chan struct{}, t.Concurrency),
		interval: time.Duration(float64(time.Second) / t.RPS),
		closed:   make(chan struct{}),
	}
	g.methods = passiveMethods
	if t.Active {
		g.methods = activeMethods
	}
	allowed := map[string]bool{}
	for _, e := range t.Scope {
		allowed[e.authority()] = true
	}
	dialer := &net.Dialer{Timeout: dialTimeout}
	g.upstream = &http.Transport{
		Proxy: nil, // never an ambient proxy: the target is reached directly and only it
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if !allowed[strings.ToLower(addr)] {
				return nil, errors.New("secgate: address outside the scope")
			}
			return dialer.DialContext(ctx, network, addr)
		},
		TLSClientConfig:       &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots},
		TLSHandshakeTimeout:   dialTimeout,
		ResponseHeaderTimeout: t.ReqTimeout,
		MaxConnsPerHost:       t.Concurrency,
		MaxIdleConnsPerHost:   t.Concurrency,
		IdleConnTimeout:       30 * time.Second,
		DisableCompression:    true,
		ForceAttemptHTTP2:     false,
	}
	return g, nil
}

// start listens on bind (port chosen by the system) and serves until close.
func (g *gate) start(bind netip.Addr) error {
	ln, err := net.Listen("tcp", netip.AddrPortFrom(bind, 0).String())
	if err != nil {
		return err
	}
	g.ln = ln
	g.srv = &http.Server{
		Handler:           g,
		ReadHeaderTimeout: 30 * time.Second,
		MaxHeaderBytes:    64 << 10,
		ErrorLog:          nil,
	}
	g.wg.Add(1)
	go func() {
		defer g.wg.Done()
		_ = g.srv.Serve(ln)
	}()
	return nil
}

func (g *gate) port() int { return g.ln.Addr().(*net.TCPAddr).Port }

// close stops the proxy and every connection through it.
func (g *gate) close() {
	select {
	case <-g.closed:
		return
	default:
	}
	close(g.closed)
	if g.srv != nil {
		_ = g.srv.Close()
	}
	g.wg.Wait()
	if tr, ok := g.upstream.(*http.Transport); ok {
		tr.CloseIdleConnections()
	}
}

// authorised checks the proxy credentials ZAP was given for this run.
func (g *gate) authorised(r *http.Request) bool {
	h := r.Header.Get("Proxy-Authorization")
	enc, ok := strings.CutPrefix(h, "Basic ")
	if !ok {
		return false
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(enc))
	if err != nil {
		return false
	}
	user, pass, ok := strings.Cut(string(raw), ":")
	return ok && subtle.ConstantTimeCompare([]byte(user), []byte(g.authUser)) == 1 &&
		subtle.ConstantTimeCompare([]byte(pass), []byte(g.authPass)) == 1
}

func (g *gate) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if !g.authorised(r) {
		g.stats.AuthFailed.Add(1)
		w.Header().Set("Proxy-Authenticate", `Basic realm="secgate"`)
		http.Error(w, "secgate: proxy authentication required", http.StatusProxyAuthRequired)
		return
	}
	g.startOnce.Do(func() { g.deadline = time.Now().Add(g.window) })
	if r.Method == http.MethodConnect {
		g.connect(w, r)
		return
	}
	if !r.URL.IsAbs() || r.URL.Scheme != "http" {
		g.stats.Malformed.Add(1)
		http.Error(w, "secgate: only absolute http:// requests or CONNECT", http.StatusBadRequest)
		return
	}
	e, err := endpointFromURL(r.URL)
	if err != nil {
		g.stats.Malformed.Add(1)
		http.Error(w, "secgate: "+err.Error(), http.StatusBadRequest)
		return
	}
	g.forward(w, r, e)
}

func endpointFromURL(u *url.URL) (endpoint, error) {
	if u.User != nil {
		return endpoint{}, errors.New("credentials in the URL")
	}
	if u.Hostname() == "" {
		return endpoint{}, errors.New("no host")
	}
	port, err := portOf(u)
	if err != nil {
		return endpoint{}, errors.New("bad port")
	}
	return endpoint{Scheme: u.Scheme, Host: strings.ToLower(u.Hostname()), Port: port}, nil
}

// connect opens a TLS tunnel to an in-scope https endpoint. The tunnel ends here: the gate decrypts it with a
// certificate of its own (ZAP does not check the certificates of the servers it talks to), applies the same
// rules to every request inside, and talks TLS to the target itself, checking the target's certificate.
func (g *gate) connect(w http.ResponseWriter, r *http.Request) {
	u, err := url.Parse("https://" + r.Host)
	if err != nil || r.Host == "" {
		g.stats.Malformed.Add(1)
		http.Error(w, "secgate: bad CONNECT", http.StatusBadRequest)
		return
	}
	e, err := endpointFromURL(u)
	if err != nil || u.Path != "" {
		g.stats.Malformed.Add(1)
		http.Error(w, "secgate: bad CONNECT", http.StatusBadRequest)
		return
	}
	if !inScope(g.t.Scope, e) {
		g.refuseOrigin(e)
		http.Error(w, "secgate: host outside the scope", http.StatusForbidden)
		return
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "secgate: cannot tunnel", http.StatusInternalServerError)
		return
	}
	conn, buf, err := hj.Hijack()
	if err != nil {
		return
	}
	if _, err := conn.Write([]byte("HTTP/1.1 200 Connection established\r\n\r\n")); err != nil {
		conn.Close()
		return
	}
	cert, err := g.ca.leaf(e.Host)
	if err != nil {
		conn.Close()
		return
	}
	var inner net.Conn = conn
	if buf != nil && buf.Reader.Buffered() > 0 {
		inner = &prefixConn{Conn: conn, r: io.MultiReader(io.LimitReader(buf.Reader, int64(buf.Reader.Buffered())), conn)}
	}
	tlsConn := tls.Server(inner, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12, NextProtos: []string{"http/1.1"}})
	srv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if !sameAuthority(r.Host, e) {
				g.stats.OffScopeHost.Add(1)
				http.Error(w, "secgate: Host differs from the tunnel", http.StatusForbidden)
				return
			}
			g.forward(w, r, e)
		}),
		ReadHeaderTimeout: 30 * time.Second,
		MaxHeaderBytes:    64 << 10,
	}
	g.wg.Add(1)
	go func() {
		defer g.wg.Done()
		l := newOneConnListener(tlsConn)
		go func() {
			select {
			case <-g.closed:
			case <-l.done:
			}
			_ = srv.Close()
		}()
		_ = srv.Serve(l)
	}()
}

// sameAuthority compares a Host header with an endpoint, default ports included.
func sameAuthority(host string, e endpoint) bool {
	u, err := url.Parse(e.Scheme + "://" + host)
	if err != nil {
		return false
	}
	got, err := endpointFromURL(u)
	return err == nil && got == e && (u.Path == "")
}

func (g *gate) refuseOrigin(e endpoint) {
	g.stats.OffScopeHost.Add(1)
	g.stats.note(&g.stats.refused, e.origin())
}

// forward applies the rules to one request and, when it passes, sends it to the target.
func (g *gate) forward(w http.ResponseWriter, r *http.Request, e endpoint) {
	g.stats.method(r.Method)
	if !inScope(g.t.Scope, e) {
		g.refuseOrigin(e)
		http.Error(w, "secgate: host outside the scope", http.StatusForbidden)
		return
	}
	if r.URL.Fragment != "" || !underPrefix(g.t.Prefixes, r.URL.Path) || strings.Contains(r.URL.RawPath, "%5C") || strings.Contains(r.URL.RawPath, "%5c") {
		g.stats.OffScopePath.Add(1)
		http.Error(w, "secgate: path outside the scope", http.StatusForbidden)
		return
	}
	if !g.methods[r.Method] {
		g.stats.Method.Add(1)
		http.Error(w, "secgate: method not allowed in this scan mode", http.StatusMethodNotAllowed)
		return
	}
	if r.Header.Get("Upgrade") != "" {
		g.stats.Method.Add(1)
		http.Error(w, "secgate: protocol upgrades are not let through", http.StatusForbidden)
		return
	}
	if !time.Now().Before(g.deadline) {
		g.stats.Deadline.Add(1)
		http.Error(w, "secgate: time budget used up", http.StatusServiceUnavailable)
		return
	}
	if g.used.Add(1) > int64(g.t.MaxRequests) {
		g.stats.Budget.Add(1)
		http.Error(w, "secgate: request budget used up", http.StatusServiceUnavailable)
		return
	}
	ctx, cancel := context.WithDeadline(r.Context(), g.deadline)
	defer cancel()
	select {
	case g.sem <- struct{}{}:
	case <-ctx.Done():
		g.stats.Deadline.Add(1)
		http.Error(w, "secgate: time budget used up", http.StatusServiceUnavailable)
		return
	}
	defer func() { <-g.sem }()
	if err := g.wait(ctx); err != nil {
		g.stats.Deadline.Add(1)
		http.Error(w, "secgate: time budget used up", http.StatusServiceUnavailable)
		return
	}

	out := &url.URL{Scheme: e.Scheme, Host: e.authority(), Path: r.URL.Path, RawPath: r.URL.RawPath, RawQuery: r.URL.RawQuery}
	var body io.Reader = http.NoBody
	if r.ContentLength != 0 && r.Body != nil {
		data, err := io.ReadAll(io.LimitReader(r.Body, maxRequestBody+1))
		if err != nil || len(data) > maxRequestBody {
			g.stats.Malformed.Add(1)
			http.Error(w, "secgate: request body too large", http.StatusRequestEntityTooLarge)
			return
		}
		body = strings.NewReader(string(data))
	}
	reqCtx, cancelReq := context.WithTimeout(ctx, g.t.ReqTimeout)
	defer cancelReq()
	req, err := http.NewRequestWithContext(reqCtx, r.Method, out.String(), body)
	if err != nil {
		g.stats.Malformed.Add(1)
		http.Error(w, "secgate: bad request", http.StatusBadRequest)
		return
	}
	copyHeaders(req.Header, r.Header)
	for k, v := range g.t.Headers {
		req.Header.Set(k, v)
	}
	req.Host = e.authority()
	if (e.Scheme == "http" && e.Port == 80) || (e.Scheme == "https" && e.Port == 443) {
		req.Host = e.Host
	}
	g.stats.Forwarded.Add(1)
	resp, err := g.upstream.RoundTrip(req)
	if err != nil {
		g.stats.UpstreamErrors.Add(1)
		http.Error(w, "secgate: the target did not answer", http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	g.stats.Responses.Add(1)
	if resp.StatusCode >= 500 {
		g.stats.Status5xx.Add(1)
	}
	g.stats.note(&g.stats.distinct, r.Method+" "+e.origin()+r.URL.Path)
	copyHeaders(w.Header(), resp.Header)
	w.Header().Del("Content-Length")
	w.WriteHeader(resp.StatusCode)
	n, _ := io.Copy(w, io.LimitReader(resp.Body, maxResponseBody))
	if n == maxResponseBody {
		var one [1]byte
		if m, _ := resp.Body.Read(one[:]); m > 0 {
			g.stats.Truncated.Add(1)
		}
	}
}

// wait spaces requests out to the target's rate.
func (g *gate) wait(ctx context.Context) error {
	g.rateMu.Lock()
	now := time.Now()
	if g.next.Before(now) {
		g.next = now
	}
	slot := g.next
	g.next = g.next.Add(g.interval)
	g.rateMu.Unlock()
	d := time.Until(slot)
	if d <= 0 {
		return nil
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-timer.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// hopHeaders belong to one connection and are never passed on; Proxy-* headers are the gate's own.
var hopHeaders = []string{"Connection", "Proxy-Connection", "Keep-Alive", "Proxy-Authenticate", "Proxy-Authorization",
	"Te", "Trailer", "Transfer-Encoding", "Upgrade"}

func copyHeaders(dst, src http.Header) {
	drop := map[string]bool{}
	for _, h := range hopHeaders {
		drop[h] = true
	}
	for _, v := range src.Values("Connection") {
		for _, name := range strings.Split(v, ",") {
			drop[textproto.CanonicalMIMEHeaderKey(strings.TrimSpace(name))] = true
		}
	}
	for k, vs := range src {
		if drop[textproto.CanonicalMIMEHeaderKey(k)] {
			continue
		}
		for _, v := range vs {
			dst.Add(k, v)
		}
	}
}

// prefixConn reads from r before the connection itself (bytes the HTTP server had already buffered).
type prefixConn struct {
	net.Conn
	r io.Reader
}

func (c *prefixConn) Read(p []byte) (int, error) { return c.r.Read(p) }

// oneConnListener hands out a single connection, then blocks until that connection is closed.
type oneConnListener struct {
	conn net.Conn
	once sync.Once
	fin  sync.Once
	done chan struct{}
}

func newOneConnListener(c net.Conn) *oneConnListener {
	l := &oneConnListener{done: make(chan struct{})}
	l.conn = &notifyConn{Conn: c, l: l}
	return l
}

func (l *oneConnListener) Accept() (net.Conn, error) {
	var c net.Conn
	l.once.Do(func() { c = l.conn })
	if c != nil {
		return c, nil
	}
	<-l.done
	return nil, net.ErrClosed
}

func (l *oneConnListener) Close() error {
	l.finish()
	return nil
}

func (l *oneConnListener) finish() { l.fin.Do(func() { close(l.done) }) }

func (l *oneConnListener) Addr() net.Addr { return l.conn.LocalAddr() }

type notifyConn struct {
	net.Conn
	l    *oneConnListener
	once sync.Once
}

func (c *notifyConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(c.l.finish)
	return err
}

// basicAuth is the value of a Proxy-Authorization header for the run's credentials.
func basicAuth(user, pass string) string {
	return "Basic " + base64.StdEncoding.EncodeToString([]byte(user+":"+pass))
}
