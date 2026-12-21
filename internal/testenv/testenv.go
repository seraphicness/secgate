// Package testenv is the lock every attacking request of secgate goes through: it lets requests reach a target
// only after the target has proved that it is a security test environment, and only for as long as it keeps
// proving it.
//
// # The proof
//
// A test environment serves, at ProofPath on every host of its scope, a small JSON document:
//
//	{"schema": "secgate.test-environment/v1", "token": "<a random value of 32 to 256 printable characters>"}
//
// The policy (never the examined tree) holds the SHA-256 of that token. Open fetches the document from every host
// of the scope and compares; any difference, any other answer (a redirect, an error, a page that is not the
// document, a document with more in it) refuses the target. A production deployment does not serve the document,
// so a configuration that names a production host by mistake attacks nothing.
//
// # What the lock does
//
//   - The environment named in the configuration must be one of the test names (see testNames); production names
//     are refused before anything is sent, even with a valid proof.
//   - The addresses each host resolves to when it proves itself are pinned: every later connection goes to one
//     of them, and the name is never resolved again. Changing DNS during a run (rebinding a name to a production
//     address) does not move the requests.
//   - A request to a host or port outside the scope is refused before it is sent. Redirects are never followed:
//     the response that redirects is returned as it is.
//   - The proof is fetched again every Recheck (and by Close). When it is gone or changed, the lock stops: the
//     request in hand and every later one fail with ErrStopped, and Err says why.
//   - Requests are paced (RPS), counted (MaxRequests) and bounded in time (Timeout for the whole run).
//
// # What this package does not examine
//
//   - Whether the test environment shares a database, a queue or another backend with production. The proof says
//     that the front door is a test environment; what stands behind it is the operator's to keep apart.
//   - Requests made by other means than the client of the lock (a browser, another tool). Each user of this
//     package must send everything through Client.
//   - Connections that are not HTTP(S). A WebSocket upgrade goes through the client and is covered; a raw socket
//     opened elsewhere is not.
package testenv

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ProofPath is where a test environment serves its proof.
const ProofPath = "/.well-known/secgate-test-environment"

// Schema names the format of the proof document.
const Schema = "secgate.test-environment/v1"

const (
	maxProofBody   = 4096
	minTokenLength = 32
	maxTokenLength = 256
	maxScope       = 32

	// DefaultRPS, DefaultMaxRequests, DefaultTimeout and DefaultRecheck are used where Limits leaves zero.
	DefaultRPS         = 5.0
	DefaultMaxRequests = 5000
	DefaultTimeout     = 30 * time.Minute
	DefaultRecheck     = 5 * time.Minute

	// requestTimeout bounds one request, the proof's included.
	requestTimeout = 30 * time.Second
)

// testNames are the environment names a target may have to be attacked. They are compared after trimming and in
// lower case.
var testNames = map[string]bool{"staging": true, "test": true, "security-test": true}

// productionNames are refused with a message of their own, so that the mistake is plain.
var productionNames = map[string]bool{"production": true, "prod": true, "live": true, "prd": true}

// ErrStopped is returned for every request once the lock has stopped.
var ErrStopped = errors.New("testenv: 보안 테스트 환경 증명이 더는 확인되지 않아 모든 요청을 멈췄어요")

// Endpoint is one host of the scope: scheme, host name or address, and port.
type Endpoint struct {
	Scheme string
	Host   string
	Port   int
}

func (e Endpoint) authority() string { return net.JoinHostPort(e.Host, strconv.Itoa(e.Port)) }

// Origin is how the endpoint is written in a URL.
func (e Endpoint) Origin() string { return e.Scheme + "://" + e.authority() }

// EndpointOf returns the endpoint a URL points at, with the default port filled in.
func EndpointOf(u *url.URL) (Endpoint, error) {
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return Endpoint{}, fmt.Errorf("%q: http 나 https 주소만 쓸 수 있어요", u.Redacted())
	}
	host := strings.ToLower(u.Hostname())
	if host == "" {
		return Endpoint{}, fmt.Errorf("%q: 호스트가 없어요", u.Redacted())
	}
	port := 80
	if scheme == "https" {
		port = 443
	}
	if p := u.Port(); p != "" {
		n, err := strconv.Atoi(p)
		if err != nil || n < 1 || n > 65535 {
			return Endpoint{}, fmt.Errorf("%q: 포트가 올바르지 않아요", u.Redacted())
		}
		port = n
	}
	return Endpoint{Scheme: scheme, Host: host, Port: port}, nil
}

// Limits bound what may be sent. Zero values mean the defaults above.
type Limits struct {
	RPS         float64
	MaxRequests int
	Timeout     time.Duration
	Recheck     time.Duration
}

// Spec is one target as the policy describes it.
type Spec struct {
	// Name names the target in messages.
	Name string
	// Environment is the configured environment name.
	Environment string
	// Scope lists every host requests may go to.
	Scope []Endpoint
	// ProofSHA256 is the hex SHA-256 of the token the target serves.
	ProofSHA256 string
	Limits      Limits
}

// Resolver resolves host names. net.DefaultResolver is one.
type Resolver interface {
	LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error)
}

// Options are what tests replace; the zero value is right for real use.
type Options struct {
	Resolver Resolver
	// TLS is used for https; nil means the system roots.
	Transport *http.Transport
	// Now is the clock; nil means time.Now.
	Now func() time.Time
}

// Lock lets requests reach one proved target.
type Lock struct {
	spec    Spec
	digest  [sha256.Size]byte
	limits  Limits
	now     func() time.Time
	inner   *http.Transport
	pinned  map[string][]netip.Addr // authority -> addresses
	runCtx  context.Context
	cancel  context.CancelFunc
	client  *http.Client
	mu      sync.Mutex // guards the fields below, and is held while the proof is fetched again
	proved  time.Time
	sent    int
	next    time.Time
	stopped error
}

// Open checks the specification, proves every host of the scope and returns the lock. Nothing but the proof is
// requested before Open returns.
func Open(ctx context.Context, spec Spec, opt Options) (*Lock, error) {
	env := strings.ToLower(strings.TrimSpace(spec.Environment))
	switch {
	case productionNames[env]:
		return nil, fmt.Errorf("대상 %q 는 environment 가 %q 라서 공격하지 않아요. 레드팀은 보안 테스트 환경에만 요청을 보내요", spec.Name, spec.Environment)
	case !testNames[env]:
		return nil, fmt.Errorf("대상 %q 의 environment %q 는 보안 테스트 환경 이름이 아니에요 (staging, test, security-test 중 하나여야 해요)", spec.Name, spec.Environment)
	}
	raw, err := hex.DecodeString(strings.TrimSpace(spec.ProofSHA256))
	if err != nil || len(raw) != sha256.Size {
		return nil, fmt.Errorf("대상 %q 의 증명 해시(proofSha256)는 SHA-256 16진수 64글자여야 해요", spec.Name)
	}
	if len(spec.Scope) == 0 || len(spec.Scope) > maxScope {
		return nil, fmt.Errorf("대상 %q 의 범위(scope)에는 호스트가 1~%d개 있어야 해요", spec.Name, maxScope)
	}
	seen := map[Endpoint]bool{}
	for _, e := range spec.Scope {
		if (e.Scheme != "http" && e.Scheme != "https") || e.Host == "" || e.Port < 1 || e.Port > 65535 || e.Host != strings.ToLower(e.Host) || strings.ContainsAny(e.Host, "*?/") {
			return nil, fmt.Errorf("대상 %q 의 범위에 올바르지 않은 호스트가 있어요: %q", spec.Name, e.Origin())
		}
		if seen[e] {
			return nil, fmt.Errorf("대상 %q 의 범위에 %s 가 두 번 있어요", spec.Name, e.Origin())
		}
		seen[e] = true
	}
	limits := spec.Limits
	if limits.RPS < 0 || limits.MaxRequests < 0 || limits.Timeout < 0 || limits.Recheck < 0 {
		return nil, fmt.Errorf("대상 %q 의 한도(limits)는 음수일 수 없어요", spec.Name)
	}
	if limits.RPS == 0 {
		limits.RPS = DefaultRPS
	}
	if limits.MaxRequests == 0 {
		limits.MaxRequests = DefaultMaxRequests
	}
	if limits.Timeout == 0 {
		limits.Timeout = DefaultTimeout
	}
	if limits.Recheck == 0 {
		limits.Recheck = DefaultRecheck
	}

	l := &Lock{spec: spec, limits: limits, now: opt.Now, pinned: map[string][]netip.Addr{}}
	copy(l.digest[:], raw)
	if l.now == nil {
		l.now = time.Now
	}
	resolver := opt.Resolver
	if resolver == nil {
		resolver = net.DefaultResolver
	}
	if opt.Transport != nil {
		l.inner = opt.Transport.Clone()
	} else {
		l.inner = http.DefaultTransport.(*http.Transport).Clone()
	}
	// No proxy: a proxy would choose where the connection goes, and the pinned addresses would mean nothing.
	l.inner.Proxy = nil
	l.inner.DialContext = l.dial
	l.inner.DialTLSContext = nil

	for _, e := range spec.Scope {
		addrs, err := pin(ctx, resolver, e.Host)
		if err != nil {
			return nil, fmt.Errorf("대상 %q: %s 의 주소를 확인하지 못했어요: %w", spec.Name, e.Host, err)
		}
		l.pinned[e.authority()] = addrs
	}

	l.runCtx, l.cancel = context.WithTimeout(context.Background(), limits.Timeout)
	l.client = &http.Client{
		Transport: l,
		Timeout:   requestTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	if err := l.proveAll(ctx); err != nil {
		l.cancel()
		return nil, err
	}
	l.proved = l.now()
	return l, nil
}

// pin resolves a host once and keeps the usable addresses.
func pin(ctx context.Context, r Resolver, host string) ([]netip.Addr, error) {
	var addrs []netip.Addr
	if a, err := netip.ParseAddr(host); err == nil {
		addrs = []netip.Addr{a}
	} else {
		found, err := r.LookupNetIP(ctx, "ip", host)
		if err != nil {
			return nil, err
		}
		addrs = found
	}
	var kept []netip.Addr
	for _, a := range addrs {
		a = a.Unmap()
		if !a.IsValid() || a.IsUnspecified() || a.IsMulticast() || a.IsLinkLocalMulticast() || a.IsInterfaceLocalMulticast() {
			continue
		}
		kept = append(kept, a)
	}
	if len(kept) == 0 {
		return nil, errors.New("쓸 수 있는 주소가 없어요")
	}
	return kept, nil
}

// dial connects to one of the pinned addresses of the authority asked for, and to nothing else.
func (l *Lock) dial(ctx context.Context, network, authority string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(authority)
	if err != nil {
		return nil, err
	}
	addrs, ok := l.pinned[net.JoinHostPort(strings.ToLower(strings.Trim(host, "[]")), port)]
	if !ok {
		return nil, fmt.Errorf("testenv: %s 는 범위 밖이라 연결하지 않아요", authority)
	}
	var d net.Dialer
	var last error
	for _, a := range addrs {
		c, err := d.DialContext(ctx, network, net.JoinHostPort(a.String(), port))
		if err == nil {
			return c, nil
		}
		last = err
	}
	return nil, last
}

// proof is the document a test environment serves.
type proof struct {
	Schema string `json:"schema"`
	Token  string `json:"token"`
}

// proveAll fetches the proof from every host of the scope.
func (l *Lock) proveAll(ctx context.Context) error {
	for _, e := range l.spec.Scope {
		if err := l.prove(ctx, e); err != nil {
			return fmt.Errorf("대상 %q 의 %s 가 보안 테스트 환경임을 증명하지 못했어요: %w", l.spec.Name, e.Origin(), err)
		}
	}
	return nil
}

func (l *Lock) prove(ctx context.Context, e Endpoint) error {
	ctx, cancel := context.WithTimeout(ctx, requestTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, e.Origin()+ProofPath, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Cache-Control", "no-cache")
	resp, err := l.inner.RoundTrip(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%s 의 응답이 200 이 아니에요 (%d)", ProofPath, resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxProofBody+1))
	if err != nil {
		return err
	}
	if len(body) > maxProofBody {
		return fmt.Errorf("증명 문서가 %d바이트보다 커요", maxProofBody)
	}
	dec := json.NewDecoder(strings.NewReader(string(body)))
	dec.DisallowUnknownFields()
	var p proof
	if err := dec.Decode(&p); err != nil {
		return fmt.Errorf("증명 문서를 읽을 수 없어요: %w", err)
	}
	if dec.More() {
		return errors.New("증명 문서 뒤에 다른 내용이 있어요")
	}
	if _, err := dec.Token(); err != io.EOF {
		return errors.New("증명 문서 뒤에 다른 내용이 있어요")
	}
	if p.Schema != Schema {
		return fmt.Errorf("증명 문서의 schema 가 %q 가 아니에요", Schema)
	}
	if len(p.Token) < minTokenLength || len(p.Token) > maxTokenLength {
		return fmt.Errorf("증명 값의 길이는 %d~%d 글자여야 해요", minTokenLength, maxTokenLength)
	}
	for i := 0; i < len(p.Token); i++ {
		if p.Token[i] < 0x21 || p.Token[i] > 0x7e {
			return errors.New("증명 값에 출력할 수 없는 글자가 있어요")
		}
	}
	got := sha256.Sum256([]byte(p.Token))
	if subtle.ConstantTimeCompare(got[:], l.digest[:]) != 1 {
		return errors.New("증명 값이 정책의 proofSha256 과 맞지 않아요")
	}
	return nil
}

// Client returns the client every request to the target must be sent with. It never follows redirects.
func (l *Lock) Client() *http.Client { return l.client }

// Context is cancelled when the run's time is up or the lock stops; long work should watch it.
func (l *Lock) Context() context.Context { return l.runCtx }

// Err says why the lock stopped, or is nil.
func (l *Lock) Err() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.stopped
}

// Sent is the number of requests sent through the lock, the proofs not counted.
func (l *Lock) Sent() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.sent
}

// InScope reports whether a URL points into the scope.
func (l *Lock) InScope(u *url.URL) bool {
	e, err := EndpointOf(u)
	if err != nil {
		return false
	}
	for _, s := range l.spec.Scope {
		if s == e {
			return true
		}
	}
	return false
}

// stop ends the lock for good. It is called with mu held.
func (l *Lock) stopLocked(why error) {
	if l.stopped == nil {
		l.stopped = fmt.Errorf("%w: %v", ErrStopped, why)
		l.cancel()
	}
}

// RoundTrip is the lock's transport: every check, then the request.
func (l *Lock) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.URL == nil || !l.InScope(req.URL) {
		return nil, fmt.Errorf("testenv: 대상 %q 의 범위 밖으로는 요청하지 않아요", l.spec.Name)
	}
	if req.URL.User != nil {
		return nil, errors.New("testenv: 주소에 사용자 정보를 넣은 요청은 보내지 않아요")
	}
	var err error
	if b, ok := req.Context().Value(burstKey{}).(*burst); ok && b.lock == l {
		err = b.take(l)
	} else {
		err = l.admit(req.Context())
	}
	if err != nil {
		if req.Body != nil {
			req.Body.Close()
		}
		return nil, err
	}
	// The request also ends when the run does.
	ctx, cancel := context.WithCancel(req.Context())
	stop := context.AfterFunc(l.runCtx, cancel)
	resp, err := l.inner.RoundTrip(req.WithContext(ctx))
	if err != nil {
		stop()
		cancel()
		return nil, err
	}
	resp.Body = &onClose{ReadCloser: resp.Body, done: func() { stop(); cancel() }}
	return resp, nil
}

// admit decides whether one more request may go: the lock is running, the proof is fresh, the count and the pace
// allow it. It waits for the pace.
func (l *Lock) admit(ctx context.Context) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.reserveLocked(ctx, 1)
}

// reserveLocked admits n requests at once: every check of admit, the pace waited for once, and the next request
// held back for as long as n requests would have taken. It is called with mu held.
func (l *Lock) reserveLocked(ctx context.Context, n int) error {
	if l.stopped != nil {
		return l.stopped
	}
	if err := l.runCtx.Err(); err != nil {
		l.stopLocked(errors.New("실행 시간 한도가 지났어요"))
		return l.stopped
	}
	now := l.now()
	if now.Sub(l.proved) >= l.limits.Recheck || now.Before(l.proved) {
		if err := l.proveAll(ctx); err != nil {
			l.stopLocked(err)
			return l.stopped
		}
		l.proved = l.now()
	}
	if l.sent+n > l.limits.MaxRequests {
		return fmt.Errorf("testenv: 요청 수 한도(%d)에 닿았어요", l.limits.MaxRequests)
	}
	if wait := l.next.Sub(l.now()); wait > 0 {
		t := time.NewTimer(wait)
		select {
		case <-t.C:
		case <-ctx.Done():
			t.Stop()
			return ctx.Err()
		case <-l.runCtx.Done():
			t.Stop()
			l.stopLocked(errors.New("실행 시간 한도가 지났어요"))
			return l.stopped
		}
	}
	l.sent += n
	l.next = l.now().Add(time.Duration(float64(n) * float64(time.Second) / l.limits.RPS))
	return nil
}

// MaxBurst is the most requests Burst lets go at the same moment.
const MaxBurst = 10

type burstKey struct{}

// burst is the allowance of one Burst: requests made with its context use it instead of the pace.
type burst struct {
	lock *Lock
	mu   sync.Mutex
	left int
}

func (b *burst) take(l *Lock) error {
	b.mu.Lock()
	ok := b.left > 0
	if ok {
		b.left--
	}
	b.mu.Unlock()
	if !ok {
		return errors.New("testenv: 한꺼번에 보내기로 한 요청을 다 썼어요")
	}
	// The lock may have stopped since the burst was admitted.
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.stopped != nil {
		return l.stopped
	}
	if l.runCtx.Err() != nil {
		l.stopLocked(errors.New("실행 시간 한도가 지났어요"))
		return l.stopped
	}
	return nil
}

// Burst admits n requests (at most MaxBurst) to be sent at the same moment, for tests of what happens when
// requests race. Every check of a single request is made once for all of them; they count n towards
// MaxRequests, and the requests after them wait as long as n paced requests would have. The returned context
// carries the allowance: requests made with it (and only n of them) are not paced.
func (l *Lock) Burst(ctx context.Context, n int) (context.Context, error) {
	if n < 1 || n > MaxBurst {
		return nil, fmt.Errorf("testenv: 한꺼번에 보낼 요청은 1~%d개여야 해요", MaxBurst)
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if err := l.reserveLocked(ctx, n); err != nil {
		return nil, err
	}
	return context.WithValue(ctx, burstKey{}, &burst{lock: l, left: n}), nil
}

// Close proves the target once more and ends the lock. An error means the proof was gone at the end: what the
// run found may have come from something that was no longer the test environment.
func (l *Lock) Close(ctx context.Context) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.stopped != nil {
		return l.stopped
	}
	err := l.proveAll(ctx)
	if err != nil {
		l.stopLocked(err)
		return l.stopped
	}
	l.stopped = errors.New("testenv: 닫힌 잠금이에요")
	l.cancel()
	return nil
}

type onClose struct {
	io.ReadCloser
	once sync.Once
	done func()
}

func (o *onClose) Close() error {
	err := o.ReadCloser.Close()
	o.once.Do(o.done)
	return err
}
