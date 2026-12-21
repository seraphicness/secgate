package zap

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"path"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/seraphicness/secgate/internal/config"
)

// settings are the keys under providers.zap besides the common ones. Anything else written there is an error.
type settings struct {
	// Targets names the configured targets (keys of targets:) to scan. Empty: every configured target.
	Targets []string `yaml:"targets"`
	// Active names the targets to scan actively. Each must be scanned at all, have environment "staging", and
	// the configuration must carry authorization.confirmed. Anything else is an error, not a quiet downgrade.
	Active []string `yaml:"active"`
	// ProofSHA256 gives, for every active target, the hex SHA-256 of the token the target serves at
	// testenv.ProofPath. An active scan starts only once the target has proved with it that it is a security
	// test environment, and stops when the proof goes (internal/testenv). Required for each active target, and
	// only for them.
	ProofSHA256 map[string]config.Text `yaml:"proofSha256"`
	// Paths gives, per target, the path prefixes inside the scope. Default: the paths of the target's baseUrl
	// and apiUrl.
	Paths map[string][]string `yaml:"paths"`
	// MaxDuration is the time budget of one target's scan (default 15m, at most 2h).
	MaxDuration config.Duration `yaml:"maxDuration"`
	// ProxyBind is the address secgate's proxy listens on (default 127.0.0.1). It must be an IP address of one
	// interface, never an unspecified address such as 0.0.0.0.
	ProxyBind string `yaml:"proxyBind"`
	// ProxyHost is the name under which the ZAP container reaches that address (default host.docker.internal,
	// mapped to the Docker host's gateway).
	ProxyHost string `yaml:"proxyHost"`
}

// Defaults and bounds of the settings and of the target limits.
const (
	defaultMaxDuration = 15 * time.Minute
	maxMaxDuration     = 2 * time.Hour
	minMaxDuration     = 2 * time.Minute
	defaultRPS         = 10.0
	defaultConcurrency = 2
	defaultMaxRequests = 10_000
	defaultReqTimeout  = 30 * time.Second
	defaultProxyBind   = "127.0.0.1"
	defaultProxyHost   = "host.docker.internal"
	maxPrefixes        = 32
	maxScopeHosts      = 16
)

// stagingEnvironment is the only environment value that permits active scanning. Every other value — the
// production names and anything unknown — leaves a target passive-only.
const stagingEnvironment = "staging"

// endpoint is one scheme://host:port the scan may reach.
type endpoint struct {
	Scheme string
	Host   string // lower case, without brackets
	Port   int
}

func (e endpoint) authority() string { return net.JoinHostPort(e.Host, strconv.Itoa(e.Port)) }
func (e endpoint) origin() string    { return e.Scheme + "://" + e.authority() }

// target is one configured target, resolved and checked: everything the scan of it may do.
type target struct {
	Name        string
	Environment string
	Active      bool
	StartURLs   []string
	Scope       []endpoint
	Prefixes    []string
	Headers     map[string]string // resolved credentials; never printed
	Proof       string            // hex SHA-256 of the test-environment proof; set for active targets only
	RPS         float64
	Concurrency int
	MaxRequests int
	ReqTimeout  time.Duration
	Budget      time.Duration
}

// plan is the whole of what one run will do.
type plan struct {
	Targets   []target
	ProxyBind netip.Addr
	ProxyHost string
}

// lookups are what planning needs from outside: the configuration and the expansion of its values. Nothing in
// it comes from the examined tree.
type lookups struct {
	cfg      *config.Config
	text     func(config.Text) (string, error)
	secret   func(config.Secret) (string, error)
	settings settings
}

// errNoTargets marks a configuration without anything for this provider to scan.
var errNoTargets = errors.New("검사할 실행 대상(targets)이 설정에 없어요")

// selected lists the target names the run will scan, checking that each is configured.
func (l lookups) selected() ([]string, error) {
	names := l.settings.Targets
	if len(names) == 0 {
		for name := range l.cfg.Targets {
			names = append(names, name)
		}
	}
	if len(names) == 0 {
		return nil, errNoTargets
	}
	seen := map[string]bool{}
	out := make([]string, 0, len(names))
	for _, n := range names {
		if _, ok := l.cfg.Targets[n]; !ok {
			return nil, fmt.Errorf("providers.zap.targets 의 %q 는 설정의 targets 에 없는 대상이라 검사하지 않아요", n)
		}
		if seen[n] {
			return nil, fmt.Errorf("providers.zap.targets 에 %q 가 두 번 있어요", n)
		}
		seen[n] = true
		out = append(out, n)
	}
	sort.Strings(out)
	return out, nil
}

// makePlan resolves and checks the targets. Every rule about who may be scanned how is decided here, and every
// doubt is an error: the scan does not start with a target it cannot fully account for.
func (l lookups) makePlan() (*plan, error) {
	s := l.settings
	names, err := l.selected()
	if err != nil {
		return nil, err
	}
	scanned := map[string]bool{}
	for _, n := range names {
		scanned[n] = true
	}
	active := map[string]bool{}
	for _, n := range s.Active {
		if active[n] {
			return nil, fmt.Errorf("providers.zap.active 에 %q 가 두 번 있어요", n)
		}
		active[n] = true
		t, ok := l.cfg.Targets[n]
		switch {
		case !ok:
			return nil, fmt.Errorf("providers.zap.active 의 %q 는 설정의 targets 에 없는 대상이에요", n)
		case !scanned[n]:
			return nil, fmt.Errorf("providers.zap.active 의 %q 는 providers.zap.targets 에 없어서 검사하지 않는 대상이에요", n)
		case !l.cfg.Authorization.Confirmed:
			return nil, fmt.Errorf("대상 %q 에 능동 검사를 하려면 authorization.confirmed: true 와 허락한 사람(by)이 설정에 있어야 해요", n)
		case strings.TrimSpace(l.cfg.Authorization.By) == "":
			return nil, fmt.Errorf("대상 %q 에 능동 검사를 하려면 authorization.by 에 허락한 사람이 있어야 해요", n)
		case strings.ToLower(strings.TrimSpace(t.Environment)) != stagingEnvironment:
			return nil, fmt.Errorf("대상 %q 의 environment 가 %q 라서 능동 검사를 할 수 없어요. 능동 검사는 environment: staging 인 대상에만 해요", n, t.Environment)
		case !s.ProofSHA256[n].IsSet():
			return nil, fmt.Errorf("대상 %q 에 능동 검사를 하려면 providers.zap.proofSha256.%s 가 있어야 해요. 대상이 보안 테스트 환경임을 증명해야 공격 모양의 요청을 보내요", n, n)
		}
	}
	for n := range s.ProofSHA256 {
		if !active[n] {
			return nil, fmt.Errorf("providers.zap.proofSha256 의 %q 는 능동 검사 대상(providers.zap.active)이 아니에요", n)
		}
	}
	for n := range s.Paths {
		if !scanned[n] {
			return nil, fmt.Errorf("providers.zap.paths 의 %q 는 검사하는 대상이 아니에요", n)
		}
	}

	budget := s.MaxDuration.Std()
	if budget == 0 {
		budget = defaultMaxDuration
	}
	if budget < minMaxDuration || budget > maxMaxDuration {
		return nil, fmt.Errorf("providers.zap.maxDuration %s 는 범위 밖이에요 (%s–%s)", budget, minMaxDuration, maxMaxDuration)
	}

	p := &plan{ProxyHost: s.ProxyHost}
	bind := s.ProxyBind
	if bind == "" {
		bind = defaultProxyBind
	}
	addr, err := netip.ParseAddr(bind)
	if err != nil || addr.Zone() != "" {
		return nil, fmt.Errorf("providers.zap.proxyBind %q 는 IP 주소가 아니에요", bind)
	}
	if addr.IsUnspecified() || addr.IsMulticast() {
		return nil, fmt.Errorf("providers.zap.proxyBind %q 는 모든 네트워크에 프록시를 여는 주소라 쓸 수 없어요", bind)
	}
	p.ProxyBind = addr
	if p.ProxyHost == "" {
		p.ProxyHost = defaultProxyHost
	}
	if !hostName.MatchString(p.ProxyHost) {
		return nil, fmt.Errorf("providers.zap.proxyHost %q 는 호스트 이름이 아니에요", p.ProxyHost)
	}

	for _, n := range names {
		t, err := l.resolve(n, l.cfg.Targets[n], active[n], budget)
		if err != nil {
			return nil, fmt.Errorf("대상 %s: %w", n, err)
		}
		p.Targets = append(p.Targets, t)
	}
	return p, nil
}

// resolve turns one configured target into what the scan may do with it.
func (l lookups) resolve(name string, ct config.Target, active bool, budget time.Duration) (target, error) {
	t := target{Name: name, Environment: strings.TrimSpace(ct.Environment), Active: active, Budget: budget}
	if active {
		proof, err := l.text(l.settings.ProofSHA256[name])
		if err != nil {
			return t, fmt.Errorf("providers.zap.proofSha256: %w", err)
		}
		t.Proof = proof
	}
	var starts []*url.URL
	for _, field := range []struct {
		key string
		v   config.Text
	}{{"baseUrl", ct.BaseURL}, {"apiUrl", ct.APIURL}} {
		if !field.v.IsSet() {
			continue
		}
		raw, err := l.text(field.v)
		if err != nil {
			return t, fmt.Errorf("%s: %w", field.key, err)
		}
		u, err := parseStartURL(raw)
		if err != nil {
			return t, fmt.Errorf("%s: %w", field.key, err)
		}
		starts = append(starts, u)
	}
	if len(starts) == 0 {
		return t, errors.New("baseUrl 이나 apiUrl 이 없어요")
	}
	scheme := starts[0].Scheme
	for _, u := range starts[1:] {
		if u.Scheme != scheme {
			return t, errors.New("baseUrl 과 apiUrl 의 scheme 이 달라요. 한 대상은 http 나 https 중 하나로만 검사해요")
		}
	}

	// Scope: the configured hosts, or the hosts of the start URLs.
	if len(ct.Scope) > 0 {
		if len(ct.Scope) > maxScopeHosts {
			return t, fmt.Errorf("scope 에 호스트가 %d개보다 많아요", maxScopeHosts)
		}
		for i, s := range ct.Scope {
			raw, err := l.text(s)
			if err != nil {
				return t, fmt.Errorf("scope[%d]: %w", i, err)
			}
			e, err := parseScopeHost(raw, scheme)
			if err != nil {
				return t, fmt.Errorf("scope[%d]: %w", i, err)
			}
			t.Scope = appendEndpoint(t.Scope, e)
		}
	} else {
		for _, u := range starts {
			t.Scope = appendEndpoint(t.Scope, endpointOf(u))
		}
	}
	for _, u := range starts {
		if !inScope(t.Scope, endpointOf(u)) {
			return t, fmt.Errorf("시작 주소 %s 의 호스트가 scope 에 없어요", endpointOf(u).origin())
		}
	}

	// Path prefixes: configured, or the paths of the start URLs.
	if ps, ok := l.settings.Paths[name]; ok {
		if len(ps) == 0 {
			return t, errors.New("providers.zap.paths 가 비어 있어요")
		}
		for _, p := range ps {
			clean, err := cleanPrefix(p)
			if err != nil {
				return t, err
			}
			t.Prefixes = appendString(t.Prefixes, clean)
		}
	} else {
		for _, u := range starts {
			clean, err := cleanPrefix(dirOf(u.Path))
			if err != nil {
				return t, err
			}
			t.Prefixes = appendString(t.Prefixes, clean)
		}
	}
	if len(t.Prefixes) > maxPrefixes {
		return t, fmt.Errorf("경로 접두어가 %d개보다 많아요", maxPrefixes)
	}
	for _, u := range starts {
		if !underPrefix(t.Prefixes, u.Path) {
			return t, fmt.Errorf("시작 주소의 경로 %q 가 검사 범위의 경로 접두어 밖이에요", u.Path)
		}
		t.StartURLs = append(t.StartURLs, u.String())
	}

	// Credentials: from the environment through the configuration, registered for masking when resolved.
	if len(ct.Headers) > 0 {
		t.Headers = make(map[string]string, len(ct.Headers))
		for _, k := range sortedKeys(ct.Headers) {
			if !headerName.MatchString(k) || forbiddenHeader(k) {
				return t, fmt.Errorf("headers 의 %q 는 보낼 수 있는 헤더 이름이 아니에요", k)
			}
			v, err := l.secret(ct.Headers[k])
			if err != nil {
				return t, fmt.Errorf("headers.%s: %w", k, err)
			}
			if strings.ContainsAny(v, "\r\n\x00") {
				return t, fmt.Errorf("headers.%s 의 값에 줄바꿈이 있어요", k)
			}
			t.Headers[k] = v
		}
	}

	lim := ct.Limits
	t.RPS = lim.RPS
	if t.RPS <= 0 {
		t.RPS = defaultRPS
	}
	t.Concurrency = lim.Concurrency
	if t.Concurrency <= 0 {
		t.Concurrency = defaultConcurrency
	}
	t.MaxRequests = lim.MaxRequests
	if t.MaxRequests <= 0 {
		t.MaxRequests = defaultMaxRequests
	}
	t.ReqTimeout = lim.Timeout.Std()
	if t.ReqTimeout <= 0 {
		t.ReqTimeout = defaultReqTimeout
	}
	if t.ReqTimeout > 5*time.Minute {
		return t, errors.New("limits.timeout 은 5분을 넘을 수 없어요")
	}
	return t, nil
}

// parseStartURL accepts an absolute http or https URL without credentials, query or fragment.
func parseStartURL(raw string) (*url.URL, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return nil, errors.New("올바른 주소가 아니에요")
	}
	switch {
	case u.Scheme != "http" && u.Scheme != "https":
		return nil, errors.New("http:// 나 https:// 주소여야 해요")
	case u.Host == "" || u.Hostname() == "":
		return nil, errors.New("호스트가 없어요")
	case u.User != nil:
		return nil, errors.New("주소에 사용자 정보(user:password@)를 넣지 마세요. 인증은 headers 로 주세요")
	case u.RawQuery != "" || u.Fragment != "" || u.ForceQuery:
		return nil, errors.New("시작 주소에는 ? 이나 # 을 쓸 수 없어요")
	}
	if _, err := portOf(u); err != nil {
		return nil, err
	}
	if u.Path == "" {
		u.Path = "/"
	}
	if hasDotSegment(u.Path) {
		return nil, errors.New("주소의 경로에 . 이나 .. 이 있어요")
	}
	u.RawPath = ""
	u.Host = strings.ToLower(u.Host)
	return u, nil
}

func portOf(u *url.URL) (int, error) {
	p := u.Port()
	if p == "" {
		if u.Scheme == "https" {
			return 443, nil
		}
		return 80, nil
	}
	n, err := strconv.Atoi(p)
	if err != nil || n < 1 || n > 65535 {
		return 0, fmt.Errorf("포트 %q 가 올바르지 않아요", p)
	}
	return n, nil
}

func endpointOf(u *url.URL) endpoint {
	port, _ := portOf(u)
	return endpoint{Scheme: u.Scheme, Host: strings.ToLower(u.Hostname()), Port: port}
}

// parseScopeHost reads "host" or "host:port"; the scheme is the target's.
func parseScopeHost(raw, scheme string) (endpoint, error) {
	u, err := url.Parse(scheme + "://" + strings.TrimSpace(raw))
	if err != nil || u.Hostname() == "" || u.User != nil || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" {
		return endpoint{}, fmt.Errorf("%q 는 호스트가 아니에요", raw)
	}
	if strings.ContainsAny(u.Hostname(), "*?") {
		return endpoint{}, fmt.Errorf("%q: 와일드카드 호스트는 쓸 수 없어요", raw)
	}
	port, err := portOf(u)
	if err != nil {
		return endpoint{}, err
	}
	return endpoint{Scheme: scheme, Host: strings.ToLower(u.Hostname()), Port: port}, nil
}

func appendEndpoint(list []endpoint, e endpoint) []endpoint {
	if inScope(list, e) {
		return list
	}
	return append(list, e)
}

func inScope(list []endpoint, e endpoint) bool {
	for _, s := range list {
		if s == e {
			return true
		}
	}
	return false
}

// cleanPrefix normalises a path prefix: absolute, without dot segments, ending in "/" unless it names a file.
func cleanPrefix(p string) (string, error) {
	if !strings.HasPrefix(p, "/") || strings.ContainsAny(p, "?#*\\\x00") {
		return "", fmt.Errorf("경로 접두어 %q 는 / 로 시작하는 경로여야 해요 (?, #, *, \\ 없이)", p)
	}
	if hasDotSegment(p) || strings.Contains(p, "//") {
		return "", fmt.Errorf("경로 접두어 %q 에 . 이나 .. 이나 빈 구간이 있어요", p)
	}
	clean := path.Clean(p)
	if clean != "/" && strings.HasSuffix(p, "/") {
		clean += "/"
	}
	return clean, nil
}

// dirOf is the folder part of a URL path: "/app/index.html" → "/app/", "/app/" → "/app/".
func dirOf(p string) string {
	if strings.HasSuffix(p, "/") {
		return p
	}
	return path.Dir(p) + "/"
}

// underPrefix reports whether a URL path (already decoded) lies under one of the prefixes. Dot segments are
// resolved first, so "/app/../admin" is not under "/app/". A prefix without a trailing slash matches itself and
// what lies below it as a folder, never a longer name ("/app" does not cover "/application").
func underPrefix(prefixes []string, p string) bool {
	if p == "" {
		p = "/"
	}
	if strings.ContainsRune(p, 0) || strings.ContainsRune(p, '\\') {
		return false
	}
	clean := path.Clean(p)
	if strings.HasSuffix(p, "/") && clean != "/" {
		clean += "/"
	}
	for _, pre := range prefixes {
		switch {
		case pre == "/":
			return true
		case strings.HasSuffix(pre, "/"):
			if strings.HasPrefix(clean, pre) || clean == strings.TrimSuffix(pre, "/") {
				return true
			}
		default:
			if clean == pre || strings.HasPrefix(clean, pre+"/") {
				return true
			}
		}
	}
	return false
}

func appendString(list []string, s string) []string {
	for _, v := range list {
		if v == s {
			return list
		}
	}
	return append(list, s)
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// forbiddenHeader names headers the proxy owns: configuration cannot set them.
func forbiddenHeader(name string) bool {
	switch strings.ToLower(name) {
	case "host", "content-length", "transfer-encoding", "connection", "proxy-authorization", "proxy-connection",
		"upgrade", "te", "trailer", "keep-alive":
		return true
	}
	return false
}

// hasDotSegment reports whether a path has a "." or ".." segment.
func hasDotSegment(p string) bool {
	for _, seg := range strings.Split(p, "/") {
		if seg == "." || seg == ".." {
			return true
		}
	}
	return false
}
