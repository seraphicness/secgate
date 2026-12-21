package config

import (
	"fmt"
	"net/url"
	"reflect"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/seraphicness/secgate/internal/core"
	"github.com/seraphicness/secgate/internal/glob"
)

// Hard ceilings on what the runtime stage may send. secgate is not a load-testing tool: a configuration asking
// for more is refused rather than obeyed.
const (
	MaxRPS         = 50
	MaxConcurrency = 32
	MaxRequests    = 200_000
)

// minReasonLen keeps "reason: x" from passing as a justification.
const minReasonLen = 10

// now is replaced in tests.
var now = time.Now

var (
	idPattern          = regexp.MustCompile(`^[a-z][a-z0-9-]*$`)
	fingerprintPattern = regexp.MustCompile(`^[0-9a-f]{24}$`)
	sha256Pattern      = regexp.MustCompile(`^[0-9a-f]{64}$`)
	routePattern       = regexp.MustCompile(`^(\*|GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS) (/\S*)$`)
	hostPattern        = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?(:\d{1,5})?$`)
)

// ValidationError lists every problem found, so they can all be fixed in one go.
type ValidationError struct{ Problems []string }

func (e *ValidationError) Error() string {
	return fmt.Sprintf("설정에 문제가 %d개 있어요:\n  - %s", len(e.Problems), strings.Join(e.Problems, "\n  - "))
}

type problems struct{ list []string }

func (p *problems) add(path, format string, args ...any) {
	p.list = append(p.list, path+": "+fmt.Sprintf(format, args...))
}

func matchPath(pattern, path string) bool { return glob.Match(pattern, path) }

// Validate checks the whole configuration and reports every problem at once.
func (c *Config) Validate() error {
	p := &problems{}
	c.validatePolicy(p)
	c.validateComponents(p)
	c.validateRuntime(p)
	c.validateAccess(p)
	c.validateMisc(p)
	c.validateSecrets(p)
	if len(p.list) == 0 {
		return nil
	}
	return &ValidationError{Problems: p.list}
}

func (c *Config) validatePolicy(p *problems) {
	pol := &c.Policy
	seen := map[core.Severity]string{}
	known := true
	for name, list := range map[string][]core.Severity{"policy.block": pol.Block, "policy.warn": pol.Warn} {
		for _, s := range list {
			if !s.Valid() {
				p.add(name, "%q 는 심각도가 아니에요 (critical · high · medium · low · info)", s)
				known = false
				continue
			}
			if prev, dup := seen[s]; dup {
				p.add(name, "%q 가 %s 에도 있어요. 한 곳에만 적어 주세요", s, prev)
			}
			seen[s] = name
		}
	}
	// Lists with a word that is no severity are not held against each other: the word is what to repair first.
	if graver, milder, ok := Inversion(pol.Block, pol.Warn); ok && known {
		p.add("policy.block", "%s 를 %s 보다 가볍게 다뤄요. 더 심각한 등급은 덜 심각한 등급만큼은 엄하게 다뤄야 해요 (block 과 warn 을 확인해 주세요)", graver, milder)
	}
	if pol.Unfixed != "warn" && pol.Unfixed != "block" {
		p.add("policy.unfixed", "%q 가 아니라 block 또는 warn 이어야 해요", pol.Unfixed)
	}
	if pol.Suppressions != "deny" && pol.Suppressions != "honor" {
		p.add("policy.suppressions", "%q 가 아니라 deny 또는 honor 여야 해요", pol.Suppressions)
	}
	if pol.MaxIgnoreDays < 1 || pol.MaxIgnoreDays > 730 {
		p.add("policy.maxIgnoreDays", "%d 는 범위 밖이에요 (1–730일)", pol.MaxIgnoreDays)
	}
	both := map[string]bool{}
	for _, id := range pol.Required {
		both[id] = true
	}
	for _, id := range pol.Optional {
		if both[id] {
			p.add("policy.optional", "%q 는 required 에도 있어요. 둘 중 하나만 고르세요", id)
		}
	}
	latest := now().UTC().AddDate(0, 0, pol.MaxIgnoreDays)
	for i, r := range pol.Ignore {
		at := fmt.Sprintf("policy.ignore[%d]", i)
		if r.ID == "" && r.Fingerprint == "" {
			p.add(at, "id 나 fingerprint 중 하나는 있어야 해요 (무엇을 예외로 하는지)")
		}
		if r.ID != "" && onlyWildcards(r.ID) {
			p.add(at, "id %q 는 모든 것을 예외로 해요. 규칙 이름을 적어 주세요", r.ID)
		}
		if r.Fingerprint != "" && !fingerprintPattern.MatchString(r.Fingerprint) {
			p.add(at, "fingerprint 는 보고서에 나온 24자리 값이어야 해요")
		}
		if len([]rune(strings.TrimSpace(r.Reason))) < minReasonLen {
			p.add(at, "reason 이 없거나 너무 짧아요. 왜 예외인지 적어 주세요 (%d자 이상)", minReasonLen)
		}
		switch {
		case r.Expires.IsZero():
			p.add(at, "expires 가 없어요. 예외에는 만료일이 꼭 있어야 해요 (예: 2027-01-31)")
		case r.Expires.After(latest):
			p.add(at, "expires %s 는 너무 멀어요. 지금부터 %d일(%s) 안이어야 해요", r.Expires, pol.MaxIgnoreDays, latest.Format("2006-01-02"))
		}
	}
	for i, r := range pol.Raise {
		at := fmt.Sprintf("policy.raise[%d]", i)
		if r.Provider == "" && r.ID == "" && r.Path == "" {
			p.add(at, "provider · id · path 중 하나는 있어야 해요 (어떤 문제의 등급을 올리는지)")
		}
		switch {
		case !r.Severity.Valid():
			p.add(at, "severity %q 는 심각도가 아니에요 (critical · high · medium · low)", r.Severity)
		case r.Severity == core.SeverityInfo:
			p.add(at, "severity info 로는 올릴 것이 없어요. 이 규칙은 등급을 올리기만 해요. 문제를 판정에서 빼려면 policy.ignore 에 이유와 만료일을 적어 주세요")
		}
		if len([]rune(strings.TrimSpace(r.Reason))) < minReasonLen {
			p.add(at, "reason 이 없거나 너무 짧아요. 왜 등급을 올리는지 적어 주세요 (%d자 이상)", minReasonLen)
		}
	}
}

// Inversion looks for a severity that the lists treat more mildly than a lower one — "high" blocks and
// "critical" only warns — and returns the two. Such a policy does not say what its author meant, and with it
// a finding judged graver could pass where a milder one is stopped.
func Inversion(block, warn []core.Severity) (graver, milder core.Severity, found bool) {
	weight := func(s core.Severity) int {
		switch {
		case slices.Contains(block, s):
			return 2
		case slices.Contains(warn, s):
			return 1
		}
		return 0
	}
	for i, s := range core.Severities[:len(core.Severities)-1] {
		if next := core.Severities[i+1]; weight(s) < weight(next) {
			return s, next, true
		}
	}
	return "", "", false
}

func onlyWildcards(s string) bool {
	return strings.Trim(s, "*?. \t") == ""
}

func (c *Config) validateComponents(p *problems) {
	names := map[string]bool{}
	for i, comp := range c.Components {
		at := fmt.Sprintf("components[%d]", i)
		if comp.Name == "" {
			p.add(at, "name 이 없어요")
		} else if names[comp.Name] {
			p.add(at, "name %q 가 겹쳐요", comp.Name)
		}
		names[comp.Name] = true
		if len(comp.Paths) == 0 {
			p.add(at, "paths 가 비어 있어요")
		}
	}
	for i, r := range c.Policy.Ignore {
		if r.Component != "" && !names[r.Component] {
			p.add(fmt.Sprintf("policy.ignore[%d]", i), "component %q 는 components 에 없어요", r.Component)
		}
	}
}

func (c *Config) validateRuntime(p *problems) {
	if c.Authorization.Confirmed && strings.TrimSpace(c.Authorization.By) == "" {
		p.add("authorization", "confirmed: true 이면 by 에 누가 허락했는지 적어야 해요")
	}
	for _, name := range sortedKeys(c.Targets) {
		t := c.Targets[name]
		at := "targets." + name
		if !idPattern.MatchString(name) {
			p.add(at, "이름은 영어 소문자·숫자·- 만 쓸 수 있어요")
		}
		if strings.TrimSpace(t.Environment) == "" {
			p.add(at, "environment 가 없어요 (예: staging, production)")
		}
		if !t.BaseURL.IsSet() && !t.APIURL.IsSet() {
			p.add(at, "baseUrl 이나 apiUrl 중 하나는 있어야 해요")
		}
		for field, v := range map[string]Text{"baseUrl": t.BaseURL, "apiUrl": t.APIURL} {
			checkLiteralURL(p, at+"."+field, v, "http", "https")
		}
		checkLiteralURL(p, at+".wsUrl", t.WSURL, "ws", "wss")
		for i, s := range t.Scope {
			if !refersToEnv(string(s)) && !hostPattern.MatchString(string(s)) {
				p.add(fmt.Sprintf("%s.scope[%d]", at, i), "%q 는 호스트가 아니에요 (예: staging.example.com 또는 host:8443)", s)
			}
		}
		l := t.Limits
		if l.RPS < 0 || l.RPS > MaxRPS {
			p.add(at+".limits.rps", "%v 는 범위 밖이에요 (0–%d). secgate 는 부하 테스트 도구가 아니에요", l.RPS, MaxRPS)
		}
		if l.Concurrency < 0 || l.Concurrency > MaxConcurrency {
			p.add(at+".limits.concurrency", "%d 는 범위 밖이에요 (0–%d)", l.Concurrency, MaxConcurrency)
		}
		if l.MaxRequests < 0 || l.MaxRequests > MaxRequests {
			p.add(at+".limits.maxRequests", "%d 는 범위 밖이에요 (0–%d)", l.MaxRequests, MaxRequests)
		}
	}
	for _, name := range sortedKeys(c.Identities) {
		id := c.Identities[name]
		at := "identities." + name
		if name == "anonymous" {
			p.add(at, "anonymous 는 \"인증 없음\"을 뜻하는 예약된 이름이에요. 다른 이름을 쓰세요")
		}
		ways := 0
		for _, set := range []bool{id.Token.IsSet(), id.Cookie.IsSet(), id.Login != nil} {
			if set {
				ways++
			}
		}
		if ways != 1 {
			p.add(at, "token · cookie · login 중 정확히 하나를 적어야 해요 (지금 %d개)", ways)
		}
		switch id.Attach.Type {
		case "", "bearer", "cookie":
		case "header":
			if id.Attach.Name == "" {
				p.add(at+".attach", "type: header 이면 name 에 헤더 이름을 적어야 해요")
			}
		default:
			p.add(at+".attach.type", "%q 가 아니라 bearer · cookie · header 중 하나여야 해요", id.Attach.Type)
		}
		if id.Login != nil {
			validateRequest(p, at+".login.request", id.Login.Request)
			kind, key, ok := strings.Cut(id.Login.Token, ":")
			if !ok || key == "" || (kind != "json" && kind != "header" && kind != "cookie") {
				p.add(at+".login.token", "%q 가 아니라 json:<경로> · header:<이름> · cookie:<이름> 형태여야 해요", id.Login.Token)
			}
		}
	}
}

func validateRequest(p *problems, at string, r Request) {
	switch strings.ToUpper(r.Method) {
	case "GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS":
	default:
		p.add(at+".method", "%q 는 HTTP 메서드가 아니에요", r.Method)
	}
	if r.Path.IsSet() == r.URL.IsSet() {
		p.add(at, "path 와 url 중 정확히 하나를 적어야 해요")
	}
	if r.Path.IsSet() && !refersToEnv(string(r.Path)) && !strings.HasPrefix(string(r.Path), "/") {
		p.add(at+".path", "%q 는 / 로 시작해야 해요", r.Path)
	}
	checkLiteralURL(p, at+".url", r.URL, "http", "https")
	if r.JSON.Kind != 0 && len(r.Form) > 0 {
		p.add(at, "json 과 form 은 함께 쓸 수 없어요")
	}
}

// checkLiteralURL validates a URL that is written out in the file. One that comes from the environment is
// validated when it is resolved.
func checkLiteralURL(p *problems, at string, v Text, schemes ...string) {
	if !v.IsSet() || refersToEnv(string(v)) {
		return
	}
	u, err := url.Parse(string(v))
	if err != nil || u.Host == "" {
		p.add(at, "%q 는 올바른 주소가 아니에요", v)
		return
	}
	for _, s := range schemes {
		if u.Scheme == s {
			return
		}
	}
	p.add(at, "%q 는 %s 로 시작해야 해요", v, strings.Join(schemes, ":// 또는 ")+"://")
}

func (c *Config) validateAccess(p *problems) {
	roles := map[string]bool{"anonymous": true}
	for i, r := range c.Access.Roles {
		if strings.TrimSpace(r) == "" {
			p.add(fmt.Sprintf("access.roles[%d]", i), "빈 이름이에요")
		}
		if roles[r] && r != "anonymous" {
			p.add(fmt.Sprintf("access.roles[%d]", i), "%q 가 겹쳐요", r)
		}
		roles[r] = true
	}
	for i, rule := range c.Access.Rules {
		at := fmt.Sprintf("access.rules[%d]", i)
		if !routePattern.MatchString(rule.Route) {
			p.add(at+".route", "%q 가 아니라 \"GET /v1/me\" · \"* /v1/admin/**\" 형태여야 해요", rule.Route)
		}
		for _, role := range rule.Allow {
			if !roles[role] {
				p.add(at+".allow", "%q 는 access.roles 에 없어요", role)
			}
		}
	}
	for _, name := range sortedKeys(c.Identities) {
		if role := c.Identities[name].Role; role != "" && len(c.Access.Roles) > 0 && !roles[role] {
			p.add("identities."+name+".role", "%q 는 access.roles 에 없어요", role)
		}
	}
}

func (c *Config) validateMisc(p *problems) {
	for _, id := range sortedKeys(c.Providers) {
		if !idPattern.MatchString(id) {
			p.add("providers."+id, "제공자 이름은 영어 소문자·숫자·- 만 쓸 수 있어요")
		}
	}
	names := map[string]bool{}
	for i, img := range c.Images {
		at := fmt.Sprintf("images[%d]", i)
		if img.Name == "" || names[img.Name] {
			p.add(at, "name 이 없거나 겹쳐요")
		}
		names[img.Name] = true
		if !img.Ref.IsSet() {
			p.add(at, "ref 가 없어요")
		}
	}
	ids := map[string]bool{}
	for i, pl := range c.Plugins {
		at := fmt.Sprintf("plugins[%d]", i)
		if !idPattern.MatchString(pl.ID) || ids[pl.ID] {
			p.add(at+".id", "%q 가 올바르지 않거나 겹쳐요 (영어 소문자·숫자·-)", pl.ID)
		}
		ids[pl.ID] = true
		if len(pl.Command) == 0 || strings.TrimSpace(pl.Command[0]) == "" {
			p.add(at+".command", "실행할 프로그램이 없어요")
		}
		if !sha256Pattern.MatchString(pl.SHA256) {
			p.add(at+".sha256", "플러그인 실행 파일의 SHA-256(64자리)이 꼭 있어야 해요. 고정되지 않은 프로그램은 실행하지 않아요")
		}
		if !pl.Stage.Valid() {
			p.add(at+".stage", "%q 는 단계가 아니에요 (source · artifact · runtime · cloud · meta)", pl.Stage)
		}
	}
	for i, s := range c.Coverage.Standards {
		if strings.TrimSpace(s) == "" {
			p.add(fmt.Sprintf("coverage.standards[%d]", i), "빈 이름이에요")
		}
	}
	if c.Coverage.Enforce && len(c.Coverage.Standards) == 0 {
		p.add("coverage", "enforce: true 이면 standards 에 기준을 하나 이상 적어야 해요")
	}
}

// validateSecrets refuses credentials written into the file. A secret must come from the environment
// ("${NAME}"): the configuration is committed, a literal credential in it would be a leak by itself.
func (c *Config) validateSecrets(p *problems) {
	walkSecrets(reflect.ValueOf(c).Elem(), "", func(path string, s Secret) {
		if s.IsSet() && !refersToEnv(string(s)) {
			p.add(path, "비밀 값은 파일에 직접 쓸 수 없어요. 환경 변수로 넣고 ${이름} 으로 가리켜 주세요")
		}
	})
}

var (
	secretType = reflect.TypeOf(Secret(""))
	nodeType   = reflect.TypeOf(yaml.Node{})
)

func walkSecrets(v reflect.Value, path string, visit func(string, Secret)) {
	switch v.Kind() {
	case reflect.Pointer, reflect.Interface:
		if !v.IsNil() {
			walkSecrets(v.Elem(), path, visit)
		}
	case reflect.String:
		if v.Type() == secretType {
			visit(path, Secret(v.String()))
		}
	case reflect.Struct:
		if v.Type() == nodeType {
			return
		}
		for i := 0; i < v.NumField(); i++ {
			f := v.Type().Field(i)
			if !f.IsExported() {
				continue
			}
			name := strings.Split(f.Tag.Get("yaml"), ",")[0]
			if name == "-" {
				continue
			}
			if name == "" {
				name = f.Name
			}
			walkSecrets(v.Field(i), join(path, name), visit)
		}
	case reflect.Slice, reflect.Array:
		for i := 0; i < v.Len(); i++ {
			walkSecrets(v.Index(i), fmt.Sprintf("%s[%d]", path, i), visit)
		}
	case reflect.Map:
		keys := v.MapKeys()
		sort.Slice(keys, func(i, j int) bool { return fmt.Sprint(keys[i]) < fmt.Sprint(keys[j]) })
		for _, k := range keys {
			walkSecrets(v.MapIndex(k), join(path, fmt.Sprint(k)), visit)
		}
	}
}

func join(path, name string) string {
	if path == "" {
		return name
	}
	return path + "." + name
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
