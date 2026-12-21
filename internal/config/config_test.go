package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/seraphicness/secgate/internal/core"
	"github.com/seraphicness/secgate/internal/redact"
)

func init() {
	now = func() time.Time { return time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC) }
}

func mustParse(t *testing.T, text string) *Config {
	t.Helper()
	c, err := Parse([]byte(text))
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}
	return c
}

// wantProblem asserts that parsing fails and the message mentions every fragment.
func wantProblem(t *testing.T, name, text string, fragments ...string) {
	t.Helper()
	_, err := Parse([]byte(text))
	if err == nil {
		t.Errorf("%s: accepted, want an error mentioning %q", name, fragments)
		return
	}
	for _, f := range fragments {
		if !strings.Contains(err.Error(), f) {
			t.Errorf("%s: error does not mention %q:\n%v", name, f, err)
		}
	}
}

func TestDefaults(t *testing.T) {
	c := mustParse(t, "version: 1\n")
	if len(c.Policy.Block) != 2 || c.Policy.Block[0] != core.SeverityCritical || c.Policy.Block[1] != core.SeverityHigh {
		t.Errorf("default block = %v", c.Policy.Block)
	}
	if len(c.Policy.Warn) != 1 || c.Policy.Warn[0] != core.SeverityMedium {
		t.Errorf("default warn = %v", c.Policy.Warn)
	}
	// The defaults are the strict choices: what has no fix yet blocks like anything else, and nothing in the
	// repository switches a finding off.
	if c.Policy.Unfixed != "block" || c.Policy.Suppressions != "deny" || c.Policy.MaxIgnoreDays != 180 {
		t.Errorf("default policy = %+v", c.Policy)
	}
	if len(c.Policy.Raise) != 0 || len(c.Policy.Ignore) != 0 || len(c.Policy.Required) != 0 {
		t.Errorf("default policy has rules of its own: %+v", c.Policy)
	}
	d := Default()
	if d.Version != Version || d.Policy.Suppressions != "deny" {
		t.Errorf("Default() = %+v", d)
	}
}

func TestStrictness(t *testing.T) {
	wantProblem(t, "no version", "project: x\n", "version")
	wantProblem(t, "future version", "version: 2\n", "version 2")
	wantProblem(t, "unknown top-level key", "version: 1\npolicyy: {}\n", "policyy")
	wantProblem(t, "unknown nested key", "version: 1\npolicy:\n  blok: [high]\n", "blok")
	wantProblem(t, "two documents", "version: 1\n---\nversion: 1\n", "문서가 둘")
	// A type error names the line: enough to find it in the file.
	wantProblem(t, "wrong type", "version: 1\npolicy:\n  maxIgnoreDays: soon\n", "line 3")
}

func TestPolicyValidation(t *testing.T) {
	wantProblem(t, "bad severity", "version: 1\npolicy:\n  block: [urgent]\n", "policy.block", "urgent")
	wantProblem(t, "severity in both", "version: 1\npolicy:\n  block: [high]\n  warn: [high]\n", "한 곳에만")
	wantProblem(t, "bad unfixed", "version: 1\npolicy:\n  unfixed: ignore\n", "policy.unfixed")
	wantProblem(t, "bad suppressions", "version: 1\npolicy:\n  suppressions: allow\n", "policy.suppressions")
	wantProblem(t, "required and optional", "version: 1\npolicy:\n  required: [trivy]\n  optional: [trivy]\n", "required 에도")
	wantProblem(t, "ignore days", "version: 1\npolicy:\n  maxIgnoreDays: 5000\n", "maxIgnoreDays")

	// An empty block list is allowed (audit-only adoption); secrets still block, that is not configurable.
	c := mustParse(t, "version: 1\npolicy:\n  block: []\n  warn: [critical, high, medium]\n")
	if len(c.Policy.Block) != 0 {
		t.Errorf("explicit empty block list was replaced by the default: %v", c.Policy.Block)
	}
	if c := mustParse(t, "version: 1\npolicy:\n  unfixed: warn\n"); c.Policy.Unfixed != "warn" {
		t.Errorf("unfixed: warn was read as %q", c.Policy.Unfixed)
	}
}

// A severity is never treated more mildly than a lower one.
func TestSeveritiesAreTreatedInOrder(t *testing.T) {
	policy := func(block, warn string) string {
		return "version: 1\npolicy:\n  block: [" + block + "]\n  warn: [" + warn + "]\n"
	}
	for _, c := range []struct{ name, block, warn, graver, milder string }{
		{"high blocks, critical does nothing", "high", "", "critical", "high"},
		{"high blocks, critical only warns", "high", "critical", "critical", "high"},
		{"medium warns, high does nothing", "critical", "medium", "high", "medium"},
		{"low warns, medium does nothing", "critical, high", "low", "medium", "low"},
		{"info blocks, low does nothing", "critical, high, medium, info", "", "low", "info"},
		{"info warns, nothing else", "", "info", "low", "info"},
		{"the order they are written in does not matter", "medium, critical", "", "high", "medium"},
	} {
		wantProblem(t, c.name, policy(c.block, c.warn), "policy.block", c.graver+" 를 "+c.milder+" 보다 가볍게")
	}
	for _, c := range []struct{ name, block, warn string }{
		{"the default", "critical, high", "medium"},
		{"nothing at all", "", ""},
		{"everything blocks", "critical, high, medium, low, info", ""},
		{"everything warns", "", "critical, high, medium, low, info"},
		{"written in another order", "high, critical", "low, medium"},
		{"only the top blocks", "critical", "high, medium, low, info"},
		{"only the top warns", "", "critical"},
	} {
		mustParse(t, policy(c.block, c.warn))
	}
	// A list given alone is held against the default of the other one.
	wantProblem(t, "block alone, above the default warn list", "version: 1\npolicy:\n  block: [critical]\n", "high 를 medium 보다 가볍게")
	mustParse(t, "version: 1\npolicy:\n  warn: [medium, low]\n")

	for _, c := range []struct {
		block, warn    []core.Severity
		graver, milder core.Severity
		found          bool
	}{
		{nil, nil, "", "", false},
		{[]core.Severity{"critical", "high"}, []core.Severity{"medium"}, "", "", false},
		{[]core.Severity{"high"}, nil, "critical", "high", true},
		{nil, []core.Severity{"low"}, "medium", "low", true},
		// The first pair from the top is the one named.
		{[]core.Severity{"medium", "info"}, nil, "high", "medium", true},
		// Words that are no severity weigh nothing: they are reported as what they are, elsewhere.
		{[]core.Severity{"urgent", "critical"}, []core.Severity{"HIGH"}, "", "", false},
	} {
		graver, milder, found := Inversion(c.block, c.warn)
		if graver != c.graver || milder != c.milder || found != c.found {
			t.Errorf("Inversion(%v, %v) = %q, %q, %v; want %q, %q, %v", c.block, c.warn, graver, milder, found, c.graver, c.milder, c.found)
		}
	}
}

func TestIgnoreRulesNeedReasonAndExpiry(t *testing.T) {
	rule := func(body string) string {
		return "version: 1\npolicy:\n  ignore:\n    - " + strings.ReplaceAll(strings.TrimSpace(body), "\n", "\n      ") + "\n"
	}
	ok := rule("id: CVE-2024-1234\nreason: 고친 버전이 아직 없어 다음 릴리스에서 올림\nexpires: 2027-01-31")
	c := mustParse(t, ok)
	if got := c.Policy.Ignore[0].Expires.String(); got != "2027-01-31" {
		t.Errorf("expires = %q", got)
	}

	wantProblem(t, "no selector", rule("provider: trivy\nreason: 고친 버전이 아직 없어서 기다림\nexpires: 2027-01-31"), "id 나 fingerprint")
	wantProblem(t, "wildcard-only id", rule("id: \"*\"\nreason: 고친 버전이 아직 없어서 기다림\nexpires: 2027-01-31"), "모든 것을 예외")
	wantProblem(t, "no reason", rule("id: CVE-2024-1234\nexpires: 2027-01-31"), "reason")
	wantProblem(t, "short reason", rule("id: CVE-2024-1234\nreason: 나중에\nexpires: 2027-01-31"), "reason")
	wantProblem(t, "no expiry", rule("id: CVE-2024-1234\nreason: 고친 버전이 아직 없어서 기다림"), "expires 가 없어요")
	wantProblem(t, "expiry too far", rule("id: CVE-2024-1234\nreason: 고친 버전이 아직 없어서 기다림\nexpires: 2029-01-01"), "너무 멀어요")
	wantProblem(t, "bad date", rule("id: CVE-2024-1234\nreason: 고친 버전이 아직 없어서 기다림\nexpires: next month"), "날짜")
	wantProblem(t, "bad fingerprint", rule("fingerprint: abc\nreason: 고친 버전이 아직 없어서 기다림\nexpires: 2027-01-31"), "fingerprint")
	wantProblem(t, "unknown component", rule("id: CVE-2024-1234\ncomponent: nope\nreason: 고친 버전이 아직 없어서 기다림\nexpires: 2027-01-31"), "components 에 없어요")

	// A rule that has already expired is not a configuration error: it simply no longer applies,
	// and the finding blocks again. Refusing to load would turn an expiry into a broken pipeline.
	expired := mustParse(t, rule("id: CVE-2024-1234\nreason: 고친 버전이 아직 없어서 기다림\nexpires: 2026-01-31"))
	if !expired.Policy.Ignore[0].Expires.ExpiredAt(now()) {
		t.Error("a rule dated in the past must count as expired")
	}
}

func TestDateExpiresAtEndOfDay(t *testing.T) {
	var d Date
	d.Time = time.Date(2027, 1, 31, 0, 0, 0, 0, time.UTC)
	if d.ExpiredAt(time.Date(2027, 1, 31, 23, 59, 59, 0, time.UTC)) {
		t.Error("the rule must still apply during its last day")
	}
	if !d.ExpiredAt(time.Date(2027, 2, 1, 0, 0, 0, 0, time.UTC)) {
		t.Error("the rule must be over the day after")
	}
	if (Date{}).ExpiredAt(time.Now()) {
		t.Error("a zero date never expires (validation rejects it before this matters)")
	}
	if b, _ := json.Marshal(d); string(b) != `"2027-01-31"` {
		t.Errorf("Date JSON = %s", b)
	}
}

func TestRaiseRules(t *testing.T) {
	raise := func(body string) string { return "version: 1\npolicy:\n  raise:\n    - {" + body + "}\n" }
	const why = "reason: 운영 버킷은 공개되면 바로 사고로 이어짐"
	wantProblem(t, "no reason", raise("id: CKV_GCP_62, severity: high"), "policy.raise[0]", "reason")
	wantProblem(t, "short reason", raise("id: CKV_GCP_62, severity: high, reason: 중요"), "policy.raise[0]", "reason")
	wantProblem(t, "bad severity", raise("id: CKV_GCP_62, severity: tiny, "+why), "policy.raise[0]", "severity")
	wantProblem(t, "no severity", raise("id: CKV_GCP_62, "+why), "policy.raise[0]", "severity")
	wantProblem(t, "nothing it is about", raise("severity: high, "+why), "policy.raise[0]", "provider · id · path")
	// The lowest step raises nothing; whoever writes it wants to lower, and is told how that is done.
	wantProblem(t, "to the lowest step", raise("id: CKV_GCP_62, severity: info, "+why), "policy.raise[0]", "올릴 것이 없어요", "policy.ignore")
	// There is no key that lowers a severity.
	wantProblem(t, "the key of a rule that lowers", "version: 1\npolicy:\n  overrides:\n    - {id: CKV_GCP_62, severity: low, "+why+"}\n", "overrides")

	c := mustParse(t, "version: 1\npolicy:\n  raise:\n"+
		"    - {provider: checkov, id: CKV_GCP_62, path: \"infra/prod/**\", severity: critical, "+why+"}\n"+
		"    - {path: \"infra/prod/**\", severity: high, "+why+"}\n"+
		"    - {id: \"*\", severity: low, "+why+"}\n"+
		"    - {provider: zizmor, severity: medium, "+why+"}\n")
	if len(c.Policy.Raise) != 4 {
		t.Fatalf("raise = %+v", c.Policy.Raise)
	}
	want := Raise{Provider: "checkov", ID: "CKV_GCP_62", Path: "infra/prod/**", Severity: core.SeverityCritical, Reason: "운영 버킷은 공개되면 바로 사고로 이어짐"}
	if c.Policy.Raise[0] != want {
		t.Errorf("raise[0] = %+v, want %+v", c.Policy.Raise[0], want)
	}
}

func TestSecretsMustComeFromEnvironment(t *testing.T) {
	wantProblem(t, "literal token",
		"version: 1\nidentities:\n  alice:\n    token: literal-value\n",
		"identities.alice.token", "비밀 값은 파일에 직접")
	wantProblem(t, "literal header",
		"version: 1\ntargets:\n  staging:\n    environment: staging\n    baseUrl: https://s.example.com\n    headers:\n      X-Key: literal-value\n",
		"targets.staging.headers.X-Key")
	wantProblem(t, "literal in login form",
		"version: 1\nidentities:\n  alice:\n    login:\n      request: {method: POST, path: /login, form: {password: hunter2}}\n      token: cookie:sid\n",
		"identities.alice.login.request.form.password")
	c := mustParse(t, "version: 1\nidentities:\n  alice:\n    token: ${ALICE_TOKEN}\n")
	// A secret never prints, whatever formatting verb or encoder is used.
	s := c.Identities["alice"].Token
	for _, shown := range []string{fmt.Sprint(s), fmt.Sprintf("%v %s %#v %+v", s, s, s, s), fmt.Sprintf("%v", c.Identities["alice"])} {
		if strings.Contains(shown, "ALICE_TOKEN") {
			t.Errorf("secret printed: %q", shown)
		}
	}
	if b, _ := json.Marshal(c.Identities["alice"]); strings.Contains(string(b), "ALICE_TOKEN") {
		t.Errorf("secret marshalled: %s", b)
	}
}

func TestResolver(t *testing.T) {
	env := map[string]string{"HOST": "staging.example.com", "TOKEN": "s3cr3t-token-value", "EMPTY": ""}
	red := redact.New()
	r := &Resolver{Lookup: func(k string) (string, bool) { v, ok := env[k]; return v, ok }, Redactor: red}

	cases := []struct {
		in, want string
		missing  string
	}{
		{"plain", "plain", ""},
		{"https://${HOST}/api", "https://staging.example.com/api", ""},
		{"${MISSING:-fallback}", "fallback", ""},
		{"${EMPTY:-fallback}", "fallback", ""},
		{"${HOST:-fallback}", "staging.example.com", ""},
		{"costs $5 and $$10", "costs $5 and $10", ""},
		{"a$", "a$", ""},
		{"${MISSING}", "", "MISSING"},
		{"${EMPTY}", "", "EMPTY"}, // set but empty is as useless as unset
	}
	for _, c := range cases {
		got, err := r.Text(Text(c.in))
		if c.missing != "" {
			var miss *MissingVarError
			if !errors.As(err, &miss) || miss.Name != c.missing {
				t.Errorf("Text(%q): err = %v, want missing %s", c.in, err, c.missing)
			}
			continue
		}
		if err != nil || got != c.want {
			t.Errorf("Text(%q) = %q, %v; want %q", c.in, got, err, c.want)
		}
	}
	for _, bad := range []string{"${UNCLOSED", "${}", "${1BAD}", "${A B}"} {
		if _, err := r.Text(Text(bad)); err == nil {
			t.Errorf("Text(%q) accepted a malformed reference", bad)
		}
	}

	got, err := r.Secret("Bearer-${TOKEN}")
	if err != nil || got != "Bearer-s3cr3t-token-value" {
		t.Fatalf("Secret = %q, %v", got, err)
	}
	if out := red.String("sent Bearer-s3cr3t-token-value to server"); strings.Contains(out, "s3cr3t") {
		t.Errorf("resolved secret was not registered for masking: %q", out)
	}
}

func TestTargetsAndIdentities(t *testing.T) {
	base := "version: 1\ntargets:\n  staging:\n    environment: staging\n    baseUrl: https://s.example.com\n"
	mustParse(t, base+"    apiUrl: ${API_URL}\n    wsUrl: wss://s.example.com/ws\n    scope: [s.example.com, \"api.example.com:8443\", \"${EXTRA_HOST}\"]\n    limits: {rps: 10, maxRequests: 3000, timeout: 10s, concurrency: 8}\n")

	wantProblem(t, "no environment", "version: 1\ntargets:\n  staging:\n    baseUrl: https://s.example.com\n", "environment")
	wantProblem(t, "no url", "version: 1\ntargets:\n  staging:\n    environment: staging\n", "baseUrl 이나 apiUrl")
	wantProblem(t, "bad scheme", "version: 1\ntargets:\n  staging:\n    environment: staging\n    baseUrl: ftp://s.example.com\n", "baseUrl")
	wantProblem(t, "ws scheme", base+"    wsUrl: https://s.example.com/ws\n", "wsUrl")
	wantProblem(t, "bad scope", base+"    scope: [\"https://s.example.com/x\"]\n", "scope[0]")
	wantProblem(t, "bad target name", "version: 1\ntargets:\n  Staging_1:\n    environment: staging\n    baseUrl: https://s.example.com\n", "targets.Staging_1")
	// Load-test sized limits are refused, not obeyed.
	wantProblem(t, "rps too high", base+"    limits: {rps: 5000}\n", "limits.rps", "부하 테스트")
	wantProblem(t, "concurrency too high", base+"    limits: {concurrency: 500}\n", "limits.concurrency")
	wantProblem(t, "budget too high", base+"    limits: {maxRequests: 99999999}\n", "limits.maxRequests")
	wantProblem(t, "bad duration", base+"    limits: {timeout: fast}\n", "시간")

	wantProblem(t, "authorisation without name", "version: 1\nauthorization: {confirmed: true}\n", "authorization", "by")
	mustParse(t, "version: 1\nauthorization: {confirmed: true, by: 보안 담당, note: 스테이징만}\n")

	id := func(body string) string {
		return "version: 1\nidentities:\n  alice:\n    " + strings.ReplaceAll(strings.TrimSpace(body), "\n", "\n    ") + "\n"
	}
	mustParse(t, id("role: user\ntoken: ${ALICE}\nvars: {userId: u-1}"))
	mustParse(t, id("cookie: ${ALICE_COOKIE}\nattach: {type: cookie}"))
	mustParse(t, id("login:\n  request: {method: POST, path: /v1/login, json: {user: alice, password: \"${ALICE_PW}\"}}\n  token: json:data.token\nattach: {type: header, name: X-Session}"))
	wantProblem(t, "no credential", id("role: user"), "정확히 하나")
	wantProblem(t, "two credentials", id("token: ${A}\ncookie: ${B}"), "정확히 하나")
	wantProblem(t, "bad attach", id("token: ${A}\nattach: {type: query}"), "attach.type")
	wantProblem(t, "header without name", id("token: ${A}\nattach: {type: header}"), "name")
	wantProblem(t, "bad extraction", id("login:\n  request: {method: POST, path: /login}\n  token: body"), "login.token")
	wantProblem(t, "bad method", id("login:\n  request: {method: FETCH, path: /login}\n  token: json:t"), "method")
	wantProblem(t, "path and url", id("login:\n  request: {method: POST, path: /login, url: https://x.example.com/l}\n  token: json:t"), "path 와 url")
	wantProblem(t, "relative path", id("login:\n  request: {method: POST, path: login}\n  token: json:t"), "/ 로 시작")
	wantProblem(t, "reserved name", "version: 1\nidentities:\n  anonymous:\n    token: ${A}\n", "예약된 이름")
}

func TestAccessRules(t *testing.T) {
	ok := "version: 1\naccess:\n  roles: [user, admin]\n  rules:\n    - {route: \"GET /v1/me\", allow: [user, admin]}\n    - {route: \"* /v1/admin/**\", allow: [admin]}\n    - {route: \"GET /health\", allow: [anonymous, user, admin]}\n    - {route: \"POST /internal/jobs\", allow: []}\n"
	c := mustParse(t, ok)
	if len(c.Access.Rules) != 4 {
		t.Fatalf("rules = %d", len(c.Access.Rules))
	}
	wantProblem(t, "bad route", "version: 1\naccess:\n  roles: [user]\n  rules:\n    - {route: \"/v1/me\", allow: [user]}\n", "route")
	wantProblem(t, "lowercase method", "version: 1\naccess:\n  roles: [user]\n  rules:\n    - {route: \"get /v1/me\", allow: [user]}\n", "route")
	wantProblem(t, "unknown role", "version: 1\naccess:\n  roles: [user]\n  rules:\n    - {route: \"GET /v1/me\", allow: [owner]}\n", "access.roles 에 없어요")
	wantProblem(t, "duplicate role", "version: 1\naccess:\n  roles: [user, user]\n", "겹쳐요")
	wantProblem(t, "identity role", "version: 1\naccess:\n  roles: [user]\nidentities:\n  alice: {role: superuser, token: \"${A}\"}\n", "identities.alice.role")
}

func TestPluginsMustBePinned(t *testing.T) {
	sum := strings.Repeat("ab", 32)
	mustParse(t, "version: 1\nplugins:\n  - {id: voice, command: [secgate-voice], sha256: "+sum+", stage: runtime, timeout: 10m}\n")
	wantProblem(t, "no checksum", "version: 1\nplugins:\n  - {id: voice, command: [secgate-voice], stage: runtime}\n", "SHA-256")
	wantProblem(t, "no command", "version: 1\nplugins:\n  - {id: voice, sha256: "+sum+", stage: runtime}\n", "command")
	wantProblem(t, "bad stage", "version: 1\nplugins:\n  - {id: voice, command: [x], sha256: "+sum+", stage: later}\n", "stage")
	wantProblem(t, "bad id", "version: 1\nplugins:\n  - {id: Voice Tool, command: [x], sha256: "+sum+", stage: runtime}\n", "plugins[0].id")
	wantProblem(t, "duplicate id", "version: 1\nplugins:\n  - {id: v, command: [x], sha256: "+sum+", stage: runtime}\n  - {id: v, command: [y], sha256: "+sum+", stage: runtime}\n", "plugins[1].id")
}

func TestMiscValidation(t *testing.T) {
	wantProblem(t, "component without paths", "version: 1\ncomponents:\n  - {name: api}\n", "paths")
	wantProblem(t, "duplicate component", "version: 1\ncomponents:\n  - {name: api, paths: [a/**]}\n  - {name: api, paths: [b/**]}\n", "겹쳐요")
	wantProblem(t, "image without ref", "version: 1\nimages:\n  - {name: api}\n", "ref")
	wantProblem(t, "enforce without standards", "version: 1\ncoverage: {enforce: true}\n", "standards")
	wantProblem(t, "bad provider name", "version: 1\nproviders:\n  Semgrep!: {}\n", "providers.Semgrep!")
}

func TestAllProblemsAreReportedTogether(t *testing.T) {
	_, err := Parse([]byte("version: 1\npolicy:\n  block: [urgent]\n  unfixed: maybe\ncomponents:\n  - {name: api}\n"))
	var ve *ValidationError
	if !errors.As(err, &ve) || len(ve.Problems) != 3 {
		t.Fatalf("want 3 problems reported at once, got %v", err)
	}
}

func TestProviderSection(t *testing.T) {
	c := mustParse(t, "version: 1\nproviders:\n  semgrep:\n    enabled: true\n    timeout: 15m\n    configs: [p/default]\n  trivy:\n    enabled: false\n  zizmor: {}\n")
	common, rest, err := c.ProviderSection("semgrep")
	if err != nil || common.Enabled != ToggleOn || common.Timeout.Std() != 15*time.Minute {
		t.Fatalf("semgrep common = %+v, %v", common, err)
	}
	var own struct {
		Configs []string `yaml:"configs"`
	}
	if err := DecodeStrict(rest, &own); err != nil || len(own.Configs) != 1 {
		t.Fatalf("semgrep own settings = %+v, %v", own, err)
	}
	// The provider's strict decoding catches a misspelt key in its own section.
	var other struct {
		Rules []string `yaml:"rules"`
	}
	if err := DecodeStrict(rest, &other); err == nil {
		t.Error("an unknown key in a provider section must be an error")
	}

	if common, rest, _ := c.ProviderSection("trivy"); common.Enabled != ToggleOff || rest != nil {
		t.Errorf("trivy = %+v, rest %v", common, rest)
	}
	for _, id := range []string{"zizmor", "not-mentioned"} {
		if common, rest, err := c.ProviderSection(id); err != nil || common.Enabled != ToggleAuto || rest != nil {
			t.Errorf("%s = %+v, %v, %v; want the defaults", id, common, rest, err)
		}
	}
	if _, err := Parse([]byte("version: 1\nproviders:\n  semgrep:\n    enabled: sometimes\n")); err != nil {
		t.Fatalf("the enabled value is checked when the section is read, not at parse time: %v", err)
	}
	bad := mustParse(t, "version: 1\nproviders:\n  semgrep:\n    enabled: sometimes\n  trivy: [a, b]\n")
	if _, _, err := bad.ProviderSection("semgrep"); err == nil {
		t.Error("enabled: sometimes must be an error")
	}
	if _, _, err := bad.ProviderSection("trivy"); err == nil {
		t.Error("a provider section that is a list must be an error")
	}
}

func TestComponentsAndExcludes(t *testing.T) {
	c := mustParse(t, "version: 1\nexclude: [\"docs/**\"]\ncomponents:\n  - {name: api, paths: [\"backend/services/api/**\", \"backend/crates/**\"], owners: [\"@backend\"]}\n  - {name: web, paths: [\"frontend/**\"]}\n")
	cases := map[string]string{
		"backend/services/api/src/main.rs": "api",
		"backend/crates/core/src/lib.rs":   "api",
		"frontend/app/root.tsx":            "web",
		"infra/terraform/main.tf":          "",
		`frontend\app\root.tsx`:            "web",
	}
	for path, want := range cases {
		if got := c.ComponentOf(path); got != want {
			t.Errorf("ComponentOf(%q) = %q, want %q", path, got, want)
		}
	}
	if len(c.Exclude) != 1 || c.Exclude[0] != "docs/**" {
		t.Errorf("Exclude = %v", c.Exclude)
	}
}

func TestDiscoverAndLoad(t *testing.T) {
	dir := t.TempDir()
	if _, ok := Discover(dir); ok {
		t.Fatal("found a configuration in an empty folder")
	}
	nested := filepath.Join(dir, ".secgate", "config.yml")
	if err := os.MkdirAll(filepath.Dir(nested), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(nested, []byte("version: 1\nproject: demo\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	path, ok := Discover(dir)
	if !ok || path != nested {
		t.Fatalf("Discover = %q, %v", path, ok)
	}
	c, err := Load(path)
	if err != nil || c.Project != "demo" {
		t.Fatalf("Load = %+v, %v", c, err)
	}
	if got := c.Dir(); got != dir {
		t.Errorf("Dir() = %q, want the repository root %q", got, dir)
	}
	// secgate.yml in the root wins over .secgate/config.yml.
	root := filepath.Join(dir, "secgate.yml")
	if err := os.WriteFile(root, []byte("version: 1\nproject: root\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if path, _ := Discover(dir); path != root {
		t.Errorf("Discover = %q, want %q", path, root)
	}
	if _, err := Load(filepath.Join(dir, "missing.yml")); err == nil {
		t.Error("loading a missing file must fail")
	}
	bad := filepath.Join(dir, "bad.yml")
	_ = os.WriteFile(bad, []byte("version: 1\nnope: 1\n"), 0o600)
	if _, err := Load(bad); err == nil || !strings.Contains(err.Error(), "bad.yml") {
		t.Errorf("a load error must name the file: %v", err)
	}
}
