package zap

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/seraphicness/secgate/internal/config"
)

// planFor parses a configuration and plans the zap run with a fixed environment.
func planFor(t *testing.T, yml string, s settings) (*plan, error) {
	t.Helper()
	cfg, err := config.Parse([]byte(yml))
	if err != nil {
		t.Fatalf("config: %v", err)
	}
	env := map[string]string{"ZAPTEST_TOKEN": fakeToken, "ZAPTEST_URL": "http://env.example.test/app/", "ZAPTEST_WILD": "*.example.test"}
	res := &config.Resolver{Lookup: func(k string) (string, bool) { v, ok := env[k]; return v, ok }}
	l := lookups{cfg: cfg, text: res.Text, secret: res.Secret, settings: withProofs(s)}
	return l.makePlan()
}

const testProof = "0000000000000000000000000000000000000000000000000000000000000000"

// withProofs gives every active target a proof hash when the settings name none (nil map); tests of the
// proof rule itself pass a map of their own.
func withProofs(s settings) settings {
	if s.ProofSHA256 == nil && len(s.Active) > 0 {
		s.ProofSHA256 = map[string]config.Text{}
		for _, n := range s.Active {
			s.ProofSHA256[n] = testProof
		}
	}
	return s
}

const authorised = "authorization:\n  confirmed: true\n  by: test-owner\n"

func targetsYAML(env, base string, extra string) string {
	return "targets:\n  a:\n    environment: " + env + "\n    baseUrl: " + base + "\n" + extra
}

func TestPlanActiveRules(t *testing.T) {
	stagingA := targetsYAML("staging", "http://app.example.test/", "")
	cases := []struct {
		name  string
		yml   string
		s     settings
		want  string // error fragment; "" means accepted
		activ bool
	}{
		{"staging authorised active", "version: 1\n" + authorised + stagingA, settings{Active: []string{"a"}}, "", true},
		{"staging upper case", "version: 1\n" + authorised + targetsYAML("Staging", "http://app.example.test/", ""), settings{Active: []string{"a"}}, "", true},
		{"staging passive by default", "version: 1\n" + authorised + stagingA, settings{}, "", false},
		{"production passive", "version: 1\n" + authorised + targetsYAML("production", "http://app.example.test/", ""), settings{}, "", false},
		{"production active refused", "version: 1\n" + authorised + targetsYAML("production", "http://app.example.test/", ""), settings{Active: []string{"a"}}, "environment", false},
		{"prod active refused", "version: 1\n" + authorised + targetsYAML("prod", "http://app.example.test/", ""), settings{Active: []string{"a"}}, "environment", false},
		{"unknown environment active refused", "version: 1\n" + authorised + targetsYAML("qa", "http://app.example.test/", ""), settings{Active: []string{"a"}}, "environment", false},
		{"active without authorisation", "version: 1\n" + stagingA, settings{Active: []string{"a"}}, "authorization", false},
		{"active with by but not confirmed", "version: 1\nauthorization:\n  by: test-owner\n" + stagingA, settings{Active: []string{"a"}}, "confirmed", false},
		{"active of unknown target", "version: 1\n" + authorised + stagingA, settings{Active: []string{"b"}}, "targets 에 없는", false},
		{"active not scanned", "version: 1\n" + authorised + stagingA + "  b:\n    environment: staging\n    baseUrl: http://b.example.test/\n", settings{Targets: []string{"b"}, Active: []string{"a"}}, "검사하지 않는", false},
		{"active twice", "version: 1\n" + authorised + stagingA, settings{Active: []string{"a", "a"}, ProofSHA256: map[string]config.Text{"a": testProof}}, "두 번", false},
		{"active without a proof", "version: 1\n" + authorised + stagingA, settings{Active: []string{"a"}, ProofSHA256: map[string]config.Text{}}, "proofSha256", false},
		{"proof of a passive target", "version: 1\n" + authorised + stagingA, settings{ProofSHA256: map[string]config.Text{"a": testProof}}, "능동 검사 대상", false},
		{"unlisted target refused", "version: 1\n" + stagingA, settings{Targets: []string{"evil"}}, "없는 대상", false},
		{"no targets", "version: 1\n", settings{}, "targets", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p, err := planFor(t, tc.yml, tc.s)
			if tc.want != "" {
				if err == nil || !strings.Contains(err.Error(), tc.want) {
					t.Fatalf("err %v, want one mentioning %q", err, tc.want)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if p.Targets[0].Active != tc.activ {
				t.Fatalf("active %v, want %v", p.Targets[0].Active, tc.activ)
			}
		})
	}
	if _, err := planFor(t, "version: 1\n", settings{}); !errors.Is(err, errNoTargets) {
		t.Fatalf("no targets: %v", err)
	}
}

func TestPlanTargetChecks(t *testing.T) {
	cases := []struct {
		name, base, extra string
		s                 settings
		want              string
	}{
		{"credentials in url", "http://user:pw@app.example.test/", "", settings{}, "사용자 정보"},
		{"query in url", "http://app.example.test/?a=1", "", settings{}, "?"},
		{"dot segment", "http://app.example.test/app/../x/", "", settings{}, ".."},
		{"wildcard scope", "http://app.example.test/", "    scope: ['${ZAPTEST_WILD}']\n", settings{}, "와일드카드"},
		{"start outside scope", "http://app.example.test/", "    scope: [other.example.test]\n", settings{}, "scope 에 없어요"},
		{"start outside paths", "http://app.example.test/", "", settings{Paths: map[string][]string{"a": {"/api/"}}}, "접두어 밖"},
		{"relative prefix", "http://app.example.test/", "", settings{Paths: map[string][]string{"a": {"api/"}}}, "/ 로 시작"},
		{"dot prefix", "http://app.example.test/", "", settings{Paths: map[string][]string{"a": {"/x/../"}}}, ".."},
		{"paths of unscanned", "http://app.example.test/", "", settings{Paths: map[string][]string{"b": {"/"}}}, "검사하는 대상이 아니에요"},
		{"host header", "http://app.example.test/", "    headers:\n      Host: ${ZAPTEST_TOKEN}\n", settings{}, "헤더 이름"},
		{"proxy auth header", "http://app.example.test/", "    headers:\n      Proxy-Authorization: ${ZAPTEST_TOKEN}\n", settings{}, "헤더 이름"},
		{"missing secret", "http://app.example.test/", "    headers:\n      X-Key: ${ZAPTEST_NOT_SET}\n", settings{}, "ZAPTEST_NOT_SET"},
		{"bind everywhere", "http://app.example.test/", "", settings{ProxyBind: "0.0.0.0"}, "모든 네트워크"},
		{"bind everywhere v6", "http://app.example.test/", "", settings{ProxyBind: "::"}, "모든 네트워크"},
		{"bind name", "http://app.example.test/", "", settings{ProxyBind: "localhost"}, "IP 주소"},
		{"proxy host with port", "http://app.example.test/", "", settings{ProxyHost: "gw:1"}, "호스트 이름"},
		{"budget too short", "http://app.example.test/", "", settings{MaxDuration: config.Duration(time.Minute)}, "범위 밖"},
		{"budget too long", "http://app.example.test/", "", settings{MaxDuration: config.Duration(3 * time.Hour)}, "범위 밖"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := planFor(t, "version: 1\n"+targetsYAML("production", tc.base, tc.extra), tc.s)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err %v, want one mentioning %q", err, tc.want)
			}
		})
	}
}

func TestPlanDefaults(t *testing.T) {
	p, err := planFor(t, "version: 1\n"+targetsYAML("production", "${ZAPTEST_URL}", "    headers:\n      X-Test-Auth: ${ZAPTEST_TOKEN}\n"), settings{})
	if err != nil {
		t.Fatal(err)
	}
	tg := p.Targets[0]
	if tg.Prefixes[0] != "/app/" || len(tg.Scope) != 1 || tg.Scope[0] != (endpoint{"http", "env.example.test", 80}) {
		t.Fatalf("prefixes %v scope %v", tg.Prefixes, tg.Scope)
	}
	if tg.RPS != defaultRPS || tg.Concurrency != defaultConcurrency || tg.MaxRequests != defaultMaxRequests || tg.Budget != defaultMaxDuration {
		t.Fatalf("limits %+v", tg)
	}
	if tg.Headers["X-Test-Auth"] != fakeToken {
		t.Fatal("header not resolved")
	}
	if p.ProxyBind.String() != "127.0.0.1" || p.ProxyHost != defaultProxyHost {
		t.Fatalf("proxy %s %s", p.ProxyBind, p.ProxyHost)
	}
}

func TestUnderPrefix(t *testing.T) {
	cases := []struct {
		prefixes []string
		path     string
		want     bool
	}{
		{[]string{"/"}, "/anything", true},
		{[]string{"/app/"}, "/app/", true},
		{[]string{"/app/"}, "/app", true},
		{[]string{"/app/"}, "/app/x/y", true},
		{[]string{"/app/"}, "/application", false},
		{[]string{"/app/"}, "/app/../admin", false},
		{[]string{"/app/"}, "/app/./../admin/", false},
		{[]string{"/app/"}, "/admin/", false},
		{[]string{"/app/"}, "", false},
		{[]string{"/app/"}, "/app/\\..\\admin", false},
		{[]string{"/app"}, "/app", true},
		{[]string{"/app"}, "/app/x", true},
		{[]string{"/app"}, "/apps", false},
		{[]string{"/a/", "/b/"}, "/b/x", true},
	}
	for _, tc := range cases {
		if got := underPrefix(tc.prefixes, tc.path); got != tc.want {
			t.Errorf("underPrefix(%v, %q) = %v, want %v", tc.prefixes, tc.path, got, tc.want)
		}
	}
}

// confirmed without by cannot come from a configuration file (config refuses it); planning refuses it as well.
func TestPlanAuthorisationNeedsBy(t *testing.T) {
	cfg, err := config.Parse([]byte("version: 1\n" + targetsYAML("staging", "http://app.example.test/", "")))
	if err != nil {
		t.Fatal(err)
	}
	res := &config.Resolver{Lookup: func(string) (string, bool) { return "", false }}
	cfg.Authorization = config.Authorization{Confirmed: true, By: " "}
	l := lookups{cfg: cfg, text: res.Text, secret: res.Secret, settings: withProofs(settings{Active: []string{"a"}})}
	if _, err := l.makePlan(); err == nil || !strings.Contains(err.Error(), "authorization.by") {
		t.Fatalf("err %v", err)
	}
	cfg.Authorization.By = "test-owner" // control
	if _, err := l.makePlan(); err != nil {
		t.Fatalf("control: %v", err)
	}
}
