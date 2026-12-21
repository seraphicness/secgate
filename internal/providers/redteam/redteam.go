// Package redteam attacks a running security test environment the way an intruder with a test account would, and
// reports what got through.
//
// Every request goes through internal/testenv: before the first request the target must prove that it is a
// security test environment (the proof document, checked against proofSha256), and it must keep proving it
// during the run. A target that does not, or whose environment is a production name, is not attacked at all.
// The run also needs the owner's statement in authorization (confirmed and by).
//
// # Scenarios
//
//   - rt.authz.role — every access rule (access.rules) is tried by every identity and without credentials. An
//     identity whose role the rule does not allow must be refused (401, 403 or 404). One that gets through is a
//     finding: critical without credentials, high otherwise. The identities the rule allows are tried too; they
//     are the control: when they are refused as well, the rule cannot be judged, and that is a gap.
//
//   - rt.authz.owner — for a rule that names an owner variable, every allowed identity asks for the resource of
//     every other allowed identity (its own variables replaced by the other's). Getting it is a finding (high).
//     The owner asking for its own resource is the control.
//
//   - rt.authn.jwt — for an identity whose credential is a JSON Web Token, tokens derived from it without the key
//     are sent to a route that the identity may call and that refuses requests without credentials: the
//     algorithm "none", the signature removed, the signature changed, claims changed under the old signature,
//     and HS256 signatures with an empty and a trivial key. Each one accepted is a finding (critical).
//
//   - rt.logic — business rules (prices, balances, coupons, single-use tokens, limits) are tested by scenario
//     scripts the owner writes in Starlark (providers.redteam.targets.<name>.scenarios, files of the policy folder). A scenario
//     has the functions of internal/script and these:
//
//     request(method, path, as_=identity, json=, form=, headers=, query=) sends one request through the lock and
//     returns status, ok, text, json, headers and error. race(n, method, path, ...) sends n (2 to
//     testenv.MaxBurst) copies at the same moment, for race conditions. identity(name) gives an identity's
//     name, role and variables, never its credential. finding(id, severity, title, description, evidence=)
//     reports a broken rule as rt.logic.<scenario>.<id>; inconclusive(id, title, description) reports a rule
//     the scenario could not judge (a gap). A scenario that does not finish is a gap too.
//
//     A scenario cannot leave the target: the path is a path of the target (no scheme, host, "..", "//",
//     query or fragment), credentials are attached by the provider (Host, Authorization, Cookie and the other
//     headers that would change where or as whom a request goes are refused), and methods other than GET and
//     HEAD need destructive: true. The policy folder must lie outside the examined tree (treeScenarios: true
//     allows it), since the code under test could otherwise write its own scenarios.
//
// # Safety
//
//   - Only GET is sent by the access scenarios unless the target's settings say destructive: true; rules for
//     other methods are then reported as not exercised (a gap), never silently passed.
//   - Nothing is sent outside the target's scope, redirects are not followed, and the pace, the number of
//     requests and the time are bounded (targets.<name>.limits).
//   - Credentials come from the configuration (identities) and are masked everywhere; evidence holds the
//     method, the path, the identity and the status, never a token.
//
// # What this provider does not examine
//
//   - Routes the access rules do not name. The routes provider reports routes without a rule; a rule whose path
//     has a wildcard (* or **) cannot be turned into a request and is reported as not exercised.
//   - Whether a 2xx answer really contains the resource. An API that answers 200 with an empty body to a refused
//     caller is reported as letting it through; the evidence gives the size of the answer to judge.
//   - Methods other than GET without destructive: true; request bodies (an endpoint that validates its body
//     before it checks access answers 400, which is reported as not judged).
//   - Business rules no scenario describes. secgate cannot know an application's rules; rt.logic checks only
//     what its scenarios check, and passes when they find nothing.
//   - JWT attacks that need the server's key material (key confusion with a public key, weak keys beyond the
//     two tried), and tokens that are not JWTs.
package redteam

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/seraphicness/secgate/internal/config"
	"github.com/seraphicness/secgate/internal/core"
	"github.com/seraphicness/secgate/internal/engine"
	"github.com/seraphicness/secgate/internal/testenv"
)

// ID names the provider.
const ID = "redteam"

var (
	// CheckRole: a caller gets a route its role may not call.
	CheckRole = engine.CheckSpec{ID: "rt.authz.role", Title: "역할에 허락되지 않은 API 를 부를 수 있는지 (권한 상승)", Kind: core.KindRedTeam, Mode: core.ModeActive,
		Controls: []string{"asvs-5.0:8.2.1~", "api-top10-2023:API5:2023~"}}
	// CheckOwner: a caller gets another caller's resource.
	CheckOwner = engine.CheckSpec{ID: "rt.authz.owner", Title: "다른 사람의 자원을 가져올 수 있는지 (IDOR)", Kind: core.KindRedTeam, Mode: core.ModeActive,
		Controls: []string{"asvs-5.0:8.2.2~", "api-top10-2023:API1:2023~"}}
	// CheckJWT: a token changed without the key is accepted.
	CheckJWT = engine.CheckSpec{ID: "rt.authn.jwt", Title: "키 없이 바꾼 JWT 가 통과하는지", Kind: core.KindRedTeam, Mode: core.ModeActive,
		Controls: []string{"asvs-5.0:9.1.1~", "api-top10-2023:API2:2023~"}}
)

// New returns the provider.
func New() engine.Provider { return provider{} }

type provider struct{}

func (provider) Info() engine.ProviderInfo {
	return engine.ProviderInfo{
		ID: ID, Title: "레드팀 — 보안 테스트 환경에 실제 공격 요청 (권한 상승 · IDOR · JWT 변조)",
		Stage: core.StageRuntime, Checks: []engine.CheckSpec{CheckRole, CheckOwner, CheckJWT, CheckLogic}, Timeout: 2 * time.Hour,
	}
}

// settings are providers.redteam.
type settings struct {
	Targets map[string]targetSettings `yaml:"targets"`
}

type targetSettings struct {
	// ProofSHA256 is the hex SHA-256 of the token the target serves at testenv.ProofPath.
	ProofSHA256 config.Text `yaml:"proofSha256"`
	// Identities to use; empty means every configured identity.
	Identities []string `yaml:"identities"`
	// Destructive lets the access scenarios send methods other than GET.
	Destructive bool `yaml:"destructive"`
	// Scenarios are business-logic scripts (Starlark, below the policy folder) run against the target.
	Scenarios []string `yaml:"scenarios"`
	// TreeScenarios allows a policy folder inside the examined tree.
	TreeScenarios bool `yaml:"treeScenarios"`
}

// recheck is how often the lock asks for the proof again; zero is the lock's default. Only tests change it.
var recheck time.Duration

func readSettings(env *engine.Env) (settings, error) {
	var s settings
	if err := env.Decode(&s); err != nil {
		return s, err
	}
	for _, name := range sortedKeys(s.Targets) {
		if _, ok := env.Config.Targets[name]; !ok {
			return s, fmt.Errorf("providers.redteam.targets.%s 는 설정의 targets 에 없는 대상이에요", name)
		}
		ts := s.Targets[name]
		if !ts.ProofSHA256.IsSet() {
			return s, fmt.Errorf("providers.redteam.targets.%s.proofSha256 이 없어요. 대상이 보안 테스트 환경임을 증명할 값의 해시가 있어야 공격해요", name)
		}
		seen := map[string]bool{}
		for _, id := range ts.Identities {
			if _, ok := env.Config.Identities[id]; !ok {
				return s, fmt.Errorf("providers.redteam.targets.%s.identities 의 %q 는 설정의 identities 에 없어요", name, id)
			}
			if seen[id] {
				return s, fmt.Errorf("providers.redteam.targets.%s.identities 에 %q 가 두 번 있어요", name, id)
			}
			seen[id] = true
		}
		files := map[string]bool{}
		for _, f := range ts.Scenarios {
			if !scenarioPath.MatchString(f) {
				return s, fmt.Errorf("providers.redteam.targets.%s.scenarios 의 %q 는 정책 폴더 안의 .star 파일 경로여야 해요", name, f)
			}
			if files[f] {
				return s, fmt.Errorf("providers.redteam.targets.%s.scenarios 에 %q 가 두 번 있어요", name, f)
			}
			files[f] = true
		}
	}
	return s, nil
}

func (provider) Applicable(_ context.Context, env *engine.Env) (bool, string, error) {
	s, err := readSettings(env)
	if err != nil {
		return false, "", err
	}
	if len(s.Targets) == 0 {
		return false, "providers.redteam.targets 에 공격할 대상이 없어요", nil
	}
	return true, "", nil
}

func (p provider) Run(ctx context.Context, env *engine.Env) (*core.Result, error) {
	s, err := readSettings(env)
	if err != nil {
		return nil, err
	}
	auth := env.Config.Authorization
	if !auth.Confirmed || strings.TrimSpace(auth.By) == "" {
		return nil, errors.New("authorization.confirmed 와 authorization.by 가 없어요. 레드팀은 소유자가 공격을 허락했다는 기록이 있어야 실행해요")
	}
	res := core.NewResult(ID, core.StageRuntime)
	res.Stats = map[string]any{}
	sent := 0
	for _, name := range sortedKeys(s.Targets) {
		n, err := p.attack(ctx, env, res, name, s.Targets[name])
		sent += n
		if err != nil {
			return res, fmt.Errorf("대상 %s: %w", name, err)
		}
	}
	res.Stats["requests"] = sent
	res.Note("소유자의 허락: %s", strings.TrimSpace(auth.By))
	return res, nil
}

// attack runs every scenario against one target. It returns the number of requests sent.
func (provider) attack(ctx context.Context, env *engine.Env, res *core.Result, name string, ts targetSettings) (int, error) {
	ct := env.Config.Targets[name]
	base, spec, err := targetSpec(env, name, ct, ts)
	if err != nil {
		return 0, err
	}
	lock, err := testenv.Open(ctx, spec, testenv.Options{})
	if err != nil {
		return 0, err
	}
	a := &attacker{env: env, res: res, target: name, base: base, lock: lock, destructive: ts.Destructive}
	runErr := a.run(ctx, ts.Identities)
	if runErr == nil {
		runErr = a.scenarios(ctx, ts.Scenarios, ts.TreeScenarios)
	}
	closeErr := lock.Close(ctx)
	sent := lock.Sent()
	switch {
	case runErr != nil:
		return sent, runErr
	case closeErr != nil:
		return sent, fmt.Errorf("실행이 끝날 때 대상이 더는 보안 테스트 환경임을 증명하지 못했어요. 결과를 믿을 수 없어요: %w", closeErr)
	}
	return sent, nil
}

// targetSpec turns a configured target into the lock's specification and the URL requests are made against.
func targetSpec(env *engine.Env, name string, ct config.Target, ts targetSettings) (*url.URL, testenv.Spec, error) {
	spec := testenv.Spec{Name: name, Environment: ct.Environment}
	raw := ct.APIURL
	if !raw.IsSet() {
		raw = ct.BaseURL
	}
	if !raw.IsSet() {
		return nil, spec, errors.New("apiUrl 이나 baseUrl 이 없어요")
	}
	text, err := env.Resolver.Text(raw)
	if err != nil {
		return nil, spec, err
	}
	base, err := url.Parse(text)
	if err != nil || base.User != nil || base.RawQuery != "" || base.Fragment != "" {
		return nil, spec, fmt.Errorf("주소 %q 를 쓸 수 없어요", text)
	}
	be, err := testenv.EndpointOf(base)
	if err != nil {
		return nil, spec, err
	}
	if len(ct.Scope) == 0 {
		spec.Scope = []testenv.Endpoint{be}
	}
	for i, h := range ct.Scope {
		hv, err := env.Resolver.Text(h)
		if err != nil {
			return nil, spec, fmt.Errorf("scope[%d]: %w", i, err)
		}
		u, err := url.Parse(be.Scheme + "://" + strings.TrimSpace(hv))
		if err != nil || u.Path != "" || u.User != nil || u.RawQuery != "" {
			return nil, spec, fmt.Errorf("scope[%d]: %q 는 호스트가 아니에요", i, hv)
		}
		e, err := testenv.EndpointOf(u)
		if err != nil {
			return nil, spec, fmt.Errorf("scope[%d]: %w", i, err)
		}
		spec.Scope = append(spec.Scope, e)
	}
	in := false
	for _, e := range spec.Scope {
		in = in || e == be
	}
	if !in {
		return nil, spec, fmt.Errorf("주소 %s 의 호스트가 scope 에 없어요", be.Origin())
	}
	proof, err := env.Resolver.Text(ts.ProofSHA256)
	if err != nil {
		return nil, spec, err
	}
	spec.ProofSHA256 = proof
	// limits.timeout is the time one request may take (as the other runtime providers read it); the run as a
	// whole has the lock's own bound.
	spec.Limits = testenv.Limits{RPS: ct.Limits.RPS, MaxRequests: ct.Limits.MaxRequests, Recheck: recheck}
	base.Path = strings.TrimSuffix(base.Path, "/")
	return base, spec, nil
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
