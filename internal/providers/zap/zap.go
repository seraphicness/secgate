// Package zap examines running web applications with OWASP ZAP (the pinned container image, 2.17.1): a crawl of
// the target with ZAP's passive rules on every response, and — only where the owner has authorised it, against
// a staging environment — ZAP's active rules, which send attack-shaped requests.
//
// Who may be scanned, and how. The targets are those of the configuration (targets:), never anything of the
// examined tree: the provider reads no file of the tree at all, so a tree cannot add, widen or re-aim a target
// (TestTreeCannotSteer). providers.zap.targets may narrow the list; a name there that the configuration does not
// define is an error. A target is scanned actively only when all of these hold, and asking for it otherwise is an
// error, not a quiet downgrade (settings.go, makePlan):
//
//   - it is named in providers.zap.active;
//   - the configuration carries authorization.confirmed: true and authorization.by;
//   - its environment is exactly "staging". Every other value — "production", "prod", anything unknown — leaves
//     the target passive-only;
//   - providers.zap.proofSha256.<target> is set, and the target proves with it that it is a security test
//     environment (internal/testenv): before the scan starts, while it runs (every request of the gate goes
//     through the lock, which asks for the proof again and stops when it is gone), and when it ends. A target
//     that does not prove is not scanned actively at all; one whose proof goes during the scan makes the run an
//     error.
//
// How the rules of a scan are enforced. ZAP runs in a container (toolchain.RunContainer) and is configured to
// send every connection through a proxy inside secgate, the gate (proxy.go), which it reaches under the name
// host.docker.internal (providers.zap.proxyHost) mapped to the Docker host's gateway. The gate, not ZAP's
// settings, decides what reaches the target:
//
//   - scope: only the target's endpoints (scheme, host and port of its URLs or of targets.<name>.scope) and,
//     on them, only paths under the path prefixes (default: the folders of baseUrl and apiUrl;
//     providers.zap.paths). Dot segments are resolved before the comparison. A request elsewhere is refused
//     and counted. ZAP's own context is set to the same scope, so its crawler does not even try;
//   - methods: a passive-only target gets GET and HEAD; an active target also POST and OPTIONS. PUT, PATCH,
//     DELETE, TRACE and protocol upgrades never pass;
//   - rate, concurrency and volume: requests are spaced to targets.<name>.limits.rps (default 10/s), at most
//     limits.concurrency at a time (default 2), at most limits.maxRequests in all (default 10000), each with
//     limits.timeout (default 30s);
//   - time: the scan's jobs share providers.zap.maxDuration (default 15m); a minute after it — counted from
//     ZAP's first request — the gate lets nothing through any more, whatever ZAP still tries;
//   - credentials: targets.<name>.headers (secrets from the environment) are added by the gate to each request
//     it forwards. They never enter the container, ZAP's plan or its report; ZAP's report is read through the
//     masking of known secrets anyway, because a target can echo a header back.
//
// The gate asks ZAP for a password of the run (an option file, not the command line; ZAP 2.17.1 writes the
// value into its own zap.log, which secgate reads only for scan rule names and never repeats; the password is
// also registered for masking and is worthless once the run ends) and listens on
// providers.zap.proxyBind (default 127.0.0.1; an unspecified address such as 0.0.0.0 is refused). HTTPS targets
// are reached through CONNECT: the gate ends the tunnel itself with a certificate of a run-local authority
// (ZAP accepts any server certificate), applies the same rules inside, and connects to the target with the
// system's certificate authorities, checking the target's certificate.
//
// The container needs a network to reach the gate: it runs on Docker's default bridge network, never the host
// network. Docker as secgate drives it offers nothing narrower, so the container itself could open connections
// past the gate; ZAP is started with -silent (no update check, news or telemetry), its proxy is configured
// without exclusions, and the integration tests verify that every request the test targets received came
// through the gate. That ZAP cannot reach elsewhere is not enforced (see the limits below).
//
// Active rules. The scan policy switches every rule off and then switches on an allowlist (rules.go) from the
// catalogue of the pinned image. Left out, with the reason recorded in every active result: rules that store
// payloads in the application (persistent XSS), that make the server sleep (time-based SQL, command and
// template injection, Shell Shock), that try to crash or exhaust it (buffer overflow, format string, Billion
// Laughs, Heartbleed), that make the target contact another host (remote file inclusion, Log4Shell through an
// OAST server), that run scripts, that are not of release quality, whose payload was not verified as harmless
// (React2Shell), and DOM XSS, which needs a browser the locked-down container cannot start. The crawler never
// submits POST forms (postForm: false), in either mode.
//
// Reading ZAP's results. The traditional-json report is read strictly (report.go): an unknown field, a
// duplicated key, a wrong type, trailing data or another ZAP version is an error. Each alert instance becomes
// a finding (at most 20 per alert; the rest are counted in a note). Severity: ZAP's risk High, Medium, Low,
// Informational is high, medium, low, info; a confidence of Low (or "false positive", which only a person sets
// and nobody did here) lowers it one step. The CWE is kept, the WASC id is named in the description. Of an
// instance's address the query values are not repeated (names only); attack, evidence and other information
// are cut to 200 characters each, made one line, stripped of control and bidirectional characters and masked.
// Alerts of active rules are filed under dast.active, all others under dast.passive.
//
// Nothing ZAP could not do passes for clean. Each is a gap finding (high), from the gate's own counts and from
// ZAP's progress output and log:
//
//   - gap.target-unreachable: the target answered not one request;
//   - gap.nothing-crawled: the target answered, but nothing beyond a single page was reached;
//   - gap.time-budget: a job was stopped by its time limit, or the gate refused requests after the budget;
//   - gap.request-budget: the gate refused requests because limits.maxRequests was used up;
//   - gap.rule-error: a scan rule logged that it skipped or failed (for example a rule that needs a browser);
//   - gap.plan-error: ZAP's plan reported a job error;
//   - gap.log-unread: ZAP's log could not be read to the end, so a failed rule could have gone unseen.
//
// A run without a readable report, or in which the container could not be started, is an error of the run.
//
// Settings (providers.zap): targets, active, paths (map of target name to prefixes), maxDuration (2m–2h,
// default 15m), proxyBind (default 127.0.0.1), proxyHost (default host.docker.internal).
//
// What this provider does not examine. Each limit is pinned by TestKnownGaps:
//
//   - forms that are sent with POST: the crawler does not submit them, so what lies behind them, and their
//     parameters, are neither crawled nor attacked;
//   - endpoints that only PUT, PATCH or DELETE reach, and WebSocket traffic (upgrades are refused);
//   - content rendered by JavaScript: the Ajax crawler and DOM XSS need a browser, which is not run;
//   - the attacks left out of the allowlist above (stored XSS, time-based blind injection, denial of service,
//     out-of-band callbacks);
//   - logins: a target is examined as whoever its configured headers make the requests; a login flow or a
//     session that expires during the scan is not handled;
//   - paths below a prefix reached only through double encoding ("%252e%252e/") that the target decodes twice:
//     the gate decodes once;
//   - the container's own network: ZAP is configured to use the gate, and the tests show it does, but nothing
//     below ZAP stops it from opening a connection past the gate on the bridge network;
//   - a target whose certificate the system's authorities do not accept: it is unreachable (a gap), not
//     examined with verification off.
package zap

import (
	"context"
	"crypto/rand"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"time"

	"github.com/seraphicness/secgate/internal/config"
	"github.com/seraphicness/secgate/internal/core"
	"github.com/seraphicness/secgate/internal/engine"
	"github.com/seraphicness/secgate/internal/testenv"
	"github.com/seraphicness/secgate/internal/toolchain"
)

// ID is the provider's name in configuration and results.
const ID = "zap"

// imageName is ZAP's name in the pin list.
const imageName = "zap"

// The checks this provider implements.
var (
	// DASTPassive: weaknesses visible in what a running web application answers to ordinary requests.
	DASTPassive = engine.CheckSpec{ID: "dast.passive", Title: "실행 중인 웹 앱의 응답에서 보이는 약점 (수동 검사)", Kind: core.KindDAST, Mode: core.ModePassive}
	// DASTActive: weaknesses a running web application shows when it is sent attack-shaped requests.
	DASTActive = engine.CheckSpec{ID: "dast.active", Title: "실행 중인 웹 앱에 공격 모양 요청을 보내 확인한 약점 (능동 검사)", Kind: core.KindDAST, Mode: core.ModeActive}
)

// provider runs ZAP. roots replaces the system's certificate authorities towards the targets (tests only).
type provider struct {
	roots *x509.CertPool
}

// New returns the provider.
func New() engine.Provider { return provider{} }

func (provider) Info() engine.ProviderInfo {
	return engine.ProviderInfo{
		ID:      ID,
		Title:   "OWASP ZAP — 실행 중인 웹 앱 검사 (수동 · 허락된 스테이징만 능동)",
		Stage:   core.StageRuntime,
		Checks:  []engine.CheckSpec{DASTPassive, DASTActive},
		Timeout: 3 * time.Hour,
	}
}

func lookupsOf(env *engine.Env) (lookups, error) {
	var s settings
	if err := env.Decode(&s); err != nil {
		return lookups{}, err
	}
	res := env.Resolver
	if res == nil {
		res = config.NewResolver(env.Redactor)
	}
	return lookups{cfg: env.Config, text: res.Text, secret: res.Secret, settings: s}, nil
}

func (provider) Applicable(_ context.Context, env *engine.Env) (bool, string, error) {
	l, err := lookupsOf(env)
	if err != nil {
		return false, "", err
	}
	if _, err := l.selected(); err != nil {
		if errors.Is(err, errNoTargets) {
			return false, "설정에 실행 대상(targets)이 없어서 검사할 웹 앱이 없어요", nil
		}
		return false, "", err
	}
	return true, "", nil
}

func (p provider) Run(ctx context.Context, env *engine.Env) (*core.Result, error) {
	res := core.NewResult(ID, core.StageRuntime)
	l, err := lookupsOf(env)
	if err != nil {
		return res, err
	}
	pl, err := l.makePlan()
	if err != nil {
		return res, err
	}
	img, err := env.Tools.Image(imageName)
	if err != nil {
		return res, err
	}
	res.Tool = &core.ToolInfo{Name: "zap", Version: img.Tag, Digest: img.Digest}

	anyActive := false
	statsOut := map[string]any{}
	var errs []error
	for _, t := range pl.Targets {
		if t.Active {
			anyActive = true
		}
		out, err := p.scan(ctx, env, pl, t, img.Tag)
		if out != nil {
			res.Add(out.findings...)
			res.Notes = append(res.Notes, out.notes...)
			statsOut[t.Name] = out.stats
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("대상 %s: %w", t.Name, err))
		}
		if ctx.Err() != nil {
			break
		}
	}
	res.Stats = map[string]any{"targets": statsOut}
	if !anyActive {
		res.SetCheck(DASTActive.ID, core.CheckNotApplicable, "능동 검사를 허락받은 스테이징 대상이 없어서 수동 검사만 했어요")
	}
	return res, errors.Join(errs...)
}

// scanOutcome is what one target's scan produced.
type scanOutcome struct {
	findings []core.Finding
	notes    []string
	stats    map[string]any
}

// scan runs ZAP against one target through a gate of its own.
func (p provider) scan(ctx context.Context, env *engine.Env, pl *plan, t target, version string) (*scanOutcome, error) {
	password, err := randomToken()
	if err != nil {
		return nil, err
	}
	env.Redactor.Add(password)
	g, err := newGate(t, proxyUser, password, t.Budget+time.Minute, p.roots)
	if err != nil {
		return nil, err
	}
	var lock *testenv.Lock
	if t.Active {
		// Every request of an active scan goes through the test-environment lock: the target proves before the
		// first one and keeps proving, and the lock pins its addresses and bounds the requests.
		if lock, err = openLock(ctx, t, g); err != nil {
			return nil, fmt.Errorf("대상이 보안 테스트 환경임을 증명하지 못해 능동 검사를 하지 않았어요: %w", err)
		}
	}
	if err := g.start(pl.ProxyBind); err != nil {
		return nil, fmt.Errorf("프록시를 열지 못했어요: %w", err)
	}
	defer g.close()

	dir := filepath.Join(env.WorkDir, "zap-"+t.Name)
	for _, d := range []string{dir, filepath.Join(dir, "out"), filepath.Join(dir, "home")} {
		if err := os.MkdirAll(d, 0o777); err != nil {
			return nil, err
		}
		_ = os.Chmod(d, 0o777) // the container may run as another user than secgate on Linux
	}
	planData, err := buildPlan(t)
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(filepath.Join(dir, planFile), planData, 0o644); err != nil {
		return nil, err
	}
	if err := os.WriteFile(filepath.Join(dir, proxyConfigFile), proxyConfig(pl.ProxyHost, g.port(), password, int(t.ReqTimeout.Seconds())+5), 0o644); err != nil {
		return nil, err
	}
	c := containerSpec(dir, pl, t)
	run, runErr := env.Tools.RunContainer(ctx, c)
	g.close()
	if lock != nil {
		if err := lock.Close(ctx); err != nil {
			return &scanOutcome{stats: statsMap(g.stats.snapshot(), t)}, fmt.Errorf("검사가 끝날 때 대상이 더는 보안 테스트 환경임을 증명하지 못했어요. 결과를 믿을 수 없어요: %w", err)
		}
	}
	st := g.stats.snapshot()
	out := &scanOutcome{stats: statsMap(st, t)}

	var rl runLog
	if run != nil {
		readProgress(run.Stdout, &rl)
		if run.StdoutTruncated {
			rl.LogTruncated = true
		}
	}
	logData, logTrunc, logErr := readBounded(filepath.Join(dir, "home", "zap.log"), maxLogBytes)
	if logErr != nil && !errors.Is(logErr, os.ErrNotExist) {
		rl.LogTruncated = true
	}
	readZapLog(logData, logTrunc, &rl)

	out.findings = append(out.findings, gapsFor(t, st, rl)...)
	out.notes = append(out.notes, notesFor(t, st, rl)...)
	if runErr != nil {
		return out, fmt.Errorf("ZAP 컨테이너를 실행하지 못했어요: %w", runErr)
	}

	f, err := os.Open(filepath.Join(dir, "out", reportName+".json"))
	if err != nil {
		return out, fmt.Errorf("ZAP 이 보고서를 남기지 않았어요 (종료 코드 %d): %s", run.ExitCode, env.Tools.Tail(run.Stderr, 8))
	}
	defer f.Close()
	rep, err := parseReport(f, version)
	if err != nil {
		return out, err
	}
	hidden := 0
	for _, site := range rep.Site {
		for _, a := range site.Alerts {
			fs, rest := alertFindings(t.Name, a, env.Redactor)
			out.findings = append(out.findings, fs...)
			hidden += rest
		}
	}
	if hidden > 0 {
		out.notes = append(out.notes, fmt.Sprintf("대상 %s: ZAP 경고 중 %d건은 같은 규칙의 다른 위치라서 문제로 하나하나 적지 않았어요 (규칙마다 %d건까지 적어요)", t.Name, hidden, maxInstancesPerAlert))
	}
	return out, nil
}

func randomToken() (string, error) {
	b := make([]byte, 24)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// readBounded reads at most limit bytes of a file and says whether there was more.
func readBounded(path string, limit int64) ([]byte, bool, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, false, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return data, true, err
	}
	if int64(len(data)) > limit {
		return data[:limit], true, nil
	}
	return data, false, nil
}

func statsMap(st stats, t target) map[string]any {
	return map[string]any{
		"mode":           modeOf(t),
		"forwarded":      st.Forwarded,
		"responses":      st.Responses,
		"upstreamErrors": st.UpstreamErrors,
		"status5xx":      st.Status5xx,
		"distinctUrls":   st.Distinct,
		"refusedHost":    st.OffScopeHost,
		"refusedPath":    st.OffScopePath,
		"refusedMethod":  st.Method,
		"refusedBudget":  st.Budget,
		"refusedTime":    st.Deadline,
		"truncated":      st.Truncated,
	}
}

func modeOf(t target) string {
	if t.Active {
		return "active"
	}
	return "passive"
}

// containerSlack is the time the container gets beyond the scan's budget: ZAP's start-up (minutes on a slow
// machine) and its shutdown.
const containerSlack = 10 * time.Minute

// containerSpec describes ZAP's container for one target's scan.
func containerSpec(dir string, pl *plan, t target) toolchain.Container {
	c := toolchain.Container{
		Image:      imageName,
		Entrypoint: "/zap/zap.sh",
		Args:       zapArgs(),
		Mounts:     []toolchain.Mount{{Source: dir, Target: containerWork}},
		// The container must reach the gate on the Docker host: the default bridge network, never the host's.
		Network: "bridge",
		Tmpfs:   []string{"/tmp:rw,nosuid,nodev,size=1g", "/home/zap:rw,nosuid,nodev,size=512m"},
		Memory:  "4g",
		CPUs:    "2",
		Timeout: t.Budget + containerSlack,
		// Progress output only; the findings come from the report file.
		MaxStdout: 8 << 20,
	}
	if _, err := netip.ParseAddr(pl.ProxyHost); err != nil {
		c.AddHosts = []string{pl.ProxyHost + ":host-gateway"}
	}
	return c
}

// openLock proves the target of an active scan and puts the lock between the gate and the target.
func openLock(ctx context.Context, t target, g *gate) (*testenv.Lock, error) {
	inner, ok := g.upstream.(*http.Transport)
	if !ok {
		return nil, errors.New("프록시의 연결 방식이 예상과 달라요")
	}
	spec := testenv.Spec{Name: t.Name, Environment: t.Environment, ProofSHA256: t.Proof,
		Limits: testenv.Limits{RPS: t.RPS, MaxRequests: t.MaxRequests, Timeout: t.Budget + containerSlack}}
	for _, e := range t.Scope {
		spec.Scope = append(spec.Scope, testenv.Endpoint{Scheme: e.Scheme, Host: e.Host, Port: e.Port})
	}
	lock, err := testenv.Open(ctx, spec, testenv.Options{Transport: inner})
	if err != nil {
		return nil, err
	}
	g.upstream = lock
	return lock, nil
}
