package redteam

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/seraphicness/secgate/internal/config"
	"github.com/seraphicness/secgate/internal/core"
	"github.com/seraphicness/secgate/internal/engine"
	"github.com/seraphicness/secgate/internal/providers/ptest"
	"github.com/seraphicness/secgate/internal/redact"
	"github.com/seraphicness/secgate/internal/testenv"
)

// shop is a test application with a wallet, a coupon and voice tokens. With holes it trusts the price the
// client sends, redeems a coupon twice when two requests race, and accepts a voice token more than once.
type shop struct {
	holes    bool
	srv      *httptest.Server
	requests atomic.Int32
	proof    atomic.Bool

	mu       sync.Mutex
	coins    map[string]int
	redeemed map[string]bool
	tokens   map[string]bool // voice token → used
}

const itemPrice = 100

func newShop(t *testing.T, holes bool) *shop {
	s := &shop{holes: holes, coins: map[string]int{}, redeemed: map[string]bool{}, tokens: map[string]bool{}}
	s.proof.Store(true)
	reset := func() {
		s.mu.Lock()
		s.coins = map[string]int{"alice": 500, "bob": 500}
		s.redeemed = map[string]bool{}
		s.mu.Unlock()
	}
	reset()
	s.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == testenv.ProofPath {
			if !s.proof.Load() {
				http.NotFound(w, r)
				return
			}
			fmt.Fprintf(w, `{"schema":%q,"token":%q}`, testenv.Schema, proofToken)
			return
		}
		s.requests.Add(1)
		c := (&app{}).claims(r)
		if c == nil {
			w.WriteHeader(401)
			return
		}
		who, _ := c["sub"].(string)
		w.Header().Set("Content-Type", "application/json")
		var body map[string]any
		if r.Method == http.MethodPost {
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil && err != io.EOF {
				w.WriteHeader(400)
				return
			}
		}
		switch {
		case r.Method == "GET" && r.URL.Path == "/v1/wallet":
			s.mu.Lock()
			fmt.Fprintf(w, `{"coins":%d}`, s.coins[who])
			s.mu.Unlock()
		case r.Method == "POST" && r.URL.Path == "/v1/shop/buy":
			price := itemPrice
			if p, ok := body["price"].(float64); ok && s.holes {
				price = int(p)
			}
			s.mu.Lock()
			defer s.mu.Unlock()
			if s.coins[who] < price {
				w.WriteHeader(402)
				io.WriteString(w, `{"error":"not enough coins"}`)
				return
			}
			s.coins[who] -= price
			fmt.Fprintf(w, `{"coins":%d}`, s.coins[who])
		case r.Method == "POST" && r.URL.Path == "/v1/coupons/redeem":
			key := who + "|" + fmt.Sprint(body["code"])
			if s.holes {
				// check, then act: two requests that arrive together both pass the check
				s.mu.Lock()
				used := s.redeemed[key]
				s.mu.Unlock()
				if used {
					w.WriteHeader(409)
					return
				}
				time.Sleep(100 * time.Millisecond)
				s.mu.Lock()
				s.redeemed[key] = true
				s.coins[who] += 50
				s.mu.Unlock()
			} else {
				s.mu.Lock()
				if s.redeemed[key] {
					s.mu.Unlock()
					w.WriteHeader(409)
					return
				}
				s.redeemed[key] = true
				s.coins[who] += 50
				s.mu.Unlock()
			}
			io.WriteString(w, `{"ok":true}`)
		case r.Method == "POST" && r.URL.Path == "/v1/voice/token":
			b := make([]byte, 16)
			rand.Read(b)
			tok := hex.EncodeToString(b)
			s.mu.Lock()
			s.tokens[tok] = false
			s.mu.Unlock()
			fmt.Fprintf(w, `{"token":%q}`, tok)
		case r.Method == "POST" && r.URL.Path == "/v1/voice/join":
			tok, _ := body["token"].(string)
			s.mu.Lock()
			defer s.mu.Unlock()
			used, ok := s.tokens[tok]
			if !ok || (used && !s.holes) {
				w.WriteHeader(403)
				return
			}
			s.tokens[tok] = true
			io.WriteString(w, `{"joined":true}`)
		case r.Method == "POST" && r.URL.Path == "/v1/test/reset":
			reset()
			io.WriteString(w, `{}`)
		default:
			w.WriteHeader(404)
		}
	}))
	t.Cleanup(s.srv.Close)
	return s
}

// The scenarios a user of secgate would write for such an application.
var scenarioFiles = map[string]string{
	"logic/price.star": `
def check():
    before = request("GET", "/v1/wallet", as_ = "alice").json["coins"]
    r = request("POST", "/v1/shop/buy", as_ = "alice", json = {"item": "gem", "price": 1})
    if not r.ok:
        inconclusive("no-purchase", "구매가 되지 않았어요", "status %d" % r.status)
        return
    after = request("GET", "/v1/wallet", as_ = "alice").json["coins"]
    if before - after < 100:
        finding("client-price", "critical", "클라이언트가 보낸 가격으로 결제돼요",
                "100 코인짜리 물건이 %d 코인 빠지고 팔렸어요." % (before - after),
                evidence = "before=%d after=%d" % (before, after))
`,
	"logic/coupon.star": `
def check():
    request("POST", "/v1/test/reset", as_ = "alice")
    before = request("GET", "/v1/wallet", as_ = "alice").json["coins"]
    answers = race(5, "POST", "/v1/coupons/redeem", as_ = "alice", json = {"code": "WELCOME"})
    won = len([a for a in answers if a.ok])
    after = request("GET", "/v1/wallet", as_ = "alice").json["coins"]
    if won > 1 or after - before > 50:
        finding("coupon-race", "high", "쿠폰을 동시에 여러 번 쓸 수 있어요",
                "같은 쿠폰을 동시에 5번 요청해 %d번 성공했고, 코인이 %d 늘었어요." % (won, after - before))
`,
	"logic/voice.star": `
load("helpers.star", "token_for")

def check():
    tok = token_for("bob")
    first = request("POST", "/v1/voice/join", as_ = "bob", json = {"token": tok})
    if not first.ok:
        inconclusive("join", "음성 토큰으로 입장하지 못했어요", "status %d" % first.status)
        return
    again = request("POST", "/v1/voice/join", as_ = "bob", json = {"token": tok})
    if again.ok:
        finding("token-replay", "high", "음성 토큰을 다시 쓸 수 있어요",
                "한 번 쓴 음성 입장 토큰으로 다시 입장됐어요.")
`,
	"logic/helpers.star": `
def token_for(who):
    return request("POST", "/v1/voice/token", as_ = who).json["token"]
`,
}

func writeScenarios(t *testing.T) string {
	dir := t.TempDir()
	for name, src := range scenarioFiles {
		ptest.WriteFile(t, dir, name, src)
	}
	return dir
}

func shopConfig(t *testing.T, s *shop, target string) string {
	t.Setenv("RT_ALICE", sign(map[string]any{"sub": "alice", "role": "user"}))
	t.Setenv("RT_BOB", sign(map[string]any{"sub": "bob", "role": "user"}))
	return fmt.Sprintf(`version: 1
authorization: {confirmed: true, by: "the owner, for this test"}
targets:
  shop:
    environment: staging
    apiUrl: %s
    limits: {rps: 50}
identities:
  alice: {role: user, token: "${RT_ALICE}"}
  bob: {role: user, token: "${RT_BOB}"}
providers:
  redteam:
    targets:
      shop: {proofSha256: %s, %s}
`, s.srv.URL, digestOf(proofToken), target)
}

const allScenarios = `destructive: true, scenarios: [logic/price.star, logic/coupon.star, logic/voice.star]`

func TestScenariosFindTheHoles(t *testing.T) {
	s := newShop(t, true)
	res := ptest.RunWithPolicy(t, New(), t.TempDir(), writeScenarios(t), shopConfig(t, s, allScenarios))
	ptest.MustBeOK(t, res)
	want := map[string]core.Severity{
		"rt.logic.price.client-price": core.SeverityCritical,
		"rt.logic.coupon.coupon-race": core.SeverityHigh,
		"rt.logic.voice.token-replay": core.SeverityHigh,
	}
	got := map[string]core.Severity{}
	for _, f := range logic(res) {
		got[f.ID] = f.Severity
		if f.Check != CheckLogic.ID {
			t.Errorf("%s: check %s", f.ID, f.Check)
		}
	}
	for id, sev := range want {
		if got[id] != sev {
			t.Errorf("%s: %q, want %q", id, got[id], sev)
		}
	}
	if len(got) != len(want) {
		t.Errorf("findings:\n  %s", strings.Join(ids(res), "\n  "))
	}
	if ptest.CheckStatus(res, CheckLogic.ID) != core.CheckFail {
		t.Error("the logic check did not fail")
	}
	// No credential reaches the result.
	b, _ := json.Marshal(res)
	for _, k := range []string{"RT_ALICE", "RT_BOB"} {
		if strings.Contains(string(b), os.Getenv(k)) {
			t.Errorf("the token of %s is in the result", k)
		}
	}
}

func TestScenariosCleanShopIsClean(t *testing.T) {
	s := newShop(t, false)
	res := ptest.RunWithPolicy(t, New(), t.TempDir(), writeScenarios(t), shopConfig(t, s, allScenarios))
	ptest.MustBeOK(t, res)
	if len(logic(res)) != 0 {
		t.Errorf("findings:\n  %s", strings.Join(ids(res), "\n  "))
	}
}

// Without destructive: true a scenario cannot send a request that changes data; it ends as a gap.
func TestScenariosNeedDestructive(t *testing.T) {
	s := newShop(t, true)
	res := ptest.RunWithPolicy(t, New(), t.TempDir(), writeScenarios(t), shopConfig(t, s, `scenarios: [logic/price.star]`))
	if n := len(ptest.Find(res, "gap.redteam-scenario", "")); n != 1 {
		t.Errorf("%d gaps:\n  %s", n, strings.Join(ids(res), "\n  "))
	}
	if len(ptest.Find(res, "rt.logic.price.client-price", "")) != 0 {
		t.Error("a purchase was made without destructive")
	}
}

// A scenario never reaches anything outside the target, and never attacks without the proof.
func TestScenariosStayInTheTestEnvironment(t *testing.T) {
	outside := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("a scenario reached another server: %s %s", r.Method, r.URL)
	}))
	defer outside.Close()
	s := newShop(t, true)
	dir := writeScenarios(t)
	for name, src := range map[string]string{
		"escape/full-url.star":  `def check(): request("GET", "` + outside.URL + `/x", as_ = "alice")`,
		"escape/dots.star":      `def check(): request("GET", "/../x", as_ = "alice")`,
		"escape/double.star":    `def check(): request("GET", "//` + strings.TrimPrefix(outside.URL, "http://") + `/x", as_ = "alice")`,
		"escape/host.star":      `def check(): request("GET", "/v1/wallet", as_ = "alice", headers = {"Host": "elsewhere"})`,
		"escape/auth.star":      `def check(): request("GET", "/v1/wallet", headers = {"Authorization": "Bearer x"})`,
		"escape/method.star":    `def check(): request("CONNECT", "/v1/wallet", as_ = "alice")`,
		"escape/nobody.star":    `def check(): request("GET", "/v1/wallet", as_ = "mallory")`,
		"escape/backslash.star": `def check(): request("GET", "/\\x", as_ = "alice")`,
		"escape/query.star":     `def check(): request("GET", "/v1/wallet?x=1", as_ = "alice")`,
	} {
		ptest.WriteFile(t, dir, name, src)
	}
	cfg := shopConfig(t, s, `destructive: true, scenarios: [escape/full-url.star, escape/dots.star, escape/double.star, escape/host.star, escape/auth.star, escape/method.star, escape/nobody.star, escape/backslash.star, escape/query.star]`)
	res := ptest.RunWithPolicy(t, New(), t.TempDir(), dir, cfg)
	if n := len(ptest.Find(res, "gap.redteam-scenario", "")); n != 9 {
		t.Errorf("%d gaps, want 9:\n  %s", n, strings.Join(ids(res), "\n  "))
	}

	// Without the proof nothing is sent at all.
	s2 := newShop(t, true)
	s2.proof.Store(false)
	_, err := runErr(t, dir, shopConfig(t, s2, allScenarios))
	if err == nil {
		t.Error("ran without the proof")
	}
	if n := s2.requests.Load(); n != 0 {
		t.Errorf("%d requests reached the target without the proof", n)
	}
}

// When the proof disappears in the middle, the scenarios stop: no request after it.
func TestScenariosStopWhenTheProofGoes(t *testing.T) {
	s := newShop(t, true)
	dir := writeScenarios(t)
	ptest.WriteFile(t, dir, "stop/drop.star", `
def check():
    request("GET", "/v1/wallet", as_ = "alice")
    request("POST", "/v1/test/drop-proof", as_ = "alice")
    r = request("GET", "/v1/wallet", as_ = "alice")
    if not r.ok:
        finding("after-stop", "critical", "t", "a scenario went on after the lock stopped")
    for i in range(50):
        request("GET", "/v1/wallet", as_ = "alice")
`)
	inner := s.srv.Config.Handler
	var after atomic.Int32
	s.srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/test/drop-proof" {
			s.proof.Store(false)
			w.WriteHeader(200)
			return
		}
		if !s.proof.Load() && r.URL.Path != testenv.ProofPath {
			after.Add(1)
		}
		inner.ServeHTTP(w, r)
	})
	recheck = time.Nanosecond
	t.Cleanup(func() { recheck = 0 })
	res, err := runErr(t, dir, shopConfig(t, s, `destructive: true, scenarios: [stop/drop.star]`))
	if res == nil {
		t.Fatalf("the provider did not run: %v", err)
	}
	if err == nil {
		t.Error("the run did not fail when the proof went")
	}
	if s.proof.Load() {
		t.Error("the scenario did not reach the request that removes the proof")
	}
	if len(ptest.Find(res, "rt.logic.drop.after-stop", "")) != 0 {
		t.Error("the scenario was given an answer after the lock stopped")
	}
	if n := after.Load(); n > 0 {
		t.Errorf("%d requests went after the proof was gone", n)
	}
}

// A policy folder inside the examined tree is refused: the code under test could write its own scenarios.
func TestScenariosOutsideTheTree(t *testing.T) {
	s := newShop(t, true)
	root := t.TempDir()
	dir := filepath.Join(root, "policy")
	for name, src := range scenarioFiles {
		ptest.WriteFile(t, dir, name, src)
	}
	if _, err := runErrAt(t, root, dir, shopConfig(t, s, allScenarios)); err == nil {
		t.Error("scenarios inside the tree were run")
	}
	res := ptest.RunWithPolicy(t, New(), root, dir, shopConfig(t, s, allScenarios+", treeScenarios: true"))
	ptest.MustBeOK(t, res)
	if len(logic(res)) != 3 {
		t.Errorf("with treeScenarios:\n  %s", strings.Join(ids(res), "\n  "))
	}
}

func TestScenarioSettings(t *testing.T) {
	s := newShop(t, true)
	for name, target := range map[string]string{
		"absolute":  `scenarios: [/etc/x.star]`,
		"dots":      `scenarios: [../x.star]`,
		"not star":  `scenarios: [x.py]`,
		"twice":     `scenarios: [a.star, a.star]`,
		"backslash": `scenarios: ['a\b.star']`,
	} {
		if _, err := runErr(t, t.TempDir(), shopConfig(t, s, target)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if n := s.requests.Load(); n != 0 {
		t.Errorf("%d requests for refused settings", n)
	}
}

// The values a scenario reports are checked: ids, severities, text that would mislead.
func TestScenarioReports(t *testing.T) {
	s := newShop(t, true)
	dir := t.TempDir()
	bad := map[string]string{
		"id.star":       `def check(): finding("Bad Id", "high", "t", "d")`,
		"sev.star":      `def check(): finding("x", "urgent", "t", "d")`,
		"empty.star":    `def check(): finding("x", "high", " ", "d")`,
		"bidi.star":     "def check(): finding(\"x\", \"high\", \"t\\u202e\", \"d\")",
		"twice.star":    `def check(): [finding("x", "high", "t", "d"), finding("x", "high", "t", "d")]`,
		"unknown.star":  `def check(): finding("x", "high", "t", "d", url = "y")`,
		"identity.star": `def check(): identity("alice").token`,
		"report.star":   `def check(): report(rule = "x", message = "m", path = "p", line = 1)`,
	}
	var list []string
	for name, src := range bad {
		ptest.WriteFile(t, dir, name, src)
		list = append(list, name)
	}
	cfg := shopConfig(t, s, "scenarios: ["+strings.Join(list, ", ")+"]")
	res := ptest.RunWithPolicy(t, New(), t.TempDir(), dir, cfg)
	for _, f := range res.Findings {
		if f.Kind != core.KindGap && f.ID != "rt.logic.twice.x" {
			t.Errorf("a refused report was recorded: %s %s", f.ID, f.Title)
		}
	}
	// Each refused report ends its scenario as a gap (twice.star records its first finding before the second
	// is refused). report() names a file of the tree, and a scenario sees none, so it fails too.
	for name := range bad {
		n := 0
		for _, f := range ptest.Find(res, "gap.redteam-scenario", "") {
			if f.Location.Param == "scenario:"+name {
				n++
			}
		}
		if n != 1 {
			t.Errorf("%s: %d gaps, want 1", name, n)
		}
	}
	if len(ptest.Find(res, "rt.logic.twice.x", "")) != 1 {
		t.Error("twice.star: the first finding is missing")
	}
}

// race() sends its requests together even when the pace would keep them apart.
func TestScenarioRaceIsSimultaneous(t *testing.T) {
	s := newShop(t, true)
	cfg := strings.Replace(shopConfig(t, s, `destructive: true, scenarios: [logic/coupon.star]`), "limits: {rps: 50}", "limits: {rps: 2}", 1)
	res := ptest.RunWithPolicy(t, New(), t.TempDir(), writeScenarios(t), cfg)
	ptest.MustBeOK(t, res)
	if len(ptest.Find(res, "rt.logic.coupon.coupon-race", "")) != 1 {
		t.Errorf("findings:\n  %s", strings.Join(ids(res), "\n  "))
	}
}

func runErr(t *testing.T, policy, cfg string) (*core.Result, error) {
	return runErrAt(t, t.TempDir(), policy, cfg)
}

// runErrAt runs the provider and returns an error when the engine or the provider refused to run.
func runErrAt(t *testing.T, root, policy, cfg string) (*core.Result, error) {
	t.Helper()
	parsed, err := config.Parse([]byte(cfg))
	if err != nil {
		return nil, err
	}
	reg := engine.NewRegistry()
	reg.Register(New())
	red := redact.New()
	var logs strings.Builder
	runner := &engine.Runner{Registry: reg, Config: parsed, Root: root, PolicyDir: policy, OutDir: t.TempDir(),
		Tools: ptest.Tools(t), Redactor: red, Resolver: config.NewResolver(red), Log: engine.NewLogger(&logs, red, true)}
	results, err := runner.Run(context.Background(), engine.Selection{Stage: core.StageRuntime})
	if err != nil {
		return nil, err
	}
	if len(results) != 1 {
		return nil, fmt.Errorf("%d results", len(results))
	}
	if results[0].Status == core.StatusError {
		return results[0], errors.New("provider error")
	}
	return results[0], nil
}

// logic is what the scenarios produced: their findings and gaps.
func logic(res *core.Result) []core.Finding {
	var out []core.Finding
	for _, f := range res.Findings {
		if f.Check == CheckLogic.ID {
			out = append(out, f)
		}
	}
	return out
}

// A policy folder outside the tree by name but reached through a junction into the tree is inside.
func TestScenariosThroughAJunction(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("junctions are a Windows feature; links are covered by internal/fsx")
	}
	s := newShop(t, true)
	root := t.TempDir()
	inside := filepath.Join(root, "policy")
	for name, src := range scenarioFiles {
		ptest.WriteFile(t, inside, name, src)
	}
	link := filepath.Join(t.TempDir(), "policy")
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", link, inside).CombinedOutput(); err != nil {
		t.Skipf("mklink /J: %v %s", err, out)
	}
	if _, err := runErrAt(t, root, link, shopConfig(t, s, allScenarios)); err == nil {
		t.Error("scenarios reached through a junction into the tree were run")
	}
	if n := s.requests.Load(); n != 0 {
		t.Errorf("%d requests", n)
	}
}
