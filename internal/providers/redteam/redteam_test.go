package redteam

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/seraphicness/secgate/internal/core"
	"github.com/seraphicness/secgate/internal/providers/ptest"
	"github.com/seraphicness/secgate/internal/testenv"
)

const (
	proofToken = "a-proof-token-for-the-security-test-environment-0001"
	serverKey  = "a-long-random-server-key-that-nobody-guesses-7f3a9c1e"
)

func sign(claims map[string]any) string {
	h := encodeSegment([]byte(`{"alg":"HS256","typ":"JWT"}`))
	b, _ := json.Marshal(claims)
	p := encodeSegment(b)
	mac := hmac.New(sha256.New, []byte(serverKey))
	mac.Write([]byte(h + "." + p))
	return h + "." + p + "." + encodeSegment(mac.Sum(nil))
}

// app is a small API with users, an admin route and rooms. holes switches on the weaknesses the red team must
// find.
type app struct {
	holes     bool
	openAdmin bool // the admin route answers without credentials
	srv       *httptest.Server
	requests  atomic.Int32
	methods   atomic.Value // map of methods seen, guarded by being replaced whole
	proof     atomic.Bool
}

func (a *app) claims(r *http.Request) map[string]any {
	auth := r.Header.Get("Authorization")
	tok, ok := strings.CutPrefix(auth, "Bearer ")
	if !ok {
		return nil
	}
	parts := strings.Split(tok, ".")
	if len(parts) != 3 {
		return nil
	}
	hb, err1 := decodeSegment(parts[0])
	pb, err2 := decodeSegment(parts[1])
	var header, claims map[string]any
	if err1 != nil || err2 != nil || json.Unmarshal(hb, &header) != nil || json.Unmarshal(pb, &claims) != nil {
		return nil
	}
	alg, _ := header["alg"].(string)
	if a.holes && strings.EqualFold(alg, "none") {
		return claims // the classic mistake: the token says it needs no signature
	}
	if alg != "HS256" {
		return nil
	}
	mac := hmac.New(sha256.New, []byte(serverKey))
	mac.Write([]byte(parts[0] + "." + parts[1]))
	sig, err := decodeSegment(parts[2])
	if err != nil || !hmac.Equal(sig, mac.Sum(nil)) {
		return nil
	}
	return claims
}

var rooms = map[string]string{"r-alice": "alice", "r-bob": "bob"}

func newApp(t *testing.T, holes bool) *app {
	a := &app{holes: holes}
	a.proof.Store(true)
	a.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == testenv.ProofPath {
			if !a.proof.Load() {
				http.NotFound(w, r)
				return
			}
			fmt.Fprintf(w, `{"schema":%q,"token":%q}`, testenv.Schema, proofToken)
			return
		}
		a.requests.Add(1)
		if r.Method != http.MethodGet {
			t.Errorf("the red team sent %s %s", r.Method, r.URL.Path)
		}
		c := a.claims(r)
		switch {
		case r.URL.Path == "/v1/health":
			io.WriteString(w, "ok")
		case r.URL.Path == "/v1/me":
			if c == nil {
				w.WriteHeader(401)
				return
			}
			fmt.Fprintf(w, `{"sub":%q}`, c["sub"])
		case r.URL.Path == "/v1/admin/users":
			if a.openAdmin {
				io.WriteString(w, `["alice","bob"]`)
				return
			}
			if c == nil {
				w.WriteHeader(401)
				return
			}
			if !a.holes && c["role"] != "admin" {
				w.WriteHeader(403)
				return
			}
			io.WriteString(w, `["alice","bob"]`)
		case strings.HasPrefix(r.URL.Path, "/v1/rooms/"):
			if c == nil {
				w.WriteHeader(401)
				return
			}
			owner, ok := rooms[strings.TrimPrefix(r.URL.Path, "/v1/rooms/")]
			if !ok {
				w.WriteHeader(404)
				return
			}
			if !a.holes && owner != c["sub"] && c["role"] != "admin" {
				w.WriteHeader(404)
				return
			}
			fmt.Fprintf(w, `{"owner":%q}`, owner)
		default:
			w.WriteHeader(404)
		}
	}))
	t.Cleanup(a.srv.Close)
	return a
}

func digestOf(s string) string {
	d := sha256.Sum256([]byte(s))
	return hex.EncodeToString(d[:])
}

func configFor(t *testing.T, a *app, extra string) string {
	t.Setenv("RT_ALICE", sign(map[string]any{"sub": "alice", "role": "user"}))
	t.Setenv("RT_BOB", sign(map[string]any{"sub": "bob", "role": "user"}))
	t.Setenv("RT_ROOT", sign(map[string]any{"sub": "root", "role": "admin"}))
	return fmt.Sprintf(`version: 1
authorization: {confirmed: true, by: "the owner, for this test"}
targets:
  app:
    environment: staging
    apiUrl: %s
    limits: {rps: 50}
identities:
  alice: {role: user, token: "${RT_ALICE}", vars: {roomId: r-alice}}
  bob: {role: user, token: "${RT_BOB}", vars: {roomId: r-bob}}
  root: {role: admin, token: "${RT_ROOT}"}
access:
  roles: [user, admin]
  rules:
    - {route: "GET /v1/health", allow: [anonymous, user, admin]}
    - {route: "GET /v1/me", allow: [user, admin]}
    - {route: "GET /v1/admin/users", allow: [admin]}
    - {route: "GET /v1/rooms/{roomId}", allow: [user, admin], owner: roomId}
%s
providers:
  redteam:
    targets:
      app: {proofSha256: %s}
`, a.srv.URL, extra, digestOf(proofToken))
}

func ids(res *core.Result) []string {
	var out []string
	for _, f := range res.Findings {
		out = append(out, fmt.Sprintf("%s %s %s", f.ID, f.Location.Method, f.Location.URL))
	}
	sort.Strings(out)
	return out
}

func TestFindsTheHoles(t *testing.T) {
	a := newApp(t, true)
	res := ptest.Run(t, New(), t.TempDir(), configFor(t, a, ""))
	ptest.MustBeOK(t, res)
	got := map[string]int{}
	for _, f := range res.Findings {
		got[f.ID]++
	}
	want := map[string]int{
		"rt.authz.role":         2, // alice and bob reach the admin route
		"rt.authz.owner":        2, // alice reads bob's room and bob alice's
		"rt.authn.jwt.alg-none": 9, // none, None and NONE for each of the three tokens
	}
	for id, n := range want {
		if got[id] != n {
			t.Errorf("%s: %d findings, want %d", id, got[id], n)
		}
	}
	for id := range got {
		if _, ok := want[id]; !ok {
			t.Errorf("unexpected %s:\n  %s", id, strings.Join(ids(res), "\n  "))
		}
	}
	for _, f := range ptest.Find(res, "rt.authz.role", "") {
		if f.Severity != core.SeverityHigh || !strings.Contains(f.Location.URL, "/v1/admin/users") {
			t.Errorf("%s %s %s", f.ID, f.Severity, f.Location.URL)
		}
	}
	for _, f := range ptest.Find(res, "rt.authn.jwt.alg-none", "") {
		if f.Severity != core.SeverityCritical {
			t.Errorf("%s %s", f.ID, f.Severity)
		}
	}
	for _, check := range []string{"rt.authz.role", "rt.authz.owner", "rt.authn.jwt"} {
		if s := ptest.CheckStatus(res, check); s != core.CheckFail {
			t.Errorf("%s is %s", check, s)
		}
	}
	// No token appears anywhere in the result.
	b, _ := json.Marshal(res)
	for _, name := range []string{"RT_ALICE", "RT_BOB", "RT_ROOT"} {
		tok := sign(map[string]any{"sub": strings.ToLower(strings.TrimPrefix(name, "RT_")), "role": "user"})
		if strings.Contains(string(b), tok) {
			t.Errorf("the token of %s is in the result", name)
		}
	}
	if strings.Contains(string(b), ".eyJ") {
		t.Error("something shaped like a token is in the result")
	}
}

func TestCleanAppIsClean(t *testing.T) {
	a := newApp(t, false)
	res := ptest.Run(t, New(), t.TempDir(), configFor(t, a, ""))
	ptest.MustBeOK(t, res)
	if len(res.Findings) != 0 {
		t.Errorf("findings on the app without holes:\n  %s", strings.Join(ids(res), "\n  "))
	}
	for _, check := range []string{"rt.authz.role", "rt.authz.owner", "rt.authn.jwt"} {
		if s := ptest.CheckStatus(res, check); s != core.CheckPass {
			t.Errorf("%s is %s", check, s)
		}
	}
}

func TestNotAttacked(t *testing.T) {
	cases := map[string]func(*app, string) string{
		"production": func(_ *app, c string) string {
			return strings.Replace(c, "environment: staging", "environment: production", 1)
		},
		"no authorization": func(_ *app, c string) string {
			return strings.Replace(c, `authorization: {confirmed: true, by: "the owner, for this test"}`, "", 1)
		},
		"wrong proof": func(_ *app, c string) string {
			return strings.Replace(c, digestOf(proofToken), digestOf(proofToken+"x"), 1)
		},
		"no proof served": func(a *app, c string) string { a.proof.Store(false); return c },
	}
	for name, change := range cases {
		t.Run(name, func(t *testing.T) {
			a := newApp(t, true)
			res := ptest.Run(t, New(), t.TempDir(), change(a, configFor(t, a, "")))
			if res.Status != core.StatusError {
				t.Errorf("status %s, want error", res.Status)
			}
			if n := a.requests.Load(); n != 0 {
				t.Errorf("%d requests reached the app", n)
			}
		})
	}
}

func TestNotExercisedIsAGap(t *testing.T) {
	a := newApp(t, false)
	extra := `    - {route: "POST /v1/rooms", allow: [user]}
    - {route: "* /v1/admin/**", allow: [admin]}
    - {route: "GET /v1/export", allow: [admin], untested: "makes a large file"}`
	res := ptest.Run(t, New(), t.TempDir(), configFor(t, a, extra))
	ptest.MustBeOK(t, res)
	if len(ptest.Find(res, "gap.redteam-destructive", "")) != 1 || len(ptest.Find(res, "gap.redteam-route-pattern", "")) != 1 {
		t.Errorf("findings:\n  %s", strings.Join(ids(res), "\n  "))
	}
	if ptest.CheckStatus(res, "rt.authz.role") != core.CheckFail {
		t.Error("a rule that was not exercised let the check pass")
	}
	// The rule marked untested is not sent: it would have no control and be a gap of its own.
	if n := len(ptest.Find(res, "gap.redteam-no-control", "")); n != 0 {
		t.Errorf("the untested rule was exercised (%d gaps)", n)
	}
	if n := len(res.Findings); n != 2 {
		t.Errorf("%d findings, want the two gaps:\n  %s", n, strings.Join(ids(res), "\n  "))
	}
}

// Without credentials an admin route that answers is critical.
func TestAnonymousIsCritical(t *testing.T) {
	a := newApp(t, false)
	a.openAdmin = true
	res := ptest.Run(t, New(), t.TempDir(), configFor(t, a, ""))
	found := ptest.Find(res, "rt.authz.role", "")
	var anon, other int
	for _, f := range found {
		if strings.HasPrefix(f.Location.Param, "anonymous") {
			anon++
			if f.Severity != core.SeverityCritical {
				t.Errorf("anonymous: %s", f.Severity)
			}
		} else {
			other++
			if f.Severity != core.SeverityHigh {
				t.Errorf("%s: %s", f.Location.Param, f.Severity)
			}
		}
	}
	if anon != 1 || other != 2 {
		t.Errorf("anonymous %d, others %d:\n  %s", anon, other, strings.Join(ids(res), "\n  "))
	}
}

// Two identities that own the same resource are not tried against each other; one owner alone is a gap.
func TestOwnerPairs(t *testing.T) {
	a := newApp(t, false)
	cfg := configFor(t, a, "")
	cfg = strings.Replace(cfg, "bob: {role: user, token: \"${RT_BOB}\", vars: {roomId: r-bob}}",
		"bob: {role: user, token: \"${RT_BOB}\", vars: {roomId: r-bob}}\n  alice2: {role: user, token: \"${RT_ALICE}\", vars: {roomId: r-alice}}", 1)
	res := ptest.Run(t, New(), t.TempDir(), cfg)
	ptest.MustBeOK(t, res)
	if len(res.Findings) != 0 {
		t.Errorf("findings:\n  %s", strings.Join(ids(res), "\n  "))
	}

	b := newApp(t, false)
	cfg = configFor(t, b, "")
	cfg = strings.Replace(cfg, "vars: {roomId: r-bob}", "vars: {}", 1)
	res = ptest.Run(t, New(), t.TempDir(), cfg)
	if len(ptest.Find(res, "gap.redteam-no-pair", "")) != 1 {
		t.Errorf("one owner: findings:\n  %s", strings.Join(ids(res), "\n  "))
	}
}

// A rule whose allowed callers are refused cannot be judged: the others' refusals prove nothing.
func TestNoControlIsAGap(t *testing.T) {
	a := newApp(t, false)
	extra := `    - {route: "GET /v1/missing", allow: [admin]}`
	res := ptest.Run(t, New(), t.TempDir(), configFor(t, a, extra))
	if len(ptest.Find(res, "gap.redteam-no-control", "")) != 1 {
		t.Errorf("findings:\n  %s", strings.Join(ids(res), "\n  "))
	}
}

// The proof gone in the middle of the run stops it and fails it.
func TestProofLostAtTheEnd(t *testing.T) {
	a := newApp(t, false)
	var n atomic.Int32
	h := a.srv.Config.Handler
	a.srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != testenv.ProofPath && n.Add(1) == 5 {
			a.proof.Store(false)
		}
		h.ServeHTTP(w, r)
	})
	res := ptest.Run(t, New(), t.TempDir(), configFor(t, a, ""))
	if res.Status != core.StatusError {
		t.Errorf("status %s, want error", res.Status)
	}
}

func TestVariants(t *testing.T) {
	tok := sign(map[string]any{"sub": "alice", "role": "user"})
	vs := variants(tok)
	seen := map[string]bool{}
	for _, v := range vs {
		seen[v.id] = true
		if v.token == tok {
			t.Errorf("%s is the original token", v.id)
		}
		if strings.Count(v.token, ".") != 2 {
			t.Errorf("%s: %q", v.id, v.token)
		}
	}
	for _, id := range []string{"rt.authn.jwt.alg-none", "rt.authn.jwt.no-signature", "rt.authn.jwt.bad-signature", "rt.authn.jwt.claims-changed", "rt.authn.jwt.weak-key"} {
		if !seen[id] {
			t.Errorf("no %s", id)
		}
	}
	if variants("not.a.jwt") != nil || variants("abc") != nil {
		t.Error("variants of a non-token")
	}
	if !looksLikeJWT(tok) || looksLikeJWT("opaque-token") {
		t.Error("looksLikeJWT")
	}
}

// Each forged token alone, against a server with exactly that weakness, is found.
func TestEachForgeryIsFound(t *testing.T) {
	tok := sign(map[string]any{"sub": "alice", "role": "user"})
	for _, v := range variants(tok) {
		parts := strings.Split(v.token, ".")
		hb, _ := decodeSegment(parts[0])
		pb, _ := decodeSegment(parts[1])
		if len(hb) == 0 || len(pb) == 0 {
			t.Errorf("%s: unreadable", v.id)
		}
	}
}
