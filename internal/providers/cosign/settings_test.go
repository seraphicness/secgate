package cosign

import (
	"context"
	"encoding/base64"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/seraphicness/secgate/internal/config"
	"github.com/seraphicness/secgate/internal/core"
	"github.com/seraphicness/secgate/internal/pins"
	"github.com/seraphicness/secgate/internal/policy"
	"github.com/seraphicness/secgate/internal/toolchain"
)

func b64(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }

func boolp(v bool) *bool { return &v }

func TestParseImageRef(t *testing.T) {
	cases := []struct {
		in, repo, tag, digest string
	}{
		{"registry.example.invalid/app/api@" + digestA, "registry.example.invalid/app/api", "", digestA},
		{"registry.example.invalid/app/api:v1", "registry.example.invalid/app/api", "v1", ""},
		{"registry.example.invalid:5000/app/api:v1@" + digestA, "registry.example.invalid:5000/app/api", "v1", digestA},
		{"127.0.0.1:5001/app@" + digestA, "127.0.0.1:5001/app", "", digestA},
		{"localhost/app/web-ui", "localhost/app/web-ui", "", ""},
		{"asia-northeast3-docker.pkg.dev/project/repo/api__x", "asia-northeast3-docker.pkg.dev/project/repo/api__x", "", ""},
	}
	for _, c := range cases {
		r, err := parseImageRef(c.in)
		if err != nil || r.Repo != c.repo || r.Tag != c.tag || r.Digest != c.digest {
			t.Errorf("parseImageRef(%q) = %+v, %v", c.in, r, err)
		}
		if err == nil && r.String() != c.in {
			t.Errorf("round trip %q -> %q", c.in, r.String())
		}
	}
	for _, bad := range []string{
		"", " registry.example.invalid/app", "app/api", "api", "app:v1",
		"registry.example.invalid/App/api", "registry.example.invalid/app/api@sha256:" + strings.Repeat("A", 64),
		"registry.example.invalid/app/api@sha512:" + strings.Repeat("a", 128),
		"registry.example.invalid/app/api@sha256:abc", "registry.example.invalid/app/api:", "registry.example.invalid/app/api:-x",
		"registry.example.invalid//app", "registry.example.invalid/app/", "registry.example.invalid/app/../x",
		"registry.example.invalid/app\n", "registry.example.invalid/" + strings.Repeat("a", maxRefLen),
		"https://registry.example.invalid/app",
	} {
		if r, err := parseImageRef(bad); err == nil {
			t.Errorf("parseImageRef(%q) accepted: %+v", bad, r)
		}
	}
}

func FuzzParseImageRef(f *testing.F) {
	f.Add("registry.example.invalid/app/api:v1@" + digestA)
	f.Add("localhost/x")
	f.Fuzz(func(t *testing.T, s string) {
		r, err := parseImageRef(s)
		if err != nil {
			return
		}
		// Properties: what is accepted round-trips, and its pinned form has no tag when a digest exists.
		if r.String() != s {
			t.Fatalf("round trip %q -> %q", s, r.String())
		}
		if r.Digest != "" && r.pinned() != r.Repo+"@"+r.Digest {
			t.Fatalf("pinned %q", r.pinned())
		}
		if again, err := parseImageRef(r.pinned()); err != nil || again.Digest != r.Digest {
			t.Fatalf("pinned form does not parse: %q", r.pinned())
		}
	})
}

func TestValidate(t *testing.T) {
	key := identity{Key: "keys/a.pub"}
	keyless := identity{CertificateIdentity: "https://ci.example.invalid/w@refs/heads/main", OIDCIssuer: "https://issuer.example.invalid"}
	base := func() settings { return settings{Identities: []identity{key}, TrustedRoot: "root.json"} }
	cases := []struct {
		name   string
		mutate func(*settings)
		ok     bool
	}{
		{"key with root", func(*settings) {}, true},
		{"key without tlog and without root", func(s *settings) { s.TrustedRoot = ""; s.RequireTlog = boolp(false) }, true},
		{"key with tlog but no root", func(s *settings) { s.TrustedRoot = "" }, false},
		{"timestamp needs root", func(s *settings) { s.TrustedRoot = ""; s.RequireTlog = boolp(false); s.RequireTimestamp = true }, false},
		{"keyless", func(s *settings) { s.Identities = []identity{keyless} }, true},
		{"keyless without root", func(s *settings) {
			s.Identities = []identity{keyless}
			s.TrustedRoot = ""
			s.RequireTlog = boolp(false)
		}, false},
		{"keyless without issuer", func(s *settings) { s.Identities = []identity{{CertificateIdentity: keyless.CertificateIdentity}} }, false},
		{"keyless without identity", func(s *settings) { s.Identities = []identity{{OIDCIssuer: keyless.OIDCIssuer}} }, false},
		{"identity regex", func(s *settings) {
			s.Identities = []identity{{CertificateIdentity: ".*", OIDCIssuer: keyless.OIDCIssuer}}
		}, false},
		{"identity wildcard", func(s *settings) {
			s.Identities = []identity{{CertificateIdentity: "https://ci.example.invalid/*", OIDCIssuer: keyless.OIDCIssuer}}
		}, false},
		{"identity anchors", func(s *settings) {
			s.Identities = []identity{{CertificateIdentity: "^https://x$", OIDCIssuer: keyless.OIDCIssuer}}
		}, false},
		{"identity alternation", func(s *settings) {
			s.Identities = []identity{{CertificateIdentity: "a|b", OIDCIssuer: keyless.OIDCIssuer}}
		}, false},
		{"identity space", func(s *settings) {
			s.Identities = []identity{{CertificateIdentity: "a b", OIDCIssuer: keyless.OIDCIssuer}}
		}, false},
		{"identity bidi", func(s *settings) {
			s.Identities = []identity{{CertificateIdentity: "a\u202eb", OIDCIssuer: keyless.OIDCIssuer}}
		}, false},
		{"issuer regex", func(s *settings) {
			s.Identities = []identity{{CertificateIdentity: keyless.CertificateIdentity, OIDCIssuer: "https://.+"}}
		}, false},
		{"issuer http", func(s *settings) {
			s.Identities = []identity{{CertificateIdentity: keyless.CertificateIdentity, OIDCIssuer: "http://issuer.example.invalid"}}
		}, false},
		{"issuer not a url", func(s *settings) {
			s.Identities = []identity{{CertificateIdentity: keyless.CertificateIdentity, OIDCIssuer: "issuer"}}
		}, false},
		{"key and keyless in one entry", func(s *settings) {
			s.Identities = []identity{{Key: "k.pub", CertificateIdentity: "a", OIDCIssuer: keyless.OIDCIssuer}}
		}, false},
		{"no identities", func(s *settings) { s.Identities = nil }, false},
		{"too many identities", func(s *settings) {
			s.Identities = nil
			for i := 0; i <= maxIdentities; i++ {
				s.Identities = append(s.Identities, identity{Key: "k" + strings.Repeat("x", i) + ".pub"})
			}
		}, false},
		{"duplicate identity", func(s *settings) { s.Identities = []identity{key, key} }, false},
		{"key outside", func(s *settings) { s.Identities = []identity{{Key: "../k.pub"}} }, false},
		{"key absolute", func(s *settings) { s.Identities = []identity{{Key: "/k.pub"}} }, false},
		{"key windows", func(s *settings) { s.Identities = []identity{{Key: `C:\k.pub`}} }, false},
		{"key unclean", func(s *settings) { s.Identities = []identity{{Key: "keys/./a.pub"}} }, false},
		{"sct off with keys only", func(s *settings) { s.RequireSCT = boolp(false) }, false},
		{"sct off with keyless", func(s *settings) { s.Identities = []identity{keyless}; s.RequireSCT = boolp(false) }, true},
		{"attestation uri", func(s *settings) { s.Attestations = []string{spdx} }, true},
		{"attestation short name", func(s *settings) { s.Attestations = []string{"spdxjson"} }, false},
		{"attestation twice", func(s *settings) { s.Attestations = []string{spdx, spdx} }, false},
		{"layout", func(s *settings) { s.Layouts = []layout{{Path: "out/oci", Digest: digestA}} }, true},
		{"layout without digest", func(s *settings) { s.Layouts = []layout{{Path: "out/oci"}} }, false},
		{"blob", func(s *settings) { s.Blobs = []blob{{Path: "a.tar", Bundle: "a.json"}} }, true},
		{"blob without bundle", func(s *settings) { s.Blobs = []blob{{Path: "a.tar"}} }, false},
		{"blob is own bundle", func(s *settings) { s.Blobs = []blob{{Path: "a.tar", Bundle: "a.tar"}} }, false},
		{"blob twice", func(s *settings) {
			s.Blobs = []blob{{Path: "a.tar", Bundle: "a.json"}, {Path: "a.tar", Bundle: "b.json"}}
		}, false},
		{"too many subjects", func(s *settings) {
			for i := 0; i <= maxSubjects; i++ {
				s.Blobs = append(s.Blobs, blob{Path: "a" + strings.Repeat("x", i), Bundle: "b"})
			}
		}, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			s := base()
			c.mutate(&s)
			if err := s.validate(); (err == nil) != c.ok {
				t.Fatalf("validate() = %v, want ok=%v", err, c.ok)
			}
		})
	}
}

func TestPublicKeyPEM(t *testing.T) {
	good := publicKey(t)
	for in, ok := range map[string]bool{
		good:         true,
		good + good:  false,
		"x\n" + good: false, // nothing may stand before the key
		strings.Replace(good, "PUBLIC KEY", "PRIVATE KEY", 2): false,
		"": false,
		"-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----\n": false,
	} {
		if err := publicKeyPEM([]byte(in)); (err == nil) != ok {
			t.Errorf("publicKeyPEM(%.40q) = %v, want ok=%v", in, err, ok)
		}
	}
}

// passing returns a decision made by policy.Judge from one clean result.
func passing(t *testing.T, now time.Time) *policy.Decision {
	t.Helper()
	cfg, err := config.Parse([]byte("version: 1\n"))
	if err != nil {
		t.Fatal(err)
	}
	r := core.NewResult("trivy", core.StageArtifact)
	if err := r.Finalize([]string{"sca.vuln"}); err != nil {
		t.Fatal(err)
	}
	d := policy.Judge(policy.Input{Config: cfg, Results: []*core.Result{r}, Now: now})
	if d.Verdict != policy.VerdictPass {
		t.Fatalf("set-up: verdict %s %v", d.Verdict, d.Errors)
	}
	return d
}

func TestGateAllows(t *testing.T) {
	now := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)
	if err := GateAllows(passing(t, now), now, 0); err != nil {
		t.Fatalf("a fresh pass must allow signing: %v", err)
	}
	cases := map[string]func(d *policy.Decision) (*policy.Decision, time.Time){
		"nil": func(*policy.Decision) (*policy.Decision, time.Time) { return nil, now },
		"blocked": func(d *policy.Decision) (*policy.Decision, time.Time) {
			d.Verdict = policy.VerdictBlocked
			return d, now
		},
		"error":         func(d *policy.Decision) (*policy.Decision, time.Time) { d.Verdict = policy.VerdictError; return d, now },
		"unknown":       func(d *policy.Decision) (*policy.Decision, time.Time) { d.Verdict = "passed"; return d, now },
		"errors listed": func(d *policy.Decision) (*policy.Decision, time.Time) { d.Errors = []string{"x"}; return d, now },
		"other schema": func(d *policy.Decision) (*policy.Decision, time.Time) {
			d.Schema = "secgate.decision/v0"
			return d, now
		},
		"stale": func(d *policy.Decision) (*policy.Decision, time.Time) {
			return d, now.Add(DefaultDecisionMaxAge + time.Second)
		},
		"future":          func(d *policy.Decision) (*policy.Decision, time.Time) { return d, now.Add(-maxClockSkew - time.Second) },
		"no signing time": func(d *policy.Decision) (*policy.Decision, time.Time) { return d, time.Time{} },
		"no judged time":  func(d *policy.Decision) (*policy.Decision, time.Time) { d.JudgedAt = time.Time{}; return d, now },
		"pass with a blocking finding": func(d *policy.Decision) (*policy.Decision, time.Time) {
			d.Findings = append(d.Findings, policy.FindingDecision{Finding: core.Finding{ID: "CVE-1"}, Outcome: policy.OutcomeBlock})
			return d, now
		},
		"pass with an unknown outcome": func(d *policy.Decision) (*policy.Decision, time.Time) {
			d.Findings = append(d.Findings, policy.FindingDecision{Finding: core.Finding{ID: "x"}, Outcome: ""})
			return d, now
		},
		"pass with a blocking provider problem": func(d *policy.Decision) (*policy.Decision, time.Time) {
			d.ProviderProblems = append(d.ProviderProblems, policy.ProviderProblem{Provider: "trivy", Outcome: policy.OutcomeBlock})
			return d, now
		},
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			d, at := mutate(passing(t, now))
			if err := GateAllows(d, at, 0); !errors.Is(err, ErrGateNotPassed) {
				t.Fatalf("GateAllows = %v, want refusal", err)
			}
		})
	}
	// Controls: at the edges of the window, and with warnings only.
	d := passing(t, now)
	d.Findings = append(d.Findings, policy.FindingDecision{Finding: core.Finding{ID: "x"}, Outcome: policy.OutcomeWarn})
	d.ProviderProblems = append(d.ProviderProblems, policy.ProviderProblem{Provider: "x", Outcome: policy.OutcomeWarn})
	for _, at := range []time.Time{now.Add(DefaultDecisionMaxAge), now.Add(-maxClockSkew)} {
		if err := GateAllows(d, at, 0); err != nil {
			t.Fatalf("at %s: %v", at, err)
		}
	}
	// A blocked decision made by Judge itself.
	cfg, _ := config.Parse([]byte("version: 1\n"))
	r := core.NewResult("trivy", core.StageArtifact)
	r.Add(core.Finding{Check: "sca.vuln", ID: "CVE-2026-0001", Kind: core.KindVuln, Severity: core.SeverityHigh, Title: "x"})
	_ = r.Finalize([]string{"sca.vuln"})
	blocked := policy.Judge(policy.Input{Config: cfg, Results: []*core.Result{r}, Now: now})
	if err := GateAllows(blocked, now, 0); !errors.Is(err, ErrGateNotPassed) {
		t.Fatalf("a blocked decision allowed signing: %v", err)
	}
}

func TestSignRefusesBeforeRunningAnything(t *testing.T) {
	now := time.Now()
	work := t.TempDir()
	// A toolchain without any pinned tool: a request that got as far as looking for cosign says so.
	empty, err := toolchain.New(toolchain.Options{Pins: &pins.Set{}, CacheDir: t.TempDir(), Offline: true})
	if err != nil {
		t.Fatal(err)
	}
	defer empty.Close()
	base := SignRequest{Decision: passing(t, now), Now: now, Key: work + "/k.key", Tools: empty, WorkDir: work}
	reached := func() SignRequest { r := base; r.Decision = passing(t, now); r.Image = refA; return r }
	if _, err := Sign(context.Background(), reached()); err == nil || !strings.Contains(err.Error(), "고정 목록") {
		t.Fatalf("control: a valid request must get as far as the tool: %v", err)
	}
	cases := map[string]func(r *SignRequest){
		"blocked":        func(r *SignRequest) { r.Decision.Verdict = policy.VerdictBlocked; r.Image = refA },
		"nothing":        func(r *SignRequest) {},
		"both":           func(r *SignRequest) { r.Image = refA; r.Blob = work + "/b" },
		"tag":            func(r *SignRequest) { r.Image = "registry.example.invalid/app/api:v1" },
		"tag and digest": func(r *SignRequest) { r.Image = "registry.example.invalid/app/api:v1@" + digestA },
		"relative key":   func(r *SignRequest) { r.Image = refA; r.Key = "k.key" },
		"blob no bundle": func(r *SignRequest) { r.Blob = work + "/b" },
		"password no env": func(r *SignRequest) {
			r.Image = refA
			r.KeyPassword = "${SECGATE_TEST_UNSET_PASSWORD}"
			r.Resolver = config.NewResolver(nil)
		},
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			r := base
			r.Decision = passing(t, now)
			mutate(&r)
			_, err := Sign(context.Background(), r)
			if err == nil || strings.Contains(err.Error(), "고정 목록") {
				t.Fatalf("Sign did not refuse before looking for cosign: %v", err)
			}
			if name == "blocked" && !errors.Is(err, ErrGateNotPassed) {
				t.Fatalf("a blocked decision must be refused as such: %v", err)
			}
		})
	}
}
