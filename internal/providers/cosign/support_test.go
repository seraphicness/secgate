package cosign

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"strings"
	"sync"
	"testing"

	"github.com/seraphicness/secgate/internal/config"
	"github.com/seraphicness/secgate/internal/core"
	"github.com/seraphicness/secgate/internal/engine"
	"github.com/seraphicness/secgate/internal/providers/ptest"
	"github.com/seraphicness/secgate/internal/redact"
	"github.com/seraphicness/secgate/internal/toolchain"
)

// runEngine executes a provider through the real engine, like ptest.Run, with image subjects and a policy
// directory of the test's choosing.
func runEngine(t *testing.T, p engine.Provider, root, policyDir, cfg string, images ...engine.ImageSubject) []*core.Result {
	t.Helper()
	parsed, err := config.Parse([]byte(cfg))
	if err != nil {
		t.Fatal(err)
	}
	reg := engine.NewRegistry()
	reg.Register(p)
	red := redact.New()
	var logs bytes.Buffer
	runner := &engine.Runner{
		Registry: reg, Config: parsed, Root: root, PolicyDir: policyDir, OutDir: t.TempDir(), Images: images,
		Tools: ptest.Tools(t), Redactor: red, Resolver: config.NewResolver(red), Log: engine.NewLogger(&logs, red, true),
	}
	results, err := runner.Run(context.Background(), engine.Selection{Stage: core.StageArtifact})
	if err != nil {
		t.Fatalf("engine: %v\n%s", err, logs.String())
	}
	t.Cleanup(func() {
		if t.Failed() {
			t.Logf("provider log:\n%s", logs.String())
		}
	})
	return results
}

func runOne(t *testing.T, p engine.Provider, root, policyDir, cfg string, images ...engine.ImageSubject) *core.Result {
	t.Helper()
	results := runEngine(t, p, root, policyDir, cfg, images...)
	if len(results) != 1 {
		t.Fatalf("expected one result, got %d", len(results))
	}
	return results[0]
}

// fakeCall is what the provider asked of the stand-in for cosign.
type fakeCall struct {
	args   []string
	sealed bool
}

// fake stands in for cosign: answer decides the output for each call.
type fake struct {
	mu     sync.Mutex
	calls  []fakeCall
	answer func(args []string) *toolchain.Output
}

func (f *fake) run(_ context.Context, args []string, sealed bool) (*toolchain.Output, error) {
	f.mu.Lock()
	f.calls = append(f.calls, fakeCall{args: append([]string(nil), args...), sealed: sealed})
	f.mu.Unlock()
	return f.answer(args), nil
}

func has(args []string, prefix string) bool {
	for _, a := range args {
		if strings.HasPrefix(a, prefix) {
			return true
		}
	}
	return false
}

func last(args []string) string { return args[len(args)-1] }

// Outputs as cosign 3.1.7 printed them in runs (shortened where nothing depends on it).
const (
	digestA = "sha256:69b262024f30f0ca72c68f6dd38719fba32241c64055f3b97c6d66443fb2d2f7"
	digestB = "sha256:c5a42db95678d1e15536fc59300352b7b0f9a97031f3fc752acbfc5a5c3ca428"
)

func claimsFor(digest string) string {
	return "\n[{\"critical\":{\"identity\":{\"docker-reference\":\"registry.example.invalid/app/api@" + digest +
		"\"},\"image\":{\"docker-manifest-digest\":\"" + digest + "\"},\"type\":\"https://sigstore.dev/cosign/sign/v1\"},\"optional\":{}}]\n"
}

func ok(stdout string) *toolchain.Output {
	return &toolchain.Output{Stdout: []byte(stdout), Stderr: []byte("\nVerification for x --\nThe following checks were performed on each of these signatures:\n")}
}

func refused(code int, msg string) *toolchain.Output {
	return &toolchain.Output{ExitCode: code, Stderr: []byte("WARNING: Skipping tlog verification is an insecure practice\nError: " + msg + "\nerror during command execution: " + msg + "\n")}
}

const (
	msgMissing     = "no signatures found"
	msgWrongKey    = "no matching attestations: failed to verify signature: could not verify envelope: accepted signatures do not match threshold, Found: 0, Expected 1"
	msgWrongID     = "failed to verify certificate identity: no matching CertificateIdentity found, last error: expected SAN value \"a\", got \"b\""
	msgCert        = "failed to verify leaf certificate: leaf certificate verification failed"
	msgSCT         = "failed to verify signed certificate timestamp: only able to verify 0 SCT entries; unable to meet threshold of 1"
	msgTlog        = "no matching attestations: failed to verify log inclusion: not enough verified log entries from transparency log: 0 < 1"
	msgTampered    = "failed to verify signature: could not verify message: invalid signature when validating ASN.1 encoded signature"
	msgNetwork     = "Get \"https://127.0.0.1:1/v2/\": dial tcp 127.0.0.1:1: connectex: No connection could be made because the target machine actively refused it."
	msgNoPredicate = "none of the attestations matched the predicate type: https://slsa.dev/provenance/v1, found: https://sigstore.dev/cosign/sign/v1,https://spdx.dev/Document"
	msgNoAttest    = "no matching attestations: "
)

// publicKey returns a fresh PEM public key (throw-away, never used to sign).
func publicKey(t *testing.T) string {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(&k.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
}

// policyWithKey makes a policy directory holding one public key ("keys/release.pub") and an empty trusted root.
func policyWithKey(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	ptest.WriteFile(t, dir, "keys/release.pub", publicKey(t))
	ptest.WriteFile(t, dir, "trusted_root.json", `{"mediaType":"application/vnd.dev.sigstore.trustedroot+json;version=0.1"}`)
	return dir
}

// cfgKey is a configuration trusting the key of policyWithKey, with extra settings appended.
func cfgKey(extra string) string {
	return "version: 1\nproviders:\n  cosign:\n    trustedRoot: trusted_root.json\n    identities:\n      - key: keys/release.pub\n" + extra
}

func image(ref string) engine.ImageSubject { return engine.ImageSubject{Name: "api", Ref: ref} }

func engineImage(name, ref string) engine.ImageSubject {
	return engine.ImageSubject{Name: name, Ref: ref}
}
