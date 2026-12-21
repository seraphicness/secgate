package cosign

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"math/big"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/seraphicness/secgate/internal/config"
	"github.com/seraphicness/secgate/internal/core"
	"github.com/seraphicness/secgate/internal/providers/ptest"
	"github.com/seraphicness/secgate/internal/redact"
	"github.com/seraphicness/secgate/internal/toolchain"
)

// These tests run the pinned cosign 3.1.7 against a registry of their own (memRegistry on a free loopback
// port), against files and OCI layouts in temporary folders, and with keys and certificates made by the tests.
// Nothing is uploaded anywhere else: signing uses a signing configuration without services, and every
// command that needs no registry runs sealed.

const testPassword = "throwaway-test-password-1" // a test key's password, generated keys only

// realCosign runs the pinned cosign for set-up steps, sealed unless the registry is needed.
func realCosign(t *testing.T, dir string, sealed bool, env map[string]string, args ...string) *toolchain.Output {
	t.Helper()
	tools := ptest.Tools(t)
	tool, err := tools.Binary(context.Background(), toolName)
	if err != nil {
		t.Fatal(err)
	}
	e := map[string]string{"TUF_ROOT": filepath.Join(dir, "tuf"), "COSIGN_PASSWORD": ""}
	if sealed {
		s, err := tools.Sealed()
		if err != nil {
			t.Fatal(err)
		}
		for k, v := range s {
			e[k] = v
		}
	}
	for k, v := range env {
		e[k] = v
	}
	out, err := tools.Run(context.Background(), tool, toolchain.Cmd{Args: args, Dir: dir, Env: e})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func mustSucceed(t *testing.T, out *toolchain.Output) {
	t.Helper()
	if out.ExitCode != 0 {
		t.Fatalf("cosign exit %d:\n%s", out.ExitCode, out.Stderr)
	}
}

// keyPair makes a throw-away cosign key pair in a new folder and returns the paths of the private and the
// public key.
func keyPair(t *testing.T, password string) (string, string) {
	t.Helper()
	dir := t.TempDir()
	mustSucceed(t, realCosign(t, dir, true, map[string]string{"COSIGN_PASSWORD": password}, "generate-key-pair", "--output-key-prefix=k"))
	return filepath.Join(dir, "k.key"), filepath.Join(dir, "k.pub")
}

func readFile(t *testing.T, p string) string {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// signImage signs through the package's own Sign, behind a passing gate decision.
func signImage(t *testing.T, key, ref string) {
	t.Helper()
	t.Setenv("SECGATE_TEST_COSIGN_PASSWORD", testPassword)
	now := time.Now()
	red := redact.New()
	_, err := Sign(context.Background(), SignRequest{
		Decision: passing(t, now), Now: now, Image: ref, Key: key,
		KeyPassword: "${SECGATE_TEST_COSIGN_PASSWORD}", Resolver: config.NewResolver(red),
		Tools: ptest.Tools(t), WorkDir: t.TempDir(),
	})
	if err != nil {
		t.Fatal(err)
	}
}

type world struct {
	reg                *memRegistry
	addr               string
	signed, unsigned   string // references by digest
	foreign            string // signed by another key
	key, pub, otherKey string
	policy             string
}

func newWorld(t *testing.T) *world {
	t.Helper()
	ptest.Integration(t)
	w := &world{reg: newMemRegistry()}
	w.addr = w.reg.serve(t)
	w.signed = w.addr + "/app/api@" + w.reg.pushImage("app/api", "v1", "signed")
	w.unsigned = w.addr + "/app/api@" + w.reg.pushImage("app/api", "v2", "unsigned")
	w.foreign = w.addr + "/app/api@" + w.reg.pushImage("app/api", "v3", "foreign")
	w.key, w.pub = keyPair(t, testPassword)
	w.otherKey, _ = keyPair(t, testPassword)
	signImage(t, w.key, w.signed)
	signImage(t, w.otherKey, w.foreign)
	w.policy = t.TempDir()
	ptest.WriteFile(t, w.policy, "keys/release.pub", readFile(t, w.pub))
	ptest.WriteFile(t, w.policy, "trusted_root.json", `{"mediaType":"application/vnd.dev.sigstore.trustedroot+json;version=0.1"}`)
	return w
}

const noTlog = "    requireTlog: false\n"

func TestIntegrationImages(t *testing.T) {
	w := newWorld(t)
	p := New()
	run := func(cfg, ref string) *core.Result {
		return runOne(t, p, t.TempDir(), w.policy, cfgKey(cfg), image(ref))
	}

	res := run(noTlog, w.signed)
	ptest.MustBeClean(t, res)
	if res.Tool == nil || res.Tool.Version != "3.1.7" {
		t.Fatalf("tool: %+v", res.Tool)
	}
	ptest.MustFind(t, run(noTlog, w.unsigned), "signature.missing", "app/api")
	ptest.MustFind(t, run(noTlog, w.foreign), "signature.untrusted", "app/api")

	// By tag: reported, and verified for what the tag points at.
	res = run(noTlog, w.addr+"/app/api:v1")
	ptest.MustBeOK(t, res)
	ptest.MustFind(t, res, "image.ref-not-digest", "app/api:v1")
	if len(res.Findings) != 1 {
		t.Fatalf("findings: %v", ptest.Listing(res))
	}
	res = run(noTlog, w.addr+"/app/api:v2")
	ptest.MustFind(t, res, "signature.missing", "app/api:v2")

	// A transparency-log entry is required by default, and the key signature has none.
	ptest.MustFind(t, run("", w.signed), "signature.tlog", "app/api")

	// The registry cannot be reached: an error, never a pass or a mere finding.
	ptest.MustFail(t, run(noTlog, "127.0.0.1:1/app/api@"+strings.SplitN(w.signed, "@", 2)[1]), "알 수 없는 이유")
}

func TestIntegrationAttestations(t *testing.T) {
	w := newWorld(t)
	dir := t.TempDir()
	ptest.WriteFile(t, dir, "sbom.json", `{"spdxVersion":"SPDX-2.3","name":"synthetic"}`)
	ptest.WriteFile(t, dir, "sc.json", emptySigningConfig)
	mustSucceed(t, realCosign(t, dir, false, map[string]string{"COSIGN_PASSWORD": testPassword},
		"attest", "--key="+w.key, "--signing-config=sc.json", "--yes=true", "--type=spdxjson", "--predicate=sbom.json", w.signed))
	run := func(cfg, ref string) *core.Result {
		return runOne(t, New(), t.TempDir(), w.policy, cfgKey(noTlog+cfg), image(ref))
	}

	ptest.MustBeClean(t, run("    attestations: ["+spdx+"]\n", w.signed))
	res := run("    attestations: [https://slsa.dev/provenance/v1]\n", w.signed)
	ptest.MustFind(t, res, "attestation.missing", "app/api")
	if ptest.CheckStatus(res, SignatureCheck.ID) != core.CheckPass {
		t.Fatal("the signature verified")
	}
	ptest.MustFind(t, run("    attestations: ["+spdx+"]\n", w.unsigned), "attestation.missing", "app/api")
}

func TestIntegrationBlobs(t *testing.T) {
	ptest.Integration(t)
	key, pub := keyPair(t, "")
	_, otherPub := keyPair(t, "")
	root := t.TempDir()
	ptest.WriteFile(t, root, "dist/app.tar", "release content")
	now := time.Now()
	signed, err := Sign(context.Background(), SignRequest{
		Decision: passing(t, now), Now: now, Key: key, Tools: ptest.Tools(t), WorkDir: t.TempDir(),
		Blob: filepath.Join(root, "dist", "app.tar"), BundleOut: filepath.Join(root, "dist", "app.tar.sigstore.json"),
	})
	if err != nil {
		t.Fatal(err)
	}
	if signed.Bundle == "" || signed.Tool != "3.1.7" {
		t.Fatalf("signed: %+v", signed)
	}
	policy := t.TempDir()
	ptest.WriteFile(t, policy, "keys/release.pub", readFile(t, pub))
	ptest.WriteFile(t, policy, "keys/other.pub", readFile(t, otherPub))
	cfg := func(key string) string {
		return "version: 1\nproviders:\n  cosign:\n    requireTlog: false\n    identities: [{key: " + key + "}]\n" +
			"    blobs:\n      - {path: dist/app.tar, bundle: dist/app.tar.sigstore.json}\n"
	}
	ptest.MustBeClean(t, runOne(t, New(), root, policy, cfg("keys/release.pub")))
	ptest.MustFind(t, runOne(t, New(), root, policy, cfg("keys/other.pub")), "signature.untrusted", "dist/app.tar")
	ptest.WriteFile(t, root, "dist/app.tar", "release content, changed")
	ptest.MustFind(t, runOne(t, New(), root, policy, cfg("keys/release.pub")), "signature.untrusted", "dist/app.tar")
	// Required transparency-log entry, against a trusted root without logs.
	ptest.WriteFile(t, root, "dist/app.tar", "release content")
	ptest.WriteFile(t, policy, "root.json", `{"mediaType":"application/vnd.dev.sigstore.trustedroot+json;version=0.1"}`)
	res := runOne(t, New(), root, policy, strings.Replace(cfg("keys/release.pub"), "requireTlog: false", "trustedRoot: root.json", 1))
	ptest.MustFind(t, res, "signature.tlog", "dist/app.tar")
	// A required timestamp, which a key signature without a timestamp authority does not have.
	res = runOne(t, New(), root, policy, strings.Replace(cfg("keys/release.pub"), "requireTlog: false", "requireTlog: false\n    requireTimestamp: true\n    trustedRoot: root.json", 1))
	ptest.MustFind(t, res, "signature.timestamp", "dist/app.tar")
	// A keyless policy does not accept a key signature.
	res = runOne(t, New(), root, policy, "version: 1\nproviders:\n  cosign:\n    trustedRoot: root.json\n    requireTlog: false\n    requireSct: false\n"+
		"    identities: [{certificateIdentity: 'https://ci.example.invalid/x', oidcIssuer: 'https://issuer.example.invalid'}]\n"+
		"    blobs: [{path: dist/app.tar, bundle: dist/app.tar.sigstore.json}]\n")
	ptest.MustFind(t, res, "signature.untrusted", "dist/app.tar")
}

func TestIntegrationLayout(t *testing.T) {
	w := newWorld(t)
	root := t.TempDir()
	mustSucceed(t, realCosign(t, root, false, nil, "save", "--dir=signed", w.signed))
	mustSucceed(t, realCosign(t, root, false, nil, "save", "--dir=unsigned", w.unsigned))
	layout := func(dir, ref string) string {
		return noTlog + "    layouts:\n      - {path: " + dir + ", digest: " + strings.SplitN(ref, "@", 2)[1] + "}\n"
	}
	ptest.MustBeClean(t, runOne(t, New(), root, w.policy, cfgKey(layout("signed", w.signed))))
	ptest.MustFind(t, runOne(t, New(), root, w.policy, cfgKey(layout("unsigned", w.unsigned))), "signature.missing", "unsigned")
	// The configuration pins another digest than the layout holds.
	ptest.MustFail(t, runOne(t, New(), root, w.policy, cfgKey(layout("signed", w.unsigned))), "다른 다이제스트")
}

// certificates is a private certificate authority with leaf certificates carrying the Fulcio extensions, and
// the trusted root naming the authority.
type certificates struct {
	dir string
}

const (
	testIdentity = "https://ci.example.invalid/release@refs/heads/main"
	testIssuer   = "https://issuer.example.invalid"
)

func makeCA(t *testing.T, dir, name string) (*x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name, Organization: []string{"test"}},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	ptest.WriteFile(t, dir, name+".pem", string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})))
	c, _ := x509.ParseCertificate(der)
	return c, k
}

func makeLeaf(t *testing.T, dir, name string, parent *x509.Certificate, parentKey *ecdsa.PrivateKey, notBefore, notAfter time.Time) {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	issuerV2, _ := asn1.Marshal(asn1.RawValue{Tag: asn1.TagUTF8String, Bytes: []byte(testIssuer)})
	u, _ := url.Parse(testIdentity)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), NotBefore: notBefore, NotAfter: notAfter,
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning}, URIs: []*url.URL{u},
		ExtraExtensions: []pkix.Extension{
			{Id: asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 1}, Value: []byte(testIssuer)},
			{Id: asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 8}, Value: issuerV2},
		}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, &k.PublicKey, parentKey)
	if err != nil {
		t.Fatal(err)
	}
	ptest.WriteFile(t, dir, name+".crt", string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})))
	kd, _ := x509.MarshalPKCS8PrivateKey(k)
	ptest.WriteFile(t, dir, name+".pem", string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kd})))
	// cosign signs with its own key format only.
	mustSucceed(t, realCosign(t, dir, true, nil, "import-key-pair", "--key="+name+".pem", "--output-key-prefix="+name))
}

func TestIntegrationKeyless(t *testing.T) {
	ptest.Integration(t)
	dir := t.TempDir()
	ca, caKey := makeCA(t, dir, "ca")
	other, otherKey := makeCA(t, dir, "otherca")
	now := time.Now()
	makeLeaf(t, dir, "good", ca, caKey, now.Add(-time.Minute), now.Add(time.Hour))
	makeLeaf(t, dir, "expired", ca, caKey, now.Add(-2*time.Hour), now.Add(-time.Hour))
	makeLeaf(t, dir, "untrusted", other, otherKey, now.Add(-time.Minute), now.Add(time.Hour))
	mustSucceed(t, realCosign(t, dir, true, nil, "trusted-root", "create",
		"--fulcio=url=https://fulcio.example.invalid,certificate-chain=ca.pem", "--out=trusted_root.json"))
	ptest.WriteFile(t, dir, "sc.json", emptySigningConfig)

	root := t.TempDir()
	for _, name := range []string{"good", "expired", "untrusted"} {
		ptest.WriteFile(t, root, name+"/app.tar", "release content")
		mustSucceed(t, realCosign(t, dir, true, nil, "sign-blob", "--key="+name+".key", "--certificate="+name+".crt",
			"--signing-config=sc.json", "--yes=true", "--bundle="+filepath.Join(root, name, "bundle.json"), filepath.Join(root, name, "app.tar")))
	}
	policy := t.TempDir()
	ptest.WriteFile(t, policy, "trusted_root.json", readFile(t, filepath.Join(dir, "trusted_root.json")))
	cfg := func(name, ident, issuer, extra string) string {
		return "version: 1\nproviders:\n  cosign:\n    trustedRoot: trusted_root.json\n    requireTlog: false\n" + extra +
			"    identities: [{certificateIdentity: '" + ident + "', oidcIssuer: '" + issuer + "'}]\n" +
			"    blobs: [{path: " + name + "/app.tar, bundle: " + name + "/bundle.json}]\n"
	}
	sctOff := "    requireSct: false\n"
	ptest.MustBeClean(t, runOne(t, New(), root, policy, cfg("good", testIdentity, testIssuer, sctOff)))
	ptest.MustFind(t, runOne(t, New(), root, policy, cfg("good", testIdentity+"x", testIssuer, sctOff)), "signature.untrusted", "good")
	ptest.MustFind(t, runOne(t, New(), root, policy, cfg("good", testIdentity, "https://other.example.invalid", sctOff)), "signature.untrusted", "good")
	ptest.MustFind(t, runOne(t, New(), root, policy, cfg("expired", testIdentity, testIssuer, sctOff)), "signature.certificate", "expired")
	ptest.MustFind(t, runOne(t, New(), root, policy, cfg("untrusted", testIdentity, testIssuer, sctOff)), "signature.certificate", "untrusted")
	// The SCT is required unless switched off, and these certificates carry none.
	ptest.MustFind(t, runOne(t, New(), root, policy, cfg("good", testIdentity, testIssuer, "")), "signature.certificate", "good")
	// A key-pinned policy does not accept a certificate signature.
	ptest.WriteFile(t, policy, "keys/release.pub", publicKey(t))
	res := runOne(t, New(), root, policy, "version: 1\nproviders:\n  cosign:\n    requireTlog: false\n    identities: [{key: keys/release.pub}]\n    blobs: [{path: good/app.tar, bundle: good/bundle.json}]\n")
	ptest.MustFind(t, res, "signature.untrusted", "good")
}

// TestIntegrationPasswordStaysSecret signs with a wrong password and checks that neither password appears in
// what Sign returns.
func TestIntegrationPasswordStaysSecret(t *testing.T) {
	ptest.Integration(t)
	key, _ := keyPair(t, testPassword)
	const wrong = "wrong-throwaway-password-2"
	t.Setenv("SECGATE_TEST_COSIGN_PASSWORD", wrong)
	now := time.Now()
	ptest.WriteFile(t, filepath.Dir(key), "blob", "x")
	_, err := Sign(context.Background(), SignRequest{
		Decision: passing(t, now), Now: now, Key: key, KeyPassword: "${SECGATE_TEST_COSIGN_PASSWORD}",
		Resolver: config.NewResolver(redact.New()), Tools: ptest.Tools(t), WorkDir: t.TempDir(),
		Blob: filepath.Join(filepath.Dir(key), "blob"), BundleOut: filepath.Join(filepath.Dir(key), "blob.bundle"),
	})
	if err == nil {
		t.Fatal("signing with a wrong password succeeded")
	}
	if strings.Contains(err.Error(), wrong) || strings.Contains(err.Error(), testPassword) {
		t.Fatalf("a password appears in the error: %v", err)
	}
}

// TestKnownGaps pins down what the provider does not examine. Each case has a control that shows the test
// would notice if the limit went away.
func TestKnownGaps(t *testing.T) {
	w := newWorld(t)

	t.Run("attestation content is not judged", func(t *testing.T) {
		dir := t.TempDir()
		ptest.WriteFile(t, dir, "junk.json", `{"not":"an SBOM at all"}`)
		ptest.WriteFile(t, dir, "sc.json", emptySigningConfig)
		mustSucceed(t, realCosign(t, dir, false, map[string]string{"COSIGN_PASSWORD": testPassword},
			"attest", "--key="+w.key, "--signing-config=sc.json", "--yes=true", "--type=spdxjson", "--predicate=junk.json", w.signed))
		cfg := cfgKey(noTlog + "    attestations: [" + spdx + "]\n")
		ptest.MustBeClean(t, runOne(t, New(), t.TempDir(), w.policy, cfg, image(w.signed)))
		// Control: without any attestation the requirement is noticed.
		ptest.MustFind(t, runOne(t, New(), t.TempDir(), w.policy, cfg, image(w.unsigned)), "attestation.missing", "")
	})

	t.Run("registries that need credentials are an error", func(t *testing.T) {
		private := newMemRegistry()
		addr := private.serve(t)
		ref := addr + "/app/api@" + private.pushImage("app/api", "v1", "private")
		ptest.MustBeClean(t, runOne(t, New(), t.TempDir(), w.policy, cfgKey(noTlog), image(w.signed)))
		private.requireAuth = true
		ptest.MustFail(t, runOne(t, New(), t.TempDir(), w.policy, cfgKey(noTlog), image(ref)), "알 수 없는 이유")
		// Control: the same registry without the demand is reached and answers (here: unsigned).
		private.requireAuth = false
		ptest.MustFind(t, runOne(t, New(), t.TempDir(), w.policy, cfgKey(noTlog), image(ref)), "signature.missing", "")
	})

	t.Run("a tag is verified for what it points at now", func(t *testing.T) {
		res := runOne(t, New(), t.TempDir(), w.policy, cfgKey(noTlog), image(w.addr+"/app/api:v1"))
		ptest.MustFind(t, res, "image.ref-not-digest", "")
		if ptest.CheckStatus(res, SignatureCheck.ID) != core.CheckFail {
			t.Fatal("a tag reference must not let the check pass")
		}
		// Control: the same image by digest passes.
		ptest.MustBeClean(t, runOne(t, New(), t.TempDir(), w.policy, cfgKey(noTlog), image(w.signed)))
	})
}
