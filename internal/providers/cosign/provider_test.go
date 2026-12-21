package cosign

import (
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/seraphicness/secgate/internal/core"
	"github.com/seraphicness/secgate/internal/providers/ptest"
	"github.com/seraphicness/secgate/internal/toolchain"
)

const refA = "registry.example.invalid/app/api@" + digestA

func TestImageOutcomes(t *testing.T) {
	cases := []struct {
		name   string
		out    *toolchain.Output
		wantID string // finding id; "" for a pass
		errSub string // the run fails with this in its reason
	}{
		{"verified", ok(claimsFor(digestA)), "", ""},
		{"unsigned", refused(10, msgMissing), "signature.missing", ""},
		{"wrong key", refused(1, msgWrongKey), "signature.untrusted", ""},
		{"wrong identity", refused(1, msgWrongID), "signature.untrusted", ""},
		{"tampered", refused(1, msgTampered), "signature.untrusted", ""},
		{"expired or untrusted certificate", refused(1, msgCert), "signature.certificate", ""},
		{"no sct", refused(1, msgSCT), "signature.certificate", ""},
		{"no tlog entry", refused(1, msgTlog), "signature.tlog", ""},
		{"registry unreachable", refused(1, msgNetwork), "", "알 수 없는 이유"},
		{"unknown exit code", refused(2, msgWrongKey), "", "종료 코드"},
		{"missing with exit 1", refused(1, msgMissing), "", "맞지 않아요"},
		{"other refusal with exit 10", refused(10, msgWrongKey), "", "맞지 않아요"},
		{"no error line", &toolchain.Output{ExitCode: 1, Stderr: []byte("boom\n")}, "", "오류 내용이 없어요"},
		{"success for another digest", ok(claimsFor(digestB)), "", "다른 다이제스트"},
		{"success without claims", ok("\n[]\n"), "", "하나도"},
		{"success with garbage", ok("Verified OK\n"), "", "읽지 못했어요"},
		{"success truncated", &toolchain.Output{Stdout: []byte(claimsFor(digestA)), StdoutTruncated: true}, "", "잘렸어요"},
		{"predicate message on a signature", refused(1, msgNoPredicate), "", "알 수 없는 이유"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := &fake{answer: func([]string) *toolchain.Output { return c.out }}
			res := runOne(t, provider{run: f.run}, t.TempDir(), policyWithKey(t), cfgKey(""), image(refA))
			if c.errSub != "" {
				ptest.MustFail(t, res, c.errSub)
				return
			}
			ptest.MustBeOK(t, res)
			if c.wantID == "" {
				ptest.MustBeClean(t, res)
				if got := ptest.CheckStatus(res, SignatureCheck.ID); got != core.CheckPass {
					t.Fatalf("signature check %s, want pass", got)
				}
				return
			}
			ptest.MustFind(t, res, c.wantID, "registry.example.invalid/app/api")
			if got := ptest.CheckStatus(res, SignatureCheck.ID); got != core.CheckFail {
				t.Fatalf("signature check %s, want fail", got)
			}
			if len(res.Findings) != 1 {
				t.Fatalf("want exactly one finding, got %v", ptest.Listing(res))
			}
		})
	}
}

func TestImageArguments(t *testing.T) {
	f := &fake{answer: func([]string) *toolchain.Output { return ok(claimsFor(digestA)) }}
	res := runOne(t, provider{run: f.run}, t.TempDir(), policyWithKey(t), cfgKey(""), image("registry.example.invalid/app/api:v1@"+digestA))
	ptest.MustBeClean(t, res)
	if len(f.calls) != 1 {
		t.Fatalf("calls: %v", f.calls)
	}
	c := f.calls[0]
	if c.sealed {
		t.Fatal("an image verification needs the registry and must not be sealed")
	}
	if last(c.args) != refA {
		t.Fatalf("cosign was asked about %q, want the reference pinned by digest without its tag", last(c.args))
	}
	for _, want := range []string{"verify", "--output=json", "--rekor-threshold=1", "--timestamp-threshold=0", "--key=", "--trusted-root="} {
		if !has(c.args, want) {
			t.Fatalf("argument %q missing: %v", want, c.args)
		}
	}
	for _, never := range []string{"--certificate-identity-regexp", "--certificate-oidc-issuer-regexp", "--insecure-ignore-sct", "--allow-insecure-registry", "--allow-http-registry"} {
		if has(c.args, never) {
			t.Fatalf("argument %q must not be given: %v", never, c.args)
		}
	}
}

func TestTagIsReportedAndVerified(t *testing.T) {
	f := &fake{answer: func([]string) *toolchain.Output { return ok(claimsFor(digestA)) }}
	res := runOne(t, provider{run: f.run}, t.TempDir(), policyWithKey(t), cfgKey(""), image("registry.example.invalid/app/api:v1"))
	ptest.MustBeOK(t, res)
	fd := ptest.MustFind(t, res, "image.ref-not-digest", "app/api:v1")
	if fd.Severity != core.SeverityHigh {
		t.Fatalf("severity %s", fd.Severity)
	}
	if len(res.Findings) != 1 {
		t.Fatalf("findings: %v", ptest.Listing(res))
	}
	if !strings.Contains(strings.Join(res.Notes, "\n"), digestA) {
		t.Fatalf("the resolved digest is not named: %v", res.Notes)
	}
	// Control: the same image named by digest gives no such finding.
	res = runOne(t, provider{run: f.run}, t.TempDir(), policyWithKey(t), cfgKey(""), image(refA))
	ptest.MustBeClean(t, res)
}

func TestTagWithDivergingSignatures(t *testing.T) {
	f := &fake{answer: func([]string) *toolchain.Output {
		return ok("\n" + strings.TrimSuffix(strings.TrimSpace(claimsFor(digestA)), "]") + "," + strings.TrimPrefix(strings.TrimSpace(claimsFor(digestB)), "[") + "\n")
	}}
	res := runOne(t, provider{run: f.run}, t.TempDir(), policyWithKey(t), cfgKey(""), image("registry.example.invalid/app/api:v1"))
	ptest.MustFail(t, res, "서로 다른 다이제스트")
}

func TestBadReferenceIsAnError(t *testing.T) {
	f := &fake{answer: func([]string) *toolchain.Output { return ok(claimsFor(digestA)) }}
	for _, ref := range []string{"app/api:v1", "registry.example.invalid/app/api@sha512:00", "registry.example.invalid/App/api", ""} {
		res := runOne(t, provider{run: f.run}, t.TempDir(), policyWithKey(t), cfgKey(""), image(ref))
		ptest.MustFail(t, res, "참조")
	}
	if len(f.calls) != 0 {
		t.Fatalf("cosign must not run for a bad reference: %v", f.calls)
	}
}

func TestAnyIdentitySuffices(t *testing.T) {
	policy := policyWithKey(t)
	ptest.WriteFile(t, policy, "keys/second.pub", publicKey(t))
	cfg := cfgKey("      - key: keys/second.pub\n")
	second := func(args []string) bool {
		for _, a := range args {
			if strings.HasPrefix(a, "--key=") && strings.HasSuffix(a, "key-1.pub") {
				return true
			}
		}
		return false
	}
	f := &fake{answer: func(args []string) *toolchain.Output {
		if second(args) {
			return ok(claimsFor(digestA))
		}
		return refused(1, msgWrongKey)
	}}
	ptest.MustBeClean(t, runOne(t, provider{run: f.run}, t.TempDir(), policy, cfg, image(refA)))
	// One identity verifies although the other one's run failed: still verified.
	f = &fake{answer: func(args []string) *toolchain.Output {
		if second(args) {
			return ok(claimsFor(digestA))
		}
		return refused(1, msgNetwork)
	}}
	ptest.MustBeClean(t, runOne(t, provider{run: f.run}, t.TempDir(), policy, cfg, image(refA)))
	// Neither verifies, one for an unknown reason: an error, not a finding alone.
	f = &fake{answer: func(args []string) *toolchain.Output {
		if second(args) {
			return refused(1, msgWrongKey)
		}
		return refused(1, msgNetwork)
	}}
	ptest.MustFail(t, runOne(t, provider{run: f.run}, t.TempDir(), policy, cfg, image(refA)), "알 수 없는 이유")
	// Both refuse for known reasons: one finding, naming the more telling reason and both identities.
	f = &fake{answer: func(args []string) *toolchain.Output {
		if second(args) {
			return refused(1, msgTlog)
		}
		return refused(1, msgWrongKey)
	}}
	res := runOne(t, provider{run: f.run}, t.TempDir(), policy, cfg, image(refA))
	fd := ptest.MustFind(t, res, "signature.tlog", "")
	if !strings.Contains(fd.Evidence, "keys/release.pub") || !strings.Contains(fd.Evidence, "keys/second.pub") {
		t.Fatalf("evidence does not name both identities: %q", fd.Evidence)
	}
}

func TestKeylessArguments(t *testing.T) {
	policy := policyWithKey(t)
	cfg := "version: 1\nproviders:\n  cosign:\n    trustedRoot: trusted_root.json\n    requireSct: false\n    requireTlog: false\n    identities:\n" +
		"      - certificateIdentity: https://ci.example.invalid/release@refs/heads/main\n        oidcIssuer: https://issuer.example.invalid\n"
	f := &fake{answer: func([]string) *toolchain.Output { return ok(claimsFor(digestA)) }}
	res := runOne(t, provider{run: f.run}, t.TempDir(), policy, cfg, image(refA))
	ptest.MustBeClean(t, res)
	args := f.calls[0].args
	for _, want := range []string{
		"--certificate-identity=https://ci.example.invalid/release@refs/heads/main",
		"--certificate-oidc-issuer=https://issuer.example.invalid",
		"--insecure-ignore-sct=true", "--rekor-threshold=0",
	} {
		if !has(args, want) {
			t.Fatalf("argument %q missing: %v", want, args)
		}
	}
	if has(args, "--key=") {
		t.Fatalf("a keyless identity must not pass a key: %v", args)
	}
	if len(res.Notes) == 0 || !strings.Contains(res.Notes[0], "requireTlog") {
		t.Fatalf("a run without transparency log must say so: %v", res.Notes)
	}
}

func statementLine(predicate, digest string) string {
	payload := `{"_type":"https://in-toto.io/Statement/v0.1","subject":[{"name":"registry.example.invalid/app/api","digest":{"sha256":"` +
		strings.TrimPrefix(digest, "sha256:") + `"}}],"predicateType":"` + predicate + `","predicate":{"name":"x"}}`
	return `{"payload":"` + base64.StdEncoding.EncodeToString([]byte(payload)) + `","payloadType":"application/vnd.in-toto+json","signatures":[{"sig":"MEUCIQ"}]}` + "\n"
}

const spdx = "https://spdx.dev/Document"

func TestAttestations(t *testing.T) {
	cases := []struct {
		name   string
		out    *toolchain.Output
		wantID string
		errSub string
	}{
		{"present", ok(statementLine(spdx, digestA)), "", ""},
		{"none of the type", refused(1, msgNoPredicate), "attestation.missing", ""},
		{"none at all", refused(1, msgNoAttest), "attestation.missing", ""},
		{"by another key", refused(1, msgWrongKey), "attestation.missing", ""},
		{"no tlog", refused(1, msgTlog), "signature.tlog", ""},
		{"about another digest", ok(statementLine(spdx, digestB)), "attestation.missing", ""},
		{"another type printed", ok(statementLine("https://slsa.dev/provenance/v1", digestA)), "", "다른 종류"},
		{"registry unreachable", refused(1, msgNetwork), "", "알 수 없는 이유"},
		{"garbage", ok("{\"payload\":1}\n"), "", "읽지 못했어요"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := &fake{answer: func(args []string) *toolchain.Output {
				if args[0] == "verify-attestation" {
					return c.out
				}
				return ok(claimsFor(digestA))
			}}
			res := runOne(t, provider{run: f.run}, t.TempDir(), policyWithKey(t), cfgKey("    attestations: ["+spdx+"]\n"), image(refA))
			if c.errSub != "" {
				ptest.MustFail(t, res, c.errSub)
				return
			}
			if c.wantID == "" {
				ptest.MustBeClean(t, res)
				if ptest.CheckStatus(res, AttestationCheck.ID) != core.CheckPass {
					t.Fatalf("attestation check: %s", ptest.CheckStatus(res, AttestationCheck.ID))
				}
				return
			}
			fd := ptest.MustFind(t, res, c.wantID, "")
			if fd.Check != AttestationCheck.ID {
				t.Fatalf("filed under %s", fd.Check)
			}
			if ptest.CheckStatus(res, SignatureCheck.ID) != core.CheckPass {
				t.Fatal("the signature itself verified; its check must pass")
			}
		})
	}
}

func TestAttestationNotApplicableWithoutRequirement(t *testing.T) {
	f := &fake{answer: func([]string) *toolchain.Output { return ok(claimsFor(digestA)) }}
	res := runOne(t, provider{run: f.run}, t.TempDir(), policyWithKey(t), cfgKey(""), image(refA))
	if got := ptest.CheckStatus(res, AttestationCheck.ID); got != core.CheckNotApplicable {
		t.Fatalf("attestation check %s, want not_applicable", got)
	}
	for _, c := range f.calls {
		if c.args[0] == "verify-attestation" {
			t.Fatal("no attestation is required; none must be asked for")
		}
	}
}

func TestBlobs(t *testing.T) {
	root := t.TempDir()
	ptest.WriteFile(t, root, "dist/app.tar", "content")
	ptest.WriteFile(t, root, "dist/app.tar.sigstore.json", "{}")
	cfg := cfgKey("    blobs:\n      - {path: dist/app.tar, bundle: dist/app.tar.sigstore.json}\n")
	verified := &toolchain.Output{Stderr: []byte("WARNING: x\nVerified OK\n")}
	cases := []struct {
		name   string
		out    *toolchain.Output
		wantID string
		errSub string
	}{
		{"verified", verified, "", ""},
		{"tampered", refused(1, msgTampered), "signature.untrusted", ""},
		{"exit 0 without Verified OK", &toolchain.Output{Stderr: []byte("WARNING: x\n")}, "", "Verified OK"},
		{"exit 0 with stdout", &toolchain.Output{Stdout: []byte("x"), Stderr: []byte("Verified OK\n")}, "", "Verified OK"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := &fake{answer: func([]string) *toolchain.Output { return c.out }}
			res := runOne(t, provider{run: f.run}, root, policyWithKey(t), cfg)
			if c.errSub != "" {
				ptest.MustFail(t, res, c.errSub)
				return
			}
			if !f.calls[0].sealed || f.calls[0].args[0] != "verify-blob" || !has(f.calls[0].args, "--bundle=") {
				t.Fatalf("call: %+v", f.calls[0])
			}
			if c.wantID == "" {
				ptest.MustBeClean(t, res)
				return
			}
			ptest.MustFind(t, res, c.wantID, "dist/app.tar")
		})
	}
}

func TestBlobProblems(t *testing.T) {
	f := &fake{answer: func([]string) *toolchain.Output { return &toolchain.Output{Stderr: []byte("Verified OK\n")} }}
	cfg := cfgKey("    blobs:\n      - {path: dist/app.tar, bundle: dist/app.tar.sigstore.json}\n")

	root := t.TempDir()
	ptest.WriteFile(t, root, "dist/app.tar", "content")
	res := runOne(t, provider{run: f.run}, root, policyWithKey(t), cfg)
	ptest.MustFind(t, res, "signature.missing", "dist/app.tar")

	root = t.TempDir()
	res = runOne(t, provider{run: f.run}, root, policyWithKey(t), cfg)
	fd := ptest.MustFind(t, res, "gap.subject", "dist/app.tar")
	if fd.Kind != core.KindGap {
		t.Fatalf("kind %s", fd.Kind)
	}
	if len(f.calls) != 0 {
		t.Fatalf("cosign ran for files that were not there: %v", f.calls)
	}

	// Attestations are required, and a file's are not examined: a gap.
	root = t.TempDir()
	ptest.WriteFile(t, root, "dist/app.tar", "content")
	ptest.WriteFile(t, root, "dist/app.tar.sigstore.json", "{}")
	res = runOne(t, provider{run: f.run}, root, policyWithKey(t), cfg+"    attestations: ["+spdx+"]\n")
	fd = ptest.MustFind(t, res, "gap.attestation-blob", "dist/app.tar")
	if fd.Check != AttestationCheck.ID {
		t.Fatalf("check %s", fd.Check)
	}
}

func TestLayout(t *testing.T) {
	root := t.TempDir()
	ptest.WriteFile(t, root, "out/oci/oci-layout", `{"imageLayoutVersion":"1.0.0"}`)
	ptest.WriteFile(t, root, "out/oci/index.json", `{}`)
	ptest.WriteFile(t, root, "out/oci/blobs/sha256/"+strings.TrimPrefix(digestA, "sha256:"), "{}")
	ptest.WriteFile(t, root, "out/oci/unrelated.txt", "not copied")
	cfg := cfgKey("    layouts:\n      - {path: out/oci, digest: " + digestA + "}\n")
	f := &fake{answer: func([]string) *toolchain.Output { return ok(claimsFor(digestA)) }}
	res := runOne(t, provider{run: f.run}, root, policyWithKey(t), cfg)
	ptest.MustBeClean(t, res)
	c := f.calls[0]
	if !c.sealed || !has(c.args, "--local-image=true") {
		t.Fatalf("call: %+v", c)
	}
	// The layout says it is another image than the configuration pins.
	f = &fake{answer: func([]string) *toolchain.Output { return ok(claimsFor(digestB)) }}
	ptest.MustFail(t, runOne(t, provider{run: f.run}, root, policyWithKey(t), cfg), "다른 다이제스트")
	// A layout with blobs but without its index is a gap.
	root3 := t.TempDir()
	ptest.WriteFile(t, root3, "out/oci/oci-layout", `{}`)
	ptest.WriteFile(t, root3, "out/oci/blobs/sha256/"+strings.TrimPrefix(digestA, "sha256:"), "{}")
	ptest.MustFind(t, runOne(t, provider{run: f.run}, root3, policyWithKey(t), cfg), "gap.subject", "out/oci")
	// A layout without its index is a gap.
	root2 := t.TempDir()
	ptest.WriteFile(t, root2, "out/oci/oci-layout", `{}`)
	res = runOne(t, provider{run: f.run}, root2, policyWithKey(t), cfg)
	ptest.MustFind(t, res, "gap.subject", "out/oci")
}

func TestNotApplicableWithoutSubjects(t *testing.T) {
	f := &fake{answer: func([]string) *toolchain.Output { return ok(claimsFor(digestA)) }}
	res := runOne(t, provider{run: f.run}, t.TempDir(), policyWithKey(t), cfgKey(""))
	if res.Status != core.StatusSkipped || res.Skip != core.SkipNotApplicable {
		t.Fatalf("status %s %s", res.Status, res.Skip)
	}
	// Switched on explicitly, having nothing to verify is an error.
	res = runOne(t, provider{run: f.run}, t.TempDir(), policyWithKey(t), "version: 1\nproviders:\n  cosign:\n    enabled: true\n    identities: [{key: keys/release.pub}]\n    trustedRoot: trusted_root.json\n")
	ptest.MustFail(t, res, "대상이 없어요")
}

func TestSettingsErrorsFailTheRun(t *testing.T) {
	f := &fake{answer: func([]string) *toolchain.Output { return ok(claimsFor(digestA)) }}
	for name, cfg := range map[string]string{
		"unknown key":    cfgKey("    requireTlogs: false\n"),
		"no identities":  "version: 1\nproviders:\n  cosign:\n    trustedRoot: trusted_root.json\n",
		"regex identity": "version: 1\nproviders:\n  cosign:\n    trustedRoot: trusted_root.json\n    identities: [{certificateIdentity: '.*', oidcIssuer: 'https://issuer.example.invalid'}]\n",
		"key missing":    "version: 1\nproviders:\n  cosign:\n    trustedRoot: trusted_root.json\n    identities: [{key: keys/none.pub}]\n",
		"root missing":   "version: 1\nproviders:\n  cosign:\n    trustedRoot: none.json\n    identities: [{key: keys/release.pub}]\n",
	} {
		t.Run(name, func(t *testing.T) {
			res := runOne(t, provider{run: f.run}, t.TempDir(), policyWithKey(t), cfg, image(refA))
			if res.Status != core.StatusError {
				t.Fatalf("status %s, want error", res.Status)
			}
		})
	}
	if len(f.calls) != 0 {
		t.Fatalf("cosign must not run with a bad configuration: %d calls", len(f.calls))
	}
}

func TestPrivateKeyIsRefused(t *testing.T) {
	policy := policyWithKey(t)
	ptest.WriteFile(t, policy, "keys/release.pub", "-----BEGIN ENCRYPTED SIGSTORE PRIVATE KEY-----\nAAAA\n-----END ENCRYPTED SIGSTORE PRIVATE KEY-----\n")
	f := &fake{answer: func([]string) *toolchain.Output { return ok(claimsFor(digestA)) }}
	ptest.MustFail(t, runOne(t, provider{run: f.run}, t.TempDir(), policy, cfgKey(""), image(refA)), "PUBLIC KEY")
}

// TestKeyNeedsPolicyFolder: without a policy folder a key is not looked for in the tree (or anywhere), and
// cosign does not run.
func TestKeyNeedsPolicyFolder(t *testing.T) {
	root := policyWithKey(t) // the tree holds the key under the same name
	f := &fake{answer: func([]string) *toolchain.Output { return ok(claimsFor(digestA)) }}
	ptest.MustFail(t, runOne(t, provider{run: f.run}, root, "", cfgKey(""), image(refA)), "정책 폴더가 정해지지 않았어요")
	if len(f.calls) != 0 {
		t.Fatalf("cosign ran without a policy folder: %d calls", len(f.calls))
	}
	// Control: the same folder given as the policy folder is read.
	ptest.MustBeClean(t, runOne(t, provider{run: f.run}, t.TempDir(), root, cfgKey(""), image(refA)))
}

func TestOneResultPerImage(t *testing.T) {
	f := &fake{answer: func(args []string) *toolchain.Output {
		if strings.HasSuffix(last(args), digestB) {
			return refused(10, msgMissing)
		}
		return ok(claimsFor(digestA))
	}}
	results := runEngine(t, provider{run: f.run}, t.TempDir(), policyWithKey(t), cfgKey(""),
		image(refA), engineImage("web", "registry.example.invalid/app/web@"+digestB))
	if len(results) != 2 {
		t.Fatalf("%d results", len(results))
	}
	byTarget := map[string]*core.Result{}
	for _, r := range results {
		byTarget[r.Target] = r
	}
	ptest.MustBeClean(t, byTarget["api"])
	ptest.MustFind(t, byTarget["web"], "signature.missing", "app/web")
}

func TestLayoutWithoutSignature(t *testing.T) {
	root := t.TempDir()
	ptest.WriteFile(t, root, "out/oci/oci-layout", `{}`)
	ptest.WriteFile(t, root, "out/oci/index.json", `{}`)
	ptest.WriteFile(t, root, "out/oci/blobs/sha256/"+strings.TrimPrefix(digestA, "sha256:"), "{}")
	cfg := cfgKey("    layouts:\n      - {path: out/oci, digest: " + digestA + "}\n")
	var private string
	answer := func(code int) func(args []string) *toolchain.Output {
		return func(args []string) *toolchain.Output {
			private = last(args)
			return refused(code, "no signatures associated with the image saved in "+private)
		}
	}
	f := &fake{answer: answer(1)}
	res := runOne(t, provider{run: f.run}, root, policyWithKey(t), cfg)
	fd := ptest.MustFind(t, res, "signature.missing", "out/oci")
	if private == "" || strings.Contains(fd.Evidence, private) || !strings.Contains(fd.Evidence, "saved in out/oci") {
		t.Fatalf("the private copy's path must be replaced by the configured one: %q", fd.Evidence)
	}
	// The same message with exit code 10 is not what cosign does: an error.
	f = &fake{answer: answer(10)}
	ptest.MustFail(t, runOne(t, provider{run: f.run}, root, policyWithKey(t), cfg), "맞지 않아요")
}

func TestSCTRequiredByDefault(t *testing.T) {
	cfg := "version: 1\nproviders:\n  cosign:\n    trustedRoot: trusted_root.json\n    identities:\n" +
		"      - certificateIdentity: https://ci.example.invalid/release@refs/heads/main\n        oidcIssuer: https://issuer.example.invalid\n"
	f := &fake{answer: func([]string) *toolchain.Output { return ok(claimsFor(digestA)) }}
	ptest.MustBeClean(t, runOne(t, provider{run: f.run}, t.TempDir(), policyWithKey(t), cfg, image(refA)))
	if has(f.calls[0].args, "--insecure-ignore-sct") {
		t.Fatalf("the SCT check was switched off without being asked: %v", f.calls[0].args)
	}
}

func TestTrustedRootMustBeOne(t *testing.T) {
	f := &fake{answer: func([]string) *toolchain.Output { return ok(claimsFor(digestA)) }}
	for name, content := range map[string]string{
		"other media type": `{"mediaType":"application/vnd.dev.sigstore.signingconfig.v0.2+json"}`,
		"duplicate key":    `{"mediaType":"application/vnd.dev.sigstore.trustedroot+json;version=0.1","mediaType":"x"}`,
		"not json":         `mediaType: x`,
	} {
		t.Run(name, func(t *testing.T) {
			policy := policyWithKey(t)
			ptest.WriteFile(t, policy, "trusted_root.json", content)
			ptest.MustFail(t, runOne(t, provider{run: f.run}, t.TempDir(), policy, cfgKey(""), image(refA)), "신뢰 루트")
		})
	}
}

func TestLinksAreNotFollowed(t *testing.T) {
	outside := t.TempDir()
	ptest.WriteFile(t, outside, "app.tar", "content")
	root := t.TempDir()
	ptest.WriteFile(t, root, "dist/app.tar.sigstore.json", "{}")
	if err := os.Symlink(filepath.Join(outside, "app.tar"), filepath.Join(root, "dist", "app.tar")); err != nil {
		t.Skipf("cannot create a symbolic link here: %v", err)
	}
	f := &fake{answer: func([]string) *toolchain.Output { return &toolchain.Output{Stderr: []byte("Verified OK\n")} }}
	cfg := cfgKey("    blobs:\n      - {path: dist/app.tar, bundle: dist/app.tar.sigstore.json}\n")
	res := runOne(t, provider{run: f.run}, root, policyWithKey(t), cfg)
	ptest.MustFind(t, res, "gap.subject", "dist/app.tar")
	if len(f.calls) != 0 {
		t.Fatal("cosign ran on a linked file")
	}
	// Control: the same file in place is verified.
	root = t.TempDir()
	ptest.WriteFile(t, root, "dist/app.tar", "content")
	ptest.WriteFile(t, root, "dist/app.tar.sigstore.json", "{}")
	ptest.MustBeClean(t, runOne(t, provider{run: f.run}, root, policyWithKey(t), cfg))
}
