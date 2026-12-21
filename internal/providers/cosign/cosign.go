// Package cosign verifies that built artifacts carry valid signatures — and, when the policy asks for them,
// attestations such as an SBOM or provenance — by identities the policy trusts, with the pinned cosign
// (3.1.7). It also offers a Go API to sign an image digest or a file with a key, which refuses unless the gate
// decision says pass (sign.go). The two are separate: the provider only ever verifies.
//
// What is verified. Each run of the artifact stage is about one image of the configuration (images[]); its
// reference is verified. The provider's own settings may add OCI image layouts saved with "cosign save" and
// files with a Sigstore bundle, both in the examined tree; these are verified in every run of the provider.
//
// How. For every subject and every configured identity cosign is asked once: "cosign verify" for an image or a
// layout, "cosign verify-blob" for a file, "cosign verify-attestation --type <uri>" for each required
// attestation of an image or a layout. A subject passes when one identity verifies it. What cosign answered is
// read strictly (output.go): a success must come with exit code 0 and output of the exact expected shape — the
// JSON claims of every verified signature on standard output, each naming the digest that was asked about, or
// "Verified OK" for a file; a refusal must come with exit code 1 or 10 and an "Error:" line whose meaning is
// known (a fragment of a message produced in a run, see refusals). Anything else is an error of the run.
//
// Settings (providers.cosign), with their defaults:
//
//	identities       required. Each entry is either {key: <PEM public key file>} or
//	                 {certificateIdentity: <exact SAN>, oidcIssuer: <exact https URL>}.
//	trustedRoot      Sigstore trusted root (JSON). Required when a keyless identity is configured or a
//	                 transparency-log entry or a timestamp is required. Paths of keys and the trusted root are
//	                 relative to the policy directory, which the examined tree cannot change.
//	requireTlog      true. A verified transparency-log entry is required (--rekor-threshold=1).
//	requireTimestamp false. A verified RFC 3161 timestamp is required (--timestamp-threshold=1).
//	requireSct       true. Keyless only: the certificate must carry a verified SCT.
//	attestations     []. In-toto predicate types, as full URIs, every image and layout must carry.
//	layouts          []. {path: <folder in the tree>, digest: sha256:<hex>}.
//	blobs            []. {path: <file in the tree>, bundle: <bundle file in the tree>}.
//
// Decisions taken on the strict side:
//
//   - Identities are compared exactly. No regular expression is ever passed to cosign (cosign accepts
//     "--certificate-identity-regexp '.*'", which matches every signer: run). A certificate identity or issuer
//     that looks like a pattern (contains *, ^, $, |, brackets, a backslash, ".+" or ".?") is refused, and a
//     keyless identity needs both values.
//   - Images are verified by digest. A reference with a digest is handed to cosign as repository@digest, its tag
//     dropped; a reference with a tag only is reported (image.ref-not-digest, high: a tag can be moved after the
//     gate looked) and still verified, and the digest cosign resolved is named in the findings.
//   - The registry host must be written out: a short name ("app:1") is refused instead of being read as Docker
//     Hub. Only sha256 digests in lower-case hex are accepted.
//   - The trusted root is never fetched during verification. cosign would otherwise update it from the
//     Sigstore TUF repository on the network; here it comes from the policy directory, so the gate gives the
//     same answer for the same input, and a change of trust goes through review. Without a trusted root, a
//     verification that needs one is a configuration error.
//   - A file is verified only with its bundle; "offline verification without a bundle" is a configuration
//     error, and a bundle that is missing from the tree is a finding (signature.missing).
//   - Every file cosign reads is first copied, bounded and without following links, into the run's own
//     directory. File and layout verifications run sealed (toolchain.Sealed): no network. Image verifications
//     need the registry and run with the toolchain's ordinary isolation (no credentials, throw-away home).
//   - Every way of not verifying is a finding or an error, never a pass:
//     no signature (signature.missing), signatures but none by a configured identity or not over this content
//     (signature.untrusted), a certificate that is expired, chains to another authority or lacks a required
//     SCT (signature.certificate), a required transparency-log entry or timestamp that is missing
//     (signature.tlog, signature.timestamp), a required attestation that is missing or about another digest
//     (attestation.missing), a registry that cannot be reached or any answer that cannot be read (error).
//
// Checks: artifact.signature and artifact.attestation, both declared here. artifact.attestation is "not
// applicable" when the policy requires no attestation.
//
// What this provider does not examine (pinned by TestKnownGaps where a test can show it):
//
//   - what is signed: a valid signature by a trusted identity says who released the artifact, not that its
//     content is safe (the other checks of the artifact stage say that);
//   - the content of an attestation: its predicate is not judged — an SBOM is not compared with the image, a
//     provenance statement's builder and source are not checked;
//   - attestations of files (blobs): a gap is reported for each file when attestations are required;
//   - registries that need credentials: cosign runs without any, so such a registry is an error of the run;
//   - the transparency log online: inclusion is verified offline against the trusted root, never by asking the
//     log; a signature removed from or never uploaded to a public log is only noticed through the threshold;
//   - revocation: cosign and Sigstore have no revocation of keys or certificates; a leaked key stays trusted
//     until it is removed from the policy;
//   - the platforms of a multi-platform image: the index digest is verified, not each platform manifest;
//   - keyless verification with an SCT and a public-good trusted root: not reproducible offline here, so only
//     configurations with requireSct: false and a private certificate authority were run;
//   - which image is actually deployed: the verdict is about the reference in the configuration.
package cosign

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/seraphicness/secgate/internal/core"
	"github.com/seraphicness/secgate/internal/engine"
	"github.com/seraphicness/secgate/internal/toolchain"
)

// ID is the provider's name in configuration and results.
const ID = "cosign"

// toolName is the name of cosign in the pin list.
const toolName = "cosign"

// SignatureCheck verifies that an artifact is signed by an identity the policy trusts.
var SignatureCheck = engine.CheckSpec{
	ID:    "artifact.signature",
	Title: "산출물 서명이 믿는 신원의 유효한 서명인지 확인",
	Kind:  core.KindSupplyChain,
}

// AttestationCheck verifies that an artifact carries the attestations the policy requires (SBOM, provenance),
// signed by an identity the policy trusts.
var AttestationCheck = engine.CheckSpec{
	ID:    "artifact.attestation",
	Title: "산출물에 요구한 증명(SBOM·출처)이 믿는 신원의 서명과 함께 있는지 확인",
	Kind:  core.KindSupplyChain,
}

type provider struct {
	// run replaces cosign in tests. Nil means the pinned cosign through the toolchain.
	run runFunc
}

// New returns the provider.
func New() engine.Provider { return provider{} }

func (provider) Info() engine.ProviderInfo {
	return engine.ProviderInfo{
		ID:      ID,
		Title:   "cosign — 이미지·파일 서명과 증명 검증",
		Stage:   core.StageArtifact,
		Checks:  []engine.CheckSpec{SignatureCheck, AttestationCheck},
		Timeout: 15 * time.Minute,
	}
}

func (provider) Applicable(_ context.Context, env *engine.Env) (bool, string, error) {
	var cfg settings
	if err := env.Decode(&cfg); err != nil {
		return false, "", err
	}
	if env.Image == nil && len(cfg.Layouts) == 0 && len(cfg.Blobs) == 0 {
		return false, "서명을 확인할 이미지·레이아웃·파일이 설정에 없어요", nil
	}
	return true, "", nil
}

func (p provider) Run(ctx context.Context, env *engine.Env) (*core.Result, error) {
	res := core.NewResult(ID, core.StageArtifact)
	var cfg settings
	if err := env.Decode(&cfg); err != nil {
		return res, err
	}
	if err := cfg.validate(); err != nil {
		return res, err
	}
	keys, err := prepareKeys(env.PolicyDir, env.WorkDir, &cfg)
	if err != nil {
		return res, err
	}
	v := &verifier{cfg: &cfg, keys: keys, run: p.run}
	if cfg.TrustedRoot != "" {
		if v.trustedRoot, err = prepareTrustedRoot(env.PolicyDir, env.WorkDir, cfg.TrustedRoot); err != nil {
			return res, err
		}
	}
	if v.run == nil {
		tool, err := env.Tools.Binary(ctx, toolName)
		if err != nil {
			return res, err
		}
		res.Tool = &core.ToolInfo{Name: tool.Name, Version: tool.Version, Digest: tool.SHA256}
		v.run = toolRunner(env.Tools, tool, env.WorkDir)
	}
	if !cfg.requireTlog() {
		res.Note("투명성 로그 항목은 확인하지 않았어요 (requireTlog: false). 서명이 공개 기록에 남았는지는 이 결과로 알 수 없어요.")
	}
	if len(cfg.Attestations) == 0 {
		res.SetCheck(AttestationCheck.ID, core.CheckNotApplicable, "정책이 요구하는 증명(attestations)이 없어요")
	}

	subjects, err := gatherSubjects(env, &cfg, res)
	if err != nil {
		return res, err
	}
	var errs []error
	for _, s := range subjects {
		if err := ctx.Err(); err != nil {
			return res, err
		}
		if err := verifySubject(ctx, v, s, res); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", s.shown, err))
		}
	}
	res.Stats = map[string]any{"subjects": len(subjects), "identities": len(cfg.Identities)}
	return res, errors.Join(errs...)
}

// toolRunner runs the pinned cosign. A sealed run gets no network; every run gets an empty TUF cache of its
// own, so that nothing cached by another program is trusted.
func toolRunner(tools *toolchain.Toolchain, tool *toolchain.Tool, work string) runFunc {
	n := 0
	return func(ctx context.Context, args []string, sealed bool) (*toolchain.Output, error) {
		n++
		env := map[string]string{}
		if sealed {
			s, err := tools.Sealed()
			if err != nil {
				return nil, err
			}
			env = s
		}
		tuf := filepath.Join(work, "tuf-"+strconv.Itoa(n))
		if err := os.MkdirAll(tuf, 0o700); err != nil {
			return nil, err
		}
		env["TUF_ROOT"] = tuf
		return tools.Run(ctx, tool, toolchain.Cmd{
			Args: args, Dir: work, Env: env,
			MaxStdout: maxAttestationBytes, MaxStderr: maxStderrBytes,
		})
	}
}

// gatherSubjects lists what this run verifies, copying files out of the tree. A file that cannot be examined
// becomes a gap finding; a bundle that is missing, a signature.missing finding.
func gatherSubjects(env *engine.Env, cfg *settings, res *core.Result) ([]subject, error) {
	var out []subject
	if env.Image != nil {
		ref, err := parseImageRef(env.Image.Ref)
		if err != nil {
			return nil, fmt.Errorf("이미지 %s 의 참조 %q: %w", env.Image.Name, clip(oneLine(env.Image.Ref), 200), err)
		}
		if ref.Digest == "" {
			res.Add(core.Finding{
				Check: SignatureCheck.ID, ID: "image.ref-not-digest", Kind: core.KindSupplyChain, Severity: core.SeverityHigh,
				Title:       "이미지를 다이제스트가 아닌 태그로 가리켜요",
				Location:    core.Location{Image: ref.String()},
				Description: "태그는 게이트가 확인한 뒤에도 다른 이미지로 옮길 수 있어요. 서명은 태그가 지금 가리키는 이미지로 확인했어요.",
				Remediation: "이미지 참조를 저장소@sha256:<다이제스트> 형태로 고정해 주세요.",
			})
		}
		out = append(out, subject{kind: kindImage, shown: ref.String(), arg: ref.pinned(), want: ref.Digest})
	}
	if len(cfg.Layouts) == 0 && len(cfg.Blobs) == 0 {
		return out, nil
	}
	t, err := openTree(env.Root)
	if err != nil {
		return nil, err
	}
	defer t.close()
	for n, l := range cfg.Layouts {
		dest := filepath.Join(env.WorkDir, "layout-"+strconv.Itoa(n))
		if err := t.copyLayout(l.Path, dest); err != nil {
			if gapFor(res, SignatureCheck.ID, l.Path, "OCI 레이아웃", err) {
				continue
			}
			return nil, err
		}
		out = append(out, subject{kind: kindLayout, shown: l.Path, arg: dest, want: l.Digest})
	}
	for n, b := range cfg.Blobs {
		dir := filepath.Join(env.WorkDir, "blob-"+strconv.Itoa(n))
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return nil, err
		}
		file, bundle := filepath.Join(dir, "artifact"), filepath.Join(dir, "bundle.json")
		if err := t.copyFile(b.Path, file, maxBlobBytes); err != nil {
			if gapFor(res, SignatureCheck.ID, b.Path, "파일", err) {
				continue
			}
			return nil, err
		}
		if err := t.copyFile(b.Bundle, bundle, maxBundleBytes); err != nil {
			if errors.Is(err, os.ErrNotExist) {
				res.Add(missingFinding(SignatureCheck.ID, core.Location{Path: b.Path},
					"서명 번들 "+b.Bundle+" 이 없어요."))
				continue
			}
			if gapFor(res, SignatureCheck.ID, b.Bundle, "서명 번들", err) {
				continue
			}
			return nil, err
		}
		if len(cfg.Attestations) > 0 {
			res.Add(core.Finding{
				Check: AttestationCheck.ID, ID: "gap.attestation-blob", Kind: core.KindGap, Severity: core.SeverityHigh,
				Title:       "파일(blob)의 증명은 확인하지 않아요",
				Location:    core.Location{Path: b.Path},
				Description: "정책이 증명을 요구하지만, 이 제공자는 이미지와 OCI 레이아웃의 증명만 확인해요. 이 파일의 증명은 확인되지 않았어요.",
			})
		}
		out = append(out, subject{kind: kindBlob, shown: b.Path, arg: file, bundle: bundle})
	}
	return out, nil
}

// gapFor reports a subject that could not be examined: missing, too large, or a link. It returns false for an
// error that is none of those, which the caller treats as an error of the run.
func gapFor(res *core.Result, check, rel, what string, err error) bool {
	var why string
	switch {
	case errors.Is(err, errTooLarge):
		why = "허용 크기를 넘어요"
	case errors.Is(err, errLink):
		why = "링크이거나 일반 파일이 아니라서 따라가지 않아요"
	case errors.Is(err, os.ErrNotExist):
		why = "검사할 폴더에 없어요"
	default:
		return false
	}
	res.Add(core.Finding{
		Check: check, ID: "gap.subject", Kind: core.KindGap, Severity: core.SeverityHigh,
		Title:       what + "의 서명을 확인하지 못했어요: " + why,
		Location:    core.Location{Path: rel},
		Description: "설정에 적힌 " + what + " " + rel + " 을(를) 검사하지 못했어요. 서명을 확인하지 못한 것은 서명된 것으로 보지 않아요.",
	})
	return true
}

func missingFinding(check string, loc core.Location, evidence string) core.Finding {
	return core.Finding{
		Check: check, ID: "signature.missing", Kind: core.KindSupplyChain, Severity: core.SeverityHigh,
		Title:       "서명이 없어요",
		Location:    loc,
		Evidence:    evidence,
		Description: "배포할 산출물에 서명이 없어요. 게이트를 통과해 서명된 산출물만 배포할 수 있어요.",
		Remediation: "게이트를 통과한 산출물을 정책에 적힌 신원으로 서명해 주세요.",
	}
}

// verifySubject verifies one subject's signature and attestations and records findings. The error is for
// what could not be decided.
func verifySubject(ctx context.Context, v *verifier, s subject, res *core.Result) error {
	var errs []error
	attempts := make([]attempt, len(v.cfg.Identities))
	for n := range v.cfg.Identities {
		attempts[n] = v.signature(ctx, s, n)
	}
	if f, err := judge(SignatureCheck.ID, s, attempts, false); err != nil {
		errs = append(errs, err)
	} else if f != nil {
		res.Add(*f)
	} else if s.want == "" && s.kind == kindImage {
		res.Note("%s 는 태그로 가리킨 이미지예요. 서명은 그 태그가 가리킨 %s 에 대해 확인했어요.", s.shown, verifiedDigest(attempts))
	}
	if s.kind == kindBlob {
		return errors.Join(errs...)
	}
	for _, predicate := range v.cfg.Attestations {
		for n := range v.cfg.Identities {
			attempts[n] = v.attestation(ctx, s, predicate, n)
		}
		if f, err := judge(AttestationCheck.ID, s, attempts, true); err != nil {
			errs = append(errs, fmt.Errorf("증명 %s: %w", predicate, err))
		} else if f != nil {
			f.Title += ": " + predicate
			f.Anchor = predicate
			res.Add(*f)
		}
	}
	return errors.Join(errs...)
}

func verifiedDigest(attempts []attempt) string {
	for _, a := range attempts {
		if a.ok && len(a.digests) > 0 {
			return a.digests[0]
		}
	}
	return "(알 수 없음)"
}

// judge turns the attempts of all identities into nothing (one verified), a finding (all refused for known
// reasons), or an error (at least one could not be decided and none verified).
func judge(check string, s subject, attempts []attempt, attestation bool) (*core.Finding, error) {
	var errs []error
	worst := failUnknown
	var evidence []string
	for _, a := range attempts {
		if a.ok {
			return nil, nil
		}
		if a.err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", a.id.label(), a.err))
			continue
		}
		evidence = append(evidence, a.id.label()+": "+orUnknown(a.message))
		if rank(a.fail) > rank(worst) {
			worst = a.fail
		}
	}
	if len(errs) > 0 {
		return nil, errors.Join(errs...)
	}
	f := describe(worst, attestation)
	f.Check = check
	f.Location = s.location()
	f.Evidence = clip(strings.Join(evidence, " / "), 700)
	return &f, nil
}

// rank orders refusals by how much they say: a certificate problem is more telling than "not this identity",
// which is more telling than "no signature at all".
func rank(f failure) int {
	switch f {
	case failCertificate:
		return 6
	case failTlog:
		return 5
	case failTimestamp:
		return 4
	case failUntrusted:
		return 3
	case failNoPredicate:
		return 2
	case failMissing:
		return 1
	}
	return 0
}

func describe(f failure, attestation bool) core.Finding {
	if attestation {
		if f == failMissing || f == failNoPredicate || f == failUntrusted {
			return core.Finding{
				ID: "attestation.missing", Kind: core.KindSupplyChain, Severity: core.SeverityHigh,
				Title:       "요구한 증명이 믿는 신원의 서명과 함께 있지 않아요",
				Description: "정책이 요구한 종류의 증명이 없거나, 있더라도 정책에 적힌 신원이 서명하지 않았거나 이 산출물에 대한 것이 아니에요.",
				Remediation: "게이트를 통과한 산출물에 요구한 증명(SBOM·출처)을 정책의 신원으로 서명해 붙여 주세요.",
			}
		}
	}
	switch f {
	case failMissing:
		return missingFinding("", core.Location{}, "")
	case failCertificate:
		return core.Finding{
			ID: "signature.certificate", Kind: core.KindSupplyChain, Severity: core.SeverityCritical,
			Title:       "서명 인증서를 믿을 수 없어요",
			Description: "서명 인증서가 만료됐거나, 신뢰 루트의 인증 기관으로 이어지지 않거나, 요구한 인증서 투명성 기록(SCT)이 없어요.",
			Remediation: "신뢰 루트에 있는 인증 기관이 발급한 유효한 인증서로 다시 서명해 주세요.",
		}
	case failTlog:
		return core.Finding{
			ID: "signature.tlog", Kind: core.KindSupplyChain, Severity: core.SeverityHigh,
			Title:       "서명의 투명성 로그 항목이 없어요",
			Description: "정책은 투명성 로그에 기록된 서명을 요구하지만, 검증할 수 있는 로그 항목이 없어요.",
			Remediation: "투명성 로그에 기록되도록 서명하거나, 정책(requireTlog)을 검토해 주세요.",
		}
	case failTimestamp:
		return core.Finding{
			ID: "signature.timestamp", Kind: core.KindSupplyChain, Severity: core.SeverityHigh,
			Title:       "서명의 타임스탬프가 없어요",
			Description: "정책은 서명된 타임스탬프를 요구하지만, 검증할 수 있는 타임스탬프가 없어요.",
			Remediation: "타임스탬프 기관의 서명을 받아 다시 서명해 주세요.",
		}
	default:
		return core.Finding{
			ID: "signature.untrusted", Kind: core.KindSupplyChain, Severity: core.SeverityCritical,
			Title:       "정책이 믿는 신원의 유효한 서명이 없어요",
			Description: "서명은 있지만 정책에 적힌 키나 인증서 신원·발급자로 검증되지 않았거나, 서명이 이 내용과 맞지 않아요.",
			Remediation: "게이트를 통과한 산출물을 정책에 적힌 신원으로 서명해 주세요. 모르는 서명이라면 산출물이 바뀌었는지 조사해 주세요.",
		}
	}
}
