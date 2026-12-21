package cosign

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/seraphicness/secgate/internal/core"
	"github.com/seraphicness/secgate/internal/toolchain"
)

// runFunc runs cosign with the given arguments. sealed asks for an environment without network: everything the
// command needs is on disk. Tests replace it; the provider runs the pinned cosign through the toolchain.
type runFunc func(ctx context.Context, args []string, sealed bool) (*toolchain.Output, error)

// subjectKind says what is verified and therefore which cosign command does it.
type subjectKind int

const (
	kindImage  subjectKind = iota // an image in a registry
	kindLayout                    // an OCI layout on disk ("cosign save")
	kindBlob                      // a file with a Sigstore bundle
)

// subject is one thing whose signature is verified.
type subject struct {
	kind subjectKind
	// shown is the reference or tree path as the configuration wrote it.
	shown string
	// arg is what cosign is given: the pinned reference, or the path of the private copy.
	arg string
	// want is the digest the signature must be about; "" for an image named by tag only.
	want string
	// bundle is the private copy of a blob's bundle.
	bundle string
}

func (s subject) location() core.Location {
	if s.kind == kindImage {
		return core.Location{Image: s.shown}
	}
	return core.Location{Path: s.shown}
}

// verifier holds what every verification of one run shares.
type verifier struct {
	cfg         *settings
	run         runFunc
	trustedRoot string   // private copy, "" when none is configured
	keys        []string // private copies of the identities' keys, "" for keyless identities
}

// attempt is the outcome of asking cosign with one identity.
type attempt struct {
	id      identity
	ok      bool
	digests []string // digests the verified signatures are about (images and layouts)
	fail    failure
	message string // cosign's error line, cleaned
	err     error  // the run itself failed or said something that cannot be read
}

// identityArgs are the flags that say whom to trust, and how much evidence to ask for.
func (v *verifier) identityArgs(n int) []string {
	id := v.cfg.Identities[n]
	var args []string
	if id.keyless() {
		args = append(args, "--certificate-identity="+id.CertificateIdentity, "--certificate-oidc-issuer="+id.OIDCIssuer)
		if !v.cfg.requireSCT() {
			args = append(args, "--insecure-ignore-sct=true")
		}
	} else {
		args = append(args, "--key="+v.keys[n])
	}
	if v.trustedRoot != "" {
		args = append(args, "--trusted-root="+v.trustedRoot)
	}
	args = append(args, "--rekor-threshold="+threshold(v.cfg.requireTlog()), "--timestamp-threshold="+threshold(v.cfg.RequireTimestamp))
	return args
}

func threshold(required bool) string {
	if required {
		return "1"
	}
	return "0"
}

// signature asks cosign whether the subject carries a valid signature by identity n.
func (v *verifier) signature(ctx context.Context, s subject, n int) attempt {
	a := attempt{id: v.cfg.Identities[n]}
	var args []string
	switch s.kind {
	case kindImage:
		args = append([]string{"verify", "--output=json"}, v.identityArgs(n)...)
		args = append(args, s.arg)
	case kindLayout:
		args = append([]string{"verify", "--output=json", "--local-image=true"}, v.identityArgs(n)...)
		args = append(args, s.arg)
	case kindBlob:
		args = append([]string{"verify-blob", "--bundle=" + s.bundle}, v.identityArgs(n)...)
		args = append(args, s.arg)
	}
	out, err := v.run(ctx, args, s.kind != kindImage)
	if err != nil {
		a.err = err
		return a
	}
	if out.StdoutTruncated || out.StderrTruncated {
		a.err = errors.New("cosign 출력이 한도를 넘어 잘렸어요")
		return a
	}
	if out.ExitCode != 0 {
		a.fail, a.message = classify(hide(out.Stderr, s))
		if a.fail == failUnknown || a.fail == failNoPredicate {
			a.err = fmt.Errorf("cosign 이 알 수 없는 이유로 실패했어요 (종료 코드 %d): %s", out.ExitCode, orUnknown(a.message))
		}
		// "no signatures found" (a registry) comes with exit code 10, every other refusal with 1 (run) — also
		// "no signatures associated with the image saved in" (a layout). Another pairing is not something this
		// provider has seen; it is not taken at its word.
		if a.err == nil && !exitAgrees(a.message, out.ExitCode) {
			a.err = fmt.Errorf("cosign 의 종료 코드(%d)와 오류 내용이 맞지 않아요: %s", out.ExitCode, a.message)
		}
		if a.err == nil && out.ExitCode != 1 && out.ExitCode != 10 {
			a.err = fmt.Errorf("cosign 이 알 수 없는 종료 코드(%d)로 끝났어요: %s", out.ExitCode, a.message)
		}
		return a
	}
	if s.kind == kindBlob {
		if !hasLine(out.Stderr, "Verified OK") || len(bytes.TrimSpace(out.Stdout)) != 0 {
			a.err = errors.New("cosign 이 성공으로 끝났지만 \"Verified OK\" 를 알리지 않았어요")
			return a
		}
		a.ok = true
		return a
	}
	claims, err := parseClaims(out.Stdout)
	if err != nil {
		a.err = err
		return a
	}
	for _, c := range claims {
		d := c.Critical.Image.DockerManifestDigest
		if s.want != "" && d != s.want {
			a.err = fmt.Errorf("cosign 이 다른 다이제스트(%s)의 서명을 검증했다고 해요 (기대: %s)", d, s.want)
			return a
		}
		if len(a.digests) > 0 && a.digests[0] != d {
			a.err = errors.New("cosign 이 서로 다른 다이제스트의 서명을 함께 내놓았어요")
			return a
		}
		if len(a.digests) == 0 {
			a.digests = append(a.digests, d)
		}
	}
	a.ok = true
	return a
}

// attestation asks cosign whether the subject carries an attestation of the predicate type by identity n.
func (v *verifier) attestation(ctx context.Context, s subject, predicate string, n int) attempt {
	a := attempt{id: v.cfg.Identities[n]}
	args := []string{"verify-attestation", "--type=" + predicate, "--output=json"}
	if s.kind == kindLayout {
		args = append(args, "--local-image=true")
	}
	args = append(args, v.identityArgs(n)...)
	args = append(args, s.arg)
	out, err := v.run(ctx, args, s.kind != kindImage)
	if err != nil {
		a.err = err
		return a
	}
	if out.StdoutTruncated || out.StderrTruncated {
		a.err = errors.New("cosign 출력이 한도를 넘어 잘렸어요")
		return a
	}
	if out.ExitCode != 0 {
		a.fail, a.message = classify(hide(out.Stderr, s))
		if a.fail == failUnknown || a.fail == failMissing && out.ExitCode != 10 {
			a.err = fmt.Errorf("cosign 이 알 수 없는 이유로 실패했어요 (종료 코드 %d): %s", out.ExitCode, orUnknown(a.message))
		} else if out.ExitCode != 1 && out.ExitCode != 10 {
			a.err = fmt.Errorf("cosign 이 알 수 없는 종료 코드(%d)로 끝났어요: %s", out.ExitCode, a.message)
		}
		return a
	}
	list, err := parseAttestations(out.Stdout)
	if err != nil {
		a.err = err
		return a
	}
	// cosign selects by predicate type; secgate checks that each statement it printed is of that type and
	// about the subject, and remembers the digest it is about.
	for _, st := range list {
		if st.PredicateType != predicate {
			a.err = fmt.Errorf("cosign 이 다른 종류의 증명(%s)을 내놓았어요", clip(oneLine(st.PredicateType), 100))
			return a
		}
		switch {
		case s.want != "":
			if !st.covers(s.want) {
				a.fail, a.message = failUntrusted, "증명의 대상(subject)에 이 이미지의 다이제스트가 없어요"
				return a
			}
		default:
			// An image named by tag: the digest cosign resolved, which the signature step reports too.
			if len(st.Subject) != 1 || !digestPattern.MatchString("sha256:"+st.Subject[0].Digest["sha256"]) {
				a.err = errors.New("증명의 대상(subject)을 하나로 정할 수 없어요")
				return a
			}
			d := "sha256:" + st.Subject[0].Digest["sha256"]
			if len(a.digests) > 0 && a.digests[0] != d {
				a.err = errors.New("증명들이 서로 다른 다이제스트를 가리켜요")
				return a
			}
			if len(a.digests) == 0 {
				a.digests = append(a.digests, d)
			}
		}
	}
	a.ok = true
	return a
}

func orUnknown(s string) string {
	if s == "" {
		return "오류 내용이 없어요"
	}
	return s
}

func hasLine(out []byte, want string) bool {
	for _, line := range strings.Split(string(out), "\n") {
		if strings.TrimSpace(line) == want {
			return true
		}
	}
	return false
}

// prepareKeys copies the identities' public keys into the run's directory after checking that each is one PEM
// public key — a private key put there by mistake is refused and never handed to a tool.
func prepareKeys(policyDir, work string, cfg *settings) ([]string, error) {
	keys := make([]string, len(cfg.Identities))
	for n, id := range cfg.Identities {
		if id.keyless() {
			continue
		}
		data, err := readPolicyFile(policyDir, id.Key, maxKeyBytes)
		if err != nil {
			return nil, fmt.Errorf("공개 키 %s 를 읽지 못했어요: %w", id.Key, err)
		}
		if err := publicKeyPEM(data); err != nil {
			return nil, fmt.Errorf("공개 키 %s: %w", id.Key, err)
		}
		dest := filepath.Join(work, "key-"+strconv.Itoa(n)+".pub")
		if err := os.WriteFile(dest, data, 0o600); err != nil {
			return nil, err
		}
		keys[n] = dest
	}
	return keys, nil
}

// publicKeyPEM accepts exactly one PEM block of type "PUBLIC KEY" holding a key Go can parse, and nothing else.
func publicKeyPEM(data []byte) error {
	if !bytes.HasPrefix(bytes.TrimLeft(data, " \t\r\n"), []byte("-----BEGIN PUBLIC KEY-----")) {
		return errors.New("PEM 공개 키(PUBLIC KEY)가 아니에요 (파일이 공개 키로 시작해야 해요)")
	}
	block, rest := pem.Decode(data)
	if block == nil || block.Type != "PUBLIC KEY" {
		return errors.New("PEM 공개 키(PUBLIC KEY)가 아니에요")
	}
	if len(bytes.TrimSpace(rest)) != 0 {
		return errors.New("공개 키 하나만 있어야 해요")
	}
	if len(block.Headers) != 0 {
		return errors.New("공개 키에 머리글이 있어요")
	}
	if _, err := x509.ParsePKIXPublicKey(block.Bytes); err != nil {
		return errors.New("공개 키를 해석하지 못했어요")
	}
	return nil
}

// prepareTrustedRoot copies the trusted root into the run's directory after checking that it is one strict
// JSON object of the Sigstore trusted-root media type.
func prepareTrustedRoot(policyDir, work, rel string) (string, error) {
	data, err := readPolicyFile(policyDir, rel, maxRootBytes)
	if err != nil {
		return "", fmt.Errorf("신뢰 루트 %s 를 읽지 못했어요: %w", rel, err)
	}
	if err := strictJSON(data); err != nil {
		return "", fmt.Errorf("신뢰 루트 %s: %w", rel, err)
	}
	var head struct {
		MediaType string `json:"mediaType"`
	}
	if err := json.Unmarshal(data, &head); err != nil || !strings.HasPrefix(head.MediaType, "application/vnd.dev.sigstore.trustedroot") {
		return "", fmt.Errorf("신뢰 루트 %s 가 Sigstore 신뢰 루트(trustedroot) 형식이 아니에요", rel)
	}
	dest := filepath.Join(work, "trusted_root.json")
	if err := os.WriteFile(dest, data, 0o600); err != nil {
		return "", err
	}
	return dest, nil
}

// exitAgrees says whether cosign's exit code is the one it gave in runs for this refusal.
func exitAgrees(message string, code int) bool {
	if strings.Contains(message, "no signatures found") {
		return code == 10
	}
	return code == 1
}

// hide replaces the paths of the private copies, which cosign repeats in its messages, by what the
// configuration named: a finding must not show where the run's temporary files were.
func hide(stderr []byte, s subject) []byte {
	text := string(stderr)
	for _, p := range []string{s.bundle, s.arg} {
		if p != "" && s.kind != kindImage {
			text = strings.ReplaceAll(text, p, s.shown)
		}
	}
	return []byte(text)
}
