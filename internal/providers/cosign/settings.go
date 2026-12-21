package cosign

import (
	"fmt"
	"net/url"
	"path"
	"strings"
	"unicode"
	"unicode/utf8"
)

// settings are the keys under providers.cosign besides the common ones. Anything else written there is an error.
type settings struct {
	// Identities are who may have signed. A subject passes when one of them verifies it. Required.
	Identities []identity `yaml:"identities"`
	// TrustedRoot is a Sigstore trusted root (JSON), relative to the policy directory. Required when a keyless
	// identity is configured or a transparency-log entry or a timestamp is required.
	TrustedRoot string `yaml:"trustedRoot"`
	// RequireTlog asks for a verified transparency-log entry (default true).
	RequireTlog *bool `yaml:"requireTlog"`
	// RequireTimestamp asks for a verified RFC 3161 timestamp (default false).
	RequireTimestamp bool `yaml:"requireTimestamp"`
	// RequireSCT asks a keyless certificate to carry a verified certificate-transparency timestamp (default true).
	RequireSCT *bool `yaml:"requireSct"`
	// Attestations are in-toto predicate types (URIs) every image must carry, signed by a configured identity.
	Attestations []string `yaml:"attestations"`
	// Layouts are OCI image layouts saved with "cosign save", in the examined tree.
	Layouts []layout `yaml:"layouts"`
	// Blobs are files in the examined tree, each with a Sigstore bundle.
	Blobs []blob `yaml:"blobs"`
}

// identity is one signer the policy trusts: a public key, or a keyless certificate identity with its issuer.
type identity struct {
	// Key is a PEM public key file, relative to the policy directory.
	Key string `yaml:"key"`
	// CertificateIdentity is the exact subject alternative name of the signing certificate.
	CertificateIdentity string `yaml:"certificateIdentity"`
	// OIDCIssuer is the exact OIDC issuer recorded in the signing certificate.
	OIDCIssuer string `yaml:"oidcIssuer"`
}

type layout struct {
	Path   string `yaml:"path"`
	Digest string `yaml:"digest"`
}

type blob struct {
	Path   string `yaml:"path"`
	Bundle string `yaml:"bundle"`
}

// Bounds of the settings: a policy is written by people, so these are far above any real one.
const (
	maxIdentities   = 32
	maxAttestations = 16
	maxSubjects     = 256
	maxSettingLen   = 1024
)

func (i identity) keyless() bool { return i.Key == "" }

// label names an identity in findings: the key file, or the certificate identity and its issuer.
func (i identity) label() string {
	if i.Key != "" {
		return "키 " + i.Key
	}
	return i.CertificateIdentity + " (발급자 " + i.OIDCIssuer + ")"
}

func (s *settings) requireTlog() bool { return s.RequireTlog == nil || *s.RequireTlog }
func (s *settings) requireSCT() bool  { return s.RequireSCT == nil || *s.RequireSCT }

func (s *settings) anyKeyless() bool {
	for _, id := range s.Identities {
		if id.keyless() {
			return true
		}
	}
	return false
}

// validate refuses settings that would make a verification weaker than it reads. Every message is Korean.
func (s *settings) validate() error {
	if len(s.Identities) == 0 {
		return fmt.Errorf("providers.cosign.identities 가 비어 있어요. 누구의 서명을 믿을지 적어야 검증할 수 있어요")
	}
	if len(s.Identities) > maxIdentities {
		return fmt.Errorf("providers.cosign.identities 는 %d 개까지 적을 수 있어요", maxIdentities)
	}
	seen := map[string]bool{}
	for n, id := range s.Identities {
		at := fmt.Sprintf("providers.cosign.identities[%d]", n)
		switch {
		case id.Key != "" && (id.CertificateIdentity != "" || id.OIDCIssuer != ""):
			return fmt.Errorf("%s: key 와 certificateIdentity·oidcIssuer 는 함께 쓸 수 없어요", at)
		case id.Key != "":
			if err := relPath(id.Key); err != nil {
				return fmt.Errorf("%s.key: %w", at, err)
			}
		default:
			if err := exactIdentity(id.CertificateIdentity); err != nil {
				return fmt.Errorf("%s.certificateIdentity: %w", at, err)
			}
			if err := exactIssuer(id.OIDCIssuer); err != nil {
				return fmt.Errorf("%s.oidcIssuer: %w", at, err)
			}
		}
		k := id.Key + "\x00" + id.CertificateIdentity + "\x00" + id.OIDCIssuer
		if seen[k] {
			return fmt.Errorf("%s: 같은 신원이 두 번 적혀 있어요", at)
		}
		seen[k] = true
	}
	needRoot := s.anyKeyless() || s.requireTlog() || s.RequireTimestamp
	switch {
	case s.TrustedRoot != "":
		if err := relPath(s.TrustedRoot); err != nil {
			return fmt.Errorf("providers.cosign.trustedRoot: %w", err)
		}
	case needRoot:
		return fmt.Errorf("providers.cosign.trustedRoot 가 없어요. 키 없는 서명(keyless)이나 투명성 로그·타임스탬프를 검증하려면 신뢰 루트 파일을 정책 폴더에 두고 적어야 해요 (secgate 는 검증 중에 신뢰 루트를 내려받지 않아요)")
	}
	if !s.requireSCT() && !s.anyKeyless() {
		return fmt.Errorf("providers.cosign.requireSct 는 키 없는 서명(keyless) 신원이 있을 때만 쓸 수 있어요")
	}
	if len(s.Attestations) > maxAttestations {
		return fmt.Errorf("providers.cosign.attestations 는 %d 개까지 적을 수 있어요", maxAttestations)
	}
	types := map[string]bool{}
	for n, t := range s.Attestations {
		if err := predicateType(t); err != nil {
			return fmt.Errorf("providers.cosign.attestations[%d]: %w", n, err)
		}
		if types[t] {
			return fmt.Errorf("providers.cosign.attestations[%d]: %q 가 두 번 적혀 있어요", n, t)
		}
		types[t] = true
	}
	if len(s.Layouts)+len(s.Blobs) > maxSubjects {
		return fmt.Errorf("providers.cosign 의 layouts 와 blobs 는 합쳐서 %d 개까지 적을 수 있어요", maxSubjects)
	}
	paths := map[string]bool{}
	for n, l := range s.Layouts {
		at := fmt.Sprintf("providers.cosign.layouts[%d]", n)
		if err := relPath(l.Path); err != nil {
			return fmt.Errorf("%s.path: %w", at, err)
		}
		if !digestPattern.MatchString(l.Digest) {
			return fmt.Errorf("%s.digest: sha256:<소문자 16진수 64자리> 로 적어야 해요. 다이제스트 없이는 무엇을 검증했는지 확인할 수 없어요", at)
		}
		if paths[l.Path] {
			return fmt.Errorf("%s.path: %q 가 두 번 적혀 있어요", at, l.Path)
		}
		paths[l.Path] = true
	}
	for n, b := range s.Blobs {
		at := fmt.Sprintf("providers.cosign.blobs[%d]", n)
		if err := relPath(b.Path); err != nil {
			return fmt.Errorf("%s.path: %w", at, err)
		}
		if b.Bundle == "" {
			return fmt.Errorf("%s.bundle 이 없어요. 파일 서명은 번들(서명·인증서·로그 증명을 담은 파일)이 있어야 오프라인으로 검증할 수 있어요", at)
		}
		if err := relPath(b.Bundle); err != nil {
			return fmt.Errorf("%s.bundle: %w", at, err)
		}
		if b.Bundle == b.Path {
			return fmt.Errorf("%s.bundle: 파일 자신을 번들로 쓸 수 없어요", at)
		}
		if paths[b.Path] {
			return fmt.Errorf("%s.path: %q 가 두 번 적혀 있어요", at, b.Path)
		}
		paths[b.Path] = true
	}
	return nil
}

// relPath accepts a clean, slash-separated, relative path that stays below its base directory.
func relPath(p string) error {
	switch {
	case p == "":
		return fmt.Errorf("경로가 비어 있어요")
	case len(p) > maxSettingLen || !utf8.ValidString(p) || hasControl(p):
		return fmt.Errorf("경로에 쓸 수 없는 글자가 있거나 너무 길어요")
	case strings.Contains(p, `\`) || strings.Contains(p, ":"):
		return fmt.Errorf("경로는 / 로 나눈 상대 경로로 적어야 해요: %q", p)
	case path.IsAbs(p) || path.Clean(p) != p || p == "." || p == ".." || strings.HasPrefix(p, "../"):
		return fmt.Errorf("경로는 기준 폴더 안의 정리된 상대 경로여야 해요: %q", p)
	}
	return nil
}

// exactIdentity accepts a certificate identity that can only be compared exactly. secgate never passes a
// regular expression to cosign; a value that looks like one is refused, because whoever wrote it most likely
// meant a pattern — and a pattern compared as text silently matches nothing or, worse, was meant to match much.
func exactIdentity(v string) error {
	switch {
	case v == "":
		return fmt.Errorf("비어 있어요. 키 없는 서명은 인증서 신원과 발급자를 둘 다 정확히 적어야 해요")
	case len(v) > maxSettingLen || !utf8.ValidString(v) || hasControl(v) || strings.ContainsFunc(v, unicode.IsSpace):
		return fmt.Errorf("쓸 수 없는 글자(공백·제어 문자)가 있거나 너무 길어요")
	case strings.ContainsAny(v, "*^$|()[]{}\\") || strings.Contains(v, ".+") || strings.Contains(v, ".?"):
		return fmt.Errorf("정규식이나 와일드카드처럼 보이는 값은 받지 않아요 (%q). 신원은 글자 그대로 정확히 비교해요", v)
	}
	return nil
}

// exactIssuer accepts an OIDC issuer: an absolute https URL with a host, compared exactly.
func exactIssuer(v string) error {
	if err := exactIdentity(v); err != nil {
		return err
	}
	u, err := url.Parse(v)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return fmt.Errorf("https:// 로 시작하는 발급자 주소를 정확히 적어야 해요: %q", v)
	}
	return nil
}

// predicateType accepts an in-toto predicate type written as an absolute URI. cosign's short names
// ("spdxjson", "slsaprovenance") are refused: the result names what was verified, unambiguously.
func predicateType(v string) error {
	if err := exactIdentity(v); err != nil {
		return err
	}
	u, err := url.Parse(v)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || u.User != nil {
		return fmt.Errorf("증명 종류는 전체 URI 로 적어야 해요 (예: https://spdx.dev/Document): %q", v)
	}
	return nil
}

func hasControl(s string) bool {
	return strings.ContainsFunc(s, func(r rune) bool {
		return unicode.IsControl(r) || unicode.Is(unicode.Cf, r)
	})
}
