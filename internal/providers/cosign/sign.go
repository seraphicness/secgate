package cosign

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/seraphicness/secgate/internal/config"
	"github.com/seraphicness/secgate/internal/policy"
	"github.com/seraphicness/secgate/internal/toolchain"
)

// emptySigningConfig is a Sigstore signing configuration that names no service: no certificate authority, no
// transparency log, no timestamp authority. It is exactly what "cosign signing-config create" with no flags
// writes (3.1.7, run). Signing with it uploads nothing anywhere but to the registry the image lives in; with
// it, cosign also does not fetch the Sigstore TUF repository (run: a sealed sign-blob succeeded).
const emptySigningConfig = `{"mediaType":"application/vnd.dev.sigstore.signingconfig.v0.2+json","rekorTlogConfig":{},"tsaConfig":{}}`

// DefaultDecisionMaxAge is how old a gate decision may be when it is used to sign.
const DefaultDecisionMaxAge = time.Hour

// maxClockSkew is how far in the future a decision may lie (clocks of two CI machines).
const maxClockSkew = 2 * time.Minute

// SignRequest asks for one signature. Exactly one of Image and Blob is set.
type SignRequest struct {
	// Decision is the gate decision for the artifact. Signing is refused unless it is a pass (GateAllows).
	Decision *policy.Decision
	// Now is the moment of signing, against which the decision's age is measured. Required.
	Now time.Time
	// MaxAge bounds the age of the decision (default DefaultDecisionMaxAge).
	MaxAge time.Duration

	// Image is "registry/repository@sha256:<hex>". A tag is refused: what is signed must be what was judged.
	Image string
	// Blob is the path of a file to sign; BundleOut is where the bundle is written (must not exist yet).
	Blob      string
	BundleOut string

	// Key is the path of a cosign private key file (as "cosign generate-key-pair" writes it).
	Key string
	// KeyPassword is the key's password as a configuration secret ("${NAME}"). It is resolved here, registered
	// for masking, and given to cosign alone, through its environment (COSIGN_PASSWORD) — never as an argument.
	// Unset means the key has no password.
	KeyPassword config.Secret
	Resolver    *config.Resolver

	Tools *toolchain.Toolchain
	// WorkDir is a private directory for the signing configuration. Required.
	WorkDir string
}

// Signed says what was signed.
type Signed struct {
	Subject string // the image reference or the blob path
	Bundle  string // for a blob: the bundle written
	Tool    string // cosign version
}

// ErrGateNotPassed is returned (wrapped) when the decision does not allow signing.
var ErrGateNotPassed = errors.New("게이트를 통과하지 않은 산출물은 서명하지 않아요")

// GateAllows says whether a decision allows signing at now: it must be a pass of the current decision format,
// consistent in itself — no error, no blocking finding, no blocking provider problem — and judged no longer
// than maxAge ago (and not in the future). The verdict is not taken at its word: a decision whose findings
// contradict "pass" is refused.
func GateAllows(d *policy.Decision, now time.Time, maxAge time.Duration) error {
	if maxAge <= 0 {
		maxAge = DefaultDecisionMaxAge
	}
	switch {
	case d == nil:
		return fmt.Errorf("%w: 게이트 판정이 없어요", ErrGateNotPassed)
	case d.Schema != policy.DecisionSchema:
		return fmt.Errorf("%w: 판정 형식이 %s 가 아니에요 (%q)", ErrGateNotPassed, policy.DecisionSchema, d.Schema)
	case d.Verdict != policy.VerdictPass || d.ExitCode() != policy.ExitPass:
		return fmt.Errorf("%w: 판정이 %q 예요", ErrGateNotPassed, d.Verdict)
	case len(d.Errors) > 0:
		return fmt.Errorf("%w: 판정에 오류가 있어요", ErrGateNotPassed)
	case now.IsZero() || d.JudgedAt.IsZero():
		return fmt.Errorf("%w: 판정 시각이나 서명 시각이 없어요", ErrGateNotPassed)
	case d.JudgedAt.After(now.Add(maxClockSkew)):
		return fmt.Errorf("%w: 판정 시각이 미래예요", ErrGateNotPassed)
	case now.Sub(d.JudgedAt) > maxAge:
		return fmt.Errorf("%w: 판정이 %s 보다 오래됐어요", ErrGateNotPassed, maxAge)
	}
	for _, f := range d.Findings {
		switch f.Outcome {
		case policy.OutcomeWarn, policy.OutcomeRecord, policy.OutcomeIgnored, policy.OutcomeBaselined:
		default:
			return fmt.Errorf("%w: 판정에 배포를 막는 문제(%s)가 있어요", ErrGateNotPassed, f.Finding.ID)
		}
	}
	for _, p := range d.ProviderProblems {
		if p.Outcome != policy.OutcomeWarn {
			return fmt.Errorf("%w: 제공자 %s 의 검사가 제대로 끝나지 않았어요", ErrGateNotPassed, p.Provider)
		}
	}
	return nil
}

// Sign signs an image digest or a file with a key, after GateAllows. It uploads nothing to a transparency
// log; an image signature is stored in the image's registry.
func Sign(ctx context.Context, req SignRequest) (*Signed, error) {
	if err := GateAllows(req.Decision, req.Now, req.MaxAge); err != nil {
		return nil, err
	}
	if (req.Image == "") == (req.Blob == "") {
		return nil, errors.New("이미지와 파일 중 정확히 하나를 서명해야 해요")
	}
	if req.Key == "" || !filepath.IsAbs(req.Key) {
		return nil, errors.New("서명 키 파일의 절대 경로가 필요해요")
	}
	if req.Tools == nil || req.WorkDir == "" {
		return nil, errors.New("도구 모음과 작업 폴더가 필요해요")
	}
	password := ""
	if req.KeyPassword.IsSet() {
		if req.Resolver == nil {
			return nil, errors.New("키 암호를 풀 Resolver 가 없어요")
		}
		var err error
		if password, err = req.Resolver.Secret(req.KeyPassword); err != nil {
			return nil, fmt.Errorf("키 암호: %w", err)
		}
	}
	sc := filepath.Join(req.WorkDir, "signing-config.json")
	if err := os.WriteFile(sc, []byte(emptySigningConfig), 0o600); err != nil {
		return nil, err
	}
	var args []string
	signed := &Signed{}
	env := map[string]string{}
	if req.Image != "" {
		ref, err := parseImageRef(req.Image)
		if err != nil {
			return nil, err
		}
		if ref.Digest == "" || ref.Tag != "" {
			return nil, errors.New("이미지는 저장소@sha256:<다이제스트> 로만 서명해요 (태그 없이)")
		}
		args = []string{"sign", "--key=" + req.Key, "--signing-config=" + sc, "--yes=true", "--upload=true", ref.pinned()}
		signed.Subject = ref.pinned()
	} else {
		if !filepath.IsAbs(req.Blob) || req.BundleOut == "" || !filepath.IsAbs(req.BundleOut) {
			return nil, errors.New("파일과 번들은 절대 경로로 적어야 해요")
		}
		info, err := os.Lstat(req.Blob)
		if err != nil {
			return nil, err
		}
		if !info.Mode().IsRegular() {
			return nil, fmt.Errorf("%s: %w", req.Blob, errLink)
		}
		if _, err := os.Lstat(req.BundleOut); err == nil {
			return nil, fmt.Errorf("번들 파일이 이미 있어요: %s", req.BundleOut)
		}
		args = []string{"sign-blob", "--key=" + req.Key, "--signing-config=" + sc, "--bundle=" + req.BundleOut, "--yes=true", req.Blob}
		signed.Subject, signed.Bundle = req.Blob, req.BundleOut
		sealed, err := req.Tools.Sealed()
		if err != nil {
			return nil, err
		}
		env = sealed
	}
	// Set even when empty: cosign then neither prompts nor reads a password from anywhere else.
	env["COSIGN_PASSWORD"] = password
	env["TUF_ROOT"] = filepath.Join(req.WorkDir, "tuf")
	if err := os.MkdirAll(env["TUF_ROOT"], 0o700); err != nil {
		return nil, err
	}
	tool, err := req.Tools.Binary(ctx, toolName)
	if err != nil {
		return nil, err
	}
	out, err := req.Tools.Run(ctx, tool, toolchain.Cmd{Args: args, Dir: req.WorkDir, Env: env, MaxStdout: 1 << 20, MaxStderr: maxStderrBytes})
	if err != nil {
		return nil, err
	}
	if out.ExitCode != 0 {
		// The message can name the key path, never the password: it is not an argument, and the toolchain's
		// redactor masks it because Resolver.Secret registered it.
		return nil, fmt.Errorf("cosign 서명이 실패했어요 (종료 코드 %d): %s", out.ExitCode, orUnknown(lastError(out.Stderr)))
	}
	if req.Blob != "" {
		if info, err := os.Lstat(req.BundleOut); err != nil || !info.Mode().IsRegular() || info.Size() == 0 {
			return nil, errors.New("cosign 이 성공으로 끝났지만 번들 파일을 쓰지 않았어요")
		}
	}
	signed.Tool = tool.Version
	return signed, nil
}

func lastError(stderr []byte) string {
	_, msg := classify(stderr)
	return msg
}
