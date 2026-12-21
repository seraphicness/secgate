package cosign

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"unicode/utf8"
)

// Bounds of what is read from cosign. A verification prints a few hundred bytes per signature; an attestation
// carries its predicate (an SBOM can be large).
const (
	maxClaimsBytes      = 4 << 20
	maxAttestationBytes = 64 << 20
	maxEntries          = 256
	maxJSONDepth        = 64
	maxStderrBytes      = 1 << 20
)

// The claim types cosign prints for a verified image signature. The first is what 3.1.7 prints for every
// signature it verified (run); the second is the type of the classic "simple signing" payload of signatures
// in the older format (cosign source, payload/cosign.go — not run here).
var claimTypes = map[string]bool{
	"https://sigstore.dev/cosign/sign/v1": true,
	"cosign container image signature":    true,
}

// claim is one verified signature as "cosign verify" prints it on standard output.
type claim struct {
	Critical struct {
		Identity struct {
			DockerReference string `json:"docker-reference"`
		} `json:"identity"`
		Image struct {
			DockerManifestDigest string `json:"docker-manifest-digest"`
		} `json:"image"`
		Type string `json:"type"`
	} `json:"critical"`
	// Optional holds annotations and, for older signatures, the signer's details. It is not judged.
	Optional json.RawMessage `json:"optional"`
}

// parseClaims reads the standard output of "cosign verify": one JSON array with one object per verified
// signature, after an empty line. Anything else — a second value, an unknown field, a duplicate key, a claim
// without digest — is an error: what cannot be read exactly was not verified.
func parseClaims(out []byte) ([]claim, error) {
	if len(out) > maxClaimsBytes {
		return nil, errors.New("cosign 출력이 너무 커요")
	}
	if err := strictJSON(out); err != nil {
		return nil, fmt.Errorf("cosign 출력을 읽지 못했어요: %w", err)
	}
	var claims []claim
	if err := decodeOne(out, &claims); err != nil {
		return nil, fmt.Errorf("cosign 출력을 읽지 못했어요: %w", err)
	}
	if len(claims) == 0 {
		return nil, errors.New("cosign 이 검증에 성공했다고 하면서 서명을 하나도 내놓지 않았어요")
	}
	if len(claims) > maxEntries {
		return nil, fmt.Errorf("서명이 너무 많아요 (%d 개 넘음)", maxEntries)
	}
	for i, c := range claims {
		if !claimTypes[c.Critical.Type] {
			return nil, fmt.Errorf("서명 %d 의 종류가 알 수 없는 값이에요 (%q)", i+1, clip(c.Critical.Type, 80))
		}
		if !digestPattern.MatchString(c.Critical.Image.DockerManifestDigest) {
			return nil, fmt.Errorf("서명 %d 에 올바른 이미지 다이제스트가 없어요", i+1)
		}
	}
	return claims, nil
}

// envelope is a DSSE envelope as "cosign verify-attestation" prints it, one per line.
type envelope struct {
	Payload     string `json:"payload"`
	PayloadType string `json:"payloadType"`
	Signatures  []struct {
		KeyID string `json:"keyid"`
		Sig   string `json:"sig"`
	} `json:"signatures"`
}

// statement is the in-toto statement inside an envelope.
type statement struct {
	Type          string          `json:"_type"`
	Subject       []subjectDigest `json:"subject"`
	PredicateType string          `json:"predicateType"`
	Predicate     json.RawMessage `json:"predicate"`
}

type subjectDigest struct {
	Name   string            `json:"name"`
	Digest map[string]string `json:"digest"`
}

var statementTypes = map[string]bool{
	"https://in-toto.io/Statement/v0.1": true, // what 3.1.7 writes (run)
	"https://in-toto.io/Statement/v1":   true, // the current in-toto specification (documentation)
}

// parseAttestations reads the standard output of "cosign verify-attestation": one DSSE envelope per line,
// each carrying a base64 in-toto statement. Every line must be a complete, well-formed envelope.
func parseAttestations(out []byte) ([]statement, error) {
	if len(out) > maxAttestationBytes {
		return nil, errors.New("cosign 출력이 너무 커요")
	}
	var list []statement
	sc := bufio.NewScanner(bytes.NewReader(out))
	sc.Buffer(make([]byte, 0, 64<<10), maxAttestationBytes)
	for sc.Scan() {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		if len(list) == maxEntries {
			return nil, fmt.Errorf("증명이 너무 많아요 (%d 개 넘음)", maxEntries)
		}
		st, err := parseEnvelope(line)
		if err != nil {
			return nil, fmt.Errorf("증명 %d 을 읽지 못했어요: %w", len(list)+1, err)
		}
		list = append(list, st)
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("cosign 출력을 읽지 못했어요: %w", err)
	}
	if len(list) == 0 {
		return nil, errors.New("cosign 이 검증에 성공했다고 하면서 증명을 하나도 내놓지 않았어요")
	}
	return list, nil
}

func parseEnvelope(line []byte) (statement, error) {
	if err := strictJSON(line); err != nil {
		return statement{}, err
	}
	var env envelope
	if err := decodeOne(line, &env); err != nil {
		return statement{}, err
	}
	if env.PayloadType != "application/vnd.in-toto+json" {
		return statement{}, fmt.Errorf("내용 종류가 in-toto 가 아니에요 (%q)", clip(env.PayloadType, 80))
	}
	if len(env.Signatures) == 0 {
		return statement{}, errors.New("서명이 없는 봉투예요")
	}
	payload, err := base64.StdEncoding.Strict().DecodeString(env.Payload)
	if err != nil {
		return statement{}, errors.New("내용이 올바른 base64 가 아니에요")
	}
	if err := strictJSON(payload); err != nil {
		return statement{}, err
	}
	var st statement
	if err := decodeOne(payload, &st); err != nil {
		return statement{}, err
	}
	if !statementTypes[st.Type] {
		return statement{}, fmt.Errorf("in-toto 문장 종류를 알 수 없어요 (%q)", clip(st.Type, 80))
	}
	if st.PredicateType == "" || len(st.Subject) == 0 {
		return statement{}, errors.New("증명에 종류나 대상이 없어요")
	}
	return st, nil
}

// covers reports whether the statement names the digest among its subjects.
func (st statement) covers(digest string) bool {
	hex, ok := strings.CutPrefix(digest, "sha256:")
	if !ok {
		return false
	}
	for _, s := range st.Subject {
		if s.Digest["sha256"] == hex {
			return true
		}
	}
	return false
}

// decodeOne decodes exactly one JSON value into out, refusing unknown fields and trailing data.
func decodeOne(data []byte, out any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(out); err != nil {
		return err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return errors.New("값 뒤에 다른 내용이 있어요")
	}
	return nil
}

// strictJSON checks what encoding/json lets through: invalid UTF-8 (silently replaced), duplicate object keys
// (the last one silently wins), and nesting deep enough to exhaust the stack of a later reader.
func strictJSON(data []byte) error {
	if !utf8.Valid(data) {
		return errors.New("UTF-8 이 아닌 글자가 있어요")
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	type frame struct {
		object bool
		keys   map[string]bool
		key    bool // the next token of an object is a key
	}
	var stack []*frame
	values := 0
	// valueDone records that a value of the enclosing object ended: its next token is a key.
	valueDone := func() {
		if len(stack) > 0 && stack[len(stack)-1].object {
			stack[len(stack)-1].key = true
		}
	}
	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return err
		}
		if len(stack) > 0 {
			if top := stack[len(stack)-1]; top.object && top.key {
				if d, ok := tok.(json.Delim); ok && d == '}' {
					stack = stack[:len(stack)-1]
					valueDone()
					continue
				}
				k, _ := tok.(string)
				if top.keys[k] {
					return fmt.Errorf("키 %q 가 두 번 나와요", clip(k, 40))
				}
				top.keys[k] = true
				top.key = false
				continue
			}
		} else {
			values++
			if values > 1 {
				return errors.New("값이 둘 이상이에요")
			}
		}
		if d, ok := tok.(json.Delim); ok {
			switch d {
			case '{', '[':
				if len(stack) >= maxJSONDepth {
					return errors.New("너무 깊이 중첩돼 있어요")
				}
				stack = append(stack, &frame{object: d == '{', keys: map[string]bool{}, key: d == '{'})
				continue
			case ']':
				stack = stack[:len(stack)-1]
			}
		}
		valueDone()
	}
	if len(stack) > 0 {
		return errors.New("값이 끝나지 않았어요")
	}
	if values == 0 {
		return errors.New("내용이 없어요")
	}
	return nil
}

// failure is how cosign refused a verification, as far as its error message tells.
type failure int

const (
	failUnknown     failure = iota // not one of the refusals below: an error of the run, never a finding alone
	failMissing                    // nothing signed it at all
	failUntrusted                  // signed, but not verifiably by a configured identity (or not this content)
	failCertificate                // the signing certificate is not trusted: chain, validity period, SCT
	failTlog                       // the required transparency-log entry is missing or does not verify
	failTimestamp                  // the required signed timestamp is missing or does not verify
	failNoPredicate                // no attestation of the asked-for predicate type
)

// refusals maps fragments of cosign's error messages to what they mean. Each fragment was produced by
// cosign 3.1.7 in a run; the integration tests repeat the runs; order matters, the first match wins.
var refusals = []struct {
	fragment string
	means    failure
}{
	{"none of the attestations matched the predicate type", failNoPredicate},
	{"no signatures found", failMissing},
	{"no signatures associated with the image saved in", failMissing},
	{"not enough verified log entries from transparency log", failTlog},
	{"failed to verify log inclusion", failTlog},
	{"threshold not met for verified signed timestamps", failTimestamp},
	{"failed to verify signed certificate timestamp", failCertificate},
	{"leaf certificate verification failed", failCertificate},
	{"no matching CertificateIdentity found", failUntrusted},
	{"accepted signatures do not match threshold", failUntrusted},
	{"invalid signature when validating ASN.1 encoded signature", failUntrusted},
	{"expected key signature, not certificate", failUntrusted},
	{"signature time outside of public key validity window", failUntrusted},
}

// classify finds cosign's last "Error:" line and says what it means. Nothing is read from other lines: a
// warning that happens to contain a fragment must not turn into a verdict.
func classify(stderr []byte) (failure, string) {
	var last string
	for _, line := range strings.Split(string(stderr), "\n") {
		line = strings.TrimRight(line, "\r")
		if rest, ok := strings.CutPrefix(line, "Error: "); ok {
			last = rest
		}
	}
	if last == "" {
		return failUnknown, ""
	}
	shown := clip(oneLine(last), 300)
	// "no matching attestations: " with nothing after it is what 3.1.7 says when an image carries no
	// attestation at all (run).
	if strings.TrimSpace(last) == "no matching attestations:" {
		return failNoPredicate, shown
	}
	for _, r := range refusals {
		if strings.Contains(last, r.fragment) {
			return r.means, shown
		}
	}
	return failUnknown, shown
}

// oneLine removes control characters, including ANSI escapes and bidirectional controls, and folds spaces.
func oneLine(s string) string {
	s = strings.Map(func(r rune) rune {
		if r == utf8.RuneError || r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0) {
			return ' '
		}
		switch {
		case r >= 0x200b && r <= 0x200f, r >= 0x202a && r <= 0x202e, r >= 0x2066 && r <= 0x2069, r == 0xfeff:
			return ' '
		}
		return r
	}, s)
	return strings.Join(strings.Fields(s), " ")
}

// clip bounds text to max runes.
func clip(s string, max int) string {
	if utf8.RuneCountInString(s) <= max {
		return s
	}
	r := []rune(s)
	return string(r[:max-1]) + "…"
}
