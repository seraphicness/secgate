// Package redact keeps credentials out of everything secgate prints or stores: logs, result files, reports.
//
// Two layers:
//   - values the configuration marked as secret are registered and masked exactly, in the encodings they
//     commonly travel in (raw, URL-encoded, base64);
//   - anything shaped like a credential (a JWT, a bearer header, a private key, "password=...") is masked
//     by pattern, so a token secgate never knew about is not written out either.
package redact

import (
	"encoding/base64"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"sync"
)

// Mask replaces a credential in text.
const Mask = "[redacted]"

// minSecretLen: shorter values are not registered. Masking every occurrence of a 3-letter string would shred
// the output without protecting anything a 3-letter secret could protect.
const minSecretLen = 6

// Redactor masks registered secret values and credential-shaped text. Safe for concurrent use.
type Redactor struct {
	mu      sync.RWMutex
	secrets []string // longest first, so a secret containing another is masked whole
	seen    map[string]bool
}

// New returns an empty redactor.
func New() *Redactor {
	return &Redactor{seen: make(map[string]bool)}
}

// Add registers secret values. Each is masked wherever it appears, also URL-encoded or base64-encoded.
func (r *Redactor) Add(values ...string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	changed := false
	for _, v := range values {
		v = strings.TrimSpace(v)
		if len(v) < minSecretLen {
			continue
		}
		for _, form := range []string{
			v,
			url.QueryEscape(v),
			url.PathEscape(v),
			base64.StdEncoding.EncodeToString([]byte(v)),
			base64.RawURLEncoding.EncodeToString([]byte(v)),
		} {
			if len(form) >= minSecretLen && !r.seen[form] {
				r.seen[form] = true
				r.secrets = append(r.secrets, form)
				changed = true
			}
		}
	}
	if changed {
		sort.SliceStable(r.secrets, func(i, j int) bool { return len(r.secrets[i]) > len(r.secrets[j]) })
	}
}

// Patterns for credential-shaped text. Go's regexp engine runs in linear time, so hostile input cannot stall it.
var patterns = []*regexp.Regexp{
	// PEM private keys, whole block.
	regexp.MustCompile(`-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----`),
	// JSON Web Tokens (three base64url parts, the first two starting like {"...).
	regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]*`),
	// Well-known token formats.
	regexp.MustCompile(`\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})`),
	regexp.MustCompile(`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`),
	regexp.MustCompile(`\bAIza[0-9A-Za-z_-]{30,}`),
	regexp.MustCompile(`\bya29\.[0-9A-Za-z_-]{20,}`),
	regexp.MustCompile(`\bxox[abeprs]-[0-9A-Za-z-]{10,}`),
	regexp.MustCompile(`\bsk-[A-Za-z0-9_-]{24,}`),
}

// Patterns with a prefix worth keeping ("Authorization: Bearer " stays, the credential goes).
var keyedPatterns = []*regexp.Regexp{
	regexp.MustCompile(`(?i)\b((?:bearer|basic|token)\s+)[A-Za-z0-9._~+/=-]{8,}`),
	regexp.MustCompile(`(?i)((?:pass(?:word|wd)?|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|session(?:[_-]?id)?|authorization|cookie|credential)s?["']?\s*[:=]\s*["']?)[^\s"',;&<>]{6,}`),
}

// String returns s with every credential masked: registered values, token shapes, and anything that follows a
// word like "password" or "token". Use it for text that comes from outside: tool output, responses, evidence.
func (r *Redactor) String(s string) string {
	s = r.Known(s)
	for _, re := range keyedPatterns {
		s = re.ReplaceAllString(s, "${1}"+Mask)
	}
	return s
}

// Known masks registered values and unmistakable token shapes only. It leaves ordinary prose alone, so it is
// the one to use for text secgate wrote itself, such as a finding's title ("session: cookie without Secure").
func (r *Redactor) Known(s string) string {
	if s == "" {
		return s
	}
	if r != nil {
		r.mu.RLock()
		for _, secret := range r.secrets {
			if strings.Contains(s, secret) {
				s = strings.ReplaceAll(s, secret, Mask)
			}
		}
		r.mu.RUnlock()
	}
	for _, re := range patterns {
		s = re.ReplaceAllString(s, Mask)
	}
	return s
}

// Lines masks s and keeps only its last n lines: enough of a tool's error output to explain a failure.
func (r *Redactor) Lines(s string, n int) string {
	lines := strings.Split(strings.TrimSpace(strings.ReplaceAll(s, "\r\n", "\n")), "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return r.String(strings.Join(lines, "\n"))
}

// Hint shows that a credential was present without revealing it: the first four characters of a long value,
// nothing of a short one. Use it when evidence has to say which token was involved.
func Hint(secret string) string {
	if len(secret) < 20 {
		return Mask
	}
	return secret[:4] + "…" + Mask
}
