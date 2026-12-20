package redact

import (
	"encoding/base64"
	"net/url"
	"strings"
	"sync"
	"testing"
)

func TestRegisteredSecretIsMaskedInEveryEncoding(t *testing.T) {
	const secret = "p@ss w0rd/with+odd=chars"
	r := New()
	r.Add(secret)
	inputs := []string{
		"raw: " + secret,
		"query: ?key=" + url.QueryEscape(secret),
		"path: /x/" + url.PathEscape(secret),
		"basic: " + base64.StdEncoding.EncodeToString([]byte(secret)),
		"b64url: " + base64.RawURLEncoding.EncodeToString([]byte(secret)),
		strings.Repeat(secret+" ", 3),
	}
	for _, in := range inputs {
		out := r.String(in)
		for _, form := range []string{secret, url.QueryEscape(secret), base64.StdEncoding.EncodeToString([]byte(secret))} {
			if strings.Contains(out, form) {
				t.Errorf("secret survived in %q → %q", in, out)
			}
		}
		if !strings.Contains(out, Mask) {
			t.Errorf("nothing masked in %q → %q", in, out)
		}
	}
}

func TestLongerSecretIsMaskedWhole(t *testing.T) {
	r := New()
	r.Add("abcdef", "abcdefghijkl")
	if got := r.String("x abcdefghijkl y"); got != "x "+Mask+" y" {
		t.Errorf("got %q: the longer secret must be replaced as one piece", got)
	}
}

func TestShortValuesAreNotRegistered(t *testing.T) {
	r := New()
	r.Add("abc", "", "  ")
	if got := r.String("abc abc"); got != "abc abc" {
		t.Errorf("a 3-character value was masked: %q", got)
	}
}

func TestCredentialShapesAreMaskedWithoutRegistration(t *testing.T) {
	r := New()
	// Assembled at run time so that no credential-shaped literal sits in this repository.
	jwt := "eyJ" + strings.Repeat("a", 20) + ".eyJ" + strings.Repeat("b", 20) + "." + strings.Repeat("c", 20)
	ghToken := "ghp_" + strings.Repeat("A1b2", 9)
	pem := "-----BEGIN RSA PRIVATE KEY-----\nMIIabc\ndef==\n-----END RSA PRIVATE KEY-----"
	cases := map[string]string{
		"jwt":            "token is " + jwt + " ok",
		"bearer header":  "Authorization: Bearer abcDEF123456789xyz",
		"basic header":   "authorization: Basic dXNlcjpwYXNzd29yZA==",
		"github token":   "found " + ghToken,
		"aws key id":     "key AKIA" + strings.Repeat("Q", 16),
		"private key":    "before\n" + pem + "\nafter",
		"password field": `{"password": "hunter2hunter2"}`,
		"api key param":  "GET /v1/x?api_key=0123456789abcdef&page=2",
		"cookie header":  "Cookie: session=abcdef0123456789",
		"secret env":     "CLIENT_SECRET=s3cr3t-value-123",
	}
	leaks := []string{jwt, "abcDEF123456789xyz", "dXNlcjpwYXNzd29yZA==", ghToken, "MIIabc", "hunter2hunter2", "0123456789abcdef", "s3cr3t-value-123"}
	for name, in := range cases {
		out := r.String(in)
		if !strings.Contains(out, Mask) {
			t.Errorf("%s: nothing masked: %q", name, out)
		}
		for _, leak := range leaks {
			if strings.Contains(out, leak) {
				t.Errorf("%s: %q survived: %q", name, leak, out)
			}
		}
	}
	// What surrounds the credential stays readable.
	if out := r.String("GET /v1/x?api_key=0123456789abcdef&page=2"); !strings.Contains(out, "page=2") || !strings.Contains(out, "api_key=") {
		t.Errorf("context around the credential was lost: %q", out)
	}
	if out := r.String("before\n" + pem + "\nafter"); !strings.HasPrefix(out, "before") || !strings.HasSuffix(out, "after") {
		t.Errorf("text around the key block was lost: %q", out)
	}
}

func TestOrdinaryTextIsLeftAlone(t *testing.T) {
	r := New()
	for _, in := range []string{
		"",
		"scanned 128 files in 3.2s, 0 findings",
		"infra/main.tf:12 google_storage_bucket.public is publicly readable",
		"CVE-2024-1234 lodash@4.17.15 fixed in 4.17.21",
		"토큰 만료 시간이 너무 길어요 (30일)",
		"sha256:7addb2e70ff1c0ffee00112233445566778899aabbccddeeff00112233445566",
		"https://example.com/docs/authentication#tokens",
		"APIGatewayProxyRequestEvent handler in src/APIResponseSerializer.ts",
		"the token bucket allows 10 requests per second",
		"password policy: at least 12 characters",
	} {
		if out := r.String(in); out != in {
			t.Errorf("ordinary text changed: %q → %q", in, out)
		}
	}
}

func TestKnownLeavesProseAloneButStillMasksTokens(t *testing.T) {
	r := New()
	r.Add("registered-secret-value")
	title := "session: cookie without Secure flag (token: rotating)"
	if got := r.Known(title); got != title {
		t.Errorf("Known changed ordinary prose: %q", got)
	}
	if got := r.String(title); got == title {
		t.Errorf("String is expected to be the aggressive one, got %q", got)
	}
	ghToken := "ghp_" + strings.Repeat("A1b2", 9)
	got := r.Known("leaked " + ghToken + " and registered-secret-value")
	if strings.Contains(got, ghToken) || strings.Contains(got, "registered-secret-value") {
		t.Errorf("Known must still mask token shapes and registered values: %q", got)
	}
}

func TestNilRedactorStillMasksPatterns(t *testing.T) {
	var r *Redactor
	if out := r.String("Authorization: Bearer abcDEF123456789xyz"); strings.Contains(out, "abcDEF") {
		t.Errorf("nil redactor leaked: %q", out)
	}
}

func TestLinesKeepsTheTail(t *testing.T) {
	r := New()
	r.Add("topsecretvalue")
	got := r.Lines("one\r\ntwo\nthree topsecretvalue\nfour\n", 2)
	if got != "three "+Mask+"\nfour" {
		t.Errorf("Lines = %q", got)
	}
}

func TestHint(t *testing.T) {
	if got := Hint("short"); got != Mask {
		t.Errorf("a short secret must not be hinted at all: %q", got)
	}
	long := "abcd" + strings.Repeat("x", 30)
	if got := Hint(long); got != "abcd…"+Mask || strings.Contains(got, "xxxx") {
		t.Errorf("Hint = %q", got)
	}
}

func TestConcurrentUse(t *testing.T) {
	r := New()
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			r.Add(strings.Repeat(string(rune('a'+i)), 12))
			_ = r.String("some text " + strings.Repeat("a", 12))
		}(i)
	}
	wg.Wait()
	if out := r.String(strings.Repeat("c", 12)); out != Mask {
		t.Errorf("after concurrent Add: %q", out)
	}
}
