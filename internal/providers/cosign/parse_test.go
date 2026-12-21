package cosign

import (
	"strings"
	"testing"
	"unicode/utf8"
)

func TestParseClaims(t *testing.T) {
	good := claimsFor(digestA)
	cases := []struct {
		name string
		in   string
		ok   bool
	}{
		{"as printed", good, true},
		{"without leading blank line", strings.TrimSpace(good), true},
		{"older payload type", strings.Replace(good, "https://sigstore.dev/cosign/sign/v1", "cosign container image signature", 1), true},
		{"optional with annotations", strings.Replace(good, `"optional":{}`, `"optional":{"a":"b"}`, 1), true},
		{"optional null", strings.Replace(good, `"optional":{}`, `"optional":null`, 1), true},
		{"empty", "", false},
		{"empty array", "[]", false},
		{"not an array", `{"critical":{}}`, false},
		{"unknown type", strings.Replace(good, "https://sigstore.dev/cosign/sign/v1", "other", 1), false},
		{"no digest", strings.Replace(good, digestA+`"},"type"`, `"},"type"`, 1), false},
		{"upper-case digest", strings.Replace(good, `"docker-manifest-digest":"sha256:69b`, `"docker-manifest-digest":"sha256:69B`, 1), false},
		{"unknown field", strings.Replace(good, `"optional":{}`, `"optional":{},"extra":1`, 1), false},
		{"unknown field in critical", strings.Replace(good, `"type":`, `"x":1,"type":`, 1), false},
		{"duplicate key", strings.Replace(good, `"optional":{}`, `"optional":{},"optional":{}`, 1), false},
		{"duplicate digest key", strings.Replace(good, `"image":{"docker-manifest-digest":"`+digestA+`"}`, `"image":{"docker-manifest-digest":"`+digestB+`","docker-manifest-digest":"`+digestA+`"}`, 1), false},
		{"trailing value", good + "[]", false},
		{"trailing text", good + "Verified", false},
		{"invalid utf-8", strings.Replace(good, "registry", "regi\xffstry", 1), false},
		{"deep nesting", "[" + strings.Repeat(`{"optional":`, 100) + "1" + strings.Repeat("}", 100) + "]", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, err := parseClaims([]byte(c.in))
			if (err == nil) != c.ok {
				t.Fatalf("err = %v, want ok=%v", err, c.ok)
			}
			if c.ok && got[0].Critical.Image.DockerManifestDigest != digestA {
				t.Fatalf("digest %q", got[0].Critical.Image.DockerManifestDigest)
			}
		})
	}
	// Bounds: at the limit of entries and above it.
	one := strings.TrimSuffix(strings.TrimPrefix(strings.TrimSpace(good), "["), "]")
	at := "[" + strings.TrimSuffix(strings.Repeat(one+",", maxEntries), ",") + "]"
	if _, err := parseClaims([]byte(at)); err != nil {
		t.Fatalf("%d claims: %v", maxEntries, err)
	}
	over := "[" + strings.TrimSuffix(strings.Repeat(one+",", maxEntries+1), ",") + "]"
	if _, err := parseClaims([]byte(over)); err == nil {
		t.Fatal("more claims than the bound were accepted")
	}
	if _, err := parseClaims(make([]byte, maxClaimsBytes+1)); err == nil {
		t.Fatal("output above the byte bound was accepted")
	}
}

func TestParseAttestations(t *testing.T) {
	good := statementLine(spdx, digestA)
	cases := []struct {
		name string
		in   string
		ok   bool
	}{
		{"one", good, true},
		{"two with crlf", strings.ReplaceAll(good+good, "\n", "\r\n"), true},
		{"statement v1", statementWith(`"_type":"https://in-toto.io/Statement/v1"`), true},
		{"empty", "\n\n", false},
		{"wrong payload type", strings.Replace(good, "application/vnd.in-toto+json", "text/plain", 1), false},
		{"no signatures", strings.Replace(good, `[{"sig":"MEUCIQ"}]`, `[]`, 1), false},
		{"bad base64", strings.Replace(good, `"payload":"`, `"payload":"!`, 1), false},
		{"unknown statement type", statementWith(`"_type":"x"`), false},
		{"no subject", statementWith(`"_type":"https://in-toto.io/Statement/v0.1","subject":[]`), false},
		{"duplicate key in statement", statementWith(`"_type":"https://in-toto.io/Statement/v0.1","_type":"https://in-toto.io/Statement/v0.1"`), false},
		{"unknown envelope field", strings.Replace(good, `"payloadType"`, `"x":1,"payloadType"`, 1), false},
		{"second value on a line", strings.TrimSuffix(good, "\n") + "{}\n", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, err := parseAttestations([]byte(c.in))
			if (err == nil) != c.ok {
				t.Fatalf("err = %v, want ok=%v", err, c.ok)
			}
			if c.ok && !got[0].covers(digestA) {
				t.Fatal("statement does not cover the digest")
			}
		})
	}
	st, _ := parseAttestations([]byte(good))
	if st[0].covers(digestB) || st[0].covers("sha512:00") {
		t.Fatal("covers another digest")
	}
}

// statementWith builds an envelope whose statement starts with the given members, then a subject (unless
// given) and a predicate.
func statementWith(head string) string {
	body := "{" + head
	if !strings.Contains(head, `"subject"`) {
		body += `,"subject":[{"name":"n","digest":{"sha256":"` + strings.TrimPrefix(digestA, "sha256:") + `"}}]`
	}
	body += `,"predicateType":"` + spdx + `","predicate":{}}`
	return `{"payload":"` + b64(body) + `","payloadType":"application/vnd.in-toto+json","signatures":[{"sig":"MEUCIQ"}]}` + "\n"
}

func TestClassify(t *testing.T) {
	cases := []struct {
		stderr string
		want   failure
	}{
		{"Error: " + msgMissing, failMissing},
		{"Error: " + msgWrongKey, failUntrusted},
		{"Error: " + msgWrongID, failUntrusted},
		{"Error: " + msgTampered, failUntrusted},
		{"Error: " + msgCert, failCertificate},
		{"Error: " + msgSCT, failCertificate},
		{"Error: " + msgTlog, failTlog},
		{"Error: " + msgNoPredicate, failNoPredicate},
		{"Error: " + msgNoAttest, failNoPredicate},
		{"Error: expected key signature, not certificate", failUntrusted},
		{"Error: signature time outside of public key validity window", failUntrusted},
		{"Error: failed to verify timestamps: threshold not met for verified signed timestamps: 0 < 1; error: %!w(<nil>)", failTimestamp},
		{"Error: " + msgNetwork, failUnknown},
		{"", failUnknown},
		// A fragment outside an "Error:" line decides nothing.
		{"WARNING: " + msgMissing + "\nError: something else", failUnknown},
		// The last "Error:" line decides.
		{"Error: " + msgMissing + "\r\nError: " + msgNetwork + "\r\n", failUnknown},
		{"Error: " + msgNetwork + "\nError: " + msgMissing, failMissing},
	}
	for _, c := range cases {
		got, _ := classify([]byte(c.stderr))
		if got != c.want {
			t.Errorf("classify(%q) = %d, want %d", c.stderr, got, c.want)
		}
	}
	_, msg := classify([]byte("Error: a\x1b[31mb‮c\n"))
	if strings.ContainsAny(msg, "\x1b‮") {
		t.Fatalf("control characters kept: %q", msg)
	}
	_, msg = classify([]byte("Error: " + strings.Repeat("x", 5000)))
	if utf8.RuneCountInString(msg) > 300 {
		t.Fatalf("message not bounded: %d", len(msg))
	}
}

func TestStrictJSON(t *testing.T) {
	for in, ok := range map[string]bool{
		`{"a":1,"b":{"a":2}}`:           true,
		`[{"a":1},{"a":1}]`:             true,
		`{"a":{"b":1},"c":[1,{"d":2}]}`: true,
		`{"a":1,"a":2}`:                 false,
		`{"a":{"b":1},"a":2}`:           false,
		`{"a":[],"b":{},"b":1}`:         false,
		`1 2`:                           false,
		``:                              false,
		"\"\xff\"":                      false,
		`{"a":`:                         false,
	} {
		if err := strictJSON([]byte(in)); (err == nil) != ok {
			t.Errorf("strictJSON(%q) = %v, want ok=%v", in, err, ok)
		}
	}
	depth := func(n int) string { return strings.Repeat("[", n) + strings.Repeat("]", n) }
	if err := strictJSON([]byte(depth(maxJSONDepth))); err != nil {
		t.Fatalf("depth at the bound: %v", err)
	}
	if err := strictJSON([]byte(depth(maxJSONDepth + 1))); err == nil {
		t.Fatal("depth above the bound accepted")
	}
}

func FuzzParseClaims(f *testing.F) {
	f.Add([]byte(claimsFor(digestA)))
	f.Add([]byte(`[{"critical":{},"optional":{}}]`))
	f.Add([]byte(`{"a":1,"a":2}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		claims, err := parseClaims(data)
		if err != nil {
			return
		}
		// Property: whatever is accepted is strict JSON and names valid digests only.
		if strictJSON(data) != nil {
			t.Fatal("accepted output that is not strict JSON")
		}
		for _, c := range claims {
			if !digestPattern.MatchString(c.Critical.Image.DockerManifestDigest) {
				t.Fatal("accepted a claim without a valid digest")
			}
		}
	})
}

func FuzzParseAttestations(f *testing.F) {
	f.Add([]byte(statementLine(spdx, digestA)))
	f.Add([]byte("{}\n{}"))
	f.Fuzz(func(t *testing.T, data []byte) {
		list, err := parseAttestations(data)
		if err == nil && len(list) == 0 {
			t.Fatal("accepted without statements")
		}
	})
}

func FuzzClassify(f *testing.F) {
	f.Add([]byte("Error: " + msgMissing))
	f.Add([]byte("Error: \x1b[0m"))
	f.Fuzz(func(t *testing.T, data []byte) {
		_, msg := classify(data)
		if utf8.RuneCountInString(msg) > 300 || strings.ContainsAny(msg, "\n\r\x1b") {
			t.Fatalf("message not clean: %q", msg)
		}
	})
}

func FuzzStrictJSON(f *testing.F) {
	f.Add([]byte(`{"a":[1,{"b":2}]}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		_ = strictJSON(data)
	})
}

func TestOutputBounds(t *testing.T) {
	// A valid claim padded beyond the byte bound.
	padded := strings.Replace(claimsFor(digestA), "[", "["+strings.Repeat(" ", maxClaimsBytes), 1)
	if _, err := parseClaims([]byte(padded)); err == nil || !strings.Contains(err.Error(), "너무 커요") {
		t.Fatalf("output above the byte bound: %v", err)
	}
	// Attestations: at the count bound and above it.
	line := statementLine(spdx, digestA)
	if _, err := parseAttestations([]byte(strings.Repeat(line, maxEntries))); err != nil {
		t.Fatalf("%d attestations: %v", maxEntries, err)
	}
	if _, err := parseAttestations([]byte(strings.Repeat(line, maxEntries+1))); err == nil {
		t.Fatal("more attestations than the bound were accepted")
	}
}
