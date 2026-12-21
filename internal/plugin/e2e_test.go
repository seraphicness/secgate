package plugin

import (
	"bytes"
	"compress/flate"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/seraphicness/secgate/internal/core"
	"github.com/seraphicness/secgate/internal/providers/ptest"
)

var (
	rustOnce sync.Once
	rustPath string
	rustHash string
	rustErr  error
)

// realPlugin builds plugins/proto-scan with cargo, offline, and returns the executable and its SHA-256. The
// test is skipped where cargo is not installed. SECGATE_CARGO_TARGET names a target directory to reuse
// between runs; by default the build goes to a fresh temporary directory.
func realPlugin(t *testing.T) (string, string) {
	t.Helper()
	cargo, err := exec.LookPath("cargo")
	if err != nil {
		t.Skip("cargo is not installed: the end-to-end test with the Rust plugin needs it")
	}
	rustOnce.Do(func() {
		target := os.Getenv("SECGATE_CARGO_TARGET")
		if target == "" {
			if target, rustErr = os.MkdirTemp("", "secgate-cargo-*"); rustErr != nil {
				return
			}
		}
		manifest, err := filepath.Abs(filepath.Join("..", "..", "plugins", "Cargo.toml"))
		if err != nil {
			rustErr = err
			return
		}
		cmd := exec.Command(cargo, "build", "--offline", "--locked", "--release", "-j", "2", "-p", "proto-scan", "--manifest-path", manifest)
		cmd.Env = append(os.Environ(), "CARGO_TARGET_DIR="+target)
		if out, err := cmd.CombinedOutput(); err != nil {
			rustErr = err
			rustPath = string(out)
			return
		}
		exe := "proto-scan"
		if runtime.GOOS == "windows" {
			exe += ".exe"
		}
		rustPath = filepath.Join(target, "release", exe)
		data, err := os.ReadFile(rustPath)
		if err != nil {
			rustErr = err
			return
		}
		sum := sha256.Sum256(data)
		rustHash = hex.EncodeToString(sum[:])
	})
	if rustErr != nil {
		t.Fatalf("cargo build: %v\n%s", rustErr, rustPath)
	}
	return rustPath, rustHash
}

// keys are freshly generated private keys in the encodings proto-scan recognises. They exist only in memory
// and in the temporary tree of one test.
type keys struct {
	pkcs1, pkcs8RSA, sec1, pkcs8EC, pkcs8Ed25519 []byte
	cert, pub                                    []byte
}

func generate(t *testing.T) keys {
	t.Helper()
	rk, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	ek, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, edk, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var k keys
	k.pkcs1 = x509.MarshalPKCS1PrivateKey(rk)
	must := func(b []byte, err error) []byte {
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	k.pkcs8RSA = must(x509.MarshalPKCS8PrivateKey(rk))
	k.sec1 = must(x509.MarshalECPrivateKey(ek))
	k.pkcs8EC = must(x509.MarshalPKCS8PrivateKey(ek))
	k.pkcs8Ed25519 = must(x509.MarshalPKCS8PrivateKey(edk))
	k.pub = must(x509.MarshalPKIXPublicKey(&rk.PublicKey))
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test.invalid"},
		NotBefore: time.Unix(0, 0), NotAfter: time.Unix(1e9, 0)}
	k.cert = must(x509.CreateCertificate(rand.Reader, tmpl, tmpl, &rk.PublicKey, rk))
	return k
}

// blob puts data between binary noise, the way a constant sits in an executable.
func blob(data []byte) string {
	return "\x7fELF\x00\x01\x02" + strings.Repeat("\x00\x90", 64) + string(data) + strings.Repeat("\x00\xcc", 64)
}

func pemOf(typ string, der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der})
}

func TestEndToEndRustPlugin(t *testing.T) {
	path, hash := realPlugin(t)
	k := generate(t)
	files := map[string]string{
		"bin/pkcs1.so":       blob(k.pkcs1),
		"bin/pkcs8-rsa.bin":  blob(k.pkcs8RSA),
		"bin/sec1.dat":       blob(k.sec1),
		"bin/pkcs8-ec.o":     blob(k.pkcs8EC),
		"bin/ed25519.wasm":   blob(k.pkcs8Ed25519),
		"bin/pem-rsa.dll":    blob(pemOf("RSA PRIVATE KEY", k.pkcs1)),
		"bin/pem-pkcs8.exe":  blob(pemOf("PRIVATE KEY", k.pkcs8EC)),
		"bin/pem-ec.bin":     blob(pemOf("EC PRIVATE KEY", k.sec1)),
		"ok/cert.der":        string(k.cert),
		"ok/cert-pem.bin":    blob(pemOf("CERTIFICATE", k.cert)),
		"ok/pub.bin":         blob(k.pub),
		"ok/pub-pem.bin":     blob(pemOf("PUBLIC KEY", k.pub)),
		"ok/library.so":      blob([]byte("-----BEGIN PRIVATE KEY-----\x00-----END PRIVATE KEY-----\x00%s")),
		"ok/text-with-key.c": string(pemOf("PRIVATE KEY", k.pkcs8RSA)), // a text file: not proto-scan's to examine
	}
	dir := t.TempDir()
	for rel, content := range files {
		ptest.WriteFile(t, dir, rel, content)
	}
	res := ptest.Run(t, NewProtoScan(), dir, config(path, hash, ""))
	ptest.MustBeOK(t, res)
	want := map[string]string{
		"bin/pkcs1.so":      "key.der-private",
		"bin/pkcs8-rsa.bin": "key.der-private",
		"bin/sec1.dat":      "key.der-private",
		"bin/pkcs8-ec.o":    "key.der-private",
		"bin/ed25519.wasm":  "key.der-private",
		"bin/pem-rsa.dll":   "key.pem-private",
		"bin/pem-pkcs8.exe": "key.pem-private",
		"bin/pem-ec.bin":    "key.pem-private",
	}
	for rel, id := range want {
		f := ptest.MustFind(t, res, id, rel)
		if f.Severity != core.SeverityCritical || f.Kind != core.KindSecret || f.Check != CheckBinaryKeys.ID {
			t.Errorf("%s: %+v", rel, f)
		}
	}
	if len(res.Findings) != len(want) {
		t.Fatalf("findings beyond the planted keys:\n  %s", strings.Join(ptest.Listing(res), "\n  "))
	}
	if res.Tool == nil || res.Tool.Version != "0.1.0" {
		t.Fatalf("tool: %+v", res.Tool)
	}
	// No text of the result carries key material: no 16-character run of any key's base64 or hex.
	secrets := [][]byte{k.pkcs1, k.pkcs8RSA, k.sec1, k.pkcs8EC, k.pkcs8Ed25519}
	for _, f := range res.Findings {
		text := strings.Join([]string{f.Title, f.Description, f.Remediation, f.Evidence, f.Location.String(), f.Anchor}, "|")
		for _, s := range secrets {
			for _, enc := range []string{base64.StdEncoding.EncodeToString(s), hex.EncodeToString(s)} {
				for i := 0; i+16 <= len(enc); i += 16 {
					if strings.Contains(text, enc[i:i+16]) {
						t.Fatalf("finding %s carries key material", f.ID)
					}
				}
			}
		}
	}

	// The same tree without the keys passes.
	clean := t.TempDir()
	for rel, content := range files {
		if strings.HasPrefix(rel, "ok/") {
			ptest.WriteFile(t, clean, rel, content)
		}
	}
	res = ptest.Run(t, NewProtoScan(), clean, config(path, hash, ""))
	ptest.MustBeClean(t, res)
	if ptest.CheckStatus(res, CheckBinaryKeys.ID) != core.CheckPass {
		t.Fatal("clean tree did not pass")
	}
}

func TestEndToEndUndecidedBlockIsAGap(t *testing.T) {
	path, hash := realPlugin(t)
	dir := t.TempDir()
	ptest.WriteFile(t, dir, "a.bin", blob([]byte("-----BEGIN PRIVATE KEY-----\nMIIEplaceholder\n-----END PRIVATE KEY-----")))
	res := ptest.Run(t, NewProtoScan(), dir, config(path, hash, ""))
	ptest.MustBeOK(t, res)
	g := ptest.MustFind(t, res, "gap.pem-unverified", "a.bin")
	if g.Kind != core.KindGap {
		t.Fatalf("%+v", g)
	}
}

// TestKnownGaps pins what proto-scan does not see. Each case has a control that shows the same key is found
// when the limit does not apply, so that the test notices when a limit goes away.
func TestKnownGaps(t *testing.T) {
	path, hash := realPlugin(t)
	k := generate(t)
	var deflated bytes.Buffer
	w, _ := flate.NewWriter(&deflated, flate.BestCompression)
	// Base64 text compresses, so its bytes change; DER is near random and deflate keeps much of it verbatim,
	// which is why a compressed key is not reliably hidden either — the limit is "not reliably found".
	w.Write(pemOf("PRIVATE KEY", k.pkcs8RSA))
	w.Close()
	utf16 := func(b []byte) []byte {
		out := make([]byte, 0, 2*len(b))
		for _, c := range b {
			out = append(out, c, 0)
		}
		return out
	}
	cases := []struct {
		name, gapFile, controlFile string
		gap, control               []byte
	}{
		{"compressed", "z.bin", "plain.bin", deflated.Bytes(), pemOf("PRIVATE KEY", k.pkcs8RSA)},
		{"utf-16 PEM", "wide.bin", "narrow.bin", utf16(pemOf("PRIVATE KEY", k.pkcs8RSA)), pemOf("PRIVATE KEY", k.pkcs8RSA)},
		{"bare base64", "b64.bin", "pem.bin", []byte(base64.StdEncoding.EncodeToString(k.pkcs8RSA)), pemOf("PRIVATE KEY", k.pkcs8RSA)},
		{"raw seed", "seed.bin", "pkcs8.bin", k.pkcs8Ed25519[len(k.pkcs8Ed25519)-32:], k.pkcs8Ed25519},
		{"text file", "key.c", "key.bin", pemOf("PRIVATE KEY", k.pkcs8RSA), pemOf("PRIVATE KEY", k.pkcs8RSA)},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			dir := t.TempDir()
			gapContent := blob(c.gap)
			if c.name == "text file" {
				gapContent = string(c.gap) // no NUL byte and a text extension: not selected
			}
			ptest.WriteFile(t, dir, c.gapFile, gapContent)
			ptest.WriteFile(t, dir, c.controlFile, blob(c.control))
			res := ptest.Run(t, NewProtoScan(), dir, config(path, hash, ""))
			ptest.MustBeOK(t, res)
			for _, f := range res.Findings {
				if f.Location.Path == c.gapFile {
					t.Fatalf("%s is now found (%s): update the documented limits", c.name, f.ID)
				}
			}
			found := false
			for _, f := range res.Findings {
				found = found || f.Location.Path == c.controlFile
			}
			if !found {
				t.Fatalf("control %s not found:\n  %s", c.controlFile, strings.Join(ptest.Listing(res), "\n  "))
			}
		})
	}
}
