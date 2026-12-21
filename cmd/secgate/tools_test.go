package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/seraphicness/secgate/internal/pins"
	"github.com/seraphicness/secgate/internal/toolchain"
)

// served answers every download with body; it counts the requests.
type served struct {
	body  []byte
	calls int
}

func (s *served) RoundTrip(*http.Request) (*http.Response, error) {
	s.calls++
	return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(s.body)), Header: http.Header{}}, nil
}

// toolsApp pins one raw tool, "faketool", to the hash of want and serves body for it.
func toolsApp(t *testing.T, want, body []byte) (*app, *served, string) {
	t.Helper()
	sum := sha256.Sum256(want)
	set, err := pins.Parse([]byte(fmt.Sprintf(`{"binaries":{"faketool":{"repo":"example/faketool","tag":"v1.0.0","version":"1.0.0","bin":"faketool","raw":true,
		"assets":{"test/arch":{"file":"faketool-bin","sha256":"%s"}}}},"images":{}}`, hex.EncodeToString(sum[:]))))
	if err != nil {
		t.Fatal(err)
	}
	srv := &served{body: body}
	cache := t.TempDir()
	a := testApp()
	a.toolOptions = func(o *toolchain.Options) {
		o.Pins, o.Transport, o.Platform = set, srv, "test/arch"
		if o.CacheDir == "" {
			// Never the cache of the machine: a test that loses its cache folder downloads into a folder of its own.
			o.CacheDir = filepath.Join(t.TempDir(), "unexpected")
		}
	}
	return a, srv, cache
}

func TestToolsFetchesAndVerifies(t *testing.T) {
	content := []byte("pretend executable")
	a, srv, cache := toolsApp(t, content, content)
	o := runApp(t, context.Background(), a, "tools", "--cache-dir", cache)
	mustCode(t, o, exitPass)
	sum := sha256.Sum256(content)
	mustContain(t, o.stdout, "sha256:"+hex.EncodeToString(sum[:]))
	if srv.calls != 1 {
		t.Errorf("downloads: %d", srv.calls)
	}
	// Offline, the cached file is verified again and used.
	o = runApp(t, context.Background(), a, "tools", "--cache-dir", cache, "--offline", "faketool")
	mustCode(t, o, exitPass)
	if srv.calls != 1 {
		t.Errorf("offline run downloaded")
	}
}

func TestToolsRefusesAWrongDownload(t *testing.T) {
	a, _, cache := toolsApp(t, []byte("the pinned build"), []byte("something else"))
	o := runApp(t, context.Background(), a, "tools", "--cache-dir", cache)
	mustCode(t, o, exitError)
	mustContain(t, o.stderr, "faketool")
	if strings.Contains(o.stdout, "sha256:") {
		t.Errorf("a tool that failed was listed as ready:\n%s", o.stdout)
	}
}

func TestToolsOfflineWithoutCacheFails(t *testing.T) {
	a, srv, cache := toolsApp(t, []byte("x"), []byte("x"))
	o := runApp(t, context.Background(), a, "tools", "--offline", "--cache-dir", cache)
	mustCode(t, o, exitError)
	if srv.calls != 0 {
		t.Error("offline downloaded")
	}
}

func TestToolsCacheFromEnvironment(t *testing.T) {
	a, _, cache := toolsApp(t, []byte("x"), []byte("x"))
	a.lookupEnv = func(name string) (string, bool) {
		if name == "SECGATE_CACHE_DIR" {
			return cache, true
		}
		return "", false
	}
	mustCode(t, runApp(t, context.Background(), a, "tools"), exitPass)
	if _, err := os.Stat(filepath.Join(cache, "downloads", "faketool")); err != nil {
		t.Fatalf("the cache of the variable was not used: %v", err)
	}
	// The cache now holds it: offline works through the same variable.
	mustCode(t, runApp(t, context.Background(), a, "tools", "--offline"), exitPass)
}
