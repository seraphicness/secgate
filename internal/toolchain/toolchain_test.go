package toolchain

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/seraphicness/secgate/internal/pins"
	"github.com/seraphicness/secgate/internal/redact"
)

// TestMain doubles as the "tool" the tests run: with SECGATE_TEST_HELPER set, the test binary behaves like a
// small program instead of running tests. That gives a real executable to download, unpack, verify and execute.
func TestMain(m *testing.M) {
	switch os.Getenv("SECGATE_TEST_HELPER") {
	case "":
		os.Exit(m.Run())
	case "env":
		env := map[string]string{}
		for _, kv := range os.Environ() {
			k, v, _ := strings.Cut(kv, "=")
			env[strings.ToUpper(k)] = v
		}
		_ = json.NewEncoder(os.Stdout).Encode(env)
	case "args":
		_ = json.NewEncoder(os.Stdout).Encode(os.Args[1:])
	case "sleep":
		time.Sleep(2 * time.Minute)
	case "flood":
		chunk := bytes.Repeat([]byte("x"), 64<<10)
		for i := 0; i < 64; i++ {
			os.Stdout.Write(chunk)
		}
	case "flooderr":
		chunk := bytes.Repeat([]byte("e"), 64<<10)
		for i := 0; i < 4; i++ {
			os.Stderr.Write(chunk)
		}
	case "lines":
		// A log: many lines nobody reads, a few that matter, and a last one that is not ended.
		var log bytes.Buffer
		for i := 0; i < 20000; i++ {
			fmt.Fprintf(&log, "noise %d %s\n", i, strings.Repeat("x", 100))
			if i%1000 == 0 {
				fmt.Fprintf(&log, "keep %d\n", i)
			}
		}
		log.WriteString("keep last")
		os.Stderr.Write(log.Bytes())
	case "reach":
		// What a program that reads untrusted input could reach for: another program, and the network.
		_, gitErr := exec.LookPath("git")
		request, _ := http.NewRequest(http.MethodGet, "https://registry.example.invalid/v1/modules", nil)
		proxy, _ := http.ProxyFromEnvironment(request)
		answer := map[string]any{"git": gitErr == nil, "proxy": ""}
		if proxy != nil {
			answer["proxy"] = proxy.String()
		}
		_ = json.NewEncoder(os.Stdout).Encode(answer)
	case "exit3":
		fmt.Fprintln(os.Stderr, "boom: Authorization: Bearer abcDEF123456789xyz")
		os.Exit(3)
	}
	os.Exit(0)
}

func sum(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

func selfBytes(t *testing.T) []byte {
	t.Helper()
	b, err := os.ReadFile(os.Args[0])
	if err != nil {
		t.Fatal(err)
	}
	return b
}

type entry struct {
	name string
	body []byte
	link bool
}

func zipOf(t *testing.T, entries ...entry) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, e := range entries {
		hdr := &zip.FileHeader{Name: e.name, Method: zip.Deflate}
		hdr.SetMode(0o755)
		if e.link {
			hdr.SetMode(os.ModeSymlink | 0o777)
		}
		w, err := zw.CreateHeader(hdr)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write(e.body); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func tgzOf(t *testing.T, entries ...entry) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for _, e := range entries {
		hdr := &tar.Header{Name: e.name, Mode: 0o755, Size: int64(len(e.body)), Typeflag: tar.TypeReg}
		if e.link {
			hdr.Typeflag, hdr.Linkname, hdr.Size = tar.TypeSymlink, string(e.body), 0
		}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatal(err)
		}
		if !e.link {
			if _, err := tw.Write(e.body); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// fakeRelease serves release files from memory and counts requests.
type fakeRelease struct {
	files map[string][]byte // by URL path
	hits  atomic.Int32
	// redirect, when set, answers every request with a redirect to this address.
	redirect string
}

func (f *fakeRelease) RoundTrip(req *http.Request) (*http.Response, error) {
	f.hits.Add(1)
	if f.redirect != "" {
		return &http.Response{StatusCode: http.StatusFound, Header: http.Header{"Location": {f.redirect}}, Body: io.NopCloser(strings.NewReader("")), Request: req}, nil
	}
	// EscapedPath is what goes on the wire: a tag with a slash must arrive as one escaped segment.
	body, ok := f.files[req.URL.EscapedPath()]
	if !ok || req.URL.Scheme != "https" || req.URL.Host != "github.com" {
		return &http.Response{StatusCode: http.StatusNotFound, Body: io.NopCloser(strings.NewReader("")), Request: req}, nil
	}
	return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(bytes.NewReader(body)), Request: req}, nil
}

const testPlatform = "test/arch"

// setup builds a toolchain whose only pinned tool, "demo", is the given release file.
func setup(t *testing.T, file string, content []byte, pinned string, mut func(*Options)) (*Toolchain, *fakeRelease, *[]string) {
	t.Helper()
	set := &pins.Set{Binaries: map[string]pins.Binary{
		"demo": {Repo: "owner/demo", Tag: "tools/v1.2.3", Version: "1.2.3", Bin: "demo", Raw: !strings.Contains(file, "."),
			Assets: map[string]pins.Asset{testPlatform: {File: file, SHA256: pinned}}},
	}}
	rel := &fakeRelease{files: map[string][]byte{"/owner/demo/releases/download/tools%2Fv1.2.3/" + file: content}}
	var logs []string
	opts := Options{
		Pins: set, CacheDir: t.TempDir(), Transport: rel, Platform: testPlatform, Redactor: redact.New(),
		Logf: func(format string, args ...any) { logs = append(logs, fmt.Sprintf(format, args...)) },
	}
	if mut != nil {
		mut(&opts)
	}
	tc, err := New(opts)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { tc.Close() })
	return tc, rel, &logs
}

func TestDownloadVerifyUnpackRun(t *testing.T) {
	self := selfBytes(t)
	for _, kind := range []string{"demo.zip", "demo.tar.gz", "demo.tgz", "demo"} {
		t.Run(kind, func(t *testing.T) {
			var file []byte
			switch {
			case strings.HasSuffix(kind, ".zip"):
				file = zipOf(t, entry{name: "README.md", body: []byte("hi")}, entry{name: "demo-1.2.3/demo.exe", body: self})
			case kind == "demo":
				file = self
			default:
				file = tgzOf(t, entry{name: "LICENSE", body: []byte("x")}, entry{name: "./demo", body: self})
			}
			tc, rel, _ := setup(t, kind, file, sum(file), nil)
			tool, err := tc.Binary(context.Background(), "demo")
			if err != nil {
				t.Fatal(err)
			}
			if tool.SHA256 != sum(self) || tool.Version != "1.2.3" || tool.Source != kind {
				t.Fatalf("tool = %+v", tool)
			}
			if !strings.HasPrefix(tool.Path, tc.private) {
				t.Fatalf("the executable must live in the private directory, got %s", tool.Path)
			}
			// A second request reuses the verified executable without another download.
			if again, _ := tc.Binary(context.Background(), "demo"); again != tool || rel.hits.Load() != 1 {
				t.Fatalf("expected one download and a reused tool, got %d downloads", rel.hits.Load())
			}
			out, err := tc.Run(context.Background(), tool, Cmd{Args: []string{"a b", "--flag=$(whoami)", ";rm"}, Env: map[string]string{"SECGATE_TEST_HELPER": "args"}})
			if err != nil || out.ExitCode != 0 {
				t.Fatalf("run failed: %v, exit %d, stderr %s", err, out.ExitCode, out.Stderr)
			}
			var got []string
			if err := json.Unmarshal(out.Stdout, &got); err != nil || len(got) != 3 || got[1] != "--flag=$(whoami)" {
				t.Fatalf("arguments must arrive verbatim, without a shell: %q (%v)", out.Stdout, err)
			}
		})
	}
}

func TestWrongHashIsNeverUnpackedOrKept(t *testing.T) {
	file := zipOf(t, entry{name: "demo", body: []byte("not what was pinned")})
	tc, _, _ := setup(t, "demo.zip", file, strings.Repeat("0", 64), nil)
	_, err := tc.Binary(context.Background(), "demo")
	if err == nil || !strings.Contains(err.Error(), "SHA-256") {
		t.Fatalf("a download with the wrong hash must be refused, got %v", err)
	}
	var kept []string
	_ = filepath.WalkDir(tc.opts.CacheDir, func(p string, d os.DirEntry, _ error) error {
		if d != nil && !d.IsDir() {
			kept = append(kept, p)
		}
		return nil
	})
	if len(kept) != 0 {
		t.Fatalf("a refused download was left in the cache: %v", kept)
	}
	if entries, _ := os.ReadDir(filepath.Join(tc.private, "bin", "demo")); len(entries) != 0 {
		t.Fatalf("something was unpacked from a refused download: %v", entries)
	}
}

func TestPoisonedCacheIsDetected(t *testing.T) {
	file := zipOf(t, entry{name: "demo", body: selfBytes(t)})
	tc, rel, logs := setup(t, "demo.zip", file, sum(file), nil)
	cached := filepath.Join(tc.opts.CacheDir, "downloads", "demo", "1.2.3", "demo.zip")
	if err := os.MkdirAll(filepath.Dir(cached), 0o755); err != nil {
		t.Fatal(err)
	}
	evil := zipOf(t, entry{name: "demo", body: []byte("planted by someone with access to the cache")})
	if err := os.WriteFile(cached, evil, 0o644); err != nil {
		t.Fatal(err)
	}
	tool, err := tc.Binary(context.Background(), "demo")
	if err != nil {
		t.Fatal(err)
	}
	if tool.SHA256 != sum(selfBytes(t)) || rel.hits.Load() != 1 {
		t.Fatalf("the planted file must be discarded and the real one fetched (downloads: %d)", rel.hits.Load())
	}
	if len(*logs) == 0 || !strings.Contains(strings.Join(*logs, "\n"), "해시와 달라") {
		t.Errorf("replacing a poisoned cache entry must be logged: %v", *logs)
	}
	if got, _ := os.ReadFile(cached); sum(got) != sum(file) {
		t.Error("the cache still holds the planted file")
	}
}

func TestOfflineIsVisibleToProviders(t *testing.T) {
	on, _, _ := setup(t, "demo", []byte("x"), sum([]byte("x")), func(o *Options) { o.Offline = true })
	off, _, _ := setup(t, "demo", []byte("x"), sum([]byte("x")), nil)
	if !on.Offline() || off.Offline() {
		t.Fatalf("Offline() = %v and %v, want true and false", on.Offline(), off.Offline())
	}
}

func TestOffline(t *testing.T) {
	file := zipOf(t, entry{name: "demo", body: selfBytes(t)})
	tc, rel, _ := setup(t, "demo.zip", file, sum(file), func(o *Options) { o.Offline = true })
	if _, err := tc.Binary(context.Background(), "demo"); err == nil || rel.hits.Load() != 0 {
		t.Fatalf("offline with an empty cache must fail without touching the network: %v (%d requests)", err, rel.hits.Load())
	}
	cached := filepath.Join(tc.opts.CacheDir, "downloads", "demo", "1.2.3", "demo.zip")
	_ = os.MkdirAll(filepath.Dir(cached), 0o755)
	if err := os.WriteFile(cached, file, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := tc.Binary(context.Background(), "demo"); err != nil || rel.hits.Load() != 0 {
		t.Fatalf("offline with a valid cached file must work: %v", err)
	}
}

func TestUnknownToolAndPlatform(t *testing.T) {
	file := zipOf(t, entry{name: "demo", body: []byte("x")})
	tc, _, _ := setup(t, "demo.zip", file, sum(file), nil)
	if _, err := tc.Binary(context.Background(), "curl"); err == nil || !strings.Contains(err.Error(), "고정 목록에 없어요") {
		t.Errorf("a tool that is not pinned must be refused: %v", err)
	}
	other, _, _ := setup(t, "demo.zip", file, sum(file), func(o *Options) { o.Platform = "plan9/mips" })
	if _, err := other.Binary(context.Background(), "demo"); err == nil || !strings.Contains(err.Error(), "플랫폼") {
		t.Errorf("a platform without a pin must be refused: %v", err)
	}
	if _, err := tc.Image("nginx"); err == nil {
		t.Error("an image that is not pinned must be refused")
	}
}

func TestRedirectToPlainHTTPIsRefused(t *testing.T) {
	file := zipOf(t, entry{name: "demo", body: []byte("x")})
	tc, rel, _ := setup(t, "demo.zip", file, sum(file), nil)
	rel.redirect = "http://mirror.example.com/demo.zip"
	if _, err := tc.Binary(context.Background(), "demo"); err == nil || !strings.Contains(err.Error(), "non-HTTPS") {
		t.Fatalf("a redirect to plain HTTP must be refused: %v", err)
	}
}

func TestHostileArchives(t *testing.T) {
	good := []byte("the real program")
	cases := []struct {
		name    string
		archive func(t *testing.T) (string, []byte)
		wantErr string // "" = must succeed and yield `good`
	}{
		{"zip: path traversal in the entry name is irrelevant", func(t *testing.T) (string, []byte) {
			return "a.zip", zipOf(t, entry{name: "../../../../tmp/evil/demo", body: good})
		}, ""},
		{"tar: absolute entry name is irrelevant", func(t *testing.T) (string, []byte) {
			return "a.tar.gz", tgzOf(t, entry{name: "/etc/cron.d/demo", body: good})
		}, ""},
		{"zip: backslash separators", func(t *testing.T) (string, []byte) {
			return "a.zip", zipOf(t, entry{name: `pkg\bin\demo.exe`, body: good})
		}, ""},
		{"zip: a symlink named like the program is not a candidate", func(t *testing.T) (string, []byte) {
			return "a.zip", zipOf(t, entry{name: "demo", body: []byte("/etc/passwd"), link: true})
		}, "기대한 실행 파일이 없어요"},
		{"tar: a symlink named like the program is not a candidate", func(t *testing.T) (string, []byte) {
			return "a.tgz", tgzOf(t, entry{name: "demo", body: []byte("/etc/passwd"), link: true})
		}, "기대한 실행 파일이 없어요"},
		{"zip: two candidates", func(t *testing.T) (string, []byte) {
			return "a.zip", zipOf(t, entry{name: "demo", body: good}, entry{name: "x/demo", body: []byte("other")})
		}, "둘 이상"},
		{"tar: two candidates", func(t *testing.T) (string, []byte) {
			return "a.tar.gz", tgzOf(t, entry{name: "demo", body: good}, entry{name: "x/demo.exe", body: []byte("other")})
		}, "둘 이상"},
		{"zip: similar name is not a candidate", func(t *testing.T) (string, []byte) {
			return "a.zip", zipOf(t, entry{name: "demo-helper", body: good}, entry{name: "demo.sh", body: good})
		}, "기대한 실행 파일이 없어요"},
		{"zip: larger than the limit", func(t *testing.T) (string, []byte) {
			return "a.zip", zipOf(t, entry{name: "demo", body: bytes.Repeat([]byte("A"), 4096)})
		}, "허용 크기"},
		{"tar: larger than the limit", func(t *testing.T) (string, []byte) {
			return "a.tgz", tgzOf(t, entry{name: "demo", body: bytes.Repeat([]byte("A"), 4096)})
		}, "허용 크기"},
		{"unknown format", func(t *testing.T) (string, []byte) { return "a.rar", []byte("Rar!") }, "압축 형식"},
		{"not really a zip", func(t *testing.T) (string, []byte) { return "a.zip", []byte("plain text") }, "zip"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			dir := t.TempDir()
			file, data := c.archive(t)
			archive := filepath.Join(dir, file)
			if err := os.WriteFile(archive, data, 0o644); err != nil {
				t.Fatal(err)
			}
			out := filepath.Join(dir, "out")
			if err := os.Mkdir(out, 0o700); err != nil {
				t.Fatal(err)
			}
			dest := filepath.Join(out, "demo.bin")
			err := extractBinary(archive, "demo", dest, 1024)
			if c.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), c.wantErr) {
					t.Fatalf("want an error mentioning %q, got %v", c.wantErr, err)
				}
				if _, statErr := os.Stat(dest); statErr == nil {
					t.Fatal("a refused archive left a file behind")
				}
			} else {
				if err != nil {
					t.Fatal(err)
				}
				if got, _ := os.ReadFile(dest); !bytes.Equal(got, good) {
					t.Fatalf("extracted %q", got)
				}
			}
			// Whatever the archive said, nothing may exist outside the destination file.
			var files []string
			_ = filepath.WalkDir(dir, func(p string, d os.DirEntry, _ error) error {
				if d != nil && !d.IsDir() {
					files = append(files, filepath.Base(p))
				}
				return nil
			})
			for _, f := range files {
				if f != file && f != "demo.bin" {
					t.Errorf("unexpected file written: %s", f)
				}
			}
		})
	}
}

func demoTool(t *testing.T) (*Toolchain, *Tool) {
	t.Helper()
	file := selfBytes(t)
	tc, _, _ := setup(t, "demo", file, sum(file), nil)
	tool, err := tc.Binary(context.Background(), "demo")
	if err != nil {
		t.Fatal(err)
	}
	return tc, tool
}

func TestToolsSeeNoCredentials(t *testing.T) {
	secrets := map[string]string{
		"GITHUB_TOKEN": "tok-github", "GH_TOKEN": "tok-gh", "ACTIONS_ID_TOKEN_REQUEST_TOKEN": "tok-oidc",
		"GOOGLE_APPLICATION_CREDENTIALS": "/keys/sa.json", "AWS_SECRET_ACCESS_KEY": "tok-aws",
		"CLOUDSDK_AUTH_ACCESS_TOKEN": "tok-gcloud", "NPM_TOKEN": "tok-npm", "SECGATE_TEST_UNRELATED": "anything",
		"DEMO_ALLOWED": "explicitly passed",
	}
	for k, v := range secrets {
		t.Setenv(k, v)
	}
	tc, tool := demoTool(t)
	out, err := tc.Run(context.Background(), tool, Cmd{
		Env:     map[string]string{"SECGATE_TEST_HELPER": "env", "DEMO_SET": "yes"},
		PassEnv: []string{"DEMO_ALLOWED", "DEMO_NOT_SET_ANYWHERE"},
	})
	if err != nil || out.ExitCode != 0 {
		t.Fatalf("run failed: %v %s", err, out.Stderr)
	}
	var env map[string]string
	if err := json.Unmarshal(out.Stdout, &env); err != nil {
		t.Fatal(err)
	}
	for k := range secrets {
		if _, leaked := env[k]; leaked && k != "DEMO_ALLOWED" {
			t.Errorf("%s reached the tool", k)
		}
	}
	if env["DEMO_ALLOWED"] != "explicitly passed" || env["DEMO_SET"] != "yes" {
		t.Errorf("explicitly passed variables are missing: %v", env)
	}
	if _, ok := env["DEMO_NOT_SET_ANYWHERE"]; ok {
		t.Error("an unset variable must not be invented")
	}
	if env["PATH"] == "" {
		t.Error("PATH must be passed")
	}
	// The tool's "home" is a throw-away directory, not the user's.
	real, _ := os.UserHomeDir()
	for _, k := range []string{"HOME", "USERPROFILE", "XDG_CONFIG_HOME", "APPDATA", "TMPDIR", "TEMP"} {
		v := env[k]
		if v == "" || !strings.HasPrefix(v, tc.private) || (real != "" && strings.HasPrefix(v, real) && !strings.HasPrefix(tc.private, real)) {
			t.Errorf("%s = %q, want a directory under the private run directory", k, v)
		}
		if info, err := os.Stat(v); err != nil || !info.IsDir() {
			t.Errorf("%s points to a directory that does not exist: %q", k, v)
		}
	}
}

func TestTamperedExecutableIsNotRun(t *testing.T) {
	tc, tool := demoTool(t)
	f, err := os.OpenFile(tool.Path, os.O_WRONLY|os.O_APPEND, 0)
	if err != nil {
		t.Fatal(err)
	}
	f.Write([]byte("tampered"))
	f.Close()
	_, err = tc.Run(context.Background(), tool, Cmd{Env: map[string]string{"SECGATE_TEST_HELPER": "args"}})
	if err == nil || !strings.Contains(err.Error(), "바뀌었어요") {
		t.Fatalf("an executable changed after verification must not run: %v", err)
	}
}

func TestTimeoutKillsTheTool(t *testing.T) {
	tc, tool := demoTool(t)
	start := time.Now()
	_, err := tc.Run(context.Background(), tool, Cmd{Env: map[string]string{"SECGATE_TEST_HELPER": "sleep"}, Timeout: 700 * time.Millisecond})
	if !errors.Is(err, ErrTimeout) {
		t.Fatalf("want ErrTimeout, got %v", err)
	}
	if took := time.Since(start); took > 30*time.Second {
		t.Fatalf("the tool was not stopped promptly (%s)", took)
	}

	ctx, cancel := context.WithCancel(context.Background())
	go func() { time.Sleep(300 * time.Millisecond); cancel() }()
	_, err = tc.Run(ctx, tool, Cmd{Env: map[string]string{"SECGATE_TEST_HELPER": "sleep"}})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("want context.Canceled, got %v", err)
	}
}

func TestOutputIsBoundedAndFlagged(t *testing.T) {
	tc, tool := demoTool(t)
	out, err := tc.Run(context.Background(), tool, Cmd{Env: map[string]string{"SECGATE_TEST_HELPER": "flood"}, MaxStdout: 1000})
	if err != nil {
		t.Fatal(err)
	}
	if len(out.Stdout) != 1000 || !out.StdoutTruncated {
		t.Fatalf("kept %d bytes, truncated=%v; want 1000 and true", len(out.Stdout), out.StdoutTruncated)
	}
	full, err := tc.Run(context.Background(), tool, Cmd{Env: map[string]string{"SECGATE_TEST_HELPER": "flood"}})
	if err != nil || full.StdoutTruncated || len(full.Stdout) != 64*(64<<10) {
		t.Fatalf("an output within the limit must be complete: %d bytes, truncated=%v, %v", len(full.Stdout), full.StdoutTruncated, err)
	}
}

// A caller that reads a tool's log to learn whether the run was complete must be told when the log was cut.
func TestErrorOutputIsBoundedAndFlagged(t *testing.T) {
	tc, tool := demoTool(t)
	out, err := tc.Run(context.Background(), tool, Cmd{Env: map[string]string{"SECGATE_TEST_HELPER": "flooderr"}, MaxStderr: 1000})
	if err != nil {
		t.Fatal(err)
	}
	if len(out.Stderr) != 1000 || !out.StderrTruncated || out.StdoutTruncated {
		t.Fatalf("kept %d bytes, truncated=%v (stdout %v); want 1000, true, false", len(out.Stderr), out.StderrTruncated, out.StdoutTruncated)
	}
	full, err := tc.Run(context.Background(), tool, Cmd{Env: map[string]string{"SECGATE_TEST_HELPER": "flooderr"}})
	if err != nil || full.StderrTruncated || len(full.Stderr) != 4*(64<<10) {
		t.Fatalf("an output within the limit must be complete: %d bytes, truncated=%v, %v", len(full.Stderr), full.StderrTruncated, err)
	}
}

// A tool's detailed log is far larger than what is read of it: the lines nobody asked for are dropped as they
// come, and do not count against the bound.
func TestErrorOutputIsFilteredByLine(t *testing.T) {
	tc, tool := demoTool(t)
	env := map[string]string{"SECGATE_TEST_HELPER": "lines"}
	keep := func(line []byte) bool { return bytes.HasPrefix(line, []byte("keep")) }
	out, err := tc.Run(context.Background(), tool, Cmd{Env: env, MaxStderr: 4096, KeepStderr: keep})
	if err != nil {
		t.Fatal(err)
	}
	var want strings.Builder
	for i := 0; i < 20000; i += 1000 {
		fmt.Fprintf(&want, "keep %d\n", i)
	}
	want.WriteString("keep last")
	if string(out.Stderr) != want.String() || out.StderrTruncated {
		t.Fatalf("kept %d bytes (truncated=%v):\n%.300s", len(out.Stderr), out.StderrTruncated, out.Stderr)
	}
	// What is kept still counts against the bound.
	cut, err := tc.Run(context.Background(), tool, Cmd{Env: env, MaxStderr: 50, KeepStderr: keep})
	if err != nil || !cut.StderrTruncated || len(cut.Stderr) != 50 {
		t.Fatalf("the bound does not hold for filtered output: %d bytes, truncated=%v, %v", len(cut.Stderr), cut.StderrTruncated, err)
	}
	// Without a filter everything is kept, as before.
	all, err := tc.Run(context.Background(), tool, Cmd{Env: env, MaxStderr: 16 << 20})
	if err != nil || all.StderrTruncated || bytes.Count(all.Stderr, []byte("noise")) != 20000 {
		t.Fatalf("unfiltered: %d bytes, truncated=%v, %v", len(all.Stderr), all.StderrTruncated, err)
	}
}

func TestLineFilter(t *testing.T) {
	keep := func(line []byte) bool { return !bytes.HasPrefix(line, []byte("drop")) }
	feed := func(max int64, pieces ...string) (string, bool) {
		buf := &capBuffer{max: max}
		f := &lineFilter{out: buf, keep: keep}
		for _, piece := range pieces {
			if n, err := f.Write([]byte(piece)); n != len(piece) || err != nil {
				t.Fatalf("Write(%q) = %d, %v", piece, n, err)
			}
		}
		f.flush()
		return buf.buf.String(), buf.truncated
	}
	cases := []struct {
		name   string
		pieces []string
		want   string
	}{
		{"whole lines", []string{"a\ndrop 1\nb\n"}, "a\nb\n"},
		{"a line in pieces", []string{"dr", "op 1\nke", "ep\n"}, "keep\n"},
		{"a kept line in pieces", []string{"ke", "ep", " this\n", "drop\n"}, "keep this\n"},
		{"the line end alone", []string{"drop", "\n", "a", "\n"}, "a\n"},
		{"empty lines", []string{"\n\ndrop\n\n"}, "\n\n\n"},
		{"a last line without an end", []string{"a\nlast"}, "a\nlast"},
		{"a dropped last line without an end", []string{"a\ndrop last"}, "a\n"},
		{"carriage returns stay", []string{"a\r\ndrop\r\nb\r\n"}, "a\r\nb\r\n"},
		{"nothing", nil, ""},
	}
	for _, c := range cases {
		if got, truncated := feed(1<<20, c.pieces...); got != c.want || truncated {
			t.Errorf("%s: %q (truncated=%v), want %q", c.name, got, truncated, c.want)
		}
	}

	// A line too long to hold back is passed on whatever it starts with, and the lines after it are judged again.
	long := "drop " + strings.Repeat("y", maxFilterLine+10)
	got, _ := feed(8<<20, long[:maxFilterLine/2], long[maxFilterLine/2:], " tail\ndrop\nkeep\n")
	if want := long + " tail\nkeep\n"; got != want {
		t.Errorf("an overlong line: kept %d bytes, want %d", len(got), len(want))
	}
	// The same when it arrives in one piece.
	if got, _ := feed(8<<20, long+"\ndrop\nkeep\n"); got != long+"\nkeep\n" {
		t.Errorf("an overlong line in one piece: kept %d bytes", len(got))
	}
	// And the bound of the buffer behind it holds.
	if got, truncated := feed(10, "keep 1\nkeep 2\n"); got != "keep 1\nkee" || !truncated {
		t.Errorf("the bound: %q, truncated=%v", got, truncated)
	}
}

// Under the sealed environment a tool finds no other program and is sent to a dead end for the network,
// whatever the machine's own settings are.
func TestSealedEnvironment(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git is not installed: nothing to hide")
	}
	// Settings of the machine that would open the way again.
	t.Setenv("HTTPS_PROXY", "http://proxy.example.invalid:3128")
	t.Setenv("NO_PROXY", "*")
	t.Setenv("SSL_CERT_FILE", "/etc/ssl/certs/ca-certificates.crt")
	tc, tool := demoTool(t)

	reach := func(env map[string]string) (git bool, proxy string) {
		t.Helper()
		env["SECGATE_TEST_HELPER"] = "reach"
		out, err := tc.Run(context.Background(), tool, Cmd{Env: env})
		if err != nil || out.ExitCode != 0 {
			t.Fatalf("run failed: %v %s", err, out.Stderr)
		}
		var answer struct {
			Git   bool   `json:"git"`
			Proxy string `json:"proxy"`
		}
		if err := json.Unmarshal(out.Stdout, &answer); err != nil {
			t.Fatal(err)
		}
		return answer.Git, answer.Proxy
	}
	if git, proxy := reach(map[string]string{}); !git || proxy != "" {
		t.Fatalf("without the seal the tool should find git and, with NO_PROXY=*, use no proxy (git=%v proxy=%q)", git, proxy)
	}
	sealed, err := tc.Sealed()
	if err != nil {
		t.Fatal(err)
	}
	if git, proxy := reach(sealed); git || proxy != "http://127.0.0.1:1" {
		t.Errorf("sealed: git found=%v, proxy=%q; want no git and the dead end", git, proxy)
	}

	out, err := tc.Run(context.Background(), tool, Cmd{Env: func() map[string]string {
		env, _ := tc.Sealed()
		env["SECGATE_TEST_HELPER"] = "env"
		return env
	}()})
	if err != nil {
		t.Fatal(err)
	}
	var env map[string]string
	if err := json.Unmarshal(out.Stdout, &env); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"} {
		if env[name] != "http://127.0.0.1:1" {
			t.Errorf("%s = %q", name, env[name])
		}
	}
	if v, set := env["NO_PROXY"]; v != "" {
		t.Errorf("NO_PROXY = %q (set=%v): an exemption would open the way around the dead end", v, set)
	}
	if env["AWS_EC2_METADATA_DISABLED"] != "true" || env["GCE_METADATA_HOST"] != "127.0.0.1:1" || env["GIT_TERMINAL_PROMPT"] != "0" {
		t.Errorf("metadata services are not closed off: %v", env)
	}
	// The directories the tool is pointed at exist, are private and hold nothing.
	for _, name := range []string{"PATH", "SSL_CERT_DIR"} {
		entries, err := os.ReadDir(env[name])
		if err != nil || len(entries) != 0 || !strings.HasPrefix(env[name], tc.private) {
			t.Errorf("%s = %q must be an empty private directory (%v, %d entries)", name, env[name], err, len(entries))
		}
	}
	if info, err := os.Stat(env["SSL_CERT_FILE"]); err != nil || info.Size() != 0 || !strings.HasPrefix(env["SSL_CERT_FILE"], tc.private) {
		t.Errorf("SSL_CERT_FILE = %q must be an empty private file (%v)", env["SSL_CERT_FILE"], err)
	}
}

func TestExitCodeAndMaskedErrorText(t *testing.T) {
	tc, tool := demoTool(t)
	out, err := tc.Run(context.Background(), tool, Cmd{Env: map[string]string{"SECGATE_TEST_HELPER": "exit3"}})
	if err != nil || out.ExitCode != 3 {
		t.Fatalf("a non-zero exit is a result, not a failure to run: %v, exit %d", err, out.ExitCode)
	}
	if err := out.Expect(tc, "demo", 0, 3); err != nil {
		t.Errorf("exit code 3 was listed as acceptable: %v", err)
	}
	err = out.Expect(tc, "demo", 0)
	if err == nil || !strings.Contains(err.Error(), "종료 코드 3") || !strings.Contains(err.Error(), "boom") {
		t.Fatalf("Expect = %v", err)
	}
	if strings.Contains(err.Error(), "abcDEF123456789xyz") {
		t.Fatalf("a credential from the tool's error output reached the error text: %v", err)
	}
}

func TestBadEnvironmentIsRefused(t *testing.T) {
	tc, tool := demoTool(t)
	for _, env := range []map[string]string{{"A=B": "x"}, {"": "x"}, {"A": "x\x00y"}} {
		if _, err := tc.Run(context.Background(), tool, Cmd{Env: env}); err == nil {
			t.Errorf("environment %q was accepted", env)
		}
	}
}

func TestHostProgramsAreFoundByNameOnPath(t *testing.T) {
	for _, bad := range []string{"./evil", `..\evil`, "/usr/bin/env", `C:\x\y.exe`} {
		if _, err := LookHost(bad); err == nil {
			t.Errorf("LookHost(%q) accepted a path", bad)
		}
	}
	path, err := LookHost("go")
	if err != nil || !filepath.IsAbs(path) {
		t.Fatalf("LookHost(go) = %q, %v", path, err)
	}
	// A program that exists only in the working directory is not run.
	dir := t.TempDir()
	name := "secgate-local-only"
	file := name
	if runtime.GOOS == "windows" {
		file += ".exe"
	}
	if err := os.WriteFile(filepath.Join(dir, file), selfBytes(t), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Chdir(dir)
	if _, err := LookHost(name); err == nil {
		t.Error("a program found only in the working directory must be refused")
	}
}

func TestHostProgramKeepsRealHomeButNotCredentials(t *testing.T) {
	t.Setenv("GITHUB_TOKEN", "tok-github")
	t.Setenv("DOCKER_HOST", "unix:///custom.sock")
	tc, _ := demoTool(t)
	env := tc.environment(Cmd{PassEnv: dockerEnv}, true)
	if _, leaked := env["GITHUB_TOKEN"]; leaked {
		t.Error("a host program must not receive credentials either")
	}
	if env["DOCKER_HOST"] != "unix:///custom.sock" {
		t.Error("a declared variable must be passed")
	}
	home, _ := os.UserHomeDir()
	if got := env["HOME"] + env["USERPROFILE"]; home != "" && !strings.Contains(got, home) {
		t.Errorf("a host program keeps the real home, got %q", got)
	}
}

func TestContainerArgsAreLockedDownByDefault(t *testing.T) {
	src, out := t.TempDir(), t.TempDir()
	c := Container{
		Image: "semgrep", Args: []string{"semgrep", "scan", "--json"},
		Mounts: []Mount{{Source: src, Target: "/src", ReadOnly: true}, {Source: out, Target: "/out"}},
		Env:    map[string]string{"TOKEN": "s3cr3t-value", "A": "1"},
	}
	const ref = "semgrep/semgrep@sha256:" + "ab12"
	args, env, err := containerArgs(c, ref, "secgate-semgrep-x", "1001:1001")
	if err != nil {
		t.Fatal(err)
	}
	line := strings.Join(args, " ")
	for _, want := range []string{
		"--network none", "--read-only", "--cap-drop ALL", "--security-opt no-new-privileges", "--rm",
		"--user 1001:1001", "--pids-limit 1024", "--memory 4g", "--tmpfs /tmp:rw,nosuid,nodev,size=2g",
		"type=bind,source=" + src + ",target=/src,readonly",
		"type=bind,source=" + out + ",target=/out",
		"--env A --env TOKEN",
		ref + " semgrep scan --json",
	} {
		if !strings.Contains(line, want) {
			t.Errorf("missing %q in: %s", want, line)
		}
	}
	if strings.Contains(line, "s3cr3t-value") {
		t.Error("an environment value appeared on the command line")
	}
	if env["TOKEN"] != "s3cr3t-value" {
		t.Error("the value must travel in the client's environment")
	}
	if strings.Contains(line, "target=/out,readonly") {
		t.Error("the output mount must be writable")
	}
	if strings.Contains(line, "--privileged") {
		t.Error("never privileged")
	}

	relaxed, _, err := containerArgs(Container{Image: "zap", Network: "bridge", WritableRoot: true, KeepImageUser: true, Tmpfs: []string{}}, ref, "n", "1001:1001")
	if err != nil {
		t.Fatal(err)
	}
	line = strings.Join(relaxed, " ")
	if !strings.Contains(line, "--network bridge") || strings.Contains(line, "--read-only") || strings.Contains(line, "--user") || strings.Contains(line, "--tmpfs") {
		t.Errorf("explicit relaxations were not applied: %s", line)
	}
	if !strings.Contains(line, "--cap-drop ALL") || !strings.Contains(line, "no-new-privileges") {
		t.Errorf("capabilities and privilege escalation are never relaxed: %s", line)
	}

	for name, bad := range map[string]Container{
		"relative source":   {Mounts: []Mount{{Source: "rel/path", Target: "/src"}}},
		"relative target":   {Mounts: []Mount{{Source: src, Target: "src"}}},
		"comma in path":     {Mounts: []Mount{{Source: src, Target: "/a,readonly=false"}}},
		"unknown network":   {Network: "container:other"},
		"bad variable name": {Env: map[string]string{"A=B": "x"}},
	} {
		if _, _, err := containerArgs(bad, ref, "n", ""); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestUvxFallbackNeedsExplicitPermission(t *testing.T) {
	tc, _ := demoTool(t)
	if ok, why := tc.UvxAvailable(); ok || !strings.Contains(why, "꺼져") {
		t.Fatalf("the unpinned fallback must be off by default: %v %q", ok, why)
	}
	if _, err := tc.RunUvx(context.Background(), "semgrep", "1.0.0", "semgrep", Cmd{}); err == nil {
		t.Fatal("RunUvx must refuse when the fallback is off")
	}
}

func TestCompiledInPinsAreValid(t *testing.T) {
	set, err := pins.Default()
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"trivy", "gitleaks", "cosign", "zizmor", "cargo-audit"} {
		b, ok := set.Binaries[name]
		if !ok {
			t.Errorf("%s is not pinned", name)
			continue
		}
		for _, platform := range []string{"linux/amd64", "linux/arm64", "darwin/amd64", "darwin/arm64", "windows/amd64"} {
			a, ok := b.Asset(platform)
			if !ok {
				t.Errorf("%s has no pin for %s", name, platform)
				continue
			}
			if u := b.URL(a); !strings.HasPrefix(u, "https://github.com/"+b.Repo+"/releases/download/") {
				t.Errorf("%s: unexpected URL %s", name, u)
			}
		}
	}
	if u := set.Binaries["cargo-audit"].URL(set.Binaries["cargo-audit"].Assets["linux/amd64"]); !strings.Contains(u, "/cargo-audit%2Fv") {
		t.Errorf("a tag containing a slash must be escaped as one path segment: %s", u)
	}
	for _, name := range []string{"semgrep", "checkov", "zap"} {
		img, ok := set.Images[name]
		if !ok || !strings.Contains(img.Ref(), "@sha256:") {
			t.Errorf("image %s must be pinned by digest: %+v", name, img)
		}
	}
}

func TestPinsParserRejectsWeakPins(t *testing.T) {
	ok := `{"binaries":{"x":{"repo":"o/r","tag":"v1","version":"1","bin":"x","assets":{"linux/amd64":{"file":"x.tgz","sha256":"` + strings.Repeat("a", 64) + `"}}}},"images":{}}`
	if _, err := pins.Parse([]byte(ok)); err != nil {
		t.Fatal(err)
	}
	bad := map[string]string{
		"short hash":      strings.Replace(ok, strings.Repeat("a", 64), "abc", 1),
		"uppercase hash":  strings.Replace(ok, strings.Repeat("a", 64), strings.Repeat("A", 64), 1),
		"path in file":    strings.Replace(ok, `"x.tgz"`, `"../x.tgz"`, 1),
		"url as repo":     strings.Replace(ok, `"o/r"`, `"https://evil.example/o/r"`, 1),
		"dots in tag":     strings.Replace(ok, `"v1"`, `"../../v1"`, 1),
		"unknown field":   strings.Replace(ok, `"bin":"x"`, `"bin":"x","url":"https://evil.example/x"`, 1),
		"no assets":       `{"binaries":{"x":{"repo":"o/r","tag":"v1","version":"1","bin":"x","assets":{}}},"images":{}}`,
		"image by tag":    `{"binaries":{},"images":{"i":{"image":"a/b","tag":"1","digest":"latest"}}}`,
		"image bad name":  `{"binaries":{},"images":{"i":{"image":"a/b --privileged","tag":"1","digest":"sha256:` + strings.Repeat("a", 64) + `"}}}`,
		"not json at all": `binaries: {}`,
	}
	for name, text := range bad {
		if _, err := pins.Parse([]byte(text)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
