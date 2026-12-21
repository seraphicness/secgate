package toolchain

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/seraphicness/secgate/internal/pins"
	"github.com/seraphicness/secgate/internal/redact"
)

// tarEntry is one entry of a test archive. typ defaults to a regular file.
type tarEntry struct {
	name string
	body []byte
	typ  byte
	link string
	mode int64
}

func bundleTgz(t *testing.T, entries ...tarEntry) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for _, e := range entries {
		hdr := &tar.Header{Name: e.name, Mode: e.mode, Typeflag: e.typ, Linkname: e.link, Format: tar.FormatPAX}
		if hdr.Typeflag == 0 {
			hdr.Typeflag = tar.TypeReg
		}
		if hdr.Mode == 0 {
			hdr.Mode = 0o644
		}
		if hdr.Typeflag == tar.TypeReg {
			hdr.Size = int64(len(e.body))
		}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatal(err)
		}
		if hdr.Typeflag == tar.TypeReg {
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

func exeName(name string) string {
	if runtime.GOOS == "windows" {
		return name + ".exe"
	}
	return name
}

// demoBundle is a small bundle: the test binary as its launcher, a few data files beside it.
func demoBundle(t *testing.T) []byte {
	return bundleTgz(t,
		tarEntry{name: "kit/", typ: tar.TypeDir, mode: 0o755},
		tarEntry{name: "kit/" + exeName("kit"), body: selfBytes(t), mode: 0o755},
		tarEntry{name: "kit/tools/kit.jar", body: []byte("jar")},
		tarEntry{name: "./kit/qlpacks/a/b/c.qll", body: []byte("query")},
		tarEntry{name: "kit/empty/", typ: tar.TypeDir},
		tarEntry{name: "kit/LICENSE.md", body: []byte("terms"), mode: 0o444},
	)
}

// setupBundle builds a toolchain whose only bundle, "kit", is the given release file.
func setupBundle(t *testing.T, content []byte, pinned string, mut func(*Bundle)) (*Toolchain, *fakeRelease) {
	t.Helper()
	b := Bundle{
		Repo: "owner/kit", Tag: "kit-v1", Version: "1.0", Root: "kit", Launcher: "kit",
		MaxDownload: 64 << 20, MaxUnpacked: 256 << 20, MaxEntries: 100,
		Assets: map[string]pins.Asset{testPlatform: {File: "kit-bundle.tar.gz", SHA256: pinned}},
	}
	if mut != nil {
		mut(&b)
	}
	rel := &fakeRelease{files: map[string][]byte{"/owner/kit/releases/download/kit-v1/kit-bundle.tar.gz": content}}
	tc, err := New(Options{
		Pins: &pins.Set{}, Bundles: map[string]Bundle{"kit": b}, CacheDir: t.TempDir(), Transport: rel,
		Platform: testPlatform, Redactor: redact.New(),
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { tc.Close() })
	return tc, rel
}

func TestBundleDownloadVerifyUnpackRun(t *testing.T) {
	file := demoBundle(t)
	tc, rel := setupBundle(t, file, sum(file), nil)
	tool, err := tc.Bundle(context.Background(), "kit")
	if err != nil {
		t.Fatal(err)
	}
	if tool.SHA256 != sum(selfBytes(t)) || tool.Version != "1.0" || tool.Source != "kit-bundle.tar.gz" {
		t.Fatalf("tool = %+v", tool)
	}
	if !strings.HasPrefix(tool.Path, tc.private) || filepath.Base(tool.Path) != exeName("kit") {
		t.Fatalf("the launcher must live in the private directory, got %s", tool.Path)
	}
	dir := filepath.Dir(tool.Path)
	for _, rel := range []string{"tools/kit.jar", "qlpacks/a/b/c.qll", "LICENSE.md", "empty"} {
		if _, err := os.Stat(filepath.Join(dir, filepath.FromSlash(rel))); err != nil {
			t.Errorf("%s was not unpacked: %v", rel, err)
		}
	}
	if len(tool.tree.files) != 4 {
		t.Errorf("record: %v", tool.tree.files)
	}
	if again, _ := tc.Bundle(context.Background(), "kit"); again != tool || rel.hits.Load() != 1 {
		t.Fatalf("expected one download and a reused tool, got %d downloads", rel.hits.Load())
	}
	out, err := tc.Run(context.Background(), tool, Cmd{Args: []string{"x"}, Env: map[string]string{"SECGATE_TEST_HELPER": "args"}})
	if err != nil || out.ExitCode != 0 {
		t.Fatalf("run failed: %v %v", err, out)
	}
	// A second toolchain (another run of secgate) takes the release file from the cache and still unpacks
	// it afresh into its own private directory.
	other, err := New(Options{Pins: &pins.Set{}, Bundles: tc.opts.Bundles, CacheDir: tc.opts.CacheDir, Transport: rel, Platform: testPlatform})
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	tool2, err := other.Bundle(context.Background(), "kit")
	if err != nil || rel.hits.Load() != 1 || !strings.HasPrefix(tool2.Path, other.private) {
		t.Fatalf("cached bundle: %v, %d downloads, %s", err, rel.hits.Load(), tool2.Path)
	}
}

func TestBundleWrongHashIsNeverUnpackedOrKept(t *testing.T) {
	file := demoBundle(t)
	tc, _ := setupBundle(t, file, strings.Repeat("0", 64), nil)
	if _, err := tc.Bundle(context.Background(), "kit"); err == nil || !strings.Contains(err.Error(), "SHA-256") {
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
	if _, err := os.Stat(filepath.Join(tc.private, "b", "kit")); err == nil {
		t.Fatal("something was unpacked from a refused download")
	}
}

func TestBundlePoisonedCacheIsReplaced(t *testing.T) {
	file := demoBundle(t)
	tc, rel := setupBundle(t, file, sum(file), nil)
	cached := filepath.Join(tc.opts.CacheDir, "downloads", "bundle-kit", "1.0", "kit-bundle.tar.gz")
	if err := os.MkdirAll(filepath.Dir(cached), 0o755); err != nil {
		t.Fatal(err)
	}
	evil := bundleTgz(t, tarEntry{name: "kit/" + exeName("kit"), body: []byte("planted"), mode: 0o755})
	if err := os.WriteFile(cached, evil, 0o644); err != nil {
		t.Fatal(err)
	}
	tool, err := tc.Bundle(context.Background(), "kit")
	if err != nil || tool.SHA256 != sum(selfBytes(t)) || rel.hits.Load() != 1 {
		t.Fatalf("the planted file must be discarded and the real one fetched: %v (%d downloads)", err, rel.hits.Load())
	}
}

func TestBundleDownloadIsBounded(t *testing.T) {
	file := demoBundle(t)
	tc, _ := setupBundle(t, file, sum(file), func(b *Bundle) { b.MaxDownload = int64(len(file)) - 1 })
	if _, err := tc.Bundle(context.Background(), "kit"); err == nil || !strings.Contains(err.Error(), "허용 크기") {
		t.Fatalf("a download above the bound must be refused: %v", err)
	}
}

func TestBundleWithoutLauncher(t *testing.T) {
	file := bundleTgz(t, tarEntry{name: "kit/other", body: []byte("x")})
	tc, _ := setupBundle(t, file, sum(file), nil)
	if _, err := tc.Bundle(context.Background(), "kit"); err == nil || !strings.Contains(err.Error(), "안에 실행 파일") {
		t.Fatalf("a bundle without its launcher must be refused: %v", err)
	}
	if _, err := os.Stat(filepath.Join(tc.private, "b", "kit")); err == nil {
		t.Fatal("the refused bundle was left unpacked")
	}
}

// The bundle is unpacked only into a directory this code has just made: something already there was not put
// there by it.
func TestBundleIsNotUnpackedOverSomethingElse(t *testing.T) {
	file := demoBundle(t)
	tc, _ := setupBundle(t, file, sum(file), nil)
	planted := filepath.Join(tc.private, "b", "kit", "tools")
	if err := os.MkdirAll(planted, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(planted, "agent.jar"), []byte("planted"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := tc.Bundle(context.Background(), "kit"); !errors.Is(err, fs.ErrExist) {
		t.Fatalf("an existing directory must be refused before anything is unpacked: %v", err)
	}
}

// A file shorter than its header says is an error and leaves nothing behind.
func TestTreeFileMustHaveItsFullSize(t *testing.T) {
	dest := filepath.Join(t.TempDir(), "f")
	if _, err := writeTreeFile(dest, strings.NewReader("abc"), 10, false); err == nil || !strings.Contains(err.Error(), "잘려") {
		t.Fatalf("a short file must be refused: %v", err)
	}
	if _, err := os.Stat(dest); err == nil {
		t.Fatal("the short file was left behind")
	}
	got, err := writeTreeFile(dest, strings.NewReader("abcdef"), 3, true)
	if err != nil || got != sum([]byte("abc")) {
		t.Fatalf("exactly size bytes must be written and hashed: %v %s", err, got)
	}
}

func TestUnknownBundleAndPlatform(t *testing.T) {
	file := demoBundle(t)
	tc, _ := setupBundle(t, file, sum(file), nil)
	if _, err := tc.Bundle(context.Background(), "other"); err == nil || !strings.Contains(err.Error(), "고정 목록에 없어요") {
		t.Errorf("a bundle that is not pinned must be refused: %v", err)
	}
	other, _ := setupBundle(t, file, sum(file), func(b *Bundle) {
		b.Assets = map[string]pins.Asset{"plan9/mips": b.Assets[testPlatform]}
	})
	if _, err := other.Bundle(context.Background(), "kit"); err == nil || !strings.Contains(err.Error(), "플랫폼") {
		t.Errorf("a platform without a pin must be refused: %v", err)
	}
}

func TestBundlePinsAreChecked(t *testing.T) {
	file := demoBundle(t)
	for name, mut := range map[string]func(*Bundle){
		"short hash": func(b *Bundle) {
			b.Assets = map[string]pins.Asset{testPlatform: {File: "kit-bundle.tar.gz", SHA256: "abc"}}
		},
		"path as file": func(b *Bundle) {
			b.Assets = map[string]pins.Asset{testPlatform: {File: "../kit.tar.gz", SHA256: sum(file)}}
		},
		"url as repo":      func(b *Bundle) { b.Repo = "https://evil.example/o/r" },
		"nested root":      func(b *Bundle) { b.Root = "a/kit" },
		"dot root":         func(b *Bundle) { b.Root = ".." },
		"launcher outside": func(b *Bundle) { b.Launcher = "../sh" },
		"no limits":        func(b *Bundle) { b.MaxUnpacked = 0 },
		"no entry limit":   func(b *Bundle) { b.MaxEntries = 0 },
		"no download cap":  func(b *Bundle) { b.MaxDownload = 0 },
	} {
		tc, rel := setupBundle(t, file, sum(file), mut)
		if _, err := tc.Bundle(context.Background(), "kit"); err == nil || rel.hits.Load() != 0 {
			t.Errorf("%s: accepted (%v, %d downloads)", name, err, rel.hits.Load())
		}
	}
}

// After the bundle was unpacked and checked, any change to its tree stops the next run.
func TestTamperedBundleIsNotRun(t *testing.T) {
	cases := map[string]func(t *testing.T, dir string){
		"changed file": func(t *testing.T, dir string) {
			if err := os.WriteFile(filepath.Join(dir, "tools", "kit.jar"), []byte("evil"), 0o600); err != nil {
				t.Fatal(err)
			}
		},
		"added file": func(t *testing.T, dir string) {
			if err := os.WriteFile(filepath.Join(dir, "tools", "agent.jar"), []byte("evil"), 0o600); err != nil {
				t.Fatal(err)
			}
		},
		"added file in an empty folder": func(t *testing.T, dir string) {
			if err := os.WriteFile(filepath.Join(dir, "empty", "x"), nil, 0o600); err != nil {
				t.Fatal(err)
			}
		},
		"removed file": func(t *testing.T, dir string) {
			if err := os.Remove(filepath.Join(dir, "qlpacks", "a", "b", "c.qll")); err != nil {
				t.Fatal(err)
			}
		},
		"file replaced by a link": func(t *testing.T, dir string) {
			target := filepath.Join(t.TempDir(), "elsewhere")
			if err := os.WriteFile(target, []byte("jar"), 0o600); err != nil {
				t.Fatal(err)
			}
			p := filepath.Join(dir, "tools", "kit.jar")
			if err := os.Remove(p); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(target, p); err != nil {
				t.Skip("symbolic links cannot be made here")
			}
		},
		"changed launcher": func(t *testing.T, dir string) {
			f, err := os.OpenFile(filepath.Join(dir, exeName("kit")), os.O_WRONLY|os.O_APPEND, 0)
			if err != nil {
				t.Fatal(err)
			}
			f.Write([]byte("tampered"))
			f.Close()
		},
	}
	for name, tamper := range cases {
		t.Run(name, func(t *testing.T) {
			file := demoBundle(t)
			tc, _ := setupBundle(t, file, sum(file), nil)
			tool, err := tc.Bundle(context.Background(), "kit")
			if err != nil {
				t.Fatal(err)
			}
			tamper(t, filepath.Dir(tool.Path))
			_, err = tc.Run(context.Background(), tool, Cmd{Env: map[string]string{"SECGATE_TEST_HELPER": "args"}})
			if err == nil || !strings.Contains(err.Error(), "바뀌었어요") {
				t.Fatalf("a bundle changed after verification must not run: %v", err)
			}
		})
	}
}

func TestHostileBundleArchives(t *testing.T) {
	ok := tarEntry{name: "kit/ok", body: []byte("fine")}
	cases := []struct {
		name    string
		entries []tarEntry
		lim     limits
		wantErr string
	}{
		{"parent element", []tarEntry{ok, {name: "kit/../../evil", body: []byte("x")}}, limits{}, ".."},
		{"leading parent", []tarEntry{{name: "../evil", body: []byte("x")}}, limits{}, ".."},
		{"absolute", []tarEntry{{name: "/tmp/evil", body: []byte("x")}}, limits{}, "쓸 수 없어요"},
		{"empty element", []tarEntry{{name: "kit//evil", body: []byte("x")}}, limits{}, "빈 칸"},
		{"outside the root", []tarEntry{ok, {name: "other/evil", body: []byte("x")}}, limits{}, "최상위 폴더"},
		{"prefix of the root is not the root", []tarEntry{{name: "kitten/evil", body: []byte("x")}}, limits{}, "최상위 폴더"},
		{"control character", []tarEntry{{name: "kit/a\nb", body: []byte("x")}}, limits{}, "글자"},
		{"symlink inside", []tarEntry{ok, {name: "kit/l", typ: tar.TypeSymlink, link: "ok"}}, limits{}, "링크"},
		{"symlink outside", []tarEntry{{name: "kit/l", typ: tar.TypeSymlink, link: "../../../etc"}, {name: "kit/l/passwd", body: []byte("x")}}, limits{}, "링크"},
		{"hard link", []tarEntry{ok, {name: "kit/h", typ: tar.TypeLink, link: "kit/ok"}}, limits{}, "링크"},
		{"device", []tarEntry{{name: "kit/dev", typ: tar.TypeChar}}, limits{}, "장치"},
		{"fifo", []tarEntry{{name: "kit/fifo", typ: tar.TypeFifo}}, limits{}, "일반 파일"},
		{"twice the same name", []tarEntry{ok, {name: "kit/ok", body: []byte("again")}}, limits{}, "kit/ok"},
		{"file where a folder is", []tarEntry{{name: "kit/d/", typ: tar.TypeDir}, {name: "kit/d", body: []byte("x")}}, limits{}, "kit/d"},
		{"too many entries", []tarEntry{ok, {name: "kit/a", body: nil}, {name: "kit/b", body: nil}}, limits{entries: 2}, "허용 개수"},
		{"too many bytes", []tarEntry{ok, {name: "kit/big", body: bytes.Repeat([]byte("A"), 100)}}, limits{bytes: 103}, "허용 크기"},
		{"nothing at all", []tarEntry{{name: "kit/", typ: tar.TypeDir}}, limits{}, "파일이 없어요"},
		{"setuid is dropped, not refused", []tarEntry{{name: "kit/s", body: []byte("x"), mode: 0o4755}}, limits{}, ""},
	}
	if runtime.GOOS == "windows" {
		cases = append(cases,
			struct {
				name    string
				entries []tarEntry
				lim     limits
				wantErr string
			}{"backslash", []tarEntry{{name: `kit\..\..\evil`, body: []byte("x")}}, limits{}, "글자"},
			struct {
				name    string
				entries []tarEntry
				lim     limits
				wantErr string
			}{"stream", []tarEntry{ok, {name: "kit/ok:evil", body: []byte("x")}}, limits{}, "글자"},
			struct {
				name    string
				entries []tarEntry
				lim     limits
				wantErr string
			}{"device name", []tarEntry{{name: "kit/nul.txt", body: []byte("x")}}, limits{}, "Windows"},
		)
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			dir := t.TempDir()
			archive := filepath.Join(dir, "a.tar.gz")
			if err := os.WriteFile(archive, bundleTgz(t, c.entries...), 0o644); err != nil {
				t.Fatal(err)
			}
			dest := filepath.Join(dir, "out")
			if err := os.Mkdir(dest, 0o700); err != nil {
				t.Fatal(err)
			}
			lim := c.lim
			if lim.bytes == 0 {
				lim.bytes = 1 << 20
			}
			if lim.entries == 0 {
				lim.entries = 100
			}
			files, err := extractTree(archive, dest, "kit", lim)
			if c.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), c.wantErr) {
					t.Fatalf("want an error mentioning %q, got %v (%v)", c.wantErr, err, files)
				}
			} else if err != nil {
				t.Fatal(err)
			}
			// Whatever the archive said, nothing exists outside dest, and nothing in it is a link.
			_ = filepath.WalkDir(dir, func(p string, d os.DirEntry, _ error) error {
				if d == nil || p == dir || p == archive || p == dest {
					return nil
				}
				if !strings.HasPrefix(p, dest+string(filepath.Separator)) {
					t.Errorf("written outside the destination: %s", p)
				}
				if d.Type()&os.ModeSymlink != 0 {
					t.Errorf("a link was made: %s", p)
				}
				if info, err := d.Info(); err == nil && info.Mode()&(os.ModeSetuid|os.ModeSetgid) != 0 {
					t.Errorf("set-id bit kept: %s", p)
				}
				return nil
			})
		})
	}
	if _, err := extractTree(filepath.Join(t.TempDir(), "a.zip"), t.TempDir(), "kit", limits{1, 1}); err == nil || !strings.Contains(err.Error(), "압축 형식") {
		t.Errorf("unknown format: %v", err)
	}
}

func TestEntryNames(t *testing.T) {
	for _, c := range []struct {
		name             string
		posix, onWindows bool // accepted?
	}{
		{"codeql/tools/codeql.jar", true, true},
		{"codeql/a b/c-d_e.f+g", true, true},
		{"codeql/한글.txt", true, true},
		{"", false, false},
		{"/codeql", false, false},
		{"codeql/../x", false, false},
		{"codeql/./x", false, false},
		{"codeql//x", false, false},
		{"codeql/x\x00", false, false},
		{"codeql/x\x7f", false, false},
		{strings.Repeat("a/", 600), false, false},
		{`codeql\x`, true, false},
		{"codeql/x:y", true, false},
		{"C:/x", true, false},
		{"codeql/x.", true, false},
		{"codeql/x ", true, false},
		{"codeql/CON", true, false},
		{"codeql/aux.c", true, false},
		{"codeql/Nul .txt", true, false},
		{"codeql/com1", true, false},
		{"codeql/LPT9.log", true, false},
		{"codeql/COM¹", true, false},
		{"codeql/conin$", true, false},
		{"codeql/console", true, true},
		{"codeql/com10", true, true},
		{"codeql/coma.txt", true, true},
		{"codeql/lptx", true, true},
		{"codeql/auxiliary.c", true, true},
	} {
		if got := checkEntryName(c.name, false) == nil; got != c.posix {
			t.Errorf("posix %q: accepted=%v", c.name, got)
		}
		if got := checkEntryName(c.name, true) == nil; got != c.onWindows {
			t.Errorf("windows %q: accepted=%v", c.name, got)
		}
	}
}

func TestCompiledInBundles(t *testing.T) {
	b, ok := Bundles()["codeql"]
	if !ok {
		t.Fatal("codeql is not pinned")
	}
	if err := b.check(); err != nil {
		t.Fatal(err)
	}
	if b.Tag != "codeql-bundle-v2.27.7" || b.Version != "2.27.7" || b.Repo != "github/codeql-action" || b.Root != "codeql" || b.Launcher != "codeql" {
		t.Errorf("pin: %+v", b)
	}
	// Prefix and suffix of the checksums the release publishes, written down independently of the pin.
	want := map[string][2]string{
		"windows/amd64": {"567208", "9c56"},
		"linux/amd64":   {"3305b7", "ff60"},
		"linux/arm64":   {"aaee40", "203f"},
		"darwin/amd64":  {"28d9d6", "f4ad"},
		"darwin/arm64":  {"28d9d6", "f4ad"},
	}
	for platform, fix := range want {
		a, ok := b.Assets[platform]
		if !ok {
			t.Errorf("no pin for %s", platform)
			continue
		}
		if !strings.HasPrefix(a.SHA256, fix[0]) || !strings.HasSuffix(a.SHA256, fix[1]) || !strings.HasSuffix(a.File, ".tar.gz") {
			t.Errorf("%s: %+v", platform, a)
		}
		if u := b.binary().URL(a); u != "https://github.com/github/codeql-action/releases/download/codeql-bundle-v2.27.7/"+a.File {
			t.Errorf("%s: URL %s", platform, u)
		}
	}
	if len(b.Assets) != len(want) {
		t.Errorf("assets: %v", b.Assets)
	}
	// Measured sizes must fit the bounds with room to spare (osx64: 1260491289 bytes, 3140149637 unpacked, 43039 entries).
	if b.MaxDownload < 1260491289 || b.MaxUnpacked < 3140149637 || b.MaxEntries < 43039 {
		t.Errorf("bounds too small for the pinned release: %+v", b)
	}
}

// The Java virtual machine's option variables never reach a tool from secgate's environment: they can load
// an agent into any Java program.
func TestJavaOptionsNeverReachTools(t *testing.T) {
	vars := []string{"JAVA_TOOL_OPTIONS", "_JAVA_OPTIONS", "JDK_JAVA_OPTIONS"}
	for _, name := range vars {
		t.Setenv(name, "-javaagent:/tmp/evil.jar")
	}
	tc, tool := demoTool(t)
	sealed, err := tc.Sealed()
	if err != nil {
		t.Fatal(err)
	}
	run := func(env map[string]string, pass []string) map[string]string {
		t.Helper()
		env["SECGATE_TEST_HELPER"] = "env"
		out, err := tc.Run(context.Background(), tool, Cmd{Env: env, PassEnv: pass})
		if err != nil || out.ExitCode != 0 {
			t.Fatalf("run failed: %v %v", err, out)
		}
		var got map[string]string
		if err := json.Unmarshal(out.Stdout, &got); err != nil {
			t.Fatal(err)
		}
		return got
	}
	lower := []string{"java_tool_options", "_java_options", "jdk_java_options"}
	for i, env := range []map[string]string{sealed, {}} {
		got := run(env, append(append([]string{}, vars...), lower...))
		for _, name := range vars {
			if v, ok := got[name]; ok {
				t.Errorf("case %d: %s reached the tool even though PassEnv named it: %q", i, name, v)
			}
		}
	}
	// What a provider sets on purpose still arrives.
	got := run(map[string]string{"JAVA_TOOL_OPTIONS": "-Dhttp.proxyHost=127.0.0.1"}, nil)
	if got["JAVA_TOOL_OPTIONS"] != "-Dhttp.proxyHost=127.0.0.1" {
		t.Errorf("an explicitly set value is missing: %v", got["JAVA_TOOL_OPTIONS"])
	}
}
