// Package toolchain obtains the external tools secgate runs and runs them with as little trust as possible.
//
// What it guarantees:
//   - only builds listed in internal/pins run — or, for a tool that is a whole directory (CodeQL), in the
//     bundle list of bundle.go — and each is checked against its SHA-256 before every run;
//   - nothing is trusted because it sits in a cache: a cached download is hashed again each time it is used,
//     and the executable is unpacked into a private directory that lives only as long as this process. A
//     bundle's every file is hashed while it is unpacked and the whole tree is checked again before every run;
//   - a tool gets a short allowlist of environment variables — no cloud, deploy or CI credentials — and a
//     throw-away home directory, so it cannot read the user's tokens or configuration;
//   - no shell is involved anywhere: arguments are passed as an array.
package toolchain

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"time"

	"github.com/seraphicness/secgate/internal/pins"
	"github.com/seraphicness/secgate/internal/redact"
)

// Options configure a Toolchain. The zero value is usable.
type Options struct {
	// Pins overrides the compiled-in pin list (tests only).
	Pins *pins.Set
	// CacheDir keeps downloaded release files between runs. Defaults to the user cache directory.
	CacheDir string
	// Offline forbids downloads: only release files already in the cache are used (still hash-checked).
	Offline bool
	// AllowUnpinned permits development fallbacks that are not fixed by hash (running a Python scanner through
	// uvx when Docker is not available). Results produced that way are marked as such. Leave it off in CI.
	AllowUnpinned bool
	// Transport overrides the HTTP transport used for downloads (tests only).
	Transport http.RoundTripper
	// Redactor masks secrets in error text. May be nil.
	Redactor *redact.Redactor
	// Logf receives progress lines. May be nil.
	Logf func(format string, args ...any)
	// Platform overrides the platform assets are chosen for (tests only).
	Platform string
	// Bundles overrides the compiled-in bundle pins (tests only).
	Bundles map[string]Bundle
}

// Toolchain installs and runs pinned tools.
type Toolchain struct {
	opts    Options
	pins    *pins.Set
	client  *http.Client
	private string // private directory for unpacked executables and throw-away homes; removed by Close

	mu    sync.Mutex
	tools map[string]*Tool
	// per-name locks so that two providers asking for the same tool do not download it twice
	locks map[string]*sync.Mutex

	dockerOnce sync.Once
	dockerErr  error
}

// Tool is a verified executable ready to run.
type Tool struct {
	Name    string
	Version string
	Path    string
	SHA256  string // of the executable itself
	// Source says where the executable came from, for the audit trail: the pinned release file name.
	Source string
	// tree, for a bundle, records every file unpacked beside the executable; verify checks them all.
	tree *tree
}

// Limits on what is downloaded and unpacked. Generous for real tools, small enough to stop a decompression bomb.
const (
	maxDownloadBytes = 400 << 20
	maxBinaryBytes   = 600 << 20
	downloadTimeout  = 15 * time.Minute
)

// New prepares a toolchain. Call Close when done.
func New(opts Options) (*Toolchain, error) {
	set := opts.Pins
	if set == nil {
		var err error
		if set, err = pins.Default(); err != nil {
			return nil, err
		}
	}
	if opts.CacheDir == "" {
		base, err := os.UserCacheDir()
		if err != nil {
			return nil, fmt.Errorf("캐시 폴더를 찾지 못했어요 (SECGATE_CACHE_DIR 로 지정해 주세요): %w", err)
		}
		opts.CacheDir = filepath.Join(base, "secgate")
	}
	if opts.Platform == "" {
		opts.Platform = pins.Platform()
	}
	private, err := os.MkdirTemp("", "secgate-run-*")
	if err != nil {
		return nil, err
	}
	// MkdirTemp creates the directory with mode 0700: other users of the machine cannot swap files in it.
	transport := opts.Transport
	if transport == nil {
		transport = http.DefaultTransport
	}
	t := &Toolchain{
		opts:    opts,
		pins:    set,
		private: private,
		tools:   make(map[string]*Tool),
		locks:   make(map[string]*sync.Mutex),
		client: &http.Client{
			Transport: transport,
			Timeout:   downloadTimeout,
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				if len(via) >= 5 {
					return errors.New("too many redirects")
				}
				if req.URL.Scheme != "https" {
					return fmt.Errorf("redirect to non-HTTPS address refused: %s", req.URL.Host)
				}
				return nil
			},
		},
	}
	return t, nil
}

// Close removes the private directory with the unpacked executables.
func (t *Toolchain) Close() error {
	if t == nil || t.private == "" {
		return nil
	}
	return os.RemoveAll(t.private)
}

// Pins returns the pin list in use.
func (t *Toolchain) Pins() *pins.Set { return t.pins }

// Offline reports whether downloads are forbidden: a provider that keeps data of its own between runs (a
// vulnerability database) must then work with what is already in the cache.
func (t *Toolchain) Offline() bool { return t.opts.Offline }

// AllowUnpinned reports whether development fallbacks are permitted.
func (t *Toolchain) AllowUnpinned() bool { return t.opts.AllowUnpinned }

func (t *Toolchain) logf(format string, args ...any) {
	if t.opts.Logf != nil {
		t.opts.Logf(format, args...)
	}
}

func (t *Toolchain) lockFor(name string) *sync.Mutex {
	t.mu.Lock()
	defer t.mu.Unlock()
	l, ok := t.locks[name]
	if !ok {
		l = &sync.Mutex{}
		t.locks[name] = l
	}
	return l
}

// Binary returns the pinned build of a tool, downloading and unpacking it when needed.
func (t *Toolchain) Binary(ctx context.Context, name string) (*Tool, error) {
	lock := t.lockFor(name)
	lock.Lock()
	defer lock.Unlock()

	t.mu.Lock()
	ready := t.tools[name]
	t.mu.Unlock()
	if ready != nil {
		return ready, nil
	}

	pin, ok := t.pins.Binaries[name]
	if !ok {
		return nil, fmt.Errorf("도구 %q 는 고정 목록에 없어요. 고정되지 않은 도구는 실행하지 않아요", name)
	}
	asset, ok := pin.Asset(t.opts.Platform)
	if !ok {
		return nil, fmt.Errorf("도구 %s 는 이 플랫폼(%s)용으로 고정돼 있지 않아요 (지원: %v)", name, t.opts.Platform, pin.Platforms())
	}

	archive, err := t.fetch(ctx, name, pin, asset)
	if err != nil {
		return nil, err
	}

	dir := filepath.Join(t.private, "bin", name)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	exe := pin.Bin
	if runtime.GOOS == "windows" {
		exe += ".exe"
	}
	dest := filepath.Join(dir, exe)
	if pin.Raw {
		err = copyFile(archive, dest, maxBinaryBytes)
	} else {
		err = extractBinary(archive, pin.Bin, dest, maxBinaryBytes)
	}
	if err != nil {
		return nil, fmt.Errorf("%s 를 꺼내지 못했어요: %w", asset.File, err)
	}
	sum, err := hashFile(dest)
	if err != nil {
		return nil, err
	}
	if pin.Raw && sum != asset.SHA256 {
		// Cannot happen unless the file changed between the check and the copy; refuse rather than wonder.
		return nil, fmt.Errorf("%s: 복사한 실행 파일의 해시가 달라요", name)
	}
	tool := &Tool{Name: name, Version: pin.Version, Path: dest, SHA256: sum, Source: asset.File}
	t.mu.Lock()
	t.tools[name] = tool
	t.mu.Unlock()
	return tool, nil
}

// verify checks that the executable is still the one that was unpacked — for a bundle, that the whole tree
// is. It runs before every execution.
func (tool *Tool) verify() error {
	if tool.tree != nil {
		if err := tool.tree.verify(tool.Name); err != nil {
			return err
		}
	}
	sum, err := hashFile(tool.Path)
	if err != nil {
		return fmt.Errorf("%s 실행 파일을 읽지 못했어요: %w", tool.Name, err)
	}
	if sum != tool.SHA256 {
		return fmt.Errorf("%s 실행 파일이 검증 뒤에 바뀌었어요. 실행하지 않아요", tool.Name)
	}
	return nil
}

func hashFile(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func copyFile(src, dest string, max int64) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	return writeExecutable(dest, in, max)
}

// writeExecutable writes at most max bytes to a new executable file. An existing file is an error: the private
// directory is ours alone, so anything already there was not put there by this code path.
func writeExecutable(dest string, src io.Reader, max int64) error {
	out, err := os.OpenFile(dest, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o700)
	if err != nil {
		return err
	}
	n, err := io.Copy(out, io.LimitReader(src, max+1))
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	if err == nil && n > max {
		err = fmt.Errorf("파일이 허용 크기(%d MB)를 넘어요", max>>20)
	}
	if err != nil {
		os.Remove(dest)
	}
	return err
}
