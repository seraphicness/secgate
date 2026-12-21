package toolchain

import (
	"context"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/seraphicness/secgate/internal/pins"
)

// Bundle is a tool distributed as a whole directory tree rather than one executable: CodeQL is a launcher,
// a Java runtime, extractors and query packs, all of which it reads at run time.
//
// A bundle is pinned exactly like a binary — one release, one SHA-256 per platform, compiled into secgate —
// and handled with the same distrust: the release file is hashed before it is unpacked, every unpacked file
// is hashed while it is written, and the whole tree is compared with that record before every run.
type Bundle struct {
	Repo    string // "owner/name"
	Tag     string // release tag
	Version string // version without decoration, for display
	// Root is the one top-level directory of the archive. Every entry must lie below it.
	Root string
	// Launcher is the program to run, relative to Root, slash-separated, without ".exe".
	Launcher string
	// MaxDownload, MaxUnpacked and MaxEntries bound the release file, the bytes unpacked and the number of
	// archive entries. They stop a decompression bomb while leaving room for the real thing.
	MaxDownload int64
	MaxUnpacked int64
	MaxEntries  int
	Assets      map[string]pins.Asset // by platform, "linux/amd64"
}

// binary gives the parts of a bundle pin the download code shares with binaries.
func (b Bundle) binary() pins.Binary {
	return pins.Binary{Repo: b.Repo, Tag: b.Tag, Version: b.Version, Bin: b.Launcher, Assets: b.Assets}
}

// bundles is the compiled-in list of pinned bundles.
//
// codeql: github/codeql-action release codeql-bundle-v2.27.7 (CodeQL CLI 2.27.7). The SHA-256s are the ones
// the release publishes, both as the asset digests of the GitHub release and in the *.checksum.txt files beside
// each asset; all four were also hashed after download. The .tar.gz form is used because the standard library
// reads it; the .tar.zst form holds the same tree. The osx64 bundle is the one CodeQL ships for macOS on both
// Intel and Apple silicon. Measured: 0.68–0.70 GB to download (osx64 1.26 GB); 1.27–1.32 GB in 40500–40800
// entries unpacked (osx64 3.14 GB in 43039); directories and regular files only, no links in any of the four.
var bundles = map[string]Bundle{
	"codeql": {
		Repo: "github/codeql-action", Tag: "codeql-bundle-v2.27.7", Version: "2.27.7",
		Root: "codeql", Launcher: "codeql",
		MaxDownload: 1600 << 20, MaxUnpacked: 4 << 30, MaxEntries: 100000,
		Assets: map[string]pins.Asset{
			"windows/amd64": {File: "codeql-bundle-win64.tar.gz", SHA256: "567208220678647fa65691b3b697beea6d942c3c751bb3719575a36222929c56"},
			"linux/amd64":   {File: "codeql-bundle-linux64.tar.gz", SHA256: "3305b7323394d5a0e31b1804bdb6869ecb79417d14b8a7d1ae66e5fdc347ff60"},
			"linux/arm64":   {File: "codeql-bundle-linux-arm64.tar.gz", SHA256: "aaee40ab6b257c31016322b850a069936075b45f3819c62efca9863df5e4203f"},
			"darwin/amd64":  {File: "codeql-bundle-osx64.tar.gz", SHA256: "28d9d65c3f477c859927e6c1cc6b52ae9c8939b310876ab130e862634cdff4ad"},
			"darwin/arm64":  {File: "codeql-bundle-osx64.tar.gz", SHA256: "28d9d65c3f477c859927e6c1cc6b52ae9c8939b310876ab130e862634cdff4ad"},
		},
	},
}

// Bundles returns the compiled-in bundle pins.
func Bundles() map[string]Bundle { return bundles }

// bundleTimeout bounds the download of one bundle, which is far larger than any single executable.
const bundleTimeout = time.Hour

// Bundle returns the pinned bundle of a tool, downloading and unpacking it when needed. The Tool's Path is
// the launcher; Run checks the whole tree, not only the launcher, before every execution.
func (t *Toolchain) Bundle(ctx context.Context, name string) (*Tool, error) {
	key := "bundle:" + name
	lock := t.lockFor(key)
	lock.Lock()
	defer lock.Unlock()

	t.mu.Lock()
	ready := t.tools[key]
	t.mu.Unlock()
	if ready != nil {
		return ready, nil
	}

	set := t.opts.Bundles
	if set == nil {
		set = bundles
	}
	pin, ok := set[name]
	if !ok {
		return nil, fmt.Errorf("도구 묶음 %q 는 고정 목록에 없어요. 고정되지 않은 도구는 실행하지 않아요", name)
	}
	if err := pin.check(); err != nil {
		return nil, err
	}
	asset, ok := pin.Assets[t.opts.Platform]
	if !ok {
		return nil, fmt.Errorf("도구 묶음 %s 는 이 플랫폼(%s)용으로 고정돼 있지 않아요 (지원: %v)", name, t.opts.Platform, pin.binary().Platforms())
	}
	client := *t.client
	client.Timeout = bundleTimeout
	archive, err := t.fetchWith(ctx, &client, "bundle-"+name, pin.binary(), asset, pin.MaxDownload)
	if err != nil {
		return nil, err
	}

	dir := filepath.Join(t.private, "b", name)
	if err := os.MkdirAll(filepath.Dir(dir), 0o700); err != nil {
		return nil, err
	}
	// The directory must be new: whatever is already there was not put there by this code path.
	if err := os.Mkdir(dir, 0o700); err != nil {
		return nil, err
	}
	t.logf("%s %s 푸는 중 (%s)", name, pin.Version, asset.File)
	files, err := extractTree(archive, dir, pin.Root, limits{bytes: pin.MaxUnpacked, entries: pin.MaxEntries})
	if err != nil {
		os.RemoveAll(dir)
		return nil, fmt.Errorf("%s 를 풀지 못했어요: %w", asset.File, err)
	}
	launcher := pin.Root + "/" + pin.Launcher
	if runtime.GOOS == "windows" {
		launcher += ".exe"
	}
	sum, ok := files[launcher]
	if !ok {
		os.RemoveAll(dir)
		return nil, fmt.Errorf("%s 안에 실행 파일 %s 가 없어요", asset.File, launcher)
	}
	tool := &Tool{
		Name: name, Version: pin.Version, Path: filepath.Join(dir, filepath.FromSlash(launcher)), SHA256: sum, Source: asset.File,
		tree: &tree{dir: dir, files: files},
	}
	if err := tool.verify(); err != nil {
		os.RemoveAll(dir)
		return nil, err
	}
	t.mu.Lock()
	t.tools[key] = tool
	t.mu.Unlock()
	return tool, nil
}

// check refuses a bundle pin that could not be checked or whose names could reach outside its directory. The
// compiled-in list passes; the check is for the test override and for a careless edit.
func (b Bundle) check() error {
	if _, err := pins.Parse(pinJSON(b)); err != nil {
		return err
	}
	if err := checkEntryName(b.Root, true); err != nil || strings.Contains(b.Root, "/") {
		return fmt.Errorf("pins: bundle root %q is not usable", b.Root)
	}
	if err := checkEntryName(b.Launcher, true); err != nil {
		return fmt.Errorf("pins: bundle launcher %q is not usable", b.Launcher)
	}
	if b.MaxDownload <= 0 || b.MaxUnpacked <= 0 || b.MaxEntries <= 0 {
		return fmt.Errorf("pins: bundle %s has no size limits", b.Root)
	}
	return nil
}

// tree is the record of an unpacked bundle: the SHA-256 of every regular file, by slash-separated path below dir.
type tree struct {
	dir   string
	files map[string]string
}

// verify compares the tree on disk with the record: the same regular files with the same content, the same
// directories, nothing else — no file added, removed, changed or replaced by a link.
func (r *tree) verify(name string) error {
	seen := 0
	err := filepath.WalkDir(r.dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if p == r.dir {
			return nil
		}
		rel, err := filepath.Rel(r.dir, p)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		switch {
		case d.IsDir():
			return nil
		case !d.Type().IsRegular():
			return fmt.Errorf("%s: 검증 뒤에 일반 파일이 아닌 항목이 생겼어요 (%s)", name, rel)
		}
		want, ok := r.files[rel]
		if !ok {
			return fmt.Errorf("%s: 검증 뒤에 파일이 더해졌어요 (%s)", name, rel)
		}
		got, err := hashFile(p)
		if err != nil {
			return err
		}
		if got != want {
			return fmt.Errorf("%s: 검증 뒤에 파일이 바뀌었어요 (%s)", name, rel)
		}
		seen++
		return nil
	})
	if err != nil {
		return fmt.Errorf("%s 묶음이 검증 뒤에 바뀌었어요. 실행하지 않아요: %w", name, err)
	}
	if seen != len(r.files) {
		missing := make([]string, 0, 1)
		for rel := range r.files {
			if _, err := os.Lstat(filepath.Join(r.dir, filepath.FromSlash(rel))); err != nil {
				missing = append(missing, rel)
			}
		}
		sort.Strings(missing)
		return fmt.Errorf("%s 묶음이 검증 뒤에 바뀌었어요. 실행하지 않아요: 파일 %d개가 없어졌어요 %v", name, len(r.files)-seen, missing[:min(len(missing), 3)])
	}
	return nil
}

// pinJSON writes a bundle pin in the form of the pin list, so that pins.Parse applies the same rules to it as
// to every binary: owner/name, a usable tag and file names, 64 lowercase hex characters.
func pinJSON(b Bundle) []byte {
	data, err := json.Marshal(pins.Set{Binaries: map[string]pins.Binary{"bundle": b.binary()}, Images: map[string]pins.Image{}})
	if err != nil {
		return nil
	}
	return data
}
