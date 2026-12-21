package cosign

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"
)

// Bounds of what is copied out of the examined tree for cosign to read.
const (
	maxBlobBytes   = 1 << 30
	maxBundleBytes = 4 << 20
	maxLayoutFiles = 4096
	maxLayoutBytes = 8 << 30
	maxKeyBytes    = 64 << 10
	maxRootBytes   = 4 << 20
)

// errTooLarge marks a file or layout above its bound: a gap, not an error of the run.
var errTooLarge = errors.New("너무 커요")

// errLink marks a symbolic link, or another file that is not a regular file, where a file was expected.
var errLink = errors.New("일반 파일이 아니에요 (링크 등)")

// tree reads the examined tree without following symbolic links. Everything cosign reads is copied into the
// run's own directory first: cosign then reads exactly what was checked here, and nothing a link points to.
type tree struct {
	root *os.Root
}

func openTree(dir string) (*tree, error) {
	r, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	return &tree{root: r}, nil
}

func (t *tree) close() { t.root.Close() }

// lstat checks every component of a slash-separated relative path, so that no link is followed on the way.
func (t *tree) lstat(rel string) (fs.FileInfo, error) {
	parts := strings.Split(rel, "/")
	var info fs.FileInfo
	for i := range parts {
		p := filepath.FromSlash(strings.Join(parts[:i+1], "/"))
		fi, err := t.root.Lstat(p)
		if err != nil {
			return nil, err
		}
		if fi.Mode()&fs.ModeSymlink != 0 {
			return nil, fmt.Errorf("%s: %w", rel, errLink)
		}
		if i < len(parts)-1 && !fi.IsDir() {
			return nil, fmt.Errorf("%s: %w", rel, fs.ErrNotExist)
		}
		info = fi
	}
	return info, nil
}

// copyFile copies a regular file of the tree to dest, refusing it above max bytes.
func (t *tree) copyFile(rel, dest string, max int64) error {
	info, err := t.lstat(rel)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("%s: %w", rel, errLink)
	}
	if info.Size() > max {
		return fmt.Errorf("%s: %w", rel, errTooLarge)
	}
	in, err := t.root.Open(filepath.FromSlash(rel))
	if err != nil {
		return err
	}
	defer in.Close()
	return writeBounded(dest, in, max)
}

// copyLayout copies an OCI image layout: "oci-layout", "index.json" and the files below "blobs". Other files
// of the folder are not read by cosign and are not copied.
func (t *tree) copyLayout(rel, dest string) error {
	info, err := t.lstat(rel)
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return fmt.Errorf("%s: OCI 레이아웃 폴더가 아니에요", rel)
	}
	for _, name := range []string{"oci-layout", "index.json"} {
		if err := os.MkdirAll(dest, 0o700); err != nil {
			return err
		}
		if err := t.copyFile(rel+"/"+name, filepath.Join(dest, name), maxBundleBytes); err != nil {
			return err
		}
	}
	files, total := 0, int64(0)
	algs, err := t.readDir(rel + "/blobs")
	if err != nil {
		return err
	}
	for _, alg := range algs {
		if !alg.IsDir() {
			return fmt.Errorf("%s/blobs/%s: %w", rel, alg.Name(), errLink)
		}
		entries, err := t.readDir(rel + "/blobs/" + alg.Name())
		if err != nil {
			return err
		}
		for _, e := range entries {
			files++
			if files > maxLayoutFiles {
				return fmt.Errorf("%s: 파일이 %d 개를 넘어요: %w", rel, maxLayoutFiles, errTooLarge)
			}
			fi, err := e.Info()
			if err != nil {
				return err
			}
			if !fi.Mode().IsRegular() {
				return fmt.Errorf("%s/blobs/%s/%s: %w", rel, alg.Name(), e.Name(), errLink)
			}
			total += fi.Size()
			if total > maxLayoutBytes {
				return fmt.Errorf("%s: %w", rel, errTooLarge)
			}
			dir := filepath.Join(dest, "blobs", alg.Name())
			if err := os.MkdirAll(dir, 0o700); err != nil {
				return err
			}
			if err := t.copyFile(rel+"/blobs/"+alg.Name()+"/"+e.Name(), filepath.Join(dir, e.Name()), maxLayoutBytes); err != nil {
				return err
			}
		}
	}
	return nil
}

func (t *tree) readDir(rel string) ([]fs.DirEntry, error) {
	if _, err := t.lstat(rel); err != nil {
		return nil, err
	}
	f, err := t.root.Open(filepath.FromSlash(rel))
	if err != nil {
		return nil, err
	}
	defer f.Close()
	entries, err := f.ReadDir(maxLayoutFiles + 1)
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	if len(entries) > maxLayoutFiles {
		return nil, fmt.Errorf("%s: %w", rel, errTooLarge)
	}
	for _, e := range entries {
		if e.Name() != path.Base(e.Name()) || strings.ContainsAny(e.Name(), `\:`) {
			return nil, fmt.Errorf("%s: 쓸 수 없는 파일 이름이에요", rel)
		}
	}
	return entries, nil
}

// readPolicyFile reads a file of the policy directory (a public key, a trusted root), confined to it and
// bounded. The policy directory is trusted, but a mistake there must still not read outside it.
func readPolicyFile(dir, rel string, max int64) ([]byte, error) {
	if dir == "" {
		return nil, errors.New("정책 폴더가 정해지지 않았어요")
	}
	t, err := openTree(dir)
	if err != nil {
		return nil, err
	}
	defer t.close()
	info, err := t.lstat(rel)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%s: %w", rel, errLink)
	}
	if info.Size() > max {
		return nil, fmt.Errorf("%s: %w", rel, errTooLarge)
	}
	f, err := t.root.Open(filepath.FromSlash(rel))
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > max {
		return nil, fmt.Errorf("%s: %w", rel, errTooLarge)
	}
	return data, nil
}

// writeBounded writes at most max bytes of src to a new file; more is an error and leaves no file behind.
func writeBounded(dest string, src io.Reader, max int64) error {
	out, err := os.OpenFile(dest, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	n, err := io.Copy(out, io.LimitReader(src, max+1))
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	if err == nil && n > max {
		err = errTooLarge
	}
	if err != nil {
		os.Remove(dest)
	}
	return err
}
