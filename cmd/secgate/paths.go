package main

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/seraphicness/secgate/internal/fsx"
)

// resolvePath returns the absolute form of p with every symbolic link in its existing part resolved. The part
// that does not exist yet (an output folder about to be made) is appended as it was written. Two paths can then
// be compared for containment: a link that leads into the examined tree is seen as inside it.
func resolvePath(p string) (string, error) {
	abs, err := filepath.Abs(p)
	if err != nil {
		return "", err
	}
	abs = filepath.Clean(abs)
	var rest []string
	cur := abs
	for {
		if _, err := os.Lstat(cur); err == nil {
			real, err := filepath.EvalSymlinks(cur)
			if err != nil {
				return "", err
			}
			parts := append([]string{real}, rest...)
			return filepath.Clean(filepath.Join(parts...)), nil
		} else if !errors.Is(err, fs.ErrNotExist) {
			return "", err
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			// Nothing of the path exists, not even its volume: keep it as written.
			return abs, nil
		}
		rest = append([]string{filepath.Base(cur)}, rest...)
		cur = parent
	}
}

// caseInsensitiveFS is true where the usual file systems ignore the case of names. Comparing case-insensitively
// there errs on the side of "inside", which is the side that refuses.
var caseInsensitiveFS = runtime.GOOS == "windows" || runtime.GOOS == "darwin"

// within reports whether p is dir or lies below it. Both must be resolved (resolvePath).
//
// The comparison of names is not enough on its own: since Go 1.23 filepath.EvalSymlinks leaves Windows
// junctions (mount points) unresolved, so a path through a junction that leads into dir has a name outside it
// (tested in TestResolvePathFollowsLinks). Every existing folder on the way from p up to the root is therefore
// also compared with dir by identity (os.SameFile, which follows every kind of link).
func within(p, dir string) bool {
	return withinByName(p, dir) || withinByIdentity(p, dir)
}

func withinByIdentity(p, dir string) bool {
	target, err := os.Stat(dir)
	if err != nil {
		return false
	}
	for cur := p; ; {
		if info, err := os.Stat(cur); err == nil && os.SameFile(info, target) {
			return true
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return false
		}
		cur = parent
	}
}

func withinByName(p, dir string) bool {
	if caseInsensitiveFS {
		p, dir = strings.ToLower(p), strings.ToLower(dir)
	}
	rel, err := filepath.Rel(dir, p)
	if err != nil {
		// Different volumes: neither contains the other.
		return false
	}
	return rel == "." || (rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) && !filepath.IsAbs(rel))
}

// overlaps reports whether one of two resolved paths contains the other.
func overlaps(a, b string) bool { return within(a, b) || within(b, a) }

// prepareOutDir makes sure dir is a folder secgate may fill: it is created when it does not exist, and an
// existing one has to be an empty folder, not a link. secgate never writes over a file: results of an earlier
// run left in the folder would be read as results of this one.
func prepareOutDir(dir string) error {
	info, err := os.Lstat(dir)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return fmt.Errorf("결과 폴더를 만들지 못했어요: %w", err)
		}
		return nil
	case err != nil:
		return fmt.Errorf("결과 폴더를 확인하지 못했어요: %w", err)
	case info.Mode()&fs.ModeSymlink != 0:
		return fmt.Errorf("결과 폴더 %s 가 링크예요. 링크가 가리키는 곳에는 쓰지 않아요", dir)
	case !info.IsDir():
		return fmt.Errorf("결과 폴더 %s 가 폴더가 아니에요", dir)
	}
	f, err := os.Open(dir)
	if err != nil {
		return fmt.Errorf("결과 폴더를 열지 못했어요: %w", err)
	}
	defer f.Close()
	names, err := f.Readdirnames(1)
	if err != nil && !errors.Is(err, io.EOF) {
		return fmt.Errorf("결과 폴더를 읽지 못했어요: %w", err)
	}
	if len(names) > 0 {
		return fmt.Errorf("결과 폴더 %s 가 비어 있지 않아요. 지난 실행의 파일을 이번 결과로 읽지 않도록 빈 폴더나 없는 폴더를 지정해 주세요", dir)
	}
	return nil
}

// writeNew writes a new file. A file that already exists is an error, never overwritten.
func writeNew(path string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		os.Remove(path)
	}
	return err
}

// readBounded reads a regular file of at most max bytes. A link, a folder or a larger file is an error.
func readBounded(path string, max int64) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%s 는 일반 파일이 아니에요 (링크나 폴더는 읽지 않아요)", path)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > max {
		return nil, fmt.Errorf("%s 가 너무 커요 (%d바이트까지 읽어요)", path, max)
	}
	return data, nil
}

// readInside reads a file named by a relative path of the configuration from dir. The path has to stay inside
// dir: an absolute path, "..", and a link anywhere on the way are refused (os.Root).
func readInside(dir, rel string, max int64) ([]byte, error) {
	clean := filepath.ToSlash(filepath.Clean(filepath.FromSlash(rel)))
	if rel == "" || fsx.AbsAnywhere(rel) || filepath.IsAbs(rel) || filepath.VolumeName(rel) != "" ||
		clean == "." || clean == ".." || strings.HasPrefix(clean, "../") {
		return nil, fmt.Errorf("경로 %q 는 정책 폴더 안의 상대 경로여야 해요", rel)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, fmt.Errorf("정책 폴더를 열지 못했어요: %w", err)
	}
	defer root.Close()
	name := filepath.FromSlash(clean)
	info, err := root.Lstat(name)
	if err != nil {
		return nil, fmt.Errorf("%s 를 찾지 못했어요: %w", clean, unwrapPath(err))
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%s 는 일반 파일이 아니에요 (링크나 폴더는 읽지 않아요)", clean)
	}
	f, err := root.Open(name)
	if err != nil {
		return nil, fmt.Errorf("%s 를 열지 못했어요: %w", clean, unwrapPath(err))
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil {
		return nil, fmt.Errorf("%s 를 읽지 못했어요: %w", clean, unwrapPath(err))
	}
	if int64(len(data)) > max {
		return nil, fmt.Errorf("%s 가 너무 커요 (%d바이트까지 읽어요)", clean, max)
	}
	return data, nil
}

func unwrapPath(err error) error {
	var pe *fs.PathError
	if errors.As(err, &pe) {
		return pe.Err
	}
	return err
}
