package trivy

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/seraphicness/secgate/internal/trivyx"
)

// The configuration scanners of Trivy obey "ignore" comments in the files they examine, and nothing switches
// that off. Unless such suppressions are honoured, secgate therefore examines a copy as well: every file the
// configuration scan reads, at the same path below a private folder, the files with such comments rewritten so
// that the comments have lost their effect (trivyx.Neutralise) and all others the very same files, linked.
//
// Three things keep the copy honest:
//
//   - a rewritten file has the same length and the same lines as the original, so what Trivy reports about it
//     points to the same place;
//   - the scan of the copy must report every failure the scan of the tree reported (dominated): the copy can
//     only ever find more;
//   - after it, Trivy's log must not mention a single result dropped because of a comment (noneIgnored).

// maxMirrorCopy bounds the bytes written for the copy. Files that can be linked cost nothing.
const maxMirrorCopy = 2 << 30

// scanMirror builds the copy and scans it. It returns the scans and how many comments were disarmed.
func (s *scan) scanMirror(ctx context.Context, base trivyRun) ([]scanned, int, error) {
	root := filepath.Join(s.env.WorkDir, "mirror", "r")
	if err := os.MkdirAll(root, 0o700); err != nil {
		return nil, 0, err
	}
	disarmed, err := s.buildMirror(ctx, root)
	if err != nil {
		return nil, 0, fmt.Errorf("\"ignore\" 주석을 무력화한 사본을 만들지 못했어요: %w", err)
	}
	mirror := base
	mirror.name = "misconfig-mirror"
	// Nothing is left out: the copy holds only what is to be examined.
	scans, err := s.scanTree(ctx, mirror, root, true)
	return scans, disarmed, err
}

func (s *scan) buildMirror(ctx context.Context, root string) (disarmed int, err error) {
	budget := int64(maxMirrorCopy)
	for _, rel := range s.inv.inputs {
		if err := ctx.Err(); err != nil {
			return disarmed, err
		}
		dest := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(dest), 0o700); err != nil {
			return disarmed, err
		}
		if _, marked := s.inv.markers[rel]; marked {
			n, err := s.disarm(rel, dest, &budget)
			if err != nil {
				return disarmed, fmt.Errorf("%s: %w", rel, err)
			}
			disarmed += n
			continue
		}
		if err := s.linkOrCopy(rel, dest, &budget); err != nil {
			return disarmed, fmt.Errorf("%s: %w", rel, err)
		}
	}
	return disarmed, nil
}

var errMirrorBudget = fmt.Errorf("복사해야 하는 설정 파일이 %d MiB 를 넘어요", maxMirrorCopy>>20)

// disarm writes a file of the tree to dest with every "ignore" comment in it out of effect.
func (s *scan) disarm(rel, dest string, budget *int64) (int, error) {
	f, err := s.env.Open(rel)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	content, err := io.ReadAll(io.LimitReader(f, maxMarkerFile+1))
	if err != nil {
		return 0, err
	}
	if len(content) > maxMarkerFile {
		return 0, errors.New("검사하는 동안 파일이 커졌어요")
	}
	if *budget -= int64(len(content)); *budget < 0 {
		return 0, errMirrorBudget
	}
	out, n, ok := trivyx.Neutralise(content)
	if !ok {
		return 0, errors.New("\"ignore\" 주석 가운데 무력화되지 않는 것이 있어요")
	}
	// A new file, never an existing one: a name that is already there could be a link to a file of the tree.
	file, err := os.OpenFile(dest, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return 0, err
	}
	_, err = file.Write(out)
	if closeErr := file.Close(); err == nil {
		err = closeErr
	}
	return n, err
}

// linkOrCopy puts a file of the tree at dest unchanged.
func (s *scan) linkOrCopy(rel, dest string, budget *int64) error {
	src := filepath.Join(s.env.Root, filepath.FromSlash(rel))
	info, err := os.Lstat(src)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return errors.New("일반 파일이 아니에요")
	}
	// A link is the same file under a second name: it costs no space, and removing it afterwards leaves the
	// original alone. A file that is read-only is copied instead — on Windows it could not be unlinked without
	// changing the attribute, which is the original's as well.
	if info.Mode().Perm()&0o200 != 0 && os.Link(src, dest) == nil {
		return nil
	}
	if *budget -= info.Size(); *budget < 0 {
		return errMirrorBudget
	}
	in, err := s.env.Open(rel)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dest, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	// One byte more than the size it had: a file that grew meanwhile must not be cut off unnoticed.
	n, err := io.Copy(out, io.LimitReader(in, info.Size()+1))
	if closeErr := out.Close(); err == nil {
		err = closeErr
	}
	if err == nil && n > info.Size() {
		err = errors.New("검사하는 동안 파일이 커졌어요")
	}
	return err
}
