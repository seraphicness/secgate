package toolchain

import (
	"archive/tar"
	"archive/zip"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"strings"
)

// extractBinary takes exactly one file out of a release archive: the executable named bin.
//
// The archive is treated as hostile input even though its hash was checked:
//   - nothing is ever written to a path taken from the archive — the destination is chosen by the caller;
//   - only a regular file whose base name is exactly the expected one is considered (no links, no devices);
//   - two candidates are an error rather than a guess;
//   - the amount written is bounded.
func extractBinary(archive, bin, dest string, max int64) error {
	names := map[string]bool{bin: true, bin + ".exe": true}
	lower := strings.ToLower(archive)
	switch {
	case strings.HasSuffix(lower, ".zip"):
		return extractZip(archive, names, dest, max)
	case strings.HasSuffix(lower, ".tar.gz"), strings.HasSuffix(lower, ".tgz"):
		return extractTarGz(archive, names, dest, max)
	default:
		return fmt.Errorf("알 수 없는 압축 형식이에요: %s", path.Base(strings.ReplaceAll(archive, `\`, "/")))
	}
}

// baseName returns the last path element of an archive entry, whichever separator it uses.
func baseName(entry string) string {
	return path.Base(strings.ReplaceAll(entry, `\`, "/"))
}

func extractZip(archive string, names map[string]bool, dest string, max int64) error {
	r, err := zip.OpenReader(archive)
	if err != nil {
		return err
	}
	defer r.Close()
	var match *zip.File
	for _, f := range r.File {
		if !f.Mode().IsRegular() || !names[baseName(f.Name)] {
			continue
		}
		if match != nil {
			return fmt.Errorf("압축 파일 안에 실행 파일 후보가 둘 이상 있어요 (%s, %s)", match.Name, f.Name)
		}
		match = f
	}
	if match == nil {
		return errors.New("압축 파일 안에 기대한 실행 파일이 없어요")
	}
	if match.UncompressedSize64 > uint64(max) {
		return fmt.Errorf("실행 파일이 허용 크기(%d MB)를 넘어요", max>>20)
	}
	src, err := match.Open()
	if err != nil {
		return err
	}
	defer src.Close()
	return writeExecutable(dest, src, max)
}

func extractTarGz(archive string, names map[string]bool, dest string, max int64) error {
	f, err := os.Open(archive)
	if err != nil {
		return err
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return err
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	found := ""
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			if found != "" {
				os.Remove(dest)
			}
			return err
		}
		if hdr.Typeflag != tar.TypeReg || !names[baseName(hdr.Name)] {
			continue
		}
		if found != "" {
			os.Remove(dest)
			return fmt.Errorf("압축 파일 안에 실행 파일 후보가 둘 이상 있어요 (%s, %s)", found, hdr.Name)
		}
		if err := writeExecutable(dest, tr, max); err != nil {
			return err
		}
		found = hdr.Name
	}
	if found == "" {
		return errors.New("압축 파일 안에 기대한 실행 파일이 없어요")
	}
	return nil
}
