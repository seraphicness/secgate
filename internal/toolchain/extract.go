package toolchain

import (
	"archive/tar"
	"archive/zip"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"runtime"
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

// limits bound what extractTree unpacks.
type limits struct {
	bytes   int64 // regular file content in all
	entries int   // archive entries of any kind
}

// extractTree unpacks a whole release archive below dest and returns the SHA-256 of every regular file, by its
// slash-separated path below dest.
//
// Unlike extractBinary it must write to paths taken from the archive, so the archive is checked entry by entry:
//   - every name must be relative, free of "." and ".." elements and of anything the platform would read as
//     something else (on Windows: a drive or stream colon, a backslash, a device name, a trailing dot or space),
//     and must lie below root, the one top-level directory;
//   - only directories and regular files are unpacked. A link of any kind, a device or anything else is an
//     error, so no write can ever pass through a link and nothing unpacked can point outside dest;
//   - a file is created only if nothing is at its path yet: a second entry of the same name (or one the file
//     system folds onto it) is an error, not an overwrite;
//   - the number of entries and the bytes written are bounded; files get no set-id bits and are private.
func extractTree(archive, dest, root string, lim limits) (map[string]string, error) {
	lower := strings.ToLower(archive)
	if !strings.HasSuffix(lower, ".tar.gz") && !strings.HasSuffix(lower, ".tgz") {
		return nil, fmt.Errorf("알 수 없는 압축 형식이에요: %s", baseName(archive))
	}
	f, err := os.Open(archive)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return nil, err
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	windows := runtime.GOOS == "windows"
	files := make(map[string]string)
	var written int64
	entries := 0
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, err
		}
		entries++
		if entries > lim.entries {
			return nil, fmt.Errorf("압축 파일의 항목이 허용 개수(%d)를 넘어요", lim.entries)
		}
		name := strings.TrimPrefix(hdr.Name, "./")
		if hdr.Typeflag == tar.TypeDir {
			name = strings.TrimSuffix(name, "/")
		}
		if err := checkEntryName(name, windows); err != nil {
			return nil, err
		}
		if name != root && !strings.HasPrefix(name, root+"/") {
			return nil, fmt.Errorf("압축 파일 항목 %q 가 최상위 폴더 %s 밖에 있어요", shownName(name), root)
		}
		target := filepath.Join(dest, filepath.FromSlash(name))
		switch hdr.Typeflag {
		case tar.TypeDir:
			if err := os.MkdirAll(target, 0o700); err != nil {
				return nil, err
			}
		case tar.TypeReg:
			if hdr.Size < 0 || hdr.Size > lim.bytes-written {
				return nil, fmt.Errorf("압축을 푼 크기가 허용 크기(%d MB)를 넘어요", lim.bytes>>20)
			}
			if err := os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
				return nil, err
			}
			sum, err := writeTreeFile(target, tr, hdr.Size, hdr.Mode&0o111 != 0)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", shownName(name), err)
			}
			written += hdr.Size
			files[name] = sum
		default:
			return nil, fmt.Errorf("압축 파일 항목 %q 는 폴더도 일반 파일도 아니에요 (종류 %q). 링크와 장치 파일은 풀지 않아요", shownName(name), hdr.Typeflag)
		}
	}
	if len(files) == 0 {
		return nil, errors.New("압축 파일 안에 파일이 없어요")
	}
	return files, nil
}

// writeTreeFile writes exactly size bytes to a new file and returns their SHA-256.
func writeTreeFile(dest string, src io.Reader, size int64, executable bool) (string, error) {
	mode := os.FileMode(0o600)
	if executable {
		mode = 0o700
	}
	out, err := os.OpenFile(dest, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return "", err
	}
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(out, h), io.LimitReader(src, size))
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	if err == nil && n != size {
		err = fmt.Errorf("항목이 잘려 있어요 (%d/%d 바이트)", n, size)
	}
	if err != nil {
		os.Remove(dest)
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// checkEntryName refuses an archive entry name that is not a plain relative path. windows adds what the Windows
// file system would read as something other than a name.
func checkEntryName(name string, windows bool) error {
	if name == "" || len(name) > 1024 || strings.HasPrefix(name, "/") {
		return fmt.Errorf("압축 파일 항목 이름 %q 를 쓸 수 없어요", shownName(name))
	}
	for _, r := range name {
		if r < 0x20 || r == 0x7f || (windows && (r == '\\' || r == ':')) {
			return fmt.Errorf("압축 파일 항목 이름 %q 에 쓸 수 없는 글자가 있어요", shownName(name))
		}
	}
	for _, part := range strings.Split(name, "/") {
		if part == "" || part == "." || part == ".." {
			return fmt.Errorf("압축 파일 항목 이름 %q 에 빈 칸·.·.. 경로가 있어요", shownName(name))
		}
		if windows && (strings.HasSuffix(part, ".") || strings.HasSuffix(part, " ") || reservedOnWindows(part)) {
			return fmt.Errorf("압축 파일 항목 이름 %q 는 Windows 에서 다른 것으로 읽혀요", shownName(name))
		}
	}
	return nil
}

// reservedOnWindows reports a device name (CON, NUL, COM1, …), which Windows opens as the device whatever the
// directory and the extension.
func reservedOnWindows(part string) bool {
	base := strings.ToUpper(strings.TrimRight(strings.SplitN(part, ".", 2)[0], " "))
	switch base {
	case "CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$":
		return true
	}
	if len(base) == 4 && (strings.HasPrefix(base, "COM") || strings.HasPrefix(base, "LPT")) {
		return strings.ContainsRune("0123456789", rune(base[3]))
	}
	if strings.HasPrefix(base, "COM") || strings.HasPrefix(base, "LPT") {
		switch base[3:] {
		case "¹", "²", "³":
			return true
		}
	}
	return false
}

// shownName makes an entry name safe to put in a message: bounded, no control characters.
func shownName(name string) string {
	var b strings.Builder
	for i, r := range name {
		if i >= 200 {
			b.WriteString("…")
			break
		}
		if r < 0x20 || r == 0x7f {
			r = '?'
		}
		b.WriteRune(r)
	}
	return b.String()
}
