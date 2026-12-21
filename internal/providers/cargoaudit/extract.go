package cargoaudit

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
)

// Bounds on the archive of the advisory database. It is data from the network: nothing in it is trusted to be
// small, well-formed or harmless to unpack. Today the archive is about 0.7 MiB and holds some 1,700 advisories
// of a few kilobytes each.
const (
	maxArchiveBytes  = 64 << 20
	maxUnpackedBytes = 512 << 20
	maxAdvisoryBytes = 4 << 20
	maxAdvisoryFiles = 200_000
)

// unpackWriters is how many files are written at a time. Where every new file is inspected by a virus scanner
// (Windows), writing them one after another takes several seconds for a database of this size.
const unpackWriters = 8

// The two folders of the database cargo-audit reads (rustsec: collection.rs). "crates" holds the advisories
// about packages; "rust" those about the Rust toolchain itself, which are never matched against a lock file.
const (
	collectionCrates = "crates"
	collectionRust   = "rust"
)

var (
	// A package folder is named after a crate: letters, digits, "-" and "_", at most 64 characters.
	packageDirPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$`)
	// An advisory file is "<id>.md"; a draft is "RUSTSEC-0000-0000.<name>.md".
	advisoryFilePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}\.md$`)
	commitPattern       = regexp.MustCompile(`^[0-9a-f]{40}$`)
)

// placeholderID is the id of a draft. cargo-audit parses such an advisory and then leaves it out of the
// database (rustsec: database/entries.rs).
const placeholderID = "RUSTSEC-0000-0000"

// advisoryMeta is what secgate itself reads from an advisory file. It is not used to decide whether a package
// is vulnerable — that is cargo-audit's work — but to notice what cargo-audit will not say.
type advisoryMeta struct {
	// id is empty when the file's id could not be read.
	id string
	// kind is the "informational" value: empty for a vulnerability, otherwise "unmaintained", "unsound", …
	kind string
	// withdrawn advisories are reported by nobody.
	withdrawn bool
	// unclear is set when the file says something about its kind in a way this reader does not understand.
	// Such an advisory is treated as one cargo-audit may leave out.
	unclear bool
}

// unreported says whether the pinned cargo-audit leaves this advisory out although it is in force: it knows
// three kinds of advisory that are not vulnerabilities and drops every other kind without a word
// (rustsec: report.rs find_warnings, advisory/informational.rs warning_kind).
func (m advisoryMeta) unreported() bool {
	if m.withdrawn {
		return false
	}
	switch m.kind {
	case "", kindNotice, kindUnmaintained, kindUnsound:
		return m.unclear
	}
	return true
}

// advisoryIndex is secgate's own view of an unpacked database.
type advisoryIndex struct {
	// files is the number of advisory files. Of them, placeholders are drafts, which cargo-audit does not
	// count, and unidentified are files whose id could not be read, which it may or may not count.
	files, placeholders, unidentified int
	// crates lists, by package, the advisories of the "crates" collection.
	crates map[string][]advisoryMeta
}

// countRange is how many advisories cargo-audit must report having loaded.
func (x *advisoryIndex) countRange() (lo, hi int) {
	hi = x.files - x.placeholders
	return hi - x.unidentified, hi
}

// unpacked describes an archive of the database after it was unpacked.
type unpacked struct {
	// commit is the Git commit the archive was made from; empty when the archive does not say.
	commit string
	// committedAt is the time of that commit: GitHub stamps every entry of an archive with it.
	committedAt time.Time
	index       *advisoryIndex
}

// unpack writes the advisories of a gzip-compressed tar archive of the RustSec advisory database into dest, a
// new directory of secgate's own, in the layout cargo-audit reads: <collection>/<package>/<advisory>.md.
//
// Only that is taken from the archive: regular files, at exactly that depth, with plain names. Everything else
// in the two collections — a link, a deeper folder, a name that is not plain — is an error rather than
// something to skip, because cargo-audit refuses a database with such content (rustsec: database.rs open,
// database/entries.rs load_file) and a silent skip here would hide that. What cargo-audit itself passes over is
// passed over: files directly in a collection, and files whose name starts with a dot. The rest of the
// repository (README, CI files) is ignored and never written.
func unpack(archive []byte, dest string) (*unpacked, error) {
	type file struct {
		path    string
		content []byte
	}
	var (
		writes   = make(chan file, 4*unpackWriters)
		writers  sync.WaitGroup
		failOnce sync.Once
		writeErr error
	)
	for i := 0; i < unpackWriters; i++ {
		writers.Add(1)
		go func() {
			defer writers.Done()
			for f := range writes {
				if err := writeNew(f.path, f.content); err != nil {
					failOnce.Do(func() { writeErr = err })
				}
			}
		}()
	}
	out, err := readArchive(archive, dest, func(path string, content []byte) { writes <- file{path, content} })
	close(writes)
	writers.Wait()
	if err != nil {
		return nil, err
	}
	if writeErr != nil {
		return nil, writeErr
	}
	return out, nil
}

// readArchive walks the archive, creates the folders and hands every advisory file to write.
func readArchive(archive []byte, dest string, write func(path string, content []byte)) (*unpacked, error) {
	raw := bytes.NewReader(archive)
	gz, err := gzip.NewReader(raw)
	if err != nil {
		return nil, fmt.Errorf("압축을 풀지 못했어요: %w", err)
	}
	gz.Multistream(false)
	limited := &io.LimitedReader{R: gz, N: maxUnpackedBytes + 1}
	tr := tar.NewReader(limited)

	out := &unpacked{index: &advisoryIndex{crates: make(map[string][]advisoryMeta)}}
	top := ""
	seen := make(map[string]string) // lower-cased path → path, to catch names that differ only in case
	claim := func(path string) error {
		key := strings.ToLower(path)
		if prev, dup := seen[key]; dup {
			if prev == path {
				return fmt.Errorf("같은 파일이 두 번 들어 있어요: %s", path)
			}
			return fmt.Errorf("대소문자만 다른 이름이 함께 들어 있어요: %s, %s", prev, path)
		}
		seen[key] = path
		return nil
	}
	madeDirs := make(map[string]bool)
	mkdir := func(rel string) error {
		if madeDirs[rel] {
			return nil
		}
		if prev, clash := seen[strings.ToLower(rel)]; clash && prev != rel {
			return fmt.Errorf("대소문자만 다른 이름이 함께 들어 있어요: %s, %s", prev, rel)
		}
		seen[strings.ToLower(rel)] = rel
		madeDirs[rel] = true
		return os.MkdirAll(filepath.Join(dest, filepath.FromSlash(rel)), 0o700)
	}

	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			if limited.N <= 0 {
				return nil, fmt.Errorf("압축을 푼 크기가 허용치(%d MB)를 넘어요", maxUnpackedBytes>>20)
			}
			return nil, fmt.Errorf("압축 파일이 깨졌어요: %w", err)
		}
		if hdr.Typeflag == tar.TypeXGlobalHeader {
			// "git archive" records the commit it was made from as a comment.
			if c := hdr.PAXRecords["comment"]; commitPattern.MatchString(c) {
				out.commit = c
			}
			continue
		}
		parts := strings.Split(strings.TrimSuffix(hdr.Name, "/"), "/")
		if parts[0] == "" {
			return nil, fmt.Errorf("압축 파일의 구조가 예상과 달라요: 이름이 %q 인 항목이 있어요", hdr.Name)
		}
		if top == "" {
			top = parts[0]
		} else if parts[0] != top {
			return nil, fmt.Errorf("압축 파일의 구조가 예상과 달라요: 최상위 폴더가 둘 이상이에요 (%s, %s)", top, parts[0])
		}
		if len(parts) < 2 || (parts[1] != collectionCrates && parts[1] != collectionRust) {
			continue // not part of the database
		}
		collection, inside := parts[1], parts[2:]
		isDir := hdr.Typeflag == tar.TypeDir
		isFile := hdr.Typeflag == tar.TypeReg
		if !isDir && !isFile {
			return nil, fmt.Errorf("권고 DB 안에 파일도 폴더도 아닌 항목이 있어요: %s", strings.Join(parts[1:], "/"))
		}
		if out.committedAt.Before(hdr.ModTime) {
			out.committedAt = hdr.ModTime
		}
		switch len(inside) {
		case 0: // the collection itself
			if !isDir {
				return nil, fmt.Errorf("권고 DB의 %s 가 폴더가 아니에요", collection)
			}
			if err := mkdir(collection); err != nil {
				return nil, err
			}
		case 1: // a package folder; a file here is passed over, as cargo-audit does
			if !isDir {
				continue
			}
			if err := checkName(packageDirPattern, inside[0]); err != nil {
				return nil, fmt.Errorf("권고 DB의 패키지 폴더 이름이 예상과 달라요 (%s/%s): %w", collection, inside[0], err)
			}
			if err := mkdir(collection + "/" + inside[0]); err != nil {
				return nil, err
			}
		case 2: // an advisory
			pkg, name := inside[0], inside[1]
			rel := collection + "/" + pkg + "/" + name
			if isDir {
				return nil, fmt.Errorf("권고 DB의 패키지 폴더 안에 또 폴더가 있어요: %s", rel)
			}
			if strings.HasPrefix(name, ".") {
				continue // cargo-audit skips dot-files
			}
			if err := checkName(packageDirPattern, pkg); err != nil {
				return nil, fmt.Errorf("권고 DB의 패키지 폴더 이름이 예상과 달라요 (%s/%s): %w", collection, pkg, err)
			}
			if err := checkName(advisoryFilePattern, name); err != nil {
				return nil, fmt.Errorf("권고 DB의 파일 이름이 예상과 달라요 (%s): %w", rel, err)
			}
			if out.index.files >= maxAdvisoryFiles {
				return nil, fmt.Errorf("권고 DB의 파일이 허용치(%d개)보다 많아요", maxAdvisoryFiles)
			}
			content, err := io.ReadAll(io.LimitReader(tr, maxAdvisoryBytes+1))
			if err != nil {
				return nil, fmt.Errorf("압축 파일이 깨졌어요 (%s): %w", rel, err)
			}
			if len(content) > maxAdvisoryBytes {
				return nil, fmt.Errorf("권고 파일이 허용 크기(%d MB)를 넘어요: %s", maxAdvisoryBytes>>20, rel)
			}
			if err := mkdir(collection); err != nil {
				return nil, err
			}
			if err := mkdir(collection + "/" + pkg); err != nil {
				return nil, err
			}
			if err := claim(rel); err != nil {
				return nil, err
			}
			write(filepath.Join(dest, filepath.FromSlash(rel)), content)
			meta := readAdvisoryMeta(content)
			out.index.files++
			switch meta.id {
			case "":
				out.index.unidentified++
			case placeholderID:
				out.index.placeholders++
			}
			if collection == collectionCrates {
				out.index.crates[pkg] = append(out.index.crates[pkg], meta)
			}
		default:
			return nil, fmt.Errorf("권고 DB의 폴더가 예상보다 깊어요: %s", strings.Join(parts[1:], "/"))
		}
	}

	// Read the stream to its end: that is where gzip keeps its checksum, so an archive cut short or damaged on
	// the way is noticed here even when the tar data happened to end cleanly.
	if _, err := io.Copy(io.Discard, limited); err != nil {
		return nil, fmt.Errorf("압축 파일이 깨졌어요: %w", err)
	}
	if limited.N <= 0 {
		return nil, fmt.Errorf("압축을 푼 크기가 허용치(%d MB)를 넘어요", maxUnpackedBytes>>20)
	}
	if raw.Len() > 0 {
		return nil, errors.New("압축 파일 뒤에 알 수 없는 데이터가 붙어 있어요")
	}
	if len(out.index.crates) == 0 {
		return nil, errors.New("압축 파일에 권고가 하나도 없어요 (crates 폴더가 없거나 비어 있어요)")
	}
	if out.commit == "" {
		// GitHub names the top folder "<repository>-<commit>" when the archive is asked for by "HEAD".
		if i := strings.LastIndexByte(top, '-'); i >= 0 && commitPattern.MatchString(top[i+1:]) {
			out.commit = top[i+1:]
		}
	}
	return out, nil
}

// checkName makes sure a name from the archive can be used as a file name as it is, on every platform.
func checkName(pattern *regexp.Regexp, name string) error {
	if !pattern.MatchString(name) {
		return fmt.Errorf("%q 는 쓸 수 없는 이름이에요", name)
	}
	// Windows takes these names for devices, with or without an extension.
	base, _, _ := strings.Cut(strings.ToLower(name), ".")
	switch base {
	case "con", "prn", "aux", "nul":
		return fmt.Errorf("%q 는 Windows 가 장치 이름으로 쓰는 이름이에요", name)
	}
	if len(base) == 4 && (strings.HasPrefix(base, "com") || strings.HasPrefix(base, "lpt")) && base[3] >= '0' && base[3] <= '9' {
		return fmt.Errorf("%q 는 Windows 가 장치 이름으로 쓰는 이름이에요", name)
	}
	return nil
}

// writeNew writes a file that must not exist yet.
func writeNew(path string, content []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	_, err = f.Write(content)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return err
}

// readAdvisoryMeta reads the few lines of an advisory this package looks at.
//
// An advisory is a Markdown file that starts with a block of TOML between "```toml" and "```" (rustsec:
// advisory/parts.rs). The lines looked for stand in its [advisory] table, one "key = "value"" each. This is not
// a TOML parser: a file that gives its kind in any other way than that one line is marked unclear, and so is
// one with a string that runs over several lines, in which a line can look like a key without being one.
func readAdvisoryMeta(content []byte) advisoryMeta {
	var meta advisoryMeta
	text := string(content)
	if !strings.HasPrefix(text, "```toml") {
		meta.unclear = true
		return meta
	}
	end := strings.Index(text, "\n```")
	if end < 0 {
		meta.unclear = true
		return meta
	}
	front := text[len("```toml"):end]
	if strings.Contains(front, `"""`) || strings.Contains(front, "'''") {
		meta.unclear = true
		return meta
	}
	table := ""
	for _, line := range strings.Split(front, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "[") {
			table = strings.Join(strings.Fields(line), "")
			if table != "[advisory]" && strings.Contains(table, "advisory") {
				meta.unclear = true // "[advisory.x]", "["advisory"]": not written like that by anyone, not understood here
			}
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		key, value = strings.TrimSpace(key), strings.TrimSpace(value)
		if !ok {
			continue
		}
		if table != "[advisory]" {
			// Before any table, "advisory.informational = …" or "advisory = { … }" would say the same thing.
			if table == "" && (key == "advisory" || strings.HasPrefix(key, "advisory.") || strings.HasPrefix(key, `"advisory"`)) {
				meta.unclear = true
			}
			continue
		}
		switch key {
		case "id":
			if id, ok := basicString(value); ok {
				meta.id = id
			}
		case "informational":
			if kind, ok := basicString(value); ok && kind != "" {
				meta.kind = kind
			} else {
				meta.unclear = true
			}
		case "withdrawn":
			meta.withdrawn = true
		default:
			if strings.Contains(key, "informational") {
				meta.unclear = true
			}
		}
	}
	return meta
}

// basicString reads a TOML value of the form "text", with nothing after it but a comment. A value with an
// escape sequence is not read.
func basicString(value string) (string, bool) {
	rest, ok := strings.CutPrefix(value, `"`)
	if !ok {
		return "", false
	}
	text, after, ok := strings.Cut(rest, `"`)
	if !ok || strings.Contains(text, `\`) {
		return "", false
	}
	after = strings.TrimSpace(after)
	if after != "" && !strings.HasPrefix(after, "#") {
		return "", false
	}
	return text, true
}
