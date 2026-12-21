package cargoaudit

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

var committed = time.Date(2026, 5, 30, 8, 0, 0, 0, time.UTC)

// What is taken out of an archive of the advisory database, and what is left in it.
func TestUnpack(t *testing.T) {
	files := with(map[string]string{
		"crates/base64/RUSTSEC-2099-0001.md":        advisoryText("RUSTSEC-2099-0001", "base64", "", `informational = "unsound"`),
		"crates/gone/RUSTSEC-2099-0002.md":          advisoryText("RUSTSEC-2099-0002", "gone", "", `withdrawn = "2021-01-01"`),
		"crates/draft/RUSTSEC-0000-0000.md":         advisoryText("RUSTSEC-0000-0000", "draft", ""),
		"crates/draft/RUSTSEC-0000-0000.another.md": advisoryText("RUSTSEC-0000-0000", "draft", ""),
		"crates/odd/RUSTSEC-2099-0003.md":           "no front matter here\n",
		"crates/base64/.hidden.md":                  "cargo-audit skips files whose name starts with a dot\n",
		`crates/base64/..\..\escape.md`:             "… whatever else the name holds: such a file is not written\n",
		"crates/README.md":                          "cargo-audit skips files that lie directly in a collection\n",
		"rust/std/CVE-2099-0001.md":                 advisoryText("CVE-2099-0001", "std", ">= 1.99.0"),
		"LICENSE.txt":                               "not part of the database\n",
		".github/workflows/ci.yml":                  "not part of the database\n",
		"crates-old/a/RUSTSEC-2099-0009.md":         "not one of the two collections\n",
	})
	archive := buildArchive(t, files, committed, archiveOptions{more: func(tw *tar.Writer, top string) {
		// Outside the two collections nothing is written, whatever it is.
		tw.WriteHeader(&tar.Header{Typeflag: tar.TypeSymlink, Name: top + "/link", Linkname: "/etc/passwd", ModTime: committed.Add(48 * time.Hour)})
	}})
	dest := t.TempDir()
	got, err := unpack(archive, dest)
	if err != nil {
		t.Fatal(err)
	}

	want := []string{
		"crates",
		"crates/base64",
		"crates/base64/RUSTSEC-2017-0004.md",
		"crates/base64/RUSTSEC-2099-0001.md",
		"crates/draft",
		"crates/draft/RUSTSEC-0000-0000.another.md",
		"crates/draft/RUSTSEC-0000-0000.md",
		"crates/gone",
		"crates/gone/RUSTSEC-2099-0002.md",
		"crates/odd",
		"crates/odd/RUSTSEC-2099-0003.md",
		"crates/rust-crypto",
		"crates/rust-crypto/RUSTSEC-2016-0005.md",
		"rust",
		"rust/std",
		"rust/std/CVE-2099-0001.md",
	}
	if list := listTree(dest); strings.Join(list, "\n") != strings.Join(want, "\n") {
		t.Errorf("unpacked:\n%s\nwant:\n%s", strings.Join(list, "\n"), strings.Join(want, "\n"))
	}
	data, err := os.ReadFile(filepath.Join(dest, "crates", "base64", "RUSTSEC-2017-0004.md"))
	if err != nil || string(data) != files["crates/base64/RUSTSEC-2017-0004.md"] {
		t.Errorf("content of an advisory changed on the way: %v", err)
	}

	if got.commit != testCommit || !got.committedAt.Equal(committed) {
		t.Errorf("commit %q at %s, want %q at %s", got.commit, got.committedAt, testCommit, committed)
	}
	x := got.index
	if x.files != 8 || x.placeholders != 2 || x.unidentified != 1 {
		t.Errorf("index: %d files, %d placeholders, %d unidentified; want 8, 2, 1", x.files, x.placeholders, x.unidentified)
	}
	// cargo-audit must report 6 advisories — or 5, should it not count the file whose id nobody could read.
	if lo, hi := x.countRange(); lo != 5 || hi != 6 {
		t.Errorf("countRange() = %d..%d, want 5..6", lo, hi)
	}
	if len(x.crates) != 5 || len(x.crates["base64"]) != 2 || len(x.crates["std"]) != 0 {
		t.Errorf("packages indexed: %v", x.crates)
	}
	if a := x.crates["gone"][0]; !a.withdrawn || a.unreported() {
		t.Errorf("withdrawn advisory: %+v", a)
	}
	if a := x.crates["odd"][0]; a.id != "" || !a.unclear || !a.unreported() {
		t.Errorf("advisory without front matter: %+v", a)
	}
}

// Where the archive does not name its commit in a header, the name of its top folder does.
func TestUnpackCommit(t *testing.T) {
	archive := buildArchive(t, canaryAdvisories(), committed, archiveOptions{noComment: true})
	got, err := unpack(archive, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if got.commit != testCommit {
		t.Errorf("commit %q, want the one in the folder name", got.commit)
	}
	archive = buildArchive(t, canaryAdvisories(), committed, archiveOptions{noComment: true, top: "advisory-db-main"})
	if got, err = unpack(archive, t.TempDir()); err != nil || got.commit != "" {
		t.Errorf("commit %q (%v), want none: nothing names it", got.commit, err)
	}
}

// Nothing in the two collections is skipped quietly: what cargo-audit would refuse, or what cannot be written
// as it is, makes the archive unusable.
func TestUnpackRefuses(t *testing.T) {
	good := archiveOf(t, canaryAdvisories(), committed)
	if _, err := unpack(good, t.TempDir()); err != nil {
		t.Fatalf("the base archive must be accepted: %v", err)
	}
	entry := func(h tar.Header, content string) func(*tar.Writer, string) {
		return func(tw *tar.Writer, top string) {
			h.Name = top + "/" + h.Name
			h.ModTime = committed
			h.Size = int64(len(content))
			if err := tw.WriteHeader(&h); err != nil {
				t.Fatal(err)
			}
			if _, err := tw.Write([]byte(content)); err != nil {
				t.Fatal(err)
			}
		}
	}
	file := func(name string) func(*tar.Writer, string) {
		return entry(tar.Header{Typeflag: tar.TypeReg, Name: name, Mode: 0o644}, advisoryText("RUSTSEC-2099-0001", "a", ""))
	}
	var second bytes.Buffer
	gz := gzip.NewWriter(&second)
	gz.Write([]byte("a second gzip member"))
	gz.Close()
	// No top folder at all: every name starts at the root.
	var rooted bytes.Buffer
	{
		gz := gzip.NewWriter(&rooted)
		tw := tar.NewWriter(gz)
		for name, content := range canaryAdvisories() {
			tw.WriteHeader(&tar.Header{Typeflag: tar.TypeReg, Name: "/" + name, Mode: 0o644, Size: int64(len(content)), ModTime: committed})
			tw.Write([]byte(content))
		}
		tw.Close()
		gz.Close()
	}
	// As GitHub serves it: zero bytes follow the end of the tar data. Reading the entries does not get as far
	// as the checksum at the very end; damage there is noticed all the same.
	padded := buildArchive(t, canaryAdvisories(), committed, archiveOptions{padding: 9 * 1024})
	if _, err := unpack(padded, t.TempDir()); err != nil {
		t.Fatalf("an archive with padding after the tar data must be accepted: %v", err)
	}

	cases := []struct {
		name    string
		archive []byte
		want    string
	}{
		{"a symbolic link", buildArchive(t, canaryAdvisories(), committed, archiveOptions{more: entry(tar.Header{Typeflag: tar.TypeSymlink, Name: "crates/base64/RUSTSEC-2099-0001.md", Linkname: "../../../outside"}, "")}), "파일도 폴더도 아닌"},
		{"a hard link", buildArchive(t, canaryAdvisories(), committed, archiveOptions{more: entry(tar.Header{Typeflag: tar.TypeLink, Name: "crates/base64/RUSTSEC-2099-0001.md", Linkname: "crates/base64/RUSTSEC-2017-0004.md"}, "")}), "파일도 폴더도 아닌"},
		{"a link as a package folder", buildArchive(t, canaryAdvisories(), committed, archiveOptions{more: entry(tar.Header{Typeflag: tar.TypeSymlink, Name: "crates/linked", Linkname: "base64"}, "")}), "파일도 폴더도 아닌"},
		{"a device", buildArchive(t, canaryAdvisories(), committed, archiveOptions{more: entry(tar.Header{Typeflag: tar.TypeChar, Name: "crates/base64/RUSTSEC-2099-0001.md"}, "")}), "파일도 폴더도 아닌"},
		{"a folder in a package folder", buildArchive(t, canaryAdvisories(), committed, archiveOptions{more: entry(tar.Header{Typeflag: tar.TypeDir, Name: "crates/base64/more/", Mode: 0o755}, "")}), "또 폴더가"},
		{"a file below that", buildArchive(t, canaryAdvisories(), committed, archiveOptions{more: file("crates/base64/more/RUSTSEC-2099-0001.md")}), "예상보다 깊어요"},
		{"a file that is no advisory", buildArchive(t, canaryAdvisories(), committed, archiveOptions{more: file("crates/base64/notes.txt")}), "파일 이름이 예상과 달라요"},
		{"a name with a backslash", buildArchive(t, canaryAdvisories(), committed, archiveOptions{more: file(`crates/base64/a\..\..\x.md`)}), "파일 이름이 예상과 달라요"},
		{"a name with a colon", buildArchive(t, canaryAdvisories(), committed, archiveOptions{more: file("crates/base64/x.md:stream.md")}), "파일 이름이 예상과 달라요"},
		{"a way up", buildArchive(t, canaryAdvisories(), committed, archiveOptions{more: file("crates/../RUSTSEC-2099-0001.md")}), "패키지 폴더 이름이 예상과 달라요"},
		{"a longer way up", buildArchive(t, canaryAdvisories(), committed, archiveOptions{more: file("crates/../../RUSTSEC-2099-0001.md")}), "예상보다 깊어요"},
		{"a package folder with a space", buildArchive(t, canaryAdvisories(), committed, archiveOptions{more: file("crates/a b/RUSTSEC-2099-0001.md")}), "패키지 폴더 이름이 예상과 달라요"},
		{"a device name of Windows as a folder", buildArchive(t, canaryAdvisories(), committed, archiveOptions{more: file("crates/nul/RUSTSEC-2099-0001.md")}), "장치 이름"},
		{"a device name of Windows as a file", buildArchive(t, canaryAdvisories(), committed, archiveOptions{more: file("crates/a/COM1.md")}), "장치 이름"},
		{"the same file twice", buildArchive(t, canaryAdvisories(), committed, archiveOptions{more: file("crates/base64/RUSTSEC-2017-0004.md")}), "두 번"},
		{"files that differ in case only", buildArchive(t, canaryAdvisories(), committed, archiveOptions{more: file("crates/base64/rustsec-2017-0004.md")}), "대소문자만"},
		{"folders that differ in case only", buildArchive(t, canaryAdvisories(), committed, archiveOptions{more: file("crates/Base64/RUSTSEC-2099-0001.md")}), "대소문자만"},
		{"a collection that is a file", buildArchive(t, canaryAdvisories(), committed, archiveOptions{more: file("rust")}), "폴더가 아니에요"},
		{"an advisory above the size limit", buildArchive(t, canaryAdvisories(), committed, archiveOptions{more: entry(tar.Header{Typeflag: tar.TypeReg, Name: "crates/a/RUSTSEC-2099-0001.md", Mode: 0o644}, strings.Repeat("x", maxAdvisoryBytes+1))}), "허용 크기"},
		{"a second top folder", buildArchive(t, canaryAdvisories(), committed, archiveOptions{more: func(tw *tar.Writer, _ string) {
			tw.WriteHeader(&tar.Header{Typeflag: tar.TypeDir, Name: "other/", Mode: 0o755, ModTime: committed})
		}}), "최상위 폴더가 둘"},
		{"a name that starts at the root", buildArchive(t, canaryAdvisories(), committed, archiveOptions{more: func(tw *tar.Writer, _ string) {
			tw.WriteHeader(&tar.Header{Typeflag: tar.TypeDir, Name: "/crates/", Mode: 0o755, ModTime: committed})
		}}), "구조가 예상과 달라요"},
		{"names that all start at the root", rooted.Bytes(), "구조가 예상과 달라요"},
		{"no advisories", archiveOf(t, map[string]string{"README.txt": "nothing"}, committed), "권고가 하나도 없어요"},
		{"only the toolchain's advisories", archiveOf(t, map[string]string{"rust/std/CVE-2099-0001.md": advisoryText("CVE-2099-0001", "std", "")}, committed), "권고가 하나도 없어요"},
		{"an empty collection", buildArchive(t, map[string]string{"README.txt": "nothing"}, committed, archiveOptions{more: func(tw *tar.Writer, top string) {
			tw.WriteHeader(&tar.Header{Typeflag: tar.TypeDir, Name: top + "/crates/", Mode: 0o755, ModTime: committed})
		}}), "권고가 하나도 없어요"},
		{"cut short", good[:len(good)-20], "깨졌어요"},
		{"cut in the middle", good[:len(good)/2], "깨졌어요"},
		{"one byte changed", flip(good, len(good)/2), "깨졌어요"},
		{"the checksum at the end changed", flip(padded, len(padded)-6), "깨졌어요"},
		{"the checksum at the end missing", padded[:len(padded)-6], "깨졌어요"},
		{"something after the archive", append(append([]byte{}, good...), "more"...), "알 수 없는 데이터"},
		{"a second archive after the first", append(append([]byte{}, good...), second.Bytes()...), "알 수 없는 데이터"},
		{"not an archive", []byte("<html>rate limit exceeded</html>"), "압축을 풀지 못했어요"},
		{"nothing", nil, "압축을 풀지 못했어요"},
	}
	for _, c := range cases {
		around := t.TempDir()
		dest := filepath.Join(around, "dest")
		if err := os.Mkdir(dest, 0o700); err != nil {
			t.Fatal(err)
		}
		_, err := unpack(c.archive, dest)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: error %v, want one mentioning %q", c.name, err, c.want)
		}
		// Whatever was refused, nothing of it lies outside the two collections, let alone outside the
		// destination.
		for _, name := range listTree(around) {
			if name != "dest" && !strings.HasPrefix(name, "dest/crates") && !strings.HasPrefix(name, "dest/rust") {
				t.Errorf("%s: wrote %s", c.name, name)
			}
		}
	}
}

// A file of the database is only ever written to a place where nothing lies yet.
func TestWriteNew(t *testing.T) {
	path := filepath.Join(t.TempDir(), "advisory.md")
	if err := writeNew(path, []byte("first")); err != nil {
		t.Fatal(err)
	}
	if err := writeNew(path, []byte("second")); err == nil {
		t.Error("an existing file was written over")
	}
	if got, err := os.ReadFile(path); err != nil || string(got) != "first" {
		t.Errorf("content %q (%v), want the first to be left alone", got, err)
	}
}

func flip(data []byte, at int) []byte {
	out := append([]byte{}, data...)
	out[at] ^= 0xff
	return out
}

// An archive that unpacks to more than is allowed is refused, however small it is itself.
func TestUnpackBoundsTheSize(t *testing.T) {
	if testing.Short() {
		t.Skip("writes a large archive")
	}
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	top := "advisory-db-" + testCommit
	// Many files of the largest size an advisory may have, outside the collections: they are never written,
	// only counted.
	chunk := strings.Repeat("x", maxAdvisoryBytes)
	for i := 0; i <= maxUnpackedBytes/maxAdvisoryBytes; i++ {
		tw.WriteHeader(&tar.Header{Typeflag: tar.TypeReg, Name: top + "/pad/" + strings.Repeat("a", i%7+1) + ".bin", Mode: 0o644, Size: int64(len(chunk)), ModTime: committed})
		tw.Write([]byte(chunk))
	}
	tw.Close()
	gz.Close()
	if buf.Len() > maxArchiveBytes {
		t.Fatalf("the test archive (%d bytes) is larger than what would be fetched", buf.Len())
	}
	if _, err := unpack(buf.Bytes(), t.TempDir()); err == nil || !strings.Contains(err.Error(), "허용치") {
		t.Fatalf("error %v, want the size limit", err)
	}
}

func TestReadAdvisoryMeta(t *testing.T) {
	front := func(lines ...string) string {
		return "```toml\n" + strings.Join(lines, "\n") + "\n```\n\n# Title\n\nText.\n"
	}
	cases := []struct {
		name, text string
		want       advisoryMeta
		unreported bool
	}{
		{"a vulnerability", front(`[advisory]`, `id = "RUSTSEC-2099-0001"`, `package = "a"`, ``, `[versions]`, `patched = []`),
			advisoryMeta{id: "RUSTSEC-2099-0001"}, false},
		{"unsound", front(`[advisory]`, `id = "RUSTSEC-2099-0001"`, `informational = "unsound"`),
			advisoryMeta{id: "RUSTSEC-2099-0001", kind: "unsound"}, false},
		{"unmaintained, with spaces at the end of the line", front(`[advisory]`, `id = "RUSTSEC-2099-0001"`, `informational = "unmaintained"   `),
			advisoryMeta{id: "RUSTSEC-2099-0001", kind: "unmaintained"}, false},
		{"notice, with a comment", front(`[advisory]`, `id = "RUSTSEC-2099-0001"`, `informational = "notice" # see below`),
			advisoryMeta{id: "RUSTSEC-2099-0001", kind: "notice"}, false},
		{"the kind commented out", front(`[advisory]`, `id = "RUSTSEC-2099-0001"`, `#informational = "unsound"`),
			advisoryMeta{id: "RUSTSEC-2099-0001"}, false},
		{"Windows line ends", strings.ReplaceAll(front(`[advisory]`, `id = "RUSTSEC-2099-0001"`, `informational = "unsound"`), "\n", "\r\n"),
			advisoryMeta{id: "RUSTSEC-2099-0001", kind: "unsound"}, false},
		{"withdrawn", front(`[advisory]`, `id = "RUSTSEC-2099-0001"`, `withdrawn = "2021-01-01"`, `informational = "something-new"`),
			advisoryMeta{id: "RUSTSEC-2099-0001", kind: "something-new", withdrawn: true}, false},
		{"the same key in another table", front(`[advisory]`, `id = "RUSTSEC-2099-0001"`, `[affected]`, `informational = "x"`, `id = "y"`),
			advisoryMeta{id: "RUSTSEC-2099-0001"}, false},

		// What the pinned cargo-audit does not report.
		{"a kind it does not know", front(`[advisory]`, `id = "RUSTSEC-2099-0001"`, `informational = "something-new"`),
			advisoryMeta{id: "RUSTSEC-2099-0001", kind: "something-new"}, true},
		{"a kind in other letters", front(`[advisory]`, `id = "RUSTSEC-2099-0001"`, `informational = "Unsound"`),
			advisoryMeta{id: "RUSTSEC-2099-0001", kind: "Unsound"}, true},

		// What this reader does not understand counts as "may be left out".
		{"the kind in single quotes", front(`[advisory]`, `id = "RUSTSEC-2099-0001"`, `informational = 'unsound'`),
			advisoryMeta{id: "RUSTSEC-2099-0001", unclear: true}, true},
		{"the kind with an escape", front(`[advisory]`, `id = "RUSTSEC-2099-0001"`, "informational = \"un\\u0073ound\""),
			advisoryMeta{id: "RUSTSEC-2099-0001", unclear: true}, true},
		{"an empty kind", front(`[advisory]`, `id = "RUSTSEC-2099-0001"`, `informational = ""`),
			advisoryMeta{id: "RUSTSEC-2099-0001", unclear: true}, true},
		{"the key in quotes", front(`[advisory]`, `id = "RUSTSEC-2099-0001"`, `"informational" = "unsound"`),
			advisoryMeta{id: "RUSTSEC-2099-0001", unclear: true}, true},
		{"a dotted key before the table", front(`advisory.informational = "unsound"`, `[versions]`, `patched = []`),
			advisoryMeta{unclear: true}, true},
		{"the table written inline", front(`advisory = { id = "RUSTSEC-2099-0001", informational = "unsound" }`),
			advisoryMeta{unclear: true}, true},
		{"a table below the advisory table", front(`[advisory]`, `id = "RUSTSEC-2099-0001"`, `[advisory.more]`, `x = "y"`),
			advisoryMeta{id: "RUSTSEC-2099-0001", unclear: true}, true},
		{"a string over several lines", front(`[advisory]`, `id = "RUSTSEC-2099-0001"`, `title = """`, `withdrawn = "2021-01-01"`, `"""`),
			advisoryMeta{unclear: true}, true},
		{"a literal string over several lines", front(`[advisory]`, `id = "RUSTSEC-2099-0001"`, `title = '''`, `informational = "unsound"`, `'''`),
			advisoryMeta{unclear: true}, true},
		{"no front matter", "# Title\n\nText.\n", advisoryMeta{unclear: true}, true},
		{"front matter that does not end", "```toml\n[advisory]\nid = \"RUSTSEC-2099-0001\"\n", advisoryMeta{unclear: true}, true},
	}
	for _, c := range cases {
		got := readAdvisoryMeta([]byte(c.text))
		if got != c.want || got.unreported() != c.unreported {
			t.Errorf("%s: %+v (unreported: %v), want %+v (unreported: %v)", c.name, got, got.unreported(), c.want, c.unreported)
		}
	}
}

func TestCheckName(t *testing.T) {
	for name, ok := range map[string]bool{
		"smallvec": true, "rust-crypto": true, "a_b": true, "A1": true,
		"": false, ".": false, "..": false, "-a": false, "a b": false, "a/b": false, `a\b`: false, "a:b": false,
		"con": false, "NUL": false, "com1": false, "LPT9": false, "aux": false, "prn": false,
		"console": true, "com10": true, "lpt": true,
		strings.Repeat("a", 64): true, strings.Repeat("a", 65): false,
	} {
		if err := checkName(packageDirPattern, name); (err == nil) != ok {
			t.Errorf("package folder %q: %v, want accepted = %v", name, err, ok)
		}
	}
	for name, ok := range map[string]bool{
		"RUSTSEC-2017-0004.md": true, "CVE-2099-0001.md": true, "RUSTSEC-0000-0000.draft.md": true,
		"RUSTSEC-2017-0004.txt": false, "RUSTSEC-2017-0004": false, ".md": false, "a b.md": false,
		"nul.md": false, "COM1.md": false, "con.x.md": false,
	} {
		if err := checkName(advisoryFilePattern, name); (err == nil) != ok {
			t.Errorf("advisory file %q: %v, want accepted = %v", name, err, ok)
		}
	}
}
