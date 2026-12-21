package lockfiles_test

import (
	"bytes"
	"slices"
	"strings"
	"testing"

	"github.com/seraphicness/secgate/internal/lockfiles"
)

// jsonFormats, lineFormats and tomlFormats sort the formats with a proof by the way their proof reads a file.
var (
	jsonFormats = []lockfiles.Format{
		lockfiles.NPM, lockfiles.Pipenv, lockfiles.Composer, lockfiles.NuGetLock, lockfiles.SBT, lockfiles.Swift, lockfiles.Conan,
	}
	lineFormats = []lockfiles.Format{
		lockfiles.Pip, lockfiles.Gradle, lockfiles.Mix, lockfiles.CocoaPods, lockfiles.Bundler, lockfiles.Yarn, lockfiles.PNPM,
		lockfiles.Pub, lockfiles.Conda,
	}
	tomlFormats = []lockfiles.Format{lockfiles.Poetry, lockfiles.UV, lockfiles.Pylock, lockfiles.Julia}
)

// sample is one content of the tests together with the answer ProvablyEmpty has to give for it.
type sample struct {
	id      string
	format  lockfiles.Format
	content []byte
	empty   bool
}

// samples returns every content the tests know: the lock files of testdata and the cases written out in
// proofCases.
func samples(t testing.TB) []sample {
	t.Helper()
	var all []sample
	for _, f := range fixtures(t, "empty") {
		all = append(all, sample{"testdata/" + f.id(), f.format, f.content(), true})
	}
	for _, f := range fixtures(t, "listed") {
		all = append(all, sample{"testdata/" + f.id(), f.format, f.content(), false})
	}
	for _, c := range proofCases {
		all = append(all, sample{string(c.format) + ": " + c.name, c.format, []byte(c.content), c.empty})
	}
	return all
}

func TestFormatsAreSorted(t *testing.T) {
	var sorted []lockfiles.Format
	sorted = append(sorted, jsonFormats...)
	sorted = append(sorted, lineFormats...)
	sorted = append(sorted, tomlFormats...)
	if len(sorted) != len(proofFormats) {
		t.Fatalf("%d formats are sorted by the way they are read, %d have a proof", len(sorted), len(proofFormats))
	}
	for _, format := range proofFormats {
		if !slices.Contains(sorted, format) {
			t.Errorf("%q has a proof and is not sorted by the way it is read", format)
		}
	}
	for _, format := range lockfiles.Formats() {
		if slices.Contains(proofFormats, format) == slices.Contains(unprovenFormats, format) {
			t.Errorf("%q has to be either among the formats with a proof or among those without", format)
		}
	}
}

// The lock files of testdata: what a package manager wrote for a project without dependencies is proven
// empty, and nothing that lists a package is.
func TestProvablyEmptyFixtures(t *testing.T) {
	proven, listed := map[lockfiles.Format]bool{}, map[lockfiles.Format]bool{}
	for _, f := range fixtures(t, "empty") {
		proven[f.format] = true
		if !lockfiles.ProvablyEmpty(f.format, f.content()) {
			t.Errorf("testdata/%s lists no package and is not proven empty", f.id())
		}
	}
	for _, f := range fixtures(t, "listed") {
		listed[f.format] = true
		if lockfiles.ProvablyEmpty(f.format, f.content()) {
			t.Errorf("testdata/%s lists a package and is proven empty", f.id())
		}
	}
	for _, format := range proofFormats {
		if !proven[format] {
			t.Errorf("testdata/empty has no lock file of format %q", format)
		}
	}
	for _, format := range lockfiles.Formats() {
		if !listed[format] {
			t.Errorf("testdata/listed has no lock file of format %q", format)
		}
	}
}

func TestProvablyEmptyCases(t *testing.T) {
	names := map[string]bool{}
	accepted, refused := map[lockfiles.Format]int{}, map[lockfiles.Format]int{}
	for _, c := range proofCases {
		id := string(c.format) + ": " + c.name
		if names[id] {
			t.Fatalf("the case %q is in the table twice", id)
		}
		names[id] = true
		if c.empty && c.trivy == listed {
			t.Fatalf("%s: a file Trivy lists packages of cannot be empty", id)
		}
		if got := lockfiles.ProvablyEmpty(c.format, []byte(c.content)); got != c.empty {
			t.Errorf("%s: ProvablyEmpty = %v, want %v\n%s", id, got, c.empty, excerpt(c.content))
		}
		if c.empty {
			accepted[c.format]++
		} else {
			refused[c.format]++
		}
	}
	for _, format := range proofFormats {
		if accepted[format] == 0 || refused[format] == 0 {
			t.Errorf("%q: the table needs a file that is proven empty and one that is not; it has %d and %d",
				format, accepted[format], refused[format])
		}
	}
}

// For a format without a proof nothing is ever proven, whatever the content — also content that is proven
// empty as another format.
func TestProvablyEmptyWithoutProof(t *testing.T) {
	all := samples(t)
	for _, format := range append([]lockfiles.Format{"", "no-such-format", "NPM"}, unprovenFormats...) {
		for _, s := range all {
			if lockfiles.ProvablyEmpty(format, s.content) {
				t.Errorf("%s is proven empty as %q, a format without a proof", s.id, format)
			}
		}
		if lockfiles.ProvablyEmpty(format, nil) {
			t.Errorf("no content is proven empty as %q", format)
		}
	}
}

// A proof belongs to its format: the same bytes under another name are another file. A package-lock.json
// without packages, read as a composer.lock, is not a composer.lock without packages.
func TestProofsAreNotInterchangeable(t *testing.T) {
	for _, s := range samples(t) {
		if !s.empty || len(s.content) == 0 {
			continue
		}
		for _, other := range jsonFormats {
			if other != s.format && slices.Contains(jsonFormats, s.format) && lockfiles.ProvablyEmpty(other, s.content) {
				t.Errorf("%s is proven empty as %q too", s.id, other)
			}
		}
	}
}

// Nothing at all is a requirements file without requirements, and no lock file of any other format.
func TestNoBytesProveNothingButForPip(t *testing.T) {
	for _, format := range lockfiles.Formats() {
		for _, content := range []string{"", "\n", "\r\n", " ", "\n\n\n"} {
			if got, want := lockfiles.ProvablyEmpty(format, []byte(content)), format == lockfiles.Pip; got != want {
				t.Errorf("ProvablyEmpty(%q, %q) = %v, want %v", format, content, got, want)
			}
		}
	}
}

// What is hung in front of or behind a file that is proven empty takes the proof away, when it is something
// the readers of the file do not agree on: a byte order mark, a NUL byte, a character that ends a line for
// some of them only, bytes that are not ASCII.
func TestProvablyEmptyRefusesForeignBytes(t *testing.T) {
	foreign := map[string]string{
		"byte order mark":     "\xef\xbb\xbf",
		"UTF-16 mark":         "\xff\xfe",
		"NUL":                 "\x00",
		"form feed":           "\f",
		"vertical tab":        "\v",
		"escape":              "\x1b",
		"file separator":      "\x1c",
		"delete":              "\x7f",
		"NEL":                 "\u0085",
		"line separator":      "\u2028",
		"paragraph separator": "\u2029",
		"no-break space":      "\u00a0",
		"a letter":            "\u00e9",
		"half a character":    "\xc3",
	}
	for _, s := range samples(t) {
		if !s.empty {
			continue
		}
		for name, bytes := range foreign {
			if lockfiles.ProvablyEmpty(s.format, []byte(bytes+string(s.content))) {
				t.Errorf("%s is still proven empty with %s in front", s.id, name)
			}
			if lockfiles.ProvablyEmpty(s.format, []byte(string(s.content)+bytes)) {
				t.Errorf("%s is still proven empty with %s behind", s.id, name)
			}
		}
	}
}

// Line ends. A file that is proven empty stays so when it is checked out with CR LF. A lone CR ends a line
// for some readers of the text formats and not for others (and not for Trivy), so there it takes the proof
// away; in JSON it is white space like any other.
func TestProvablyEmptyAndLineEnds(t *testing.T) {
	for _, s := range samples(t) {
		if !s.empty || !bytes.Contains(s.content, []byte("\n")) || bytes.Contains(s.content, []byte("\r")) {
			continue
		}
		crlf := bytes.ReplaceAll(s.content, []byte("\n"), []byte("\r\n"))
		if !lockfiles.ProvablyEmpty(s.format, crlf) {
			t.Errorf("%s is not proven empty with CR LF line ends", s.id)
		}
		cr := bytes.ReplaceAll(s.content, []byte("\n"), []byte("\r"))
		if got, want := lockfiles.ProvablyEmpty(s.format, cr), slices.Contains(jsonFormats, s.format); got != want {
			t.Errorf("%s with CR line ends: ProvablyEmpty = %v, want %v", s.id, got, want)
		}
		if tab := bytes.Replace(s.content, []byte("\n"), []byte("\t\n"), 1); !slices.Contains(jsonFormats, s.format) &&
			s.format != lockfiles.Pip && lockfiles.ProvablyEmpty(s.format, tab) {
			t.Errorf("%s is still proven empty with a tab at the end of its first line", s.id)
		}
	}
}

// A JSON document that is cut off anywhere is not a document, and proves nothing.
func TestProvablyEmptyRefusesCutOffJSON(t *testing.T) {
	for _, s := range samples(t) {
		if !s.empty || !slices.Contains(jsonFormats, s.format) {
			continue
		}
		whole := bytes.TrimRight(s.content, " \t\r\n")
		for n := 0; n < len(whole); n++ {
			if lockfiles.ProvablyEmpty(s.format, whole[:n]) {
				t.Errorf("%s is proven empty when cut off after %d of %d bytes", s.id, n, len(whole))
			}
		}
	}
}

// A file that is proven empty and then gains one of the lines by which its format lists a package is not
// proven empty any more, wherever the line is put. (The lines are those that mean a package in every place:
// "  rake" below PLATFORMS in a Gemfile.lock, say, is a platform, and is not among them.)
func TestProvablyEmptyRefusesAddedPackage(t *testing.T) {
	added := map[lockfiles.Format][]string{
		lockfiles.Pip:       {"six==1.16.0", "six", "-r other.txt", "-e .", "six>=1.0 --hash=sha256:00"},
		lockfiles.Gradle:    {"org.slf4j:slf4j-api:2.0.13=compileClasspath"},
		lockfiles.Bundler:   {"    rake (13.2.1)", "      rake", "GIT", "PATH", "PLUGIN SOURCE"},
		lockfiles.Yarn:      {"left-pad@^1.3.0:", "\"left-pad@npm:1.3.0\":", "  dependencies:", "  version \"1.3.0\""},
		lockfiles.PNPM:      {"packages:", "snapshots:", "dependencies:", "  left-pad@1.3.0:", "    dependencies:"},
		lockfiles.Pub:       {"  path:", "    version: \"1.9.0\""},
		lockfiles.CocoaPods: {"PODS:", "  - Alamofire (5.9.1)", "DEPENDENCIES:", "SPEC CHECKSUMS:"},
		lockfiles.Conda:     {"dependencies:", "dependencies: [python=3.12.4]", "\"dependencies\": [python]", "Dependencies: []"},
		lockfiles.Mix:       {"  \"jason\": {:hex, :jason, \"1.4.4\"},"},
		lockfiles.Poetry:    {"[[package]]", "name = \"six\"", "[package]"},
		lockfiles.UV:        {"[[package]]", "name = \"six\"", "[manifest]", "package = []"},
		lockfiles.Pylock:    {"[[packages]]", "name = \"six\"", "[tool.x]"},
		lockfiles.Julia:     {"[[deps.JSON]]", "[[JSON]]", "JSON = \"682c06a0-de6a-54ab-a142-c8b1cf79cde6\""},
	}
	for _, s := range samples(t) {
		if !s.empty || slices.Contains(jsonFormats, s.format) {
			continue
		}
		lines, ok := added[s.format]
		if !ok {
			t.Fatalf("no package line to add to a file of format %q", s.format)
		}
		eol := "\n"
		if bytes.Contains(s.content, []byte("\r\n")) {
			eol = "\r\n"
		}
		// The places a line can be put: in front of each line, and behind the last.
		var starts []int
		for i := 0; i < len(s.content); i++ {
			if i == 0 || s.content[i-1] == '\n' {
				starts = append(starts, i)
			}
		}
		for _, line := range lines {
			for _, at := range starts {
				changed := string(s.content[:at]) + line + eol + string(s.content[at:])
				if lockfiles.ProvablyEmpty(s.format, []byte(changed)) {
					t.Errorf("%s is still proven empty with the line %q put in at byte %d", s.id, line, at)
				}
			}
			behind := string(s.content)
			if behind != "" && !strings.HasSuffix(behind, "\n") {
				behind += eol
			}
			if lockfiles.ProvablyEmpty(s.format, []byte(behind+line+eol)) {
				t.Errorf("%s is still proven empty with the line %q behind it", s.id, line)
			}
		}
	}
}

// excerpt is the start of a content, for a message.
func excerpt(content string) string {
	if len(content) > 300 {
		content = content[:300] + "…"
	}
	return strings.ReplaceAll(content, "\r", "\\r")
}
