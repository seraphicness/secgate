package lockfiles_test

import (
	"bytes"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/seraphicness/secgate/internal/lockfiles"
)

// A lock file comes out of the repository under examination and may be as large and as hostile as its author
// likes. The tests in this file give the proofs the largest content they look at — a megabyte — in the shapes
// that cost them most, and hold them to an answer within the time of `slow`.

// megabyte is the largest content ProvablyEmpty looks at.
const megabyte = 1 << 20

// fill repeats unit until the result, with head in front and tail behind, is as long as size allows.
func fill(head, unit, tail string, size int) []byte {
	n := (size - len(head) - len(tail)) / len(unit)
	return []byte(head + strings.Repeat(unit, n) + tail)
}

// numbered writes line for 0, 1, 2, … between head and tail until size is reached; line holds one or more "%d".
func numbered(head, line, tail string, size int) []byte {
	var b bytes.Buffer
	b.WriteString(head)
	verbs := strings.Count(line, "%d")
	for i := 0; ; i++ {
		args := make([]any, verbs)
		for j := range args {
			args[j] = i
		}
		next := fmt.Sprintf(line, args...)
		if b.Len()+len(next)+len(tail) > size {
			break
		}
		b.WriteString(next)
	}
	b.WriteString(tail)
	return b.Bytes()
}

// The files a proof reads from the first byte to the last: lock files without packages, blown up to a megabyte
// with what their format allows any number of. Each of them is proven empty, so nothing ended the reading
// early.
func TestProvablyEmptyReadsAMegabyte(t *testing.T) {
	uvHead := "version = 1\nrequires-python = \">=3.13\"\n"
	for _, c := range []struct {
		format  lockfiles.Format
		name    string
		content []byte
	}{
		{lockfiles.NPM, "white space", fill(`{"lockfileVersion":3`, " ", "}", megabyte)},
		{lockfiles.NPM, "one long string", fill(`{"lockfileVersion":3,"name":"`, "a", `"}`, megabyte)},
		{lockfiles.NPM, "one long string of escapes", fill(`{"lockfileVersion":3,"name":"`, `\u0061`, `"}`, megabyte)},
		{lockfiles.NPM, "as many values as a document may hold", fill(`{"lockfileVersion":3,"packages":{"":{"funding":[`, "1,", "1]}}}", 8100)},
		{lockfiles.Pipenv, "long strings", fill(`{"_meta":{"hash":{"sha256":"`, "0", `"}},"default":{},"develop":{}}`, megabyte)},
		{lockfiles.Composer, "white space", fill(`{"packages":[],`, "\n", `"packages-dev":[]}`, megabyte)},
		{lockfiles.NuGetLock, "project references", numbered(`{"version":1,"dependencies":{"net8.0":{`, `"p%d":{"type":"Project"},`, `"p":{"type":"Project"}}}}`, 40000)},
		{lockfiles.Pip, "comments", fill("", "# a comment\n", "", megabyte)},
		{lockfiles.Pip, "one long comment", fill("#", " a", "\n", megabyte)},
		{lockfiles.Pip, "empty lines", fill("", "\n", "", megabyte)},
		{lockfiles.Pip, "options", fill("", "--extra-index-url https://example.invalid/simple/\n", "", megabyte)},
		{lockfiles.Pip, "one long option", fill("--no-binary a", ",a", "\n", megabyte)},
		{lockfiles.Gradle, "comments", fill("empty=\n", "# a comment\n", "", megabyte)},
		{lockfiles.Gradle, "one long line", fill("empty=a", ",a", "\n", megabyte)},
		{lockfiles.Mix, "empty lines", fill("%{", "\n", "}\n", megabyte)},
		{lockfiles.CocoaPods, "empty lines", fill("COCOAPODS: 1.15.2\n", "\n", "", megabyte)},
		{lockfiles.Bundler, "platforms", fill("GEM\n  specs:\n\nPLATFORMS\n", "  x86_64-linux\n", "\nDEPENDENCIES\n", megabyte)},
		{lockfiles.Yarn, "comments, Yarn 1", fill("# yarn lockfile v1\n", "# a comment\n", "", megabyte)},
		{lockfiles.Yarn, "workspaces", numbered("__metadata:\n  version: 8\n", "\n\"a%d@workspace:packages/a%d\":\n  version: 0.0.0-use.local\n  resolution: \"a%d@workspace:packages/a%d\"\n  languageName: unknown\n  linkType: soft\n", "", megabyte)},
		{lockfiles.PNPM, "folders", numbered("lockfileVersion: '9.0'\n\nimporters:\n", "\n  packages/a%d: {}\n", "", megabyte)},
		{lockfiles.Pub, "comments", fill("packages: {}\n", "# a comment\n", "sdks: {}\n", megabyte)},
		{lockfiles.Conda, "members", numbered("", "member%d: value %d\n", "dependencies: []\n", megabyte)},
		{lockfiles.Conda, "a list", fill("name: sample\nchannels:\n", "  - conda-forge\n", "dependencies: []\n", megabyte)},
		{lockfiles.Conda, "a mapping", numbered("name: sample\nvariables:\n", "  V%d: \"a value\"\n", "", megabyte)},
		{lockfiles.Conda, "long lines", fill("", "# "+strings.Repeat("a", 500)+"\n", "name: sample\n", megabyte)},
		{lockfiles.Poetry, "comments", fill("package = []\n\n[metadata]\nlock-version = \"2.1\"\n", "# a comment\n", "", megabyte)},
		{lockfiles.Poetry, "one long string", fill("package = []\n\n[metadata]\nlock-version = \"2.1\"\ncontent-hash = \"", "0", "\"\n", megabyte)},
		{lockfiles.UV, "markers", fill(uvHead+"resolution-markers = [\n", "    \"python_full_version >= '3.14' and sys_platform == 'linux'\",\n", "]\n", megabyte)},
		{lockfiles.UV, "one long marker", fill(uvHead+"supported-markers = [\n    \"sys_platform == 'linux'", " or (os_name == 'nt' and python_full_version < '3.14')", "\",\n]\n", megabyte)},
		{lockfiles.UV, "one long requirement", fill("version = 1\nrequires-python = \">=3.13", ", !=3.13.1", "\"\n", megabyte)},
		{lockfiles.Pylock, "empty lines", fill("lock-version = \"1.0\"\ncreated-by = \"a tool\"\n", "\n", "packages = []\n", megabyte)},
		{lockfiles.Julia, "comments", fill("# This file is machine-generated - editing it directly is not advised\n", "# a comment\n", "", megabyte)},
	} {
		if len(c.content) > megabyte {
			t.Fatalf("%s, %s: the content is %d bytes, more than a megabyte", c.format, c.name, len(c.content))
		}
		start := time.Now()
		if !proven(t, c.format, c.content) {
			t.Errorf("%s, %s: %d bytes of a lock file without packages are not proven empty", c.format, c.name, len(c.content))
		}
		t.Logf("%s, %s: %d bytes in %s", c.format, c.name, len(c.content), time.Since(start).Round(time.Millisecond))
	}
}

// Content made to keep a reader busy: one line a megabyte long, brackets a megabyte deep, strings that never
// end, the same member a hundred thousand times. Every proof answers within the time allowed, whatever the
// answer is — and for content above a megabyte the answer is no, at once.
func TestProvablyEmptyAndHostileContent(t *testing.T) {
	hostile := map[string][]byte{
		"one long word":                 fill("", "a", "", megabyte),
		"one long line of words":        fill("", "a ", "", megabyte),
		"spaces":                        fill("", " ", "", megabyte),
		"brackets":                      fill("", "[", "", megabyte),
		"braces":                        fill("", "{", "", megabyte),
		"nested objects":                fill("", `{"a":`, "", megabyte),
		"a string that never ends":      fill(`"`, "a", "", megabyte),
		"escapes":                       fill(`"`, `\u0061`, "", megabyte),
		"backslashes":                   fill(`"`, `\`, "", megabyte),
		"the same member":               fill("{", `"a":1,`, `"a":1}`, megabyte),
		"numbers":                       fill("[", "1,", "1]", megabyte),
		"one long number":               fill("", "1", "", megabyte),
		"colons":                        fill("", ":", "", megabyte),
		"a mapping key that never ends": fill("a", "a", ":", megabyte),
		"list items":                    fill("a:\n", "- a\n", "", megabyte),
		"nested list items":             fill("", "- ", "a\n", megabyte),
		"the same YAML member":          fill("", "a: b\n", "", megabyte),
		"indentation":                   fill("a:\n", " ", "b: c\n", megabyte),
		"quotes":                        fill("", `"`, "", megabyte),
		"single quotes":                 fill("a: ", "'", "\n", megabyte),
		"comment marks":                 fill("", "#", "", megabyte),
		"equals signs":                  fill("", "=", "", megabyte),
		"TOML keys":                     fill("", "a = 1\n", "", megabyte),
		"TOML tables":                   fill("", "[a]\n", "", megabyte),
		"an array that never ends":      fill("version = 1\nresolution-markers = [\n", "    \"a\",\n", "", megabyte),
		"a marker that never ends":      fill("version = 1\nsupported-markers = [\n    \"", "(os_name == 'nt' and ", "", megabyte),
		"option marks":                  fill("", "--", "", megabyte),
		"options":                       fill("", "--pre ", "", megabyte),
		"commas":                        fill("--no-binary ", ",", "", megabyte),
		"percent signs":                 fill("%{", "%{", "", megabyte),
		"carriage returns":              fill("", "\r", "", megabyte),
		"NUL bytes":                     fill("", "\x00", "", megabyte),
		"bytes that are not UTF-8":      fill("", "\xff", "", megabyte),
		"workspace headings":            fill("__metadata:\n", "\"a@workspace:.\":\n", "", megabyte),
		"version numbers":               fill("COCOAPODS: 1", ".1", "\n", megabyte),
		"platform lines":                fill("GEM\n  specs:\nPLATFORMS\n", "  a\n", "", megabyte),
	}
	for name, content := range hostile {
		for _, format := range lockfiles.Formats() {
			proven(t, format, content)
		}
		// Eight megabytes of the same: more than is looked at.
		large := bytes.Repeat(content, 8)
		for _, format := range lockfiles.Formats() {
			if proven(t, format, large) {
				t.Errorf("%s, eight megabytes of it, are proven empty as %q", name, format)
			}
		}
	}
}
