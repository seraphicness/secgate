package lockfiles

import (
	"bytes"
	"regexp"
	"strings"
)

// The proofs for the lock files that are read line by line, or as YAML or TOML. None of them decodes YAML or
// TOML: each knows the few lines a file without packages is made of, as its package manager writes them, and
// accepts a file only when every line is one of those. A line that is anything else — a construct of the
// language the proof does not know, a key it has not been told about, a comment where none belongs — makes
// the answer false.
//
// Before any line is looked at, the text has to be plain (isPlainText). The readers of these files do not
// agree on what ends a line: Trivy splits at LF only, while Python's str.splitlines (pip), YAML 1.1 (PyYAML,
// Ruby's Psych), js-yaml and Java's readers (Gradle) also split at a lone CR, and the first three at form
// feed, NEL (U+0085), U+2028 and U+2029 as well. A comment such as "# x<CR>package==1.0" is one line to Trivy
// and two to pip. A character outside ASCII can also be half of something else in the encoding the reader
// assumes. So a text holding any byte but printable ASCII and line ends is never proven empty.

// isPlainText reports whether text holds nothing but printable ASCII characters (space to tilde), LF, and CR
// directly in front of LF — and tabs, when tabs is set. A byte order mark is not plain text.
func isPlainText(text []byte, tabs bool) bool {
	for i, c := range text {
		switch {
		case c >= 0x20 && c <= 0x7E, c == '\n':
		case c == '\r':
			if i+1 >= len(text) || text[i+1] != '\n' {
				return false
			}
		case c == '\t':
			if !tabs {
				return false
			}
		default:
			return false
		}
	}
	return true
}

// yamlMaxLine is the longest line the proofs accept in a file that is YAML. The readers of YAML do not agree
// on long lines: those built on libyaml (PyYAML, ruamel.yaml, Ruby's Psych, the Go packages Trivy uses) take
// a name for the key of a mapping only if it is at most 1024 characters long, others have no such limit. No
// lock file without packages comes near it.
const yamlMaxLine = 512

// yamlWord reports whether a name written without quotes is one of the words a reader of YAML may take for a
// truth value or for nothing, instead of for a text. Which words those are differs between YAML 1.1 and 1.2,
// so that two such names are one key for one reader and two keys for another. The proofs accept a name
// without quotes only when every reader takes it for a text: it starts with a letter or an underscore — which
// also keeps it from being a number — and is none of these words.
func yamlWord(name string) bool {
	switch strings.ToLower(name) {
	case "true", "false", "yes", "no", "on", "off", "y", "n", "null":
		return true
	}
	return false
}

// cutLine returns the first line of text without its line end (LF or CR LF), and what follows it. Text that
// ends without a line end ends with a line all the same; text that ends with one has no further, empty line.
func cutLine(text []byte) (line string, rest []byte) {
	first, rest, _ := bytes.Cut(text, []byte{'\n'})
	return string(bytes.TrimSuffix(first, []byte{'\r'})), rest
}

// Requirements files of pip.
var (
	// pipBlank is an empty line or a comment. pip takes a line for a comment when '#' is its first character
	// or follows white space only (pip/_internal/req/req_file.py, COMMENT_RE), and does not join such a line
	// with the next one even if it ends in a backslash.
	pipBlank = regexp.MustCompile(`^[ \t]*(#[ -~\t]*)?$`)
	// pipOption is a line that sets one option of pip and names no requirement. The options are those pip
	// accepts in a requirements file (req_file.py, SUPPORTED_OPTIONS) without the three that bring requirements
	// in — -r, -c and -e with their long forms — and without --use-feature, whose values differ from one
	// version of pip to the next. Each has to be written out in full, at the start of the line,
	// with one value that holds nothing pip's line parser gives a meaning to: no space, quote, backslash, '#',
	// and no '$' (pip expands ${NAME} from the environment before it parses the line). --no-binary and
	// --only-binary name packages, but only to say how they are to be installed if something requires them.
	pipOption = regexp.MustCompile(`^--(?:` +
		`no-index|pre|prefer-binary|require-hashes` +
		`|(?:index-url|extra-index-url|find-links|trusted-host)[ =][A-Za-z0-9./][A-Za-z0-9._~:/@%+?&-]*` +
		`|(?:no-binary|only-binary)[ =](?::all:|:none:|[A-Za-z0-9][A-Za-z0-9._-]*(?:,[A-Za-z0-9][A-Za-z0-9._-]*)*)` +
		`)$`)
)

// pipEmpty proves a requirements file empty: no line of it names a requirement.
//
//	file    = *( line EOL ) [ line ]
//	line    = *( SP / HTAB ) [ "#" *( VCHAR / SP / HTAB ) ]       ; empty line or comment
//	        / "--no-index" / "--pre" / "--prefer-binary" / "--require-hashes"
//	        / ( "--index-url" / "--extra-index-url" / "--find-links" / "--trusted-host" ) ( SP / "=" ) value
//	        / ( "--no-binary" / "--only-binary" ) ( SP / "=" ) ( ":all:" / ":none:" / name *( "," name ) )
//	value   = ( ALPHA / DIGIT / "." / "/" ) *( ALPHA / DIGIT / "." / "_" / "~" / ":" / "/" / "@" / "%" / "+" / "?" / "&" / "-" )
//	name    = ( ALPHA / DIGIT ) *( ALPHA / DIGIT / "." / "_" / "-" )
//
// A file of no bytes is empty too: that is what "pip freeze" writes for an environment without packages. A line
// that names a package in any way — without a version, with a range, by URL, through "-r", "-c" or "-e" — is
// a requirement, and the file is not empty, whether or not Trivy can list it.
//
// The word "coding" may not occur anywhere: pip decodes a file by the encoding a comment in its first two
// lines declares ("# -*- coding: … -*-", PEP 263 as pip reads it), and "utf-7" or "unicode_escape" turn an
// innocent-looking comment into a line break followed by a requirement.
func pipEmpty(content []byte) bool {
	if !isPlainText(content, true) || bytes.Contains(bytes.ToLower(content), []byte("coding")) {
		return false
	}
	for rest := content; len(rest) > 0; {
		var line string
		line, rest = cutLine(rest)
		if !pipBlank.MatchString(line) && !pipOption.MatchString(line) {
			return false
		}
	}
	return true
}

// Lock files of Gradle.
var (
	gradleComment = regexp.MustCompile(`^#[ -~]*$`)
	gradleEmpty   = regexp.MustCompile(`^empty=([A-Za-z0-9_.-]+(,[A-Za-z0-9_.-]+)*)?$`)
)

// gradleEmptyFile proves a gradle.lockfile empty.
//
//	file    = *( line EOL ) [ line ]
//	line    = ""                                    ; Gradle passes over an empty line
//	        / "#" *( VCHAR / SP )                   ; and over a line that starts with '#'
//	        / "empty=" [ name *( "," name ) ]       ; the configurations that resolve to nothing
//	name    = 1*( ALPHA / DIGIT / "_" / "." / "-" )
//
// with exactly one "empty=" line. Every other line of such a file is "group:name:version=configurations"
// (org.gradle.internal.locking.LockFileReaderWriter).
func gradleEmptyFile(content []byte) bool {
	if !isPlainText(content, false) {
		return false
	}
	empties := 0
	for rest := content; len(rest) > 0; {
		var line string
		line, rest = cutLine(rest)
		switch {
		case line == "", gradleComment.MatchString(line):
		case gradleEmpty.MatchString(line):
			empties++
		default:
			return false
		}
	}
	return empties == 1
}

// mixEmpty proves a mix.lock empty: it is the empty map of Elixir, as Mix writes it (Mix.Dep.Lock.write).
//
//	file = "%{" *( SP / EOL ) "}" *( SP / EOL )
//
// Mix evaluates the file as Elixir code, so nothing else is accepted, not even a comment.
func mixEmpty(content []byte) bool {
	if !isPlainText(content, false) {
		return false
	}
	text, ok := strings.CutPrefix(string(content), "%{")
	if !ok {
		return false
	}
	text, ok = strings.CutPrefix(strings.TrimLeft(text, " \r\n"), "}")
	return ok && strings.TrimLeft(text, " \r\n") == ""
}

// Podfile.lock of CocoaPods.
var (
	podsChecksum = regexp.MustCompile(`^PODFILE CHECKSUM: [0-9a-f]{40}$`)
	podsVersion  = regexp.MustCompile(`^COCOAPODS: [0-9]+(\.[0-9A-Za-z]+)*$`)
)

// cocoapodsEmpty proves a Podfile.lock empty.
//
//	file = *( line EOL ) [ line ]
//	line = "" / "PODFILE CHECKSUM: " 40HEXDIG / "COCOAPODS: " version
//
// with the "COCOAPODS" line exactly once and the checksum at most once. CocoaPods leaves every section
// without content out of the file (Pod::Lockfile#to_hash), so these two lines are all that remains of a
// Podfile without pods; the sections that name pods are PODS, DEPENDENCIES, SPEC REPOS, EXTERNAL SOURCES,
// CHECKOUT OPTIONS and SPEC CHECKSUMS.
func cocoapodsEmpty(content []byte) bool {
	if !isPlainText(content, false) {
		return false
	}
	checksums, versions := 0, 0
	for rest := content; len(rest) > 0; {
		var line string
		line, rest = cutLine(rest)
		switch {
		case line == "":
		case len(line) > yamlMaxLine:
			return false
		case podsChecksum.MatchString(line):
			checksums++
		case podsVersion.MatchString(line):
			versions++
		default:
			return false
		}
	}
	return versions == 1 && checksums <= 1
}

// Gemfile.lock of Bundler.

// bundlerNumber is a version as RubyGems writes one: numbers and words separated by dots, a number first.
const bundlerNumber = `[0-9]+(?:\.[0-9A-Za-z]+)*`

// bundlerOctet is one character of the address of a gem server outside its host: a letter, a digit, one of a
// few marks, or a byte written as a percent sign and two hexadecimal digits. Bundler refuses to read a lock
// file in which a percent sign stands for nothing.
const bundlerOctet = `(?:[A-Za-z0-9._~+-]|%[0-9A-Fa-f]{2})`

var (
	// bundlerRemote is the address of a gem server: a URL of http or https with a host, and optionally with
	// credentials, a port and a path.
	bundlerRemote = regexp.MustCompile(`^  remote: https?://(?:` + bundlerOctet + `+(?::` + bundlerOctet + `*)?@)?` +
		`[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?(?::[0-9]{1,5})?(?:/(?:` + bundlerOctet + `|/)*)?$`)
	bundlerPlatform = regexp.MustCompile(`^  [A-Za-z0-9_.-]+$`)
	bundlerChecksum = regexp.MustCompile(`^  bundler \(` + bundlerNumber + `\)( sha256=[0-9a-f]{64})?$`)
	bundlerRuby     = regexp.MustCompile(`^   ruby ` + bundlerNumber + `$`)
	bundlerVersion  = regexp.MustCompile(`^ {2,3}` + bundlerNumber + `$`)
)

// bundlerEmpty proves a Gemfile.lock empty.
//
//	file      = *( line EOL ) [ line ]
//	line      = ""
//	          / "GEM" / "PLATFORMS" / "DEPENDENCIES" / "CHECKSUMS" / "RUBY VERSION" / "BUNDLED WITH"
//	          / 2SP "remote: " URL / 2SP "specs:"                       ; below GEM
//	          / 2SP 1*( ALPHA / DIGIT / "_" / "." / "-" )               ; below PLATFORMS
//	          / 2SP "bundler (" version ")" [ " sha256=" 64HEXDIG ]     ; below CHECKSUMS
//	          / 3SP "ruby " version                                     ; below RUBY VERSION
//	          / 2*3SP version                                           ; below BUNDLED WITH
//	version   = 1*DIGIT *( "." 1*( ALPHA / DIGIT ) )
//
// with at least one GEM section holding "specs:", and with the heading DEPENDENCIES. Nothing may stand below
// DEPENDENCIES, and below "specs:" no gem: Bundler takes a line of four spaces in a GEM, GIT, PATH or PLUGIN
// SOURCE section for a gem (Bundler::LockfileParser), and those three other sections are not accepted at all.
// The one entry allowed below CHECKSUMS is Bundler's own, which Bundler 4 writes for every project: it is
// the program that reads the file, named a second time below BUNDLED WITH, and no dependency of the project.
func bundlerEmpty(content []byte) bool {
	if !isPlainText(content, false) {
		return false
	}
	section, specs, dependencies := "", false, false
	for rest := content; len(rest) > 0; {
		var line string
		line, rest = cutLine(rest)
		switch {
		case line == "":
		case line[0] != ' ':
			switch line {
			case "DEPENDENCIES":
				dependencies = true
			case "GEM", "PLATFORMS", "CHECKSUMS", "RUBY VERSION", "BUNDLED WITH":
			default:
				return false
			}
			section = line
		case section == "GEM" && line == "  specs:":
			specs = true
		case section == "GEM" && bundlerRemote.MatchString(line),
			section == "PLATFORMS" && bundlerPlatform.MatchString(line),
			section == "CHECKSUMS" && bundlerChecksum.MatchString(line),
			section == "RUBY VERSION" && bundlerRuby.MatchString(line),
			section == "BUNDLED WITH" && bundlerVersion.MatchString(line):
		default:
			return false
		}
	}
	return specs && dependencies
}

// yarn.lock.
const (
	// yarnName is the name of an npm package, with or without a scope.
	yarnName = `(@[A-Za-z0-9._~-]+/)?[A-Za-z0-9._~-]+`
	// yarnWorkspace is a reference to a folder of the project itself: "name@workspace:folder".
	yarnWorkspace = yarnName + `@workspace:[A-Za-z0-9._/*^~-]+`
)

var (
	yarnComment  = regexp.MustCompile(`^#[ -~]*$`)
	yarnMetadata = regexp.MustCompile(`^  (version|cacheKey): [0-9A-Za-z]+$`)
	yarnHeading  = regexp.MustCompile(`^"` + yarnWorkspace + `(, ` + yarnWorkspace + `)*":$`)
	yarnField    = regexp.MustCompile(`^  (version: [0-9A-Za-z][0-9A-Za-z.+-]*|resolution: "` + yarnWorkspace + `"|languageName: [0-9A-Za-z]+|linkType: soft)$`)
)

// yarnV1Header is the line by which Yarn tells a lock file of Yarn 1 from a later one.
const yarnV1Header = "# yarn lockfile v1"

// yarnEmpty proves a yarn.lock empty.
//
// Yarn 1 writes, for a project without dependencies, its two comment lines and nothing else:
//
//	file    = *( line EOL ) [ line ]
//	line    = "" / "#" *( VCHAR / SP )
//
// with the line "# yarn lockfile v1" among them. Yarn 2 and later write a block of their own and one block
// for every folder of the project — the project itself and its workspaces — which are not packages:
//
//	line    = "" / "#" *( VCHAR / SP )
//	        / "__metadata:"                                                ; once, required
//	        / 2SP ( "version" / "cacheKey" ) ": " 1*( ALPHA / DIGIT )      ; below "__metadata:"
//	        / DQUOTE workspace *( ", " workspace ) DQUOTE ":"
//	        / 2SP ( "version: " version / "resolution: " DQUOTE workspace DQUOTE
//	              / "languageName: " word / "linkType: soft" )             ; below a workspace heading
//	workspace = name "@workspace:" folder
//
// A block ends at the first empty line; an indented line anywhere else is not accepted, and neither is a
// heading or a field given twice. A workspace block may not hold "dependencies", "peerDependencies" or "bin":
// the lock file would name packages it does not pin.
func yarnEmpty(content []byte) bool {
	if !isPlainText(content, false) {
		return false
	}
	const (
		none = iota
		metadata
		workspace
	)
	block, v1, berry := none, false, false
	headings, fields := map[string]bool{}, map[string]bool{}
	for rest := content; len(rest) > 0; {
		var line string
		line, rest = cutLine(rest)
		switch {
		case line == "":
			block = none
		case len(line) > yamlMaxLine:
			return false
		case yarnComment.MatchString(line):
			v1 = v1 || line == yarnV1Header
			block = none
		case line == "__metadata:", yarnHeading.MatchString(line):
			if headings[line] {
				return false
			}
			headings[line] = true
			block, fields = workspace, map[string]bool{}
			if line == "__metadata:" {
				block, berry = metadata, true
			}
		case block == metadata && yarnMetadata.MatchString(line),
			block == workspace && yarnField.MatchString(line):
			name, _, _ := strings.Cut(line, ":")
			if fields[name] {
				return false
			}
			fields[name] = true
		default:
			return false
		}
	}
	if v1 {
		// A lock file of Yarn 1 without packages holds no block at all.
		return len(headings) == 0
	}
	return berry
}

// pnpm-lock.yaml.
var (
	pnpmVersion  = regexp.MustCompile(`^lockfileVersion: ('[0-9]+(\.[0-9]+)?'|"[0-9]+(\.[0-9]+)?"|[0-9]+(\.[0-9]+)?)$`)
	pnpmSetting  = regexp.MustCompile(`^  [A-Za-z][A-Za-z0-9]*: (true|false|[0-9]+)$`)
	pnpmImporter = regexp.MustCompile(`^  (\.|[A-Za-z_][A-Za-z0-9_./@+-]*|'[A-Za-z0-9_.@][A-Za-z0-9_./@+-]*'): \{\}$`)
)

// pnpmEmpty proves a pnpm-lock.yaml empty.
//
//	file     = *( line EOL ) [ line ]
//	line     = ""
//	         / "lockfileVersion: " ( version / "'" version "'" / DQUOTE version DQUOTE )   ; once, required
//	         / "settings:"                                                                 ; at most once
//	         / 2SP name ": " ( "true" / "false" / 1*DIGIT )                                ; below "settings:"
//	         / "importers:"                                                                ; at most once
//	         / 2SP folder ": {}"                                                           ; below "importers:"
//
// with no setting and no folder given twice. A folder is ".", or a path that starts with a letter or an
// underscore (see yamlWord), or a path in single quotes.
//
// pnpm reads packages from the members "importers" (the dependencies of every folder of the project),
// "packages" and "snapshots", and in older files from "dependencies", "devDependencies",
// "optionalDependencies" and "specifiers" at the top; "overrides", "catalogs", "patchedDependencies" and others
// name packages as well. None of them is accepted, except "importers" with every folder empty.
func pnpmEmpty(content []byte) bool {
	if !isPlainText(content, false) {
		return false
	}
	seen := map[string]bool{}
	section := ""
	for rest := content; len(rest) > 0; {
		var line string
		line, rest = cutLine(rest)
		switch {
		case line == "":
		case len(line) > yamlMaxLine:
			return false
		case line == "settings:" || line == "importers:" || pnpmVersion.MatchString(line):
			section, _, _ = strings.Cut(line, ":")
			if seen[section] {
				return false
			}
			seen[section] = true
		case section == "settings" && pnpmSetting.MatchString(line),
			section == "importers" && pnpmImporter.MatchString(line):
			name, _, _ := strings.Cut(strings.TrimLeft(line, " "), ": ")
			id := section + ":" + strings.Trim(name, "'")
			if seen[id] || yamlWord(name) {
				return false
			}
			seen[id] = true
		default:
			return false
		}
	}
	return seen["lockfileVersion"]
}

// pubspec.lock of Dart.
var (
	pubComment = regexp.MustCompile(`^#[ -~]*$`)
	pubSDK     = regexp.MustCompile(`^  (dart|flutter|fuchsia): ("[0-9A-Za-z .<>=^+-]*"|[0-9A-Za-z][0-9A-Za-z.^+-]*)$`)
)

// pubEmpty proves a pubspec.lock empty.
//
//	file = *( line EOL ) [ line ]
//	line = "" / "#" *( VCHAR / SP )
//	     / "packages: {}" / "packages:"           ; once, required; "packages:" with nothing below it
//	     / "sdks: {}" / "sdks:"                   ; at most once
//	     / 2SP sdk ": " constraint                ; below "sdks:", each SDK at most once
//	sdk  = "dart" / "flutter" / "fuchsia"
//
// "packages" is the one member pub and Trivy read packages from. "sdks" names the versions of Dart and
// Flutter the project accepts, which are not packages of the lock file.
func pubEmpty(content []byte) bool {
	if !isPlainText(content, false) {
		return false
	}
	seen := map[string]bool{}
	section := ""
	for rest := content; len(rest) > 0; {
		var line string
		line, rest = cutLine(rest)
		switch {
		case line == "":
		case len(line) > yamlMaxLine:
			return false
		case pubComment.MatchString(line):
		case line == "packages: {}" || line == "packages:" || line == "sdks: {}" || line == "sdks:":
			name, value, _ := strings.Cut(line, ":")
			if seen[name] {
				return false
			}
			seen[name] = true
			// Only "sdks:" opens a block. Below "packages:" an indented line would be a package.
			section = ""
			if name == "sdks" && value == "" {
				section = "sdks"
			}
		case section == "sdks" && pubSDK.MatchString(line):
			name, _, _ := strings.Cut(line, ":")
			if seen[name] {
				return false
			}
			seen[name] = true
		default:
			return false
		}
	}
	return seen["packages"]
}

// Environment files of Conda.
const (
	// condaName is the name of a member: plain, or in quotes with nothing quoted in it.
	condaName = `(?:([A-Za-z_][A-Za-z0-9_.-]*)|"([A-Za-z0-9_][A-Za-z0-9_.-]*)"|'([A-Za-z0-9_][A-Za-z0-9_.-]*)')`
	// condaScalar is a value on one line that every YAML reader takes for one scalar and nothing else: plain
	// text that starts with none of YAML's indicators and holds no "#" and no colon in front of a space, or a
	// text in quotes with nothing quoted in it.
	condaScalar = `(?:[A-Za-z0-9_./][A-Za-z0-9_./@+=~\\-]*(?:[ :][A-Za-z0-9_./@+=~\\-]+)*|"[ !#-\[\]-~]*"|'[ -&(-~]*')`
	// condaTail is what may follow a value: spaces, and a comment set off by a space.
	condaTail = `(?: +#[ -~]*| *)`
)

var (
	// condaComment is an empty line or a line that holds a comment only.
	condaComment = regexp.MustCompile(`^ *(?:#[ -~]*)?$`)
	// condaMember is a member in the first column: 1-3 the name, 4 the value if it stands on the line.
	condaMember = regexp.MustCompile(`^` + condaName + `:(?: (` + condaScalar + `|\[\]|\{\}))?` + condaTail + `$`)
	// condaItem is an element of a list: 1 the indentation.
	condaItem = regexp.MustCompile(`^( *)- ` + condaScalar + condaTail + `$`)
	// condaNested is a member of a mapping one level down: 1 the indentation, 2-4 the name.
	condaNested = regexp.MustCompile(`^( +)` + condaName + `: ` + condaScalar + condaTail + `$`)
)

// condaEmpty proves an environment.yml empty: the file is a YAML mapping without the member "dependencies",
// or with "dependencies: []".
//
// "dependencies" is the one member Conda and Trivy read packages from (conda/env/env.py: of the members name,
// channels, prefix, variables and dependencies, only the last names packages; anything else is ignored with
// a warning). The name "environment.yml" is also given to files that have nothing to do with Conda; they are
// empty in this sense too, so the proof does not ask for members it knows by name. It asks for a file in a
// small part of YAML that every reader understands the same way:
//
//	file    = *( line EOL ) [ line ]
//	line    = *SP [ "#" *( VCHAR / SP ) ]                ; empty line or comment
//	        / name ":" SP ( scalar / "[]" / "{}" ) tail  ; a member and its value, in the first column
//	        / name ":" tail                              ; a member whose value stands below it, or is missing
//	        / *SP "- " scalar tail                       ; below such a member: an element of its list
//	        / 1*SP name ": " scalar tail                 ; below such a member: a member of its mapping
//	tail    = *SP / 1*SP "#" *( VCHAR / SP )
//	name    = ( ALPHA / "_" ) *wordchar                  ; and no word of yamlWord
//	        / DQUOTE 1*wordchar DQUOTE / "'" 1*wordchar "'"    ; not starting with "." or "-"
//	wordchar = ALPHA / DIGIT / "_" / "." / "-"
//	scalar  = plain text without YAML's indicators / DQUOTE text DQUOTE / "'" text "'"     ; see condaScalar
//
// The lines below one member are all elements or all members, and all indented alike. No name is given twice
// in one mapping. A member named "dependencies", in any spelling of upper and lower case, has to be exactly
// "dependencies: []". Everything else YAML knows is not accepted: a document marker, a directive, an anchor,
// an alias, a tag, a merge key ("<<"), a key written as "? key" or "key : value", a flow collection that is
// not empty, a block scalar, a value that runs over several lines, anything nested more than one level deep,
// a line longer than yamlMaxLine.
func condaEmpty(content []byte) bool {
	if !isPlainText(content, false) {
		return false
	}
	const (
		closed  = iota // the member above is complete; only another member may follow
		open           // the member above has no value yet: a list or a mapping may start below it
		list           // below the member above stands a list
		mapping        // below the member above stands a mapping
	)
	state, indent := closed, ""
	members, nested := map[string]bool{}, map[string]bool{}
	for rest := content; len(rest) > 0; {
		var line string
		line, rest = cutLine(rest)
		if len(line) > yamlMaxLine {
			return false
		}
		if condaComment.MatchString(line) {
			continue
		}
		if parts := condaMember.FindStringSubmatch(line); parts != nil {
			name, value := parts[1]+parts[2]+parts[3], parts[4]
			if members[name] || yamlWord(parts[1]) {
				return false
			}
			members[name] = true
			if strings.EqualFold(name, "dependencies") && (name != "dependencies" || value != "[]") {
				return false
			}
			state = closed
			if value == "" {
				state, nested = open, map[string]bool{}
			}
			continue
		}
		if parts := condaItem.FindStringSubmatch(line); parts != nil {
			if state != open && (state != list || parts[1] != indent) {
				return false
			}
			state, indent = list, parts[1]
			continue
		}
		if parts := condaNested.FindStringSubmatch(line); parts != nil {
			name := parts[2] + parts[3] + parts[4]
			if state != open && (state != mapping || parts[1] != indent) || nested[name] || yamlWord(parts[2]) {
				return false
			}
			nested[name] = true
			state, indent = mapping, parts[1]
			continue
		}
		return false
	}
	return len(members) > 0
}
