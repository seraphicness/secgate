package lockfiles

import (
	"regexp"
	"time"
)

// The proofs for the lock files written as TOML. A lock file without packages is, in every one of these
// formats, a handful of lines "key = value" and at most two table headings. The proofs accept those lines as
// their tools write them and nothing else of TOML: no dotted or quoted key, no inline table, no string with
// an escape or of another kind, no "[[array of tables]]" — which is how all of them list packages.

var (
	tomlComment  = regexp.MustCompile(`^#[ -~]*$`)
	tomlKeyValue = regexp.MustCompile(`^([A-Za-z0-9_-]+) = (.+)$`)
	// tomlString is a basic string on one line with nothing escaped in it.
	tomlString = regexp.MustCompile(`^"[ !#-\[\]-~]*"$`)
	// tomlInteger is a decimal integer.
	tomlInteger = regexp.MustCompile(`^(0|[1-9][0-9]*)$`)
	// tomlItem is one line of an array of strings that is written one element to a line: 1 the string.
	tomlItem = regexp.MustCompile(`^ +"([ !#-\[\]-~]*)",$`)
)

// tomlValue says which values a key may have.
type tomlValue int

const (
	// tomlAnyString is any string tomlString matches.
	tomlAnyString tomlValue = iota
	// tomlAnyInteger is any integer tomlInteger matches.
	tomlAnyInteger
	// tomlEmptyArray is the array [].
	tomlEmptyArray
	// tomlStrings is an array of strings the pattern of the rule matches: [] or, over several lines, "[", one
	// string and a comma to a line, "]".
	tomlStrings
	// tomlExactly is the one value the rule names.
	tomlExactly
	// tomlMatching is a value the pattern of the rule matches and, if the rule has one, its check accepts.
	tomlMatching
)

// tomlRule allows one key in one table.
type tomlRule struct {
	// table is the table the key stands in; "" is the top of the document.
	table string
	key   string
	value tomlValue
	// exactly is the value as written, for tomlExactly.
	exactly string
	// pattern matches the value as written, for tomlMatching, and every string of the array, without its
	// quotes, for tomlStrings.
	pattern *regexp.Regexp
	// check is a further test of a value the pattern matches.
	check func(value string) bool
}

// tomlOnly reports whether content is a TOML document made of nothing but
//
//	document = *( line EOL ) [ line ]
//	line     = "" / "#" *( VCHAR / SP )
//	         / "[" table "]"                 ; one of tables, each at most once
//	         / key " = " value               ; allowed by one of rules for the table it stands in, at most once
//	         / 1*SP string "," / "]"         ; the elements and the end of an array begun with "key = [": each
//	                                         ; element is one the rule of the key allows
//
// and holds every one of required, each written "table.key" (".key" at the top of the document).
func tomlOnly(content []byte, tables []string, rules []tomlRule, required ...string) bool {
	if !isPlainText(content, false) {
		return false
	}
	table := ""
	// element is set inside an array, to the pattern its strings have to match.
	var element *regexp.Regexp
	seen := map[string]bool{}
	for rest := content; len(rest) > 0; {
		var line string
		line, rest = cutLine(rest)
		if element != nil {
			if line == "]" {
				element = nil
				continue
			}
			parts := tomlItem.FindStringSubmatch(line)
			if parts == nil || !element.MatchString(parts[1]) {
				return false
			}
			continue
		}
		switch {
		case line == "", tomlComment.MatchString(line):
		case line[0] == '[':
			known := false
			for _, name := range tables {
				known = known || line == "["+name+"]"
			}
			if !known || seen[line] {
				return false
			}
			seen[line] = true
			table = line[1 : len(line)-1]
		default:
			parts := tomlKeyValue.FindStringSubmatch(line)
			if parts == nil {
				return false
			}
			key, value := parts[1], parts[2]
			id := table + "." + key
			if seen[id] {
				return false
			}
			seen[id] = true
			allowed := false
			for _, rule := range rules {
				if rule.table != table || rule.key != key {
					continue
				}
				switch rule.value {
				case tomlAnyString:
					allowed = tomlString.MatchString(value)
				case tomlAnyInteger:
					allowed = tomlInteger.MatchString(value)
				case tomlEmptyArray:
					allowed = value == "[]"
				case tomlStrings:
					allowed = value == "[]" || value == "["
					if value == "[" {
						element = rule.pattern
					}
				case tomlExactly:
					allowed = value == rule.exactly
				case tomlMatching:
					allowed = rule.pattern.MatchString(value) && (rule.check == nil || rule.check(value))
				}
			}
			if !allowed {
				return false
			}
		}
	}
	if element != nil {
		return false
	}
	for _, id := range required {
		if !seen[id] {
			return false
		}
	}
	return true
}

// poetryEmpty proves a poetry.lock empty.
//
//	package = []                 ; required
//
//	[metadata]
//	lock-version = string        ; required
//	python-versions = string
//	content-hash = string
//
//	[metadata.files]             ; written by Poetry before 1.5, and empty when there are no packages
//
// Poetry lists a package as a table "[[package]]", and writes "package = []" when it has none to list: a file
// without the member is not one Poetry wrote.
func poetryEmpty(content []byte) bool {
	return tomlOnly(content, []string{"metadata", "metadata.files"}, []tomlRule{
		{table: "", key: "package", value: tomlEmptyArray},
		{table: "metadata", key: "lock-version", value: tomlAnyString},
		{table: "metadata", key: "python-versions", value: tomlAnyString},
		{table: "metadata", key: "content-hash", value: tomlAnyString},
	}, ".package", "metadata.lock-version")
}

// The values uv accepts in the header of a uv.lock (crates/uv-resolver, lock/mod.rs and the types it names).
// uv refuses a lock file with any other value, and a lock file uv refuses is not one it wrote for a project
// without packages.
const (
	// uvNumber is one number of a version.
	uvNumber = `[0-9]{1,9}`
	// uvRelease is a version made of numbers only.
	uvRelease = uvNumber + `(?:\.` + uvNumber + `)*`
	// uvSpecifier is one version specifier: "==" and "!=" may end in ".*", "~=" needs two numbers.
	uvSpecifier = `(?:(?:==|!=)` + uvRelease + `(?:\.\*)?|(?:<=|>=|<|>)` + uvRelease + `|~=` + uvNumber + `(?:\.` + uvNumber + `)+)`
	// uvClause is one comparison of an environment marker: a name of the environment, an operator and a value
	// in single quotes. Names whose value is a version are compared with a version.
	uvClause = `(?:(?:os_name|sys_platform|platform_machine|platform_python_implementation|platform_release|platform_system` +
		`|platform_version|implementation_name) (?:==|!=) '[A-Za-z0-9._-]+'` +
		`|(?:python_version|python_full_version|implementation_version) (?:==|!=|<=|>=|<|>) '` + uvRelease + `')`
	// uvClauses are comparisons joined by "and" and "or".
	uvClauses = uvClause + `(?: (?:and|or) ` + uvClause + `)*`
	// uvGroup is a comparison, or several of them in parentheses.
	uvGroup = `(?:` + uvClause + `|\(` + uvClauses + `\))`
)

var (
	uvRevision = regexp.MustCompile(`^(?:0|[1-9][0-9]{0,8})$`)
	// uvPython is a list of version specifiers, such as ">=3.9, <4".
	uvPython = regexp.MustCompile(`^"` + uvSpecifier + `(?:, ?` + uvSpecifier + `)*"$`)
	// uvMarker is an environment marker (PEP 508) as uv writes one, with parentheses one level deep at most:
	// "sys_platform == 'linux'", "(os_name == 'nt' and python_full_version >= '3.13') or sys_platform == 'darwin'".
	uvMarker     = regexp.MustCompile(`^` + uvGroup + `(?: (?:and|or) ` + uvGroup + `)*$`)
	uvResolution = regexp.MustCompile(`^"(?:highest|lowest|lowest-direct)"$`)
	uvPrerelease = regexp.MustCompile(`^"(?:disallow|allow|if-necessary|explicit|if-necessary-or-explicit)"$`)
	uvFork       = regexp.MustCompile(`^"(?:fewest|requires-python)"$`)
	// uvTime is a moment as RFC 3339 writes one, in a year of four digits that does not start with 0 or 9.
	uvTime = regexp.MustCompile(`^"[1-8][0-9]{3}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,9})?(?:Z|[+-][0-9]{2}:[0-9]{2})"$`)
)

// uvMoment reports whether a value uvTime matches is a moment that exists: a month has its days, an hour its
// minutes.
func uvMoment(value string) bool {
	_, err := time.Parse(time.RFC3339Nano, value[1:len(value)-1])
	return err == nil
}

// uvEmpty proves a uv.lock empty.
//
//	version = 1                  ; required
//	revision = integer
//	requires-python = "specifier, …"                ; required
//	resolution-markers = [ marker, … ]
//	supported-markers = [ marker, … ]
//	required-markers = [ marker, … ]
//
//	[options]
//	resolution-mode = "highest" | "lowest" | "lowest-direct"
//	prerelease-mode = "disallow" | "allow" | "if-necessary" | "explicit" | "if-necessary-or-explicit"
//	fork-strategy = "fewest" | "requires-python"
//	exclude-newer = "date and time, with its offset"
//
//	specifier = ( "==" / "!=" ) release [ ".*" ] / ( "<=" / ">=" / "<" / ">" ) release / "~=" number 1*( "." number )
//	marker    = group *( SP ( "and" / "or" ) SP group )
//	group     = clause / "(" clause *( SP ( "and" / "or" ) SP clause ) ")"
//	clause    = name SP operator SP "'" value "'"       ; see uvClause
//
// uv lists a package as a table "[[package]]", the project itself included; a file without any is what it
// writes for a pyproject.toml that is neither a project nor has workspace members. What a project asks for
// outside its packages stands in "[manifest]", which is not accepted.
func uvEmpty(content []byte) bool {
	return tomlOnly(content, []string{"options"}, []tomlRule{
		{table: "", key: "version", value: tomlExactly, exactly: "1"},
		{table: "", key: "revision", value: tomlMatching, pattern: uvRevision},
		{table: "", key: "requires-python", value: tomlMatching, pattern: uvPython},
		{table: "", key: "resolution-markers", value: tomlStrings, pattern: uvMarker},
		{table: "", key: "supported-markers", value: tomlStrings, pattern: uvMarker},
		{table: "", key: "required-markers", value: tomlStrings, pattern: uvMarker},
		{table: "options", key: "resolution-mode", value: tomlMatching, pattern: uvResolution},
		{table: "options", key: "prerelease-mode", value: tomlMatching, pattern: uvPrerelease},
		{table: "options", key: "fork-strategy", value: tomlMatching, pattern: uvFork},
		{table: "options", key: "exclude-newer", value: tomlMatching, pattern: uvTime, check: uvMoment},
	}, ".version", ".requires-python")
}

// pylockEmpty proves a pylock.toml empty (PEP 751, lock-version 1.0).
//
//	lock-version = "1.0"                    ; required
//	created-by = string                     ; required
//	requires-python = "specifier, …"        ; as in a uv.lock
//	packages = []                           ; pip writes it, uv leaves it out
//
// A package is a table "[[packages]]". The readers of the format (pip's packaging.pylock, uv) refuse a file
// without "lock-version" or "created-by", or with a "requires-python" that is no list of version specifiers.
func pylockEmpty(content []byte) bool {
	return tomlOnly(content, nil, []tomlRule{
		{table: "", key: "lock-version", value: tomlExactly, exactly: `"1.0"`},
		{table: "", key: "created-by", value: tomlAnyString},
		{table: "", key: "requires-python", value: tomlMatching, pattern: uvPython},
		{table: "", key: "packages", value: tomlEmptyArray},
	}, ".lock-version", ".created-by")
}

// juliaHeader is the first line of every Manifest.toml Julia writes.
const juliaHeader = "# This file is machine-generated - editing it directly is not advised"

// juliaEmpty proves a Manifest.toml empty.
//
// Up to Julia 1.6 a manifest is the list of its packages and nothing else, one "[[Name]]" each; without
// packages it is the comment Julia starts every manifest with:
//
//	# This file is machine-generated - editing it directly is not advised
//
// followed by empty lines and comments only. Since Julia 1.7 (manifest_format 2.0) the packages stand below
// "deps":
//
//	julia_version = string
//	manifest_format = "2.0"      ; required
//	project_hash = string
//
//	[deps]                       ; with nothing in it: a package is "[[deps.Name]]"
func juliaEmpty(content []byte) bool {
	if tomlOnly(content, nil, nil) {
		// Comments and empty lines only: the old format, if it starts the way Julia starts it.
		first, _ := cutLine(content)
		return first == juliaHeader
	}
	return tomlOnly(content, []string{"deps"}, []tomlRule{
		{table: "", key: "julia_version", value: tomlAnyString},
		{table: "", key: "manifest_format", value: tomlExactly, exactly: `"2.0"`},
		{table: "", key: "project_hash", value: tomlAnyString},
	}, ".manifest_format")
}
