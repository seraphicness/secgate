package cargoaudit

import (
	"bytes"
	"regexp"
	"strings"
	"unicode/utf8"
)

// cratesIO is how Cargo writes the source of a package from crates.io in a lock file — also when it fetched it
// through the sparse index. Only packages from this source are compared with the advisory database by
// cargo-audit (see sourceTreatment).
const cratesIO = "registry+https://github.com/rust-lang/crates.io-index"

// registryPrefix starts the source of a package from a registry that is addressed by its Git index.
const registryPrefix = "registry+"

// lockPackage is one [[package]] entry of a Cargo.lock.
type lockPackage struct {
	name, version string
	// source is empty for a package that has none: a crate of the project itself, or one taken from a path.
	source string
}

// treatment is what cargo-audit does with a package, going by the source the lock file gives for it.
type treatment int

const (
	// examined: compared with the advisory database.
	examined treatment = iota
	// passedOver: not compared, and nothing said about it.
	passedOver
	// unsettled: compared only if the address means the crates.io index to cargo-audit's own URL parser, which
	// is not decided here.
	unsettled
)

// sourceTreatment says what cargo-audit does with a package of this source.
//
// It compares only what comes from the crates.io registry and says nothing about the rest: rustsec's
// database.rs (query_vulnerabilities) skips a package without a source or with one that is not the default
// registry, and database/query.rs then holds the source against that of the advisory — crates.io's Git index —
// so that even the sparse address of crates.io itself, "sparse+https://index.crates.io/", is passed over. Run
// with the pinned version for: no source, git+, path+, sparse+ (crates.io's own included) and registry+ with
// another address.
//
// The address after "registry+" is compared after a URL parser has rewritten it (cargo-lock:
// package/source.rs). Other spellings of the same address are therefore examined as well — run for: an
// upper-case host or scheme, ":443", "/./" and "/x/../" in the path, a space before or after — while spellings
// that look much the same are not: a trailing slash, ".git", a query, a fragment, "http:", "%2E" for a dot. Cargo
// itself writes the one spelling above. For any other registry address this function does not guess.
func sourceTreatment(source string) treatment {
	switch {
	case source == cratesIO:
		return examined
	case strings.HasPrefix(source, registryPrefix):
		return unsettled
	default:
		return passedOver
	}
}

var (
	lockVersionLine  = regexp.MustCompile(`^version = [0-9]+$`)
	lockStringLine   = regexp.MustCompile(`^(name|version|source|checksum|replace) = "([^"\\]*)"$`)
	lockArrayItem    = regexp.MustCompile(`^ ?"[^"\\]*",?$`)
	lockMetadataLine = regexp.MustCompile(`^("[^"\\]*"|[A-Za-z0-9_-]+) = "[^"\\]*"$`)
)

// readLock lists the packages of a Cargo.lock that is written the way Cargo writes it.
//
// It exists for one purpose: to know which packages cargo-audit passes over, which its report does not say.
// It is not a TOML parser and does not try to be one. It accepts the one layout Cargo produces (format
// versions 1 to 4) — a "version" line, then [[package]] tables of plain "key = "value"" lines and a
// "dependencies" list, [[patch.unused]], and the [root] and [metadata] tables of the first format — and
// answers ok = false for everything else: a file edited by hand into another valid TOML shape, an escape
// sequence, a key it does not know. A caller must then treat the list of packages as unknown, never as empty.
// The count is held against cargo-audit's own count of the same file before the list is trusted.
func readLock(data []byte) (packages []lockPackage, ok bool) {
	data = bytes.TrimPrefix(data, []byte("\xef\xbb\xbf")) // cargo-audit accepts a byte order mark
	if !utf8.Valid(data) || bytes.IndexByte(data, 0) >= 0 {
		return nil, false
	}
	const (
		top = iota
		entry
		list
		metadata
	)
	state := top
	var (
		current    map[string]string // the keys of the table being read
		counted    bool              // whether that table is a [[package]]
		sawVersion bool
	)
	flush := func() bool {
		if current == nil {
			return true
		}
		if current["name"] == "" || current["version"] == "" {
			return false
		}
		if counted {
			packages = append(packages, lockPackage{name: current["name"], version: current["version"], source: current["source"]})
		}
		current = nil
		return true
	}
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSuffix(line, "\r")
		if state == list {
			switch {
			case line == "]":
				state = entry
			case lockArrayItem.MatchString(line):
			default:
				return nil, false
			}
			continue
		}
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		switch line {
		case "[[package]]", "[[patch.unused]]", "[root]":
			if !flush() {
				return nil, false
			}
			current, counted, state = make(map[string]string), line == "[[package]]", entry
			continue
		case "[metadata]":
			if !flush() {
				return nil, false
			}
			state = metadata
			continue
		}
		switch state {
		case top:
			// Before the first table: one "version" line at most, and nothing else.
			if sawVersion || !lockVersionLine.MatchString(line) {
				return nil, false
			}
			sawVersion = true
		case entry:
			if line == "dependencies = [" {
				if _, dup := current["dependencies"]; dup {
					return nil, false
				}
				current["dependencies"], state = "…", list
				continue
			}
			if line == "dependencies = []" {
				if _, dup := current["dependencies"]; dup {
					return nil, false
				}
				current["dependencies"] = "…"
				continue
			}
			m := lockStringLine.FindStringSubmatch(line)
			if m == nil {
				return nil, false
			}
			if _, dup := current[m[1]]; dup {
				return nil, false
			}
			current[m[1]] = m[2]
		case metadata:
			if !lockMetadataLine.MatchString(line) {
				return nil, false
			}
		}
	}
	if state == list || !flush() {
		return nil, false
	}
	return packages, true
}
