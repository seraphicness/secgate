package checkov

import (
	"bufio"
	"bytes"
	"net/url"
	"path"
	"regexp"
	"strings"
)

// Terraform modules. Checkov loads a module from a local path by itself, and one from anywhere else — the
// registry, Git, a bucket, an address — only when it is told to download modules (terraform/module_loading),
// which a scan without network is not. Such a module is not examined, and Checkov says so only in a warning.
// secgate lists the module calls of the tree itself, so that the gap names the file and line of the call, and
// holds Checkov's warnings against that list (moduleRef.matches): a warning that no call explains is a gap of
// its own.

// moduleRef is one module call in a Terraform file of the tree.
type moduleRef struct {
	file   string // repository-relative path of the .tf file
	line   int
	name   string
	source string
	// local is true for a source that is a relative path ("./x", "../x").
	local bool
	// target is the repository-relative folder a local source names; outside is true when it lies outside the
	// examined tree.
	target  string
	outside bool
	// container is the folder a local source names in the scan's container, where Checkov looks for it.
	container string
}

var (
	moduleHeader = regexp.MustCompile(`^\s*module\s+"([^"]*)"\s*\{\s*(#.*|//.*)?$`)
	moduleSource = regexp.MustCompile(`^\s*source\s*=\s*"([^"]*)"`)
)

// maxModuleLines bounds how far below its header the source of a module call is looked for.
const maxModuleLines = 400

// findModules lists the module calls of one Terraform file (HCL). It reads lines, not HCL: a call whose header
// or source is not written on lines of their own (all on one line, a source computed from something) is not
// listed, and its module, if Checkov does not load it, is reported through Checkov's warning alone.
func findModules(rel string, data []byte) []moduleRef {
	var out []moduleRef
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 0, 64<<10), 1<<20)
	var open *moduleRef
	openAt, depth := 0, 0
	for n := 1; sc.Scan(); n++ {
		line := sc.Text()
		if open == nil {
			if m := moduleHeader.FindStringSubmatch(line); m != nil {
				open = &moduleRef{file: rel, line: n, name: m[1]}
				openAt, depth = n, 1
			}
			continue
		}
		if depth == 1 {
			if m := moduleSource.FindStringSubmatch(line); m != nil {
				open.source = m[1]
				out = append(out, resolveModule(*open))
				open = nil
				continue
			}
		}
		depth += strings.Count(line, "{") - strings.Count(line, "}")
		if depth <= 0 || n-openAt > maxModuleLines {
			open = nil
		}
	}
	return out
}

// resolveModule decides whether a source is a local path, and where it leads. Terraform takes a source as a
// local path when it begins with "./" or "../" (and Checkov's LocalPathLoader the same, plus an absolute path,
// which in the scan's container names no file of the tree).
func resolveModule(m moduleRef) moduleRef {
	s := m.source
	if strings.HasPrefix(s, "./") || strings.HasPrefix(s, "../") || s == "." || s == ".." {
		m.local = true
		m.container = path.Join(scanTree, path.Dir(m.file), s)
		target := path.Clean(path.Join(path.Dir(m.file), s))
		if target == ".." || strings.HasPrefix(target, "../") {
			m.outside = true
		} else {
			m.target = target
		}
	}
	return m
}

// matches reports whether a source Checkov names in a warning is this call's module. For a module from
// elsewhere Checkov names "<source>:<version>"; for a local one it names the folder it tried, as an absolute
// path in the container, possibly followed by ":<version>" (run).
func (m moduleRef) matches(named string) bool {
	if m.local {
		return named == m.container || strings.HasPrefix(named, m.container+":")
	}
	return named == m.source || strings.HasPrefix(named, m.source+":")
}

// shownSource is the part of a module source that a finding may repeat. A source can carry a credential — a
// user and password before the host, a token in the query — so of an address only the scheme, host and path are
// kept.
func shownSource(s string) string {
	s = clip(oneLine(s), 300)
	// "git::https://…", "s3::https://…": the forced getter, then an address.
	prefix := ""
	if i := strings.Index(s, "::"); i > 0 && !strings.ContainsAny(s[:i], "/@?") {
		prefix, s = s[:i+2], s[i+2:]
	}
	if strings.Contains(s, "://") {
		u, err := url.Parse(s)
		if err != nil || u.Host == "" {
			return prefix + "(주소를 해석할 수 없어요)"
		}
		return prefix + u.Scheme + "://" + u.Host + u.EscapedPath()
	}
	// "user@host:path" (scp-like Git), or a registry address; drop what comes before an "@" and any query.
	if i := strings.IndexAny(s, "?#"); i >= 0 {
		s = s[:i]
	}
	if i := strings.LastIndex(s, "@"); i >= 0 {
		s = s[i+1:]
	}
	return prefix + s
}

// oneLine removes control characters and runs of white space.
func oneLine(s string) string {
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0) || isBidi(r) {
			return ' '
		}
		return r
	}, s)
	return strings.Join(strings.Fields(s), " ")
}

// isBidi reports Unicode bidirectional controls, which can make a line read differently from what it holds.
func isBidi(r rune) bool {
	return (r >= 0x202a && r <= 0x202e) || (r >= 0x2066 && r <= 0x2069) || r == 0x200e || r == 0x200f || r == 0x061c
}
