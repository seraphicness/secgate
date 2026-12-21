package dependabot

import (
	"context"
	"path"
	"slices"
	"sort"
	"strconv"
	"strings"
)

// How the folder an entry names is compared with the folder a manifest needs.
//
// The updater cleans the value of "directory" as a path and reads below the top of the repository
// (dependabot-core v0.409.0, common/lib/dependabot/file_fetchers/base.rb:156-157 "Pathname#cleanpath", and :346,
// which drops leading slashes): "/app", "app", "/app/" and "/./app" all name the same folder. The
// documentation writes every folder with a leading slash and says nothing about the other spellings. Names are
// compared exactly, letter case included: a Git tree tells "App" from "app".
//
// An item of "directories" that holds "*", "?" or a pair of brackets is a pattern (updater/lib/dependabot/
// file_fetcher_command.rb:19-23) and is expanded with Dir.glob(pattern, File::FNM_DOTMATCH) over the cloned
// repository, keeping the folders (:216-226). "The directories key supports globbing and the wildcard character
// *. These features are not supported by the directory key." (options reference.)
//
// What Dir.glob does with that flag was tried with Ruby 4.0.3 (the pinned source asks for 4.0.5): a part of the
// pattern matches one folder name, a leading period included; "**/" stands for any number of folders; "**" in
// the last place acts like "*". And a wildcard part also matches the entry "." — so "*" and "**/*" give back
// the top folder as well, and "libs/*" gives back "libs" itself. The documentation describes "**/*" as "all
// directories from the current layer and below", which agrees for that one pattern, and says nothing of the
// others. So:
//
//   - a folder the pattern matches name by name is covered;
//   - the top folder under "**/*" is covered (documentation and experiment agree);
//   - a folder that would be matched only by letting a wildcard stand for "." is undecided;
//   - a pattern with brackets, braces, a backslash or a ".." part is not evaluated: undecided for every folder.

// cleanDir writes a folder the way the catalogue does: "/" for the top, "/a/b" below it. ok is false for a
// value that leads out of the tree ("../x"), which names no folder of it.
func cleanDir(raw string) (dir string, ok bool) {
	// An empty folder and a step up are not documented: GitHub's reading of them is not known, so they cover
	// nothing, and what they would cover is reported as not covered.
	if raw == "" || slices.Contains(strings.Split(raw, "/"), "..") {
		return "", false
	}
	return path.Clean("/" + raw), true
}

// isPattern is glob? of file_fetcher_command.rb.
func isPattern(raw string) bool {
	return strings.ContainsAny(raw, "*?") || (strings.Contains(raw, "[") && strings.Contains(raw, "]"))
}

// Bounds on the patterns that are evaluated. A pattern beyond them is undecided.
const (
	maxPatternParts    = 24
	maxPatternBytes    = 512
	maxExcludePatterns = 200
)

// match is how certain it is that something applies.
type match int

const (
	no match = iota
	maybe
	yes
)

// matchDir says whether the folder dir is one that spec names.
func matchDir(spec dirSpec, dir string) match {
	if !spec.list || !isPattern(spec.raw) {
		if cleaned, ok := cleanDir(spec.raw); ok && cleaned == dir {
			return yes
		}
		return no
	}
	// Dir.glob is given the pattern without its first slash; a second one would make it an absolute path.
	pattern := strings.TrimPrefix(spec.raw, "/")
	if patternUnsupported(pattern) || strings.HasPrefix(pattern, "/") || len(pattern) > maxPatternBytes {
		return maybe
	}
	var parts []string
	for _, part := range strings.Split(pattern, "/") {
		switch part {
		case "", ".":
		case "..":
			return maybe
		default:
			parts = append(parts, part)
		}
	}
	// "**/" at the end gives the folders below, however deep (experiment).
	below := strings.HasSuffix(pattern, "/") && len(parts) > 0 && parts[len(parts)-1] == "**"
	if below {
		parts = append(parts, "*")
	}
	if len(parts) == 0 || len(parts) > maxPatternParts {
		return maybe
	}
	var names []string
	if dir != "/" {
		names = strings.Split(strings.TrimPrefix(dir, "/"), "/")
	}
	switch {
	case globParts(parts, names, false):
		return yes
	case !globParts(parts, names, true):
		return no
	case dir == "/" && !below && len(parts) == 2 && parts[0] == "**" && parts[1] == "*":
		return yes
	}
	return maybe
}

// globParts matches the parts of a pattern against the names of a path of folders. With dot, a part that
// matches "." may also stand for no folder at all.
func globParts(parts, names []string, dot bool) bool {
	// reach[j] says that the parts so far can match the first j names.
	reach := make([]bool, len(names)+1)
	reach[0] = true
	for at, part := range parts {
		next := make([]bool, len(names)+1)
		last := at == len(parts)-1
		for j, ok := range reach {
			if !ok {
				continue
			}
			if part == "**" && !last {
				for k := j; k <= len(names); k++ {
					next[k] = true
				}
				break
			}
			if dot && wildcard(part, ".") {
				next[j] = true
			}
			if j < len(names) && wildcard(part, names[j]) {
				next[j+1] = true
			}
		}
		reach = next
	}
	return reach[len(names)]
}

// excluded says whether the exclude-paths of an entry leave out the file rel when the entry is applied to the
// folder dir. See fnmatch.go for the two readings; it answers yes or no only when both readings agree, for the
// path relative to the folder and for the path relative to the top of the tree.
func excluded(e *entry, rel, dir string) match {
	if e.excludeUnread || len(e.excludePaths) > maxExcludePatterns {
		return maybe
	}
	if len(e.excludePaths) == 0 {
		return no
	}
	inDir := rel
	if dir != "/" {
		inDir = strings.TrimPrefix(rel, strings.TrimPrefix(dir, "/")+"/")
	}
	unsupported := false
	var hits, asked int
	for _, of := range []string{inDir, rel} {
		for _, read := range []func(pattern, rel string) bool{documentedExcludes, sourceExcludes} {
			asked++
			for _, pattern := range e.excludePaths {
				if patternUnsupported(pattern) || len(pattern) > maxPatternBytes {
					unsupported = true
					continue
				}
				if read(pattern, of) {
					hits++
					break
				}
			}
		}
	}
	switch {
	case hits == asked:
		return yes
	case hits == 0 && !unsupported:
		return no
	}
	return maybe
}

// Why a manifest could not be called covered or uncovered.
const (
	whyNone = iota
	// whyTarget: the only entries that name its folder describe another branch.
	whyTarget
	// whyPattern: a pattern of directories may or may not match its folder.
	whyPattern
	// whyExclude: exclude-paths may or may not leave it out.
	whyExclude
	// whyReach: its ecosystem has an entry for another folder, whose manifests may refer to it.
	whyReach
	// whyUnknown: an entry with an ecosystem the catalogue does not have names its folder.
	whyUnknown
)

// manifest is a file that at least one ecosystem reads.
type manifest struct {
	rel    string
	claims []claim
}

// folder is where a manifest lies, written like the folder of an entry.
func (m manifest) folder() string {
	if dir := path.Dir(m.rel); dir != "." {
		return "/" + dir
	}
	return "/"
}

// state is what the configuration means for one manifest.
type state struct {
	covered bool
	why     int
	// by is the entry the answer rests on: the one that leaves the manifest out, or whose effect is undecided.
	by *entry
	// left is set when an entry names the folder and its exclude-paths leave the manifest out.
	left bool
}

// rank orders the answers about one manifest by how much they leave open: a pattern or an exclusion that may
// still turn out to cover it, then an entry for another branch, then an entry that leaves it out.
func rank(s state) int {
	switch s.why {
	case whyPattern:
		return 5
	case whyExclude:
		return 4
	case whyTarget:
		return 3
	}
	if s.left {
		return 2
	}
	return 0
}

// naming is one folder or pattern of an entry.
type naming struct {
	e    *entry
	spec dirSpec
}

// hit is an entry that names a folder, and how certainly.
type hit struct {
	naming
	how match
}

// unknownKey files the entries whose ecosystem the catalogue does not have.
const unknownKey = "?"

// plan is the entries of a configuration, arranged for asking who names a folder.
type plan struct {
	// literal holds, by ecosystem and folder, the entries that name the folder outright; patterns holds, by
	// ecosystem, the patterns of directories.
	literal  map[string]map[string][]naming
	patterns map[string][]naming
	// entries holds the entries of each ecosystem.
	entries map[string][]*entry
	found   map[string][]hit
}

func newPlan(entries []*entry) *plan {
	p := &plan{literal: map[string]map[string][]naming{}, patterns: map[string][]naming{}, entries: map[string][]*entry{}, found: map[string][]hit{}}
	for _, e := range entries {
		key := unknownKey
		switch {
		case e.known != nil:
			key = e.known.value
		case e.ecosystem == "":
			continue
		}
		p.entries[key] = append(p.entries[key], e)
		for _, spec := range e.dirs {
			if spec.list && isPattern(spec.raw) {
				p.patterns[key] = append(p.patterns[key], naming{e, spec})
				continue
			}
			dir, ok := cleanDir(spec.raw)
			if !ok {
				continue
			}
			if p.literal[key] == nil {
				p.literal[key] = map[string][]naming{}
			}
			p.literal[key][dir] = append(p.literal[key][dir], naming{e, spec})
		}
	}
	return p
}

// lookup lists the entries of an ecosystem that name dir, or may name it.
func (p *plan) lookup(key, dir string) []hit {
	at := key + "\x00" + dir
	if hits, done := p.found[at]; done {
		return hits
	}
	var hits []hit
	for _, n := range p.literal[key][dir] {
		hits = append(hits, hit{n, yes})
	}
	for _, n := range p.patterns[key] {
		if how := matchDir(n.spec, dir); how != no {
			hits = append(hits, hit{n, how})
		}
	}
	p.found[at] = hits
	return hits
}

// rootSpelling reports whether a folder that cleans to "/" is one the updater itself takes for "/": a value
// that starts with a slash, or what a pattern expands to. A value such as "." is cleaned to something else.
func rootSpelling(spec dirSpec) bool {
	return strings.HasPrefix(spec.raw, "/") || (spec.list && isPattern(spec.raw))
}

// judge decides one manifest.
func (p *plan) judge(m manifest) state {
	var best state
	// leaves are the entries whose exclude-paths leave the manifest out.
	var leaves []*entry
	for _, c := range m.claims {
		for _, dir := range c.dirs {
			for _, h := range p.lookup(c.eco.value, dir) {
				how := h.how
				if how == yes && c.eco.value == "github-actions" && dir == "/" && m.folder() == workflowDir && !rootSpelling(h.spec) {
					// The updater looks into .github/workflows only for a folder that is exactly "/".
					how = maybe
				}
				left := excluded(h.e, m.rel, dir)
				var s state
				switch {
				case left == yes:
					s = state{left: true, by: h.e}
					leaves = append(leaves, h.e)
				case h.e.hasTarget:
					s = state{why: whyTarget, by: h.e}
				case how == maybe:
					s = state{why: whyPattern, by: h.e}
				case left == maybe:
					s = state{why: whyExclude, by: h.e}
				default:
					return state{covered: true}
				}
				if rank(s) > rank(best) {
					best = s
				}
			}
		}
	}
	if best.why != whyNone {
		return best
	}
	// Nothing names the folder for an ecosystem of the catalogue. Before that is called uncovered: an entry
	// secgate cannot read may name it, and an entry for another folder may reach it.
	dirs := []string{m.folder()}
	for _, c := range m.claims {
		dirs = append(dirs, c.dirs...)
	}
	for _, dir := range dirs {
		if hits := p.lookup(unknownKey, dir); len(hits) > 0 {
			return state{why: whyUnknown, by: hits[0].e, left: best.left}
		}
	}
	// An updater that follows references may read the manifest on behalf of any entry of its ecosystem that
	// does not itself leave the manifest out.
	for _, c := range m.claims {
		if c.eco.reach == "" {
			continue
		}
		for _, e := range p.entries[c.eco.value] {
			if !slices.Contains(leaves, e) {
				return state{why: whyReach, by: best.by, left: best.left}
			}
		}
	}
	return best
}

// group is the manifests of one folder that share their ecosystems and their answer: one finding.
type group struct {
	dir   string
	files []string
	// ecosystems are the values an entry could have to cover the files, the commoner choice first; dirs the
	// folders it could name.
	ecosystems []string
	dirs       []string
	// reach says what the updater of an ecosystem that has an entry elsewhere reads beyond the named folder.
	reach string
	state state
}

// tally counts the answers about the manifests of a tree.
type tally struct {
	covered, uncovered, undecided int
}

// assess judges every manifest against the entries of a configuration and groups those that are not covered.
func assess(ctx context.Context, manifests []manifest, entries []*entry) ([]group, tally, error) {
	p := newPlan(entries)
	index := make(map[string]int)
	var groups []group
	var count tally
	for n, m := range manifests {
		if n%256 == 0 {
			if err := ctx.Err(); err != nil {
				return nil, count, err
			}
		}
		s := p.judge(m)
		switch {
		case s.covered:
			count.covered++
			continue
		case s.why == whyNone:
			count.uncovered++
		default:
			count.undecided++
		}
		g := group{dir: m.folder(), state: s}
		seen := make(map[string]bool)
		for _, c := range m.claims {
			g.ecosystems = append(g.ecosystems, c.eco.value)
			if g.reach == "" && len(p.entries[c.eco.value]) > 0 {
				g.reach = c.eco.reach
			}
			for _, d := range c.dirs {
				if !seen[d] {
					seen[d] = true
					g.dirs = append(g.dirs, d)
				}
			}
		}
		sort.SliceStable(g.ecosystems, func(i, j int) bool {
			a, _ := byValue(g.ecosystems[i])
			b, _ := byValue(g.ecosystems[j])
			return !a.second && b.second
		})
		by := -1
		if s.by != nil {
			by = s.by.index
		}
		key := strings.Join([]string{g.dir, strings.Join(g.ecosystems, ","), strings.Join(g.dirs, ","), strconv.Itoa(s.why), strconv.Itoa(by), strconv.FormatBool(s.left)}, "\x00")
		if i, ok := index[key]; ok {
			groups[i].files = append(groups[i].files, m.rel)
			continue
		}
		g.files = []string{m.rel}
		index[key] = len(groups)
		groups = append(groups, g)
	}
	return groups, count, nil
}
