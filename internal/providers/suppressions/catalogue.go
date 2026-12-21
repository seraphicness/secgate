package suppressions

import (
	"fmt"
	"path"
	"regexp"
	"sort"
	"strings"
)

// The catalogue is the list of everything a file of the tree can do to make a security tool look away. It is
// data: one mechanism per entry, each with the tool, where it applies, how the tool itself recognises it,
// what it switches off, what secgate's provider for that tool does about it, and where each of these facts
// comes from. A mechanism is added by adding an entry (inline.go, files.go) and its cases to the tests
// (TestEveryMechanismIsProven refuses an entry without them); nothing else is edited.

// runState says what secgate has to do with a tool.
type runState int

const (
	// notRun: secgate has no provider for the tool and its design plans none. What the tree says to such a
	// tool changes no result of secgate; it is recorded as an inventory.
	notRun runState = iota
	// planned: the design names a provider for the tool (docs/architecture.md §5) and none exists yet. What a
	// future provider will do about a marker is not known, so the marker is taken to be in effect.
	planned
	// wrapped: a provider of secgate runs the tool.
	wrapped
)

// tool is a program the catalogue knows suppressions of.
type tool struct {
	// id is the tool's part of a finding id ("suppression.<id>.<mechanism>").
	id string
	// name is how the tool is written in the text of a finding.
	name string
	run  runState
}

// effect says what becomes of a mechanism when secgate's provider runs the tool.
type effect int

const (
	// unknownEffect is the zero value on purpose: what was not established counts as taking effect.
	unknownEffect effect = iota
	// neutralised: the provider keeps the mechanism from changing a result (cite names the code that does).
	neutralised
	// active: the mechanism changes what the provider reports.
	active
	// notRead: the mechanism is a file, and the provider does not read such a file where this one lies. It is
	// never written in an entry: effectIn derives it from readAt.
	notRead
)

// proofKind is the kind of evidence behind a catalogue entry.
type proofKind string

const (
	// byExperiment: the pinned tool was run with and without the marker (integration_test.go repeats it).
	byExperiment proofKind = "experiment"
	// bySource: the tool's source was read at the version named.
	bySource proofKind = "source"
	// byDocs: the tool's documentation says so; nothing was run and no source was read.
	byDocs proofKind = "documentation"
	// byReasoning: neither of the above; the entry says what it rests on.
	byReasoning proofKind = "reasoning"
)

type proof struct {
	kind proofKind
	ref  string
}

// cite names code of another package of secgate: a file, relative to the repository, and a piece of text in
// it. TestCitationsStillHold reads the file, so that a provider which stops neutralising a mechanism is
// noticed here.
type cite struct {
	file string
	text string
}

type mechKind int

const (
	// inlineLine: a marker inside a file, recognised line by line.
	inlineLine mechKind = iota + 1
	// inlineText: a marker inside a file that may run over several lines, recognised in the whole text.
	inlineText
	// entryFile: a file of the tool's own in which every entry is a suppression.
	entryFile
	// configKey: a setting of a configuration file, named by its path in the document.
	configKey
	// configRest: every setting of a configuration file that no configKey mechanism of the same tool names
	// and that is not listed as harmless. It exists so that a setting the catalogue does not know cannot
	// pass unreported.
	configRest
	// configCheck: something about a configuration file as a whole.
	configCheck
)

// mark is one marker found in a line.
type mark struct {
	start, end int
	// rules is what the marker says it switches off, as written ("" when it does not say).
	rules string
}

// entry is one entry of an entryFile.
type entry struct {
	line  int
	text  string
	rules string
}

// docHit is one setting found in a configuration document.
type docHit struct {
	line  int
	path  string // where it is in the document: "rules.unpinned-uses.ignore[1]"
	rules string
	value *node // nil for a hit that is about a key or about the document
}

// mechanism is one catalogue entry.
type mechanism struct {
	tool string
	// id names the mechanism within the tool.
	id   string
	kind mechKind
	// label names the marker and disables says what it switches off; both are Korean and end up in findings.
	label    string
	disables string
	// startAtNeedle makes the evidence of a line marker begin at its needle, for a rule that takes in what
	// stands before the marker.
	startAtNeedle bool

	// files says which files the mechanism applies to. The zero value is "every file" and is only allowed
	// for markers inside files.
	files fileRule

	// needles are lower-case literals of which at least one occurs, case ignored, in every text the rule
	// accepts. The prefilter looks for them; TestNeedlesCoverTheRules and FuzzNeedles hold the rule to it.
	needles []string
	// fold says that the rule ignores case the way Unicode does (U+017F for "s", U+212A for "k").
	fold bool
	// line is the rule of an inlineLine mechanism, find an alternative to it for a grammar that is no
	// regular expression. text is the rule of an inlineText mechanism.
	line *regexp.Regexp
	find func(line string) []mark
	text *regexp.Regexp
	// rules is the number of the submatch that names the rules a marker switches off (0: none).
	rules int
	// accept, when set, decides from the submatches whether a match is a suppression of security rules.
	accept func(sub []string) bool
	// superset says that the rule accepts more than the tool honours, and how; "" for the tool's own rule.
	superset string

	// entries reads an entryFile.
	entries func(text string) []entry

	// format, paths, foldKeys, when, harmless and check describe configuration mechanisms.
	format   docFormat
	paths    []string
	foldKeys bool
	when     func(n *node) bool
	harmless []string
	check    func(root *node, fold bool) []docHit
	// sensitive says that the value may hold a credential (an allowed secret, a pattern for one): findings
	// then show its shape, never its text.
	sensitive bool

	// deny and honor say what becomes of the mechanism in the two modes of policy.suppressions when the tool
	// is wrapped; cite names the code a "neutralised" rests on.
	deny, honor effect
	cite        cite
	// readAt, for a file of a wrapped tool: the only places at which the provider reads such a file when
	// suppressions are honoured, in lower case. "/name" is a path from the top of the examined tree; anything
	// else is the end of a path, as in fileRule. Empty: wherever the file lies.
	readAt []string
	// despiteExclude says that the mechanism takes effect in a file the configuration excludes: the provider
	// reads it there all the same (the secret checks pass over "exclude"; a fixed location is read directly).
	despiteExclude bool

	proofs []proof
	// parsed holds paths in parsed form (filled by the catalogue).
	parsed [][]pathSeg
	index  int
}

// findingID is the id findings of this mechanism carry.
func (m *mechanism) findingID() string { return "suppression." + m.tool + "." + m.id }

// fileRule says which files a mechanism applies to.
type fileRule struct {
	// tails are patterns for the end of a path, in lower case: ".trivyignore", ".cargo/audit.toml",
	// ".zap/*.tsv". A pattern is compared with the last segments of the path, each segment with path.Match.
	tails []string
	// except are patterns of the same kind for paths the mechanism does not apply to.
	except []string
	// exts are file name extensions, with the dot, in lower case.
	exts []string
	// shebang, when set, also admits a file without an extension whose first line starts with "#!" and
	// contains this word.
	shebang string
}

func (r fileRule) every() bool {
	return len(r.tails) == 0 && len(r.exts) == 0 && r.shebang == ""
}

// tailMatch reports whether the last segments of a lower-case path match a pattern.
func tailMatch(pattern, lowerRel string) bool {
	want := strings.Split(pattern, "/")
	have := strings.Split(lowerRel, "/")
	if len(want) > len(have) {
		return false
	}
	have = have[len(have)-len(want):]
	for i := range want {
		if ok, err := path.Match(want[i], have[i]); err != nil || !ok {
			return false
		}
	}
	return true
}

// match reports whether the rule admits a file. lowerRel is its path in lower case; firstLine returns the
// file's first line and is only called when the rule needs it.
func (r fileRule) match(lowerRel string, firstLine func() string) bool {
	for _, pattern := range r.except {
		if tailMatch(pattern, lowerRel) {
			return false
		}
	}
	if r.every() {
		return true
	}
	for _, pattern := range r.tails {
		if tailMatch(pattern, lowerRel) {
			return true
		}
	}
	ext := path.Ext(lowerRel)
	for _, want := range r.exts {
		if ext == want {
			return true
		}
	}
	if r.shebang != "" && ext == "" && firstLine != nil {
		first := firstLine()
		return strings.HasPrefix(first, "#!") && strings.Contains(first, r.shebang)
	}
	return false
}

// pathSeg is one step of a path into a configuration document.
type pathSeg struct {
	key string // a key of a mapping; "*" for every key
	// each says that the value is taken apart: each item of a sequence is a hit of its own. A value that is
	// no sequence is one hit.
	each bool
}

// parsePath reads "rules.*.ignore[]".
func parsePath(text string) []pathSeg {
	var segs []pathSeg
	for _, part := range strings.Split(text, ".") {
		key, each := strings.CutSuffix(part, "[]")
		segs = append(segs, pathSeg{key: key, each: each})
	}
	return segs
}

// catalogue is the list of mechanisms, indexed for the scan.
type catalogue struct {
	tools map[string]tool
	all   []*mechanism
	// inline are the mechanisms looked for inside every file; named those bound to files of certain names.
	inline []*mechanism
	named  []*mechanism
	// prefilter finds the needles of the inline mechanisms; a mechanism's number in it is its index.
	prefilter *matcher
}

// theCatalogue is built once, when the package is loaded. A malformed entry is a programming error and
// stops the program there, where every test notices.
var theCatalogue = newCatalogue(toolList, inlineMechanisms, fileMechanisms)

var (
	toolIDPattern = regexp.MustCompile(`^[a-z][a-z0-9]*(-[a-z0-9]+)*$`)
	mechIDPattern = regexp.MustCompile(`^[a-z][a-z0-9]*(-[a-z0-9]+)*$`)
)

func newCatalogue(tools []tool, lists ...[]mechanism) *catalogue {
	c := &catalogue{tools: make(map[string]tool, len(tools))}
	for _, t := range tools {
		if !toolIDPattern.MatchString(t.id) || t.name == "" {
			panic("suppressions: malformed tool " + t.id)
		}
		if _, dup := c.tools[t.id]; dup {
			panic("suppressions: tool " + t.id + " listed twice")
		}
		c.tools[t.id] = t
	}
	seen := make(map[string]bool)
	var needles [][]byte
	var owners []int
	for _, list := range lists {
		for i := range list {
			m := &list[i]
			if err := c.admit(m); err != nil {
				panic(fmt.Sprintf("suppressions: mechanism %s.%s: %v", m.tool, m.id, err))
			}
			if seen[m.findingID()] {
				panic("suppressions: mechanism " + m.findingID() + " listed twice")
			}
			seen[m.findingID()] = true
			m.index = len(c.all)
			c.all = append(c.all, m)
			switch m.kind {
			case inlineLine, inlineText:
				c.inline = append(c.inline, m)
				for _, needle := range m.needles {
					spellings := []string{needle}
					if m.fold {
						spellings = foldVariants(needle)
					}
					for _, s := range spellings {
						needles = append(needles, []byte(s))
						owners = append(owners, m.index)
					}
				}
			default:
				c.named = append(c.named, m)
			}
		}
	}
	c.prefilter = newMatcher(needles, owners, len(c.all))
	return c
}

// admit checks one entry and prepares it.
func (c *catalogue) admit(m *mechanism) error {
	t, ok := c.tools[m.tool]
	switch {
	case !ok:
		return fmt.Errorf("unknown tool")
	case !mechIDPattern.MatchString(m.id):
		return fmt.Errorf("malformed id")
	case m.label == "" || m.disables == "":
		return fmt.Errorf("label and disables are required")
	case len(m.proofs) == 0:
		return fmt.Errorf("no evidence named")
	}
	for _, p := range m.proofs {
		if p.ref == "" {
			return fmt.Errorf("evidence without a reference")
		}
	}
	for _, pattern := range append(append([]string{}, m.files.tails...), m.files.except...) {
		if pattern != strings.ToLower(pattern) {
			return fmt.Errorf("file pattern %q is not lower case", pattern)
		}
		for _, seg := range strings.Split(pattern, "/") {
			if _, err := path.Match(seg, ""); err != nil || seg == "" {
				return fmt.Errorf("malformed file pattern %q", pattern)
			}
		}
	}
	if m.deny == notRead || m.honor == notRead {
		return fmt.Errorf("\"notRead\" is derived, not stated")
	}
	if len(m.readAt) > 0 && (t.run != wrapped || m.honor != active || len(m.files.tails) == 0) {
		return fmt.Errorf("readAt belongs to a file that a wrapped tool honours")
	}
	if t.run == wrapped {
		if m.deny == unknownEffect || m.honor == unknownEffect {
			return fmt.Errorf("the effect under a wrapped tool must be stated")
		}
		if (m.deny == neutralised || m.honor == neutralised) && (m.cite.file == "" || m.cite.text == "") {
			return fmt.Errorf("\"neutralised\" needs the code that does it")
		}
	} else if m.deny != unknownEffect || m.honor != unknownEffect || m.cite.file != "" {
		return fmt.Errorf("an effect can only be stated for a tool secgate runs")
	}
	switch m.kind {
	case inlineLine, inlineText:
		if len(m.needles) == 0 {
			return fmt.Errorf("a marker needs needles")
		}
		for _, needle := range m.needles {
			if needle == "" || needle != strings.ToLower(needle) {
				return fmt.Errorf("needle %q must be lower case and not empty", needle)
			}
		}
		rules := 0
		if m.line != nil {
			rules++
		}
		if m.find != nil {
			rules++
		}
		if m.text != nil {
			rules++
		}
		if rules != 1 || (m.kind == inlineText) != (m.text != nil) {
			return fmt.Errorf("exactly one rule of the right kind is required")
		}
		if len(m.files.tails) > 0 {
			return fmt.Errorf("a marker is bound to files by extension, not by name")
		}
	case entryFile:
		if m.entries == nil || len(m.files.tails) == 0 {
			return fmt.Errorf("an entry file needs a reader and file names")
		}
	case configKey, configRest, configCheck:
		if m.format == 0 || len(m.files.tails) == 0 {
			return fmt.Errorf("a configuration mechanism needs a format and file names")
		}
		if (m.kind == configKey) != (len(m.paths) > 0) || (m.kind == configCheck) != (m.check != nil) {
			return fmt.Errorf("paths belong to configKey and check to configCheck")
		}
		for _, p := range m.paths {
			m.parsed = append(m.parsed, parsePath(p))
		}
	default:
		return fmt.Errorf("unknown kind")
	}
	return nil
}

// effectIn returns what becomes of the mechanism, found in the file lowerRel, in a mode of
// policy.suppressions.
func (c *catalogue) effectIn(m *mechanism, honor bool, lowerRel string) (runState, effect) {
	t := c.tools[m.tool]
	if t.run != wrapped {
		return t.run, unknownEffect
	}
	if !honor {
		return t.run, m.deny
	}
	if m.honor == active && len(m.readAt) > 0 && !m.readHere(lowerRel) {
		return t.run, notRead
	}
	return t.run, m.honor
}

// readHere reports whether the provider reads the mechanism's file at this place.
func (m *mechanism) readHere(lowerRel string) bool {
	for _, place := range m.readAt {
		if top, ok := strings.CutPrefix(place, "/"); ok {
			if lowerRel == top {
				return true
			}
		} else if tailMatch(place, lowerRel) {
			return true
		}
	}
	return false
}

// namedFor returns the mechanisms bound to a file by its name, in catalogue order.
func (c *catalogue) namedFor(lowerRel string) []*mechanism {
	var out []*mechanism
	for _, m := range c.named {
		if m.files.match(lowerRel, nil) {
			out = append(out, m)
		}
	}
	return out
}

// find returns the marks of an inlineLine mechanism in one line.
func (m *mechanism) marks(line string, limit int) []mark {
	if m.find != nil {
		found := m.find(line)
		if len(found) > limit {
			found = found[:limit]
		}
		return found
	}
	var out []mark
	for _, loc := range m.line.FindAllStringSubmatchIndex(line, limit) {
		if mk, ok := m.markOf(line, loc); ok {
			out = append(out, mk)
		}
	}
	return out
}

// markOf turns a match into a mark, asking accept when the mechanism has one.
func (m *mechanism) markOf(text string, loc []int) (mark, bool) {
	if m.accept != nil {
		sub := make([]string, len(loc)/2)
		for i := range sub {
			if loc[2*i] >= 0 {
				sub[i] = text[loc[2*i]:loc[2*i+1]]
			}
		}
		if !m.accept(sub) {
			return mark{}, false
		}
	}
	mk := mark{start: loc[0], end: loc[1]}
	if m.rules > 0 && 2*m.rules+1 < len(loc) && loc[2*m.rules] >= 0 {
		mk.rules = text[loc[2*m.rules]:loc[2*m.rules+1]]
	}
	return mk, true
}

// hits returns the settings a configKey mechanism names in a document.
func (m *mechanism) hits(root *node) []docHit {
	var out []docHit
	for _, segs := range m.parsed {
		walkPath(root, segs, m.foldKeys, "", "", func(h docHit) {
			if m.when == nil || h.value == nil || m.when(h.value) {
				out = append(out, h)
			}
		})
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].line < out[j].line })
	return out
}

// walkPath calls visit for every value of the document that the path names. wild is the key the last "*"
// stood for.
func walkPath(n *node, segs []pathSeg, fold bool, at, wild string, visit func(docHit)) {
	if len(segs) == 0 || n == nil || n.kind != mapNode {
		return
	}
	seg := segs[0]
	for i, key := range n.keys {
		if seg.key != "*" && key != seg.key && !(fold && strings.EqualFold(key, seg.key)) {
			continue
		}
		here, star := joinPath(at, key), wild
		if seg.key == "*" {
			star = key
		}
		value := n.vals[i]
		var values []*node
		var places []string
		if seg.each && value.kind == seqNode {
			for j, item := range value.items {
				values = append(values, item)
				places = append(places, fmt.Sprintf("%s[%d]", here, j))
			}
		} else {
			values, places = []*node{value}, []string{here}
		}
		for j, v := range values {
			if len(segs) > 1 {
				walkPath(v, segs[1:], fold, places[j], star, visit)
				continue
			}
			line := v.line
			if line == 0 || !seg.each {
				line = n.keyLines[i]
			}
			visit(docHit{line: line, path: places[j], rules: rulesOf(v, star), value: v})
		}
	}
}

func joinPath(at, key string) string {
	if at == "" {
		return key
	}
	return at + "." + key
}

// rulesOf says what a hit switches off, where the document says it in a way that needs no knowledge of the
// tool: a scalar item is its own name, a mapping may carry an "id", and otherwise the key a "*" stood for.
func rulesOf(v *node, wild string) string {
	switch v.kind {
	case scalarNode:
		if wild != "" {
			return wild
		}
		return v.text
	case mapNode:
		for _, name := range []string{"id", "ID", "Id"} {
			if id, _, ok := v.get(name, false); ok && id.kind == scalarNode {
				return id.text
			}
		}
	}
	return wild
}

// covers reports whether one of the patterns names the setting at keys, or a setting above it.
func covers(patterns [][]pathSeg, keys []string, fold bool) bool {
	for _, segs := range patterns {
		if len(segs) > len(keys) {
			continue
		}
		ok := true
		for i, seg := range segs {
			if seg.key != "*" && seg.key != keys[i] && !(fold && strings.EqualFold(seg.key, keys[i])) {
				ok = false
				break
			}
		}
		if ok {
			return true
		}
	}
	return false
}

// rest returns the settings of a document that none of the known patterns covers: every value that is not
// a mapping, by the keys that lead to it.
func rest(root *node, known [][]pathSeg, fold bool) []docHit {
	var out []docHit
	var walk func(n *node, keys []string, line int)
	walk = func(n *node, keys []string, line int) {
		if len(keys) > 0 && covers(known, keys, fold) {
			return
		}
		if n.kind == mapNode && len(keys) < maxDocDepth {
			for i, key := range n.keys {
				walk(n.vals[i], append(keys[:len(keys):len(keys)], key), n.keyLines[i])
			}
			if len(n.keys) > 0 || len(keys) == 0 {
				return
			}
		}
		out = append(out, docHit{line: line, path: strings.Join(keys, "."), value: n})
	}
	if root.kind != mapNode {
		// A document that is no mapping has no settings to name; it is reported as one.
		return []docHit{{line: root.line, path: "(문서 전체)", value: root}}
	}
	walk(root, nil, root.line)
	return out
}
