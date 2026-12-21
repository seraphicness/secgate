package dependabot

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"

	"go.yaml.in/yaml/v3"
)

// Bounds on what is read of a configuration file. A file beyond one of them is not evaluated, and the result
// says so (gap.config-unread).
const (
	// maxConfigBytes is the largest configuration file that is read. The documented format has no use for
	// more: a configuration with a hundred entries is a few thousand bytes.
	maxConfigBytes = 1 << 20
	// maxDepth is how deeply values may be nested. The documented format needs five levels.
	maxDepth = 24
	// maxNodes is how many YAML nodes a file may hold.
	maxNodes = 50_000
	// maxSteps bounds the work of evaluating one file. Aliases let a small file stand for a huge one; every
	// value looked at counts, however it was reached.
	maxSteps = 400_000
	// maxProblems bounds how many problems of one file are listed one by one.
	maxProblems = 60
)

// problem is something about the configuration file that becomes a finding.
type problem struct {
	// rule is the id of the finding.
	rule string
	// where is the place in the document, written as a path of keys ("updates[2].schedule.interval"); empty
	// for the file as a whole.
	where string
	line  int
	// key keeps findings of one rule at one place apart.
	key string
	// what says what is wrong, in sentences for the description of the finding.
	what string
	// more is set on the problem that stands for the problems of its rule that are not listed one by one.
	more int
}

// config is a configuration file as far as secgate evaluates it.
type config struct {
	// file is the path of the file in the tree.
	file    string
	entries []*entry
	// groups are the names defined under multi-ecosystem-groups.
	groups map[string]bool
	// registries are the names defined under the top-level registries key; registriesLine is where the file
	// first defines or uses one (0 when it does neither).
	registries     map[string]bool
	registriesLine int
}

// entry is one item of updates.
type entry struct {
	index int
	line  int
	// ecosystem is the value of package-ecosystem as written, and known whether the catalogue has it.
	ecosystem string
	known     *ecosystem
	dirs      []dirSpec
	// targetBranch is set when the entry names a branch: it then describes that branch, not the default one.
	targetBranch string
	hasTarget    bool
	// excludePaths are the patterns of exclude-paths; excludeUnread is set when the key is there and its
	// value is not a list of strings.
	excludePaths  []string
	excludeUnread bool
	excludeLine   int
	// limit is open-pull-requests-limit when it is written as a whole number.
	limit     *int
	limitLine int
	ignore    []depRule
	allow     []depRule
	// allowLine is the line of the allow key; allowSet says that the key is there and holds a list, allowEmpty
	// that the list has no items.
	allowLine  int
	allowSet   bool
	allowEmpty bool
	group      string
	// registries are the registries the entry names.
	registries []string
}

// dirSpec is one folder an entry names, by directory or as an item of directories.
type dirSpec struct {
	raw  string
	line int
	// list says that the value is an item of directories, where patterns are expanded; a directory is always
	// taken as it is written.
	list bool
}

// depRule is one item of ignore or of allow.
type depRule struct {
	line int
	// name is dependency-name; hasName says that the key is there.
	name    string
	hasName bool
	// versions says that the rule names versions; updateTypes are its update-types; depType its
	// dependency-type.
	versions    bool
	updateTypes []string
	depType     string
}

// The keys of the documented format, level by level, from the options reference (read on 2026-12-21). A key
// that is not in the table of its level is not part of the documented format.
var (
	topKeys = keySet("version", "updates", "registries", "enable-beta-ecosystems", "multi-ecosystem-groups")
	// entryKeys: every second-level heading of the options reference that is an option of an updates entry,
	// and "patterns" and "multi-ecosystem-group" from its section on multi-ecosystem groups.
	entryKeys = keySet("package-ecosystem", "directory", "directories", "schedule", "allow", "assignees",
		"commit-message", "cooldown", "exclude-paths", "groups", "ignore", "insecure-external-code-execution",
		"labels", "milestone", "multi-ecosystem-group", "open-pull-requests-limit", "patterns",
		"pull-request-branch-name", "rebase-strategy", "registries", "target-branch", "vendor",
		"versioning-strategy")
	scheduleKeys = keySet("interval", "day", "time", "timezone", "cronjob")
	allowKeys    = keySet("dependency-name", "dependency-type", "update-types")
	ignoreKeys   = keySet("dependency-name", "versions", "update-types")
	commitKeys   = keySet("prefix", "prefix-development", "include")
	cooldownKeys = keySet("default-days", "semver-major-days", "semver-minor-days", "semver-patch-days", "include", "exclude")
	branchKeys   = keySet("separator", "prefix", "max-length", "word-separator", "branch-name-case", "template")
	groupKeys    = keySet("applies-to", "dependency-type", "exclude-patterns", "group-by", "patterns", "update-types")

	// schemaOnlyEntryKeys are keys of an updates entry that the schema published by SchemaStore has and the
	// options reference has not. Which of the two is right cannot be decided here: such a key is reported as
	// a gap, not as a mistake.
	schemaOnlyEntryKeys = keySet("name")

	intervals       = keySet("daily", "weekly", "monthly", "quarterly", "semiannually", "yearly", "cron")
	days            = keySet("monday", "tuesday", "wednesday", "thursday", "friday", "saturday", "sunday")
	strategies      = keySet("auto", "increase", "increase-if-necessary", "lockfile-only", "widen")
	dependencyTypes = keySet("direct", "indirect", "all", "production", "development")
	updateTypes     = keySet("version-update:semver-major", "version-update:semver-minor", "version-update:semver-patch")
)

// numberIs reports whether a scalar that YAML reads as a whole number — in any of its spellings: a sign,
// another base, underscores between the digits — has the value want.
func numberIs(value string, want int64) bool {
	parsed, err := strconv.ParseInt(strings.ReplaceAll(value, "_", ""), 0, 64)
	return err == nil && parsed == want
}

func keySet(keys ...string) map[string]bool {
	set := make(map[string]bool, len(keys))
	for _, k := range keys {
		set[k] = true
	}
	return set
}

// yaml11Bool reports whether a plain word is one that a YAML 1.1 parser reads as true or false where YAML 1.2
// reads text ("yes", "No", "ON"; and "true" and "false" in a mix of cases, which this package's own parser
// leaves as text). Which reading GitHub applies is not documented; a value that is one of them is taken for
// the boolean it would be.
func yaml11Bool(value string) bool {
	switch strings.ToLower(value) {
	case "yes", "no", "on", "off", "true", "false":
		return true
	}
	return false
}

var wholeNumber = regexp.MustCompile(`^(0|[1-9][0-9]{0,8})$`)

// reader evaluates one configuration file.
type reader struct {
	problems []problem
	// dropped counts, by rule, the problems beyond maxProblems.
	dropped map[string]int
	steps   int
	// spent is set when the bound on work was reached: what was read until then is not used.
	spent bool
}

func (r *reader) add(rule, where string, line int, key, what string) {
	if len(r.problems) >= maxProblems {
		if r.dropped == nil {
			r.dropped = map[string]int{}
		}
		r.dropped[rule]++
		return
	}
	r.problems = append(r.problems, problem{rule: rule, where: where, line: line, key: key, what: what})
}

func (r *reader) invalid(where string, line int, key, what string) {
	r.add(ruleInvalid, where, line, key, what)
}

// step counts one value looked at and reports whether work may go on.
func (r *reader) step() bool {
	r.steps++
	if r.steps > maxSteps {
		r.spent = true
	}
	return !r.spent
}

// resolve follows aliases to the value they stand for.
func (r *reader) resolve(n *yaml.Node) *yaml.Node {
	for hops := 0; n != nil && n.Kind == yaml.AliasNode; hops++ {
		if hops > 8 || !r.step() {
			return nil
		}
		n = n.Alias
	}
	return n
}

// pair is one key of a mapping with its value.
type pair struct {
	key   string
	line  int
	value *yaml.Node
}

// pairs lists the keys of a mapping. A merge key ("<<") adds the keys of the mappings it names that the
// mapping does not have itself, as YAML 1.1 defines it.
func (r *reader) pairs(n *yaml.Node) []pair {
	var out []pair
	have := make(map[string]bool)
	var merged []*yaml.Node
	for i := 0; i+1 < len(n.Content); i += 2 {
		if !r.step() {
			return nil
		}
		k, v := n.Content[i], n.Content[i+1]
		if k.Kind == yaml.ScalarNode && k.Tag == "!!merge" {
			merged = append(merged, v)
			continue
		}
		if k.Kind != yaml.ScalarNode {
			continue
		}
		have[k.Value] = true
		out = append(out, pair{key: k.Value, line: k.Line, value: v})
	}
	for _, m := range merged {
		m = r.resolve(m)
		if m == nil {
			continue
		}
		sources := []*yaml.Node{m}
		if m.Kind == yaml.SequenceNode {
			sources = m.Content
		}
		for _, source := range sources {
			source = r.resolve(source)
			if source == nil || source.Kind != yaml.MappingNode {
				continue
			}
			for i := 0; i+1 < len(source.Content); i += 2 {
				if !r.step() {
					return nil
				}
				k := source.Content[i]
				if k.Kind != yaml.ScalarNode || k.Tag == "!!merge" || have[k.Value] {
					continue
				}
				have[k.Value] = true
				out = append(out, pair{key: k.Value, line: k.Line, value: source.Content[i+1]})
			}
		}
	}
	return out
}

// items lists the items of a sequence, with aliases followed.
func (r *reader) items(n *yaml.Node) []*yaml.Node {
	out := make([]*yaml.Node, 0, len(n.Content))
	for _, item := range n.Content {
		if !r.step() {
			return nil
		}
		out = append(out, r.resolve(item))
	}
	return out
}

// text returns a scalar as written. ok is false for anything that is not a scalar with a value: a mapping, a
// list, or nothing at all (the key without a value, "~", "null").
func text(n *yaml.Node) (string, bool) {
	if n == nil || n.Kind != yaml.ScalarNode || n.ShortTag() == "!!null" {
		return "", false
	}
	return n.Value, true
}

// word returns a scalar that has to be text: a folder, a branch, an ecosystem. A plain scalar that a YAML parser
// reads as something else is reported — to a YAML 1.1 parser such as the one of dependabot-core 010 is the
// number 8, no is false and 1.0 a number (testdata/ruby/yaml.tsv). What GitHub makes of such a value is not
// documented; secgate goes on with the text as written.
func (r *reader) word(where string, line int, n *yaml.Node) (string, bool) {
	value, ok := text(n)
	if ok && (n.ShortTag() != "!!str" || (n.Style == 0 && yaml11Bool(value))) {
		r.add(gapAmbiguous, where, line, "untyped", "값 "+quoted(value)+" 이 따옴표 없이 적혀 있어서, YAML 해석기에 따라 글자가 아니라 숫자·참거짓·날짜로 읽혀요 (예: 010 은 8, no 는 false). GitHub 가 이 값을 어떻게 읽는지는 문서에 없어요. secgate 는 적힌 글자 그대로 보고 판단했어요.")
	}
	return value, ok
}

// kindWord names what a value is, for a message.
func kindWord(n *yaml.Node) string {
	switch {
	case n == nil:
		return "값 없음"
	case n.Kind == yaml.MappingNode:
		return "매핑"
	case n.Kind == yaml.SequenceNode:
		return "목록"
	case n.Kind == yaml.ScalarNode && n.ShortTag() == "!!null":
		return "빈 값"
	case n.Kind == yaml.ScalarNode:
		return "값 하나"
	}
	return "알 수 없는 값"
}

// unread makes the outcome of a file that could not be evaluated.
func unread(key, what string, line int) (*config, []problem) {
	return nil, []problem{{rule: gapUnread, key: key, line: line, what: what}}
}

// readConfig evaluates the bytes of a configuration file. It returns the configuration — nil when nothing of
// the file can be relied on — and what it found wrong or could not decide.
func readConfig(file string, data []byte) (*config, []problem) {
	switch {
	case len(data) > maxConfigBytes:
		return unread("size", fmt.Sprintf("파일이 %d바이트로, secgate 가 설정 파일로 읽는 한도(%d바이트)를 넘어요.", len(data), maxConfigBytes), 0)
	case !utf8.Valid(data):
		return unread("encoding", "파일이 UTF-8 텍스트가 아니에요 (UTF-16 으로 저장됐거나 깨진 바이트가 있어요).", 0)
	case bytes.HasPrefix(data, []byte("\xEF\xBB\xBF")):
		return unread("bom", "파일이 바이트 순서 표시(BOM)로 시작해요. GitHub 가 이런 파일을 어떻게 읽는지는 문서에 없고, 공개된 dependabot-core 의 해석기(Ruby Psych)로 시험했을 때는 내용 일부를 잃었어요.", 1)
	case bytes.IndexByte(data, 0) >= 0:
		return unread("encoding", "파일에 NUL 바이트가 있어요. 텍스트 파일이 아니에요.", 0)
	}

	dec := yaml.NewDecoder(bytes.NewReader(data))
	var doc yaml.Node
	if err := dec.Decode(&doc); err != nil {
		if errors.Is(err, io.EOF) {
			// Nothing but white space and comments.
			return &config{file: file}, []problem{{rule: ruleInvalid, key: "empty", what: "파일에 내용이 없어요. 필수 키 `version` 과 `updates` 가 없어요."}}
		}
		return unread("syntax", "secgate 의 YAML 해석기가 이 파일을 읽지 못했어요 ("+shown(err.Error())+"). GitHub 도 읽지 못한다면 이 설정은 적용되지 않아요.", 0)
	}
	var second yaml.Node
	if err := dec.Decode(&second); err == nil || !errors.Is(err, io.EOF) {
		return unread("documents", "파일에 YAML 문서가 둘 이상 있어요 (`---` 로 나뉘어 있어요). GitHub 가 어느 문서를 쓰는지는 문서에 없어요 — 공개된 dependabot-core 의 해석기는 첫 문서만 읽어요.", 0)
	}

	shape, err := survey(&doc)
	if err != nil {
		return unread(err.key, err.what, err.line)
	}
	r := &reader{}
	if shape.aliasLine > 0 {
		r.add(gapAmbiguous, "", shape.aliasLine, "alias", "파일이 YAML 별칭(`*이름`)"+shape.mergeWord()+"을 써요. GitHub 가 이를 풀어서 읽는지는 문서에 없어요 — 공개된 dependabot-core 의 해석기(YAML.safe_load)는 별칭이 있는 파일을 거부해요. secgate 는 별칭을 풀어서 읽은 결과로 아래 항목들을 판단했어요.")
	}
	root := &doc
	if root.Kind == yaml.DocumentNode {
		if len(root.Content) != 1 {
			return unread("syntax", "YAML 문서의 모양을 알 수 없어요.", 0)
		}
		root = root.Content[0]
	}
	cfg := r.top(file, r.resolve(root))
	if r.spent {
		return unread("work", "파일을 풀어 읽는 데 드는 작업량이 한도를 넘었어요. 별칭(`*이름`)이 큰 값을 여러 번 가리키고 있을 수 있어요.", 0)
	}
	for _, rule := range sortedKeys(r.dropped) {
		r.problems = append(r.problems, problem{rule: rule, key: "overflow", more: r.dropped[rule]})
	}
	return cfg, r.problems
}

// shape is what a first walk over the document found.
type shape struct {
	aliasLine int
	merge     bool
}

// alias notes an alias or a merge key; the one nearest the top of the file is kept.
func (s *shape) alias(line int) {
	if s.aliasLine == 0 || line < s.aliasLine {
		s.aliasLine = line
	}
}

func (s shape) mergeWord() string {
	if s.merge {
		return "과 병합 키(`<<`)"
	}
	return ""
}

type unreadable struct {
	key, what string
	line      int
}

// survey walks the document once without following aliases. It refuses what cannot be evaluated without
// guessing: a key that is written twice in one mapping, a key that is not a plain value, nesting or size
// beyond the bounds.
func survey(doc *yaml.Node) (shape, *unreadable) {
	var s shape
	type frame struct {
		n     *yaml.Node
		depth int
	}
	stack := []frame{{doc, 0}}
	nodes := 0
	for len(stack) > 0 {
		f := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		nodes++
		if nodes > maxNodes {
			return s, &unreadable{key: "nodes", what: fmt.Sprintf("파일에 값이 너무 많아요 (한도 %d개).", maxNodes)}
		}
		if f.depth > maxDepth {
			return s, &unreadable{key: "depth", line: f.n.Line, what: fmt.Sprintf("값이 너무 깊이 중첩돼 있어요 (한도 %d단계).", maxDepth)}
		}
		switch f.n.Kind {
		case yaml.AliasNode:
			s.alias(f.n.Line)
			continue
		case yaml.MappingNode:
			seen := make(map[string]bool, len(f.n.Content)/2)
			for i := 0; i+1 < len(f.n.Content); i += 2 {
				k := f.n.Content[i]
				switch {
				case k.Kind != yaml.ScalarNode:
					return s, &unreadable{key: "key", line: k.Line, what: "매핑의 키가 값 하나가 아니에요 (목록이나 매핑을 키로 썼어요). 문서에 정해진 형식에는 그런 키가 없어요."}
				case k.Tag == "!!merge":
					s.merge = true
					s.alias(k.Line)
				case seen[k.Value]:
					return s, &unreadable{key: "duplicate", line: k.Line, what: "같은 매핑 안에 키 `" + shown(k.Value) + "` 가 두 번 나와요. YAML 에서는 허용되지 않는 모양이고, 어느 값이 쓰이는지는 해석기마다 달라요 (공개된 dependabot-core 의 해석기는 뒤에 나온 값을 써요). GitHub 가 어느 값을 쓰는지 확인할 수 없어서 secgate 는 이 파일을 판단하지 않았어요."}
				default:
					seen[k.Value] = true
				}
			}
		}
		for _, child := range f.n.Content {
			stack = append(stack, frame{child, f.depth + 1})
		}
	}
	return s, nil
}

// unknownKeys reports the keys of a mapping that the documented format does not have at this level.
func (r *reader) unknownKeys(where string, list []pair, known, schemaOnly map[string]bool) {
	for _, p := range list {
		switch {
		case known[p.key]:
		case schemaOnly[p.key]:
			r.add(gapAmbiguous, join(where, shown(p.key)), p.line, "schema-only", "키 `"+shown(p.key)+"` 는 GitHub 문서의 옵션 목록에는 없고 SchemaStore 가 공개한 스키마에는 있어요. 두 자료가 달라서 GitHub 가 이 키를 받아들이는지 secgate 는 판단하지 못했어요.")
		default:
			r.invalid(join(where, shown(p.key)), p.line, "unknown-key", "키 `"+shown(p.key)+"` 는 문서에 정해진 형식에 없어요 (이 자리에 쓸 수 있는 키: "+strings.Join(sortedKeys(known), ", ")+").")
		}
	}
}

func join(where, key string) string {
	if where == "" {
		return key
	}
	return where + "." + key
}

// top reads the mapping at the top of the document.
func (r *reader) top(file string, root *yaml.Node) *config {
	cfg := &config{file: file, groups: map[string]bool{}, registries: map[string]bool{}}
	if root == nil || root.Kind != yaml.MappingNode {
		r.invalid("", lineOf(root), "shape", "파일의 맨 위가 매핑이 아니라 "+kindWord(root)+"이에요. 문서에 정해진 형식은 `version` 과 `updates` 키를 가진 매핑이에요.")
		return cfg
	}
	list := r.pairs(root)
	r.unknownKeys("", list, topKeys, nil)
	var version, updates *pair
	for i := range list {
		p := &list[i]
		switch p.key {
		case "version":
			version = p
		case "updates":
			updates = p
		case "multi-ecosystem-groups":
			r.names("multi-ecosystem-groups", p, cfg.groups)
		case "registries":
			cfg.registriesLine = p.line
			r.names("registries", p, cfg.registries)
		}
	}

	// "version — Dependabot configuration syntax to use. Always: 2." (options reference, "Required keys")
	switch {
	case version == nil:
		r.invalid("version", root.Line, "missing", "필수 키 `version` 이 없어요. 문서에 따르면 값은 항상 2예요.")
	default:
		v := r.resolve(version.value)
		value, ok := text(v)
		switch {
		case ok && v.ShortTag() == "!!int" && value == "2":
		case ok && v.ShortTag() == "!!int" && numberIs(value, 2):
			r.add(gapAmbiguous, "version", version.line, "type", "`version` 이 2가 아니라 "+shown(value)+" 로 적혀 있어요 (값으로는 2와 같은, 다른 표기예요). 문서는 값이 2라고만 하고, GitHub 가 이 표기를 받아들이는지는 알 수 없어요.")
		case ok && v.ShortTag() == "!!int":
			r.invalid("version", version.line, "value", "`version` 의 값이 "+shown(value)+" 이에요. 문서에 따르면 값은 항상 2예요.")
		case ok && (value == "2" || value == "2.0"):
			r.add(gapAmbiguous, "version", version.line, "type", "`version` 이 정수 2가 아니라 "+shown(v.ShortTag())+" 형식의 "+shown(value)+" 로 적혀 있어요. 문서는 값이 2라고만 하고, GitHub 가 이 표기를 받아들이는지는 알 수 없어요.")
		default:
			r.invalid("version", version.line, "value", "`version` 의 값이 2가 아니에요 ("+kindWord(v)+"). 문서에 따르면 값은 항상 2예요.")
		}
	}

	// "updates — Section where you define each package-ecosystem to update."
	switch {
	case updates == nil:
		r.invalid("updates", root.Line, "missing", "필수 키 `updates` 가 없어요.")
	default:
		u := r.resolve(updates.value)
		if u == nil || u.Kind != yaml.SequenceNode {
			r.invalid("updates", updates.line, "shape", "`updates` 가 목록이 아니라 "+kindWord(u)+"이에요. 문서에 정해진 형식은 `package-ecosystem` 항목의 목록이에요.")
			break
		}
		for i, item := range r.items(u) {
			where := "updates[" + strconv.Itoa(i) + "]"
			if item == nil || item.Kind != yaml.MappingNode {
				r.invalid(where, lineOf(item), "shape", "`updates` 의 항목이 매핑이 아니라 "+kindWord(item)+"이에요.")
				continue
			}
			cfg.entries = append(cfg.entries, r.entry(cfg, i, where, item))
		}
	}
	r.references(cfg)
	r.overlaps(cfg)
	return cfg
}

// names collects the keys of a top-level mapping of named things.
func (r *reader) names(where string, p *pair, into map[string]bool) {
	n := r.resolve(p.value)
	if n == nil || n.Kind != yaml.MappingNode {
		r.invalid(where, p.line, "shape", "`"+where+"` 가 이름별 매핑이 아니라 "+kindWord(n)+"이에요.")
		return
	}
	for _, named := range r.pairs(n) {
		into[named.key] = true
		if v := r.resolve(named.value); v == nil || v.Kind != yaml.MappingNode {
			r.invalid(where, named.line, "shape:"+named.key, "`"+where+"` 의 항목 `"+shown(named.key)+"` 가 매핑이 아니라 "+kindWord(v)+"이에요.")
		}
	}
}

// entry reads one item of updates.
func (r *reader) entry(cfg *config, index int, where string, n *yaml.Node) *entry {
	e := &entry{index: index, line: n.Line}
	list := r.pairs(n)
	r.unknownKeys(where, list, entryKeys, schemaOnlyEntryKeys)
	get := func(key string) *pair {
		for i := range list {
			if list[i].key == key {
				return &list[i]
			}
		}
		return nil
	}

	// package-ecosystem: "Required option."
	if p := get("package-ecosystem"); p == nil {
		r.invalid(join(where, "package-ecosystem"), e.line, "missing", "필수 키 `package-ecosystem` 이 없어요.")
	} else if value, ok := r.word(join(where, "package-ecosystem"), p.line, r.resolve(p.value)); !ok || value == "" {
		r.invalid(join(where, "package-ecosystem"), p.line, "shape", "`package-ecosystem` 에 값이 없어요.")
	} else {
		e.ecosystem = value
		if eco, known := byValue(value); known {
			e.known = eco
		} else {
			r.add(gapEcosystem, join(where, "package-ecosystem"), p.line, value, "")
		}
	}

	// directories or directory: "Required option."
	dir, dirs := get("directory"), get("directories")
	if dir != nil {
		if value, ok := r.word(join(where, "directory"), dir.line, r.resolve(dir.value)); ok {
			e.dirs = append(e.dirs, dirSpec{raw: value, line: dir.line})
		} else {
			r.invalid(join(where, "directory"), dir.line, "shape", "`directory` 가 폴더 하나를 적은 값이 아니라 "+kindWord(r.resolve(dir.value))+"이에요. 폴더 여러 개는 `directories` 에 목록으로 적어요.")
		}
	}
	if dirs != nil {
		n := r.resolve(dirs.value)
		if n == nil || n.Kind != yaml.SequenceNode {
			r.invalid(join(where, "directories"), dirs.line, "shape", "`directories` 가 목록이 아니라 "+kindWord(n)+"이에요. 폴더 하나는 `directory` 에 적어요.")
		} else {
			for _, item := range r.items(n) {
				if value, ok := r.word(join(where, "directories"), lineOf(item), item); ok {
					e.dirs = append(e.dirs, dirSpec{raw: value, line: item.Line, list: true})
				} else {
					r.invalid(join(where, "directories"), lineOf(item), "item", "`directories` 의 항목이 폴더를 적은 값이 아니라 "+kindWord(item)+"이에요.")
				}
			}
		}
	}
	switch {
	case dir == nil && dirs == nil:
		r.invalid(join(where, "directory"), e.line, "missing", "`directory` 도 `directories` 도 없어요. 둘 중 하나는 필수예요 — 이 정보가 없으면 Dependabot 은 버전 업데이트 PR을 만들 수 없어요.")
	case dir != nil && dirs != nil:
		r.add(gapAmbiguous, join(where, "directories"), dirs.line, "both", "한 항목에 `directory` 와 `directories` 가 함께 있어요. 문서는 둘 중 하나를 쓰라고만 하고, 함께 쓰면 어떻게 되는지는 적혀 있지 않아요 (SchemaStore 의 스키마는 허용하지 않아요). secgate 는 두 곳에 적힌 폴더를 모두 이 항목의 대상으로 보고 판단했어요.")
	case len(e.dirs) == 0 && dirs != nil && dir == nil:
		if n := r.resolve(dirs.value); n != nil && n.Kind == yaml.SequenceNode && len(n.Content) == 0 {
			r.invalid(join(where, "directories"), dirs.line, "empty", "`directories` 목록이 비어 있어요. 매니페스트가 있는 폴더를 하나 이상 적어야 해요.")
		}
	}

	if p := get("multi-ecosystem-group"); p != nil {
		if value, ok := text(r.resolve(p.value)); ok && value != "" {
			e.group = value
			// "The patterns key is defined for each ecosystem (required when using multi-ecosystem-group)."
			if get("patterns") == nil {
				r.invalid(join(where, "patterns"), p.line, "missing", "`multi-ecosystem-group` 을 쓰는 항목에는 `patterns` 가 필수인데 없어요.")
			}
		} else {
			r.invalid(join(where, "multi-ecosystem-group"), p.line, "shape", "`multi-ecosystem-group` 에 그룹 이름이 없어요.")
		}
	}
	r.schedule(where, e, get("schedule"))

	if p := get("target-branch"); p != nil {
		e.hasTarget = true
		if value, ok := r.word(join(where, "target-branch"), p.line, r.resolve(p.value)); ok && value != "" {
			e.targetBranch = value
		} else {
			r.invalid(join(where, "target-branch"), p.line, "shape", "`target-branch` 에 브랜치 이름이 없어요.")
		}
	}
	if p := get("exclude-paths"); p != nil {
		e.excludeLine = p.line
		n := r.resolve(p.value)
		if n == nil || n.Kind != yaml.SequenceNode {
			e.excludeUnread = true
			r.invalid(join(where, "exclude-paths"), p.line, "shape", "`exclude-paths` 가 목록이 아니라 "+kindWord(n)+"이에요. 문서에 정해진 형식은 글로브 패턴의 목록이에요.")
		} else {
			for _, item := range r.items(n) {
				if value, ok := text(item); ok {
					e.excludePaths = append(e.excludePaths, value)
				} else {
					e.excludeUnread = true
					r.invalid(join(where, "exclude-paths"), lineOf(item), "item", "`exclude-paths` 의 항목이 패턴을 적은 값이 아니라 "+kindWord(item)+"이에요.")
				}
			}
		}
	}
	// "Dependabot opens pull requests up to the defined integer value."
	if p := get("open-pull-requests-limit"); p != nil {
		v := r.resolve(p.value)
		value, ok := text(v)
		if ok && v.ShortTag() == "!!int" && wholeNumber.MatchString(value) {
			limit, _ := strconv.Atoi(value)
			e.limit, e.limitLine = &limit, p.line
		} else if ok && v.ShortTag() == "!!int" {
			// Another spelling of a number (a sign, another base). What matters here is whether it is zero.
			if numberIs(value, 0) {
				zero := 0
				e.limit, e.limitLine = &zero, p.line
			}
		} else {
			r.invalid(join(where, "open-pull-requests-limit"), p.line, "shape", "`open-pull-requests-limit` 가 정수가 아니에요 ("+kindWord(v)+"). 문서에 정해진 값은 정수예요.")
		}
	}
	// "Supported values: true or false"
	if p := get("vendor"); p != nil {
		v := r.resolve(p.value)
		if value, ok := text(v); !ok || (v.ShortTag() != "!!bool" && !yaml11Bool(value)) {
			r.invalid(join(where, "vendor"), p.line, "shape", "`vendor` 의 값이 true 나 false 가 아니에요.")
		}
	}
	// The table of values under "versioning-strategy".
	if p := get("versioning-strategy"); p != nil {
		if value, _ := text(r.resolve(p.value)); !strategies[value] {
			r.invalid(join(where, "versioning-strategy"), p.line, "value", "`versioning-strategy` 의 값 "+quoted(value)+" 은 문서에 정해진 값이 아니에요 (auto, increase, increase-if-necessary, lockfile-only, widen).")
		}
	}
	// "Supported value: allow." The schema published by SchemaStore also has "deny".
	if p := get("insecure-external-code-execution"); p != nil {
		switch value, _ := text(r.resolve(p.value)); value {
		case "allow":
		case "deny":
			r.add(gapAmbiguous, join(where, "insecure-external-code-execution"), p.line, "deny", "`insecure-external-code-execution: deny` 는 GitHub 문서에는 없고(문서의 지원 값은 `allow` 하나) SchemaStore 의 스키마에는 있는 값이에요. GitHub 가 이 값을 받아들이는지 secgate 는 판단하지 못했어요.")
		default:
			r.invalid(join(where, "insecure-external-code-execution"), p.line, "value", "`insecure-external-code-execution` 의 값이 문서에 정해진 값(`allow`)이 아니에요.")
		}
	}
	if p := get("ignore"); p != nil {
		e.ignore = r.rules(join(where, "ignore"), p, ignoreKeys)
	}
	if p := get("allow"); p != nil {
		e.allowLine = p.line
		if n := r.resolve(p.value); n != nil && n.Kind == yaml.SequenceNode {
			e.allowSet, e.allowEmpty = true, len(n.Content) == 0
		}
		e.allow = r.rules(join(where, "allow"), p, allowKeys)
	}
	// "Supported values: REGISTRY_NAME or "*"" — the names of the top-level registries key, or all of them.
	if p := get("registries"); p != nil {
		if cfg.registriesLine == 0 {
			cfg.registriesLine = p.line
		}
		n := r.resolve(p.value)
		switch value, ok := text(n); {
		case ok && value == "*":
		case ok && value != "":
			// The reference's sentence allows a name; its examples and the schema of SchemaStore have a list.
			e.registries = append(e.registries, value)
			r.add(gapAmbiguous, join(where, "registries"), p.line, "scalar", "`registries` 에 목록이 아니라 이름 하나가 적혀 있어요. 문서는 지원 값을 `REGISTRY_NAME` 또는 `\"*\"` 라고 적고 예시는 모두 목록으로 적어요 (SchemaStore 의 스키마는 목록과 `\"*\"` 만 허용해요). GitHub 가 이름 하나만 적은 값을 받아들이는지 secgate 는 판단하지 못했어요.")
		case n != nil && n.Kind == yaml.SequenceNode:
			for _, item := range r.items(n) {
				if name, ok := text(item); ok {
					e.registries = append(e.registries, name)
				} else {
					r.invalid(join(where, "registries"), lineOf(item), "item", "`registries` 의 항목이 레지스트리 이름이 아니라 "+kindWord(item)+"이에요.")
				}
			}
		default:
			r.invalid(join(where, "registries"), p.line, "shape", "`registries` 가 레지스트리 이름의 목록도 `\"*\"` 도 아니에요.")
		}
	}
	for _, sub := range []struct {
		key   string
		known map[string]bool
	}{{"commit-message", commitKeys}, {"cooldown", cooldownKeys}, {"pull-request-branch-name", branchKeys}} {
		if p := get(sub.key); p != nil {
			if n := r.resolve(p.value); n != nil && n.Kind == yaml.MappingNode {
				r.unknownKeys(join(where, sub.key), r.pairs(n), sub.known, nil)
			} else {
				r.invalid(join(where, sub.key), p.line, "shape", "`"+sub.key+"` 가 매핑이 아니라 "+kindWord(n)+"이에요.")
			}
		}
	}
	if p := get("groups"); p != nil {
		if n := r.resolve(p.value); n != nil && n.Kind == yaml.MappingNode {
			for _, group := range r.pairs(n) {
				if g := r.resolve(group.value); g != nil && g.Kind == yaml.MappingNode {
					r.unknownKeys(join(where, "groups."+shown(group.key)), r.pairs(g), groupKeys, nil)
				}
			}
		} else {
			r.invalid(join(where, "groups"), p.line, "shape", "`groups` 가 이름별 매핑이 아니라 "+kindWord(n)+"이에요.")
		}
	}
	return e
}

// schedule checks the schedule of an entry. "schedule — Required option." … "Each package manager must define a
// schedule interval." A group of several ecosystems has a schedule of its own, and the documentation's examples
// of entries that belong to one have none.
func (r *reader) schedule(where string, e *entry, p *pair) {
	where = join(where, "schedule")
	if p == nil {
		if e.group == "" {
			r.invalid(where, e.line, "missing", "필수 키 `schedule` 이 없어요. 각 항목은 `schedule.interval` 을 정해야 해요.")
		}
		return
	}
	n := r.resolve(p.value)
	if n == nil || n.Kind != yaml.MappingNode {
		r.invalid(where, p.line, "shape", "`schedule` 이 매핑이 아니라 "+kindWord(n)+"이에요. `interval` 키가 있는 매핑이어야 해요.")
		return
	}
	list := r.pairs(n)
	r.unknownKeys(where, list, scheduleKeys, nil)
	var interval string
	var found, cronjob bool
	for _, item := range list {
		switch item.key {
		case "interval":
			found = true
			interval, _ = text(r.resolve(item.value))
			if !intervals[interval] {
				r.invalid(join(where, "interval"), item.line, "value", "`schedule.interval` 의 값 "+quoted(interval)+" 은 문서에 정해진 값이 아니에요 (daily, weekly, monthly, quarterly, semiannually, yearly, cron).")
			}
		case "day":
			// "Supported values: monday, tuesday, wednesday, thursday, friday, saturday, or sunday"
			if value, _ := text(r.resolve(item.value)); !days[value] {
				r.invalid(join(where, "day"), item.line, "value", "`schedule.day` 의 값 "+quoted(value)+" 은 문서에 정해진 값이 아니에요 (monday … sunday).")
			}
		case "cronjob":
			cronjob = true
		}
	}
	switch {
	case !found:
		r.invalid(join(where, "interval"), p.line, "missing", "`schedule` 에 필수 키 `interval` 이 없어요.")
	case interval == "cron" && !cronjob:
		// "A cronjob type schedule is required to use a cron interval."
		r.invalid(join(where, "cronjob"), p.line, "missing", "`schedule.interval` 이 cron 인데 `cronjob` 이 없어요.")
	}
}

// rules reads the items of ignore or of allow.
func (r *reader) rules(where string, p *pair, known map[string]bool) []depRule {
	n := r.resolve(p.value)
	if n == nil || n.Kind != yaml.SequenceNode {
		r.invalid(where, p.line, "shape", "`"+path2key(where)+"` 가 목록이 아니라 "+kindWord(n)+"이에요.")
		return nil
	}
	var out []depRule
	for i, item := range r.items(n) {
		at := where + "[" + strconv.Itoa(i) + "]"
		if item == nil || item.Kind != yaml.MappingNode {
			r.invalid(at, lineOf(item), "shape", "`"+path2key(where)+"` 의 항목이 매핑이 아니라 "+kindWord(item)+"이에요.")
			continue
		}
		rule := depRule{line: item.Line}
		list := r.pairs(item)
		r.unknownKeys(at, list, known, nil)
		for _, kv := range list {
			v := r.resolve(kv.value)
			switch kv.key {
			case "dependency-name":
				rule.name, rule.hasName = text(v)
			case "dependency-type":
				rule.depType, _ = text(v)
				if !dependencyTypes[rule.depType] {
					r.invalid(join(at, "dependency-type"), kv.line, "value", "`dependency-type` 의 값 "+quoted(rule.depType)+" 은 문서에 정해진 값이 아니에요 (direct, indirect, all, production, development).")
				}
			case "versions":
				// A value that is there counts as a restriction to versions, whatever it says.
				rule.versions = v != nil && !(v.Kind == yaml.ScalarNode && v.ShortTag() == "!!null") && !(v.Kind == yaml.SequenceNode && len(v.Content) == 0)
			case "update-types":
				if v == nil || v.Kind != yaml.SequenceNode {
					r.invalid(join(at, "update-types"), kv.line, "shape", "`update-types` 가 목록이 아니라 "+kindWord(v)+"이에요.")
					continue
				}
				for _, t := range r.items(v) {
					value, _ := text(t)
					if !updateTypes[value] {
						r.invalid(join(at, "update-types"), lineOf(t), "value:"+value, "`update-types` 의 값 "+quoted(value)+" 은 문서에 정해진 값이 아니에요 (version-update:semver-major, version-update:semver-minor, version-update:semver-patch).")
						continue
					}
					rule.updateTypes = append(rule.updateTypes, value)
				}
			}
		}
		out = append(out, rule)
	}
	return out
}

// references reports names an entry uses that the file does not define. The documentation does not say what
// GitHub does with such an entry.
func (r *reader) references(cfg *config) {
	for _, e := range cfg.entries {
		for _, name := range e.registries {
			if !cfg.registries[name] {
				// The name itself is not repeated: what is written under registries is not for a report.
				r.add(gapAmbiguous, "updates["+strconv.Itoa(e.index)+"].registries", e.line, "undefined", "이 항목의 `registries` 가 맨 위의 `registries` 에 정의되지 않은 이름을 가리켜요. 문서는 맨 위에 정의한 이름을 적으라고만 하고, 정의되지 않은 이름을 GitHub 가 어떻게 처리하는지는 적혀 있지 않아요.")
				break
			}
		}
		if e.group != "" && !cfg.groups[e.group] {
			r.add(gapAmbiguous, "updates["+strconv.Itoa(e.index)+"].multi-ecosystem-group", e.line, "undefined", "이 항목이 가리키는 그룹 "+quoted(e.group)+" 이 맨 위의 `multi-ecosystem-groups` 에 정의돼 있지 않아요. 일정은 그룹에서 정해지는데 그룹이 없으니, 이 항목이 실행되는지 secgate 는 판단하지 못했어요.")
		}
	}
}

// overlaps reports entries of one ecosystem and one target branch that name the same folder. "If you need to
// use more than one block in the configuration file to define updates for a single target branch of an
// ecosystem, you must ensure that all values are unique and there is no overlap in directories defined."
// Folders are compared as written, after cleaning; what patterns expand to is not compared.
func (r *reader) overlaps(cfg *config) {
	type key struct{ ecosystem, branch, dir string }
	first := make(map[key]*entry)
	for _, e := range cfg.entries {
		if e.ecosystem == "" {
			continue
		}
		reported := false
		for _, spec := range e.dirs {
			if spec.list && isPattern(spec.raw) {
				continue
			}
			dir, ok := cleanDir(spec.raw)
			if !ok {
				continue
			}
			k := key{e.ecosystem, e.targetBranch, dir}
			if other, taken := first[k]; taken && other != e && !reported {
				reported = true
				r.invalid("updates["+strconv.Itoa(e.index)+"]", e.line, "overlap:"+k.dir, fmt.Sprintf("이 항목은 %d번째 항목(%d번째 줄)과 생태계(%s)·대상 브랜치·폴더(%s)가 같아요. 문서에 따르면 한 생태계의 한 브랜치에 대한 항목들은 폴더가 겹치면 안 돼요.", other.index+1, other.line, shown(e.ecosystem), shown(k.dir)))
			} else if !taken {
				first[k] = e
			}
		}
	}
}

func lineOf(n *yaml.Node) int {
	if n == nil {
		return 0
	}
	return n.Line
}

// path2key is the last key of a path of keys.
func path2key(where string) string {
	if i := strings.LastIndexByte(where, '.'); i >= 0 {
		return where[i+1:]
	}
	return where
}
