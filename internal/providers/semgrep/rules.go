package semgrep

import (
	"embed"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/seraphicness/secgate/internal/fsx"
	"go.yaml.in/yaml/v3"
)

// builtinRules are the rules secgate ships, written for secgate (not copied from any third-party rule set).
// Each has a must-catch and a must-not-catch example in testdata/rules, checked by TestBuiltinRules against the
// real Semgrep.
//
//go:embed rules/*.yaml
var builtinRules embed.FS

// Bounds on rule files. A rule file comes from the configuration, outside the tree, but it is still read
// strictly: a rule secgate cannot account for must not run.
const (
	maxRuleFileBytes = 4 << 20
	maxRuleFiles     = 500
	maxRules         = 5000
	maxRuleDepth     = 64
)

// ruleIDPattern is what a rule id may look like. Semgrep accepts more; secgate keeps ids readable in reports
// and free of anything that could be taken for markup or a path.
var ruleIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,199}$`)

// reservedPrefix is kept for the rules secgate ships and for the canary rule. A configured rule may not use
// it, so that a finding's id always says whose rule it was.
const reservedPrefix = "secgate."

// canaryRuleID is the id of the planted rule (see canary.go).
const canaryRuleID = "secgate.canary"

// ruleFile is one validated rule file, ready to be handed to Semgrep.
type ruleFile struct {
	origin string   // where it came from, for messages: "builtin:python.yaml" or a path below the policy folder
	data   []byte   // the bytes Semgrep will read, exactly the bytes that were validated
	ids    []string // the rule ids it declares, in order
}

// ruleSet is every rule of one run.
type ruleSet struct {
	files []ruleFile
	ids   map[string]bool
}

func (rs *ruleSet) count() int { return len(rs.ids) }

// add validates a rule file and adds it. builtin allows the reserved prefix.
func (rs *ruleSet) add(origin string, data []byte, builtin bool) error {
	if len(rs.files) >= maxRuleFiles {
		return fmt.Errorf("규칙 파일이 %d개를 넘어요", maxRuleFiles)
	}
	ids, err := ruleIDs(data)
	if err != nil {
		return fmt.Errorf("규칙 파일 %s: %w", origin, err)
	}
	if rs.ids == nil {
		rs.ids = make(map[string]bool)
	}
	for _, id := range ids {
		if !builtin && strings.HasPrefix(id, reservedPrefix) {
			return fmt.Errorf("규칙 파일 %s: 규칙 id %q 는 secgate 가 쓰는 이름(%s…)이라 쓸 수 없어요", origin, id, reservedPrefix)
		}
		if rs.ids[id] {
			return fmt.Errorf("규칙 파일 %s: 규칙 id %q 가 두 번 나와요", origin, id)
		}
		rs.ids[id] = true
	}
	if len(rs.ids) > maxRules {
		return fmt.Errorf("규칙이 %d개를 넘어요", maxRules)
	}
	rs.files = append(rs.files, ruleFile{origin: origin, data: data, ids: ids})
	return nil
}

// ruleIDs reads the ids a Semgrep rule file declares. The file must be one YAML document that is a mapping
// with the single key "rules", whose value is a list of mappings each carrying a plain "id". Anything else —
// another top-level key, a duplicate key anywhere, an alias where an id is expected, an empty list — is an
// error: what Semgrep would make of it is not something secgate wants to guess.
func ruleIDs(data []byte) ([]string, error) {
	if len(data) > maxRuleFileBytes {
		return nil, fmt.Errorf("파일이 %d 바이트를 넘어요", maxRuleFileBytes)
	}
	if !utf8.Valid(data) {
		return nil, errors.New("UTF-8 이 아니에요")
	}
	dec := yaml.NewDecoder(strings.NewReader(string(data)))
	var doc yaml.Node
	if err := dec.Decode(&doc); err != nil {
		return nil, fmt.Errorf("YAML 로 읽지 못했어요: %w", err)
	}
	var extra yaml.Node
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return nil, errors.New("YAML 문서가 둘 이상이거나, 첫 문서 뒤를 읽지 못했어요")
	}
	if doc.Kind != yaml.DocumentNode || len(doc.Content) != 1 {
		return nil, errors.New("비어 있어요")
	}
	if err := noDuplicateKeys(doc.Content[0], 0); err != nil {
		return nil, err
	}
	top := doc.Content[0]
	if top.Kind != yaml.MappingNode || len(top.Content) != 2 || top.Content[0].Value != "rules" || top.Content[0].Kind != yaml.ScalarNode {
		return nil, errors.New(`맨 위에는 "rules" 하나만 있어야 해요`)
	}
	list := top.Content[1]
	if list.Kind != yaml.SequenceNode || len(list.Content) == 0 {
		return nil, errors.New(`"rules" 가 비었거나 목록이 아니에요`)
	}
	var ids []string
	for i, item := range list.Content {
		if item.Kind != yaml.MappingNode {
			return nil, fmt.Errorf("%d번째 규칙이 매핑이 아니에요", i+1)
		}
		id := ""
		for k := 0; k+1 < len(item.Content); k += 2 {
			if item.Content[k].Value == "id" {
				v := item.Content[k+1]
				if v.Kind != yaml.ScalarNode || v.Tag != "!!str" && v.Tag != "" {
					return nil, fmt.Errorf("%d번째 규칙의 id 가 글자가 아니에요", i+1)
				}
				id = v.Value
			}
		}
		if !ruleIDPattern.MatchString(id) {
			return nil, fmt.Errorf("%d번째 규칙의 id %q 를 쓸 수 없어요 (영문·숫자·. _ - 만, 200자까지)", i+1, clean(id, 80))
		}
		ids = append(ids, id)
	}
	return ids, nil
}

// noDuplicateKeys rejects a mapping that repeats a key, at any depth, and aliases (whose expansion Semgrep and
// secgate might see differently). The depth is bounded.
func noDuplicateKeys(n *yaml.Node, depth int) error {
	if depth > maxRuleDepth {
		return errors.New("YAML 이 너무 깊게 중첩돼 있어요")
	}
	switch n.Kind {
	case yaml.AliasNode:
		return errors.New("YAML 별칭(*alias)은 쓸 수 없어요")
	case yaml.MappingNode:
		seen := make(map[string]bool, len(n.Content)/2)
		for k := 0; k+1 < len(n.Content); k += 2 {
			key := n.Content[k]
			if key.Kind != yaml.ScalarNode {
				return errors.New("매핑의 키가 글자가 아니에요")
			}
			if key.Value == "<<" {
				return errors.New("YAML 병합 키(<<)는 쓸 수 없어요")
			}
			if seen[key.Value] {
				return fmt.Errorf("키 %q 가 한 매핑에 두 번 나와요 (%d번째 줄)", clean(key.Value, 80), key.Line)
			}
			seen[key.Value] = true
			if err := noDuplicateKeys(n.Content[k+1], depth+1); err != nil {
				return err
			}
		}
	case yaml.SequenceNode:
		for _, c := range n.Content {
			if err := noDuplicateKeys(c, depth+1); err != nil {
				return err
			}
		}
	}
	return nil
}

// loadRules gathers the rules of one run: the shipped ones unless switched off, then the configured ones from
// the policy folder. Nothing is read from the examined tree unless the configuration names a path there (when
// the policy folder is the tree itself).
func loadRules(policyDir string, cfg settings) (*ruleSet, error) {
	rs := &ruleSet{}
	if cfg.builtin() {
		names, err := fs.Glob(builtinRules, "rules/*.yaml")
		if err != nil {
			return nil, err
		}
		sort.Strings(names)
		for _, name := range names {
			data, err := builtinRules.ReadFile(name)
			if err != nil {
				return nil, err
			}
			if err := rs.add("builtin:"+path.Base(name), data, true); err != nil {
				return nil, err
			}
		}
	}
	if len(cfg.Rules) > 0 {
		if policyDir == "" {
			return nil, errors.New("규칙 파일을 찾을 정책 폴더가 정해지지 않았어요")
		}
		root, err := os.OpenRoot(policyDir)
		if err != nil {
			return nil, fmt.Errorf("정책 폴더를 열지 못했어요: %w", err)
		}
		defer root.Close()
		for _, p := range cfg.Rules {
			if err := addConfigured(rs, root, p); err != nil {
				return nil, err
			}
		}
	}
	if rs.count() == 0 {
		return nil, errors.New("실행할 Semgrep 규칙이 하나도 없어요 (builtin: false 인데 rules 도 비었어요). 규칙 없이 돈 검사는 통과로 칠 수 없어요")
	}
	return rs, nil
}

// addConfigured adds the rule file, or every .yml/.yaml file below the folder, that a configured path names.
// The path is relative to the policy folder; one that leaves it, absolute or through a link, is refused.
func addConfigured(rs *ruleSet, root *os.Root, p string) error {
	clean := path.Clean(strings.ReplaceAll(p, `\`, "/"))
	// fsx.AbsAnywhere: a drive letter or a leading backslash is refused on every system, not only where it
	// means something; the configuration is shared between machines.
	if p == "" || fsx.AbsAnywhere(p) || clean == ".." || strings.HasPrefix(clean, "../") {
		return fmt.Errorf("rules 의 경로 %q 는 정책 폴더 안의 상대 경로여야 해요", p)
	}
	info, err := root.Lstat(filepath.FromSlash(clean))
	if err != nil {
		return fmt.Errorf("rules 의 경로 %q 를 읽지 못했어요: %w", p, err)
	}
	switch {
	case info.Mode().IsRegular():
		return addRuleFile(rs, root, clean)
	case info.IsDir():
		var files []string
		err := fs.WalkDir(root.FS(), clean, func(rel string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if !d.IsDir() && !d.Type().IsRegular() {
				return fmt.Errorf("%s 는 링크나 특수 파일이에요. 규칙 폴더 안의 링크는 따라가지 않아요", rel)
			}
			if d.Type().IsRegular() && isYAML(rel) {
				files = append(files, rel)
			}
			if len(files) > maxRuleFiles {
				return fmt.Errorf("규칙 파일이 %d개를 넘어요", maxRuleFiles)
			}
			return nil
		})
		if err != nil {
			return fmt.Errorf("rules 의 폴더 %q 를 읽지 못했어요: %w", p, err)
		}
		if len(files) == 0 {
			return fmt.Errorf("rules 의 폴더 %q 에 .yml·.yaml 파일이 없어요", p)
		}
		sort.Strings(files)
		for _, f := range files {
			if err := addRuleFile(rs, root, f); err != nil {
				return err
			}
		}
		return nil
	default:
		return fmt.Errorf("rules 의 경로 %q 는 일반 파일도 폴더도 아니에요 (링크는 따라가지 않아요)", p)
	}
}

func isYAML(name string) bool {
	ext := strings.ToLower(path.Ext(name))
	return ext == ".yml" || ext == ".yaml"
}

func addRuleFile(rs *ruleSet, root *os.Root, rel string) error {
	f, err := root.Open(filepath.FromSlash(rel))
	if err != nil {
		return fmt.Errorf("규칙 파일 %s 를 열지 못했어요: %w", rel, err)
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("규칙 파일 %s 가 일반 파일이 아니에요", rel)
	}
	data, err := io.ReadAll(io.LimitReader(f, maxRuleFileBytes+1))
	if err != nil {
		return fmt.Errorf("규칙 파일 %s 를 읽지 못했어요: %w", rel, err)
	}
	return rs.add(rel, data, false)
}

// write puts the rule files into dir, one file per source, under names secgate chooses. Semgrep is given the
// folder: it reads exactly these files.
func (rs *ruleSet) write(dir string) error {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	for i, f := range rs.files {
		name := fmt.Sprintf("r%04d.yaml", i)
		if err := os.WriteFile(filepath.Join(dir, name), f.data, 0o644); err != nil {
			return err
		}
	}
	return nil
}
