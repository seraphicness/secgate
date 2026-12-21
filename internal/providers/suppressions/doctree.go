package suppressions

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"unicode/utf8"

	"go.yaml.in/yaml/v3"
)

// A configuration file of a tool is read into a tree of nodes, whatever it is written in (YAML, JSON, TOML),
// so that the catalogue can name a setting by its path. The readers are strict: what a careful parser of the
// format would refuse, or what could be read in two ways, is an error — and the file then is reported as a
// gap, never as a file without suppressions.

const (
	// maxConfigBytes bounds a configuration file that is parsed. No tool configuration comes near it.
	maxConfigBytes = 1 << 20
	// maxDocDepth bounds how deeply values may be nested.
	maxDocDepth = 64
	// maxDocNodes bounds how many values one document may hold, aliases followed.
	maxDocNodes = 100_000
)

type nodeKind int

const (
	scalarNode nodeKind = iota
	seqNode
	mapNode
)

// node is one value of a document.
type node struct {
	kind nodeKind
	// line is where the value is written, counted from 1 (0 when the reader cannot tell).
	line int
	// text is the value of a scalar: the content of a string, the spelling of anything else.
	text string
	// str says that a scalar is a string rather than a number, a truth value or nothing.
	str   bool
	items []*node // of a sequence
	// keys, vals and keyLines are the entries of a mapping, in the order written.
	keys     []string
	vals     []*node
	keyLines []int
}

// get returns the value of key in a mapping and the line its key is written on. fold compares without
// case, for tools that read their configuration that way.
func (n *node) get(key string, fold bool) (*node, int, bool) {
	if n == nil || n.kind != mapNode {
		return nil, 0, false
	}
	for i, k := range n.keys {
		if k == key || fold && strings.EqualFold(k, key) {
			return n.vals[i], n.keyLines[i], true
		}
	}
	return nil, 0, false
}

// truthy reports whether a scalar says "yes" in any of the spellings a configuration reader may accept.
// Where readers differ ("yes", "on"), the answer is yes: a setting that may be on is reported as on.
func (n *node) truthy() bool {
	if n == nil || n.kind != scalarNode {
		return false
	}
	switch strings.ToLower(n.text) {
	case "true", "yes", "on", "y", "1":
		return true
	}
	return false
}

// budget counts the values of a document against maxDocNodes.
type budget struct{ left int }

func (b *budget) take() error {
	if b.left--; b.left < 0 {
		return fmt.Errorf("값이 %d개를 넘어요", maxDocNodes)
	}
	return nil
}

var (
	errNotUTF8  = errors.New("UTF-8 텍스트가 아니에요")
	errTooDeep  = fmt.Errorf("값이 %d단계보다 깊이 겹쳐 있어요", maxDocDepth)
	errTwoDocs  = errors.New("문서가 둘 이상 들어 있어요")
	errTrailing = errors.New("문서 뒤에 다른 내용이 있어요")
)

// parseYAML reads a YAML file that holds one document. An empty file is an empty mapping.
//
// Refused: bytes that are not UTF-8, a second document, a mapping with the same key twice, a key that is
// not a scalar, a merge key ("<<" — readers disagree on what it overrides), and anything beyond the bounds.
// An alias is followed, and counted against the bounds each time.
func parseYAML(data []byte) (*node, error) {
	if !utf8.Valid(data) {
		return nil, errNotUTF8
	}
	dec := yaml.NewDecoder(bytes.NewReader(data))
	var doc yaml.Node
	if err := dec.Decode(&doc); err != nil {
		if errors.Is(err, io.EOF) {
			return &node{kind: mapNode, line: 1}, nil
		}
		return nil, yamlError(err)
	}
	var second yaml.Node
	if err := dec.Decode(&second); !errors.Is(err, io.EOF) {
		if err != nil {
			return nil, yamlError(err)
		}
		return nil, errTwoDocs
	}
	b := &budget{left: maxDocNodes}
	return fromYAML(&doc, 0, b)
}

// yamlError keeps of a parser's message only that it is one: the message quotes the file.
func yamlError(err error) error {
	msg := err.Error()
	if i := strings.Index(msg, "line "); i >= 0 {
		end := i + len("line ")
		for end < len(msg) && msg[end] >= '0' && msg[end] <= '9' {
			end++
		}
		return fmt.Errorf("YAML 로 읽을 수 없어요 (%s)", msg[i:end])
	}
	return errors.New("YAML 로 읽을 수 없어요")
}

func fromYAML(y *yaml.Node, depth int, b *budget) (*node, error) {
	if depth > maxDocDepth {
		return nil, errTooDeep
	}
	if err := b.take(); err != nil {
		return nil, err
	}
	switch y.Kind {
	case yaml.DocumentNode:
		if len(y.Content) != 1 {
			return &node{kind: mapNode, line: 1}, nil
		}
		return fromYAML(y.Content[0], depth+1, b)
	case yaml.AliasNode:
		if y.Alias == nil {
			return nil, errors.New("가리키는 곳이 없는 별칭(alias)이 있어요")
		}
		return fromYAML(y.Alias, depth+1, b)
	case yaml.ScalarNode:
		return &node{kind: scalarNode, line: y.Line, text: y.Value, str: y.ShortTag() == "!!str"}, nil
	case yaml.SequenceNode:
		n := &node{kind: seqNode, line: y.Line}
		for _, item := range y.Content {
			v, err := fromYAML(item, depth+1, b)
			if err != nil {
				return nil, err
			}
			n.items = append(n.items, v)
		}
		return n, nil
	case yaml.MappingNode:
		n := &node{kind: mapNode, line: y.Line}
		seen := make(map[string]bool, len(y.Content)/2)
		for i := 0; i+1 < len(y.Content); i += 2 {
			key := y.Content[i]
			for hops := 0; key.Kind == yaml.AliasNode && key.Alias != nil && hops < maxDocDepth; hops++ {
				key = key.Alias
			}
			if key.Kind != yaml.ScalarNode {
				return nil, fmt.Errorf("%d번째 줄: 키가 단순한 값이 아니에요", key.Line)
			}
			if key.ShortTag() == "!!merge" {
				return nil, fmt.Errorf("%d번째 줄: 병합 키(<<)는 읽는 도구마다 결과가 달라서 해석하지 않아요", key.Line)
			}
			if seen[key.Value] {
				return nil, fmt.Errorf("%d번째 줄: 같은 키가 두 번 나와요", key.Line)
			}
			seen[key.Value] = true
			v, err := fromYAML(y.Content[i+1], depth+1, b)
			if err != nil {
				return nil, err
			}
			n.keys = append(n.keys, key.Value)
			n.vals = append(n.vals, v)
			n.keyLines = append(n.keyLines, key.Line)
		}
		return n, nil
	}
	return nil, errors.New("알 수 없는 YAML 값이 있어요")
}

// parseJSON reads a JSON file that holds one value.
//
// Refused: bytes that are not UTF-8, a byte order mark, an object with the same name twice, anything behind
// the value, and anything beyond the bounds.
func parseJSON(data []byte) (*node, error) {
	if !utf8.Valid(data) {
		return nil, errNotUTF8
	}
	if bytes.HasPrefix(data, []byte("\xef\xbb\xbf")) {
		return nil, errors.New("바이트 순서 표시(BOM)로 시작해요")
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	r := &jsonReader{dec: dec, data: data, line: 1, budget: budget{left: maxDocNodes}}
	n, err := r.value(0)
	if err != nil {
		return nil, err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, errTrailing
	}
	return n, nil
}

type jsonReader struct {
	dec    *json.Decoder
	data   []byte
	off    int // how far line has been counted
	line   int
	budget budget
}

// lineNow returns the line the decoder has read up to.
func (r *jsonReader) lineNow() int {
	end := int(r.dec.InputOffset())
	if end > len(r.data) {
		end = len(r.data)
	}
	if end > r.off {
		r.line += bytes.Count(r.data[r.off:end], []byte{'\n'})
		r.off = end
	}
	return r.line
}

func (r *jsonReader) token() (json.Token, error) {
	tok, err := r.dec.Token()
	if err != nil {
		if errors.Is(err, io.EOF) {
			return nil, errors.New("JSON 이 중간에 끊겼어요")
		}
		return nil, fmt.Errorf("JSON 으로 읽을 수 없어요 (%d번째 줄 근처)", r.lineNow())
	}
	return tok, nil
}

func (r *jsonReader) value(depth int) (*node, error) {
	if depth > maxDocDepth {
		return nil, errTooDeep
	}
	if err := r.budget.take(); err != nil {
		return nil, err
	}
	tok, err := r.token()
	if err != nil {
		return nil, err
	}
	line := r.lineNow()
	switch t := tok.(type) {
	case json.Delim:
		switch t {
		case '{':
			n := &node{kind: mapNode, line: line}
			seen := make(map[string]bool)
			for r.dec.More() {
				keyTok, err := r.token()
				if err != nil {
					return nil, err
				}
				key, ok := keyTok.(string)
				if !ok {
					return nil, fmt.Errorf("JSON 으로 읽을 수 없어요 (%d번째 줄 근처)", r.lineNow())
				}
				keyLine := r.lineNow()
				if seen[key] {
					return nil, fmt.Errorf("%d번째 줄: 같은 이름이 두 번 나와요", keyLine)
				}
				seen[key] = true
				v, err := r.value(depth + 1)
				if err != nil {
					return nil, err
				}
				n.keys = append(n.keys, key)
				n.vals = append(n.vals, v)
				n.keyLines = append(n.keyLines, keyLine)
			}
			if _, err := r.token(); err != nil { // the closing brace
				return nil, err
			}
			return n, nil
		case '[':
			n := &node{kind: seqNode, line: line}
			for r.dec.More() {
				v, err := r.value(depth + 1)
				if err != nil {
					return nil, err
				}
				n.items = append(n.items, v)
			}
			if _, err := r.token(); err != nil { // the closing bracket
				return nil, err
			}
			return n, nil
		}
		return nil, fmt.Errorf("JSON 으로 읽을 수 없어요 (%d번째 줄 근처)", line)
	case string:
		return &node{kind: scalarNode, line: line, text: t, str: true}, nil
	case json.Number:
		return &node{kind: scalarNode, line: line, text: t.String()}, nil
	case bool:
		if t {
			return &node{kind: scalarNode, line: line, text: "true"}, nil
		}
		return &node{kind: scalarNode, line: line, text: "false"}, nil
	case nil:
		return &node{kind: scalarNode, line: line, text: "null"}, nil
	}
	return nil, fmt.Errorf("JSON 으로 읽을 수 없어요 (%d번째 줄 근처)", line)
}

// docFormat names the language a configuration file is written in.
type docFormat int

const (
	formatYAML docFormat = iota + 1
	formatJSON
	formatTOML
	// formatByName: JSON when the file name ends in ".json", YAML otherwise.
	formatByName
)

// formatOf settles formatByName for a file.
func formatOf(format docFormat, lowerRel string) docFormat {
	if format != formatByName {
		return format
	}
	if strings.HasSuffix(lowerRel, ".json") {
		return formatJSON
	}
	return formatYAML
}

// parseDoc reads a configuration file in the given format.
func parseDoc(format docFormat, data []byte) (*node, error) {
	if len(data) > maxConfigBytes {
		return nil, fmt.Errorf("설정 파일이 %d KiB 를 넘어요", maxConfigBytes>>10)
	}
	switch format {
	case formatYAML:
		return parseYAML(data)
	case formatJSON:
		return parseJSON(data)
	case formatTOML:
		return parseTOML(data)
	}
	return nil, errors.New("모르는 형식이에요")
}

// flatText renders a value on one line, for evidence and for the anchor of a finding: scalars as they are,
// sequences and mappings in a compact form. What it returns is bounded by max bytes; cut says whether
// anything was left out.
func flatText(n *node, max int) (text string, cut bool) {
	var b strings.Builder
	var walk func(n *node, depth int) bool
	walk = func(n *node, depth int) bool {
		if b.Len() > max || depth > maxDocDepth {
			return false
		}
		switch n.kind {
		case scalarNode:
			b.WriteString(n.text)
		case seqNode:
			b.WriteByte('[')
			for i, item := range n.items {
				if i > 0 {
					b.WriteString(", ")
				}
				if !walk(item, depth+1) {
					return false
				}
			}
			b.WriteByte(']')
		case mapNode:
			b.WriteByte('{')
			for i, key := range n.keys {
				if i > 0 {
					b.WriteString(", ")
				}
				b.WriteString(key)
				b.WriteString(": ")
				if !walk(n.vals[i], depth+1) {
					return false
				}
			}
			b.WriteByte('}')
		}
		return b.Len() <= max
	}
	if !walk(n, 0) {
		out := b.String()
		if len(out) > max {
			out = out[:max]
		}
		return strings.ToValidUTF8(out, ""), true
	}
	return b.String(), false
}
