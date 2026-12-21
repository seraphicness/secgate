package trivy

import (
	"crypto/md5"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// How a plan written as JSON is read, for the code that is written from it (plancode.go).
//
// The document is in memory once, as it is in the file. It is gone through where it stands: the resources one
// at a time, and what the plan says about the code of a resource looked up when that resource is written.
// Nothing is copied into a form of Go's but the one resource in hand. A document can be made of millions of
// small entries, and a copy of each would take many times the room of the file.
//
// The names of the entries are found the way Go's JSON library finds them, which is how Trivy reads such a
// document: in any case of their letters, and the last one when a name comes twice.

const (
	// maxPlanValues bounds how many values the plan may give for one resource — and how many the description
	// of one resource may hold — and maxPlanDepth how deep they may nest. What is read of one resource is in
	// memory as a whole.
	maxPlanValues = 200_000
	maxPlanDepth  = 100
	// maxPlanLabel bounds the type and the name of a resource, maxPlanAddress its address, and
	// maxPlanReference what a setting refers to.
	maxPlanLabel     = 255
	maxPlanAddress   = 1024
	maxPlanReference = 1024
	// maxPlanDescribed bounds how many resources and modules of the code the plan's description is looked up
	// for: each is kept in a list by its name.
	maxPlanDescribed = 200_000
)

// planCode writes the Terraform code for a plan written as JSON: doc is the document as a whole. unfit says
// why the plan cannot be examined, in words for the reader of a finding, and is "" when the code can be used.
// Nothing of the plan is repeated in it.
func planCode(doc []byte) (written *writtenCode, unfit string) {
	const noObject = "JSON 이지만 이름과 값을 짝지은 문서(객체)가 아니에요"
	// The library's own judgement of the document as a whole comes first: everything below relies on it.
	var nothing struct{}
	if err := json.Unmarshal(doc, &nothing); err != nil {
		var syntax *json.SyntaxError
		if errors.As(err, &syntax) {
			return nil, fmt.Sprintf("JSON 으로 읽을 수 없어요 (%d번째 바이트 근처에서 문법이 어긋나요)", syntax.Offset)
		}
		return nil, noObject
	}
	var changes, configuration []byte
	ofPlan := false
	isObject := members(doc, func(name string, value []byte) bool {
		switch {
		case strings.EqualFold(name, "resource_changes"):
			changes, ofPlan = value, true
		case strings.EqualFold(name, "configuration"):
			configuration, ofPlan = value, true
		case strings.EqualFold(name, "planned_values"):
			ofPlan = true
		}
		return true
	})
	switch {
	case !isObject:
		return nil, noObject
	case !ofPlan:
		return nil, "plan 이 적는 항목(resource_changes, planned_values, configuration)이 하나도 없어요. plan 없이 `terraform show -json` 을 실행해 얻은 상태(state) 파일일 수 있는데, 상태 파일은 검사하지 않아요"
	}
	p := &planWriter{described: descriptions{root: memberOf(configuration, "root_module"), left: maxPlanDescribed}}
	if !isNull(changes) {
		n := 0
		isList := elements(changes, func(element []byte) bool {
			n++
			unfit = p.change(element, n)
			return unfit == ""
		})
		switch {
		case !isList:
			return nil, "자원 목록(resource_changes)이 목록이 아니에요"
		case unfit != "":
			return nil, unfit
		}
	}
	return &writtenCode{code: p.code.buf.Bytes(), spans: p.spans}, ""
}

// planWriter writes the code of a plan, one resource at a time.
type planWriter struct {
	code      codeWriter
	spans     []planSpan
	described descriptions
}

// change writes the resource that the n-th entry of the plan's list of changes leaves behind — nothing, when
// the entry leaves none. unfit says why the plan cannot be examined on account of this entry.
func (p *planWriter) change(element []byte, n int) (unfit string) {
	nth := fmt.Sprintf("자원 목록(resource_changes)의 %d번째 자원", n)
	var address, mode, kind, name, change []byte
	if !members(element, func(member string, value []byte) bool {
		switch {
		case strings.EqualFold(member, "address"):
			address = value
		case strings.EqualFold(member, "mode"):
			mode = value
		case strings.EqualFold(member, "type"):
			kind = value
		case strings.EqualFold(member, "name"):
			name = value
		case strings.EqualFold(member, "change"):
			change = value
		}
		return true
	}) {
		return nth + "이 이름과 값을 짝지은 모양(객체)이 아니에요"
	}
	var after []byte
	if !isNull(change) {
		if change[0] != '{' {
			return nth + "의 변경 내용(change)이 이름과 값을 짝지은 모양(객체)이 아니에요"
		}
		after = memberOf(change, "after")
	}
	if isNull(after) {
		// It will be gone, or the plan says nothing of what it will be.
		return ""
	}

	kindText, kindRead := textOf(kind, maxPlanLabel)
	nameText, nameRead := textOf(name, maxPlanLabel)
	if !kindRead || !nameRead || !isName(kindText) || !isName(nameText) {
		return nth + "의 종류(type)나 이름(name)이 없거나, Terraform 이 이름으로 쓰지 않는 글자가 들어 있어요"
	}
	block := ""
	switch modeText, _ := textOf(mode, len("managed")); modeText {
	case "managed":
		block = "resource"
	case "data":
		block = "data"
	default:
		return nth + "이 Terraform 의 자원(managed)도 데이터(data)도 아닌 종류(mode)로 적혀 있어요"
	}
	addressText, addressRead := textOf(address, maxPlanAddress)
	at, parsed := parseAddress(addressText)
	if !addressRead || !parsed || at.kind != kindText || at.name != nameText || at.data != (block == "data") {
		return nth + "의 주소(address)가 없거나, 종류·이름과 맞지 않거나, Terraform 이 적는 모양이 아니에요"
	}

	if after[0] != '{' {
		return nth + "의 값(after)이 설정 이름과 값을 짝지은 모양(객체)이 아니에요"
	}
	if !withinBounds(after) {
		return fmt.Sprintf("%s에 값이 너무 많거나 너무 깊이 겹쳐 있어요 (한도: 값 %d개, 깊이 %d단)", nth, maxPlanValues, maxPlanDepth)
	}
	var values map[string]any
	if err := json.Unmarshal(after, &values); err != nil {
		// The document is well formed: what is left is a number Go cannot hold.
		return nth + "의 값(after)에 읽을 수 없는 숫자가 들어 있어요"
	}
	for setting := range values {
		if !bareName(setting) || reservedSetting[setting] {
			return nth + "에 Terraform 이 자원의 설정 이름으로 쓰지 않는 이름이 들어 있어요"
		}
	}

	described := kindText + "." + nameText
	if at.data {
		described = "data." + described
	}
	schema, why := p.described.of(at.modules, described)
	if why != "" {
		return nth + "의 코드를 plan 이 설명한 부분(configuration)" + why
	}
	suffix := moduleSuffix(addressText, kindText)
	body := bodyOf(schema, values, suffix, true)
	body.kind, body.labels = block, []string{kindText, nameText + suffix}
	if len(p.spans) > 0 {
		p.code.text("\n")
	}
	first := p.code.lines + 1
	p.code.block(body, "")
	if p.code.over {
		return fmt.Sprintf("plan 을 옮겨 적은 코드가 한도(%d MiB)를 넘어요", maxPlanCode>>20)
	}
	p.spans = append(p.spans, planSpan{first: first, last: p.code.lines, address: at.shown})
	return ""
}

// withinBounds reports whether a JSON value — raw, which is well formed — holds no more than maxPlanValues
// values and nests no deeper than maxPlanDepth. Each object and list counts once, and so does each member or
// element after the first in it: a value of n scalars in one list counts n.
func withinBounds(raw []byte) bool {
	values, depth := 0, 0
	for i := 0; i < len(raw); i++ {
		switch raw[i] {
		case '"':
			for i++; i < len(raw) && raw[i] != '"'; i++ {
				if raw[i] == '\\' {
					i++
				}
			}
		case '{', '[':
			depth++
			values++
		case '}', ']':
			depth--
		case ',':
			values++
		}
		if depth > maxPlanDepth || values > maxPlanValues {
			return false
		}
	}
	return true
}

// resourceAddress is the address a plan gives a resource, taken apart: "module.net[0].data.aws_vpc.main".
type resourceAddress struct {
	// modules are the names of the modules the resource lies in, outermost first.
	modules []string
	data    bool
	kind    string
	name    string
	// shown is the address written anew: names, dots, and keys in brackets — a number, or a text the way Go
	// quotes one. Whatever the plan holds, this prints.
	shown string
}

// parseAddress takes the address of a resource apart. ok is false for a text that is not such an address.
func parseAddress(text string) (a resourceAddress, ok bool) {
	var shown strings.Builder
	// key reads the key that may follow a name — which of several is meant — and writes it anew.
	key := func(rest string) (string, bool) {
		if !strings.HasPrefix(rest, "[") {
			return rest, true
		}
		k, isText, behind, read := leadingKey(rest)
		if !read {
			return "", false
		}
		if isText {
			k = strconv.Quote(k)
		}
		shown.WriteString("[" + k + "]")
		return behind, true
	}
	rest := text
	for strings.HasPrefix(rest, "module.") {
		name, behind := leadingName(rest[len("module."):])
		if name == "" {
			return a, false
		}
		shown.WriteString("module." + name)
		if behind, ok = key(behind); !ok || !strings.HasPrefix(behind, ".") {
			return a, false
		}
		shown.WriteString(".")
		a.modules = append(a.modules, name)
		rest = behind[1:]
	}
	if behind, isData := strings.CutPrefix(rest, "data."); isData {
		a.data, rest = true, behind
		shown.WriteString("data.")
	}
	if a.kind, rest = leadingName(rest); a.kind == "" || !strings.HasPrefix(rest, ".") {
		return a, false
	}
	if a.name, rest = leadingName(rest[1:]); a.name == "" {
		return a, false
	}
	shown.WriteString(a.kind + "." + a.name)
	if rest, ok = key(rest); !ok || rest != "" {
		return a, false
	}
	a.shown = shown.String()
	return a, true
}

// moduleSuffix returns what is added to the name of a resource that lies in a module ("" at the top of the
// project), so that the resources of different modules do not get one name. It is what Trivy's reader adds
// (moduleResourceName): "_" and the MD5 of the part of the address before the resource's type. It is a name
// and no seal: nothing rests on two modules never getting the same.
func moduleSuffix(address, kind string) string {
	if !strings.HasPrefix(address, "module.") {
		return ""
	}
	module := strings.TrimSuffix(strings.Split(address, "."+kind+".")[0], ".data")
	sum := md5.Sum([]byte(module))
	return "_" + hex.EncodeToString(sum[:])
}

// isName reports whether a text is a name as Terraform's code takes one for a resource, its type or a module.
func isName(text string) bool {
	name, rest := leadingName(text)
	return name != "" && rest == ""
}

// leadingName cuts the name a text begins with: a letter or "_", then letters, digits, "_" and "-". The
// letters and digits are those of every script, as in Terraform's code (identifiers of Unicode; the marks that
// go with letters count as part of a name, the few odd characters that standard adds on top do not).
func leadingName(text string) (name, rest string) {
	end := 0
	for end < len(text) {
		r, size := utf8.DecodeRuneInString(text[end:])
		if !nameStart(r) && (end == 0 || !nameRune(r)) {
			break
		}
		end += size
	}
	return text[:end], text[end:]
}

func nameStart(r rune) bool {
	return r == '_' || unicode.IsLetter(r) || unicode.Is(unicode.Nl, r)
}

func nameRune(r rune) bool {
	return r == '-' || unicode.IsDigit(r) || unicode.In(r, unicode.Mn, unicode.Mc, unicode.Pc)
}

// leadingKey cuts the key in brackets a text begins with — which of several resources or modules is meant: a
// number, given back as it stands, or a text in quotes the way Go writes one (which is how Terraform writes
// it), given back as what it stands for (isText).
func leadingKey(text string) (key string, isText bool, rest string, ok bool) {
	if !strings.HasPrefix(text, "[") {
		return "", false, "", false
	}
	if strings.HasPrefix(text, "[\"") {
		for end := 2; end < len(text); end++ {
			switch text[end] {
			case '\\':
				end++
			case '"':
				key, err := strconv.Unquote(text[1 : end+1])
				if err != nil || !strings.HasPrefix(text[end+1:], "]") {
					return "", false, "", false
				}
				return key, true, text[end+2:], true
			}
		}
		return "", false, "", false
	}
	end := 1
	for end < len(text) && '0' <= text[end] && text[end] <= '9' {
		end++
	}
	// No place in a list has a number of more digits.
	if end == 1 || end > 19 || !strings.HasPrefix(text[end:], "]") {
		return "", false, "", false
	}
	return text[1:end], false, text[end+1:], true
}

// descriptions finds what the plan says about the code of a resource. Its "configuration" holds the code of
// the project as Terraform read it: for each resource, which settings are given a value, which refer to
// something, and which blocks are spelled out; and the same for every module the code uses.
type descriptions struct {
	// root is the description of the code at the top of the project, as it is written in the document.
	root []byte
	// seen holds what has been looked up of a module's code, by the names of the modules on the way to it.
	seen map[string]*describedModule
	// left is how many more resources and modules may be listed.
	left int
}

// describedModule lists what the plan says of one module's code, each entry as it is written in the document.
type describedModule struct {
	// resources holds the description of each resource ("expressions") by its address in the module.
	resources map[string][]byte
	// calls holds the code of each module this one uses, by the name it is used under.
	calls map[string][]byte
}

// of returns the description of the resource with the given address in its module ("aws_s3_bucket.logs"),
// where modules names the modules on the way to that module — nil when the plan has none. unfit says why the
// description cannot be used: the plan is then not examined, because the code written without it would be
// another.
func (d *descriptions) of(modules []string, address string) (schema planSchema, unfit string) {
	tooMany := fmt.Sprintf("에 자원과 모듈이 너무 많아요 (한도 %d개)", maxPlanDescribed)
	code, ok := d.module("", d.root)
	key := ""
	for _, name := range modules {
		if !ok {
			return nil, tooMany
		}
		// A name holds no such byte: the keys of two ways cannot be the same.
		key += "\x00" + name
		code, ok = d.module(key, code.calls[name])
	}
	if !ok {
		return nil, tooMany
	}
	raw := code.resources[address]
	if len(raw) == 0 || raw[0] != '{' {
		return nil, ""
	}
	if !withinBounds(raw) {
		return nil, fmt.Sprintf("에 값이 너무 많거나 너무 깊이 겹쳐 있어요 (한도: 값 %d개, 깊이 %d단)", maxPlanValues, maxPlanDepth)
	}
	var expressions map[string]any
	if err := json.Unmarshal(raw, &expressions); err != nil {
		return nil, "에 읽을 수 없는 숫자가 들어 있어요"
	}
	return schemaOf(expressions), ""
}

// module lists what the description raw of a module's code holds, once for each module (key). ok is false
// when more would have to be listed than maxPlanDescribed allows.
func (d *descriptions) module(key string, raw []byte) (m *describedModule, ok bool) {
	if m, known := d.seen[key]; known {
		return m, true
	}
	m = &describedModule{resources: make(map[string][]byte), calls: make(map[string][]byte)}
	var resources, calls []byte
	members(raw, func(name string, value []byte) bool {
		switch {
		case strings.EqualFold(name, "resources"):
			resources = value
		case strings.EqualFold(name, "module_calls"):
			calls = value
		}
		return true
	})
	elements(resources, func(element []byte) bool {
		var address string
		var expressions []byte
		named := false
		members(element, func(name string, value []byte) bool {
			switch {
			case strings.EqualFold(name, "address"):
				address, named = textOf(value, maxPlanAddress)
			case strings.EqualFold(name, "expressions"):
				expressions = value
			}
			return true
		})
		// The first of an address counts, as in Trivy's reader.
		if _, twice := m.resources[address]; !named || twice {
			return true
		}
		d.left--
		m.resources[address] = expressions
		return d.left >= 0
	})
	members(calls, func(name string, value []byte) bool {
		if len(name) > maxPlanLabel {
			// No module of a resource that is written has such a name.
			return true
		}
		d.left--
		m.calls[name] = memberOf(value, "module")
		return d.left >= 0
	})
	if d.left < 0 {
		return nil, false
	}
	if d.seen == nil {
		d.seen = make(map[string]*describedModule)
	}
	d.seen[key] = m
	return m, true
}

// The functions below go through JSON that is known to be well formed (planCode asks the library first). They
// look at a value no further than it takes to find its end, and hand out parts of the text they are given:
// nothing is copied.

// jsonCursor is a place in a JSON text.
type jsonCursor struct {
	raw []byte
	i   int
}

// next moves past white space and returns the byte there, 0 at the end.
func (c *jsonCursor) next() byte {
	for c.i < len(c.raw) {
		switch c.raw[c.i] {
		case ' ', '\t', '\n', '\r':
			c.i++
		default:
			return c.raw[c.i]
		}
	}
	return 0
}

// take moves past the given byte when it is what comes next.
func (c *jsonCursor) take(b byte) bool {
	if c.i >= len(c.raw) || c.next() != b {
		return false
	}
	c.i++
	return true
}

// value returns the value that comes next, as it is written, and moves past it.
func (c *jsonCursor) value() (value []byte, ok bool) {
	first := c.next()
	start := c.i
	switch first {
	case 0:
		return nil, false
	case '"':
		if !c.pastString() {
			return nil, false
		}
		return c.raw[start:c.i], true
	case '{', '[':
		depth := 0
		for c.i < len(c.raw) {
			switch c.raw[c.i] {
			case '"':
				if !c.pastString() {
					return nil, false
				}
				continue
			case '{', '[':
				depth++
			case '}', ']':
				if depth--; depth == 0 {
					c.i++
					return c.raw[start:c.i], true
				}
			}
			c.i++
		}
		return nil, false
	}
	// A number or a word: it ends before what can follow a value.
	for c.i < len(c.raw) {
		switch c.raw[c.i] {
		case ',', ':', ']', '}', ' ', '\t', '\n', '\r':
			return c.raw[start:c.i], c.i > start
		}
		c.i++
	}
	return c.raw[start:], c.i > start
}

// pastString moves past the string that begins at the cursor.
func (c *jsonCursor) pastString() bool {
	for c.i++; c.i < len(c.raw); c.i++ {
		switch c.raw[c.i] {
		case '\\':
			// What follows a backslash is part of the string, a quote too.
			c.i++
		case '"':
			c.i++
			return true
		}
	}
	return false
}

// members goes through the members of the JSON object raw is, in the order they are written, and hands each
// to visit: the name as the text it stands for, and the value as it is written. It stops when visit returns
// false. isObject is false when raw is no object.
func members(raw []byte, visit func(name string, value []byte) bool) (isObject bool) {
	c := jsonCursor{raw: raw}
	if !c.take('{') {
		return false
	}
	if c.take('}') {
		return true
	}
	for {
		key, ok := c.value()
		if !ok || key[0] != '"' {
			return false
		}
		var name string
		if json.Unmarshal(key, &name) != nil || !c.take(':') {
			return false
		}
		value, ok := c.value()
		if !ok {
			return false
		}
		if !visit(name, value) || c.take('}') {
			return true
		}
		if !c.take(',') {
			return false
		}
	}
}

// elements goes through the elements of the JSON list raw is, and hands each to visit as it is written. It
// stops when visit returns false. isList is false when raw is no list.
func elements(raw []byte, visit func(element []byte) bool) (isList bool) {
	c := jsonCursor{raw: raw}
	if !c.take('[') {
		return false
	}
	if c.take(']') {
		return true
	}
	for {
		element, ok := c.value()
		if !ok {
			return false
		}
		if !visit(element) || c.take(']') {
			return true
		}
		if !c.take(',') {
			return false
		}
	}
}

// memberOf returns the value of the member of the given name in the JSON object raw is, as it is written, and
// nil when there is none.
func memberOf(raw []byte, name string) (value []byte) {
	members(raw, func(member string, v []byte) bool {
		if strings.EqualFold(member, name) {
			value = v
		}
		return true
	})
	return value
}

// isNull reports whether a JSON value is missing or null.
func isNull(raw []byte) bool {
	return len(raw) == 0 || string(raw) == "null"
}

// textOf returns the text a JSON value stands for, when the value is a string of no more than limit bytes.
func textOf(value []byte, limit int) (text string, ok bool) {
	// Written out, a character can take six bytes: a backslash, "u" and four digits.
	if len(value) < 2 || value[0] != '"' || len(value) > 6*limit+2 {
		return "", false
	}
	if json.Unmarshal(value, &text) != nil || len(text) > limit {
		return "", false
	}
	return text, true
}
