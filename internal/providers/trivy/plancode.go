package trivy

import (
	"bytes"
	"fmt"
	"sort"
	"strconv"
	"strings"
)

// A plan written as JSON is not handed to Trivy as it is. secgate writes the Terraform code for it, and Trivy
// examines that code like any other Terraform code. (How the plan is read: planread.go. The run: plans.go.)
//
// Trivy has a reader of its own for such a plan, and it does the same: writes code for the resources of the
// plan and examines the code. But the code that reader writes is not the plan. Each point was tried out with
// the pinned version and read off its source (pkg/iac/scanners/terraformplan/tfjson/parser; the lines are held
// in plansource_test.go, and TestWhatTrivyWritesForAPlan runs that very code):
//
//   - Of the blocks of one kind in a resource — the rules of a firewall — it writes the first and leaves the
//     others out, unless the plan describes the code it was made from and that code spells each block out.
//     Terraform does not describe blocks made by "dynamic", nor settings that are lists and are written as
//     blocks (the rules of an AWS security group); and Trivy does not find the description of a resource that
//     lies in a module or is one of several made with "count" or "for_each". A security group whose second
//     rule opens SSH to the world passes.
//   - A text of several lines is written between "<<EOF" and a line "EOF". A line of the text that reads the
//     same ends it early, and the rest of the text goes on as code: it can close the resource, so that the
//     settings after it belong to another one.
//   - The names of settings, and what a setting refers to, are written as they stand. The keys of a map are
//     quoted, with "${" left in them: the start of an expression.
//   - A list with a value in it that is not known yet (null) is written with "<nil>", which is no code. Trivy
//     logs an error and examines nothing of the plan.
//   - Every line of the code is searched for "trivy:ignore" and "tfsec:ignore", the lines that are a text of
//     the plan as well: a description can switch off the checks of the rule below it.
//
// The code written here holds every resource the plan lists as staying or being made, with every value the
// plan gives for it, and nothing in it is code that the plan chose. A text is written as one quoted string
// that stands for exactly that text (hclString). A name goes in bare only when it is a plain identifier
// (bareName). What a setting refers to is taken apart and written anew (referenceCode). No line can be read
// as an "ignore" comment, and nothing in the code calls a function, uses a module, or stands for the machine
// the code is examined on.
//
// Where the plan leaves a choice — whether a list of objects is a row of blocks or one value — the code
// follows Trivy's reader, with every object of the list and at every depth: its checks are written for code
// of that make. For a plan from which Trivy's reader loses nothing, each resource is written the same byte
// for byte (TestSameCodeAsTrivy), so that what Trivy reports for such a plan is what it would have reported
// anyway.
//
// Left open, each because the plan does not say:
//
//   - Whether a setting is a block. Only the provider's schema knows, and a plan does not hold it. A list of
//     objects whose keys are all plain names is written as blocks; of another make, as one value.
//   - Which block of the code a block of the plan was made from, when a provider keeps the blocks of a kind in
//     an order of its own (a set): what the n-th block refers to is then written into the n-th block of the
//     plan, as Trivy's reader does it.
//   - Which of several resources made with "count" or "for_each" a reference means: all of them are written
//     under the one name the code gives them.
//   - A number is read as a 64-bit floating point number, the way Trivy reads it: beyond 2^53 the last digits
//     of a whole number are lost.
//   - What is not known before the plan is applied. A setting whose value is not known is written as what the
//     code refers to there, when the plan says so; a block the code spells out, of which the plan knows
//     nothing yet, is written with what the code gives for it.
//   - The resources the plan does not touch and does not list (a plan made with "-target", a state): they are
//     not in the code.

// planCodeFile is the file the code of a plan is written to, in a folder of its own.
const planCodeFile = "main.tf"

// writtenCode is the Terraform code written for a plan.
type writtenCode struct {
	code []byte
	// spans says which lines of the code stand for which resource of the plan, in the order of the lines.
	spans []planSpan
}

// planSpan is the place of one resource in the code written for a plan.
type planSpan struct {
	first, last int
	// address is the address the plan gives the resource, written anew (resourceAddress.shown).
	address string
}

// resourceAt returns the address of the resource of the plan that the given line of the code belongs to.
func (c *writtenCode) resourceAt(line int) (address string, ok bool) {
	if c == nil {
		return "", false
	}
	i := sort.Search(len(c.spans), func(i int) bool { return c.spans[i].last >= line })
	if i == len(c.spans) || c.spans[i].first > line {
		return "", false
	}
	return c.spans[i].address, true
}

// reservedSetting lists the names that mean something to Terraform itself in a resource, whatever its type. No
// provider can have a setting of such a name (the kits providers are built with refuse it), so a plan of
// Terraform's has none; and in the code, "count = 0" would make the resource vanish.
var reservedSetting = map[string]bool{
	"count": true, "for_each": true, "provider": true, "depends_on": true,
	"lifecycle": true, "provisioner": true, "connection": true,
}

// dynamicBlock is the one name no block can have: Terraform, and Trivy with it, reads a block of that name as
// the order to make blocks.
const dynamicBlock = "dynamic"

// bareName reports whether a name can stand in code without quotes, as the name of a setting or of a block:
// letters of the English alphabet, digits and "_", not beginning with a digit. (Terraform's code takes more —
// letters of every script, and "-" — but the names providers give their settings are all of this make.)
func bareName(name string) bool {
	if name == "" {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		switch {
		case c == '_', 'a' <= c && c <= 'z', 'A' <= c && c <= 'Z':
		case '0' <= c && c <= '9' && i > 0:
		default:
			return false
		}
	}
	return true
}

// planSchema says of the settings of a resource, or of a block, what the code they were made from looks like.
type planSchema map[string]*planNode

// planNode describes one setting: blocks spelled out in the code — each with a schema of its own, in the order
// of the code — or a value, with what the code gives for it: a constant, or what it refers to.
type planNode struct {
	block    bool
	children []planSchema
	constant any
	refersTo string
}

// schemaOf reads the description of a resource, or of a block of one, the way Trivy's reader does
// (schemaForExpression): an object with "constant_value" or "references" describes a value, any other object a
// block, and a list the blocks of one kind.
func schemaOf(expressions map[string]any) planSchema {
	schema := make(planSchema, len(expressions))
	for name, expression := range expressions {
		switch e := expression.(type) {
		case map[string]any:
			constant, isConstant := e["constant_value"]
			references, refers := e["references"]
			switch {
			case isConstant:
				schema[name] = &planNode{constant: constant}
			case refers:
				node := &planNode{}
				// The first is the most exact: "aws_s3_bucket.logs.id" before "aws_s3_bucket.logs".
				if list, _ := references.([]any); len(list) > 0 {
					node.refersTo, _ = list[0].(string)
				}
				schema[name] = node
			default:
				schema[name] = &planNode{block: true, children: []planSchema{schemaOf(e)}}
			}
		case []any:
			node := &planNode{block: true}
			for _, element := range e {
				if object, ok := element.(map[string]any); ok {
					node.children = append(node.children, schemaOf(object))
				}
			}
			schema[name] = node
		}
	}
	return schema
}

// planBlock is a block of the code to write: a resource, or a block inside one.
type planBlock struct {
	kind   string
	labels []string
	// settings holds what the plan gives for each setting, or a reference.
	settings map[string]any
	blocks   []*planBlock
}

// reference is what a setting refers to, as code that is ready to be written (referenceCode).
type reference string

// bodyOf makes a block of what the plan gives for a resource (top), or for a block inside one. Every value
// becomes a setting, except the lists of objects and the objects that are written as blocks of their own
// (blocksOf).
//
// What the plan does not know yet is written as the code describes it. A setting without a value is written
// as what the code refers to there: it is how Trivy tells which bucket a rule belongs to. And a block the code
// spells out, of which the plan has none, is written as the code has it (bodyOfCode): Terraform leaves out all
// blocks of a kind when it cannot tell yet how many a "dynamic" will add to them, and the ones that are
// spelled out will be there whatever it adds.
func bodyOf(schema planSchema, values map[string]any, suffix string, top bool) *planBlock {
	b := &planBlock{settings: make(map[string]any, len(values))}
	written := make(map[string]bool)
	for _, name := range sortedNames(values) {
		value := values[name]
		if value == nil {
			// Not set.
			continue
		}
		node := schema[name]
		objects, asBlocks := blocksOf(name, value, node)
		if !asBlocks {
			b.settings[name] = value
			continue
		}
		for i, object := range objects {
			if object == nil {
				// Not known yet.
				continue
			}
			var inner planSchema
			if node != nil && node.block && i < len(node.children) {
				inner = node.children[i]
			}
			child := bodyOf(inner, object, suffix, false)
			child.kind = name
			b.blocks = append(b.blocks, child)
			written[name] = true
		}
	}
	for _, name := range sortedNodes(schema) {
		node := schema[name]
		if !bareName(name) || top && reservedSetting[name] {
			continue
		}
		_, isSetting := b.settings[name]
		switch {
		case node.block:
			if name == dynamicBlock || written[name] || isSetting {
				continue
			}
			for _, inner := range node.children {
				child := bodyOfCode(inner, suffix)
				child.kind = name
				b.blocks = append(b.blocks, child)
			}
		default:
			// A setting the plan has an entry for is as the plan says, also when that is "not set".
			if _, given := values[name]; given {
				continue
			}
			if code := referenceCode(node.refersTo, suffix); code != "" {
				b.settings[name] = reference(code)
			}
		}
	}
	return b
}

// bodyOfCode makes a block of what the plan says about the code alone: the constants the code gives, what it
// refers to, and the blocks it spells out inside.
func bodyOfCode(schema planSchema, suffix string) *planBlock {
	b := &planBlock{settings: make(map[string]any, len(schema))}
	for _, name := range sortedNodes(schema) {
		node := schema[name]
		if !bareName(name) {
			continue
		}
		switch {
		case node.block:
			if name == dynamicBlock {
				continue
			}
			for _, inner := range node.children {
				child := bodyOfCode(inner, suffix)
				child.kind = name
				b.blocks = append(b.blocks, child)
			}
		case node.constant != nil:
			b.settings[name] = node.constant
		default:
			if code := referenceCode(node.refersTo, suffix); code != "" {
				b.settings[name] = reference(code)
			}
		}
	}
	return b
}

// blocksOf decides whether the value of a setting is written as blocks, and returns the object of each: a nil
// in the list stands for one that is not known yet. A list is written as blocks when it holds objects and
// nothing else, an object alone only when the code spells it out as a block (node). Every one of them must be
// fit for a block: the names in it are written bare.
func blocksOf(name string, value any, node *planNode) (objects []map[string]any, asBlocks bool) {
	spelledOut := node != nil && node.block
	var list []any
	switch v := value.(type) {
	case []any:
		list = v
	case map[string]any:
		if !spelledOut {
			return nil, false
		}
		list = []any{v}
	default:
		return nil, false
	}
	if name == dynamicBlock {
		return nil, false
	}
	objects = make([]map[string]any, len(list))
	found := false
	for i, element := range list {
		switch object := element.(type) {
		case nil:
		case map[string]any:
			for key := range object {
				if !bareName(key) {
					return nil, false
				}
			}
			objects[i], found = object, true
		default:
			return nil, false
		}
	}
	// A list without a single object is a value — "[]", or a list of what is not known yet — unless the code
	// spells blocks out there: then it is the blocks of that kind, and there are none.
	return objects, found || spelledOut
}

// ambientRoot lists the names a reference must not begin with. What they stand for is not of the plan: in
// Trivy, "path.cwd" is the folder Trivy runs in on the machine that examines the code, and "terraform.workspace"
// always reads "default".
var ambientRoot = map[string]bool{"path": true, "terraform": true}

// referenceCode writes what a setting refers to as code: a name, then names behind a dot and keys in brackets
// ("aws_s3_bucket.logs[0].id"). It is "" for a text of any other make, for a single name, and for what is not
// of the plan (ambientRoot). The text is taken apart and put together anew, so nothing but such a reference
// can come out.
//
// suffix is added to the name of the thing referred to — the second name, or the third after "data" — as
// Trivy's reader does it: within a module, a reference then finds the resource of the same module, which is
// written under its name with that suffix.
func referenceCode(text, suffix string) string {
	if len(text) > maxPlanReference {
		return ""
	}
	name, rest := leadingName(text)
	if name == "" || ambientRoot[name] {
		return ""
	}
	var code strings.Builder
	code.WriteString(name)
	named := 1
	if name == "data" {
		named = 2
	}
	// names counts the names behind the first, while there was nothing but names.
	names, dots := 0, 0
	for rest != "" {
		switch rest[0] {
		case '.':
			name, rest = leadingName(rest[1:])
			if name == "" {
				return ""
			}
			dots++
			code.WriteString("." + name)
			if names >= 0 {
				if names++; names == named {
					code.WriteString(suffix)
				}
			}
		case '[':
			key, isText, behind, ok := leadingKey(rest)
			if !ok {
				return ""
			}
			if isText {
				key = hclString(key)
			}
			code.WriteString("[" + key + "]")
			rest, names = behind, -1
		default:
			return ""
		}
	}
	if dots == 0 {
		return ""
	}
	return code.String()
}

// codeWriter collects the code, up to maxPlanCode: over is set when there would be more.
type codeWriter struct {
	buf   bytes.Buffer
	lines int
	over  bool
}

func (w *codeWriter) text(s string) {
	if w.over || w.buf.Len()+len(s) > maxPlanCode {
		w.over = true
		return
	}
	w.buf.WriteString(s)
	w.lines += strings.Count(s, "\n")
}

// block writes a block with all it holds, the way Trivy's reader lays code out (renderBlock): the settings by
// name, then the blocks by kind — those of one kind in the order of the plan.
func (w *codeWriter) block(b *planBlock, indent string) {
	w.text(indent + b.kind)
	for _, label := range b.labels {
		w.text(" " + hclString(label))
	}
	w.text(" {\n")
	for _, name := range sortedNames(b.settings) {
		w.text(indent + "  " + name + " = ")
		w.value(indent, b.settings[name])
		w.text("\n")
	}
	sort.SliceStable(b.blocks, func(i, j int) bool { return b.blocks[i].kind < b.blocks[j].kind })
	for _, child := range b.blocks {
		if w.over {
			return
		}
		w.block(child, indent+"  ")
	}
	w.text(indent + "}\n")
}

// value writes a value of the plan: a text, a number, true or false, null, a list or a map of values. The
// layout is that of Trivy's reader (renderAttributeValue).
func (w *codeWriter) value(indent string, value any) {
	if w.over {
		return
	}
	switch v := value.(type) {
	case reference:
		w.text(string(v))
	case string:
		w.text(hclString(v))
	case float64:
		// As Go prints a number, which is how Trivy's reader writes it: "80", "0.5", "1e+06".
		w.text(strconv.FormatFloat(v, 'g', -1, 64))
	case bool:
		w.text(strconv.FormatBool(v))
	case map[string]any:
		if len(v) == 0 {
			w.text("{}")
			return
		}
		w.text("{\n")
		inner := indent + "  "
		for _, key := range sortedNames(v) {
			if v[key] == nil {
				continue
			}
			w.text(inner + "  " + hclString(key) + " = ")
			w.value(inner, v[key])
			w.text("\n")
		}
		w.text(inner + "}")
	case []any:
		if len(v) == 0 {
			w.text("[]")
			return
		}
		w.text("[\n")
		inner := indent + "  "
		for i, element := range v {
			w.text(inner + "  ")
			w.value(inner, element)
			if i != len(v)-1 {
				w.text(",")
			}
			w.text("\n")
		}
		w.text(inner + "]")
	default:
		// A value of a list that is not known yet. (Go's JSON library gives nothing but the kinds above.)
		w.text("null")
	}
}

func sortedNames(m map[string]any) []string {
	names := make([]string, 0, len(m))
	for name := range m {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

func sortedNodes(schema planSchema) []string {
	names := make([]string, 0, len(schema))
	for name := range schema {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

// hclString writes a text as a quoted string of Terraform code that stands for exactly that text, whatever the
// text holds. The rules are those of the library Trivy reads code with (hashicorp/hcl v2.25.0, hclsyntax:
// scan_tokens.rl for where a string ends and an expression begins, ParseStringLiteralToken for what an escape
// stands for), and TestTrivyReadsTextAsWritten has Trivy read back what is written here:
//
//   - A quote and a backslash are escaped, and a line break and a tab written as their escapes: the string
//     stays on its line.
//   - "${" and "%{" would begin an expression. The sign before the brace is doubled, which is the escape for
//     it — of any number of signs in a row only the last, because only that one is read with the brace.
//   - What does not print is written by its number. (Go prints such a character as an escape Terraform's code
//     does not have.)
//   - The "t" of "trivy:" and "tfsec:" is written by its number: Trivy searches the lines of the code for
//     those words, wherever they stand, and takes what follows for an order to ignore findings
//     (pkg/iac/ignore of the pinned version).
func hclString(text string) string {
	var code strings.Builder
	code.Grow(len(text) + 2)
	code.WriteByte('"')
	for i, r := range text {
		switch {
		case r == '"' || r == '\\':
			code.WriteByte('\\')
			code.WriteRune(r)
		case r == '\n':
			code.WriteString(`\n`)
		case r == '\r':
			code.WriteString(`\r`)
		case r == '\t':
			code.WriteString(`\t`)
		case (r == '$' || r == '%') && strings.HasPrefix(text[i+1:], "{"):
			code.WriteRune(r)
			code.WriteRune(r)
		case r == 't' && (strings.HasPrefix(text[i:], "trivy:") || strings.HasPrefix(text[i:], "tfsec:")):
			writeByNumber(&code, r)
		case !strconv.IsPrint(r):
			writeByNumber(&code, r)
		default:
			// A byte that is no UTF-8 arrives here as the replacement character, and is written as that.
			code.WriteRune(r)
		}
	}
	code.WriteByte('"')
	return code.String()
}

// writeByNumber writes a character as the escape that gives its number: a backslash, "u" and four digits, or
// "U" and eight.
func writeByNumber(code *strings.Builder, r rune) {
	code.WriteByte('\\')
	if r < 0x10000 {
		fmt.Fprintf(code, "u%04x", r)
		return
	}
	fmt.Fprintf(code, "U%08x", r)
}
