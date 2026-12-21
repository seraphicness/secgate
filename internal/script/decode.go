package script

import (
	"context"
	"errors"
	"fmt"
	"math"
	"regexp"
	"strconv"
	"strings"

	"go.starlark.net/starlark"
)

// maxMapEntries bounds the entries of one mapping handed to a script. Starlark's dictionaries hash short
// strings without a seed, so many keys chosen to collide make every insertion slower than the last; the bound
// keeps the worst case of one mapping within a fraction of a second.
const maxMapEntries = 10_000

// maxNumberText bounds the spelling of a number: a longer one is refused rather than converted (converting
// decimal text of millions of digits takes seconds and cannot be cancelled).
const maxNumberText = 100

// format is a language decode() and the read_* functions understand.
type format string

const (
	formatJSONName format = "json"
	formatYAMLName format = "yaml"
	formatTOMLName format = "toml"
)

// decodeDoc parses data in the given format and turns it into Starlark values.
//
// Values become: a mapping a dict (keys in the order written), a sequence a list, a string a string, true and
// false a bool, null (JSON, YAML) None, an integer an int when it fits 64 bits (a larger one is an error), a
// number with a fraction or an exponent a float; a date or time (TOML, YAML timestamps) and YAML binary data
// stay the text they were written as. A YAML scalar with a tag of its own ("!thing") is an error.
func decodeDoc(ctx context.Context, f format, data []byte) (starlark.Value, error) {
	var (
		root *node
		err  error
	)
	switch f {
	case formatJSONName:
		root, err = parseJSON(data)
	case formatYAMLName:
		root, err = parseYAML(data)
	case formatTOMLName:
		root, err = parseTOML(data)
	default:
		return nil, fmt.Errorf("형식 %q 는 모르는 형식이에요 (json · yaml · toml)", shown(string(f), 20))
	}
	if err != nil {
		return nil, err
	}
	c := &converter{ctx: ctx, format: f}
	return c.value(root, 0)
}

type converter struct {
	ctx    context.Context
	format format
	seen   int
}

func (c *converter) value(n *node, depth int) (starlark.Value, error) {
	if depth > maxDocDepth {
		return nil, errTooDeep
	}
	if c.seen++; c.seen%1024 == 0 {
		if err := c.ctx.Err(); err != nil {
			return nil, err
		}
	}
	switch n.kind {
	case seqNode:
		items := make([]starlark.Value, 0, len(n.items))
		for _, item := range n.items {
			v, err := c.value(item, depth+1)
			if err != nil {
				return nil, err
			}
			items = append(items, v)
		}
		return starlark.NewList(items), nil
	case mapNode:
		if len(n.keys) > maxMapEntries {
			return nil, fmt.Errorf("%d번째 줄: 한 묶음에 값이 %d개를 넘어요", n.line, maxMapEntries)
		}
		d := starlark.NewDict(len(n.keys))
		for i, key := range n.keys {
			v, err := c.value(n.vals[i], depth+1)
			if err != nil {
				return nil, err
			}
			if err := d.SetKey(starlark.String(key), v); err != nil {
				return nil, err
			}
		}
		return d, nil
	}
	if n.str {
		return starlark.String(n.text), nil
	}
	return c.scalar(n)
}

func (c *converter) scalar(n *node) (starlark.Value, error) {
	text := n.text
	switch c.format {
	case formatJSONName:
		switch text {
		case "true":
			return starlark.True, nil
		case "false":
			return starlark.False, nil
		case "null":
			return starlark.None, nil
		}
		if strings.ContainsAny(text, ".eE") {
			return parseFloat(n.line, text)
		}
		return parseInt(n.line, text)
	case formatTOMLName:
		switch {
		case text == "true":
			return starlark.True, nil
		case text == "false":
			return starlark.False, nil
		case strings.ContainsAny(text, ":") || strings.Count(text, "-") >= 2 && !strings.ContainsAny(text, "eE"):
			return starlark.String(text), nil // a date, a time or both
		case strings.HasPrefix(text, "0x"), strings.HasPrefix(text, "0o"), strings.HasPrefix(text, "0b"):
			return parseInt(n.line, text)
		case strings.ContainsAny(text, ".eEin"): // a fraction, an exponent, inf, nan
			return parseFloat(n.line, text)
		}
		return parseInt(n.line, text)
	}
	switch n.tag {
	case "!!bool":
		return starlark.Bool(strings.EqualFold(text, "true")), nil
	case "!!null":
		return starlark.None, nil
	case "!!int":
		return parseInt(n.line, text)
	case "!!float":
		// The YAML reader tags an integer too large for 64 bits as a float; it would lose digits.
		if integerText.MatchString(text) {
			return parseInt(n.line, text)
		}
		return parseFloat(n.line, text)
	case "!!timestamp", "!!binary":
		return starlark.String(text), nil
	}
	return nil, fmt.Errorf("%d번째 줄: 태그 %q 가 붙은 값은 읽지 않아요", n.line, shown(n.tag, 40))
}

var integerText = regexp.MustCompile(`^[-+]?[0-9][0-9_]*$`)

var errNumber = errors.New("숫자로 읽을 수 없어요")

func parseInt(line int, text string) (starlark.Value, error) {
	if len(text) > maxNumberText {
		return nil, fmt.Errorf("%d번째 줄: 숫자가 %d자를 넘어요", line, maxNumberText)
	}
	v, err := strconv.ParseInt(strings.ReplaceAll(text, "_", ""), 0, 64)
	if err != nil {
		if errors.Is(err, strconv.ErrRange) {
			return nil, fmt.Errorf("%d번째 줄: 정수가 64비트를 넘어요", line)
		}
		return nil, fmt.Errorf("%d번째 줄: %w", line, errNumber)
	}
	return starlark.MakeInt64(v), nil
}

func parseFloat(line int, text string) (starlark.Value, error) {
	if len(text) > maxNumberText {
		return nil, fmt.Errorf("%d번째 줄: 숫자가 %d자를 넘어요", line, maxNumberText)
	}
	t := strings.ToLower(strings.ReplaceAll(text, "_", ""))
	switch strings.TrimLeft(t, "+-.") {
	case "inf":
		if strings.HasPrefix(t, "-") {
			return starlark.Float(math.Inf(-1)), nil
		}
		return starlark.Float(math.Inf(1)), nil
	case "nan":
		return starlark.Float(math.NaN()), nil
	}
	v, err := strconv.ParseFloat(t, 64)
	if err != nil {
		return nil, fmt.Errorf("%d번째 줄: %w", line, errNumber)
	}
	return starlark.Float(v), nil
}
