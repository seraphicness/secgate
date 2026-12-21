package script

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"go.starlark.net/starlark"
)

func decodeString(t *testing.T, f format, in string) (string, error) {
	t.Helper()
	v, err := decodeDoc(context.Background(), f, []byte(in))
	if err != nil {
		return "", err
	}
	return v.String(), nil
}

func TestDecodeValues(t *testing.T) {
	cases := []struct {
		f    format
		in   string
		want string
	}{
		{"json", `{"b": [1, -2, 1.5, 1e3, true, false, null, "s"], "a": {}}`, `{"b": [1, -2, 1.5, 1000.0, True, False, None, "s"], "a": {}}`},
		{"json", `-0`, `0`},
		{"json", `9223372036854775807`, `9223372036854775807`},
		{"json", `"\u00e9\n"`, `"é\n"`},
		{"yaml", "b: [1, 0x10, 0o17, 1.5, .inf, -.inf, true, ~, null, x, '1']\na:\n", `{"b": [1, 16, 15, 1.5, +inf, -inf, True, None, None, "x", "1"], "a": None}`},
		{"yaml", "t: 2001-12-14\nn: !!str 5\nbin: !!binary aGk=\n", `{"t": "2001-12-14", "n": "5", "bin": "aGk="}`},
		{"yaml", "", `{}`},
		{"yaml", "a: &x [1]\nb: *x\n", `{"a": [1], "b": [1]}`},
		{"toml", "a = 1\nb = 0x1F\nc = 0o17\nd = 0b11\ne = 1_000\nf = 1.5\ng = -inf\nh = 1e-2\ni = true\nj = 1979-05-27\nk = 07:32:00\nl = 1979-05-27T07:32:00Z\nm = 'lit'\n[t]\nx = [1, \"s\"]\n[[arr]]\ny = 1\n[[arr]]\ny = 2\n",
			`{"a": 1, "b": 31, "c": 15, "d": 3, "e": 1000, "f": 1.5, "g": -inf, "h": 0.01, "i": True, "j": "1979-05-27", "k": "07:32:00", "l": "1979-05-27T07:32:00Z", "m": "lit", "t": {"x": [1, "s"]}, "arr": [{"y": 1}, {"y": 2}]}`},
		{"toml", "a.b.c = 1\n", `{"a": {"b": {"c": 1}}}`},
	}
	for _, c := range cases {
		got, err := decodeString(t, c.f, c.in)
		if err != nil {
			t.Fatalf("%s %q: %v", c.f, c.in, err)
		}
		if got != c.want {
			t.Fatalf("%s %q:\n got %s\nwant %s", c.f, c.in, got, c.want)
		}
	}
}

func TestDecodeRefuses(t *testing.T) {
	deep := func(open, close string, n int) string { return strings.Repeat(open, n) + strings.Repeat(close, n) }
	cases := []struct {
		f        format
		in       string
		fragment string
	}{
		{"json", `{"a": 1, "a": 2}`, "두 번"},
		{"json", "\ufeff{}", "BOM"},
		{"json", "{} {}", "뒤에"},
		{"json", "[1,]", "JSON"},
		{"json", "\xff", "UTF-8"},
		{"json", "[1", "끊겼"},
		{"json", deep("[", "]", 66), "겹쳐"},
		{"json", "1" + strings.Repeat("0", 100), "100자"},
		{"json", "1" + strings.Repeat("0", 30), "64비트"},
		{"json", "1e999", "숫자"},
		{"json", "0." + strings.Repeat("1", 99), "100자"},
		{"yaml", "a: 1\na: 2\n", "두 번"},
		{"yaml", "a: 1\n---\nb: 2\n", "둘 이상"},
		{"yaml", "<<: {a: 1}\n", "병합"},
		{"yaml", "a: !thing x\n", "태그"},
		{"yaml", "? [a]\n: 1\n", "키"},
		{"yaml", "a: [", "YAML"},
		{"yaml", "a: 99999999999999999999\n", "64비트"},
		{"yaml", deep("[", "]", 66), "겹쳐"},
		{"toml", "a = 1\na = 2\n", "TOML"},
		{"toml", "a = \n", "TOML"},
		{"toml", "[t]\n[t]\n", "TOML"},
		{"toml", "a = 99999999999999999999\n", "64비트"},
		{"toml", "a = " + deep("[", "]", 66) + "\n", "겹쳐"},
		{"xml", "<a/>", "모르는 형식"},
	}
	for _, c := range cases {
		_, err := decodeString(t, c.f, c.in)
		if err == nil || !strings.Contains(err.Error(), c.fragment) {
			t.Fatalf("%s %q: err %v; want one mentioning %q", c.f, shown(c.in, 40), err, c.fragment)
		}
	}
	// At the depth bound and the number bounds: accepted.
	for _, c := range []struct {
		f  format
		in string
	}{
		{"json", deep("[", "]", 64)},
		{"json", "1" + strings.Repeat("0", 17)},
		{"json", "0." + strings.Repeat("1", 98)},
	} {
		if _, err := decodeString(t, c.f, c.in); err != nil {
			t.Fatalf("%s %q: %v", c.f, shown(c.in, 40), err)
		}
	}
}

func TestDecodeBounds(t *testing.T) {
	entries := func(n int) string {
		var b strings.Builder
		b.WriteByte('{')
		for i := 0; i < n; i++ {
			if i > 0 {
				b.WriteByte(',')
			}
			fmt.Fprintf(&b, `"k%d":1`, i)
		}
		b.WriteByte('}')
		return b.String()
	}
	if _, err := decodeString(t, "json", entries(maxMapEntries)); err != nil {
		t.Fatal(err)
	}
	if _, err := decodeString(t, "json", entries(maxMapEntries+1)); err == nil || !strings.Contains(err.Error(), "10000") {
		t.Fatalf("err %v", err)
	}
	// Values in total, YAML aliases followed: a document of a few hundred bytes that would expand to billions.
	bomb := "a: &a [x, x, x, x, x, x, x, x, x, x]\nb: &b [*a, *a, *a, *a, *a, *a, *a, *a, *a, *a]\nc: &c [*b, *b, *b, *b, *b, *b, *b, *b, *b, *b]\n" +
		"d: &d [*c, *c, *c, *c, *c, *c, *c, *c, *c, *c]\ne: &e [*d, *d, *d, *d, *d, *d, *d, *d, *d, *d]\nf: [*e, *e, *e, *e, *e, *e, *e, *e, *e, *e]\n"
	if _, err := decodeString(t, "yaml", bomb); err == nil || !strings.Contains(err.Error(), "100000") {
		t.Fatalf("err %v", err)
	}
	list := "[" + strings.Repeat("1,", maxDocNodes) + "1]"
	if _, err := decodeString(t, "json", list); err == nil {
		t.Fatal("more values than the bound were accepted")
	}
}

// TestDecodeTime: inputs of the size a script may hand over that are slow in a careless reader stay fast.
func TestDecodeTime(t *testing.T) {
	var toml strings.Builder
	for i := 0; i < 90_000; i++ {
		fmt.Fprintf(&toml, "k%d = %d\n", i, i)
	}
	var colliding strings.Builder
	colliding.WriteByte('{')
	for i := 0; i < maxMapEntries; i++ {
		if i > 0 {
			colliding.WriteByte(',')
		}
		fmt.Fprintf(&colliding, `"%c%c%c":1`, 'a'+i%26, 'a'+i/26%26, 'a'+i/676%26)
	}
	colliding.WriteByte('}')
	for _, c := range []struct {
		f  format
		in string
	}{
		{"toml", toml.String()},
		{"json", colliding.String()},
	} {
		start := time.Now()
		_, err := decodeString(t, c.f, c.in)
		if err != nil && !strings.Contains(err.Error(), "10000") {
			t.Fatal(err)
		}
		if d := time.Since(start); d > 2*time.Second {
			t.Fatalf("%s of %d bytes took %s", c.f, len(c.in), d)
		}
	}
}

func TestDecodeCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := decodeDoc(ctx, "json", []byte("["+strings.Repeat("1,", 5000)+"1]")); err == nil {
		t.Fatal("a cancelled conversion went on")
	}
}

func TestDecodeFromScript(t *testing.T) {
	tr := tree("a.json", `{"debug": true}`, "b.yaml", "a: [", "c.toml", "x = 1\n")
	out := run(t, `
def check():
    if read_json("a.json") != {"debug": True}:
        fail("json")
    if read_yaml("b.yaml") != None:
        fail("broken yaml")
    if read_toml("c.toml") != {"x": 1}:
        fail("toml")
    if decode("yaml", "a: 1") != {"a": 1}:
        fail("decode")
    v = read_json("a.json")
    v["debug"] = False
    if read_json("a.json") != {"debug": True}:
        fail("shared")
`, tr, testLimits())
	mustFinish(t, out)
	if len(out.Gaps) != 1 || out.Gaps[0].ID != gapFileUndecodable || out.Gaps[0].Location.Path != "b.yaml" {
		t.Fatalf("gaps %+v", out.Gaps)
	}
	mustFail(t, run(t, "def check():\n    decode('json', '{')\n", nil, testLimits()), FailError, "decode()")
	mustFail(t, run(t, "def check():\n    decode('xml', '{')\n", nil, testLimits()), FailError, "모르는 형식")
	_ = starlark.None
}
