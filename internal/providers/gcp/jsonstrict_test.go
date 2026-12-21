package gcp

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"testing"
)

var errAny = errors.New("any")

func TestParseStrict(t *testing.T) {
	nest := func(n int) string { return strings.Repeat("[", n) + strings.Repeat("]", n) }
	cases := []struct {
		name, in string
		err      error // nil: accepted; errAny: any error
	}{
		{"object", `{"a":1,"b":[true,null,"x"]}`, nil},
		{"spaces around", " \t{\"a\":1} \r", nil},
		{"duplicate key", `{"a":1,"a":2}`, errDuplicateKey},
		{"duplicate by escape", `{"a":1,"a":2}`, errDuplicateKey},
		{"nested duplicate", `{"x":{"a":1,"a":1}}`, errDuplicateKey},
		{"same key in sibling objects", `[{"a":1},{"a":2}]`, nil},
		{"keys differing in case", `{"a":1,"A":2}`, nil},
		{"invalid utf-8", "{\"a\":\"\xff\"}", errNotUTF8},
		{"at the depth bound", nest(maxDepth), nil},
		{"over the depth bound", nest(maxDepth + 1), errTooDeep},
		{"trailing value", `{"a":1} {"b":2}`, errTrailing},
		{"trailing garbage", `{"a":1}x`, errAny},
		{"empty", "  ", errEmptyValue},
		{"truncated", `{"a":`, errAny},
		{"bare scalar", `12`, nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			v, err := parseStrict([]byte(tc.in))
			switch {
			case tc.err == nil && err != nil:
				t.Fatalf("refused: %v", err)
			case tc.err == errAny && err == nil:
				t.Fatalf("accepted: %v", v)
			case tc.err != nil && tc.err != errAny && !errors.Is(err, tc.err):
				t.Fatalf("error %v, want %v", err, tc.err)
			}
		})
	}
	v, err := parseStrict([]byte(`{"n":12345678901234567890}`))
	if err != nil || v.(map[string]any)["n"].(json.Number).String() != "12345678901234567890" {
		t.Fatalf("numbers are not kept exactly: %v %v", v, err)
	}
}

func readAll(in string, limit int64) ([]string, []error) {
	lr := newLineReader(strings.NewReader(in), limit)
	var lines []string
	var errs []error
	for {
		l, _, err := lr.next()
		if errors.Is(err, io.EOF) {
			return lines, errs
		}
		if err != nil {
			errs = append(errs, err)
			if errors.Is(err, errFileTooBig) {
				return lines, errs
			}
			continue
		}
		lines = append(lines, string(l))
	}
}

func TestLineReader(t *testing.T) {
	lines, errs := readAll("a\r\nb\nc", 100)
	if strings.Join(lines, "|") != "a|b|c" || len(errs) != 0 {
		t.Fatalf("%q %v", lines, errs)
	}
	at := strings.Repeat("x", maxLineBytes)
	lines, errs = readAll(at+"\n"+at+"\r\nz\n"+at, 1<<30)
	if len(lines) != 4 || len(errs) != 0 {
		t.Fatalf("lines at the bound: %d lines, %v", len(lines), errs)
	}
	over := at + "x"
	lines, errs = readAll("a\n"+over+"\nb\n"+over, 1<<30)
	if strings.Join(lines, "|") != "a|b" || len(errs) != 2 || !errors.Is(errs[0], errLineTooLong) || !errors.Is(errs[1], errLineTooLong) {
		t.Fatalf("%q %v", lines, errs)
	}
	lines, errs = readAll("aaaa\nbbbb\ncccc\n", 10)
	if strings.Join(lines, "|") != "aaaa|bbbb" || len(errs) != 1 || !errors.Is(errs[0], errFileTooBig) {
		t.Fatalf("%q %v", lines, errs)
	}
	lines, errs = readAll("aaaa\nbbbb\n", 10)
	if len(lines) != 2 || len(errs) != 0 {
		t.Fatalf("exactly at the file bound: %q %v", lines, errs)
	}
	lr := newLineReader(strings.NewReader("a\n"+over+"\nb\n"), 1<<30)
	lr.next()
	lr.next()
	lr.next()
	if lr.line != 3 {
		t.Fatalf("a skipped line is not counted: line %d", lr.line)
	}
}

func TestLongRecord(t *testing.T) {
	long := resLine(t, typeBucket, bucket, map[string]any{"pad": strings.Repeat("x", maxLineBytes)})
	inv, ev := evaluate(t, nil, long, resLine(t, typeBucket, bucket+"2", map[string]any{}))
	g := gapsOf(inv, gapLine)
	if inv.complete() || len(g) != 1 || !strings.Contains(g[0].Description, "위치: 1") {
		t.Fatalf("a record over the bound is not reported:%s", listing(inv.gaps()))
	}
	if len(findingsOf(ev, "gcp.storage.uniform-access-off", bucket+"2")) != 1 {
		t.Fatal("reading did not go on after the long record")
	}
}

func TestFileBound(t *testing.T) {
	old := maxFileBytes
	maxFileBytes = 64
	defer func() { maxFileBytes = old }()
	inv := newInventory(baseSettings())
	if err := inv.readExport(strings.NewReader(resLine(t, typeBucket, bucket, map[string]any{})+"\n"), "big"); err != nil {
		t.Fatal(err)
	}
	if inv.complete() || len(gapsOf(inv, gapTruncated)) != 1 {
		t.Fatalf("export over the bound: %v", inv.truncated)
	}
	inv = newInventory(baseSettings())
	if err := inv.readSearch(strings.NewReader("["+strings.Repeat(" ", 100)+"]"), "big"); err != nil {
		t.Fatal(err)
	}
	if inv.complete() {
		t.Fatal("search input over the bound taken as complete")
	}
}

// FuzzParseStrict: never panics, and whatever it accepts encoding/json accepts too (it is only ever stricter),
// with the same number of top-level keys.
func FuzzParseStrict(f *testing.F) {
	for _, s := range []string{`{"a":1}`, `{"a":1,"a":2}`, `[[[[]]]]`, "{\"a\":\"\xff\"}", `{"name":"//x.googleapis.com/y","assetType":"x.googleapis.com/Y"}`, `1 2`, `"\u0000"`} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		v, err := parseStrict(data)
		if err != nil {
			return
		}
		// The comparison keeps numbers as text too: a number too large for float64 is valid JSON.
		var std any
		dec := json.NewDecoder(bytes.NewReader(data))
		dec.UseNumber()
		if err := dec.Decode(&std); err != nil {
			t.Fatalf("accepted what encoding/json refuses: %v", err)
		}
		if m, ok := v.(map[string]any); ok {
			if sm, ok := std.(map[string]any); !ok || len(sm) != len(m) {
				t.Fatal("key sets differ")
			}
		}
	})
}

// FuzzReadExport: any input is read without panicking, every finding is valid, and text repeated from the
// input carries no control characters.
func FuzzReadExport(f *testing.F) {
	f.Add([]byte(`{"name":"//storage.googleapis.com/b","assetType":"storage.googleapis.com/Bucket","ancestors":["projects/1001"],"iamPolicy":{"bindings":[{"role":"roles/owner","members":["allUsers","\u001b[31m"]}]}}` + "\n"))
	f.Add([]byte(`{"name":"//compute.googleapis.com/f","assetType":"compute.googleapis.com/Firewall","ancestors":["projects/1001"],"resource":{"data":{"sourceRanges":["0.0.0.0/0"],"allowed":[{"IPProtocol":"tcp","ports":["1-x"]}]}}}`))
	f.Add([]byte("\n\n{}\r\n[]"))
	f.Fuzz(func(t *testing.T, data []byte) {
		inv := newInventory(baseSettings())
		if err := inv.readExport(bytes.NewReader(data), "fuzz"); err != nil && !errors.Is(err, errStop) {
			t.Fatal(err)
		}
		ev := newEvaluation(inv.s, inv, testNow)
		ev.run()
		for _, fd := range append(inv.gaps(), ev.findings...) {
			fd.Provider = ID
			if err := fd.Normalize(); err != nil {
				t.Fatal(err)
			}
			for _, s := range []string{fd.Title, fd.Location.Resource} {
				if strings.ContainsAny(s, "\x1b\n\r\x00‮") {
					t.Fatalf("control character in %q", s)
				}
			}
		}
	})
}

// FuzzCovers: never panics, and a list that contains 0.0.0.0/0 always covers IPv4.
func FuzzCovers(f *testing.F) {
	f.Add("10.0.0.0/8,0.0.0.0/1")
	f.Add("::/1,8000::/1")
	f.Fuzz(func(t *testing.T, s string) {
		ranges := strings.Split(s, ",")
		coversEverything(ranges)
		if v4, _, _ := coversEverything(append(ranges, "0.0.0.0/0")); !v4 {
			t.Fatal("0.0.0.0/0 does not cover IPv4")
		}
	})
}
