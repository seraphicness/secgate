package plugin

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/seraphicness/secgate/internal/core"
	"github.com/seraphicness/secgate/internal/engine"
)

func testExpectation() expectation {
	return expectation{
		plugin:      "proto-scan",
		checks:      []engine.CheckSpec{CheckBinaryKeys},
		files:       []batchFile{{Path: "a.bin", Content: []byte("0123456789")}, {Path: "b/c.bin", Content: []byte("xy")}},
		maxFindings: 3,
	}
}

const (
	hello   = `{"type":"hello","protocol":1,"plugin":"proto-scan","version":"0.1.0"}`
	done2   = `{"type":"done","files":2}`
	finding = `{"type":"finding","check":"secret.binary-keys","id":"key.der-private","severity":"critical","title":"키","path":"a.bin","offset":2,"length":8,"description":"줄\n줄","remediation":"","evidence":"DER, 8바이트","confidence":"high","cwe":["CWE-321"]}`
	gap     = `{"type":"gap","check":"secret.binary-keys","id":"gap.pem-unverified","path":"b/c.bin","reason":"모르겠어요"}`
)

// with replaces one field of the finding message.
func with(msg, old, new string) string {
	if !strings.Contains(msg, old) {
		panic("test message does not contain " + old)
	}
	return strings.Replace(msg, old, new, 1)
}

func TestParseAnswerAccepts(t *testing.T) {
	ans, err := parseAnswer(frameOf(hello, finding, gap, done2), testExpectation())
	if err != nil {
		t.Fatal(err)
	}
	if ans.Version != "0.1.0" || len(ans.Findings) != 2 {
		t.Fatalf("answer: %+v", ans)
	}
	f, g := ans.Findings[0], ans.Findings[1]
	if f.Kind != core.KindSecret || f.Check != CheckBinaryKeys.ID || f.Location.Path != "a.bin" || f.Anchor == "" || f.Location.Resource != "offset 0x2, 8바이트" {
		t.Fatalf("finding: %+v", f)
	}
	f.Provider = ProtoScanID
	if err := f.Normalize(); err != nil {
		t.Fatal(err)
	}
	if g.Kind != core.KindGap || g.ID != "gap.pem-unverified" || g.Severity != core.SeverityHigh || g.Location.Path != "b/c.bin" {
		t.Fatalf("gap: %+v", g)
	}
	// The anchor is the hash of the bytes pointed at: other bytes, another anchor; same bytes, same anchor.
	exp := testExpectation()
	exp.files[0].Content = []byte("01abcdefgh")
	other, err := parseAnswer(frameOf(hello, finding, done2), exp)
	if err != nil {
		t.Fatal(err)
	}
	if other.Findings[0].Anchor == f.Anchor {
		t.Fatal("anchor does not depend on the bytes")
	}
	exp.files[0].Content = []byte("XX23456789")
	same, _ := parseAnswer(frameOf(hello, finding, done2), exp)
	if same.Findings[0].Anchor != f.Anchor {
		t.Fatal("anchor depends on bytes outside the span")
	}
	// Edge values that are allowed.
	for _, msg := range []string{
		with(finding, `"offset":2,"length":8`, `"offset":0,"length":10`),
		with(finding, `"offset":2,"length":8`, `"offset":9,"length":1`),
		with(finding, `"confidence":"high"`, `"confidence":"low"`),
		with(finding, `"title":"키"`, `"title":"`+strings.Repeat("가", maxTitleRunes)+`"`),
		with(finding, `"evidence":"DER, 8바이트"`, `"evidence":"`+strings.Repeat("e", maxEvidenceRunes)+`"`),
		with(finding, `"cwe":["CWE-321"]`, `"cwe":[]`),
		with(finding, `"cwe":["CWE-321"]`, `"cwe":null`),
		with(finding, `"cwe":["CWE-321"]`, `"cwe":["CWE-1","CWE-2","CWE-3","CWE-4","CWE-5","CWE-6","CWE-7","CWE-8","CWE-9","CWE-10","CWE-11","CWE-12"]`),
		with(gap, `"path":"b/c.bin"`, `"path":""`),
	} {
		if _, err := parseAnswer(frameOf(hello, msg, done2), testExpectation()); err != nil {
			t.Errorf("refused %s: %v", msg, err)
		}
	}
	// Exactly maxFindings messages.
	if _, err := parseAnswer(frameOf(hello, finding, finding, gap, done2), testExpectation()); err != nil {
		t.Fatal(err)
	}
	// No file and no finding.
	exp = testExpectation()
	exp.files = nil
	if _, err := parseAnswer(frameOf(hello, `{"type":"done","files":0}`), exp); err != nil {
		t.Fatal(err)
	}
}

func TestParseAnswerRefuses(t *testing.T) {
	long := func(n int) string { return strings.Repeat("a", n) }
	cases := []struct {
		name string
		out  []byte
		want string
	}{
		{"nothing", nil, "아무것도"},
		{"no hello", frameOf(done2), "hello"},
		{"hello twice", frameOf(hello, hello, done2), "종류"},
		{"other version", frameOf(with(hello, `"protocol":1`, `"protocol":2`), done2), "규약 버전"},
		{"no version", frameOf(`{"type":"hello","plugin":"proto-scan","version":"0.1.0"}`, done2), "규약 버전"},
		{"other name", frameOf(with(hello, `"plugin":"proto-scan"`, `"plugin":"proto-scam"`), done2), "proto-scam"},
		{"bad plugin version", frameOf(with(hello, `"version":"0.1.0"`, `"version":"0.1 beta"`), done2), "버전"},
		{"empty plugin version", frameOf(with(hello, `"version":"0.1.0"`, `"version":""`), done2), "버전"},
		{"hello unknown key", frameOf(with(hello, `"version"`, `"x":1,"version"`), done2), "모르는 키"},
		{"no done", frameOf(hello, finding), "done"},
		{"done twice", frameOf(hello, done2, done2), "done 뒤에"},
		{"wrong file count", frameOf(hello, `{"type":"done","files":1}`), "파일 2개"},
		{"no file count", frameOf(hello, `{"type":"done"}`), "파일 2개"},
		{"error message", frameOf(hello, `{"type":"error","message":"디스크가 \u001b[31m 꽉 찼어요"}`), "꽉 찼어요"},
		{"unknown type", frameOf(hello, `{"type":"verdict","pass":true}`, done2), "종류"},
		{"no type", frameOf(hello, `{"check":"x"}`, done2), "종류"},
		{"not JSON", frameOf(hello, `{"type":`, done2), "읽지 못했어요"},
		{"too many", frameOf(hello, finding, finding, gap, gap, done2), "한도 3개"},
		{"too many frames", frameOf(hello, done2, done2, done2, done2, done2, done2), "메시지가 6개"},
		{"cut frame", append(frameOf(hello), 0, 0, 0, 9, '{'), "끊겼어요"},
		{"cut header", append(frameOf(hello), 0, 0), "끊겼어요"},
		{"empty frame", append(frameOf(hello), 0, 0, 0, 0), "길이가 0"},
		{"huge frame", append(frameOf(hello), rawFrame(maxOutputFrame+1, nil)...), "허용 크기"},
		{"undeclared check", frameOf(hello, with(finding, `"check":"secret.binary-keys"`, `"check":"secret.files"`), done2), "없는 검사"},
		{"gap undeclared check", frameOf(hello, with(gap, `"check":"secret.binary-keys"`, `"check":"x.y"`), done2), "없는 검사"},
		{"finding with gap id", frameOf(hello, with(finding, `"id":"key.der-private"`, `"id":"gap.x"`), done2), "id"},
		{"finding bad id", frameOf(hello, with(finding, `"id":"key.der-private"`, `"id":"Key"`), done2), "id"},
		{"finding long id", frameOf(hello, with(finding, `"id":"key.der-private"`, `"id":"`+long(65)+`"`), done2), "id"},
		{"gap without prefix", frameOf(hello, with(gap, `"id":"gap.pem-unverified"`, `"id":"pem-unverified"`), done2), "id"},
		{"bad severity", frameOf(hello, with(finding, `"severity":"critical"`, `"severity":"CRITICAL"`), done2), "심각도"},
		{"unsent file", frameOf(hello, with(finding, `"path":"a.bin"`, `"path":"../etc/passwd"`), done2), "보내지 않은"},
		{"gap unsent file", frameOf(hello, with(gap, `"path":"b/c.bin"`, `"path":"z"`), done2), "보내지 않은"},
		{"no offset", frameOf(hello, with(finding, `"offset":2,`, ``), done2), "위치"},
		{"no length", frameOf(hello, with(finding, `,"length":8`, ``), done2), "위치"},
		{"negative offset", frameOf(hello, with(finding, `"offset":2`, `"offset":-1`), done2), "위치"},
		{"zero length", frameOf(hello, with(finding, `"length":8`, `"length":0`), done2), "위치"},
		{"past the end", frameOf(hello, with(finding, `"length":8`, `"length":9`), done2), "위치"},
		{"offset past the end", frameOf(hello, with(finding, `"offset":2,"length":8`, `"offset":11,"length":1`), done2), "위치"},
		{"overflow", frameOf(hello, with(finding, `"offset":2,"length":8`, `"offset":2,"length":9223372036854775807`), done2), "위치"},
		{"fractional offset", frameOf(hello, with(finding, `"offset":2`, `"offset":2.5`), done2), "읽지 못했어요"},
		{"bad confidence", frameOf(hello, with(finding, `"confidence":"high"`, `"confidence":""`), done2), "확신도"},
		{"empty title", frameOf(hello, with(finding, `"title":"키"`, `"title":"  "`), done2), "비어"},
		{"long title", frameOf(hello, with(finding, `"title":"키"`, `"title":"`+long(maxTitleRunes+1)+`"`), done2), "300자"},
		{"long description", frameOf(hello, with(finding, `"description":"줄\n줄"`, `"description":"`+long(maxDescriptionRunes+1)+`"`), done2), "2000자"},
		{"long remediation", frameOf(hello, with(finding, `"remediation":""`, `"remediation":"`+long(maxRemediationRunes+1)+`"`), done2), "1200자"},
		{"long evidence", frameOf(hello, with(finding, `"evidence":"DER, 8바이트"`, `"evidence":"`+long(maxEvidenceRunes+1)+`"`), done2), "800자"},
		{"long reason", frameOf(hello, with(gap, `"reason":"모르겠어요"`, `"reason":"`+long(maxReasonRunes+1)+`"`), done2), "500자"},
		{"empty reason", frameOf(hello, with(gap, `"reason":"모르겠어요"`, `"reason":""`), done2), "비어"},
		{"newline in title", frameOf(hello, with(finding, `"title":"키"`, `"title":"키\n가짜 줄"`), done2), "U+000A"},
		{"escape in evidence", frameOf(hello, with(finding, `"evidence":"DER, 8바이트"`, `"evidence":"\u001b[2J"`), done2), "U+001B"},
		{"bidi in title", frameOf(hello, with(finding, `"title":"키"`, `"title":"키\u202e"`), done2), "U+202E"},
		{"zero width in description", frameOf(hello, with(finding, `"description":"줄\n줄"`, `"description":"a\u200bb"`), done2), "U+200B"},
		{"line separator", frameOf(hello, with(finding, `"description":"줄\n줄"`, `"description":"a\u2028b"`), done2), "U+2028"},
		{"carriage return", frameOf(hello, with(finding, `"description":"줄\n줄"`, `"description":"a\rb"`), done2), "U+000D"},
		{"C1 control", frameOf(hello, with(finding, `"title":"키"`, `"title":"\u009b"`), done2), "U+009B"},
		{"bom", frameOf(hello, with(finding, `"title":"키"`, `"title":"\ufeff키"`), done2), "U+FEFF"},
		{"too many cwe", frameOf(hello, with(finding, `"cwe":["CWE-321"]`, `"cwe":["CWE-1","CWE-2","CWE-3","CWE-4","CWE-5","CWE-6","CWE-7","CWE-8","CWE-9","CWE-10","CWE-11","CWE-12","CWE-13"]`), done2), "CWE"},
		{"bad cwe", frameOf(hello, with(finding, `"cwe":["CWE-321"]`, `"cwe":["CWE-0321"]`), done2), "CWE"},
		{"verdict field", frameOf(hello, with(finding, `"cwe"`, `"status":"pass","cwe"`), done2), "모르는 키"},
		{"kind field", frameOf(hello, with(finding, `"cwe"`, `"kind":"gap","cwe"`), done2), "모르는 키"},
		{"fingerprint field", frameOf(hello, with(finding, `"cwe"`, `"fingerprint":"x","cwe"`), done2), "모르는 키"},
		{"key in other case", frameOf(hello, with(finding, `"severity":"critical"`, `"Severity":"critical"`), done2), "모르는 키"},
		{"duplicate key", frameOf(hello, with(finding, `"severity":"critical"`, `"severity":"info","severity":"critical"`), done2), "두 번"},
		{"trailing data", frameOf(hello, finding+` {}`, done2), "읽지 못했어요"},
		{"trailing garbage", frameOf(hello, finding+`x`, done2), "읽지 못했어요"},
		{"array message", frameOf(hello, `[1]`, done2), "읽지 못했어요"},
		{"invalid utf-8", frameOf(hello, with(finding, `"title":"키"`, "\"title\":\"\xff\""), done2), "UTF-8"},
		{"deep nesting", frameOf(hello, with(finding, `"cwe":["CWE-321"]`, `"cwe":`+strings.Repeat("[", 20)+strings.Repeat("]", 20)), done2), "깊게"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			ans, err := parseAnswer(c.out, testExpectation())
			if err == nil {
				t.Fatalf("accepted: %+v", ans)
			}
			if !strings.Contains(err.Error(), c.want) {
				t.Fatalf("error %q does not mention %q", err, c.want)
			}
		})
	}
}

func TestDecodeStrict(t *testing.T) {
	type msg struct {
		Type string `json:"type"`
		N    int    `json:"n"`
	}
	good := []string{`{"type":"a","n":1}`, ` {"type":"a"} `, `{}`, `{"n":1,"type":"x"}`}
	for _, g := range good {
		var m msg
		if err := decodeStrict([]byte(g), &m); err != nil {
			t.Errorf("%s: %v", g, err)
		}
	}
	bad := []string{``, ` `, `[]`, `"x"`, `1`, `null`, `{"type":"a"}{}`, `{"type":"a","type":"b"}`, `{"TYPE":"a"}`, `{"x":1}`,
		`{"n":"1"}`, `{"n":1.0}`, `{"n":99999999999999999999}`, `{"type":"a"`, "{\"type\":\"\xc3\x28\"}",
		`{"n":` + strings.Repeat(`[`, maxJSONDepth) + strings.Repeat(`]`, maxJSONDepth) + `}`}
	for _, b := range bad {
		var m msg
		if err := decodeStrict([]byte(b), &m); err == nil {
			t.Errorf("accepted %q", b)
		}
	}
	// Exactly at the depth bound: an object holding arrays maxJSONDepth-1 deep.
	type deep struct {
		A any `json:"a"`
	}
	var d deep
	at := `{"a":` + strings.Repeat(`[`, maxJSONDepth-1) + strings.Repeat(`]`, maxJSONDepth-1) + `}`
	if err := decodeStrict([]byte(at), &d); err != nil {
		t.Fatalf("depth %d refused: %v", maxJSONDepth, err)
	}
	over := `{"a":` + strings.Repeat(`[`, maxJSONDepth) + strings.Repeat(`]`, maxJSONDepth) + `}`
	if err := decodeStrict([]byte(over), &d); err == nil {
		t.Fatal("depth over the bound accepted")
	}
	// Duplicate keys are refused at every level, not only at the top.
	if _, err := checkShape([]byte(`{"a":{"b":1,"b":2}}`)); err == nil {
		t.Fatal("nested duplicate accepted")
	}
	if _, err := checkShape([]byte(`{"a":[{"b":1},{"b":2}]}`)); err != nil {
		t.Fatalf("same key in sibling objects refused: %v", err)
	}
}

func TestSplitFrames(t *testing.T) {
	frames, err := splitFrames(frameOf("a", "bc"), 2, 2)
	if err != nil || len(frames) != 2 || string(frames[1]) != "bc" {
		t.Fatalf("%q %v", frames, err)
	}
	if _, err := splitFrames(frameOf("abc"), 2, 2); !errors.Is(err, errFrameTooLarge) {
		t.Fatalf("over the size bound: %v", err)
	}
	if _, err := splitFrames(frameOf("a", "b", "c"), 2, 2); err == nil {
		t.Fatal("over the count bound accepted")
	}
	if f, err := splitFrames(nil, 2, 2); err != nil || len(f) != 0 {
		t.Fatal("empty output")
	}
	if _, err := splitFrames(rawFrame(0xffffffff, []byte("x")), 1<<33, 2); !errors.Is(err, errFrameCut) {
		t.Fatalf("length beyond the data: %v", err)
	}
}

func TestEncodeRequestRoundTrip(t *testing.T) {
	files := []batchFile{{Path: "a.bin", Content: []byte{0, 1, 2, 0xff}}, {Path: "빈/파일", Content: nil}}
	data, err := encodeRequest("proto-scan", []string{"secret.binary-keys"}, files, 7)
	if err != nil {
		t.Fatal(err)
	}
	frames, err := splitFrames(data, 1<<20, 10)
	if err != nil || len(frames) != 4 {
		t.Fatalf("%d frames, %v", len(frames), err)
	}
	var req requestMsg
	if err := decodeStrict(frames[0], &req); err != nil || req.Protocol != ProtocolVersion || req.Files != 2 || req.MaxFindings != 7 || req.Plugin != "proto-scan" {
		t.Fatalf("%+v %v", req, err)
	}
	var f fileMsg
	if err := decodeStrict(frames[1], &f); err != nil || f.Size != 4 || f.Content != "AAEC/w==" {
		t.Fatalf("%+v %v", f, err)
	}
	var end endMsg
	if err := decodeStrict(frames[3], &end); err != nil || end.Type != typeEnd {
		t.Fatal(err)
	}
}

func TestStderrNote(t *testing.T) {
	if stderrNote("p", nil) != "" || stderrNote("p", []byte(" \n\r\n")) != "" {
		t.Fatal("empty error output made a note")
	}
	var many bytes.Buffer
	for i := range 9 {
		many.WriteString("line " + string(rune('0'+i)) + "\r\n")
	}
	note := stderrNote("p", many.Bytes())
	if !strings.Contains(note, "line 8") || strings.Contains(note, "line 3") || !strings.Contains(note, "외 4줄") || strings.ContainsAny(note, "\r\n") {
		t.Fatalf("note: %q", note)
	}
	if note := stderrNote("p", []byte("a\x1b[31m\u202eb\xff")); strings.ContainsAny(note, "\x1b\u202e") || !strings.Contains(note, "a?[31m?b?") {
		t.Fatalf("note: %q", note)
	}
	if note := stderrNote("p", []byte(strings.Repeat("x", 1000))); len([]rune(note)) > 260 {
		t.Fatalf("note not bounded: %d", len(note))
	}
}

// FuzzParseAnswer: no input makes the reader panic, and whatever it accepts is a set of findings that the
// engine accepts too, every one pointing into a file that was sent.
func FuzzParseAnswer(f *testing.F) {
	f.Add(frameOf(hello, finding, gap, done2))
	f.Add(frameOf(hello, done2))
	f.Add(frameOf(hello, `{"type":"error","message":"x"}`))
	f.Add([]byte{0, 0, 0, 1, '{'})
	f.Fuzz(func(t *testing.T, out []byte) {
		exp := testExpectation()
		ans, err := parseAnswer(out, exp)
		if err != nil {
			return
		}
		if len(ans.Findings) > exp.maxFindings {
			t.Fatalf("%d findings over the bound", len(ans.Findings))
		}
		for _, f := range ans.Findings {
			f.Provider = "proto-scan"
			if err := f.Normalize(); err != nil {
				t.Fatalf("accepted a finding the engine refuses: %v", err)
			}
			if f.Location.Path != "" && f.Location.Path != "a.bin" && f.Location.Path != "b/c.bin" {
				t.Fatalf("finding points outside the files sent: %q", f.Location.Path)
			}
			for _, s := range []string{f.Title, f.Evidence, f.Remediation, f.Description} {
				for _, r := range s {
					if r != '\n' && !allowedRune(r) {
						t.Fatalf("accepted text with U+%04X", r)
					}
				}
			}
		}
	})
}

// FuzzDecodeStrict: what decodeStrict accepts, encoding/json accepts too, and checkShape agrees with itself.
func FuzzDecodeStrict(f *testing.F) {
	for _, s := range []string{hello, finding, gap, done2, `{"a":[1,{"b":2}]}`, `{"a":1,"a":2}`, `{"type":"x"} x`} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		var m findingMsg
		if err := decodeStrict(data, &m); err != nil {
			return
		}
		var loose map[string]any
		if err := json.Unmarshal(data, &loose); err != nil {
			t.Fatalf("strict reader accepted what encoding/json refuses: %v", err)
		}
		keys, err := checkShape(data)
		if err != nil || len(keys) != len(loose) {
			t.Fatalf("keys %v vs %v (%v)", keys, loose, err)
		}
	})
}

// FuzzSplitFrames: frames never exceed the bounds, and joined again they are the input.
func FuzzSplitFrames(f *testing.F) {
	f.Add(frameOf("a", "bc"))
	f.Add([]byte{0, 0, 0, 0})
	f.Add([]byte{0, 0, 0, 5, 'a'})
	f.Fuzz(func(t *testing.T, data []byte) {
		frames, err := splitFrames(data, 16, 8)
		if err != nil {
			return
		}
		if len(frames) > 8 {
			t.Fatal("count bound broken")
		}
		var buf bytes.Buffer
		for _, fr := range frames {
			if len(fr) == 0 || len(fr) > 16 {
				t.Fatalf("frame of %d bytes", len(fr))
			}
			appendFrame(&buf, fr)
		}
		if !bytes.Equal(buf.Bytes(), data) {
			t.Fatal("frames do not join to the input")
		}
	})
}
