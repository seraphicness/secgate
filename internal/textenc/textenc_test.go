package textenc

import (
	"bytes"
	"encoding/binary"
	"errors"
	"strings"
	"testing"
	"unicode/utf16"
)

// wide stores text in a wide encoding, with or without a byte-order mark.
func wide(text string, enc Encoding, mark bool) []byte {
	if mark {
		text = "\uFEFF" + text
	}
	var out []byte
	switch enc {
	case UTF16LE, UTF16BE:
		var order binary.AppendByteOrder = binary.LittleEndian
		if enc == UTF16BE {
			order = binary.BigEndian
		}
		for _, u := range utf16.Encode([]rune(text)) {
			out = order.AppendUint16(out, u)
		}
	case UTF32LE, UTF32BE:
		var order binary.AppendByteOrder = binary.LittleEndian
		if enc == UTF32BE {
			order = binary.BigEndian
		}
		for _, c := range text {
			out = order.AppendUint32(out, uint32(c))
		}
	}
	return out
}

const sample = "# settings\r\nNAME=value one\r\nKEY = \"two\"\r\n"

func TestDetect(t *testing.T) {
	cases := []struct {
		name string
		head []byte
		want Encoding
		ok   bool
	}{
		{"UTF-16LE with a mark", wide(sample, UTF16LE, true), UTF16LE, true},
		{"UTF-16BE with a mark", wide(sample, UTF16BE, true), UTF16BE, true},
		{"UTF-32LE with a mark", wide(sample, UTF32LE, true), UTF32LE, true},
		{"UTF-32BE with a mark", wide(sample, UTF32BE, true), UTF32BE, true},
		{"UTF-16LE without a mark", wide(sample, UTF16LE, false), UTF16LE, true},
		{"UTF-16BE without a mark", wide(sample, UTF16BE, false), UTF16BE, true},
		{"a mark and nothing else", []byte{0xFF, 0xFE}, UTF16LE, true},
		{"UTF-16LE of another script with a mark", wide("비밀번호=값\r\n", UTF16LE, true), UTF16LE, true},
		{"UTF-16LE that mixes ASCII and another script", wide("password = 비밀 값 입니다 and more ascii text\r\n", UTF16LE, false), UTF16LE, true},

		{"plain ASCII", []byte(sample), "", false},
		{"UTF-8 with its own mark", append([]byte{0xEF, 0xBB, 0xBF}, sample...), "", false},
		{"UTF-8 of another script", []byte("비밀번호=값\n비밀번호=값\n비밀번호=값\n"), "", false},
		{"empty", nil, "", false},
		{"too short to guess", wide("ab", UTF16LE, false), "", false},
		{"zero bytes only", make([]byte, 64), "", false},
		{"binary with zeros on both sides", bytes.Repeat([]byte{0, 1, 2, 0, 3, 0, 0, 4}, 8), "", false},
		{"UTF-16 of another script without a mark", wide("비밀번호비밀번호비밀번호비밀번호", UTF16LE, false), "", false},
		{"UTF-32 without a mark", wide(sample, UTF32LE, false), "", false},
	}
	for _, c := range cases {
		got, ok := Detect(c.head)
		if got != c.want || ok != c.ok {
			t.Errorf("%s: Detect = %q, %v; want %q, %v", c.name, got, ok, c.want, c.ok)
		}
	}
}

func TestDetectLooksOnlyAtTheHead(t *testing.T) {
	// Text at the start decides, whatever follows further on.
	head := append(wide(strings.Repeat("a=b\r\n", 60), UTF16LE, false), bytes.Repeat([]byte{0, 0, 1, 1}, 400)...)
	if got, ok := Detect(head); !ok || got != UTF16LE {
		t.Fatalf("Detect = %q, %v", got, ok)
	}
}

func TestTranscode(t *testing.T) {
	texts := []string{
		sample,
		"",
		"한글 텍스트\n둘째 줄\n",
		"emoji \U0001F512 and \U00010000 beyond the basic plane\n",
		strings.Repeat("line of text that is long enough to cross a buffer\n", 4000),
	}
	for _, text := range texts {
		for _, enc := range []Encoding{UTF16LE, UTF16BE, UTF32LE, UTF32BE} {
			for _, mark := range []bool{true, false} {
				var out bytes.Buffer
				n, err := Transcode(&out, bytes.NewReader(wide(text, enc, mark)), enc)
				if err != nil {
					t.Fatalf("%s mark=%v: %v", enc, mark, err)
				}
				if out.String() != text {
					t.Fatalf("%s mark=%v: got %q, want %q", enc, mark, clip(out.String()), clip(text))
				}
				if n != int64(len(text)) {
					t.Fatalf("%s mark=%v: reported %d bytes, wrote %d", enc, mark, n, len(text))
				}
			}
		}
	}
}

func TestTranscodeKeepsTheLines(t *testing.T) {
	text := "one\r\ntwo\n\nfour\rfive\r\n"
	var out bytes.Buffer
	if _, err := Transcode(&out, bytes.NewReader(wide(text, UTF16LE, true)), UTF16LE); err != nil {
		t.Fatal(err)
	}
	if got, want := strings.Count(out.String(), "\n"), strings.Count(text, "\n"); got != want {
		t.Fatalf("the copy has %d line ends, the original %d", got, want)
	}
}

func TestTranscodeDamagedInput(t *testing.T) {
	le := func(units ...uint16) []byte {
		var out []byte
		for _, u := range units {
			out = binary.LittleEndian.AppendUint16(out, u)
		}
		return out
	}
	cases := []struct {
		name string
		in   []byte
		enc  Encoding
		want string
	}{
		{"a first half without its second", le('a', 0xD83D, 'b', 'c'), UTF16LE, "a\uFFFDbc"},
		{"a second half on its own", le('a', 0xDD12, 'b'), UTF16LE, "a\uFFFDb"},
		{"a first half at the very end", le('a', 0xD83D), UTF16LE, "a\uFFFD"},
		{"two first halves, then a pair", le(0xD83D, 0xD83D, 0xDD12), UTF16LE, "\uFFFD\U0001F512"},
		{"one byte left over", append(le('a', 'b'), 'c'), UTF16LE, "ab\uFFFD"},
		{"a value beyond Unicode", binary.LittleEndian.AppendUint32(binary.LittleEndian.AppendUint32(nil, 'a'), 0x110000), UTF32LE, "a\uFFFD"},
		{"a surrogate in UTF-32", binary.BigEndian.AppendUint32(nil, 0xD800), UTF32BE, "\uFFFD"},
		{"three bytes left over", append(binary.LittleEndian.AppendUint32(nil, 'a'), 1, 2, 3), UTF32LE, "a\uFFFD"},
		{"a mark in the middle is kept", le('a', 0xFEFF, 'b'), UTF16LE, "a\uFEFFb"},
	}
	for _, c := range cases {
		var out bytes.Buffer
		if _, err := Transcode(&out, bytes.NewReader(c.in), c.enc); err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if out.String() != c.want {
			t.Errorf("%s: got %q, want %q", c.name, out.String(), c.want)
		}
	}
}

type failing struct{ after int }

func (f *failing) Read(p []byte) (int, error) {
	if f.after <= 0 {
		return 0, errors.New("read failed")
	}
	n := min(len(p), f.after)
	for i := range p[:n] {
		p[i] = byte('a' * ((i + 1) % 2))
	}
	f.after -= n
	return n, nil
}

type refusing struct{}

func (refusing) Write([]byte) (int, error) { return 0, errors.New("write failed") }

func TestTranscodeErrors(t *testing.T) {
	if _, err := Transcode(&bytes.Buffer{}, strings.NewReader("x"), "latin-1"); !errors.Is(err, ErrUnknown) {
		t.Fatalf("an unknown encoding: %v", err)
	}
	if _, err := Transcode(&bytes.Buffer{}, &failing{after: 1000}, UTF16LE); err == nil {
		t.Fatal("a read error was swallowed")
	}
	if _, err := Transcode(refusing{}, bytes.NewReader(wide(strings.Repeat("text\n", 40000), UTF16LE, true)), UTF16LE); err == nil {
		t.Fatal("a write error was swallowed")
	}
	if _, err := Transcode(refusing{}, bytes.NewReader(wide("short", UTF16LE, true)), UTF16LE); err == nil {
		t.Fatal("a write error at the end was swallowed")
	}
}

func FuzzTranscode(f *testing.F) {
	f.Add(wide(sample, UTF16LE, true), 0)
	f.Add(wide(sample, UTF32BE, true), 3)
	f.Add([]byte{0xD8, 0x3D, 0xD8}, 1)
	f.Fuzz(func(t *testing.T, in []byte, which int) {
		encs := []Encoding{UTF16LE, UTF16BE, UTF32LE, UTF32BE}
		enc := encs[((which%len(encs))+len(encs))%len(encs)]
		var out bytes.Buffer
		if _, err := Transcode(&out, bytes.NewReader(in), enc); err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(bytes.ToValidUTF8(out.Bytes(), nil), out.Bytes()) {
			t.Fatalf("the output is not valid UTF-8: %q", out.Bytes())
		}
		Detect(in)
	})
}

func clip(s string) string {
	if len(s) > 80 {
		return s[:80] + "…"
	}
	return s
}
