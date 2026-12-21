package report

import (
	"regexp"
	"strings"
	"testing"
	"unicode/utf8"
)

var (
	emojiName = regexp.MustCompile(`:[A-Za-z0-9_+-]+:`)
	hexRun    = regexp.MustCompile(`[0-9a-fA-F]{7,}`)
)

func TestClean(t *testing.T) {
	cases := []struct {
		name  string
		in    string
		max   int
		flags textFlags
		want  string
	}{
		// What must come through unchanged.
		{"plain", "lodash 4.17.20", 100, 0, "lodash 4.17.20"},
		{"korean", "권고문에 CVSS 점수가 없어요.", 100, 0, "권고문에 CVSS 점수가 없어요."},
		{"punctuation", `a<b>&"c"'d'\e/f|g*h_i~j`, 100, 0, `a<b>&"c"'d'\e/f|g*h_i~j`},
		{"combining marks in use", "e\u0301 ไม้ กี่", 100, 0, "e\u0301 ไม้ กี่"},
		{"emoji", "ok ✅ 🚫", 100, 0, "ok ✅ 🚫"},
		{"replacement character itself", "a\ufffdb", 100, 0, "a\ufffdb"},
		{"masked value", "token=[redacted]", 100, 0, "token=[redacted]"},
		{"two hashes and a space", "## [x]", 100, 0, "## [x]"},
		{"one hash", "#[x] a#[b]", 100, 0, "#[x] a#[b]"},

		// White space.
		{"line ends", "a\nb\r\nc\rd", 100, 0, "a b c d"},
		{"tabs and runs", "  a \t\t b  ", 100, 0, "a b"},
		{"unicode spaces", "a\u00a0b\u2003c\u3000d\u202fe", 100, 0, "a b c d e"},
		{"line separators", "a\u2028b\u2029c\u0085d\ve\ff", 100, 0, "a b c d e f"},
		{"only space", " \n\t ", 100, 0, ""},
		{"empty", "", 100, 0, ""},

		// What is not shown becomes one stand-in per run.
		{"nul", "a\x00b", 100, 0, "a\ufffdb"},
		{"escape sequence", "\x1b[31mred\x1b[0m", 100, 0, "\ufffd[31mred\ufffd[0m"},
		{"control run", "a\x01\x02\x03b", 100, 0, "a\ufffdb"},
		{"delete and c1", "a\x7fb\u009bc", 100, 0, "a\ufffdb\ufffdc"},
		{"bidi override", "a\u202eb", 100, 0, "a\ufffdb"},
		{"bidi isolates", "\u2066a\u2069", 100, 0, "\ufffda\ufffd"},
		{"zero width space", "pa\u200bss", 100, 0, "pa\ufffdss"},
		{"joiners", "a\u200c\u200db", 100, 0, "a\ufffdb"},
		{"byte order mark", "\ufeffa", 100, 0, "\ufffda"},
		{"soft hyphen", "a\u00adb", 100, 0, "a\ufffdb"},
		{"hangul fillers", "a\u3164b\u115fc\u1160d\uffa0e", 100, 0, "a\ufffdb\ufffdc\ufffdd\ufffde"},
		{"variation selector", "a\ufe0fb", 100, 0, "a\ufffdb"},
		{"tag characters", "a\U000E0041\U000E0042b", 100, 0, "a\ufffdb"},
		{"private use", "a\ue000b", 100, 0, "a\ufffdb"},
		{"noncharacter", "a\ufffeb", 100, 0, "a\ufffdb"},
		{"invalid bytes", "a\xff\xfeb", 100, 0, "a\ufffdb"},
		{"cut multi-byte", "a\xea\xb0", 100, 0, "a\ufffd"},
		{"surrogate half", "a\xed\xa0\x80b", 100, 0, "a\ufffdb"},
		{"space between two removed runs", "a\x00 \x00b", 100, 0, "a\ufffd \ufffdb"},
		{"marks piled up", "a" + strings.Repeat("\u0301", 9) + "b", 100, 0, "a\u0301\u0301\u0301\u0301\ufffdb"},
		{"mark without a character before it", "\u0301abc", 100, 0, "\ufffdabc"},
		{"mark after a space", "a \u0301b", 100, 0, "a \ufffdb"},
		{"mark after a replaced character", "a\u200b\u0301b", 100, 0, "a\ufffdb"},
		{"marks at the limit", "a" + strings.Repeat("\u0301", 4) + "b", 100, 0, "a\u0301\u0301\u0301\u0301b"},

		// The sequence the runner reads as a command.
		{"legacy command", "x ##[error]y", 100, 0, "x ## [error]y"},
		{"legacy command at the start", "##[add-mask]s", 100, 0, "## [add-mask]s"},
		{"three hashes", "###[group]", 100, 0, "### [group]"},
		{"legacy command behind a removed character", "#\u200b#[error]", 100, 0, "#\ufffd#[error]"},
		{"legacy command twice", "##[a]##[b]", 100, 0, "## [a]## [b]"},

		// Bounds.
		{"exactly max", "abcde", 5, 0, "abcde"},
		{"one over", "abcdef", 5, 0, "abcd…"},
		{"multi-byte at the cut", "가나다라마바", 5, 0, "가나다라…"},
		{"space at the cut", "abc de fg", 5, 0, "abc…"},
		{"max one", "abc", 1, 0, "…"},
		{"max one fits", "a", 1, 0, "a"},
		{"max zero", "abc", 0, 0, ""},
		{"negative max", "abc", -3, 0, ""},

		// Backticks for a code span.
		{"ticks kept", "``````", 100, capTicks, "``````"},
		{"ticks capped", "```````", 100, capTicks, "``````\ufffd"},
		{"ticks capped long", strings.Repeat("`", 500) + "x", 100, capTicks, "``````\ufffdx"},
		{"ticks not capped elsewhere", "```````", 100, 0, "```````"},
		{"tick runs apart", "``` ``` ```", 100, capTicks, "``` ``` ```"},

		// SARIF message strings.
		{"braces doubled", "{0} and }", 100, doubleBraces, "{{0}} and }}"},
		{"braces left alone", "{0}", 100, 0, "{0}"},
		{"brace pair never cut", "ab{", 4, doubleBraces, "ab{{"},
		{"brace pair that does not fit", "abc{", 4, doubleBraces, "abc…"},
		{"link broken", "[here](1)", 100, breakLinks, "[here] (1)"},
		{"link left alone", "[here](1)", 100, 0, "[here](1)"},
		{"link with a space already", "[here] (1)", 100, breakLinks, "[here] (1)"},
		{"link pieces repeated", "]](((", 100, breakLinks, "]] ((("},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := string(clean(c.in, c.max, c.flags)); got != c.want {
				t.Errorf("clean(%q, %d, %b)\n got %q\nwant %q", c.in, c.max, c.flags, got, c.want)
			}
		})
	}
}

// The input is read only as far as the bound needs: a text of 50 MB costs what a short one costs.
func TestCleanDoesNotReadPastItsBound(t *testing.T) {
	huge := strings.Repeat("\x00 ", 25<<20) // nothing in it is shown as it is
	allocs := testing.AllocsPerRun(5, func() { clean(huge, 300, 0) })
	if allocs > 20 {
		t.Errorf("clean allocated %v times for a bounded text", allocs)
	}
	got := string(clean(strings.Repeat(" ", 1<<20)+"tail", 10, 0))
	if got != "…" {
		t.Errorf("white space without end: got %q, want the mark that the rest is not shown", got)
	}
	// At the bound of the scan and one byte before it.
	budget := 10*scanPerRune + scanSlack
	if got := string(clean(strings.Repeat(" ", budget-1)+"x", 10, 0)); got != "x" {
		t.Errorf("text that ends inside the scan: got %q, want %q", got, "x")
	}
	if got := string(clean(strings.Repeat(" ", budget)+"x", 10, 0)); got != "…" {
		t.Errorf("text that goes on past the scan: got %q, want %q", got, "…")
	}
}

func TestClassifyFollowsTheUnicodeTables(t *testing.T) {
	// Every code point: what is kept is printable, and nothing Unicode calls ignorable or a control is kept.
	for r := rune(0); r <= utf8.MaxRune; r++ {
		if r >= 0xD800 && r <= 0xDFFF {
			continue
		}
		c := classify(r, utf8.RuneLen(r))
		switch {
		case r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f):
			if c == classKeep || c == classMark {
				t.Fatalf("%U is a control character and is kept", r)
			}
		case r >= 0x202a && r <= 0x202e, r >= 0x2066 && r <= 0x2069, r == 0x200e, r == 0x200f, r == 0x061c,
			r >= 0x200b && r <= 0x200d, r == 0x2060, r == 0xfeff, r == 0x00ad, r >= 0xE0000 && r <= 0xE0FFF,
			r >= 0xfe00 && r <= 0xfe0f, r == 0x3164, r == 0x115f, r == 0x1160, r == 0xffa0, r == 0x034f:
			if c != classBad {
				t.Fatalf("%U is not displayed and is not replaced (class %d)", r, c)
			}
		}
	}
	if classify('가', 3) != classKeep || classify('A', 1) != classKeep || classify('\u0301', 2) != classMark {
		t.Error("ordinary letters and marks have to be kept")
	}
}

func FuzzClean(f *testing.F) {
	for _, a := range attacks {
		f.Add(a.text, 40, uint8(0))
		f.Add(a.text, 300, uint8(7))
	}
	f.Fuzz(func(t *testing.T, s string, max int, bits uint8) {
		if max > 5000 {
			max %= 5000
		}
		flags := textFlags(bits) & (capTicks | doubleBraces | breakLinks)
		got := string(clean(s, max, flags))
		if max < 1 {
			if got != "" {
				t.Fatalf("max %d gave %q", max, got)
			}
			return
		}
		if n := utf8.RuneCountInString(got); n > max {
			t.Fatalf("%d runes for a bound of %d: %q", n, max, got)
		}
		if !visible(got) {
			t.Fatalf("not visible text: %q", got)
		}
		if strings.Contains(got, "##[") {
			t.Fatalf("runner command prefix in %q", got)
		}
		if flags&capTicks != 0 && strings.Contains(got, strings.Repeat("`", maxTickRun+1)) {
			t.Fatalf("a run of more than %d backticks in %q", maxTickRun, got)
		}
		if flags&breakLinks != 0 && strings.Contains(got, "](") {
			t.Fatalf("link syntax in %q", got)
		}
		if flags&doubleBraces != 0 {
			rest := strings.NewReplacer("{{", "", "}}", "").Replace(got)
			if strings.ContainsAny(rest, "{}") {
				t.Fatalf("a single brace in %q", got)
			}
		}
		if flags&doubleBraces == 0 {
			// What was cleaned once stays as it is.
			if again := string(clean(got, max, flags)); again != got {
				t.Fatalf("cleaning twice changes the text: %q then %q", got, again)
			}
		}
	})
}
