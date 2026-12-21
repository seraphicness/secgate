package script

import (
	"strconv"
	"strings"
	"unicode/utf8"
)

// hiddenRune reports whether a character must not reach a report as it is: control characters (C0, DEL, C1,
// which carry ANSI escapes), the characters that reorder text (bidirectional controls) and the ones that hide
// it (zero-width characters, the byte order mark), and the replacement character that stands for bytes that
// are not UTF-8.
func hiddenRune(r rune) bool {
	switch {
	case r < 0x20, r == 0x7f, r >= 0x80 && r < 0xa0:
		return true
	case r >= 0x200b && r <= 0x200f, r >= 0x202a && r <= 0x202e, r >= 0x2066 && r <= 0x2069:
		return true
	case r == 0x061c, r == 0xfeff, r == utf8.RuneError:
		return true
	}
	return false
}

// cleanText reports whether s is valid UTF-8 without any hidden character; newline says whether a line feed
// is allowed (for the longer texts of a finding).
func cleanText(s string, newline bool) bool {
	if !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		if r == '\n' && newline {
			continue
		}
		if hiddenRune(r) {
			return false
		}
	}
	return true
}

// shown turns text of unknown origin into one line that is safe to repeat in a finding: every hidden
// character becomes a space, runs of spaces are folded, and the result is cut to max characters.
func shown(s string, max int) string {
	s = strings.ToValidUTF8(s, "�")
	s = strings.Map(func(r rune) rune {
		if hiddenRune(r) {
			return ' '
		}
		return r
	}, s)
	return clip(strings.Join(strings.Fields(s), " "), max)
}

// clip bounds text to max characters, never cutting inside a multi-byte character.
func clip(s string, max int) string {
	if utf8.RuneCountInString(s) <= max {
		return s
	}
	r := []rune(s)
	return string(r[:max-1]) + "…"
}

// quotedPath names a file whose name cannot be shown as it is: every byte outside printable ASCII is escaped.
func quotedPath(rel string) string {
	return clip(strconv.QuoteToASCII(rel), 200)
}
