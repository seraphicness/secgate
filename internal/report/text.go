package report

import (
	"unicode"
	"unicode/utf8"
)

// This file is the first of the two steps every untrusted text takes on its way into a report: clean turns
// it into one line of visible characters of a bounded length. The second step is the one of the format it is
// written in (a code span in markdown.go, a JSON string and a URI in sarif_text.go, a command value in
// annotations.go). No other function of the package looks at a rune of untrusted text.

// line is untrusted text after clean: one line of visible characters of a bounded length. Text written in the
// source code converts to it by itself; a string does not, and TestTrustBoundary allows the conversion in this
// file only. What a report writes is therefore either the renderer's own text or text that went through clean.
type line string

// textFlags select what clean does beyond its common work.
type textFlags uint8

const (
	// capTicks keeps a run of backticks short enough for the code span that will hold the text (maxTickRun).
	capTicks textFlags = 1 << iota
	// doubleBraces writes "{" and "}" twice, as a SARIF message string has to (SARIF 2.1.0 §3.11.5).
	doubleBraces
	// breakLinks keeps "](" from occurring, the one sequence a SARIF plain text link needs (§3.11.6).
	breakLinks
)

const (
	// standIn takes the place of every run of characters that is not shown.
	standIn = '\ufffd'
	// ellipsis ends a text of which the rest is not shown.
	ellipsis = '…'
	// maxMarkRun is how many combining marks in a row are kept. Scripts that write with marks need two or
	// three on one letter; a pile of them is drawn over the neighbouring lines.
	maxMarkRun = 4
	// maxTickRun is the longest run of backticks kept in text that goes into a code span. The span is
	// delimited by one backtick more, and GitHub's parser gives up on a delimiter longer than 80
	// (cmark-gfm src/inlines.c, MAXBACKTICKS): beyond that the text would be read as Markdown.
	maxTickRun = 6
	// scanPerRune and scanSlack bound how much of the input is read for a text of a given length. Input that
	// yields nothing to show (white space, characters that are removed) is given up on after that much.
	scanPerRune = 16
	scanSlack   = 256
)

// runeClass is what clean does with a character.
type runeClass uint8

const (
	classKeep runeClass = iota
	classSpace
	classMark
	classBad
)

// classify decides by the Unicode tables of the Go release, not by a list of known troublemakers: a
// character is kept when it is printable (a letter, mark, number, punctuation or symbol) and not one that
// Unicode says is to be ignored when displayed. That leaves out, among everything else that is not visible,
// the control characters (the escape that starts an ANSI sequence, NUL, backspace), the format characters
// (the bidirectional controls, zero-width space and joiners, the byte order mark, the tag characters),
// variation selectors, the Hangul fillers, private-use and unassigned code points and bytes that are not
// UTF-8. Every kind of white space, line ends included, counts as a space.
func classify(r rune, size int) runeClass {
	switch {
	case r == utf8.RuneError && size <= 1:
		return classBad
	case r == ' ', r == '\t', r == '\n', r == '\r', r == '\v', r == '\f', r == 0x85, r == 0x2028, r == 0x2029:
		return classSpace
	case r < 0x80:
		if r < 0x20 || r == 0x7f {
			return classBad
		}
		return classKeep
	case unicode.Is(unicode.Zs, r):
		return classSpace
	case unicode.Is(unicode.Other_Default_Ignorable_Code_Point, r), unicode.Is(unicode.Variation_Selector, r):
		return classBad
	case !unicode.IsPrint(r):
		return classBad
	case unicode.Is(unicode.M, r):
		return classMark
	}
	return classKeep
}

// clean returns untrusted text as one line of visible characters, at most max runes long.
//
//   - White space of every kind, line ends included, becomes a single space; none is left at either end.
//   - Each run of characters that are not shown (see classify) becomes one U+FFFD, so that the reader sees
//     that something was there.
//   - "##[" gets a space before the bracket. The runner of GitHub Actions looks for that sequence anywhere in
//     a line of a job's output and reads what follows as a command (actions/runner, ActionCommand.cs,
//     TryParse); a report is likely to be printed there.
//   - Text that does not fit ends in "…". It is cut between characters, and never inside one of the pairs
//     this function writes itself.
//   - The work is bounded by max, not by the length of s.
//
// The result holds no line end and no control character, is valid UTF-8, and is empty when s has nothing to
// show.
func clean(s string, max int, flags textFlags) line {
	if max < 1 {
		return ""
	}
	var (
		out     = make([]rune, 0, min(max, len(s))+4)
		cut     int  // the longest prefix of out that ends between two units and leaves room for the ellipsis
		space   bool // white space was passed since the last unit
		lastBad bool // the last unit is the stand-in
		marks   int
		ticks   int
		clipped bool
		budget  = max*scanPerRune + scanSlack
	)
	push := func(bad bool, unit ...rune) {
		if space && len(out) > 0 {
			out = append(out, ' ')
		}
		space = false
		out = append(out, unit...)
		lastBad = bad
		if len(out) <= max-1 {
			cut = len(out)
		}
	}
	for i := 0; i < len(s); {
		if len(out) > max || i >= budget {
			clipped = true
			break
		}
		r, size := utf8.DecodeRuneInString(s[i:])
		i += size
		class := classify(r, size)
		if class == classSpace {
			space, marks, ticks = true, 0, 0
			continue
		}
		bad := class == classBad
		if class == classMark {
			// A mark belongs to the character before it. Without one of this text to sit on — at the start,
			// after white space, after something that was replaced — it would be drawn on whatever the
			// renderer wrote in front of the text.
			if marks++; marks > maxMarkRun || len(out) == 0 || space || lastBad {
				bad = true
			}
		} else {
			marks = 0
		}
		if r == '`' && flags&capTicks != 0 {
			if ticks++; ticks > maxTickRun {
				bad = true
			}
		} else {
			ticks = 0
		}
		switch {
		case bad:
			if !lastBad || space {
				push(true, standIn)
			}
		case r == '[' && !space && endsWith(out, '#', '#'):
			push(false, ' ', '[')
		case r == '(' && flags&breakLinks != 0 && !space && endsWith(out, ']'):
			push(false, ' ', '(')
		case r == '{' && flags&doubleBraces != 0:
			push(false, '{', '{')
		case r == '}' && flags&doubleBraces != 0:
			push(false, '}', '}')
		default:
			push(false, r)
		}
	}
	if !clipped && len(out) <= max {
		return line(string(out))
	}
	return line(string(append(out[:cut], ellipsis)))
}

// number returns n with its digits in groups of three, as text of a report.
func number(n int) line { return line(grouped(n)) }

// endsWith reports whether out ends with the given runes.
func endsWith(out []rune, tail ...rune) bool {
	if len(out) < len(tail) {
		return false
	}
	for i, r := range tail {
		if out[len(out)-len(tail)+i] != r {
			return false
		}
	}
	return true
}
