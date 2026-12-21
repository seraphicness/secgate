package report

import (
	"regexp"
	"strconv"
	"strings"
)

// Markdown is a piece of Markdown that is safe to write into a summary. It cannot be made from a string: the
// only ways to get one are Static, which takes text written in the source code, and the functions that
// neutralise what they are given (Code, Number, Link). Whoever writes a section — in this package or in
// another — therefore cannot put a finding's text into a summary by accident: it does not compile.
//
// A Markdown value is one line of inline content. The lines, lists and headings of a summary are laid out by
// the renderer.
type Markdown struct{ s string }

// constant is the type of Static's parameter. It is not exported, so outside this package only an untyped
// constant — text written in the source code — can be passed. Inside the package a test (TestTrustBoundary)
// holds every file but this one to the same rule.
type constant string

// Static returns text that the author of the calling code wrote. It is written out as it is, so it may hold
// Markdown ("**차단**"). It has to be one line.
func Static(text constant) Markdown { return Markdown{s: string(text)} }

const (
	// codeRunes is how much of an untrusted text Code shows.
	codeRunes = 300
	// maxCodeRunes is the most CodeN shows, whatever it is asked for.
	maxCodeRunes = 2000
	// emptyText stands for untrusted text that has nothing to show. An empty code span does not exist in
	// Markdown: two backtick strings with nothing between them are read as one delimiter, which would then
	// pair with a later one.
	emptyText = "(비어 있음)"
)

// Code returns untrusted text as a code span, the one form in which untrusted text enters a summary.
//
// Inside a code span nothing is interpreted: no Markdown, no HTML, no entity, and GitHub links no mention,
// issue number, commit hash or address there and replaces no emoji name. What keeps the text inside:
//
//   - it is one line (clean), so no block of the document can end within it;
//   - the delimiter is one backtick longer than the longest run of backticks in the text (CommonMark 0.31.2
//     §6.1: a code span ends at a backtick string of the length it began with), and clean keeps that run to
//     maxTickRun, far below the length at which GitHub's parser stops matching delimiters;
//   - a space is put on both sides when the text begins or ends with a backtick, so that the delimiter and
//     the text do not run together. The parser takes exactly that pair of spaces off again.
//
// The reader sees the text in a different typeface from the sentences around it, which are the renderer's
// own: a finding that calls itself "통과" does not look like a verdict.
func Code(untrusted string) Markdown { return CodeN(untrusted, codeRunes) }

// CodeN is Code with its own bound on the number of characters shown.
func CodeN(untrusted string, maxRunes int) Markdown {
	text := string(clean(untrusted, min(maxRunes, maxCodeRunes), capTicks))
	if text == "" {
		return Markdown{s: emptyText}
	}
	longest, run := 0, 0
	for i := 0; i < len(text); i++ {
		if text[i] != '`' {
			run = 0
			continue
		}
		if run++; run > longest {
			longest = run
		}
	}
	delimiter := strings.Repeat("`", longest+1)
	pad := ""
	if text[0] == '`' || text[len(text)-1] == '`' {
		pad = " "
	}
	return Markdown{s: delimiter + pad + text + pad + delimiter}
}

// Number returns n with its digits in groups of three ("1,048,576"). Grouping is not for looks alone: GitHub
// links a run of seven or more hexadecimal digits when a commit begins with them, and a number is such a run.
func Number(n int) Markdown { return Markdown{s: grouped(n)} }

func grouped(n int) string {
	digits := strconv.Itoa(n)
	sign := ""
	if n < 0 {
		sign, digits = "-", digits[1:]
	}
	var b strings.Builder
	for i, d := range digits {
		if i > 0 && (len(digits)-i)%3 == 0 {
			b.WriteByte(',')
		}
		b.WriteRune(d)
	}
	return sign + b.String()
}

// Join puts pieces one after the other.
func Join(parts ...Markdown) Markdown {
	var b strings.Builder
	for _, p := range parts {
		b.WriteString(p.s)
	}
	return Markdown{s: b.String()}
}

// Sep puts pieces one after the other with sep between them.
func Sep(sep constant, parts ...Markdown) Markdown {
	var b strings.Builder
	for i, p := range parts {
		if i > 0 {
			b.WriteString(string(sep))
		}
		b.WriteString(p.s)
	}
	return Markdown{s: b.String()}
}

// IsZero reports whether m holds nothing.
func (m Markdown) IsZero() bool { return m.s == "" }

// linkTarget is the only kind of address Link turns into a link: https, a host in lower case, an optional
// port, and a path of unreserved characters and slashes. No user name, no query, no fragment, no percent
// sign — nothing that needs a decision about escaping, and nothing that can end the destination early.
var linkTarget = regexp.MustCompile(`^https://[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?(:[0-9]{1,5})?(/[A-Za-z0-9._~/-]{0,500})?$`)

// Link returns a link with a label written in the source code. The address is a value the caller holds (the
// address of the workflow run, say), and is still not trusted: when it is not a plain https address (see
// linkTarget) it is shown as text in a code span and ok is false. Nothing is dropped either way.
//
// The label must not hold square brackets.
func Link(label constant, address string) (m Markdown, ok bool) {
	if !linkTarget.MatchString(address) || strings.ContainsAny(string(label), "[]") {
		return Join(Static(label), Static(": "), Code(address)), false
	}
	return Markdown{s: "[" + string(label) + "](" + address + ")"}, true
}

// Table is a table. Its headings are text written in the source code; a row is a label of the source code
// with numbers (Row) or a list of pieces of any kind (Cells).
//
// A table cell ends at every "|" of its row, also inside a code span: GitHub's parser divides a row into
// cells before it looks for code spans (github/cmark-gfm, extensions/ext_scanners.re: table_cell). A "|" in
// a piece is therefore written as "/" and a line end as a space, in untrusted text as in the renderer's own,
// and every cell is followed by a space, so that a "\" at the end of a text does not escape the "|" that
// closes the cell. What a row holds can then neither end a cell nor leave its code span.
type Table struct {
	columns []string
	rows    [][]string
}

// NewTable returns a table with the given column headings. The first column holds the labels of the rows.
func NewTable(columns ...constant) *Table {
	t := &Table{}
	for _, c := range columns {
		t.columns = append(t.columns, cell(string(c)))
	}
	return t
}

// Row adds a row: its label and one number for each further column. Missing numbers are left empty, surplus
// ones are dropped.
func (t *Table) Row(label constant, numbers ...int) {
	row := []string{cell(string(label))}
	for i := 1; i < len(t.columns); i++ {
		if i-1 < len(numbers) {
			row = append(row, grouped(numbers[i-1]))
		} else {
			row = append(row, "")
		}
	}
	t.rows = append(t.rows, row)
}

// Cells adds a row of pieces: text of the source code, numbers, untrusted text in a code span. The row has
// as many cells as the table has columns: missing ones stay empty, and further ones are left out, as GitHub
// leaves them out.
func (t *Table) Cells(cells ...Markdown) {
	row := make([]string, len(t.columns))
	for i := range row {
		if i < len(cells) {
			row[i] = cell(cells[i].s)
		}
	}
	t.rows = append(t.rows, row)
}

// cell makes a piece fit into one table cell: no "|", which would end the cell, and no line end, which
// would end the table.
func cell(s string) string {
	return strings.NewReplacer("|", "/", "\n", " ", "\r", " ").Replace(s)
}

// render writes the table: one heading row, the delimiter row, one line per row.
func (t *Table) render() string {
	if t == nil || len(t.columns) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString("| " + strings.Join(t.columns, " | ") + " |\n|")
	for i := range t.columns {
		if i == 0 {
			b.WriteString(" --- |")
		} else {
			b.WriteString(" ---: |")
		}
	}
	b.WriteByte('\n')
	for _, row := range t.rows {
		b.WriteString("| " + strings.Join(row, " | ") + " |\n")
	}
	return b.String()
}
