package report

import (
	"errors"
	"fmt"
	"regexp"
	"strings"

	"github.com/seraphicness/secgate/internal/core"
	"github.com/seraphicness/secgate/internal/policy"
)

// Input is what every report is rendered from.
type Input struct {
	// Decision is the judgement of the gate. Without one the summary says that the gate did not judge.
	Decision *policy.Decision
	// Results are the results the decision was made from. They say what ran.
	Results []*core.Result
	// Meta says what the run was about.
	Meta Meta

	view *view // what the sections of this package work from; made once per rendering
}

// Meta is what a report says about the run itself. Every field is shown as text and may be left empty.
type Meta struct {
	Stage   string // the stage that was judged, "source"
	Ref     string // the branch or pull request
	Commit  string // the commit that was examined
	Version string // the version of secgate
}

// Section is one part of the summary. The renderer lays out what Build returns and decides, when the summary
// has a size limit, how many of the entries fit. A section of another package (the coverage matrix) is added
// to SummaryOptions.Sections; nothing in the renderer has to change for it.
type Section interface {
	// Name is a short stable name ("blocking"). It identifies the section in the list of what was left out.
	Name() string
	// Build returns what the section shows for this input. A block without a heading is not shown.
	Build(in Input) Block
}

// Block is what a section shows.
type Block struct {
	// Heading is the title of the section.
	Heading Markdown
	// Lead is shown under the heading, one paragraph per element, and is never left out.
	Lead []Markdown
	// Table, when set, follows the lead and is never left out.
	Table *Table
	// Entries are the items of the section, most important first. When the summary is too long, entries are
	// left out from the end, whole, and the section says how many.
	Entries []Entry
	// Total is how many entries the section has when it built only the first of them (a list of a million
	// findings is not laid out to show two hundred). Zero means len(Entries).
	Total int
}

// Entry is one item of a section: a line, and lines under it.
type Entry struct {
	Head    Markdown
	Details []Markdown
}

// MaxEntries is how many entries a section should build at most. More cannot be shown in the largest summary
// there is; a section says how many there are in all with Block.Total.
const MaxEntries = 2000

// guaranteedEntries is how many entries every section is offered, one at a time in turn, before any section
// gets more. Without it a long list of findings that block would leave no room for a single entry of what
// was not examined.
const guaranteedEntries = 3

// SummaryOptions say where a summary goes.
type SummaryOptions struct {
	// Limit is the most bytes the summary may have: MaxStepSummaryBytes for a job summary, MaxCommentBytes for
	// the body of a comment or an issue. It has to be at least MinSummaryBytes.
	Limit int
	// MarkerKey, when set, puts a hidden marker into the first line, by which a later run finds its own comment
	// (see Marker).
	MarkerKey string
	// FullReport says where the complete lists are. It is shown wherever something was left out. When it is
	// empty the summary points at the result files.
	FullReport Markdown
	// Sections are the parts of the summary, in the order they are shown. Nil means DefaultSections.
	Sections []Section
}

// Omission says that entries of a section were left out of a summary.
type Omission struct {
	Section string // Section.Name
	Shown   int
	Total   int
}

// SummaryReport says what a rendered summary holds.
type SummaryReport struct {
	Bytes   int
	Limit   int
	Omitted []Omission
}

// markerKey is the form of a marker key.
var markerKey = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)

// Marker returns the hidden first line of a comment written for key: an HTML comment, which GitHub does not
// show. The key names what the comment is about ("gate", "source"), so that several reports can live in one
// pull request; it is lower-case letters, digits, dots, dashes and underscores.
func Marker(key string) (string, error) {
	if !markerKey.MatchString(key) {
		return "", errors.New("표식 키는 소문자·숫자·점·밑줄·줄표로 64자까지만 쓸 수 있어요")
	}
	return "<!-- secgate:report:" + key + " -->", nil
}

// HasMarker reports whether body is a comment this package rendered for key: whether its first line is the
// marker. Text further down does not count, so a finding that quotes a marker does not make a comment one of
// ours, and neither does a marker in the middle of somebody's comment.
//
// The marker says nothing about who wrote a comment — anybody who may comment can begin a comment with it.
// Whoever replaces or deletes comments has to check the author as well.
func HasMarker(body, key string) bool {
	marker, err := Marker(key)
	if err != nil {
		return false
	}
	rest, found := strings.CutPrefix(body, marker)
	return found && (rest == "" || rest[0] == '\n' || strings.HasPrefix(rest, "\r\n"))
}

// JobSummary renders the summary for the job summary of a GitHub Actions step.
func JobSummary(in Input, full Markdown) ([]byte, SummaryReport, error) {
	return Summary(in, SummaryOptions{Limit: MaxStepSummaryBytes, FullReport: full})
}

// Comment renders the summary as the body of a pull-request comment or an issue, with the marker for key.
func Comment(in Input, key string, full Markdown) ([]byte, SummaryReport, error) {
	return Summary(in, SummaryOptions{Limit: MaxCommentBytes, MarkerKey: key, FullReport: full})
}

// Summary renders the Korean Markdown summary.
//
// The output is the same for the same input, byte for byte. It never exceeds the limit: the headings, leads
// and tables of all sections are always there, and entries are added in two rounds — first one entry per
// section in turn, guaranteedEntries times, then the rest, section by section in their order — for as long as
// they fit. Entries are left out whole, from the end of a section, and the section then says how many and
// where the complete list is.
func Summary(in Input, opt SummaryOptions) ([]byte, SummaryReport, error) {
	report := SummaryReport{Limit: opt.Limit}
	if opt.Limit < MinSummaryBytes {
		return nil, report, fmt.Errorf("요약의 크기 제한(%d바이트)이 너무 작아요. %d바이트 이상이어야 해요", opt.Limit, MinSummaryBytes)
	}
	var out strings.Builder
	if opt.MarkerKey != "" {
		marker, err := Marker(opt.MarkerKey)
		if err != nil {
			return nil, report, err
		}
		out.WriteString(marker + "\n\n")
	}
	sections := opt.Sections
	if sections == nil {
		sections = DefaultSections()
	}
	in.view = newView(&in)

	type laidOut struct {
		name    string
		head    string
		entries []string
		total   int
		keep    int
	}
	var blocks []*laidOut
	size := out.Len()
	for _, s := range sections {
		if s == nil {
			continue
		}
		b := s.Build(in)
		if b.Heading.IsZero() {
			continue
		}
		lb := &laidOut{name: string(clean(s.Name(), 64, 0)), total: max(b.Total, len(b.Entries))}
		var head strings.Builder
		level := "### "
		if len(blocks) == 0 {
			level = "## "
		}
		head.WriteString(level + oneLine(b.Heading) + "\n\n")
		for _, p := range b.Lead {
			if !p.IsZero() {
				head.WriteString(oneLine(p) + "\n\n")
			}
		}
		if table := b.Table.render(); table != "" {
			head.WriteString(table + "\n")
		}
		lb.head = head.String()
		for _, e := range b.Entries[:min(len(b.Entries), MaxEntries)] {
			lb.entries = append(lb.entries, layEntry(e))
		}
		// Room for the line that says what was left out is set aside for every section that has entries, at
		// the size it has when all of them are left out, together with the two empty lines that may follow
		// the list and that line. So the line always fits when it is needed.
		size += len(lb.head)
		if lb.total > 0 {
			size += len(omissionLine(lb.total, lb.total, opt.FullReport)) + 2
		}
		blocks = append(blocks, lb)
	}
	if size > opt.Limit {
		return nil, report, fmt.Errorf("요약의 뼈대(%d바이트)가 크기 제한(%d바이트)에 들어가지 않아요", size, opt.Limit)
	}
	// First round: every section in turn gets one entry, guaranteedEntries times over. Second round: the
	// rest, section by section. An entry that does not fit ends its section's list: the size only grows, so
	// no later entry of that section is tried in its place, and what is shown is always the first entries.
	for pass := 0; pass < guaranteedEntries; pass++ {
		for _, lb := range blocks {
			if lb.keep == pass && pass < len(lb.entries) && size+len(lb.entries[pass]) <= opt.Limit {
				size += len(lb.entries[pass])
				lb.keep++
			}
		}
	}
	for _, lb := range blocks {
		for lb.keep >= guaranteedEntries && lb.keep < len(lb.entries) && size+len(lb.entries[lb.keep]) <= opt.Limit {
			size += len(lb.entries[lb.keep])
			lb.keep++
		}
	}
	for _, lb := range blocks {
		out.WriteString(lb.head)
		for _, e := range lb.entries[:lb.keep] {
			out.WriteString(e)
		}
		if lb.keep > 0 {
			out.WriteByte('\n')
		}
		if lb.keep < lb.total {
			out.WriteString(omissionLine(lb.total-lb.keep, lb.total, opt.FullReport) + "\n")
			report.Omitted = append(report.Omitted, Omission{Section: lb.name, Shown: lb.keep, Total: lb.total})
		}
	}
	report.Bytes = out.Len()
	if report.Bytes > opt.Limit {
		// Cannot happen: every piece was counted before it was written. If it does, nothing is written rather
		// than a summary that the place it goes to would refuse or cut.
		return nil, report, fmt.Errorf("요약(%d바이트)이 크기 제한(%d바이트)을 넘었어요", report.Bytes, opt.Limit)
	}
	return []byte(out.String()), report, nil
}

// oneLine keeps a piece on its line. The functions that make a Markdown value never put a line end into
// one; this is for a line end somebody wrote into a constant.
func oneLine(m Markdown) string {
	return strings.NewReplacer("\r", " ", "\n", " ").Replace(m.s)
}

// layEntry writes an entry as a list item with its details as a list inside it. Every line begins with the
// renderer's own list marker.
func layEntry(e Entry) string {
	var b strings.Builder
	b.WriteString("- " + oneLine(e.Head) + "\n")
	for _, d := range e.Details {
		if !d.IsZero() {
			b.WriteString("  - " + oneLine(d) + "\n")
		}
	}
	return b.String()
}

// omissionLine says how many entries of a section are not shown, and where they are.
func omissionLine(omitted, total int, full Markdown) string {
	where := "전체 목록은 secgate 결과 파일(JSON)에 있어요."
	if !full.IsZero() {
		where = "전체 목록: " + oneLine(full)
	}
	return fmt.Sprintf("길이 제한 때문에 %s건 가운데 %s건은 여기에 싣지 못했어요. %s\n", grouped(total), grouped(omitted), where)
}
