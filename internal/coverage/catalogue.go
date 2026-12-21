package coverage

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/seraphicness/secgate/standards"
)

// StandardSchema names the format of a data file in standards/. A reader refuses every other version.
const StandardSchema = "secgate.standard/v1"

// Bounds of one data file. The files are embedded and pinned by digest, so the bounds are not a defence
// against the files secgate ships; they keep the reader safe when it is pointed at anything else.
const (
	MaxStandardBytes = 4 << 20
	MaxControls      = 5000
	maxGroups        = 2000
	maxLevels        = 16
	maxDetails       = 32
	maxTextRunes     = 4000
	maxIDBytes       = 64
	maxJSONDepth     = 4
)

var (
	// A standard id never holds ":", "@" or "~": those separate it from a control id, a level and the
	// mark of partial evidence.
	standardIDPattern = regexp.MustCompile(`^[a-z][a-z0-9]*(?:[.-][a-z0-9]+)*$`)
	// A control id is taken as the standard writes it ("1.2.3", "WSTG-ATHN-01", "API1:2023").
	controlIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]*$`)
	levelPattern     = regexp.MustCompile(`^[A-Za-z0-9]+$`)
	commitPattern    = regexp.MustCompile(`^[0-9a-f]{40}$`)
	sha256Pattern    = regexp.MustCompile(`^[0-9a-f]{64}$`)
	dayPattern       = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}$`)
)

// Standard is one published list of requirements, as its data file holds it.
type Standard struct {
	Schema  string  `json:"schema"`
	ID      string  `json:"id"`
	Title   string  `json:"title"`
	Version string  `json:"version"`
	Source  Origin  `json:"source"`
	License License `json:"license"`
	// Levels lists the levels of the standard from the lowest to the highest. A standard without levels has
	// none, and then no control has one.
	Levels   []string  `json:"levels,omitempty"`
	Groups   []Group   `json:"groups,omitempty"`
	Controls []Control `json:"controls"`

	controls map[string]int
	groups   map[string]int
	// folded maps the lower-case form of every control id to the id, for hints about a misspelt id.
	folded map[string]string
}

// Origin says where the list was taken from, exactly.
type Origin struct {
	URL     string `json:"url"`
	Release string `json:"release,omitempty"`
	Commit  string `json:"commit"`
	// SHA256 is the digest of the file that was downloaded from URL.
	SHA256    string `json:"sha256"`
	Retrieved string `json:"retrieved"`
}

// License is the licence of the content of the file and the attribution it asks for.
type License struct {
	SPDX        string `json:"spdx"`
	URL         string `json:"url"`
	Attribution string `json:"attribution"`
	// Changes says what the conversion left out or wrote differently.
	Changes string `json:"changes"`
}

// Group is a chapter, section or category of a standard.
type Group struct {
	ID     string `json:"id"`
	Parent string `json:"parent,omitempty"`
	Title  string `json:"title"`
}

// Control is one requirement. Title, Text and Details are the words of the standard, unchanged.
type Control struct {
	ID    string `json:"id"`
	Group string `json:"group,omitempty"`
	Level string `json:"level,omitempty"`
	// Title is the short name of the requirement, when the standard gives it one.
	Title string `json:"title,omitempty"`
	// Text is the requirement itself.
	Text string `json:"text,omitempty"`
	// Details is further text the standard prints with the requirement (objectives, a description).
	Details []string `json:"details,omitempty"`
}

// Label is the one line that tells a reader what the control asks for: its title, or else its text.
func (c *Control) Label() string {
	if c.Title != "" {
		return c.Title
	}
	return c.Text
}

// Control returns the control with exactly this id.
func (s *Standard) Control(id string) (*Control, bool) {
	i, ok := s.controls[id]
	if !ok {
		return nil, false
	}
	return &s.Controls[i], true
}

// group reports whether the standard has a group with exactly this id.
func (s *Standard) group(id string) bool {
	_, ok := s.groups[id]
	return ok
}

// levelRank is the position of a level in the standard's order, or -1.
func (s *Standard) levelRank(level string) int {
	for i, l := range s.Levels {
		if l == level {
			return i
		}
	}
	return -1
}

// standardNames are the member names a data file may hold. encoding/json matches names without regard to
// case; checkJSON holds every name against this list first, so that "ID" is not read as "id".
var standardNames = names(
	"schema", "id", "title", "version", "source", "license", "levels", "groups", "controls",
	"url", "release", "commit", "sha256", "retrieved", "spdx", "attribution", "changes",
	"parent", "group", "level", "text", "details",
)

func names(list ...string) map[string]bool {
	set := make(map[string]bool, len(list))
	for _, n := range list {
		set[n] = true
	}
	return set
}

// ParseStandard reads one data file, strictly. A file that is not exactly what the format describes is an
// error: nothing is repaired, skipped or guessed.
func ParseStandard(data []byte) (*Standard, error) {
	if len(data) > MaxStandardBytes {
		return nil, fmt.Errorf("기준 목록 파일이 너무 커요 (%d바이트, 한도 %d바이트)", len(data), MaxStandardBytes)
	}
	if !utf8.Valid(data) {
		return nil, errors.New("기준 목록 파일이 UTF-8 이 아니에요")
	}
	if err := checkJSON(data, standardNames, maxJSONDepth); err != nil {
		return nil, fmt.Errorf("기준 목록 파일을 읽지 못했어요: %w", err)
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var s Standard
	if err := dec.Decode(&s); err != nil {
		return nil, fmt.Errorf("기준 목록 파일을 읽지 못했어요: %w", err)
	}
	if err := s.validate(); err != nil {
		return nil, err
	}
	return &s, nil
}

// validate checks every rule of the format and builds the indexes.
func (s *Standard) validate() error {
	if s.Schema != StandardSchema {
		return fmt.Errorf("모르는 기준 목록 형식이에요 (%q, 읽을 수 있는 것은 %s)", s.Schema, StandardSchema)
	}
	if !standardIDPattern.MatchString(s.ID) || len(s.ID) > maxIDBytes {
		return fmt.Errorf("기준 이름 %q 가 올바르지 않아요 (영어 소문자·숫자·-·. 만)", s.ID)
	}
	at := "기준 " + s.ID
	for _, field := range []struct{ name, value string }{
		{"title", s.Title}, {"version", s.Version}, {"license.spdx", s.License.SPDX},
		{"license.attribution", s.License.Attribution}, {"license.changes", s.License.Changes},
	} {
		if err := checkText(field.value); err != nil {
			return fmt.Errorf("%s: %s %w", at, field.name, err)
		}
	}
	if s.Source.Release != "" {
		if err := checkText(s.Source.Release); err != nil {
			return fmt.Errorf("%s: source.release %w", at, err)
		}
	}
	for _, link := range []struct{ name, value string }{{"source.url", s.Source.URL}, {"license.url", s.License.URL}} {
		if err := checkText(link.value); err != nil || !strings.HasPrefix(link.value, "https://") || strings.ContainsAny(link.value, " \t") {
			return fmt.Errorf("%s: %s 는 https:// 로 시작하는 주소여야 해요", at, link.name)
		}
	}
	if !commitPattern.MatchString(s.Source.Commit) {
		return fmt.Errorf("%s: source.commit 은 40자리 커밋 해시여야 해요", at)
	}
	if !sha256Pattern.MatchString(s.Source.SHA256) {
		return fmt.Errorf("%s: source.sha256 은 64자리 SHA-256 이어야 해요", at)
	}
	if _, ok := parseDay(s.Source.Retrieved); !ok {
		return fmt.Errorf("%s: source.retrieved 는 2026-12-21 같은 날짜여야 해요", at)
	}

	if s.Levels != nil && len(s.Levels) == 0 || len(s.Levels) > maxLevels {
		return fmt.Errorf("%s: levels 는 없거나, 1개 이상 %d개 이하여야 해요", at, maxLevels)
	}
	for i, level := range s.Levels {
		if !levelPattern.MatchString(level) || len(level) > maxIDBytes || s.levelRank(level) != i {
			return fmt.Errorf("%s: 단계 이름 %q 가 올바르지 않거나 겹쳐요", at, level)
		}
	}

	if s.Groups != nil && len(s.Groups) == 0 || len(s.Groups) > maxGroups {
		return fmt.Errorf("%s: groups 는 없거나, 1개 이상 %d개 이하여야 해요", at, maxGroups)
	}
	s.groups = make(map[string]int, len(s.Groups))
	for i, g := range s.Groups {
		if !controlIDPattern.MatchString(g.ID) || len(g.ID) > maxIDBytes {
			return fmt.Errorf("%s: 묶음 이름 %q 가 올바르지 않아요", at, g.ID)
		}
		if _, dup := s.groups[g.ID]; dup {
			return fmt.Errorf("%s: 묶음 %s 가 두 번 나와요", at, g.ID)
		}
		// A parent comes before its children: the groups cannot form a loop.
		if g.Parent != "" && !s.group(g.Parent) {
			return fmt.Errorf("%s: 묶음 %s 의 상위 묶음 %q 가 그 앞에 없어요", at, g.ID, g.Parent)
		}
		if err := checkText(g.Title); err != nil {
			return fmt.Errorf("%s: 묶음 %s 의 title %w", at, g.ID, err)
		}
		s.groups[g.ID] = i
	}

	if len(s.Controls) == 0 || len(s.Controls) > MaxControls {
		return fmt.Errorf("%s: 항목은 1개 이상 %d개 이하여야 해요 (지금 %d개)", at, MaxControls, len(s.Controls))
	}
	s.controls = make(map[string]int, len(s.Controls))
	s.folded = make(map[string]string, len(s.Controls))
	for i := range s.Controls {
		c := &s.Controls[i]
		if !controlIDPattern.MatchString(c.ID) || len(c.ID) > maxIDBytes {
			return fmt.Errorf("%s: 항목 이름 %q 가 올바르지 않아요", at, c.ID)
		}
		// Two ids that differ only in case could not be told apart by a reader, and a hint for a misspelt id
		// could name the wrong one.
		if other, dup := s.folded[strings.ToLower(c.ID)]; dup {
			return fmt.Errorf("%s: 항목 %s 가 두 번 나와요 (%s)", at, c.ID, other)
		}
		// An id that is also the id of a group would make "is this a requirement or a chapter?" ambiguous.
		if s.group(c.ID) {
			return fmt.Errorf("%s: %s 가 항목이면서 묶음이에요", at, c.ID)
		}
		switch {
		case len(s.Groups) == 0 && c.Group != "":
			return fmt.Errorf("%s: 항목 %s 에 묶음이 적혀 있는데 이 기준에는 묶음이 없어요", at, c.ID)
		case len(s.Groups) > 0 && !s.group(c.Group):
			return fmt.Errorf("%s: 항목 %s 의 묶음 %q 가 없어요", at, c.ID, c.Group)
		}
		switch {
		case len(s.Levels) == 0 && c.Level != "":
			return fmt.Errorf("%s: 항목 %s 에 단계가 적혀 있는데 이 기준에는 단계가 없어요", at, c.ID)
		case len(s.Levels) > 0 && s.levelRank(c.Level) < 0:
			return fmt.Errorf("%s: 항목 %s 의 단계 %q 는 이 기준의 단계가 아니에요", at, c.ID, c.Level)
		}
		if c.Title == "" && c.Text == "" {
			return fmt.Errorf("%s: 항목 %s 에 title 도 text 도 없어요", at, c.ID)
		}
		if c.Details != nil && len(c.Details) == 0 || len(c.Details) > maxDetails {
			return fmt.Errorf("%s: 항목 %s 의 details 는 없거나, 1개 이상 %d개 이하여야 해요", at, c.ID, maxDetails)
		}
		// Title and text may each be absent (one of them is there); an entry of details may not be empty.
		texts := c.Details
		if c.Title != "" {
			texts = append([]string{c.Title}, texts...)
		}
		if c.Text != "" {
			texts = append([]string{c.Text}, texts...)
		}
		for _, text := range texts {
			if err := checkText(text); err != nil {
				return fmt.Errorf("%s: 항목 %s 의 글%w", at, c.ID, err)
			}
		}
		s.controls[c.ID] = i
		s.folded[strings.ToLower(c.ID)] = c.ID
	}
	return nil
}

// checkText accepts text that a report can print on one line: not empty, bounded, without space around it,
// and without characters that are invisible or reorder what a reader sees.
func checkText(s string) error {
	switch {
	case s == "":
		return errors.New("이 비어 있어요")
	case utf8.RuneCountInString(s) > maxTextRunes:
		return fmt.Errorf("이 너무 길어요 (한도 %d자)", maxTextRunes)
	case strings.TrimSpace(s) != s:
		return errors.New("의 앞뒤에 공백이 있어요")
	}
	if r, bad := unprintable(s); bad {
		return fmt.Errorf("에 쓸 수 없는 문자가 있어요 (U+%04X)", r)
	}
	return nil
}

// unprintable finds the first character that must not be in one line of text: a control character (line
// breaks and tabs included), a format character (the bidirectional controls, zero-width characters, the byte
// order mark), a line or paragraph separator, or a byte sequence that is not UTF-8.
func unprintable(s string) (rune, bool) {
	for _, r := range s {
		if r == utf8.RuneError || unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || r == '\u2028' || r == '\u2029' {
			return r, true
		}
	}
	return 0, false
}

// parseDay reads a calendar day written as 2026-12-21. A day that does not exist (2026-02-30) is refused.
func parseDay(s string) (time.Time, bool) {
	if !dayPattern.MatchString(s) {
		return time.Time{}, false
	}
	t, err := time.Parse("2006-01-02", s)
	return t, err == nil
}

// checkJSON walks a JSON document once and refuses what encoding/json accepts without a word: a member name
// that appears twice in one object, a name outside the allowed set, nesting deeper than the format has, and
// anything behind the document.
func checkJSON(data []byte, allowed map[string]bool, maxDepth int) error {
	type frame struct {
		object bool
		// wantName is true when the next token of an object is a member name (or its end).
		wantName bool
		seen     map[string]bool
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	var stack []frame
	done := false
	// closed records that a value ended: the object around it expects a name again.
	closed := func() {
		if n := len(stack); n == 0 {
			done = true
		} else if stack[n-1].object {
			stack[n-1].wantName = true
		}
	}
	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return err
		}
		if done {
			return errors.New("문서 뒤에 다른 내용이 붙어 있어요")
		}
		if n := len(stack); n > 0 && stack[n-1].object && stack[n-1].wantName {
			if name, ok := tok.(string); ok {
				if stack[n-1].seen[name] {
					return fmt.Errorf("이름 %q 가 한 객체에 두 번 나와요", name)
				}
				if !allowed[name] {
					return fmt.Errorf("모르는 이름 %q 가 있어요", name)
				}
				stack[n-1].seen[name] = true
				stack[n-1].wantName = false
				continue
			}
			// Not a name: the decoder only lets the end of the object through here.
			stack = stack[:n-1]
			closed()
			continue
		}
		delim, isDelim := tok.(json.Delim)
		switch {
		case isDelim && (delim == '{' || delim == '['):
			if len(stack) >= maxDepth {
				return fmt.Errorf("문서가 너무 깊게 겹쳐 있어요 (한도 %d단계)", maxDepth)
			}
			stack = append(stack, frame{object: delim == '{', wantName: delim == '{', seen: map[string]bool{}})
		case isDelim:
			stack = stack[:len(stack)-1]
			closed()
		default:
			closed()
		}
	}
	if !done || len(stack) != 0 {
		return errors.New("문서가 끝나지 않았어요")
	}
	return nil
}

// Catalogue is a set of standards.
type Catalogue struct {
	standards map[string]*Standard
}

// NewCatalogue puts standards together. Two standards with one id are an error.
func NewCatalogue(list ...*Standard) (*Catalogue, error) {
	cat := &Catalogue{standards: make(map[string]*Standard, len(list))}
	for _, s := range list {
		if s == nil || s.controls == nil {
			return nil, errors.New("검증되지 않은 기준 목록이에요 (ParseStandard 로 읽은 것만 쓸 수 있어요)")
		}
		if _, dup := cat.standards[s.ID]; dup {
			return nil, fmt.Errorf("기준 %s 가 두 번 들어 있어요", s.ID)
		}
		cat.standards[s.ID] = s
	}
	return cat, nil
}

// Standard returns the standard with exactly this id.
func (c *Catalogue) Standard(id string) (*Standard, bool) {
	s, ok := c.standards[id]
	return s, ok
}

// IDs lists the ids of the standards, sorted.
func (c *Catalogue) IDs() []string {
	ids := make([]string, 0, len(c.standards))
	for id := range c.standards {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return ids
}

// Lookup returns the control a reference names.
func (c *Catalogue) Lookup(ref Ref) (*Standard, *Control, bool) {
	s, ok := c.standards[ref.Standard]
	if !ok {
		return nil, nil, false
	}
	control, ok := s.Control(ref.Control)
	return s, control, ok
}

var (
	embeddedOnce sync.Once
	embedded     *Catalogue
	embeddedErr  error
)

// Embedded returns the catalogue that is built into secgate: every file of the standards package. The
// catalogue is shared and must not be changed.
func Embedded() (*Catalogue, error) {
	embeddedOnce.Do(func() { embedded, embeddedErr = loadCatalogue(standards.FS) })
	return embedded, embeddedErr
}

// loadCatalogue reads every data file of a folder. Each file has to be named after the standard it holds, so
// that a file cannot quietly stand in for another standard.
func loadCatalogue(fsys fs.FS) (*Catalogue, error) {
	entries, err := fs.ReadDir(fsys, ".")
	if err != nil {
		return nil, fmt.Errorf("기준 목록을 읽지 못했어요: %w", err)
	}
	var list []*Standard
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !strings.HasSuffix(name, ".json") {
			return nil, fmt.Errorf("기준 목록 폴더에 기준 파일이 아닌 것이 있어요: %s", name)
		}
		data, err := fs.ReadFile(fsys, name)
		if err != nil {
			return nil, fmt.Errorf("기준 목록 %s 를 읽지 못했어요: %w", name, err)
		}
		s, err := ParseStandard(data)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		if s.ID+".json" != name {
			return nil, fmt.Errorf("%s: 파일 이름이 기준 이름(%s)과 달라요", name, s.ID)
		}
		list = append(list, s)
	}
	if len(list) == 0 {
		return nil, errors.New("기준 목록이 하나도 없어요")
	}
	return NewCatalogue(list...)
}
