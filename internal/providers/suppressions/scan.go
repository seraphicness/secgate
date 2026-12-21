package suppressions

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"io/fs"
	"path/filepath"
	"sort"
	"strings"

	"github.com/seraphicness/secgate/internal/core"
	"github.com/seraphicness/secgate/internal/engine"
	"github.com/seraphicness/secgate/internal/textenc"
)

// Bounds of one run.
const (
	// maxPerMechanism is how many markers of one mechanism are listed one by one for a file; the rest become
	// one finding that says how many they are.
	maxPerMechanism = 200
	// maxPerLine is how many markers of one mechanism are looked for in one line.
	maxPerLine = 32
	// maxFindings is how many findings a run may make before it gives up. A tree with more is not examined
	// in any useful sense, and saying so is better than a report nobody can read.
	maxFindings = 20_000
	// chunkBytes is the size of the pieces a file above the read limit is searched in.
	chunkBytes = 64 << 10
)

// scan is one run over a tree.
type scan struct {
	env   *engine.Env
	res   *core.Result
	cat   *catalogue
	honor bool

	buf      []byte // reused for the content of each file
	lineHits hitSet // reused for each line

	files    int // files looked at
	marked   int // findings that are suppressions
	gaps     int // findings that are gaps
	inEffect int // suppressions of severity medium: in effect, or not known not to be
}

// errStop ends a walk early.
var errStop = errors.New("stop")

// walkFiles visits every file of the tree that this provider examines.
//
// It does not use Env.Walk, which leaves out what the configuration excludes: some suppressions take effect
// in an excluded file all the same (the secret checks pass over "exclude", and a provider reads a file such
// as ".trivyignore" directly). The rules for what belongs to the tree at all are the engine's
// (Env.ForeignDir, Env.Foreign).
//
// A symbolic link is not followed, with one exception: a link that carries the name of a file a tool reads.
// The provider of that tool would open it by that name, so it is opened here too (confined to the tree, as
// every read is).
func walkFiles(ctx context.Context, env *engine.Env, cat *catalogue, visit func(rel string) error) error {
	return filepath.WalkDir(env.Root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if path == env.Root {
			return nil
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		rel, err := filepath.Rel(env.Root, path)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		if d.IsDir() {
			if env.ForeignDir(rel) {
				return filepath.SkipDir
			}
			return nil
		}
		if !examined(d.Type(), strings.ToLower(rel), cat) || env.Foreign(rel) {
			return nil
		}
		return visit(rel)
	})
}

// examined reports whether an entry of a folder is a file this provider reads: a regular file, or a symbolic
// link under the name of a tool's own file.
func examined(mode fs.FileMode, lowerRel string, cat *catalogue) bool {
	switch {
	case mode.IsRegular():
		return true
	case mode&fs.ModeSymlink != 0:
		return len(cat.namedFor(lowerRel)) > 0
	}
	return false
}

// newScan prepares a run.
func newScan(env *engine.Env, res *core.Result, cat *catalogue, honor bool) *scan {
	return &scan{env: env, res: res, cat: cat, honor: honor, lineHits: cat.prefilter.newHits()}
}

// run examines the tree.
func (s *scan) run(ctx context.Context) error {
	return walkFiles(ctx, s.env, s.cat, s.file)
}

// emit records a finding.
func (s *scan) emit(f core.Finding) error {
	if s.marked+s.gaps >= maxFindings {
		return fmt.Errorf("결과가 %d개를 넘어서 검사를 멈췄어요. 표식이 이렇게 많으면 목록으로는 살필 수 없어요: 표식을 줄이거나, 살피지 않을 경로를 exclude 에 적으세요", maxFindings)
	}
	if f.Kind == core.KindGap {
		s.gaps++
	} else {
		s.marked++
		if f.Severity == core.SeverityMedium {
			s.inEffect++
		}
	}
	s.res.Add(f)
	return nil
}

// file examines one file.
func (s *scan) file(rel string) error {
	s.files++
	lower := strings.ToLower(rel)
	excluded := s.env.Excluded(rel)

	f, err := s.env.Open(rel)
	if err != nil {
		return s.unread(rel, err)
	}
	defer f.Close()
	buf := bytes.NewBuffer(s.buf[:0])
	_, err = buf.ReadFrom(io.LimitReader(f, engine.MaxFileBytes+1))
	s.buf = buf.Bytes()
	if err != nil {
		return s.unread(rel, err)
	}
	data := s.buf
	if len(data) > engine.MaxFileBytes {
		return s.tooLarge(rel, lower, excluded, data, f)
	}
	return s.examine(rel, lower, excluded, data)
}

// namedHere returns the mechanisms that apply to a file by its name and are in effect at this place.
func (s *scan) namedHere(lower string, excluded bool) []*mechanism {
	var named []*mechanism
	for _, m := range s.cat.namedFor(lower) {
		if !excluded || m.despiteExclude {
			named = append(named, m)
		}
	}
	return named
}

// examine looks for suppressions in the content of one file. excluded says that the configuration excludes
// the file.
func (s *scan) examine(rel, lower string, excluded bool, data []byte) error {
	named := s.namedHere(lower, excluded)
	// Text in a wide encoding is examined as the text it is: the providers that run a tool on such a file
	// give it a UTF-8 copy, in which a marker works.
	text := data
	enc, wide := textenc.Detect(data[:min(len(data), textenc.HeadSize)])
	if wide {
		var out bytes.Buffer
		if _, err := textenc.Transcode(&out, bytes.NewReader(data), enc); err != nil {
			return s.unread(rel, err)
		}
		text = out.Bytes()
	}

	hits := s.cat.prefilter.newHits()
	s.cat.prefilter.scan(0, text, hits)
	inline := s.applicable(lower, excluded, hits, text)
	if len(inline) == 0 && len(named) == 0 {
		return nil
	}
	fs := newFileScan(s, rel, lower)
	if len(inline) > 0 {
		fs.inline(text, inline)
	}
	if len(named) > 0 {
		fs.named(text, named)
	}
	if err := fs.report(); err != nil {
		return err
	}

	// A file that holds zero bytes and is no wide text this provider can tell: the search above passed over
	// the zero bytes, the rules did not. When more markers show with the zero bytes taken out, the file is
	// text in a form that was not decoded, and what it says to a tool is not known.
	if !wide && len(inline) > 0 && bytes.IndexByte(data, 0) >= 0 {
		stripped := newFileScan(s, rel, lower)
		stripped.inline(bytes.ReplaceAll(data, []byte{0}, nil), inline)
		var hidden []*mechanism
		for _, m := range inline {
			if stripped.count(m) > fs.count(m) {
				hidden = append(hidden, m)
			}
		}
		if len(hidden) > 0 {
			return s.emit(s.gap(gapUndecoded, rel, s.worst(hidden, lower),
				"텍스트로 풀지 못한 파일에 검사 무시 표식처럼 보이는 것이 있어요",
				"이 파일에는 0 바이트가 섞여 있는데, secgate 가 아는 인코딩(UTF-16·UTF-32)으로 판별되지 않았어요. 0 바이트를 빼고 읽으면 이런 표식이 보여요: "+s.labels(hidden)+". 도구가 이 파일을 어떻게 읽는지에 따라 표식이 적용될 수 있어서, 확인하지 못한 것으로 남겨요.",
				"파일을 UTF-8 로 저장하세요(또는 바이트 순서 표시가 있는 UTF-16 으로). 텍스트가 아닌 파일이고 표식이 우연이라면, 이 결과를 policy.ignore 에 이유와 만료일을 적어서 올리세요.",
				contentKey(data)))
		}
	}
	return nil
}

// applicable returns the markers to look for in a file: those a needle of which is in the text, that are
// in effect at this place, and whose tool reads a file of this kind.
func (s *scan) applicable(lower string, excluded bool, hits hitSet, text []byte) []*mechanism {
	if !hits.any() {
		return nil
	}
	first := func() string {
		line, _, _ := bytes.Cut(text[:min(len(text), 256)], []byte("\n"))
		return string(line)
	}
	var out []*mechanism
	for _, m := range s.cat.inline {
		if hits.has(m.index) && (!excluded || m.despiteExclude) && m.files.match(lower, first) {
			out = append(out, m)
		}
	}
	return out
}

// contentKey identifies the content of a file in the anchor of a gap, so that an exception written for the
// gap ends when the file changes.
func contentKey(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// unread records that a file could not be read. Whether it holds a marker is then not known.
func (s *scan) unread(rel string, err error) error {
	return s.emit(s.gap(gapUnread, rel, core.SeverityMedium,
		"파일을 읽지 못해서 검사 무시 표식이 있는지 확인하지 못했어요",
		"파일을 열거나 읽는 데 실패했어요("+reason(err)+"). 이 파일에 도구의 검사를 끄는 표식이나 설정이 있는지 알 수 없어요.",
		"파일을 읽을 수 있게 권한과 종류(일반 파일인지, 트리 밖을 가리키는 링크가 아닌지)를 확인하세요.",
		""))
}

// feeder gives what is written to it to the prefilter.
type feeder struct {
	m     *matcher
	state int32
	hits  hitSet
	head  []byte // the first bytes written, for the first line
}

func (f *feeder) Write(p []byte) (int, error) {
	if len(f.head) < 256 {
		f.head = append(f.head, p[:min(len(p), 256-len(f.head))]...)
	}
	f.state = f.m.scan(f.state, p, f.hits)
	return len(p), nil
}

// tooLarge handles a file above the read limit. It is not taken into memory: it is searched for the needles
// piece by piece. Without a needle no rule of the catalogue can accept anything in it, and it is done. With
// one — or when the file is a tool's own by its name — it is a gap: the rules were not applied.
func (s *scan) tooLarge(rel, lower string, excluded bool, first []byte, rest io.Reader) error {
	var sum hash.Hash = sha256.New()
	src := io.TeeReader(io.MultiReader(bytes.NewReader(first), rest), sum)
	feed := &feeder{m: s.cat.prefilter, hits: s.cat.prefilter.newHits()}
	var err error
	if enc, wide := textenc.Detect(first[:min(len(first), textenc.HeadSize)]); wide {
		_, err = textenc.Transcode(feed, src, enc)
	} else {
		_, err = io.CopyBuffer(feed, src, make([]byte, chunkBytes))
	}
	if err != nil {
		return s.unread(rel, err)
	}
	concerned := append(s.applicable(lower, excluded, feed.hits, feed.head), s.namedHere(lower, excluded)...)
	if len(concerned) == 0 {
		return nil
	}
	return s.emit(s.gap(gapTooLarge, rel, s.worst(concerned, lower),
		fmt.Sprintf("파일이 %d MiB 를 넘어서 검사 무시 표식을 확인하지 못했어요", engine.MaxFileBytes>>20),
		"이 크기의 파일은 줄 단위로 읽지 않아요. 파일 안에 이런 표식에 쓰이는 글자가 있어요: "+s.labels(concerned)+". 실제 표식인지는 확인하지 못했어요.",
		"파일을 나누거나 줄이세요. 그대로 둬야 하는 파일이라면, 이 결과를 policy.ignore 에 이유와 만료일을 적어서 올리세요.",
		hex.EncodeToString(sum.Sum(nil))))
}

// tally is what was found of one mechanism in one file.
type tally struct {
	m    *mechanism
	kept []found
	// more counts the markers beyond the ones kept; over is a running hash of their keys, first the line of
	// the first of them. cut says that a line held more markers than are looked for in one line.
	more  int
	over  hash.Hash
	first int
	cut   bool
}

// fileScan gathers what is found in one file.
type fileScan struct {
	s     *scan
	rel   string
	lower string
	per   map[int]*tally
	// unparsed are the configuration mechanisms whose document could not be read, with the reason.
	unparsed []*mechanism
	whyNot   string
	text     []byte
}

func newFileScan(s *scan, rel, lower string) *fileScan {
	return &fileScan{s: s, rel: rel, lower: lower, per: make(map[int]*tally)}
}

func (fs *fileScan) tallyOf(m *mechanism) *tally {
	t := fs.per[m.index]
	if t == nil {
		t = &tally{m: m}
		fs.per[m.index] = t
	}
	return t
}

func (fs *fileScan) count(m *mechanism) int {
	if t := fs.per[m.index]; t != nil {
		return len(t.kept) + t.more
	}
	return 0
}

// add records one marker.
func (fs *fileScan) add(f found) {
	t := fs.tallyOf(f.m)
	if len(t.kept) < maxPerMechanism {
		t.kept = append(t.kept, f)
		return
	}
	if t.over == nil {
		t.over = sha256.New()
		t.first = f.line
	}
	t.more++
	t.over.Write([]byte(f.key))
	t.over.Write([]byte{0})
}

// inline looks for the markers of the given mechanisms in a text.
func (fs *fileScan) inline(text []byte, mechs []*mechanism) {
	pre, lineHits := fs.s.cat.prefilter, fs.s.lineHits
	number := 0
	for rest := text; ; {
		number++
		line := rest
		end := bytes.IndexByte(rest, '\n')
		if end >= 0 {
			line = rest[:end]
		}
		clear(lineHits)
		pre.scan(0, line, lineHits)
		if lineHits.any() {
			str := ""
			for _, m := range mechs {
				if m.kind != inlineLine || !lineHits.has(m.index) {
					continue
				}
				if str == "" {
					str = string(bytes.TrimSuffix(line, []byte("\r")))
				}
				fs.lineMarks(m, str, number)
			}
		}
		if end < 0 {
			break
		}
		rest = rest[end+1:]
	}
	for _, m := range mechs {
		if m.kind == inlineText {
			fs.textMarks(m, string(text))
		}
	}
}

// lineMarks applies the rule of a mechanism to one line.
//
// A line ends at a line feed. Some tools also end one at a lone carriage return; for them every piece
// between carriage returns is a line of its own, so the rule is applied to the pieces as well.
func (fs *fileScan) lineMarks(m *mechanism, line string, number int) {
	// One more than is reported is looked for, to know whether there are more.
	marks := m.marks(line, maxPerLine+1)
	if strings.IndexByte(line, '\r') >= 0 {
		start := 0
		for _, piece := range strings.Split(line, "\r") {
			for _, mk := range m.marks(piece, maxPerLine+1) {
				mk.start, mk.end = mk.start+start, mk.end+start
				if !overlaps(marks, mk) {
					marks = append(marks, mk)
				}
			}
			start += len(piece) + 1
		}
	}
	if len(marks) > maxPerLine {
		marks = marks[:maxPerLine]
		fs.tallyOf(m).cut = true
	}
	for _, mk := range marks {
		if m.startAtNeedle {
			// The rule may take in what stands before the marker on its line; the evidence is the marker.
			for _, needle := range m.needles {
				if at := strings.Index(strings.ToLower(line[mk.start:mk.end]), strings.ToLower(needle)); at > 0 {
					mk.start += at
					break
				}
			}
		}
		marker := line[mk.start:mk.end]
		fs.add(found{
			m: m, line: number, marker: marker, rules: mk.rules,
			key: m.findingID() + "\x00" + marker + "\x00" + window(line, mk.start),
		})
	}
}

func overlaps(marks []mark, mk mark) bool {
	for _, have := range marks {
		if mk.start < have.end && have.start < mk.end {
			return true
		}
	}
	return false
}

// textMarks applies the rule of a mechanism whose marker may run over several lines to the whole text.
func (fs *fileScan) textMarks(m *mechanism, text string) {
	line, counted := 1, 0
	// Every match is looked at: the finding for those beyond what is reported counts them and is named by
	// them, so it changes when one is added.
	for _, loc := range m.text.FindAllStringSubmatchIndex(text, -1) {
		mk, ok := m.markOf(text, loc)
		if !ok {
			continue
		}
		// The rule may begin with the white space in front of the marker; the marker begins after it.
		for mk.start < mk.end && strings.ContainsRune(" \t\r\n{,", rune(text[mk.start])) {
			mk.start++
		}
		line += strings.Count(text[counted:mk.start], "\n")
		counted = mk.start
		// What follows the marker tells it from another one of the same text: there the skipped checks
		// are named.
		after := text[mk.end:min(len(text), mk.end+lineWindow/2)]
		marker := text[mk.start:mk.end]
		fs.add(found{
			m: m, line: line, marker: marker, rules: mk.rules,
			key: m.findingID() + "\x00" + marker + "\x00" + after,
		})
	}
}

// named examines a file that is a tool's own by its name.
func (fs *fileScan) named(text []byte, mechs []*mechanism) {
	docs := map[docFormat]*node{}
	failed := map[docFormat]error{}
	for _, m := range mechs {
		if m.kind == entryFile {
			for _, e := range m.entries(string(text)) {
				fs.add(found{m: m, line: e.line, marker: e.text, rules: e.rules, key: m.findingID() + "\x00" + e.text})
			}
			continue
		}
		format := formatOf(m.format, fs.lower)
		root, tried := docs[format]
		if err := failed[format]; err != nil {
			fs.unparsed = append(fs.unparsed, m)
			continue
		}
		if !tried {
			var err error
			if root, err = parseDoc(format, text); err != nil {
				failed[format] = err
				fs.unparsed, fs.whyNot, fs.text = append(fs.unparsed, m), err.Error(), text
				continue
			}
			docs[format] = root
		}
		var hits []docHit
		switch m.kind {
		case configKey:
			hits = m.hits(root)
		case configCheck:
			hits = m.check(root, m.foldKeys)
		case configRest:
			hits = rest(root, fs.s.cat.knownIn(m, fs.lower), m.foldKeys)
		}
		for _, h := range hits {
			fs.add(fs.foundIn(m, h))
		}
	}
}

// knownIn returns the settings of a file that a "rest" mechanism leaves to others: those a configKey
// mechanism of the same tool names for this file, and those listed as harmless.
func (c *catalogue) knownIn(m *mechanism, lowerRel string) [][]pathSeg {
	var known [][]pathSeg
	for _, other := range c.named {
		if other.tool == m.tool && other.kind == configKey && other.files.match(lowerRel, nil) {
			known = append(known, other.parsed...)
		}
	}
	for _, p := range m.harmless {
		known = append(known, parsePath(p))
	}
	return known
}

// foundIn turns a setting of a configuration document into what is reported.
func (fs *fileScan) foundIn(m *mechanism, h docHit) found {
	f := found{m: m, line: h.line, where: h.path, rules: h.rules}
	// The place without the positions in lists: an entry keeps its identity when another is put before it.
	place := stripIndexes(h.path)
	if h.value == nil {
		f.marker = h.path
		f.key = m.findingID() + "\x00" + place
		return f
	}
	value, _ := flatText(h.value, anchorValue)
	f.key = m.findingID() + "\x00" + place + "\x00" + value
	// The value of a setting nobody has classified may be anything, a password of a registry included; it
	// is not shown. Neither is one the entry marks as possibly holding a credential.
	if m.sensitive || m.kind == configRest {
		f.shape = shapeOf(h.value)
		if h.value.kind == scalarNode {
			f.rules = ""
		}
		return f
	}
	f.marker = h.path + " = " + value
	return f
}

// stripIndexes takes the positions out of a place: "rules[3].ignore[0]" becomes "rules[].ignore[]".
func stripIndexes(place string) string {
	var b strings.Builder
	for i := 0; i < len(place); i++ {
		b.WriteByte(place[i])
		if place[i] == '[' {
			j := i + 1
			for j < len(place) && place[j] >= '0' && place[j] <= '9' {
				j++
			}
			if j > i+1 && j < len(place) && place[j] == ']' {
				i = j - 1
			}
		}
	}
	return b.String()
}

// report turns what was gathered into findings, in the order of the catalogue and of the lines.
func (fs *fileScan) report() error {
	s := fs.s
	indexes := make([]int, 0, len(fs.per))
	for i := range fs.per {
		indexes = append(indexes, i)
	}
	sort.Ints(indexes)
	seen := map[string]int{}
	for _, i := range indexes {
		t := fs.per[i]
		for _, f := range t.kept {
			seen[f.key]++
			if err := s.emit(s.finding(fs.rel, fs.lower, f, anchorOf(f.key, seen[f.key]))); err != nil {
				return err
			}
		}
		switch {
		case t.more > 0:
			anchor := core.AnchorOf(t.m.findingID() + "\x00more\x00" + hex.EncodeToString(t.over.Sum(nil)))
			if err := s.emit(s.overflow(fs.rel, fs.lower, t.m, t.first, t.more, t.cut, anchor)); err != nil {
				return err
			}
		case t.cut && len(t.kept) > 0:
			// Every marker that was found is listed, but one line held more than are looked for.
			last := t.kept[len(t.kept)-1]
			anchor := core.AnchorOf(t.m.findingID() + "\x00cut\x00" + last.key)
			if err := s.emit(s.overflow(fs.rel, fs.lower, t.m, last.line, 1, true, anchor)); err != nil {
				return err
			}
		}
	}
	if len(fs.unparsed) > 0 {
		return s.emit(s.gap(gapUnparsed, fs.rel, s.worst(fs.unparsed, fs.lower),
			"도구 설정 파일을 엄격하게 읽을 수 없어서 안에 든 예외를 확인하지 못했어요",
			"이 파일은 이름으로 보아 이런 설정이에요: "+s.labels(fs.unparsed)+". 그런데 형식대로 읽히지 않았어요("+clean(fs.whyNot, 200)+"). 도구는 이 파일을 다르게, 더 너그럽게 읽을 수 있어서, 안에 검사를 끄는 설정이 있는지 알 수 없어요.",
			"파일을 형식에 맞게 고치세요(같은 키를 두 번 쓰지 않기, 문서 하나만 두기, YAML 병합 키 쓰지 않기). 쓰지 않는 파일이면 지우세요.",
			contentKey(fs.text)))
	}
	return nil
}
