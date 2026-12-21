package coverage

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"
	"unicode/utf8"

	"go.yaml.in/yaml/v3"

	"github.com/seraphicness/secgate/internal/config"
	"github.com/seraphicness/secgate/internal/fsx"
)

// AttestationsVersion is the version of the attestations file this build reads.
const AttestationsVersion = 1

// Bounds of the attestations file.
const (
	MaxAttestationBytes = 1 << 20
	MaxAttestations     = 5000
	// minStatementRunes keeps "evidence: ok" from passing as evidence, as the configuration does for the
	// reason of an exception.
	minStatementRunes = 10
	maxStatementRunes = 1000
	maxByRunes        = 100
)

// aheadOfUTC is how far the calendar of the easternmost time zone runs ahead of UTC. A day of verification
// counts as "in the future" only when it has not begun anywhere on Earth: someone who verifies a control in
// Seoul at eight in the morning writes a date that UTC reaches nine hours later.
const aheadOfUTC = 14 * time.Hour

// AttestationStatus is what a person states about a control.
type AttestationStatus string

const (
	// AttestVerified: a person examined the control and found it met.
	AttestVerified AttestationStatus = "verified"
	// AttestNotApplicable: the control does not apply to this system.
	AttestNotApplicable AttestationStatus = "not_applicable"
)

// Attestation is one entry of the attestations file: what a person states about one control.
type Attestation struct {
	Control Ref
	Status  AttestationStatus
	// Evidence says what was examined and where the proof is. Mandatory for "verified".
	Evidence string
	// Reason says why the control does not apply. Mandatory for "not_applicable", not allowed otherwise.
	Reason string
	// By names who stands for the statement.
	By string
	// Date is the day of the verification, Expires the last day on which the statement counts.
	Date    config.Date
	Expires config.Date
	// Line is where the entry starts in the file.
	Line int
}

// ExpiredAt reports whether the statement no longer counts at instant now. It counts during the whole of its
// last day (UTC) and not one second longer — the rule config.Date.ExpiredAt gives the exceptions of the policy.
func (a *Attestation) ExpiredAt(now time.Time) bool { return a.Expires.ExpiredAt(now) }

// Attestations is a validated attestations file.
type Attestations struct {
	Entries []Attestation
	byRef   map[Ref]int
}

// For returns the entry for a control.
func (a *Attestations) For(ref Ref) (*Attestation, bool) {
	if a == nil {
		return nil, false
	}
	i, ok := a.byRef[ref]
	if !ok {
		return nil, false
	}
	return &a.Entries[i], true
}

// ReadAttestations reads the attestations file the configuration names, from the policy folder.
//
// The policy folder is the only place the file is ever read from. When a pull request is examined, the policy
// folder is a copy taken from the base branch (engine.Env.PolicyDir), so a change under review cannot attest
// its own requirements. The path has to stay inside that folder: an absolute path, a path with "..", and a
// symbolic link are refused.
func ReadAttestations(policyDir, rel string, cat *Catalogue, now time.Time) (*Attestations, error) {
	const what = "확인 기록 파일(coverage.attestations)"
	if policyDir == "" {
		return nil, errors.New(what + "을 읽을 정책 폴더가 정해지지 않았어요")
	}
	clean := path.Clean(strings.ReplaceAll(rel, `\`, "/"))
	if rel == "" || path.IsAbs(clean) || fsx.AbsAnywhere(rel) || filepath.IsAbs(rel) || filepath.VolumeName(rel) != "" ||
		clean == ".." || strings.HasPrefix(clean, "../") || clean == "." {
		return nil, fmt.Errorf("%s의 경로 %q 는 정책 폴더 안의 상대 경로여야 해요", what, rel)
	}
	root, err := os.OpenRoot(policyDir)
	if err != nil {
		return nil, fmt.Errorf("정책 폴더를 열지 못했어요: %w", rootError(err))
	}
	defer root.Close()
	name := filepath.FromSlash(clean)
	info, err := root.Lstat(name)
	if err != nil {
		return nil, fmt.Errorf("%s을 찾지 못했어요 (%s): %w", what, clean, rootError(err))
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%s %s 가 일반 파일이 아니에요 (링크나 폴더는 읽지 않아요)", what, clean)
	}
	f, err := root.Open(name)
	if err != nil {
		return nil, fmt.Errorf("%s을 열지 못했어요 (%s): %w", what, clean, rootError(err))
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, MaxAttestationBytes+1))
	if err != nil {
		return nil, fmt.Errorf("%s을 읽지 못했어요 (%s): %w", what, clean, rootError(err))
	}
	a, err := ParseAttestations(data, cat, now)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", clean, err)
	}
	return a, nil
}

// rootError drops the path of this machine from an error of the file system: what is returned ends up in a
// result file.
func rootError(err error) error {
	var pathErr *os.PathError
	if errors.As(err, &pathErr) {
		return pathErr.Err
	}
	return err
}

// ParseAttestations reads an attestations file from its bytes.
//
// The file is written by people who may want the gate to pass, so it is read as strictly as it can be: one
// YAML document of exactly the known shape. Unknown and repeated keys, anchors, aliases, merge keys, explicit
// tags, values of another type, a control that the catalogue does not hold, a control named twice, a wildcard
// or a chapter in place of a control, a date that is no calendar day, a day of verification that has not come
// yet, an expiry before that day or more than a year after it: each is an error, and one bad entry makes the
// whole file unusable — an attestation is never dropped or repaired.
//
// An entry whose expiry day is over is not an error: it is the record that the verification has to be repeated.
func ParseAttestations(data []byte, cat *Catalogue, now time.Time) (*Attestations, error) {
	const what = "확인 기록 파일"
	switch {
	case cat == nil:
		return nil, errors.New("기준 목록 없이 " + what + "을 읽을 수 없어요")
	case now.IsZero():
		return nil, errors.New("지금 시각 없이 " + what + "을 읽을 수 없어요 (날짜를 견줄 수 없어요)")
	case len(data) > MaxAttestationBytes:
		return nil, fmt.Errorf("%s이 너무 커요 (한도 %d바이트)", what, MaxAttestationBytes)
	case !utf8.Valid(data) || bytes.IndexByte(data, 0) >= 0:
		return nil, errors.New(what + "이 UTF-8 글이 아니에요")
	}
	dec := yaml.NewDecoder(bytes.NewReader(data))
	var doc yaml.Node
	if err := dec.Decode(&doc); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, errors.New(what + "이 비어 있어요")
		}
		return nil, fmt.Errorf("%s이 올바른 YAML 이 아니에요: %w", what, err)
	}
	var extra yaml.Node
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return nil, errors.New(what + "에 문서가 둘 이상 있거나 문서 뒤에 다른 내용이 있어요. 하나만 쓸 수 있어요")
	}
	if doc.Kind != yaml.DocumentNode || len(doc.Content) != 1 {
		return nil, errors.New(what + "이 비어 있어요")
	}

	p := &attestParser{cat: cat, now: now}
	top := p.mapping(doc.Content[0], "맨 위", "version", "attestations")
	if top == nil {
		return nil, p.err(what)
	}
	if v, ok := top["version"]; !ok {
		p.add(doc.Content[0], "version 이 없어요. 맨 위에 \"version: %d\" 을 적어 주세요", AttestationsVersion)
	} else if !p.plain(v) || v.Tag != "!!int" || v.Value != fmt.Sprint(AttestationsVersion) {
		p.add(v, "version 은 %d 이어야 해요", AttestationsVersion)
	}
	list, ok := top["attestations"]
	switch {
	case !ok:
		// A file without the list is not a file that happens to attest nothing.
		p.add(doc.Content[0], "attestations 가 없어요 (확인한 항목이 없으면 \"attestations: []\")")
	case !p.plain(list) || list.Kind != yaml.SequenceNode:
		p.add(list, "attestations 는 목록이어야 해요")
	case len(list.Content) > MaxAttestations:
		p.add(list, "항목이 너무 많아요 (%d개, 한도 %d개)", len(list.Content), MaxAttestations)
	default:
		for _, item := range list.Content {
			p.entry(item)
		}
	}
	if len(p.problems) > 0 {
		return nil, p.err(what)
	}
	return &Attestations{Entries: p.entries, byRef: p.byRef}, nil
}

type attestParser struct {
	cat      *Catalogue
	now      time.Time
	entries  []Attestation
	byRef    map[Ref]int
	problems []string
}

func (p *attestParser) add(n *yaml.Node, format string, args ...any) {
	p.problems = append(p.problems, fmt.Sprintf("line %d: ", n.Line)+fmt.Sprintf(format, args...))
}

func (p *attestParser) err(what string) error {
	return fmt.Errorf("%s에 문제가 %d개 있어요: %s", what, len(p.problems), joinBounded(p.problems, maxListedProblems))
}

// plain reports whether a node is written out where it stands: no anchor, no alias, no explicit tag. An
// alias would let one entry stand in several places, and a tag would let a value claim another type.
func (p *attestParser) plain(n *yaml.Node) bool {
	return n.Kind != yaml.AliasNode && n.Anchor == "" && n.Style&yaml.TaggedStyle == 0
}

// mapping reads a mapping whose keys are all among known, each at most once. It returns nil, with the problem
// recorded, for anything else.
func (p *attestParser) mapping(n *yaml.Node, where string, known ...string) map[string]*yaml.Node {
	if !p.plain(n) {
		p.add(n, "%s: 앵커(&)·별칭(*)·태그(!)는 쓸 수 없어요. 값을 그 자리에 그대로 적어 주세요", where)
		return nil
	}
	if n.Kind != yaml.MappingNode {
		p.add(n, "%s: 키: 값 형태여야 해요", where)
		return nil
	}
	out := make(map[string]*yaml.Node, len(n.Content)/2)
	ok := true
	for i := 0; i+1 < len(n.Content); i += 2 {
		key, value := n.Content[i], n.Content[i+1]
		switch {
		case key.Kind == yaml.ScalarNode && key.Tag == "!!merge":
			p.add(key, "%s: 병합 키(<<)는 쓸 수 없어요", where)
			ok = false
		case !p.plain(key) || key.Kind != yaml.ScalarNode || key.Tag != "!!str":
			p.add(key, "%s: 키는 글자 그대로의 이름이어야 해요", where)
			ok = false
		case !contains(known, key.Value):
			p.add(key, "%s: 모르는 키 %q 가 있어요 (쓸 수 있는 키: %s)", where, key.Value, strings.Join(known, ", "))
			ok = false
		case out[key.Value] != nil:
			p.add(key, "%s: 키 %q 가 두 번 나와요", where, key.Value)
			ok = false
		default:
			out[key.Value] = value
		}
	}
	if !ok {
		return nil
	}
	return out
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

// text reads a value that has to be a string of one line, written as a string: "by: 123" and "evidence: true"
// are values of another type, not text.
func (p *attestParser) text(fields map[string]*yaml.Node, at *yaml.Node, key string, min, max int) (string, bool) {
	n, ok := fields[key]
	if !ok {
		p.add(at, "%s 가 없어요", key)
		return "", false
	}
	if !p.plain(n) || n.Kind != yaml.ScalarNode || n.Tag != "!!str" {
		p.add(n, "%s 는 글이어야 해요 (숫자·참거짓·빈 값·목록이 아니라). 따옴표로 감싸 주세요", key)
		return "", false
	}
	v := n.Value
	runes := utf8.RuneCountInString(v)
	switch {
	case strings.TrimSpace(v) != v:
		p.add(n, "%s 의 앞뒤에 공백이 있어요", key)
	case runes < min:
		p.add(n, "%s 가 없거나 너무 짧아요 (%d자 이상)", key, min)
	case runes > max:
		p.add(n, "%s 가 너무 길어요 (%d자 이하)", key, max)
	default:
		if r, bad := unprintable(v); bad {
			p.add(n, "%s 에 쓸 수 없는 문자가 있어요 (U+%04X). 한 줄로, 보이는 글자만 적어 주세요", key, r)
			return "", false
		}
		return v, true
	}
	return "", false
}

// day reads a calendar day. It may be written plain (2026-12-21) or quoted; anything that is not exactly a
// day that exists — "never", a time of day, 2026-02-30 — is an error.
func (p *attestParser) day(fields map[string]*yaml.Node, at *yaml.Node, key string) (config.Date, bool) {
	n, ok := fields[key]
	if !ok {
		p.add(at, "%s 가 없어요 (예: 2026-12-21)", key)
		return config.Date{}, false
	}
	if p.plain(n) && n.Kind == yaml.ScalarNode && (n.Tag == "!!timestamp" || n.Tag == "!!str") {
		if t, ok := parseDay(n.Value); ok {
			return config.Date{Time: t}, true
		}
	}
	p.add(n, "%s 는 2026-12-21 같은 날짜여야 해요", key)
	return config.Date{}, false
}

// entry reads and validates one attestation.
func (p *attestParser) entry(n *yaml.Node) {
	fields := p.mapping(n, "항목", "control", "status", "evidence", "reason", "by", "date", "expires")
	if fields == nil {
		return
	}
	before := len(p.problems)
	a := Attestation{Line: n.Line}

	if name, ok := p.text(fields, n, "control", 1, 2*maxIDBytes+1); ok {
		a.Control = p.control(fields["control"], name)
	}
	if status, ok := p.text(fields, n, "status", 1, maxIDBytes); ok {
		switch a.Status = AttestationStatus(status); a.Status {
		case AttestVerified:
			a.Evidence, _ = p.text(fields, n, "evidence", minStatementRunes, maxStatementRunes)
			if reason, has := fields["reason"]; has {
				p.add(reason, "reason 은 status: not_applicable 에만 써요. 확인한 근거는 evidence 에 적어 주세요")
			}
		case AttestNotApplicable:
			a.Reason, _ = p.text(fields, n, "reason", minStatementRunes, maxStatementRunes)
			if _, has := fields["evidence"]; has {
				a.Evidence, _ = p.text(fields, n, "evidence", minStatementRunes, maxStatementRunes)
			}
		default:
			p.add(fields["status"], "status %q 가 아니라 verified 또는 not_applicable 이어야 해요", status)
		}
	}
	a.By, _ = p.text(fields, n, "by", 1, maxByRunes)

	date, okDate := p.day(fields, n, "date")
	expires, okExpires := p.day(fields, n, "expires")
	a.Date, a.Expires = date, expires
	if okDate {
		// The latest day that has begun somewhere on Earth.
		latest := p.now.UTC().Add(aheadOfUTC).Truncate(24 * time.Hour)
		if date.After(latest) {
			p.add(fields["date"], "date %s 는 아직 오지 않은 날이에요. 확인한 날을 적어 주세요", date)
		}
	}
	if okDate && okExpires {
		switch limit := date.AddDate(1, 0, 0); {
		case expires.Before(date.Time):
			p.add(fields["expires"], "expires %s 가 확인한 날(%s)보다 앞이에요", expires, date)
		case expires.After(limit):
			p.add(fields["expires"], "expires %s 는 너무 멀어요. 확인한 날(%s)부터 1년(%s) 안이어야 해요. 그 뒤에는 다시 확인해 주세요", expires, date, limit.Format("2006-01-02"))
		}
	}
	if len(p.problems) > before {
		return
	}
	if first, dup := p.byRef[a.Control]; dup {
		p.add(n, "항목 %s 가 line %d 에도 있어요. 한 항목에는 기록 하나만 쓸 수 있어요", a.Control, p.entries[first].Line)
		return
	}
	if p.byRef == nil {
		p.byRef = map[Ref]int{}
	}
	p.byRef[a.Control] = len(p.entries)
	p.entries = append(p.entries, a)
}

// control resolves the control an entry names. It has to be exactly one control of the catalogue.
func (p *attestParser) control(n *yaml.Node, name string) Ref {
	ref, err := ParseRef(name)
	if err != nil {
		p.add(n, "control: %v", err)
		return Ref{}
	}
	std, ok := p.cat.Standard(ref.Standard)
	if !ok {
		p.add(n, "control %q: %q 는 모르는 기준이에요 (쓸 수 있는 기준: %s)", name, ref.Standard, strings.Join(p.cat.IDs(), ", "))
		return Ref{}
	}
	if _, ok := std.Control(ref.Control); ok {
		return ref
	}
	// A near miss gets a hint and is still an error: other case, or the "V" that some standards print in front
	// of a number. Nothing is matched loosely.
	lower := strings.ToLower(ref.Control)
	id, near := std.folded[lower]
	if !near {
		id, near = std.folded[strings.TrimPrefix(lower, "v")]
	}
	switch {
	case std.group(ref.Control):
		p.add(n, "control %q: %s 는 항목이 아니라 묶음(장·절)이에요. 묶음 전체를 한 번에 확인할 수 없어요. 항목을 하나씩 적어 주세요", name, ref.Control)
	case near:
		p.add(n, "control %q: 기준 %s 에 없는 항목이에요. 기준 목록에 있는 이름 그대로 적어 주세요 (%s:%s)", name, ref.Standard, ref.Standard, id)
	default:
		p.add(n, "control %q: 기준 %s 에 없는 항목이에요", name, ref.Standard)
	}
	return Ref{}
}
