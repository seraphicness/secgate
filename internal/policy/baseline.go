package policy

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/seraphicness/secgate/internal/core"
)

// BaselineSchema names the format of a baseline file. A change of the format bumps the version; a reader
// refuses every version it was not written for.
const BaselineSchema = "secgate.baseline/v1"

// Baseline is the list of findings that were there when the gate was adopted. The gate reports them without
// blocking, so that a project can start gating new problems before it has repaired every old one.
//
// A leaked credential is never part of a baseline, and the gate would not honour one that was written in by
// hand: a credential that leaked has to be revoked, not accepted.
type Baseline struct {
	Schema    string          `json:"schema"`
	CreatedAt time.Time       `json:"createdAt"`
	Entries   []BaselineEntry `json:"entries"`
}

// BaselineEntry is one accepted finding. The fingerprint alone identifies it; provider, id and place are
// there for whoever reviews the file.
type BaselineEntry struct {
	Fingerprint string `json:"fingerprint"`
	Provider    string `json:"provider"`
	ID          string `json:"id"`
	Where       string `json:"where"`
}

// fingerprintPattern is the form of a fingerprint as core computes it and as the configuration demands it of
// an exception: 24 hexadecimal digits.
var fingerprintPattern = regexp.MustCompile(`^[0-9a-f]{24}$`)

// maxBaselineProblems bounds how many faults of one baseline are spelled out.
const maxBaselineProblems = 10

// ReadBaseline reads a baseline file. A file that is missing, cut short, of another version or not well
// formed is an error — never an empty baseline, and never a baseline with the bad entries left out.
func ReadBaseline(path string) (*Baseline, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("기준선 파일을 읽지 못했어요: %w", err)
	}
	b, err := ParseBaseline(data)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return b, nil
}

// ParseBaseline reads a baseline from the bytes of its file, as strictly as ReadBaseline.
func ParseBaseline(data []byte) (*Baseline, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var b Baseline
	if err := dec.Decode(&b); err != nil {
		return nil, fmt.Errorf("기준선을 읽지 못했어요: %w", err)
	}
	// Anything after the document means this is not the file secgate wrote.
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, errors.New("기준선 뒤에 다른 내용이 붙어 있어요")
	}
	if b.Schema != BaselineSchema {
		return nil, fmt.Errorf("모르는 기준선 형식이에요 (%q, 읽을 수 있는 것은 %s)", b.Schema, BaselineSchema)
	}
	if b.Entries == nil {
		// A file without the list is not a baseline that happens to be empty.
		return nil, errors.New("기준선에 entries 가 없어요")
	}
	if err := b.Validate(); err != nil {
		return nil, err
	}
	return &b, nil
}

// Validate checks a baseline: its version, its date and every entry. Entries are not repaired or dropped: one
// bad entry makes the whole baseline unusable.
func (b *Baseline) Validate() error {
	if b.Schema != BaselineSchema {
		return fmt.Errorf("모르는 기준선 형식이에요 (%q, 읽을 수 있는 것은 %s)", b.Schema, BaselineSchema)
	}
	if b.CreatedAt.IsZero() {
		return errors.New("기준선에 만든 날짜(createdAt)가 없어요")
	}
	var problems []string
	seen := make(map[string]int, len(b.Entries))
	for i, e := range b.Entries {
		at := fmt.Sprintf("entries[%d]", i)
		switch {
		case !fingerprintPattern.MatchString(e.Fingerprint):
			problems = append(problems, fmt.Sprintf("%s: fingerprint %q 는 24자리 값이 아니에요", at, e.Fingerprint))
			continue
		case !named(e.Provider):
			problems = append(problems, at+": provider 가 없거나 올바르지 않아요")
		case !named(e.ID):
			problems = append(problems, at+": id 가 없거나 올바르지 않아요")
		}
		if first, dup := seen[e.Fingerprint]; dup {
			problems = append(problems, fmt.Sprintf("%s: fingerprint %s 가 entries[%d] 에도 있어요", at, e.Fingerprint, first))
			continue
		}
		seen[e.Fingerprint] = i
	}
	if len(problems) == 0 {
		return nil
	}
	shown := problems
	more := ""
	if len(shown) > maxBaselineProblems {
		shown = shown[:maxBaselineProblems]
		more = fmt.Sprintf(" 외 %d개", len(problems)-maxBaselineProblems)
	}
	return fmt.Errorf("기준선에 올바르지 않은 항목이 %d개 있어요: %s%s", len(problems), strings.Join(shown, "; "), more)
}

// named reports whether s can be the name of a provider or the id of a finding: something, with nothing
// around it.
func named(s string) bool {
	return s != "" && strings.TrimSpace(s) == s
}

// NewBaseline lists the findings of results as a baseline made at now. Leaked credentials are left out,
// always. Everything else the results hold is listed once, in a fixed order, so that two baselines of the
// same findings are the same file.
//
// A finding that cannot be listed — malformed, or with a fingerprint the baseline cannot hold — is an error:
// a baseline silently missing a finding would be discovered as a blocked deploy later.
func NewBaseline(results []*core.Result, now time.Time) (*Baseline, error) {
	if now.IsZero() {
		return nil, errors.New("기준선을 만든 시각이 없어요")
	}
	var all []BaselineEntry
	for _, r := range results {
		if r == nil {
			return nil, errors.New("결과 목록에 빈 항목이 있어요")
		}
		for _, f := range r.Findings {
			if err := f.Normalize(); err != nil {
				return nil, fmt.Errorf("결과에 올바르지 않은 문제 항목이 있어요 (제공자 %q): %w", r.Provider, err)
			}
			if f.Kind == core.KindSecret {
				continue
			}
			if !fingerprintPattern.MatchString(f.Fingerprint) {
				return nil, fmt.Errorf("문제 %s/%s 의 fingerprint %q 는 24자리 값이 아니라서 기준선에 넣을 수 없어요", f.Provider, f.ID, f.Fingerprint)
			}
			all = append(all, BaselineEntry{Fingerprint: f.Fingerprint, Provider: f.Provider, ID: f.ID, Where: Where(f)})
		}
	}
	// The order reviewers read: by provider, id and place. The same finding reported twice (two results, two
	// tags of one image) is listed once — as the first of its copies in that order, whatever order they came in.
	sort.Slice(all, func(i, j int) bool {
		x, y := all[i], all[j]
		if x.Provider != y.Provider {
			return x.Provider < y.Provider
		}
		if x.ID != y.ID {
			return x.ID < y.ID
		}
		if x.Where != y.Where {
			return x.Where < y.Where
		}
		return x.Fingerprint < y.Fingerprint
	})
	b := &Baseline{Schema: BaselineSchema, CreatedAt: now.UTC().Truncate(time.Second), Entries: []BaselineEntry{}}
	seen := make(map[string]bool, len(all))
	for _, e := range all {
		if !seen[e.Fingerprint] {
			seen[e.Fingerprint] = true
			b.Entries = append(b.Entries, e)
		}
	}
	if err := b.Validate(); err != nil {
		return nil, err
	}
	return b, nil
}

// Encode writes the baseline in the form ReadBaseline reads. An invalid baseline is not written.
func (b *Baseline) Encode() ([]byte, error) {
	if err := b.Validate(); err != nil {
		return nil, err
	}
	out := *b
	if out.Entries == nil {
		out.Entries = []BaselineEntry{}
	}
	data, err := json.MarshalIndent(out, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(data, '\n'), nil
}

// fingerprints is the set of findings the baseline covers. No baseline covers nothing; an invalid one covers
// nothing either, and says why.
func (b *Baseline) fingerprints() (map[string]bool, error) {
	if b == nil {
		return nil, nil
	}
	if err := b.Validate(); err != nil {
		return nil, err
	}
	set := make(map[string]bool, len(b.Entries))
	for _, e := range b.Entries {
		set[e.Fingerprint] = true
	}
	return set, nil
}
