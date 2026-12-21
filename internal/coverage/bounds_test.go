package coverage

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"runtime"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/seraphicness/secgate/internal/core"
)

// TestDocumentedNumbers pins the numbers the package documentation and the messages state. The other tests are
// written in terms of the constants, so that a limit can be moved in one place; this one says where it stands.
func TestDocumentedNumbers(t *testing.T) {
	for name, pair := range map[string][2]int{
		"MaxStandardBytes":    {MaxStandardBytes, 4 << 20},
		"MaxControls":         {MaxControls, 5000},
		"maxTextRunes":        {maxTextRunes, 4000},
		"maxGroups":           {maxGroups, 2000},
		"maxLevels":           {maxLevels, 16},
		"maxDetails":          {maxDetails, 32},
		"maxJSONDepth":        {maxJSONDepth, 4},
		"maxIDBytes":          {maxIDBytes, 64},
		"MaxAttestationBytes": {MaxAttestationBytes, 1 << 20},
		"MaxAttestations":     {MaxAttestations, 5000},
		"minStatementRunes":   {minStatementRunes, 10},
		"maxStatementRunes":   {maxStatementRunes, 1000},
		"maxByRunes":          {maxByRunes, 100},
		"maxListedProblems":   {maxListedProblems, 20},
		"maxNoted":            {maxNoted, 10},
		"MaxFindingsPerGroup": {MaxFindingsPerGroup, 50},
		"AttestationsVersion": {AttestationsVersion, 1},
	} {
		if pair[0] != pair[1] {
			t.Errorf("%s is %d; the documentation says %d", name, pair[0], pair[1])
		}
	}
	if aheadOfUTC != 14*time.Hour {
		t.Errorf("the furthest zone ahead of UTC is taken to be %v", aheadOfUTC)
	}
	if severity != core.SeverityHigh {
		t.Errorf("a control without evidence weighs %q", severity)
	}
	if StandardSchema != "secgate.standard/v1" || MatrixSchema != "secgate.coverage/v1" || ProviderID != "coverage" ||
		Check.ID != "coverage.evidence" || FindingUnmapped != "coverage.unmapped" || FindingExpired != "coverage.expired" {
		t.Error("a name other packages and stored files rely on has changed")
	}
}

// TestAttestationsAtTheLimitOfEntries: exactly MaxAttestations entries are read; the limit is on the number of
// entries, not one below it.
func TestAttestationsAtTheLimitOfEntries(t *testing.T) {
	big, err := NewCatalogue(mustStandard(t, bigDoc(MaxControls)))
	if err != nil {
		t.Fatal(err)
	}
	var b strings.Builder
	b.WriteString("version: 1\nattestations:\n")
	for i := 1; i <= MaxAttestations; i++ {
		fmt.Fprintf(&b, "  - {control: \"big-1:B%03d\", status: verified, evidence: \"seen by hand\", by: me, date: 2026-12-01, expires: 2027-01-01}\n", i)
	}
	if b.Len() > MaxAttestationBytes {
		t.Fatalf("the test file is %d bytes, over the limit of bytes", b.Len())
	}
	a, err := ParseAttestations([]byte(b.String()), big, testNow)
	if err != nil || len(a.Entries) != MaxAttestations {
		t.Fatalf("a file of exactly %d entries: %v", MaxAttestations, err)
	}
	if e, ok := a.For(Ref{"big-1", fmt.Sprintf("B%03d", MaxAttestations)}); !ok || e.Line != MaxAttestations+2 {
		t.Fatalf("the last entry: %+v", e)
	}
}

// TestAttestationPathsOfWindows: a path that names a drive is not a path inside the policy folder, with or
// without a slash behind the drive.
func TestAttestationPathsOfWindows(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("drive letters mean something on Windows only")
	}
	cat := testCatalogue(t)
	dir := t.TempDir()
	writePolicy(t, dir, "attestations.yml", attestationsFile())
	if _, err := ReadAttestations(dir, "attestations.yml", cat, testNow); err != nil {
		t.Fatal(err)
	}
	for _, rel := range []string{`C:attestations.yml`, `C:\attestations.yml`, `C:/attestations.yml`, `\\server\share\attestations.yml`, `\attestations.yml`} {
		_, err := ReadAttestations(dir, rel, cat, testNow)
		if err == nil || !strings.Contains(err.Error(), "상대 경로여야") {
			t.Errorf("ReadAttestations(%q): %v", rel, err)
		}
	}
}

// TestStandardAtItsLimits: every limit of a data file, at the limit (accepted) and one over it (refused).
func TestStandardAtItsLimits(t *testing.T) {
	groupsOf := func(n int) []any {
		groups := make([]any, n)
		for i := range groups {
			groups[i] = map[string]any{"id": fmt.Sprintf("G%04d", i), "title": "A group"}
		}
		return groups
	}
	levelsOf := func(n int) []any {
		levels := make([]any, n)
		for i := range levels {
			levels[i] = fmt.Sprintf("L%d", i+1)
		}
		return levels
	}
	control := func(doc map[string]any, i int) map[string]any { return doc["controls"].([]any)[i].(map[string]any) }
	for _, tc := range []struct {
		name string
		make func(over int) map[string]any // over is 0 at the limit and 1 beyond it
		want string
	}{
		{"the length of the standard id", func(over int) map[string]any {
			doc := levelDoc()
			doc["id"] = "s" + strings.Repeat("1", maxIDBytes-1+over)
			return doc
		}, "기준 이름"},
		{"the length of a control id", func(over int) map[string]any {
			doc := levelDoc()
			control(doc, 0)["id"] = strings.Repeat("7", maxIDBytes+over)
			return doc
		}, "항목 이름"},
		{"the length of a group id", func(over int) map[string]any {
			doc := levelDoc()
			id := strings.Repeat("G", maxIDBytes+over)
			doc["groups"].([]any)[2].(map[string]any)["id"] = id
			control(doc, 3)["group"], control(doc, 4)["group"] = id, id
			return doc
		}, "묶음 이름"},
		{"the length of a level", func(over int) map[string]any {
			doc := levelDoc()
			level := strings.Repeat("L", maxIDBytes+over)
			doc["levels"] = []any{"L1", "L2", level}
			control(doc, 2)["level"] = level
			return doc
		}, "단계 이름"},
		{"the number of levels", func(over int) map[string]any {
			doc := levelDoc()
			doc["levels"] = levelsOf(maxLevels + over)
			return doc
		}, "levels"},
		{"the number of groups", func(over int) map[string]any {
			doc := levelDoc()
			groups := groupsOf(maxGroups + over)
			doc["groups"] = groups
			for i := 0; i < 5; i++ {
				control(doc, i)["group"] = "G0000"
			}
			return doc
		}, "groups"},
		{"the number of details", func(over int) map[string]any {
			doc := levelDoc()
			details := make([]any, maxDetails+over)
			for i := range details {
				details[i] = fmt.Sprintf("Detail %d.", i)
			}
			control(doc, 4)["details"] = details
			return doc
		}, "details"},
		{"the length of a text", func(over int) map[string]any {
			doc := levelDoc()
			control(doc, 4)["details"] = []any{strings.Repeat("x", maxTextRunes+over)}
			return doc
		}, "너무 길어요"},
		{"the length of a title", func(over int) map[string]any {
			doc := levelDoc()
			doc["groups"].([]any)[0].(map[string]any)["title"] = strings.Repeat("가", maxTextRunes+over)
			return doc
		}, "너무 길어요"},
	} {
		if _, err := ParseStandard(encode(t, tc.make(0))); err != nil {
			t.Errorf("%s, at the limit: %v", tc.name, err)
		}
		if _, err := ParseStandard(encode(t, tc.make(1))); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s, one over the limit: error %v, want one mentioning %q", tc.name, err, tc.want)
		}
	}

	// The size of the file: white space behind the document counts.
	doc := encode(t, levelDoc())
	atLimit := append(doc, []byte(strings.Repeat(" ", MaxStandardBytes-len(doc)))...)
	if _, err := ParseStandard(atLimit); err != nil {
		t.Errorf("a file of exactly the limit: %v", err)
	}
	if _, err := ParseStandard(append(atLimit, ' ')); err == nil || !strings.Contains(err.Error(), "너무 커요") {
		t.Errorf("a file one byte over the limit: %v", err)
	}

	// A group id is held to the same form as a control id.
	for _, id := range []string{"G 1", "G*", "", "~G", "G​1"} {
		bad := levelDoc()
		bad["groups"].([]any)[2].(map[string]any)["id"] = id
		control(bad, 3)["group"], control(bad, 4)["group"] = id, id
		if _, err := ParseStandard(encode(t, bad)); err == nil || !strings.Contains(err.Error(), "묶음 이름") {
			t.Errorf("a group named %q: %v", id, err)
		}
	}
}

// TestStandardWithOneGroupAndOneLevel: the rules about groups and levels hold from the first group and the
// first level on.
func TestStandardWithOneGroupAndOneLevel(t *testing.T) {
	one := func() map[string]any {
		doc := levelDoc()
		doc["levels"] = []any{"L1"}
		doc["groups"] = []any{map[string]any{"id": "G1", "title": "The only group"}}
		doc["controls"] = []any{
			map[string]any{"id": "1.1", "group": "G1", "level": "L1", "text": "Verify the first thing."},
			map[string]any{"id": "1.2", "group": "G1", "level": "L1", "text": "Verify the second thing."},
		}
		return doc
	}
	if _, err := ParseStandard(encode(t, one())); err != nil {
		t.Fatalf("a standard with one group and one level: %v", err)
	}
	for name, tc := range map[string]struct {
		key, value, want string
	}{
		"an unknown group": {"group", "G2", "묶음"},
		"an unknown level": {"level", "L2", "단계"},
	} {
		doc := one()
		doc["controls"].([]any)[1].(map[string]any)[tc.key] = tc.value
		if _, err := ParseStandard(encode(t, doc)); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// TestStandardNesting: a document may be exactly as deep as the format is, and not one level deeper.
func TestStandardNesting(t *testing.T) {
	good := string(encode(t, levelDoc()))
	if !strings.Contains(good, `"details":["More about it."]`) {
		t.Fatal("the test document has no list of details, the deepest place of the format")
	}
	deeper := strings.Replace(good, `"details":["More about it."]`, `"details":[["More about it."]]`, 1)
	_, err := ParseStandard([]byte(deeper))
	wantError(t, err, "너무 깊게")
}

// brokenFS fails where a real file system can: when the folder is listed, or when one file is opened. It has
// Open and nothing else, so that every way of reading goes through it.
type brokenFS struct {
	files    fstest.MapFS
	failList bool
	failFile string
}

func (b brokenFS) Open(name string) (fs.File, error) {
	if name == "." && b.failList || name == b.failFile {
		return nil, &fs.PathError{Op: "open", Path: name, Err: errors.New("the disk does not answer")}
	}
	return b.files.Open(name)
}

// TestLoadCatalogueReadErrors: a folder or a file that cannot be read is an error, never a smaller catalogue.
func TestLoadCatalogueReadErrors(t *testing.T) {
	files := fstest.MapFS{"lv-1.0.json": {Data: encode(t, levelDoc())}, "flat-2024.json": {Data: encode(t, flatDoc())}}
	if cat, err := loadCatalogue(brokenFS{files: files}); err != nil || len(cat.IDs()) != 2 {
		t.Fatalf("a file system that works: %v", err)
	}
	// The error is the one of the file system, not a later one about a catalogue that came out empty or broken.
	if cat, err := loadCatalogue(brokenFS{files: files, failList: true}); err == nil || cat != nil ||
		!strings.Contains(err.Error(), "기준 목록을 읽지 못했어요") || !strings.Contains(err.Error(), "the disk does not answer") {
		t.Fatalf("a folder that cannot be listed: %v, %v", cat, err)
	}
	if cat, err := loadCatalogue(brokenFS{files: files, failFile: "flat-2024.json"}); err == nil || cat != nil ||
		!strings.Contains(err.Error(), "기준 목록 flat-2024.json 를 읽지 못했어요") || !strings.Contains(err.Error(), "the disk does not answer") {
		t.Fatalf("a file that cannot be opened: %v, %v", cat, err)
	}
}

// TestFindingsOfAMatrixReadBack: a matrix that was stored and read back gives the findings it gave before. A
// matrix that names an expired control without the record of its attestation (built by hand, or cut down by
// another program) gives a finding without that evidence, not a crash.
func TestFindingsOfAMatrixReadBack(t *testing.T) {
	cat := testCatalogue(t)
	m := mustEvaluate(t, Input{Catalogue: cat, Standards: []string{"flat-2024"}, Attestations: mustAttest(t, cat, testNow,
		attestation("flat-2024:T1:2024", "verified", "2026-06-01", "2026-12-01"))})
	data, err := m.JSON()
	if err != nil {
		t.Fatal(err)
	}
	var back Matrix
	if err := json.Unmarshal(data, &back); err != nil {
		t.Fatal(err)
	}
	want, got := m.Findings(), back.Findings()
	if len(want) != 3 || len(got) != len(want) {
		t.Fatalf("%d findings before, %d after reading the matrix back", len(want), len(got))
	}
	for i := range want {
		if got[i].ID != want[i].ID || got[i].Title != want[i].Title || got[i].Description != want[i].Description ||
			got[i].Evidence != want[i].Evidence || got[i].Location.String() != want[i].Location.String() {
			t.Errorf("finding %d differs after reading the matrix back:\n%+v\n%+v", i, got[i], want[i])
		}
	}
	stripped := 0
	for i := range back.Standards {
		for j := range back.Standards[i].Controls {
			if c := &back.Standards[i].Controls[j]; c.Status == StatusExpired {
				if c.Attestation == nil {
					t.Fatal("the expired control has no record of its attestation to begin with")
				}
				c.Attestation = nil
				stripped++
			}
		}
	}
	if stripped != 1 {
		t.Fatalf("%d expired controls, want 1", stripped)
	}
	got = back.Findings()
	if len(got) != 3 {
		t.Fatalf("%d findings without the record, want 3", len(got))
	}
	expired := 0
	for _, f := range got {
		if f.ID == FindingExpired {
			expired++
			if f.Evidence != "" || f.Title == "" || f.Location.String() != want[0].Location.String() && f.Location.String() != want[1].Location.String() && f.Location.String() != want[2].Location.String() {
				t.Errorf("the expired control without its record: %+v", f)
			}
		}
	}
	if expired != 1 {
		t.Fatalf("%d findings about an expired control, want 1", expired)
	}
}
