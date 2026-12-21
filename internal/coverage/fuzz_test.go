package coverage

import (
	"encoding/json"
	"io/fs"
	"math/rand"
	"reflect"
	"strings"
	"testing"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/seraphicness/secgate/standards"
)

// FuzzParseStandard: whatever the bytes, the reader of data files does not crash, and what it accepts keeps
// the rules the rest of the package relies on.
func FuzzParseStandard(f *testing.F) {
	entries, err := fs.ReadDir(standards.FS, ".")
	if err != nil {
		f.Fatal(err)
	}
	for _, e := range entries {
		data, err := fs.ReadFile(standards.FS, e.Name())
		if err != nil {
			f.Fatal(err)
		}
		f.Add(data)
	}
	good := encode(f, levelDoc())
	f.Add(good)
	f.Add(encode(f, flatDoc()))
	f.Add([]byte(strings.Replace(string(good), `"id":"1.1.1"`, `"id":"1.1.1","id":"1.1.2"`, 1)))
	f.Add([]byte(strings.Replace(string(good), `"level":"L1"`, `"level":1`, 1)))
	f.Add([]byte(`{"schema":"secgate.standard/v1","controls":[{"id":{"id":{"id":{"id":[[[[1]]]]}}}}]}`))
	f.Add([]byte("{}"))
	f.Add([]byte("null"))
	f.Add([]byte(""))
	f.Fuzz(func(t *testing.T, data []byte) {
		s, err := ParseStandard(data)
		if err != nil {
			if s != nil {
				t.Fatal("a standard is returned beside an error")
			}
			if !utf8.ValidString(err.Error()) {
				t.Fatalf("the error is not valid UTF-8: %q", err.Error())
			}
			return
		}
		if len(data) > MaxStandardBytes || !standardIDPattern.MatchString(s.ID) || len(s.Controls) == 0 || len(s.Controls) > MaxControls {
			t.Fatalf("accepted: id %q, %d controls, %d bytes", s.ID, len(s.Controls), len(data))
		}
		seen := map[string]bool{}
		for _, c := range s.Controls {
			key := strings.ToLower(c.ID)
			if seen[key] || !controlIDPattern.MatchString(c.ID) || len(c.ID) > maxIDBytes {
				t.Fatalf("accepted control id %q", c.ID)
			}
			seen[key] = true
			if c.Title == "" && c.Text == "" {
				t.Fatalf("control %s has no words", c.ID)
			}
			for _, text := range append([]string{c.Title, c.Text}, c.Details...) {
				if text != strings.TrimSpace(text) || strings.ContainsFunc(text, func(r rune) bool { return unicode.IsControl(r) || unicode.Is(unicode.Cf, r) }) {
					t.Fatalf("control %s has text %q", c.ID, text)
				}
			}
			if (len(s.Levels) > 0) != (c.Level != "") || (len(s.Groups) > 0) != (c.Group != "") {
				t.Fatalf("control %s: level %q, group %q", c.ID, c.Level, c.Group)
			}
			if got, ok := s.Control(c.ID); !ok || got.ID != c.ID {
				t.Fatalf("control %s is not found by its id", c.ID)
			}
			if _, err := ParseRef(s.ID + ":" + c.ID); err != nil {
				t.Fatalf("control %s cannot be referred to: %v", c.ID, err)
			}
		}
		// What was accepted can be written and read again, and is the same standard.
		again, err := json.Marshal(s)
		if err != nil {
			t.Fatal(err)
		}
		back, err := ParseStandard(again)
		if err != nil {
			t.Fatalf("an accepted standard is refused when written again: %v", err)
		}
		if !reflect.DeepEqual(s.Controls, back.Controls) || !reflect.DeepEqual(s.Groups, back.Groups) || s.ID != back.ID || s.Source != back.Source || s.License != back.License {
			t.Fatal("a standard changes when it is written and read again")
		}
	})
}

// FuzzParseAttestations: whatever the bytes, the reader of the attestations file does not crash, and what it
// accepts is what the rules allow — nothing more.
func FuzzParseAttestations(f *testing.F) {
	head := "version: 1\nattestations:\n"
	f.Add([]byte(head + goodEntry))
	f.Add([]byte(attestationsFile()))
	f.Add([]byte(attestationsFile(attestation("flat-2024:T1:2024", "not_applicable", "2026-12-01", "2027-06-01"), attestation("lv-1.0:2.2", "verified", "2026-12-21", "2027-12-21"))))
	f.Add([]byte(head + "  - &a\n" + strings.Replace(goodEntry, "  - control:", "    control:", 1) + "  - *a\n"))
	f.Add([]byte(head + strings.Replace(goodEntry, "    status: verified\n", "    <<: {status: verified}\n", 1)))
	f.Add([]byte(head + strings.Replace(goodEntry, "expires: 2027-06-01", "expires: !!str never", 1)))
	f.Add([]byte(head + strings.Replace(goodEntry, "lv-1.0:1.1.1", "\"lv-1.0:*\"", 1)))
	f.Add([]byte(head + goodEntry + "---\n" + head + goodEntry))
	f.Add([]byte("{version: 1, attestations: [{control: \"lv-1.0:2.1\", status: verified, evidence: \"reviewed by hand\", by: me, date: 2026-12-01, expires: 2026-12-31}]}"))
	f.Add([]byte("version: 1\nattestations: " + strings.Repeat("[", 200) + strings.Repeat("]", 200)))
	f.Add([]byte("a: &a [x, x]\nb: &b [*a, *a]\nc: &c [*b, *b]\nd: [*c, *c]\n"))
	f.Add([]byte("\xff\xfev\x00e\x00"))
	f.Add([]byte(""))
	cat := testCatalogue(f)
	latest := testNow.Add(aheadOfUTC)
	f.Fuzz(func(t *testing.T, data []byte) {
		a, err := ParseAttestations(data, cat, testNow)
		if err != nil {
			if a != nil {
				t.Fatal("attestations are returned beside an error")
			}
			if !utf8.ValidString(err.Error()) || utf8.RuneCountInString(err.Error()) > 20000 {
				t.Fatalf("the error is not a bounded text: %d bytes", len(err.Error()))
			}
			return
		}
		if len(data) > MaxAttestationBytes || len(a.Entries) > MaxAttestations || !utf8.Valid(data) {
			t.Fatalf("accepted %d bytes with %d entries", len(data), len(a.Entries))
		}
		seen := map[Ref]bool{}
		for i := range a.Entries {
			e := &a.Entries[i]
			if _, _, ok := cat.Lookup(e.Control); !ok || seen[e.Control] {
				t.Fatalf("accepted control %v", e.Control)
			}
			seen[e.Control] = true
			if got, ok := a.For(e.Control); !ok || got != e {
				t.Fatalf("entry %v is not found by its control", e.Control)
			}
			// The control is in the file exactly as the catalogue writes it: nothing was folded or trimmed.
			if !strings.Contains(string(data), e.Control.String()) {
				t.Fatalf("control %v is not in the file as written", e.Control)
			}
			switch e.Status {
			case AttestVerified:
				if e.Reason != "" || utf8.RuneCountInString(e.Evidence) < minStatementRunes {
					t.Fatalf("verified entry %+v", e)
				}
			case AttestNotApplicable:
				if utf8.RuneCountInString(e.Reason) < minStatementRunes || (e.Evidence != "" && utf8.RuneCountInString(e.Evidence) < minStatementRunes) {
					t.Fatalf("not applicable entry %+v", e)
				}
			default:
				t.Fatalf("accepted status %q", e.Status)
			}
			for _, text := range []string{e.Evidence, e.Reason, e.By} {
				if text != strings.TrimSpace(text) || utf8.RuneCountInString(text) > maxStatementRunes ||
					strings.ContainsFunc(text, func(r rune) bool { return unicode.IsControl(r) || unicode.Is(unicode.Cf, r) }) {
					t.Fatalf("accepted text %q", text)
				}
			}
			if e.By == "" || utf8.RuneCountInString(e.By) > maxByRunes {
				t.Fatalf("accepted by %q", e.By)
			}
			date, expires := e.Date.Time, e.Expires.Time
			if date.IsZero() || expires.IsZero() || date.After(latest) || expires.Before(date) || expires.After(date.AddDate(1, 0, 0)) {
				t.Fatalf("accepted dates %s to %s", e.Date, e.Expires)
			}
			// No accepted statement outlives the longest validity, whatever the file says.
			if !e.ExpiredAt(testNow.AddDate(1, 0, 2)) {
				t.Fatalf("an entry of %s to %s is in force more than a year from now", e.Date, e.Expires)
			}
		}
		// The same bytes give the same entries.
		b, err := ParseAttestations(data, cat, testNow)
		if err != nil || !reflect.DeepEqual(a.Entries, b.Entries) {
			t.Fatal("a second reading differs")
		}
	})
}

// FuzzParseControl: a mapping entry is taken exactly as written or refused. Nothing is trimmed, folded or
// completed, so two spellings can never mean one control.
func FuzzParseControl(f *testing.F) {
	for _, seed := range []string{
		"asvs-5.0:1.2.3", "asvs-5.0:1.2.3~", "api-top10-2023:API1:2023", "wstg-4.2:WSTG-ATHN-01~", "masvs-2.1:MASVS-AUTH-1",
		"", "~", ":", "a:b", "A:b", "asvs-5.0:1.2.*", " asvs-5.0:1.2.3", "asvs-5.0:1.2.3 ~", "asvs-5.0:1.2.3~~", "asvs-5.0:​1", "asvs-5.0:V1.2.3",
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, entry string) {
		ref, partial, err := ParseControl(entry)
		if err != nil {
			if ref != (Ref{}) || partial {
				t.Fatalf("a reference is returned beside an error: %v", ref)
			}
			return
		}
		written := ref.String()
		if partial {
			written += "~"
		}
		if written != entry {
			t.Fatalf("%q was read as %q", entry, written)
		}
		if strings.ContainsAny(entry, " \t\r\n*?") || !standardIDPattern.MatchString(ref.Standard) || !controlIDPattern.MatchString(ref.Control) || strings.Contains(ref.Standard, ":") {
			t.Fatalf("accepted %q", entry)
		}
		again, err := ParseRef(ref.String())
		if err != nil || again != ref {
			t.Fatalf("%v is not read back: %v, %v", ref, again, err)
		}
	})
}

// FuzzSelect: a selector selects controls of one standard of the catalogue, or is an error.
func FuzzSelect(f *testing.F) {
	for _, seed := range []string{"asvs-5.0", "asvs-5.0@L1", "asvs-5.0@L2", "asvs-5.0@L3", "asvs-5.0@L4", "wstg-4.2", "wstg-4.2@L1", "api-top10-2023", "masvs-2.1", "", "@", "asvs-5.0@", "ASVS-5.0", "asvs-5.0 ", "*", "asvs-5.0@L1@L2", "asvs-5.0:1.1.1"} {
		f.Add(seed)
	}
	cat := embeddedCatalogue(f)
	f.Fuzz(func(t *testing.T, selector string) {
		got, err := Select(cat, []string{selector})
		if err != nil {
			if got != nil {
				t.Fatal("a selection is returned beside an error")
			}
			return
		}
		if len(got) != 1 || len(got[0].Controls) == 0 {
			t.Fatalf("%q selects %v", selector, got)
		}
		sel := got[0]
		want := sel.Standard.ID
		if sel.Level != "" {
			want += "@" + sel.Level
		}
		if std, ok := cat.Standard(sel.Standard.ID); !ok || std != sel.Standard || want != selector {
			t.Fatalf("%q was read as %q", selector, want)
		}
		for _, c := range sel.Controls {
			if sel.Level != "" && sel.Standard.levelRank(c.Level) > sel.Standard.levelRank(sel.Level) {
				t.Fatalf("%q selects %s of level %s", selector, c.ID, c.Level)
			}
		}
	})
}

// FuzzEvaluateAgainstModel lets the fuzzer choose the run that the judgement and the second statement of the
// rules (model, in evaluate_test.go) are held against each other on.
func FuzzEvaluateAgainstModel(f *testing.F) {
	for _, seed := range []int64{0, 1, 2, 3, 42, 20261221, -1} {
		f.Add(seed)
	}
	cat := testCatalogue(f)
	f.Fuzz(func(t *testing.T, seed int64) {
		sc := randomScenario(rand.New(rand.NewSource(seed)), cat)
		m, err := Evaluate(sc.input(cat))
		if err != nil {
			t.Fatal(err)
		}
		for _, ref := range scenarioRefs {
			if got, want := cell(t, m, ref).Status, model(sc, ref); got != want {
				t.Fatalf("%s: judged %s, the model says %s", ref, got, want)
			}
		}
		if !m.At.Equal(testNow) || m.At.Location() != time.UTC {
			t.Fatalf("the matrix is dated %v", m.At)
		}
	})
}
