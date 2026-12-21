package coverage

import (
	"fmt"
	"strings"
	"testing"
)

// TestParseRef: a reference is "<standard>:<id>" exactly, and names one control.
func TestParseRef(t *testing.T) {
	for text, want := range map[string]Ref{
		"asvs-5.0:1.2.3":           {"asvs-5.0", "1.2.3"},
		"api-top10-2023:API1:2023": {"api-top10-2023", "API1:2023"},
		"wstg-4.2:WSTG-ATHN-01":    {"wstg-4.2", "WSTG-ATHN-01"},
		"a:b":                      {"a", "b"},
	} {
		got, err := ParseRef(text)
		if err != nil || got != want {
			t.Errorf("ParseRef(%q) = %v, %v; want %v", text, got, err, want)
		}
		if got.String() != text {
			t.Errorf("%v is written %q, want %q", got, got.String(), text)
		}
	}
	for text, want := range map[string]string{
		"":                  "비어 있어요",
		"asvs-5.0":          "형태가 아니에요",
		"asvs-5.0:":         "형태가 아니에요",
		":1.2.3":            "형태가 아니에요",
		"ASVS-5.0:1.2.3":    "형태가 아니에요",
		"asvs_5.0:1.2.3":    "형태가 아니에요",
		"asvs-5.0:1.2.3~":   "형태가 아니에요",
		"asvs-5.0:1.2.3@L2": "형태가 아니에요",
		"asvs-5.0:.1.2":     "형태가 아니에요",
		" asvs-5.0:1.2.3":   "공백",
		"asvs-5.0:1.2.3 ":   "공백",
		"asvs-5.0: 1.2.3":   "공백",
		"asvs-5.0:1.2.3\n":  "공백",
		"asvs-5.0:1.2\t.3":  "공백",
		"asvs-5.0:*":        "하나씩",
		"asvs-5.0:1.*":      "하나씩",
		"asvs-5.0:1.2.?":    "하나씩",
		"*:1.2.3":           "하나씩",
		"asvs-5.0:" + strings.Repeat("1", 2*maxIDBytes+1): "너무 길어요",
		"asvs-5.0:1.2.3\u200b":                            "형태가 아니에요",
		"asvs-5.0:１.２.３":                                  "형태가 아니에요",
	} {
		if _, err := ParseRef(text); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("ParseRef(%q): error %v, want one mentioning %q", text, err, want)
		}
	}
}

// TestParseRefLength: a reference may be as long as the longest standard id and the longest control id
// together, and not one byte longer.
func TestParseRefLength(t *testing.T) {
	standard := "s" + strings.Repeat("1", maxIDBytes-1)
	longest := standard + ":" + strings.Repeat("7", maxIDBytes)
	if ref, err := ParseRef(longest); err != nil || ref.String() != longest {
		t.Fatalf("a reference of %d bytes: %v", len(longest), err)
	}
	if _, err := ParseRef(longest + "7"); err == nil || !strings.Contains(err.Error(), "너무 길어요") {
		t.Fatalf("a reference of %d bytes: %v", len(longest)+1, err)
	}
}

// TestParseControl: one trailing "~" marks partial evidence; nothing else is a mark.
func TestParseControl(t *testing.T) {
	for entry, want := range map[string]struct {
		ref     Ref
		partial bool
	}{
		"asvs-5.0:1.2.3":            {Ref{"asvs-5.0", "1.2.3"}, false},
		"asvs-5.0:1.2.3~":           {Ref{"asvs-5.0", "1.2.3"}, true},
		"api-top10-2023:API8:2023~": {Ref{"api-top10-2023", "API8:2023"}, true},
	} {
		ref, partial, err := ParseControl(entry)
		if err != nil || ref != want.ref || partial != want.partial {
			t.Errorf("ParseControl(%q) = %v, %v, %v", entry, ref, partial, err)
		}
	}
	for _, entry := range []string{"", "~", "asvs-5.0:1.2.3~~", "asvs-5.0:1.2.3 ~", "~asvs-5.0:1.2.3", "asvs-5.0~:1.2.3", "asvs-5.0:1.2.3~ ", "asvs-5.0:1.*~"} {
		if ref, partial, err := ParseControl(entry); err == nil {
			t.Errorf("ParseControl(%q) = %v, %v; want an error", entry, ref, partial)
		}
	}
}

// TestSelect: what a selector selects, and that everything else is an error.
func TestSelect(t *testing.T) {
	cat := testCatalogue(t)
	ids := func(sel Selection) string {
		var out []string
		for _, c := range sel.Controls {
			out = append(out, c.ID)
		}
		return strings.Join(out, " ")
	}
	for selector, want := range map[string]string{
		"lv-1.0":    "1.1.1 1.1.2 1.1.3 2.1 2.2",
		"lv-1.0@L3": "1.1.1 1.1.2 1.1.3 2.1 2.2",
		"lv-1.0@L2": "1.1.1 1.1.2 2.1 2.2",
		"lv-1.0@L1": "1.1.1 2.1",
		"flat-2024": "T1:2024 T2:2024 T3:2024",
	} {
		got, err := Select(cat, []string{selector})
		if err != nil || len(got) != 1 || ids(got[0]) != want || got[0].Selector != selector {
			t.Errorf("Select(%q) = %v, %v; want %s", selector, got, err, want)
		}
	}
	both, err := Select(cat, []string{"flat-2024", "lv-1.0@L1"})
	if err != nil || len(both) != 2 || both[0].Standard.ID != "flat-2024" || both[1].Level != "L1" {
		t.Fatalf("two selectors: %v, %v", both, err)
	}
	if none, err := Select(cat, nil); err != nil || len(none) != 0 {
		t.Fatalf("no selectors: %v, %v", none, err)
	}
	for name, tc := range map[string]struct {
		selectors []string
		want      string
	}{
		"an unknown standard":                {[]string{"lv-9.9"}, "모르는 기준"},
		"an empty selector":                  {[]string{""}, "빈 이름"},
		"another case":                       {[]string{"LV-1.0"}, "모르는 기준"},
		"space around the name":              {[]string{" lv-1.0"}, "모르는 기준"},
		"space behind the name":              {[]string{"lv-1.0 "}, "모르는 기준"},
		"an unknown level":                   {[]string{"lv-1.0@L4"}, "단계가 아니에요"},
		"a level in another case":            {[]string{"lv-1.0@l2"}, "단계가 아니에요"},
		"a level as a number":                {[]string{"lv-1.0@2"}, "단계가 아니에요"},
		"an empty level":                     {[]string{"lv-1.0@"}, "단계가 아니에요"},
		"two levels":                         {[]string{"lv-1.0@L1@L2"}, "단계가 아니에요"},
		"a level for a standard without one": {[]string{"flat-2024@L1"}, "단계가 없어요"},
		"a standard twice":                   {[]string{"lv-1.0", "lv-1.0"}, "두 번"},
		"a standard twice with two levels":   {[]string{"lv-1.0@L1", "lv-1.0@L3"}, "두 번"},
		"a control in place of a standard":   {[]string{"lv-1.0:1.1.1"}, "모르는 기준"},
		"a wildcard":                         {[]string{"*"}, "모르는 기준"},
		"one good and one bad":               {[]string{"lv-1.0", "nope-1"}, "coverage.standards[1]"},
	} {
		t.Run(name, func(t *testing.T) {
			got, err := Select(cat, tc.selectors)
			wantError(t, err, tc.want)
			if got != nil {
				t.Fatalf("selections are returned beside the error: %v", got)
			}
		})
	}
	// All problems are reported together, and the count is exact when the list is cut.
	var many []string
	for i := 0; i < maxListedProblems+5; i++ {
		many = append(many, "nope")
	}
	_, err = Select(cat, many)
	wantError(t, err, "문제가 25개", "외 5개")
}

// TestSelectEmbedded pins what the selectors of the real catalogue select.
func TestSelectEmbedded(t *testing.T) {
	cat := embeddedCatalogue(t)
	for selector, want := range map[string]int{
		"asvs-5.0": 345, "asvs-5.0@L1": 70, "asvs-5.0@L2": 253, "asvs-5.0@L3": 345,
		"wstg-4.2": 97, "api-top10-2023": 10, "masvs-2.1": 24,
	} {
		got, err := Select(cat, []string{selector})
		if err != nil || len(got) != 1 || len(got[0].Controls) != want {
			t.Errorf("Select(%q): %v controls, %v; want %d", selector, len(got), err, want)
		}
	}
	for _, selector := range []string{"asvs-5.0@L4", "asvs-5.0@1", "asvs-4.0.3", "asvs", "wstg-4.2@L1", "masvs-2.1@L2", "api-top10-2019"} {
		if _, err := Select(cat, []string{selector}); err == nil {
			t.Errorf("Select(%q) is accepted", selector)
		}
	}
}

// TestSelectAtTheEdgeOfALevel: a level that selects one control is a selection; a level that selects none is
// an error, because a gate that judges nothing would pass.
func TestSelectAtTheEdgeOfALevel(t *testing.T) {
	withLevels := func(levels ...string) *Catalogue {
		doc := levelDoc()
		for i, level := range levels {
			doc["controls"].([]any)[i].(map[string]any)["level"] = level
		}
		cat, err := NewCatalogue(mustStandard(t, doc))
		if err != nil {
			t.Fatal(err)
		}
		return cat
	}
	// One control of level 1.
	got, err := Select(withLevels("L1", "L2", "L3", "L2", "L2"), []string{"lv-1.0@L1"})
	if err != nil || len(got) != 1 || len(got[0].Controls) != 1 || got[0].Controls[0].ID != "1.1.1" {
		t.Fatalf("one control of level 1: %v, %v", got, err)
	}
	// No control of level 1.
	got, err = Select(withLevels("L2", "L2", "L3", "L2", "L3"), []string{"lv-1.0@L1"})
	if err == nil || got != nil || !strings.Contains(err.Error(), "lv-1.0@L1") {
		t.Fatalf("no control of level 1: %v, %v", got, err)
	}
	// The same standard at a level that has controls is still selectable.
	if got, err := Select(withLevels("L2", "L2", "L3", "L2", "L3"), []string{"lv-1.0@L2"}); err != nil || len(got[0].Controls) != 3 {
		t.Fatalf("three controls up to level 2: %v, %v", got, err)
	}
}

// TestProblemsAreListedUpToALimit: exactly maxListedProblems problems are all spelled out; one more is counted
// and not spelled out.
func TestProblemsAreListedUpToALimit(t *testing.T) {
	problems := func(n int) []string {
		var out []string
		for i := 1; i <= n; i++ {
			out = append(out, fmt.Sprintf("problem %02d", i))
		}
		return out
	}
	if got := joinBounded(problems(maxListedProblems), maxListedProblems); strings.Contains(got, "외") || !strings.HasSuffix(got, "problem 20") || !strings.HasPrefix(got, "problem 01") {
		t.Errorf("%d problems: %s", maxListedProblems, got)
	}
	if got := joinBounded(problems(maxListedProblems+1), maxListedProblems); !strings.Contains(got, "외 1개") || strings.Contains(got, "problem 21") || !strings.Contains(got, "problem 20") {
		t.Errorf("%d problems: %s", maxListedProblems+1, got)
	}
	cat := testCatalogue(t)
	exactly := make([]string, maxListedProblems)
	for i := range exactly {
		exactly[i] = "nope"
	}
	_, err := Select(cat, exactly)
	wantError(t, err, "문제가 20개", "coverage.standards[19]")
	if strings.Contains(err.Error(), "외") {
		t.Errorf("exactly %d problems are not all spelled out: %v", maxListedProblems, err)
	}
}
