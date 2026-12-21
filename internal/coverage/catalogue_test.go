package coverage

import (
	"reflect"
	"strings"
	"testing"
	"testing/fstest"
)

// TestEmbeddedCatalogue pins what the data files hold: which standards, how many controls, and — as spot
// checks that the text is the standard's own — a few requirements word for word.
func TestEmbeddedCatalogue(t *testing.T) {
	cat := embeddedCatalogue(t)
	if got, want := cat.IDs(), []string{"api-top10-2023", "asvs-5.0", "masvs-2.1", "wstg-4.2"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("standards %v, want %v", got, want)
	}
	for _, tc := range []struct {
		id, version, commit, sha256 string
		controls, groups            int
		levels                      []string
		first, last                 string
	}{
		{"api-top10-2023", "2023", "33cea37b2ffde3e2e62f6b5d79a029a22a846633", "c396a9fc70a64ea6bccba608b482a99750f00f0ad6c283d6fbdd5c4d936040a3", 10, 0, nil, "API1:2023", "API10:2023"},
		{"asvs-5.0", "5.0.0", "5cf9b032440be53ce345ab3c130fda46ba1ce7a2", "bcdbec214d70abcfad9284a31d4f9e5134305831d628aad3aa85d7e26626cb35", 345, 97, []string{"L1", "L2", "L3"}, "1.1.1", "17.3.2"},
		{"masvs-2.1", "v2.1.0", "8e133d09f4140518ed04cc254b18be9ff4990ffc", "abedfcdf6cbd38ffa30a2ae6fc9f98ad7cddff59f0ad35932117559a2a27e0ae", 24, 8, nil, "MASVS-STORAGE-1", "MASVS-PRIVACY-4"},
		{"wstg-4.2", "4.2", "dd33419e10edb22b78d89325a6c2aad9f184e3a2", "12e11356b02fc9d6ea1b65554145e14dfdffceb9829ff9d93edf14d3654bdf3c", 97, 12, nil, "WSTG-INFO-01", "WSTG-APIT-01"},
	} {
		s, ok := cat.Standard(tc.id)
		if !ok {
			t.Fatalf("no standard %s", tc.id)
		}
		if len(s.Controls) != tc.controls || len(s.Groups) != tc.groups {
			t.Errorf("%s: %d controls in %d groups, want %d in %d", tc.id, len(s.Controls), len(s.Groups), tc.controls, tc.groups)
		}
		if s.Version != tc.version || s.Source.Commit != tc.commit || s.Source.SHA256 != tc.sha256 {
			t.Errorf("%s: version %q, commit %s, source digest %s", tc.id, s.Version, s.Source.Commit, s.Source.SHA256)
		}
		if !reflect.DeepEqual(s.Levels, tc.levels) {
			t.Errorf("%s: levels %v, want %v", tc.id, s.Levels, tc.levels)
		}
		if got := s.Controls[0].ID; got != tc.first {
			t.Errorf("%s: first control %s, want %s", tc.id, got, tc.first)
		}
		if got := s.Controls[len(s.Controls)-1].ID; got != tc.last {
			t.Errorf("%s: last control %s, want %s", tc.id, got, tc.last)
		}
		// All four are published under CC BY-SA 4.0; the file has to say so and to carry the attribution.
		if s.License.SPDX != "CC-BY-SA-4.0" || s.License.URL != "https://creativecommons.org/licenses/by-sa/4.0/" ||
			!strings.Contains(s.License.Attribution, "OWASP") || !strings.Contains(s.License.Attribution, "Creative Commons Attribution-ShareAlike 4.0") {
			t.Errorf("%s: licence %+v", tc.id, s.License)
		}
		if s.Source.Retrieved != "2026-12-21" || !strings.HasPrefix(s.Source.URL, "https://") {
			t.Errorf("%s: source %+v", tc.id, s.Source)
		}
	}

	asvs, _ := cat.Standard("asvs-5.0")
	perLevel, chapters := map[string]int{}, 0
	for _, c := range asvs.Controls {
		perLevel[c.Level]++
		if c.Text == "" || c.Title != "" || len(c.Details) != 0 {
			t.Errorf("asvs %s: a requirement has a text and nothing else", c.ID)
		}
		if !strings.HasPrefix(c.Group, "V") || !strings.HasPrefix(c.ID, c.Group[1:]+".") {
			t.Errorf("asvs %s is in section %s", c.ID, c.Group)
		}
	}
	for _, g := range asvs.Groups {
		if g.Parent == "" {
			chapters++
		}
	}
	if want := map[string]int{"L1": 70, "L2": 183, "L3": 92}; !reflect.DeepEqual(perLevel, want) || chapters != 17 {
		t.Errorf("asvs: per level %v (want %v), %d chapters (want 17)", perLevel, want, chapters)
	}

	for ref, want := range map[string]Control{
		"asvs-5.0:1.1.1":           {ID: "1.1.1", Group: "V1.1", Level: "L2", Text: "Verify that input is decoded or unescaped into a canonical form only once, it is only decoded when encoded data in that form is expected, and that this is done before processing the input further, for example it is not performed after input validation or sanitization."},
		"asvs-5.0:1.1.2":           {ID: "1.1.2", Group: "V1.1", Level: "L2", Text: "Verify that the application performs output encoding and escaping either as a final step before being used by the interpreter for which it is intended or by the interpreter itself."},
		"api-top10-2023:API1:2023": {ID: "API1:2023", Title: "Broken Object Level Authorization", Text: "APIs tend to expose endpoints that handle object identifiers, creating a wide attack surface of Object Level Access Control issues. Object level authorization checks should be considered in every function that accesses a data source using an ID from the user."},
		"masvs-2.1:MASVS-CRYPTO-2": {ID: "MASVS-CRYPTO-2", Group: "MASVS-CRYPTO", Text: "The app performs key management according to industry best practices.", Details: []string{"Even the strongest cryptography would be compromised by poor key management. This control covers the management of cryptographic keys throughout their lifecycle, including key generation, storage and protection."}},
		"wstg-4.2:WSTG-INFO-02":    {ID: "WSTG-INFO-02", Group: "WSTG-INFO", Title: "Fingerprint Web Server", Details: []string{"Determine the version and type of a running web server to enable further discovery of any known vulnerabilities."}},
		// The id that the source lists twice belongs to the test the guide's contents list under it.
		"wstg-4.2:WSTG-INPV-13": {ID: "WSTG-INPV-13", Group: "WSTG-INPV", Title: "Testing for Format String Injection"},
		// A test whose content the guide merged into another keeps its id and has no objectives.
		"wstg-4.2:WSTG-ERRH-02": {ID: "WSTG-ERRH-02", Group: "WSTG-ERRH", Title: "Testing for Stack Traces"},
	} {
		parsed, err := ParseRef(ref)
		if err != nil {
			t.Fatal(err)
		}
		_, got, ok := cat.Lookup(parsed)
		if !ok {
			t.Errorf("no control %s", ref)
			continue
		}
		if ref == "wstg-4.2:WSTG-INPV-13" {
			if got.Title != want.Title || len(got.Details) == 0 {
				t.Errorf("%s is %q with %d objectives", ref, got.Title, len(got.Details))
			}
			continue
		}
		if !reflect.DeepEqual(*got, want) {
			t.Errorf("%s:\n got %+v\nwant %+v", ref, *got, want)
		}
	}
	wstg, _ := cat.Standard("wstg-4.2")
	for _, c := range wstg.Controls {
		if c.Title == "Testing for Buffer Overflow" {
			t.Errorf("wstg: the removed test is in the catalogue as %s", c.ID)
		}
	}
	// A control id is unique also across what ParseRef can tell apart: no id is the id of a group.
	for _, id := range cat.IDs() {
		s, _ := cat.Standard(id)
		for _, c := range s.Controls {
			if _, err := ParseRef(id + ":" + c.ID); err != nil {
				t.Errorf("%s:%s cannot be referred to: %v", id, c.ID, err)
			}
		}
	}
}

// TestEmbeddedIsShared: the catalogue is read once.
func TestEmbeddedIsShared(t *testing.T) {
	a, b := embeddedCatalogue(t), embeddedCatalogue(t)
	if a != b {
		t.Fatal("Embedded returned two catalogues")
	}
}

// TestParseStandardRules breaks a valid file in one place at a time. Every case has to be refused, and the
// file it was made from has to be accepted (the control at the top).
func TestParseStandardRules(t *testing.T) {
	if _, err := ParseStandard(encode(t, levelDoc())); err != nil {
		t.Fatalf("the unbroken file is refused: %v", err)
	}
	if _, err := ParseStandard(encode(t, flatDoc())); err != nil {
		t.Fatalf("the unbroken flat file is refused: %v", err)
	}
	control := func(doc map[string]any, i int) map[string]any { return doc["controls"].([]any)[i].(map[string]any) }
	group := func(doc map[string]any, i int) map[string]any { return doc["groups"].([]any)[i].(map[string]any) }
	sub := func(doc map[string]any, key string) map[string]any { return doc[key].(map[string]any) }
	cases := []struct {
		name   string
		base   func() map[string]any
		break_ func(doc map[string]any)
		want   string
	}{
		{"another schema", levelDoc, func(d map[string]any) { d["schema"] = "secgate.standard/v2" }, "모르는 기준 목록 형식"},
		{"no schema", levelDoc, func(d map[string]any) { delete(d, "schema") }, "모르는 기준 목록 형식"},
		{"id with a colon", levelDoc, func(d map[string]any) { d["id"] = "lv:1" }, "기준 이름"},
		{"id with an at sign", levelDoc, func(d map[string]any) { d["id"] = "lv@1" }, "기준 이름"},
		{"id in upper case", levelDoc, func(d map[string]any) { d["id"] = "LV-1.0" }, "기준 이름"},
		{"id with a tilde", levelDoc, func(d map[string]any) { d["id"] = "lv-1.0~" }, "기준 이름"},
		{"empty title", levelDoc, func(d map[string]any) { d["title"] = "" }, "title 이 비어"},
		{"empty version", levelDoc, func(d map[string]any) { delete(d, "version") }, "version 이 비어"},
		{"title with a line break", levelDoc, func(d map[string]any) { d["title"] = "a\nb" }, "쓸 수 없는 문자"},
		{"no attribution", levelDoc, func(d map[string]any) { delete(sub(d, "license"), "attribution") }, "license.attribution 이 비어"},
		{"no licence name", levelDoc, func(d map[string]any) { sub(d, "license")["spdx"] = "" }, "license.spdx 이 비어"},
		{"no statement of changes", levelDoc, func(d map[string]any) { delete(sub(d, "license"), "changes") }, "license.changes 이 비어"},
		{"licence link without https", levelDoc, func(d map[string]any) { sub(d, "license")["url"] = "http://example.invalid/l" }, "license.url"},
		{"source link without https", levelDoc, func(d map[string]any) { sub(d, "source")["url"] = "ftp://example.invalid/x" }, "source.url"},
		{"short commit", levelDoc, func(d map[string]any) { sub(d, "source")["commit"] = "abc123" }, "source.commit"},
		{"commit in upper case", levelDoc, func(d map[string]any) { sub(d, "source")["commit"] = strings.Repeat("A", 40) }, "source.commit"},
		{"no digest", levelDoc, func(d map[string]any) { delete(sub(d, "source"), "sha256") }, "source.sha256"},
		{"digest of 63 digits", levelDoc, func(d map[string]any) { sub(d, "source")["sha256"] = strings.Repeat("b", 63) }, "source.sha256"},
		{"a date that does not exist", levelDoc, func(d map[string]any) { sub(d, "source")["retrieved"] = "2026-02-30" }, "source.retrieved"},
		{"a date in another form", levelDoc, func(d map[string]any) { sub(d, "source")["retrieved"] = "21.12.2026" }, "source.retrieved"},
		{"release with space around it", levelDoc, func(d map[string]any) { sub(d, "source")["release"] = " v1 " }, "source.release"},
		{"empty list of levels", levelDoc, func(d map[string]any) { d["levels"] = []any{} }, "levels"},
		{"a level twice", levelDoc, func(d map[string]any) { d["levels"] = []any{"L1", "L1", "L3"} }, "단계 이름"},
		{"a level with a space", levelDoc, func(d map[string]any) { d["levels"] = []any{"L 1", "L2", "L3"} }, "단계 이름"},
		{"empty list of groups", levelDoc, func(d map[string]any) { d["groups"] = []any{} }, "groups"},
		{"a group twice", levelDoc, func(d map[string]any) { group(d, 2)["id"] = "G1" }, "두 번"},
		{"a group before its parent", levelDoc, func(d map[string]any) { group(d, 0)["parent"] = "G2" }, "상위 묶음"},
		{"a group that is its own parent", levelDoc, func(d map[string]any) { group(d, 0)["parent"] = "G1" }, "상위 묶음"},
		{"a group without a title", levelDoc, func(d map[string]any) { delete(group(d, 1), "title") }, "title 이 비어"},
		{"no controls", levelDoc, func(d map[string]any) { d["controls"] = []any{} }, "항목은 1개 이상"},
		{"controls missing", levelDoc, func(d map[string]any) { delete(d, "controls") }, "항목은 1개 이상"},
		{"a control twice", levelDoc, func(d map[string]any) { control(d, 1)["id"] = "1.1.1" }, "두 번"},
		{"two controls that differ in case", flatDoc, func(d map[string]any) { control(d, 1)["id"] = "t1:2024" }, "두 번"},
		{"a control named like a group", levelDoc, func(d map[string]any) { control(d, 0)["id"] = "G2" }, "항목이면서 묶음"},
		{"a control id with a space", levelDoc, func(d map[string]any) { control(d, 0)["id"] = "1.1 .1" }, "항목 이름"},
		{"a control id with a tilde", levelDoc, func(d map[string]any) { control(d, 0)["id"] = "1.1.1~" }, "항목 이름"},
		{"a control id with a star", levelDoc, func(d map[string]any) { control(d, 0)["id"] = "1.1.*" }, "항목 이름"},
		{"a control id of 65 bytes", levelDoc, func(d map[string]any) { control(d, 0)["id"] = strings.Repeat("9", 65) }, "항목 이름"},
		{"an empty control id", levelDoc, func(d map[string]any) { control(d, 0)["id"] = "" }, "항목 이름"},
		{"a control without a group", levelDoc, func(d map[string]any) { delete(control(d, 0), "group") }, "묶음"},
		{"a control in an unknown group", levelDoc, func(d map[string]any) { control(d, 0)["group"] = "G9" }, "묶음"},
		{"a group where the standard has none", flatDoc, func(d map[string]any) { control(d, 0)["group"] = "G1" }, "묶음이 없어요"},
		{"a control without a level", levelDoc, func(d map[string]any) { delete(control(d, 0), "level") }, "단계"},
		{"a control of an unknown level", levelDoc, func(d map[string]any) { control(d, 0)["level"] = "L4" }, "단계"},
		{"a level where the standard has none", flatDoc, func(d map[string]any) { control(d, 0)["level"] = "L1" }, "단계가 없어요"},
		{"a control without any text", flatDoc, func(d map[string]any) { delete(control(d, 1), "title") }, "title 도 text 도 없어요"},
		{"text with space around it", levelDoc, func(d map[string]any) { control(d, 0)["text"] = "Verify it. " }, "앞뒤에 공백"},
		{"text with a tab", levelDoc, func(d map[string]any) { control(d, 0)["text"] = "Verify\tit." }, "U+0009"},
		{"text with a right-to-left override", levelDoc, func(d map[string]any) { control(d, 0)["text"] = "Verify \u202eit." }, "U+202E"},
		{"text with a zero-width space", levelDoc, func(d map[string]any) { control(d, 0)["text"] = "Verify\u200bit." }, "U+200B"},
		{"text with an escape character", levelDoc, func(d map[string]any) { control(d, 0)["text"] = "Verify \x1b[31mit." }, "U+001B"},
		{"text with a line separator", levelDoc, func(d map[string]any) { control(d, 0)["text"] = "Verify\u2028it." }, "U+2028"},
		{"text of 4001 characters", levelDoc, func(d map[string]any) { control(d, 0)["text"] = strings.Repeat("가", maxTextRunes+1) }, "너무 길어요"},
		{"an empty entry of details", levelDoc, func(d map[string]any) { control(d, 4)["details"] = []any{"More.", ""} }, "비어 있어요"},
		{"an empty list of details", levelDoc, func(d map[string]any) { control(d, 4)["details"] = []any{} }, "details"},
		{"a title with a line break", levelDoc, func(d map[string]any) { control(d, 4)["title"] = "Fi\nfth" }, "U+000A"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			doc := tc.base()
			tc.break_(doc)
			_, err := ParseStandard(encode(t, doc))
			wantError(t, err, tc.want)
		})
	}
}

// TestParseStandardBounds: a text of exactly the limit is accepted, as is an id of exactly 64 bytes.
func TestParseStandardBounds(t *testing.T) {
	doc := levelDoc()
	doc["controls"].([]any)[0].(map[string]any)["text"] = strings.Repeat("가", maxTextRunes)
	doc["controls"].([]any)[1].(map[string]any)["id"] = strings.Repeat("9", maxIDBytes)
	if _, err := ParseStandard(encode(t, doc)); err != nil {
		t.Fatalf("values at the limit are refused: %v", err)
	}
	many := bigDoc(MaxControls)
	if _, err := ParseStandard(encode(t, many)); err != nil {
		t.Fatalf("%d controls are refused: %v", MaxControls, err)
	}
	_, err := ParseStandard(encode(t, bigDoc(MaxControls+1)))
	wantError(t, err, "항목은 1개 이상")
	_, err = ParseStandard(append(encode(t, levelDoc()), make([]byte, MaxStandardBytes)...))
	wantError(t, err, "너무 커요")
}

// TestParseStandardStrictJSON covers what encoding/json would let through.
func TestParseStandardStrictJSON(t *testing.T) {
	good := string(encode(t, levelDoc()))
	if _, err := ParseStandard([]byte(good + "\n \n")); err != nil {
		t.Fatalf("white space behind the document is refused: %v", err)
	}
	for name, tc := range map[string]struct{ text, want string }{
		"a member twice at the top":       {strings.Replace(good, `"id":"lv-1.0"`, `"id":"other-1","id":"lv-1.0"`, 1), "두 번"},
		"a member twice in a control":     {strings.Replace(good, `"id":"1.1.1"`, `"id":"1.1.1","level":"L3"`, 1), "두 번"},
		"a member twice in the source":    {strings.Replace(good, `"release":"v1.0.0"`, `"release":"v1.0.0","release":"v2"`, 1), "두 번"},
		"a member in another case":        {strings.Replace(good, `"id":"1.1.1"`, `"ID":"1.1.1"`, 1), `모르는 이름 "ID"`},
		"an unknown member":               {strings.Replace(good, `"id":"1.1.1"`, `"id":"1.1.1","weight":3`, 1), "모르는 이름"},
		"a known member in a wrong place": {strings.Replace(good, `"id":"1.1.1"`, `"id":"1.1.1","url":"https://x"`, 1), "unknown field"},
		"a second document":               {good + good, "문서 뒤에"},
		"text behind the document":        {good + " x", "invalid character"},
		"a number for a text":             {strings.Replace(good, `"level":"L1"`, `"level":1`, 1), "cannot unmarshal"},
		"a text for a list":               {strings.Replace(good, `"details":["More about it."]`, `"details":"More about it."`, 1), "cannot unmarshal"},
		"an object for a control id":      {strings.Replace(good, `"id":"1.1.1"`, `"id":{"id":{"id":{"id":"1.1.1"}}}`, 1), "너무 깊게"},
		"a document cut short":            {good[:len(good)-1], "문서가 끝나지 않았어요"},
		"nothing":                         {"", "문서가 끝나지 않았어요"},
		"a list at the top":               {"[]", "cannot unmarshal"},
		"null":                            {"null", "모르는 기준 목록 형식"},
		"bytes that are not UTF-8":        {strings.Replace(good, "First chapter", "First \xff chapter", 1), "UTF-8"},
		"a byte order mark":               {"\ufeff" + good, "invalid character"},
	} {
		t.Run(name, func(t *testing.T) {
			if tc.text == good {
				t.Fatal("the case did not change the document")
			}
			_, err := ParseStandard([]byte(tc.text))
			wantError(t, err, tc.want)
		})
	}
}

// TestLoadCatalogue: a folder of data files is taken whole or not at all.
func TestLoadCatalogue(t *testing.T) {
	lv, flat := encode(t, levelDoc()), encode(t, flatDoc())
	cat, err := loadCatalogue(fstest.MapFS{"lv-1.0.json": {Data: lv}, "flat-2024.json": {Data: flat}})
	if err != nil {
		t.Fatal(err)
	}
	if got := cat.IDs(); !reflect.DeepEqual(got, []string{"flat-2024", "lv-1.0"}) {
		t.Fatalf("standards %v", got)
	}
	for name, tc := range map[string]struct {
		files fstest.MapFS
		want  string
	}{
		"a file named after another standard": {fstest.MapFS{"asvs-5.0.json": {Data: lv}}, "파일 이름이 기준 이름"},
		"a file that is no data file":         {fstest.MapFS{"lv-1.0.json": {Data: lv}, "notes.txt": {Data: []byte("x")}}, "기준 파일이 아닌 것"},
		"a folder":                            {fstest.MapFS{"lv-1.0.json": {Data: lv}, "old/flat-2024.json": {Data: flat}}, "기준 파일이 아닌 것"},
		"a broken file":                       {fstest.MapFS{"lv-1.0.json": {Data: lv[:len(lv)-2]}}, "lv-1.0.json"},
		"no file":                             {fstest.MapFS{}, "하나도 없어요"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := loadCatalogue(tc.files)
			wantError(t, err, tc.want)
		})
	}
	if _, err := NewCatalogue(mustStandard(t, levelDoc()), mustStandard(t, levelDoc())); err == nil {
		t.Fatal("two standards with one id are accepted")
	}
	if _, err := NewCatalogue(&Standard{ID: "handmade-1"}); err == nil {
		t.Fatal("a standard that was not validated is accepted")
	}
	if _, err := NewCatalogue(nil); err == nil {
		t.Fatal("a nil standard is accepted")
	}
}

// TestLookup: a control is found by exactly its id and by nothing near it.
func TestLookup(t *testing.T) {
	cat := testCatalogue(t)
	for ref, want := range map[string]bool{
		"lv-1.0:1.1.1": true, "flat-2024:T1:2024": true,
		"lv-1.0:1.1.9": false, "lv-1.0:G1": false, "lv-1.0:1.1.1 ": false, "flat-2024:t1:2024": false,
		"lv-2.0:1.1.1": false, "flat-2024:T1": false,
	} {
		standard, control, _ := strings.Cut(ref, ":")
		if _, _, ok := cat.Lookup(Ref{Standard: standard, Control: control}); ok != want {
			t.Errorf("Lookup(%q) = %v, want %v", ref, ok, want)
		}
	}
	lv, _ := cat.Standard("lv-1.0")
	if c, _ := lv.Control("2.2"); c.Label() != "Fifth" {
		t.Errorf("the label of a control with a title is %q", c.Label())
	}
	if c, _ := lv.Control("2.1"); c.Label() != "Verify the fourth thing." {
		t.Errorf("the label of a control without a title is %q", c.Label())
	}
}
