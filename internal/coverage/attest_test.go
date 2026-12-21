package coverage

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const goodEntry = `  - control: lv-1.0:1.1.1
    status: verified
    evidence: "reviewed by hand, record 42"
    by: "reviewer"
    date: 2026-12-01
    expires: 2027-06-01
`

// TestParseAttestations: a well-formed file is read as written.
func TestParseAttestations(t *testing.T) {
	cat := testCatalogue(t)
	text := "# statements of people\nversion: 1\nattestations:\n" + goodEntry + `  - control: "flat-2024:T2:2024"
    status: not_applicable
    reason: 이 시스템에는 해당 기능이 없어요
    evidence: "architecture record 7, section 3"
    by: 보안 담당
    date: "2026-11-30"
    expires: '2027-11-30'
`
	a, err := ParseAttestations([]byte(text), cat, testNow)
	if err != nil {
		t.Fatal(err)
	}
	if len(a.Entries) != 2 {
		t.Fatalf("%d entries, want 2", len(a.Entries))
	}
	first, ok := a.For(Ref{"lv-1.0", "1.1.1"})
	if !ok || first.Status != AttestVerified || first.Evidence != "reviewed by hand, record 42" || first.Reason != "" ||
		first.By != "reviewer" || first.Date.String() != "2026-12-01" || first.Expires.String() != "2027-06-01" || first.Line != 4 {
		t.Errorf("first entry: %+v", first)
	}
	second, ok := a.For(Ref{"flat-2024", "T2:2024"})
	if !ok || second.Status != AttestNotApplicable || second.Reason != "이 시스템에는 해당 기능이 없어요" ||
		second.Evidence != "architecture record 7, section 3" || second.By != "보안 담당" || second.Expires.String() != "2027-11-30" {
		t.Errorf("second entry: %+v", second)
	}
	if _, ok := a.For(Ref{"lv-1.0", "1.1.2"}); ok {
		t.Error("a control without an entry has one")
	}
	var none *Attestations
	if _, ok := none.For(Ref{"lv-1.0", "1.1.1"}); ok {
		t.Error("no attestations at all attest a control")
	}

	empty, err := ParseAttestations([]byte("version: 1\nattestations: []\n"), cat, testNow)
	if err != nil || len(empty.Entries) != 0 {
		t.Fatalf("a file that attests nothing: %v, %v", empty, err)
	}
	// A byte order mark, as editors on Windows write it, is not content.
	if _, err := ParseAttestations([]byte("\ufeffversion: 1\nattestations: []\n"), cat, testNow); err != nil {
		t.Fatalf("a file with a byte order mark: %v", err)
	}
	// Flow style is YAML like any other.
	flow := `{version: 1, attestations: [{control: "lv-1.0:2.1", status: verified, evidence: "reviewed by hand", by: me, date: 2026-12-01, expires: 2026-12-31}]}`
	if a, err := ParseAttestations([]byte(flow), cat, testNow); err != nil || len(a.Entries) != 1 {
		t.Fatalf("flow style: %v, %v", a, err)
	}
}

// severalProblems lists the hostile cases in which one change of the file is rightly reported as more than
// one problem.
var severalProblems = map[string]int{
	// The anchor and the alias are two places of the file, and each is named.
	"an alias for an entry": 2,
	"an alias for a value":  2,
}

// TestParseAttestationsHostile: everything a person who wants the gate to pass might try is an error. Each
// case differs from a file that is accepted (the control at the top) in one place.
func TestParseAttestationsHostile(t *testing.T) {
	cat := testCatalogue(t)
	head := "version: 1\nattestations:\n"
	if _, err := ParseAttestations([]byte(head+goodEntry), cat, testNow); err != nil {
		t.Fatalf("the unbroken file is refused: %v", err)
	}
	swap := func(old, new string) string {
		if !strings.Contains(goodEntry, old) {
			t.Fatalf("the entry has no %q to replace", old)
		}
		return head + strings.Replace(goodEntry, old, new, 1)
	}
	cases := map[string]struct{ text, want string }{
		// the document
		"nothing":                        {"", "비어 있어요"},
		"only a comment":                 {"# nothing\n", "비어 있어요"},
		"null":                           {"null\n", "키: 값 형태"},
		"a list at the top":              {"- 1\n", "키: 값 형태"},
		"no version":                     {"attestations: []\n", "version 이 없어요"},
		"version 2":                      {"version: 2\nattestations: []\n", "version 은 1"},
		"version as text":                {"version: \"1\"\nattestations: []\n", "version 은 1"},
		"version as a fraction":          {"version: 1.0\nattestations: []\n", "version 은 1"},
		"version in hexadecimal":         {"version: 0x1\nattestations: []\n", "version 은 1"},
		"no list":                        {"version: 1\n", "attestations 가 없어요"},
		"an empty list written as null":  {"version: 1\nattestations:\n", "목록이어야"},
		"a mapping in place of the list": {"version: 1\nattestations: {a: b}\n", "목록이어야"},
		"an unknown key at the top":      {"version: 1\nattestations: []\nenforce: false\n", "모르는 키"},
		"a key twice at the top":         {"version: 1\nattestations: []\nattestations: []\n", "두 번"},
		"a second document":              {head + goodEntry + "---\nversion: 1\nattestations: []\n", "문서가 둘 이상"},
		"an empty second document":       {head + goodEntry + "---\n", "문서가 둘 이상"},
		"a tab for indentation":          {"version: 1\nattestations:\n\t- control: x\n", "YAML"},
		"bytes that are not UTF-8":       {head + strings.Replace(goodEntry, "reviewer", "review\xffer", 1), "UTF-8"},
		"a zero byte":                    {head + strings.Replace(goodEntry, "reviewer", "review\x00er", 1), "UTF-8"},
		"a zero byte at the very start":  {"\x00" + head + goodEntry, "UTF-8"},
		"UTF-16 with a byte order mark":  {"\xff\xfev\x00e\x00r\x00s\x00i\x00o\x00n\x00:\x00 \x001\x00\n\x00", "UTF-8"},
		"an entry that is a text":        {head + "  - lv-1.0:1.1.1\n", "키: 값 형태"},
		"an entry that is a list":        {head + "  - [lv-1.0:1.1.1, verified]\n", "키: 값 형태"},
		// keys
		"an unknown key":                 {swap("    by:", "    owner: x\n    by:"), "모르는 키"},
		"a key in another case":          {swap("    status:", "    Status:"), "모르는 키"},
		"a key twice":                    {swap("    by:", "    status: not_applicable\n    by:"), "두 번"},
		"the control twice in one entry": {swap("    status:", "    control: lv-1.0:1.1.2\n    status:"), "두 번"},
		"a key that is a number":         {swap("    by:", "    1: x\n    by:"), "키는 글자"},
		"a key that is a list":           {swap("    by:", "    [a]: x\n    by:"), "키는 글자"},
		// anchors, aliases, merge keys, tags
		"an anchor on an entry":   {swap("  - control:", "  - &first\n    control:"), "앵커"},
		"an alias for an entry":   {head + "  - &first\n" + strings.Replace(goodEntry, "  - control:", "    control:", 1) + "  - *first\n", "앵커"},
		"an anchor on a value":    {swap(`by: "reviewer"`, `by: &who "reviewer"`), "by 는 글이어야"},
		"an alias for a value":    {swap(`evidence: "reviewed by hand, record 42"`, `evidence: &e "reviewed by hand, record 42"`) + "  - control: lv-1.0:1.1.2\n    status: verified\n    evidence: *e\n    by: x\n    date: 2026-12-01\n    expires: 2027-01-01\n", "evidence 는 글이어야"},
		"a merge key":             {"base: &base {status: verified}\n" + swap("    status: verified\n", "    <<: *base\n"), "모르는 키"},
		"a merge key in an entry": {swap("    status: verified\n", "    <<: {status: verified}\n"), "병합 키"},
		"a tag on a date":         {swap("expires: 2027-06-01", "expires: !!str 2027-06-01"), "expires 는 2026-12-21 같은 날짜"},
		"a tag on a text":         {swap(`by: "reviewer"`, `by: !!str reviewer`), "by 는 글이어야"},
		"a tag of its own":        {swap(`by: "reviewer"`, `by: !person reviewer`), "by 는 글이어야"},
		"a tag on an entry":       {swap("  - control:", "  - !!map\n    control:"), "앵커"},
		"a tag on the list":       {"version: 1\nattestations: !!seq []\n", "목록이어야"},
		// values of another type
		"expires: never":                 {swap("expires: 2027-06-01", "expires: never"), "expires 는 2026-12-21 같은 날짜"},
		"expires: \"never\"":             {swap("expires: 2027-06-01", `expires: "never"`), "expires 는 2026-12-21 같은 날짜"},
		"expires: null":                  {swap("expires: 2027-06-01", "expires: null"), "expires 는 2026-12-21 같은 날짜"},
		"expires: nothing":               {swap("expires: 2027-06-01", "expires:"), "expires 는 2026-12-21 같은 날짜"},
		"expires: a number":              {swap("expires: 2027-06-01", "expires: 20270601"), "expires 는 2026-12-21 같은 날짜"},
		"expires: a time of day":         {swap("expires: 2027-06-01", "expires: 2027-06-01T00:00:00Z"), "expires 는 2026-12-21 같은 날짜"},
		"expires: a day that is not one": {swap("expires: 2027-06-01", "expires: 2027-02-30"), "expires 는 2026-12-21 같은 날짜"},
		"expires: one digit for a month": {swap("expires: 2027-06-01", "expires: 2027-6-1"), "expires 는 2026-12-21 같은 날짜"},
		"expires: a list":                {swap("expires: 2027-06-01", "expires: [2027-06-01]"), "expires 는 2026-12-21 같은 날짜"},
		"expires: with space inside":     {swap("expires: 2027-06-01", `expires: " 2027-06-01"`), "expires 는 2026-12-21 같은 날짜"},
		"no expiry":                      {swap("    expires: 2027-06-01\n", ""), "expires 가 없어요"},
		"no date":                        {swap("    date: 2026-12-01\n", ""), "date 가 없어요"},
		"date: a word":                   {swap("date: 2026-12-01", "date: today"), "date 는 2026-12-21 같은 날짜"},
		"by: a number":                   {swap(`by: "reviewer"`, "by: 123"), "by 는 글이어야"},
		"by: true":                       {swap(`by: "reviewer"`, "by: true"), "by 는 글이어야"},
		"by: null":                       {swap(`by: "reviewer"`, "by: ~"), "by 는 글이어야"},
		"by: empty":                      {swap(`by: "reviewer"`, `by: ""`), "by 가 없거나 너무 짧아요"},
		"by: a mapping":                  {swap(`by: "reviewer"`, "by: {name: x}"), "by 는 글이어야"},
		"no by":                          {swap("    by: \"reviewer\"\n", ""), "by 가 없어요"},
		"by: too long":                   {swap(`by: "reviewer"`, `by: "`+strings.Repeat("가", maxByRunes+1)+`"`), "by 가 너무 길어요"},
		"by: with space around it":       {swap(`by: "reviewer"`, `by: " reviewer"`), "앞뒤에 공백"},
		"by: with a right-to-left mark":  {swap(`by: "reviewer"`, "by: \"review\u202eer\""), "U+202E"},
		"by: with an escape character":   {swap(`by: "reviewer"`, `by: "review\eer"`), "U+001B"},
		"evidence: a list":               {swap(`evidence: "reviewed by hand, record 42"`, "evidence: [seen, it]"), "evidence 는 글이어야"},
		"evidence: too short":            {swap(`evidence: "reviewed by hand, record 42"`, "evidence: ok"), "evidence 가 없거나 너무 짧아요"},
		"evidence: too long":             {swap(`evidence: "reviewed by hand, record 42"`, `evidence: "`+strings.Repeat("가", maxStatementRunes+1)+`"`), "evidence 가 너무 길어요"},
		"evidence: of several lines":     {swap(`evidence: "reviewed by hand, record 42"`, "evidence: |-\n      reviewed by hand\n      record 42"), "U+000A"},
		"evidence: a block that ends in a line break": {swap(`evidence: "reviewed by hand, record 42"`, "evidence: |\n      reviewed by hand, record 42"), "앞뒤에 공백"},
		"evidence: folded onto one line":              {swap(`evidence: "reviewed by hand, record 42"`, "evidence: >\n      reviewed by hand,\n      record 42"), "앞뒤에 공백"},
		"no evidence":                                 {swap("    evidence: \"reviewed by hand, record 42\"\n", ""), "evidence 가 없어요"},
		"a reason on a verified entry":                {swap("    by:", "    reason: \"it is fine as it is\"\n    by:"), "reason 은 status: not_applicable 에만"},
		"status: in another case":                     {swap("status: verified", "status: Verified"), "verified 또는 not_applicable"},
		"status: a word of its own":                   {swap("status: verified", "status: passed"), "verified 또는 not_applicable"},
		"status: true":                                {swap("status: verified", "status: true"), "status 는 글이어야"},
		"no status":                                   {swap("    status: verified\n", ""), "status 가 없어요"},
		"not applicable without a reason":             {swap("status: verified", "status: not_applicable"), "reason 가 없어요"},
		"not applicable, a short reason":              {swap("status: verified", "status: not_applicable\n    reason: no"), "reason 가 없거나 너무 짧아요"},
		"not applicable, short evidence":              {swap("status: verified\n    evidence: \"reviewed by hand, record 42\"", "status: not_applicable\n    reason: \"there is no such function\"\n    evidence: x"), "evidence 가 없거나 너무 짧아요"},
		// the control
		"no control":                      {swap("  - control: lv-1.0:1.1.1\n", "  - "+"by2: x\n"), "모르는 키"},
		"a control in another case":       {swap("control: lv-1.0:1.1.1", "control: flat-2024:t1:2024"), "기준 목록에 있는 이름 그대로 적어 주세요 (flat-2024:T1:2024)"},
		"a standard in another case":      {swap("control: lv-1.0:1.1.1", "control: LV-1.0:1.1.1"), "형태가 아니에요"},
		"a control with space before it":  {swap("control: lv-1.0:1.1.1", `control: " lv-1.0:1.1.1"`), "공백"},
		"a control with space behind it":  {swap("control: lv-1.0:1.1.1", `control: "lv-1.0:1.1.1 "`), "공백"},
		"a control with space inside":     {swap("control: lv-1.0:1.1.1", `control: "lv-1.0: 1.1.1"`), "공백"},
		"a wildcard for a section":        {swap("control: lv-1.0:1.1.1", `control: "lv-1.0:1.1.*"`), "하나씩"},
		"a wildcard for a standard":       {swap("control: lv-1.0:1.1.1", `control: "lv-1.0:*"`), "하나씩"},
		"a chapter":                       {swap("control: lv-1.0:1.1.1", "control: lv-1.0:G1"), "묶음"},
		"a section":                       {swap("control: lv-1.0:1.1.1", "control: lv-1.0:G1.1"), "묶음"},
		"a standard alone":                {swap("control: lv-1.0:1.1.1", "control: lv-1.0"), "형태가 아니에요"},
		"an unknown standard":             {swap("control: lv-1.0:1.1.1", "control: lv-2.0:1.1.1"), "모르는 기준"},
		"an unknown control":              {swap("control: lv-1.0:1.1.1", "control: lv-1.0:1.1.9"), "없는 항목"},
		"a control with the partial mark": {swap("control: lv-1.0:1.1.1", `control: "lv-1.0:1.1.1~"`), "형태가 아니에요"},
		"a control with a level":          {swap("control: lv-1.0:1.1.1", `control: "lv-1.0:1.1.1@L1"`), "형태가 아니에요"},
		"a control with a V in front":     {swap("control: lv-1.0:1.1.1", "control: lv-1.0:V1.1.1"), "(lv-1.0:1.1.1)"},
		"a list of controls":              {swap("control: lv-1.0:1.1.1", "control: [lv-1.0:1.1.1, lv-1.0:1.1.2]"), "control 는 글이어야"},
		"a control that is a number":      {swap("control: lv-1.0:1.1.1", "control: 1.1"), "control 는 글이어야"},
		"the same control twice":          {head + goodEntry + goodEntry, "line 3 에도 있어요"},
		// dates
		"a date in the future":          {swap("date: 2026-12-01", "date: 2026-12-23"), "아직 오지 않은 날"},
		"an expiry before the date":     {swap("expires: 2027-06-01", "expires: 2026-11-30"), "보다 앞이에요"},
		"an expiry a year and a day on": {swap("expires: 2027-06-01", "expires: 2027-12-02"), "1년"},
		"an expiry far away":            {swap("expires: 2027-06-01", "expires: 9999-12-31"), "1년"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			a, err := ParseAttestations([]byte(tc.text), cat, testNow)
			wantError(t, err, tc.want)
			if a != nil {
				t.Fatal("attestations are returned beside the error")
			}
			// One thing wrong is reported as one problem, unless the case is listed with another number: a
			// reader who fixes what is named must not find a second message about the same mistake.
			if strings.Contains(err.Error(), "문제가 ") {
				count := 1
				if n, ok := severalProblems[name]; ok {
					count = n
				}
				if !strings.Contains(err.Error(), fmt.Sprintf("문제가 %d개 있어요", count)) {
					t.Fatalf("want %d problem(s): %v", count, err)
				}
			}
		})
	}
}

// TestParseAttestationsDates: the edges of "in the future", of the longest validity and of the last day.
func TestParseAttestationsDates(t *testing.T) {
	cat := testCatalogue(t)
	entry := func(date, expires string) []byte {
		return []byte(attestationsFile(attestation("lv-1.0:1.1.1", "verified", date, expires)))
	}
	at := func(s string) time.Time {
		v, err := time.Parse(time.RFC3339, s)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	for _, tc := range []struct {
		name, now, date, expires string
		ok                       bool
	}{
		{"today", "2026-12-21T12:00:00Z", "2026-12-21", "2027-01-01", true},
		// Noon UTC is already the 22nd east of UTC+12: a person there writes the 22nd.
		{"tomorrow in UTC, already begun in the east", "2026-12-21T12:00:00Z", "2026-12-22", "2027-01-01", true},
		{"the day after tomorrow", "2026-12-21T12:00:00Z", "2026-12-23", "2027-01-01", false},
		{"tomorrow, at the last second it has not begun anywhere", "2026-12-21T09:59:59Z", "2026-12-22", "2027-01-01", false},
		{"tomorrow, at the first second it has begun in UTC+14", "2026-12-21T10:00:00Z", "2026-12-22", "2027-01-01", true},
		{"the moment in another zone is the same moment", "2026-12-21T18:59:59+09:00", "2026-12-22", "2027-01-01", false},
		{"expiry on the day of verification", "2026-12-21T12:00:00Z", "2026-12-01", "2026-12-01", true},
		{"expiry a day before the verification", "2026-12-21T12:00:00Z", "2026-12-01", "2026-11-30", false},
		{"expiry exactly a year later", "2026-12-21T12:00:00Z", "2026-12-01", "2027-12-01", true},
		{"expiry a year and a day later", "2026-12-21T12:00:00Z", "2026-12-01", "2027-12-02", false},
		{"a year from a leap day", "2028-03-01T12:00:00Z", "2028-02-29", "2029-03-01", true},
		{"a year and a day from a leap day", "2028-03-01T12:00:00Z", "2028-02-29", "2029-03-02", false},
		{"an old statement that is long over", "2026-12-21T12:00:00Z", "2020-01-01", "2020-06-30", true},
	} {
		a, err := ParseAttestations(entry(tc.date, tc.expires), cat, at(tc.now))
		if (err == nil) != tc.ok {
			t.Errorf("%s: error %v, want accepted=%v", tc.name, err, tc.ok)
		}
		if tc.ok && (a == nil || len(a.Entries) != 1) {
			t.Errorf("%s: no entry", tc.name)
		}
	}

	// The last day counts whole, in UTC, and not a second longer.
	a, err := ParseAttestations(entry("2026-12-01", "2026-12-21"), cat, testNow)
	if err != nil {
		t.Fatal(err)
	}
	e := &a.Entries[0]
	for moment, want := range map[string]bool{
		"2026-12-20T23:59:59Z":      false,
		"2026-12-21T00:00:00Z":      false,
		"2026-12-21T23:59:59Z":      false,
		"2026-12-22T00:00:00Z":      true,
		"2026-12-22T08:59:59+09:00": false, // still the 21st in UTC
		"2026-12-22T09:00:00+09:00": true,
		"2026-12-21T19:00:00-05:00": true, // already the 22nd in UTC
	} {
		if got := e.ExpiredAt(at(moment)); got != want {
			t.Errorf("at %s: expired=%v, want %v", moment, got, want)
		}
	}
}

// TestParseAttestationsBounds: sizes at and over each limit.
func TestParseAttestationsBounds(t *testing.T) {
	cat := testCatalogue(t)
	entry := func(evidence, by string) []byte {
		return []byte("version: 1\nattestations:\n  - control: lv-1.0:1.1.1\n    status: verified\n    evidence: \"" + evidence + "\"\n    by: \"" + by + "\"\n    date: 2026-12-01\n    expires: 2027-01-01\n")
	}
	for _, tc := range []struct {
		name         string
		evidence, by string
		ok           bool
	}{
		{"evidence of exactly the shortest length", strings.Repeat("가", minStatementRunes), "x", true},
		{"evidence one character short", strings.Repeat("가", minStatementRunes-1), "x", false},
		{"evidence of exactly the longest length", strings.Repeat("가", maxStatementRunes), "x", true},
		{"evidence one character long", strings.Repeat("가", maxStatementRunes+1), "x", false},
		{"by of exactly the longest length", "reviewed by hand", strings.Repeat("가", maxByRunes), true},
		{"by one character long", "reviewed by hand", strings.Repeat("가", maxByRunes+1), false},
	} {
		if _, err := ParseAttestations(entry(tc.evidence, tc.by), cat, testNow); (err == nil) != tc.ok {
			t.Errorf("%s: error %v, want accepted=%v", tc.name, err, tc.ok)
		}
	}

	padding := func(n int) []byte {
		head := "version: 1\nattestations: []\n#"
		return []byte(head + strings.Repeat("x", n-len(head)))
	}
	if _, err := ParseAttestations(padding(MaxAttestationBytes), cat, testNow); err != nil {
		t.Errorf("a file of exactly the limit: %v", err)
	}
	_, err := ParseAttestations(padding(MaxAttestationBytes+1), cat, testNow)
	wantError(t, err, "너무 커요")

	// More entries than the limit are refused by their number, before any of them is read.
	_, err = ParseAttestations([]byte("version: 1\nattestations:\n"+strings.Repeat("  - {}\n", MaxAttestations+1)), cat, testNow)
	wantError(t, err, "항목이 너무 많아요")
	// Every problem is counted, and only the first ones are spelled out.
	_, err = ParseAttestations([]byte("version: 1\nattestations:\n"+strings.Repeat("  - {}\n", 30)), cat, testNow)
	wantError(t, err, "문제가 150개", "외 130개")

	// Nesting: deeper than the YAML reader allows, and deep but allowed. Neither may crash or pass.
	for _, depth := range []int{50, 5000, 20000} {
		deep := "version: 1\nattestations: " + strings.Repeat("[", depth) + strings.Repeat("]", depth) + "\n"
		if _, err := ParseAttestations([]byte(deep), cat, testNow); err == nil {
			t.Errorf("a list nested %d deep is accepted", depth)
		}
	}
	if _, err := ParseAttestations([]byte("version: 1\nattestations: []\n"), nil, testNow); err == nil {
		t.Error("attestations are read without a catalogue")
	}
	if _, err := ParseAttestations([]byte("version: 1\nattestations: []\n"), cat, time.Time{}); err == nil {
		t.Error("attestations are read without a moment to hold the dates against")
	}
}

// TestParseAttestationsEmbedded: the hints for the ids people are most likely to get wrong.
func TestParseAttestationsEmbedded(t *testing.T) {
	cat := embeddedCatalogue(t)
	good := attestationsFile(
		attestation("asvs-5.0:6.4.3", "verified", "2026-12-01", "2027-06-01"),
		attestation("api-top10-2023:API1:2023", "verified", "2026-12-01", "2027-06-01"),
		attestation("wstg-4.2:WSTG-ATHN-01", "not_applicable", "2026-12-01", "2027-06-01"),
		attestation("masvs-2.1:MASVS-RESILIENCE-1", "not_applicable", "2026-12-01", "2027-06-01"),
	)
	if a, err := ParseAttestations([]byte(good), cat, testNow); err != nil || len(a.Entries) != 4 {
		t.Fatalf("%v, %v", a, err)
	}
	for control, want := range map[string]string{
		"asvs-5.0:V6.4.3":              "(asvs-5.0:6.4.3)",
		"asvs-5.0:v6.4.3":              "(asvs-5.0:6.4.3)",
		"asvs-5.0:V6":                  "묶음",
		"asvs-5.0:V6.4":                "묶음",
		"asvs-5.0:6.4":                 "없는 항목",
		"asvs-5.0.0:6.4.3":             "모르는 기준",
		"wstg-4.2:wstg-athn-01":        "(wstg-4.2:WSTG-ATHN-01)",
		"wstg-4.2:WSTG-ATHN":           "묶음",
		"api-top10-2023:API1":          "없는 항목",
		"api-top10-2023:api1:2023":     "(api-top10-2023:API1:2023)",
		"masvs-2.1:MASVS-RESILIENCE":   "묶음",
		"masvs-2.1:MASVS-RESILIENCE-9": "없는 항목",
	} {
		_, err := ParseAttestations([]byte(attestationsFile(attestation(control, "verified", "2026-12-01", "2027-06-01"))), cat, testNow)
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("control %s: error %v, want one mentioning %q", control, err, want)
		}
	}
}

// TestReadAttestations: the file is read from the policy folder, and from inside it only.
func TestReadAttestations(t *testing.T) {
	cat := testCatalogue(t)
	dir := t.TempDir()
	write := func(rel, text string) {
		t.Helper()
		p := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	good := attestationsFile(attestation("lv-1.0:1.1.1", "verified", "2026-12-01", "2027-06-01"))
	write("policy/attestations.yml", good)
	write("broken.yml", "version: 1\n")
	write("huge.yml", "version: 1\nattestations: []\n#"+strings.Repeat("x", MaxAttestationBytes))
	outside := filepath.Join(t.TempDir(), "outside.yml")
	if err := os.WriteFile(outside, []byte(good), 0o644); err != nil {
		t.Fatal(err)
	}

	for _, rel := range []string{"policy/attestations.yml", `policy\attestations.yml`, "./policy/attestations.yml", "policy/../policy/attestations.yml"} {
		a, err := ReadAttestations(dir, rel, cat, testNow)
		if err != nil || len(a.Entries) != 1 {
			t.Errorf("ReadAttestations(%q): %v, %v", rel, a, err)
		}
	}
	for name, tc := range map[string]struct{ policyDir, rel, want string }{
		"no policy folder":                        {"", "policy/attestations.yml", "정책 폴더가 정해지지 않았어요"},
		"a policy folder that is not there":       {filepath.Join(dir, "nowhere"), "a.yml", "정책 폴더를 열지 못했어요"},
		"no path":                                 {dir, "", "상대 경로여야"},
		"the folder itself":                       {dir, ".", "상대 경로여야"},
		"a path out of the folder":                {dir, "../outside.yml", "상대 경로여야"},
		"a path that climbs out":                  {dir, "policy/../../outside.yml", "상대 경로여야"},
		"an absolute path":                        {dir, outside, "상대 경로여야"},
		"a rooted path":                           {dir, "/etc/attestations.yml", "상대 경로여야"},
		"a path with backslashes that climbs out": {dir, `..\outside.yml`, "상대 경로여야"},
		"a file that is not there":                {dir, "policy/none.yml", "찾지 못했어요"},
		"a folder":                                {dir, "policy", "일반 파일이 아니에요"},
		"a broken file":                           {dir, "broken.yml", "attestations 가 없어요"},
		"a file over the limit":                   {dir, "huge.yml", "너무 커요"},
	} {
		t.Run(name, func(t *testing.T) {
			a, err := ReadAttestations(tc.policyDir, tc.rel, cat, testNow)
			wantError(t, err, tc.want)
			if a != nil {
				t.Fatal("attestations are returned beside the error")
			}
			// The message ends up in a result file: it must not carry the folders of this machine.
			if strings.Contains(err.Error(), dir) {
				t.Fatalf("the error names a local folder: %v", err)
			}
		})
	}
}

// TestReadAttestationsRefusesLinks: a symbolic link is not read, wherever it points. The test is skipped where
// the machine does not let it create a link (Windows without that privilege).
func TestReadAttestationsRefusesLinks(t *testing.T) {
	cat := testCatalogue(t)
	dir := t.TempDir()
	good := attestationsFile(attestation("lv-1.0:1.1.1", "verified", "2026-12-01", "2027-06-01"))
	inFolder := filepath.Join(dir, "attestations.yml")
	outside := filepath.Join(t.TempDir(), "outside.yml")
	for _, p := range []string{inFolder, outside} {
		if err := os.WriteFile(p, []byte(good), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(outside, filepath.Join(dir, "out.yml")); err != nil {
		t.Skipf("this machine does not let the test create a symbolic link: %v", err)
	}
	if err := os.Symlink(inFolder, filepath.Join(dir, "in.yml")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("attestations.yml", filepath.Join(dir, "relative.yml")); err != nil {
		t.Fatal(err)
	}
	// Control: the file itself is read.
	if a, err := ReadAttestations(dir, "attestations.yml", cat, testNow); err != nil || len(a.Entries) != 1 {
		t.Fatalf("the file itself: %v, %v", a, err)
	}
	for _, rel := range []string{"out.yml", "in.yml", "relative.yml"} {
		a, err := ReadAttestations(dir, rel, cat, testNow)
		if err == nil || a != nil || !strings.Contains(err.Error(), "일반 파일이 아니에요") {
			t.Errorf("the link %s: %v, %v", rel, a, err)
		}
	}
}
