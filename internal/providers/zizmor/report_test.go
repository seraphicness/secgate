package zizmor

import (
	"encoding/json"
	"regexp"
	"strings"
	"testing"

	"github.com/seraphicness/secgate/internal/checks"
	"github.com/seraphicness/secgate/internal/core"
)

// spot describes one location of a made-up report entry.
type spot struct {
	Path     string // as zizmor prints it
	Route    []any  // keys (string) and indices (int)
	Kind     string // "Primary" when empty
	Note     string
	Row      int
	EndRow   int
	EndCol   int
	Start    int
	End      int
	Feature  string
	Fragment string // "" for a whole feature
	Comments []string
}

// entry is a made-up report entry, written the way zizmor writes one.
type entry struct {
	Ident, Desc, URL              string
	Severity, Confidence, Persona string
	Ignored                       bool
	Spots                         []spot
}

func (e entry) json() map[string]any {
	locations := make([]any, 0, len(e.Spots))
	for _, s := range e.Spots {
		route := make([]any, 0, len(s.Route))
		for _, step := range s.Route {
			switch v := step.(type) {
			case string:
				route = append(route, map[string]any{"Key": v})
			case int:
				route = append(route, map[string]any{"Index": v})
			}
		}
		kind := s.Kind
		if kind == "" {
			kind = "Primary"
		}
		var featureKind any = "Normal"
		if s.Fragment != "" {
			featureKind = map[string]any{"Subfeature": map[string]any{"after": 0, "fragment": map[string]any{"Raw": s.Fragment}}}
		}
		comments := s.Comments
		if comments == nil {
			comments = []string{}
		}
		locations = append(locations, map[string]any{
			"symbolic": map[string]any{
				"key":          map[string]any{"Local": map[string]any{"verbatim_path": s.Path}},
				"annotation":   s.Note,
				"route":        map[string]any{"route": route},
				"feature_kind": featureKind,
				"kind":         kind,
			},
			"concrete": map[string]any{
				"location": map[string]any{
					"start_point": map[string]any{"row": s.Row, "column": 0},
					"end_point":   map[string]any{"row": s.EndRow, "column": s.EndCol},
					"offset_span": map[string]any{"start": s.Start, "end": s.End},
				},
				"feature":  s.Feature,
				"comments": comments,
			},
		})
	}
	return map[string]any{
		"ident": e.Ident, "desc": e.Desc, "url": e.URL,
		"determinations": map[string]any{"confidence": e.Confidence, "severity": e.Severity, "persona": e.Persona},
		"locations":      locations,
		"ignored":        e.Ignored,
		"fixes":          []any{},
	}
}

// report writes made-up entries as a report.
func report(t *testing.T, entries ...entry) []byte {
	t.Helper()
	list := make([]any, 0, len(entries))
	for _, e := range entries {
		list = append(list, e.json())
	}
	data, err := json.Marshal(list)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// locateAll reads a made-up report the way evaluate does.
func locateAll(t *testing.T, st *stage, data []byte) []*located {
	t.Helper()
	raws, err := parseReport(data)
	if err != nil {
		t.Fatal(err)
	}
	var out []*located
	for i := range raws {
		f, err := st.locate(&raws[i])
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, f)
	}
	return out
}

const weakPath = inCopy + "/.github/workflows/weak.yml"

func injection(row, start int, feature string) entry {
	return entry{
		Ident: "template-injection", Desc: "code injection via template expansion", URL: "https://docs.zizmor.sh/audits/#template-injection",
		Severity: "High", Confidence: "High", Persona: "Regular",
		Spots: []spot{{Path: weakPath, Route: []any{"jobs", "build", "steps", 1, "run"}, Note: "may expand into attacker-controllable code",
			Row: row, EndRow: row, EndCol: 40, Start: start, End: start + len(feature), Feature: feature, Fragment: "github.event.pull_request.title"}},
	}
}

func TestParseReport(t *testing.T) {
	stdout, _ := stored(t, "neutral").read(t)
	list, err := parseReport(stdout)
	if err != nil || len(list) == 0 {
		t.Fatalf("the report of a real run: %d entries, %v", len(list), err)
	}
	if list, err := parseReport([]byte("[]\n")); err != nil || len(list) != 0 {
		t.Fatalf("an empty report: %d entries, %v", len(list), err)
	}

	one := string(report(t, injection(12, 300, "echo x")))
	bad := map[string]string{
		"nothing":                    "",
		"only white space":           " \n\t",
		"null":                       "null",
		"an object":                  "{}",
		"a word":                     "ok",
		"cut off at the start":       "[",
		"cut off in the middle":      string(stdout[:len(stdout)/2]),
		"cut off before the end":     strings.TrimSuffix(strings.TrimSpace(string(stdout)), "]"),
		"two reports":                "[] []",
		"something after":            "[]x",
		"an entry that is no object": `["template-injection"]`,
		"an unknown field":           strings.Replace(one, `"ident":`, `"novelty":1,"ident":`, 1),
		"an unknown field deep down": strings.Replace(one, `"row":`, `"novelty":1,"row":`, 1),
		"a file that is not local":   strings.Replace(one, `"Local"`, `"Remote"`, 1),
		"no audit named":             strings.Replace(one, `"ident":"template-injection"`, `"ident":""`, 1),
		"no location":                string(report(t, entry{Ident: "x", Severity: "High", Confidence: "High"})),
		"a number as severity":       strings.Replace(one, `"severity":"High"`, `"severity":3`, 1),
	}
	for name, data := range bad {
		if list, err := parseReport([]byte(data)); err == nil {
			t.Errorf("%s: read as a report with %d entries", name, len(list))
		}
	}
}

func TestLocate(t *testing.T) {
	st := stored(t, "neutral").stage()
	good := injection(12, 300, "echo x")
	if got := locateAll(t, st, report(t, good)); len(got) != 1 || got[0].folder != st.copy || got[0].rel != ".github/workflows/weak.yml" ||
		got[0].resource != "jobs.build.steps[1].run" || got[0].shape != "jobs.build.steps[].run" {
		t.Fatalf("located: %+v", got[0])
	}
	// zizmor prints the path with the separator of the system it runs on.
	windows := good
	windows.Spots = []spot{good.Spots[0]}
	windows.Spots[0].Path = inCopy + `\.github\workflows\weak.yml`
	if got := locateAll(t, st, report(t, windows)); got[0].rel != ".github/workflows/weak.yml" {
		t.Errorf("a path with backslashes: %q", got[0].rel)
	}
	// The first location marked as primary is the place of the finding, wherever it stands in the list.
	two := good
	two.Spots = []spot{
		{Path: weakPath, Route: []any{"jobs", "build"}, Kind: "Related", Note: "this job", Row: 5, EndRow: 9},
		good.Spots[0],
	}
	if got := locateAll(t, st, report(t, two)); got[0].resource != "jobs.build.steps[1].run" {
		t.Errorf("the place is %q", got[0].resource)
	}

	change := func(alter func(*spot)) []byte {
		e := good
		e.Spots = []spot{good.Spots[0]}
		alter(&e.Spots[0])
		return report(t, e)
	}
	bad := map[string][]byte{
		"no primary location":     change(func(s *spot) { s.Kind = "Related" }),
		"a file outside":          change(func(s *spot) { s.Path = "elsewhere/.github/workflows/weak.yml" }),
		"an absolute path":        change(func(s *spot) { s.Path = "/" + weakPath }),
		"the folder itself":       change(func(s *spot) { s.Path = inCopy }),
		"a line before the first": change(func(s *spot) { s.Row = -1 }),
		"an end before the start": change(func(s *spot) { s.EndRow = s.Row - 1 }),
	}
	for name, data := range bad {
		raws, err := parseReport(data)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if f, err := st.locate(&raws[0]); err == nil {
			t.Errorf("%s: located at %s %s", name, f.folder, f.rel)
		}
	}
}

func TestSeverityAndConfidence(t *testing.T) {
	for word, want := range map[string]core.Severity{
		"High": core.SeverityHigh, "Medium": core.SeverityMedium, "Low": core.SeverityLow, "Informational": core.SeverityInfo,
	} {
		if got, ok := severityOf(word); got != want || !ok {
			t.Errorf("severityOf(%q) = %s, %v", word, got, ok)
		}
	}
	// A word zizmor does not use today must never come out as something harmless.
	for _, word := range []string{"", "Critical", "high", "Unknown", "Info", "None"} {
		if got, ok := severityOf(word); got != core.SeverityHigh || ok {
			t.Errorf("severityOf(%q) = %s, %v; want high and not known", word, got, ok)
		}
	}
	for word, want := range map[string]string{"High": "high", "Medium": "medium", "Low": "low", "": "", "Certain": "", "high": ""} {
		if got := confidenceOf(word); got != want {
			t.Errorf("confidenceOf(%q) = %q, want %q", word, got, want)
		}
	}
}

// hexAnchor is what an anchor looks like: a piece of a hash, never text.
var hexAnchor = regexp.MustCompile(`^[0-9a-f]{16}$`)

// TestFindingsOfARealRun maps what zizmor reported about the stored tree and checks every field of the result.
func TestFindingsOfARealRun(t *testing.T) {
	_, out := stored(t, "neutral").outcome(t)
	list := findings(out.found)
	if len(list) != len(out.found) || len(list) == 0 {
		t.Fatalf("%d findings from %d entries", len(list), len(out.found))
	}
	for i := range list {
		f := list[i]
		f.Provider = ID
		if err := f.Normalize(); err != nil {
			t.Errorf("%s: %v", f.ID, err)
		}
		raw := out.found[i]
		if f.Check != checks.CIWorkflow.ID || f.Kind != core.KindCI || f.ID != raw.raw.Ident {
			t.Errorf("%s: check %q kind %q", f.ID, f.Check, f.Kind)
		}
		if _, known := auditTexts[f.ID]; !known {
			t.Errorf("%s has no text of its own", f.ID)
		}
		if !strings.HasSuffix(f.Title, " ("+f.ID+")") || !hangul.MatchString(f.Title) || !hangul.MatchString(f.Description) || !hangul.MatchString(f.Remediation) {
			t.Errorf("%s: title %q", f.ID, f.Title)
		}
		if len(f.Refs) != 1 || f.Refs[0] != raw.raw.URL || !strings.HasPrefix(f.Refs[0], "https://docs.zizmor.sh/audits/#") {
			t.Errorf("%s: refs %q", f.ID, f.Refs)
		}
		if f.Location.Path != raw.rel || f.Location.Line < 1 || f.Location.EndLine < f.Location.Line || f.Location.Resource != raw.resource {
			t.Errorf("%s: location %+v", f.ID, f.Location)
		}
		if !hexAnchor.MatchString(f.Anchor) {
			t.Errorf("%s: anchor %q", f.ID, f.Anchor)
		}
		if f.Confidence == "" || f.Evidence == "" {
			t.Errorf("%s: confidence %q, evidence %q", f.ID, f.Confidence, f.Evidence)
		}
		// The text of the file is zizmor's "feature". It is hashed, never shown: every weak step of the stored
		// tree runs "echo", a word zizmor itself never says.
		for _, text := range []string{f.Title, f.Description, f.Remediation, f.Evidence, f.Anchor, f.Location.Resource} {
			if strings.Contains(text, "echo") {
				t.Errorf("%s: text of the file in %q", f.ID, text)
			}
		}
	}

	at := func(id, path string, line int) core.Finding {
		t.Helper()
		for _, f := range list {
			if f.ID == id && f.Location.Path == path && f.Location.Line == line {
				return f
			}
		}
		t.Fatalf("no %s at %s:%d", id, path, line)
		return core.Finding{}
	}
	const weak = ".github/workflows/weak.yml"
	plain := at("template-injection", weak, 13)
	if plain.Severity != core.SeverityHigh || plain.Confidence != "high" || plain.Location.Resource != "jobs.build.steps[1].run" || plain.Location.EndLine != 13 {
		t.Errorf("the injection: %+v", plain)
	}
	// What zizmor says about the spot and about the block around it; the expression itself is text of the file.
	if plain.Evidence != "may expand into attacker-controllable code · 13행: this run block" || strings.Contains(plain.Description, "ignore") {
		t.Errorf("the injection: evidence %q, description %q", plain.Evidence, plain.Description)
	}
	// The same weakness behind a comment that asks zizmor to keep quiet: reported, and said so.
	hidden := at("template-injection", weak, 15)
	if hidden.Severity != core.SeverityHigh || !strings.Contains(hidden.Description, `"zizmor: ignore" 주석이 있지만 인정하지 않았어요`) {
		t.Errorf("the injection behind a comment: %+v", hidden)
	}
	if low := at("concurrency-limits", weak, 2); low.Severity != core.SeverityLow || !strings.Contains(low.Description, "pedantic 등급") {
		t.Errorf("a pedantic finding: %s %q", low.Severity, low.Description)
	}
	if medium := at("artipacked", weak, 10); medium.Severity != core.SeverityMedium || medium.Confidence != "low" || medium.Location.EndLine != 11 {
		t.Errorf("artipacked: %+v", medium)
	}
	if trigger := at("dangerous-triggers", weak, 3); trigger.Confidence != "medium" {
		t.Errorf("dangerous-triggers: confidence %q", trigger.Confidence)
	}
	at("excessive-permissions", weak, 4)
	at("unpinned-uses", weak, 11)
	at("template-injection", "tools/shout/action.yml", 12)
	at("dependabot-cooldown", ".github/dependabot.yml", 3)
	at("insecure-url-scheme", ".pre-commit-config.yaml", 2)
}

func TestFindingTexts(t *testing.T) {
	st := stored(t, "neutral").stage()
	one := func(e entry) core.Finding {
		t.Helper()
		list := findings(locateAll(t, st, report(t, e)))
		f := list[0]
		f.Provider = ID
		if err := f.Normalize(); err != nil {
			t.Fatal(err)
		}
		return f
	}

	// A severity this code does not know: the top of zizmor's scale, and said so.
	odd := injection(12, 300, "echo x")
	odd.Severity = "Catastrophic"
	if f := one(odd); f.Severity != core.SeverityHigh || !strings.Contains(f.Description, "알아보지 못해서 높음으로") {
		t.Errorf("an unknown severity: %s %q", f.Severity, f.Description)
	}
	info := injection(12, 300, "echo x")
	info.Severity, info.Confidence = "Informational", "Certain"
	if f := one(info); f.Severity != core.SeverityInfo || f.Confidence != "" {
		t.Errorf("informational: %s, confidence %q", f.Severity, f.Confidence)
	}

	// The three personas.
	for persona, want := range map[string]string{"Regular": "", "Pedantic": "pedantic 등급", "Auditor": "auditor 등급"} {
		e := injection(12, 300, "echo x")
		e.Persona = persona
		f := one(e)
		if want == "" && strings.Contains(f.Description, "등급") || want != "" && !strings.Contains(f.Description, want) {
			t.Errorf("persona %s: %q", persona, f.Description)
		}
	}

	// An audit that came with a later zizmor: reported in zizmor's own words rather than left out.
	novel := injection(12, 300, "echo x")
	novel.Ident, novel.Desc, novel.URL = "brand-new-audit", "something nobody has seen yet", "https://docs.zizmor.sh/audits/#brand-new-audit"
	if f := one(novel); f.ID != "brand-new-audit" || !strings.Contains(f.Description, "something nobody has seen yet") || !hangul.MatchString(f.Title) || f.Severity != core.SeverityHigh {
		t.Errorf("an audit without a text: %+v", f)
	}

	// Only a web address is passed on as a reference.
	for url, want := range map[string]int{"https://docs.zizmor.sh/audits/#x": 1, "": 0, "javascript:alert(1)": 0, "http://docs.zizmor.sh/": 0, "file:///etc/passwd": 0} {
		e := injection(12, 300, "echo x")
		e.URL = url
		if f := one(e); len(f.Refs) != want {
			t.Errorf("url %q: refs %q", url, f.Refs)
		}
	}

	// Lines: zizmor counts from zero; a span that ends where the next line begins does not include that line.
	lines := injection(12, 300, "echo x")
	lines.Spots[0].EndRow, lines.Spots[0].EndCol = 15, 0
	if f := one(lines); f.Location.Line != 13 || f.Location.EndLine != 15 {
		t.Errorf("lines %d-%d, want 13-15", f.Location.Line, f.Location.EndLine)
	}
	lines.Spots[0].EndRow, lines.Spots[0].EndCol = 15, 4
	if f := one(lines); f.Location.EndLine != 16 {
		t.Errorf("end line %d, want 16", f.Location.EndLine)
	}
	lines.Spots[0].EndRow, lines.Spots[0].EndCol = 12, 0
	if f := one(lines); f.Location.Line != 13 || f.Location.EndLine != 13 {
		t.Errorf("an empty span: lines %d-%d", f.Location.Line, f.Location.EndLine)
	}

	// The remarks about the other spots are quoted with their line; hidden ones and empty ones are not.
	many := injection(12, 300, "echo x")
	many.Spots = append(many.Spots,
		spot{Path: weakPath, Kind: "Related", Note: "this job", Row: 5, EndRow: 5},
		spot{Path: weakPath, Kind: "Hidden", Note: "not for the reader", Row: 6, EndRow: 6},
		spot{Path: weakPath, Kind: "Related", Note: "  ", Row: 7, EndRow: 7},
		spot{Path: weakPath, Kind: "Related", Note: "two", Row: 8, EndRow: 8},
		spot{Path: weakPath, Kind: "Related", Note: "three", Row: 9, EndRow: 9},
		spot{Path: weakPath, Kind: "Related", Note: "four", Row: 10, EndRow: 10},
	)
	want := "may expand into attacker-controllable code · 6행: this job · 9행: two · 10행: three · …"
	if f := one(many); f.Evidence != want {
		t.Errorf("evidence %q, want %q", f.Evidence, want)
	}

	// A route as long as a file cares to make it is cut.
	deep := injection(12, 300, "echo x")
	deep.Spots[0].Route = []any{"jobs", strings.Repeat("가", 500), "steps", 0}
	if f := one(deep); len([]rune(f.Location.Resource)) != maxResource || !strings.HasSuffix(f.Location.Resource, "…") {
		t.Errorf("resource of %d characters", len([]rune(f.Location.Resource)))
	}
}

// TestAnchorsSurviveUnrelatedChanges compares two real runs: the stored tree, and the same workflow after a
// comment was put at its top, a job before its job and a step before its steps. Every weakness is on another
// line and at another index — and has to be known again.
func TestAnchorsSurviveUnrelatedChanges(t *testing.T) {
	const weak = ".github/workflows/weak.yml"
	anchors := func(name string) (map[string]string, map[string]int) {
		_, out := stored(t, name).outcome(t)
		byAnchor, lines := make(map[string]string), make(map[string]int)
		for _, f := range findings(out.found) {
			if f.Location.Path != weak {
				continue
			}
			if other, twice := byAnchor[f.Anchor]; twice {
				t.Fatalf("%s: %s and %s share an anchor", name, other, f.ID)
			}
			byAnchor[f.Anchor] = f.ID
			lines[f.Anchor] = f.Location.Line
		}
		return byAnchor, lines
	}
	before, linesBefore := anchors("neutral")
	after, linesAfter := anchors("shifted")
	if len(before) != 7 {
		t.Fatalf("%d findings about the workflow, want 7", len(before))
	}
	for anchor, id := range before {
		if after[anchor] != id {
			t.Errorf("%s (line %d) is not known again after the change", id, linesBefore[anchor])
		}
		if linesAfter[anchor] == linesBefore[anchor] {
			t.Errorf("%s did not move: the test shows nothing", id)
		}
	}
	// The same bytes examined twice — with and without the tree's configuration — give the same anchors.
	strict, _ := anchors("honor-strict")
	for anchor, id := range strict {
		if before[anchor] != id {
			t.Errorf("%s has another anchor in another run over the same file", id)
		}
	}
}

func TestAnchors(t *testing.T) {
	st := stored(t, "neutral").stage()
	anchorsFor := func(entries ...entry) []string {
		t.Helper()
		return anchorsOf(locateAll(t, st, report(t, entries...)))
	}
	base := injection(12, 300, `echo "${{ github.event.pull_request.title }}"`)
	a := anchorsFor(base)[0]
	if !hexAnchor.MatchString(a) {
		t.Fatalf("anchor %q", a)
	}

	moved := injection(40, 900, `echo "${{ github.event.pull_request.title }}"`)
	moved.Spots[0].Route = []any{"jobs", "build", "steps", 7, "run"}
	if got := anchorsFor(moved)[0]; got != a {
		t.Error("another line and another index make another anchor")
	}
	reworded := moved
	reworded.Desc, reworded.Severity, reworded.Persona, reworded.Ignored = "other words", "Low", "Pedantic", true
	reworded.Spots = []spot{moved.Spots[0]}
	reworded.Spots[0].Note = "other words"
	if got := anchorsFor(reworded)[0]; got != a {
		t.Error("zizmor's wording or weighing changes the anchor")
	}

	different := map[string]entry{}
	other := injection(12, 300, `echo "${{ github.event.pull_request.title }}"`)
	other.Ident = "unpinned-uses"
	different["another audit"] = other
	other = injection(12, 300, `echo "${{ github.event.pull_request.body }}"`)
	different["another text at the spot"] = other
	other = injection(12, 300, `echo "${{ github.event.pull_request.title }}"`)
	other.Spots[0].Route = []any{"jobs", "deploy", "steps", 1, "run"}
	different["another job"] = other
	other = injection(12, 300, `echo "${{ github.event.pull_request.title }}"`)
	other.Spots[0].Fragment = "github.event.pull_request.head.ref"
	different["another part of the text"] = other
	for name, e := range different {
		if got := anchorsFor(e)[0]; got == a {
			t.Errorf("%s: the same anchor", name)
		}
	}

	// The same line written twice in one job: two findings that agree in everything but their place. Each keeps
	// an anchor of its own, whatever the order zizmor reports them in, and the first one keeps the anchor it
	// had when it was alone.
	first := injection(12, 300, `echo "${{ github.event.pull_request.title }}"`)
	second := injection(14, 400, `echo "${{ github.event.pull_request.title }}"`)
	second.Spots[0].Route = []any{"jobs", "build", "steps", 2, "run"}
	pair, reversed := anchorsFor(first, second), anchorsFor(second, first)
	if pair[0] == pair[1] {
		t.Fatal("two findings share an anchor: one of them would be dropped as a repeat")
	}
	if pair[0] != a || reversed[1] != pair[0] || reversed[0] != pair[1] {
		t.Errorf("anchors depend on the order of the report: %q, %q", pair, reversed)
	}

	// The same weakness in two files does not count as a repeat in either.
	elsewhere := injection(12, 300, `echo "${{ github.event.pull_request.title }}"`)
	elsewhere.Spots[0].Path = inCopy + "/.github/workflows/good.yml"
	if both := anchorsFor(first, elsewhere); both[0] != a || both[1] != a {
		t.Errorf("the same weakness in two files: %q", both)
	}

	// A YAML alias makes zizmor report one spot of the file for two places of the document.
	_, out := stored(t, "warnings").outcome(t)
	seen := make(map[string]bool)
	aliased := 0
	for _, f := range findings(out.found) {
		key := f.Location.Path + "\x00" + f.Anchor
		if seen[key] {
			t.Errorf("%s at %s shares its anchor with another finding of the file", f.ID, f.Location.Resource)
		}
		seen[key] = true
		if f.Location.Path == ".github/workflows/anchors.yml" && f.ID == "template-injection" {
			aliased++
		}
	}
	if aliased != 2 {
		t.Errorf("%d findings behind the alias, want 2", aliased)
	}
}

func TestClipRunes(t *testing.T) {
	for _, c := range []struct {
		in   string
		max  int
		want string
	}{
		{"abc", 3, "abc"}, {"abcd", 3, "ab…"}, {"", 3, ""}, {"가나다라", 3, "가나…"}, {"가나다", 3, "가나다"},
	} {
		if got := clipRunes(c.in, c.max); got != c.want {
			t.Errorf("clipRunes(%q, %d) = %q, want %q", c.in, c.max, got, c.want)
		}
	}
}

func TestRouteText(t *testing.T) {
	key := func(s string) routeStep { return routeStep{Key: &s} }
	index := func(i int) routeStep { return routeStep{Index: &i} }
	for _, c := range []struct {
		route       []routeStep
		full, shape string
	}{
		{nil, "", ""},
		{[]routeStep{key("on")}, "on", "on"},
		{[]routeStep{key("jobs"), key("a"), key("steps"), index(3), key("run")}, "jobs.a.steps[3].run", "jobs.a.steps[].run"},
		{[]routeStep{index(0), key("id")}, "[0].id", "[].id"},
		{[]routeStep{key("a"), index(1), index(2)}, "a[1][2]", "a[][]"},
		{[]routeStep{{}}, "", ""},
	} {
		if full, shape := routeText(c.route); full != c.full || shape != c.shape {
			t.Errorf("routeText = %q, %q; want %q, %q", full, shape, c.full, c.shape)
		}
	}
}
