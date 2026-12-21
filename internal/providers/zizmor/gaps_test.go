package zizmor

import (
	"strings"
	"testing"

	"github.com/seraphicness/secgate/internal/checks"
	"github.com/seraphicness/secgate/internal/core"
)

// TestGaps builds every gap this provider reports and checks what all of them have in common: a gap is a
// finding of kind "gap", judged as high, written for the reader, and accepted by the engine as it stands.
func TestGaps(t *testing.T) {
	workflow := input{rel: ".github/workflows/ci.yml", kind: kindWorkflow}
	action := input{rel: "tools/x/Action.yml", kind: kindAction}
	gaps := map[string]core.Finding{
		"unreadable":         unreadableGap(workflow, false),
		"too large":          unreadableGap(workflow, true),
		"not UTF-8":          unparsedGap(workflow, unparsedEncoding, "", false),
		"not YAML":           unparsedGap(workflow, unparsedSyntax, "did not find expected node content", false),
		"not YAML, BOM":      unparsedGap(workflow, unparsedSyntax, "more than one document", true),
		"not a workflow":     unparsedGap(workflow, unparsedSchema, "", false),
		"refused, with word": unparsedGap(workflow, unparsedSchema, `msg="docker action invalid"`, false),
		"stops zizmor":       unparsedGap(workflow, unparsedModel, "jobs: data did not match", false),
		"lookalike":          nameGap(unhandled{input: action, why: nameLookalike}),
		"name not UTF-8":     nameGap(unhandled{input: workflow, why: nameNotUTF8}),
		"name like .git":     nameGap(unhandled{input: workflow, why: nameGit}),
		"name not local":     nameGap(unhandled{input: workflow, why: nameNotLocal}),
		"name with control":  nameGap(unhandled{input: workflow, why: nameControl}),
		"name with slash":    nameGap(unhandled{input: workflow, why: nameBackslash}),
		"name ambiguous":     nameGap(unhandled{input: workflow, why: nameAmbiguous}),
		"collision":          collisionGap(workflow),
		"passed over":        passedOverGap(workflow),
		"audit failed":       auditFailedGap(workflow, "template-injection", "something broke"),
		"partial":            partialGap(workflow, []string{"template-injection: 표현식을 해석하지 못했어요"}),
		"stray":              strayGap([]string{"WARN audit: zizmor: something new"}),
	}
	ids := map[string]string{
		"unreadable": gapUnreadable, "too large": gapUnreadable,
		"not UTF-8": gapUnparsed, "not YAML": gapUnparsed, "not YAML, BOM": gapUnparsed, "not a workflow": gapUnparsed,
		"refused, with word": gapUnparsed, "stops zizmor": gapUnparsed,
		"lookalike": gapUnexamined, "name not UTF-8": gapUnexamined, "name like .git": gapUnexamined, "name not local": gapUnexamined,
		"name with control": gapUnexamined, "name with slash": gapUnexamined, "name ambiguous": gapUnexamined,
		"collision": gapUnexamined, "passed over": gapUnexamined, "audit failed": gapUnexamined,
		"partial": gapPartial, "stray": gapScannerWarning,
	}
	for name, f := range gaps {
		if f.ID != ids[name] || f.Kind != core.KindGap || f.Severity != core.SeverityHigh || f.Check != checks.CIWorkflow.ID || f.Confidence != "high" {
			t.Errorf("%s: id %q kind %q severity %q check %q confidence %q", name, f.ID, f.Kind, f.Severity, f.Check, f.Confidence)
		}
		for part, text := range map[string]string{"title": f.Title, "description": f.Description, "remediation": f.Remediation} {
			if !hangul.MatchString(text) {
				t.Errorf("%s: the %s is not written for the reader: %q", name, part, text)
			}
		}
		for part, text := range map[string]string{"description": f.Description, "remediation": f.Remediation} {
			if !strings.HasSuffix(text, "요.") && !polite.MatchString(text) && name != "partial" && name != "stray" {
				t.Errorf("%s: the %s does not end as a polite sentence: %q", name, part, text)
			}
		}
		// A file that was not examined at all says so in so many words; "partial" and "stray" are about files
		// that were.
		whole := name != "partial" && name != "stray"
		if whole != strings.Contains(f.Description, "하나도 검사되지 않았어요") && name != "unreadable" && name != "too large" {
			t.Errorf("%s: %q", name, f.Description)
		}
		if name == "stray" {
			if f.Location.Path != "" || f.Anchor == "" {
				t.Errorf("stray: path %q anchor %q", f.Location.Path, f.Anchor)
			}
		} else if f.Location.Path == "" || !strings.Contains(f.Title, f.Location.Path) {
			t.Errorf("%s: path %q is not in the title %q", name, f.Location.Path, f.Title)
		}
		f.Provider = ID
		if err := f.Normalize(); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}

	// What makes each one different is said.
	for name, piece := range map[string]string{
		"too large":          "8 MiB",
		"not UTF-8":          "UTF-8 로 저장돼 있지 않아요",
		"not YAML":           "«did not find expected node content»",
		"not YAML, BOM":      "BOM",
		"not a workflow":     "형식에 맞지 않아요",
		"refused, with word": `«msg="docker action invalid"»`,
		"stops zizmor":       "«jobs: data did not match»",
		"lookalike":          "대소문자",
		"name like .git":     `".git"`,
		"name not local":     "NUL",
		"audit failed":       "«template-injection»",
		"collision":          "대소문자만 다른",
		"passed over":        "읽어 들였다는 말이 없어요",
	} {
		if !strings.Contains(gaps[name].Description, piece) {
			t.Errorf("%s: the description does not mention %q: %q", name, piece, gaps[name].Description)
		}
	}
	if strings.Contains(gaps["not YAML"].Description, "BOM") {
		t.Error("a file without a byte order mark is said to have one")
	}
	if f := gaps["lookalike"]; f.Location.Path != action.rel || !strings.Contains(f.Description, "GitHub Actions 액션 정의") {
		t.Errorf("lookalike: %+v", f)
	}
}

func TestPartialGap(t *testing.T) {
	in := input{rel: ".github/workflows/ci.yml", kind: kindWorkflow}
	said := []string{"b: 둘", "a: 하나", "b: 둘", "b: 둘"}
	f := partialGap(in, said)
	if !strings.HasSuffix(f.Description, ": a: 하나 · b: 둘 (3번)") {
		t.Errorf("description %q", f.Description)
	}
	// The same complaints in another order are the same gap; other complaints are another one.
	if other := partialGap(in, []string{"b: 둘", "b: 둘", "a: 하나"}); other.Anchor != f.Anchor || !hexAnchor.MatchString(f.Anchor) {
		t.Errorf("anchors %q and %q", f.Anchor, other.Anchor)
	}
	if other := partialGap(in, []string{"a: 하나"}); other.Anchor == f.Anchor {
		t.Error("other complaints, the same anchor")
	}
	// No more than a handful are spelled out; the rest is counted.
	many := []string{"h", "g", "f", "e", "d", "c", "b", "a"}
	f = partialGap(in, many)
	if !strings.HasSuffix(f.Description, ": a · b · c · d · e · f · 그 밖에 2가지") {
		t.Errorf("description %q", f.Description)
	}
}

func TestStrayGap(t *testing.T) {
	f := strayGap([]string{"one", "two"})
	if !strings.Contains(f.Title, "2개") || !strings.HasSuffix(f.Description, ": «one» · «two»") {
		t.Errorf("%q / %q", f.Title, f.Description)
	}
	f = strayGap([]string{"one", "two", "three", "four", "five"})
	if !strings.Contains(f.Title, "5개") || !strings.HasSuffix(f.Description, ": «one» · «two» · «three» · 그 밖에 2개") {
		t.Errorf("%q / %q", f.Title, f.Description)
	}
	if strayGap([]string{"one"}).Anchor == strayGap([]string{"two"}).Anchor {
		t.Error("different records, the same anchor")
	}
}

func TestPlain(t *testing.T) {
	st := stored(t, "neutral").stage()
	for in, want := range map[string]string{
		"":                               "",
		"simple":                         "simple",
		"  a   b  ":                      "a b",
		"first line\nsecond line":        "first line",
		"tab\there\x00and\x1bthere\x7f.": "tab here and there .",
		"file://" + inCopy + `\.github\workflows\ci.yml as workflow`: "file://.github\\workflows\\ci.yml as workflow",
		"file://" + inCopy + "/.github/workflows/ci.yml":             "file://.github/workflows/ci.yml",
		"in " + inCanary + " and " + inCopy:                          "in … and …",
		strings.Repeat("가", 200):                                     strings.Repeat("가", maxQuote-1) + "…",
	} {
		if got := st.plain(in); got != want {
			t.Errorf("plain(%q) = %q, want %q", in, got, want)
		}
	}
}

// TestSay: a warning whose meaning is known is told in the reader's words, without the piece of the file that
// zizmor prints with it; any other is quoted, so that the reader can act on it.
func TestSay(t *testing.T) {
	st := stored(t, "neutral").stage()
	const piece = "PIECE-OF-THE-FILE"
	known := map[string]string{
		"couldn't parse expression: " + piece:                                                                  "표현식을 해석하지 못해서",
		"couldn't parse expression: " + piece + "\n INFO audit: zizmor: 🌈 completed x":                         "표현식을 해석하지 못해서",
		"unexpected context component: " + piece:                                                               "컨텍스트를 해석하지 못했어요",
		"'" + piece + "' (" + piece + ") shell not supported when evaluating usage of GITHUB_ENV":              "지원하지 않는 셸",
		"github-env: couldn't determine shell type for " + piece + " step SymbolicLocation {\n    key: Local(": "bash 라고 짐작",
		"image references " + piece + " but job has no matrix":                                                 "matrix 가 없어서",
		"invalid looking GitHub repository URL: " + piece:                                                      "저장소 주소의 모양",
		"invalid looking GitHub SCP target: " + piece:                                                          "저장소 주소의 모양",
	}
	for text, want := range known {
		got := st.say(complaint{audit: "github-env", text: text})
		if !strings.HasPrefix(got, "github-env: ") || !strings.Contains(got, want) || strings.Contains(got, piece) || strings.Contains(got, "completed") {
			t.Errorf("say(%q) = %q", text, got)
		}
	}
	if got := st.say(complaint{audit: "new-audit", text: "something new about " + inCopy + "/x.yml\nmore"}); got != "new-audit: «something new about x.yml»" {
		t.Errorf("an unknown warning: %q", got)
	}
	if got := st.say(complaint{text: `github_actions_models::common: msg="docker action invalid"`}); got != `파일을 읽어 들이는 중: «github_actions_models::common: msg="docker action invalid"»` {
		t.Errorf("a complaint while loading: %q", got)
	}
}

func TestReason(t *testing.T) {
	st := stored(t, "neutral").stage()
	said := []complaint{{text: "first::module: one"}, {text: "second::module: two\nand more"}}
	if got := st.reason(loadFailure{detail: "bad syntax at line 3"}, nil); got != "bad syntax at line 3" {
		t.Errorf("a syntax failure: %q", got)
	}
	if got := st.reason(loadFailure{detail: "bad syntax"}, said); got != "bad syntax / first::module: one / second::module: two" {
		t.Errorf("a syntax failure with complaints: %q", got)
	}
	// The message for a file that matches no schema is the same for every such file.
	if got := st.reason(loadFailure{schema: true, detail: "input does not match expected validation schema"}, nil); got != "" {
		t.Errorf("a schema failure: %q", got)
	}
	if got := st.reason(loadFailure{schema: true, detail: "input does not match expected validation schema"}, said); got != "first::module: one / second::module: two" {
		t.Errorf("a schema failure with complaints: %q", got)
	}
	long := []complaint{{text: strings.Repeat("x", 500)}, {text: strings.Repeat("y", 500)}, {text: strings.Repeat("z", 500)}}
	if got := st.reason(loadFailure{schema: true}, long); len([]rune(got)) != 2*maxQuote {
		t.Errorf("a long reason has %d characters", len([]rune(got)))
	}

	// In a real run: the file a part of zizmor objected to before it was refused.
	wst, out := stored(t, "warnings").outcome(t)
	copied := out.log.folders[wst.copy]
	const reuse = ".github/workflows/reuse.yml"
	if got := wst.reason(copied.failed[reuse], copied.complaints[reuse]); got != "github_actions_models::common: msg=\"docker action invalid in reusable workflow `uses`\"" {
		t.Errorf("the refused workflow: %q", got)
	}
}
