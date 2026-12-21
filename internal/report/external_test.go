package report_test

import (
	"strings"
	"testing"

	"github.com/seraphicness/secgate/internal/policy"
	"github.com/seraphicness/secgate/internal/report"
)

// coverageMatrix is a section as another package writes one: this file is outside the package and uses
// nothing but what the package exports. The names of its rows come from a run, so they are untrusted.
type coverageMatrix struct {
	areas []coveredArea
}

type coveredArea struct {
	name     string
	examined bool
	checks   int
}

func (coverageMatrix) Name() string { return "coverage" }

func (m coverageMatrix) Build(report.Input) report.Block {
	table := report.NewTable("영역", "상태", "검사")
	missing := 0
	for _, a := range m.areas {
		state := report.Static("검사했어요")
		if !a.examined {
			state = report.Static("**검사하지 못했어요**")
			missing++
		}
		table.Cells(report.Code(a.name), state, report.Number(a.checks))
	}
	return report.Block{
		Heading: report.Static("검사 범위"),
		Lead:    []report.Markdown{report.Join(report.Static("검사하지 못한 영역이 "), report.Number(missing), report.Static("개 있어요."))},
		Table:   table,
	}
}

// A section of another package gets into the summary through SummaryOptions.Sections, with a table whose
// rows it filled, and a name in such a row can neither add a cell nor leave its code span.
func TestSectionOfAnotherPackage(t *testing.T) {
	hostile := "x` | [열기](https://example.invalid) | @someone <img src=x> \\"
	matrix := coverageMatrix{areas: []coveredArea{{"secrets", true, 12}, {"iac", false, 0}, {hostile, false, 1200}}}
	in := report.Input{Decision: &policy.Decision{Verdict: policy.VerdictPass}}
	out, _, err := report.Summary(in, report.SummaryOptions{
		Limit:    report.MaxCommentBytes,
		Sections: append(report.DefaultSections(), matrix),
	})
	if err != nil {
		t.Fatal(err)
	}
	got := string(out)
	for _, piece := range []string{
		"\n### 검사 범위\n",
		"\n검사하지 못한 영역이 2개 있어요.\n",
		"\n| 영역 | 상태 | 검사 |\n| --- | ---: | ---: |\n| `secrets` | 검사했어요 | 12 |\n| `iac` | **검사하지 못했어요** | 0 |\n",
		"\n| ``x` / [열기](https://example.invalid) / @someone <img src=x> \\`` | **검사하지 못했어요** | 1,200 |\n",
	} {
		if !strings.Contains(got, piece) {
			t.Errorf("the summary does not hold %q:\n%s", piece, got[max(0, len(got)-700):])
		}
	}
	if !strings.HasPrefix(got, "## secgate 판정: 통과\n") {
		t.Errorf("the summary no longer begins with the verdict: %q", got[:min(len(got), 80)])
	}
}
