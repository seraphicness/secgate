package coverage

import (
	"errors"
	"fmt"
	"strings"
)

// Ref names one control of one standard. Its text form is "<standard>:<id>", the form of an entry of
// engine.CheckSpec.Controls and of an attestation. The standard ends at the first colon; a control id may
// hold colons of its own ("api-top10-2023:API1:2023").
type Ref struct {
	Standard string
	Control  string
}

func (r Ref) String() string { return r.Standard + ":" + r.Control }

// ParseRef reads "<standard>:<id>" exactly as written: no space is trimmed, no case is folded, and nothing
// that could stand for more than one control (a wildcard, a chapter) is a reference.
func ParseRef(text string) (Ref, error) {
	standard, control, ok := strings.Cut(text, ":")
	switch {
	case text == "":
		return Ref{}, errors.New("항목 이름이 비어 있어요")
	case len(text) > 2*maxIDBytes+1:
		return Ref{}, errors.New("항목 이름이 너무 길어요")
	case strings.TrimSpace(text) != text || strings.ContainsAny(text, " \t\r\n"):
		return Ref{}, fmt.Errorf("항목 이름 %q 에 공백이 있어요", text)
	case strings.ContainsAny(text, "*?"):
		return Ref{}, fmt.Errorf("항목 이름 %q 에 * 나 ? 를 쓸 수 없어요. 항목을 하나씩 적어 주세요", text)
	case !ok || !standardIDPattern.MatchString(standard) || !controlIDPattern.MatchString(control):
		return Ref{}, fmt.Errorf("항목 이름 %q 가 <기준>:<항목> 형태가 아니에요 (예: asvs-5.0:1.2.3)", text)
	}
	return Ref{Standard: standard, Control: control}, nil
}

// ParseControl reads one entry of engine.CheckSpec.Controls: a reference, with one trailing "~" when the check
// is only partial evidence for the control.
func ParseControl(entry string) (ref Ref, partial bool, err error) {
	text, partial := strings.CutSuffix(entry, "~")
	ref, err = ParseRef(text)
	if err != nil {
		return Ref{}, false, err
	}
	return ref, partial, nil
}

// Selection is one entry of coverage.standards, resolved: a standard and the controls of it that are asked for.
type Selection struct {
	// Selector is the entry as the configuration has it.
	Selector string
	Standard *Standard
	// Level is the level the selector names; "" selects every control.
	Level string
	// Controls are the selected controls, in the order of the standard.
	Controls []*Control
}

// Select resolves the entries of coverage.standards against the catalogue.
//
// An entry is "<standard>" — every control of the standard — or "<standard>@<level>" — the controls of that
// level and of every lower one (levels are cumulative: who asks for ASVS level 2 asks for level 1 too).
//
// Everything else is an error, and all errors are reported together: an unknown standard, a level the standard
// does not have, a level for a standard without levels, a standard named twice, space or other case. A
// selector that matched nothing would otherwise read as "nothing is required".
func Select(cat *Catalogue, selectors []string) ([]Selection, error) {
	var out []Selection
	var problems []string
	seen := map[string]bool{}
	for i, selector := range selectors {
		at := fmt.Sprintf("coverage.standards[%d]", i)
		id, level, hasLevel := strings.Cut(selector, "@")
		std, ok := cat.Standard(id)
		switch {
		case selector == "":
			problems = append(problems, at+": 빈 이름이에요")
			continue
		case !ok:
			problems = append(problems, fmt.Sprintf("%s: %q 는 모르는 기준이에요 (쓸 수 있는 기준: %s)", at, id, strings.Join(cat.IDs(), ", ")))
			continue
		case seen[id]:
			problems = append(problems, fmt.Sprintf("%s: 기준 %s 가 두 번 적혀 있어요. 한 번만, 단계도 하나만 적어 주세요", at, id))
			continue
		}
		seen[id] = true
		rank := len(std.Levels) - 1
		if hasLevel {
			switch {
			case len(std.Levels) == 0:
				problems = append(problems, fmt.Sprintf("%s: 기준 %s 에는 단계가 없어요. @%s 를 빼 주세요", at, id, level))
				continue
			case std.levelRank(level) < 0:
				problems = append(problems, fmt.Sprintf("%s: %q 는 기준 %s 의 단계가 아니에요 (쓸 수 있는 단계: %s)", at, level, id, strings.Join(std.Levels, ", ")))
				continue
			}
			rank = std.levelRank(level)
		}
		sel := Selection{Selector: selector, Standard: std, Level: level}
		for j := range std.Controls {
			c := &std.Controls[j]
			if len(std.Levels) == 0 || std.levelRank(c.Level) <= rank {
				sel.Controls = append(sel.Controls, c)
			}
		}
		if len(sel.Controls) == 0 {
			problems = append(problems, fmt.Sprintf("%s: %q 가 고르는 항목이 하나도 없어요", at, selector))
			continue
		}
		out = append(out, sel)
	}
	if len(problems) > 0 {
		return nil, fmt.Errorf("설정의 coverage.standards 에 문제가 %d개 있어요: %s", len(problems), joinBounded(problems, maxListedProblems))
	}
	return out, nil
}

// maxListedProblems bounds how many problems one error message spells out; the count is always exact.
const maxListedProblems = 20

// joinBounded joins at most max items and says how many were left unsaid.
func joinBounded(items []string, max int) string {
	if len(items) <= max {
		return strings.Join(items, "; ")
	}
	return fmt.Sprintf("%s; … 외 %d개", strings.Join(items[:max], "; "), len(items)-max)
}
