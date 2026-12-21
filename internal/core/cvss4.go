package core

import (
	"fmt"
	"math"
	"slices"
	"strings"
)

// CVSS4BaseScore computes the base score (CVSS-B) of a CVSS v4.0 vector such as
// "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N".
//
// The threat, environmental and supplemental metrics a vector may carry are checked like the others and then
// left out of the score. What is rated is the weakness itself, the way CVSS3BaseScore rates it: what is known
// about exploits on one day, or what one environment looks like, does not make an advisory milder for
// everybody who reads it.
//
// A vector that is not well-formed is an error: the caller then chooses a deliberate fallback instead of a
// guessed number. The order of the metrics is not held against a vector: FIRST's calculator insists on one
// order, published vectors do not all keep it, and every metric names itself, so nothing is guessed by reading
// them as they come.
func CVSS4BaseScore(vector string) (float64, error) {
	metrics, err := parseCVSS4(vector)
	if err != nil {
		return 0, err
	}
	base := make(cvss4Metrics, len(cvss4Base))
	for _, name := range cvss4Base {
		base[name] = metrics[name]
	}
	return base.score()
}

// cvss4Score computes the score of a CVSS v4.0 vector from every metric it carries (CVSS-BTE). It is the whole
// of the specification's algorithm, of which CVSS4BaseScore uses the part that concerns the base metrics; the
// tests hold it against published scores of vectors of every kind.
func cvss4Score(vector string) (float64, error) {
	metrics, err := parseCVSS4(vector)
	if err != nil {
		return 0, err
	}
	return metrics.score()
}

// maxCVSS4Vector bounds the text that is read as a vector. A well-formed vector with every metric in it has
// 178 characters.
const maxCVSS4Vector = 512

// cvss4Base are the metrics every vector must carry.
var cvss4Base = []string{"AV", "AC", "AT", "PR", "UI", "VC", "VI", "VA", "SC", "SI", "SA"}

// cvss4Values lists every metric of CVSS v4.0 with the values it can take (specification, table 23). "X" is
// "not defined".
var cvss4Values = map[string][]string{
	// base
	"AV": {"N", "A", "L", "P"},
	"AC": {"L", "H"},
	"AT": {"N", "P"},
	"PR": {"N", "L", "H"},
	"UI": {"N", "P", "A"},
	"VC": {"H", "L", "N"},
	"VI": {"H", "L", "N"},
	"VA": {"H", "L", "N"},
	"SC": {"H", "L", "N"},
	"SI": {"H", "L", "N"},
	"SA": {"H", "L", "N"},
	// threat
	"E": {"X", "A", "P", "U"},
	// environmental
	"CR":  {"X", "H", "M", "L"},
	"IR":  {"X", "H", "M", "L"},
	"AR":  {"X", "H", "M", "L"},
	"MAV": {"X", "N", "A", "L", "P"},
	"MAC": {"X", "L", "H"},
	"MAT": {"X", "N", "P"},
	"MPR": {"X", "N", "L", "H"},
	"MUI": {"X", "N", "P", "A"},
	"MVC": {"X", "H", "L", "N"},
	"MVI": {"X", "H", "L", "N"},
	"MVA": {"X", "H", "L", "N"},
	"MSC": {"X", "H", "L", "N"},
	"MSI": {"X", "S", "H", "L", "N"},
	"MSA": {"X", "S", "H", "L", "N"},
	// supplemental
	"S":  {"X", "N", "P"},
	"AU": {"X", "N", "Y"},
	"R":  {"X", "A", "U", "I"},
	"V":  {"X", "D", "C"},
	"RE": {"X", "L", "M", "H"},
	"U":  {"X", "Clear", "Green", "Amber", "Red"},
}

// cvss4Metrics holds the metrics of one vector by name.
type cvss4Metrics map[string]string

func parseCVSS4(vector string) (cvss4Metrics, error) {
	if len(vector) > maxCVSS4Vector {
		return nil, fmt.Errorf("not a CVSS v4.0 vector: %d characters", len(vector))
	}
	parts := strings.Split(strings.TrimSpace(vector), "/")
	if len(parts) <= len(cvss4Base) || parts[0] != "CVSS:4.0" {
		return nil, fmt.Errorf("not a CVSS v4.0 vector: %q", vector)
	}
	metrics := make(cvss4Metrics, len(parts)-1)
	for _, p := range parts[1:] {
		name, value, ok := strings.Cut(p, ":")
		if !ok || name == "" || value == "" {
			return nil, fmt.Errorf("malformed CVSS metric %q in %q", p, vector)
		}
		allowed, known := cvss4Values[name]
		if !known {
			return nil, fmt.Errorf("unknown CVSS metric %s in %q", name, vector)
		}
		if _, dup := metrics[name]; dup {
			return nil, fmt.Errorf("CVSS metric %s repeated in %q", name, vector)
		}
		if !slices.Contains(allowed, value) {
			return nil, fmt.Errorf("CVSS metric %s has unknown value %q", name, value)
		}
		metrics[name] = value
	}
	for _, name := range cvss4Base {
		if _, ok := metrics[name]; !ok {
			return nil, fmt.Errorf("CVSS metric %s missing in %q", name, vector)
		}
	}
	return metrics, nil
}

// value is the value a metric is scored with: the one the environment sets in its place when there is one, and
// the worst case for a threat or requirement metric that is not defined.
func (m cvss4Metrics) value(metric string) string {
	selected, ok := m[metric]
	if !ok {
		selected = "X"
	}
	switch metric {
	case "E":
		if selected == "X" {
			return "A"
		}
	case "CR", "IR", "AR":
		if selected == "X" {
			return "H"
		}
	}
	if modified, ok := m["M"+metric]; ok && modified != "X" {
		return modified
	}
	return selected
}

// macroVector sorts a vector into one of the specification's equivalence classes: six digits, one for each of
// its "EQ" sets.
func (m cvss4Metrics) macroVector() [6]int {
	var eq [6]int
	av, pr, ui := m.value("AV"), m.value("PR"), m.value("UI")
	switch {
	case av == "N" && pr == "N" && ui == "N":
		eq[0] = 0
	case (av == "N" || pr == "N" || ui == "N") && av != "P":
		eq[0] = 1
	default:
		eq[0] = 2
	}
	if !(m.value("AC") == "L" && m.value("AT") == "N") {
		eq[1] = 1
	}
	vc, vi, va := m.value("VC"), m.value("VI"), m.value("VA")
	switch {
	case vc == "H" && vi == "H":
		eq[2] = 0
	case vc == "H" || vi == "H" || va == "H":
		eq[2] = 1
	default:
		eq[2] = 2
	}
	switch {
	case m.value("MSI") == "S" || m.value("MSA") == "S":
		eq[3] = 0
	case m.value("SC") == "H" || m.value("SI") == "H" || m.value("SA") == "H":
		eq[3] = 1
	default:
		eq[3] = 2
	}
	switch m.value("E") {
	case "A":
		eq[4] = 0
	case "P":
		eq[4] = 1
	default:
		eq[4] = 2
	}
	if !((m.value("CR") == "H" && vc == "H") || (m.value("IR") == "H" && vi == "H") || (m.value("AR") == "H" && va == "H")) {
		eq[5] = 1
	}
	return eq
}

func cvss4Key(eq [6]int) string {
	var b [6]byte
	for i, d := range eq {
		b[i] = byte('0' + d)
	}
	return string(b[:])
}

// cvss4Severity gives every value of a metric its place on the scale the specification measures "severity
// distances" on. The numbers are the reference implementation's, to the letter: the arithmetic below repeats
// its floating-point operations one by one, so that a score on the edge between two decimals falls the same way.
// (The reference also places the threat metric on such a scale. Its distance is always zero, because a class
// holds one threat value only, and it is left out here.)
var cvss4Severity = map[string]map[string]float64{
	"AV": {"N": 0.0, "A": 0.1, "L": 0.2, "P": 0.3},
	"PR": {"N": 0.0, "L": 0.1, "H": 0.2},
	"UI": {"N": 0.0, "P": 0.1, "A": 0.2},
	"AC": {"L": 0.0, "H": 0.1},
	"AT": {"N": 0.0, "P": 0.1},
	"VC": {"H": 0.0, "L": 0.1, "N": 0.2},
	"VI": {"H": 0.0, "L": 0.1, "N": 0.2},
	"VA": {"H": 0.0, "L": 0.1, "N": 0.2},
	"SC": {"H": 0.1, "L": 0.2, "N": 0.3},
	"SI": {"S": 0.0, "H": 0.1, "L": 0.2, "N": 0.3},
	"SA": {"S": 0.0, "H": 0.1, "L": 0.2, "N": 0.3},
	"CR": {"H": 0.0, "M": 0.1, "L": 0.2},
	"IR": {"H": 0.0, "M": 0.1, "L": 0.2},
	"AR": {"H": 0.0, "M": 0.1, "L": 0.2},
}

// cvss4Distanced are the metrics a severity distance is taken of, in the order of the reference implementation.
var cvss4Distanced = []string{"AV", "PR", "UI", "AC", "AT", "VC", "VI", "VA", "SC", "SI", "SA", "CR", "IR", "AR"}

// score is the specification's scoring algorithm, as the reference implementation carries it out (see
// cvss4_table.go for where that is).
func (m cvss4Metrics) score() (float64, error) {
	// No impact on any system: the score is zero.
	none := true
	for _, name := range []string{"VC", "VI", "VA", "SC", "SI", "SA"} {
		none = none && m.value(name) == "N"
	}
	if none {
		return 0, nil
	}

	eq := m.macroVector()
	value, ok := cvss4Lookup[cvss4Key(eq)]
	if !ok {
		return 0, fmt.Errorf("CVSS v4.0: no score for the class %s", cvss4Key(eq))
	}

	// The score of the next lower class along each of the five dimensions, where there is one. EQ3 and EQ6
	// are one dimension.
	lower := func(change func(*[6]int)) (float64, bool) {
		next := eq
		change(&next)
		score, ok := cvss4Lookup[cvss4Key(next)]
		return score, ok
	}
	lower1, has1 := lower(func(e *[6]int) { e[0]++ })
	lower2, has2 := lower(func(e *[6]int) { e[1]++ })
	var lower36 float64
	var has36 bool
	switch {
	case eq[2] == 1 && eq[5] == 1, eq[2] == 0 && eq[5] == 1:
		lower36, has36 = lower(func(e *[6]int) { e[2]++ })
	case eq[2] == 1 && eq[5] == 0:
		lower36, has36 = lower(func(e *[6]int) { e[5]++ })
	case eq[2] == 0 && eq[5] == 0:
		// Two ways down: the one with the higher score counts.
		left, hasLeft := lower(func(e *[6]int) { e[5]++ })
		right, hasRight := lower(func(e *[6]int) { e[2]++ })
		lower36, has36 = math.Max(left, right), hasLeft && hasRight
	default:
		lower36, has36 = lower(func(e *[6]int) { e[2]++; e[5]++ })
	}
	lower4, has4 := lower(func(e *[6]int) { e[3]++ })
	_, has5 := lower(func(e *[6]int) { e[4]++ })

	// How far the vector lies below the highest vectors of its class: the first of them that it is nowhere
	// above is the one it is measured from.
	var distance map[string]float64
	for _, max := range cvss4Highest(eq) {
		d := make(map[string]float64, len(cvss4Distanced))
		fits := true
		for _, name := range cvss4Distanced {
			d[name] = cvss4Severity[name][m.value(name)] - cvss4Severity[name][max[name]]
			fits = fits && !(d[name] < 0)
		}
		if fits {
			distance = d
			break
		}
	}
	if distance == nil {
		return 0, fmt.Errorf("CVSS v4.0: no highest vector of the class %s to measure from", cvss4Key(eq))
	}
	distance1 := distance["AV"] + distance["PR"] + distance["UI"]
	distance2 := distance["AC"] + distance["AT"]
	distance36 := distance["VC"] + distance["VI"] + distance["VA"] + distance["CR"] + distance["IR"] + distance["AR"]
	distance4 := distance["SC"] + distance["SI"] + distance["SA"]

	// Each dimension takes the vector down by the share of the class's depth that the vector has gone, of
	// the difference to the next lower class. The conversions keep a compiler from fusing a product with the
	// sum that follows, which would round differently on some processors.
	const step float64 = 0.1
	var sum float64
	n := 0
	if has1 {
		n++
		sum += float64((value - lower1) * (distance1 / (float64(cvss4Depth1[eq[0]]) * step)))
	}
	if has2 {
		n++
		sum += float64((value - lower2) * (distance2 / (float64(cvss4Depth2[eq[1]]) * step)))
	}
	if has36 {
		n++
		sum += float64((value - lower36) * (distance36 / (float64(cvss4Depth36[eq[2]][eq[5]]) * step)))
	}
	if has4 {
		n++
		sum += float64((value - lower4) * (distance4 / (float64(cvss4Depth4[eq[3]]) * step)))
	}
	if has5 {
		// The threat dimension has no depth: it counts as a dimension and takes nothing off.
		n++
	}
	if n > 0 {
		value -= sum / float64(n)
	}
	if value < 0 {
		value = 0
	}
	if value > 10 {
		value = 10
	}
	return math.Round((value+cvss4Nudge)*10) / 10, nil
}

// cvss4Nudge is added before a score is rounded to one decimal, as the reference implementation does: a score
// that is exactly halfway between two decimals in the specification's arithmetic (8.6 - 7.15, say) comes out a
// hair below it in binary floating point and would be rounded down instead of up.
const cvss4Nudge = 1e-6

// The depth of each class along a dimension: the severity distance, in steps, between its highest and its
// lowest vector, plus one.
var (
	cvss4Depth1  = [3]int{1, 4, 5}
	cvss4Depth2  = [2]int{1, 2}
	cvss4Depth36 = [3][2]int{{7, 6}, {8, 8}, {0, 10}}
	cvss4Depth4  = [3]int{6, 5, 4}
)

// The highest vectors of each class, one list for every digit of a dimension. A class with several has no single
// worst vector: none of them is above another in every metric.
var (
	cvss4Highest1 = [3][]string{
		{"AV:N/PR:N/UI:N/"},
		{"AV:A/PR:N/UI:N/", "AV:N/PR:L/UI:N/", "AV:N/PR:N/UI:P/"},
		{"AV:P/PR:N/UI:N/", "AV:A/PR:L/UI:P/"},
	}
	cvss4Highest2 = [2][]string{
		{"AC:L/AT:N/"},
		{"AC:H/AT:N/", "AC:L/AT:P/"},
	}
	cvss4Highest36 = [3][2][]string{
		{
			{"VC:H/VI:H/VA:H/CR:H/IR:H/AR:H/"},
			{"VC:H/VI:H/VA:L/CR:M/IR:M/AR:H/", "VC:H/VI:H/VA:H/CR:M/IR:M/AR:M/"},
		},
		{
			{"VC:L/VI:H/VA:H/CR:H/IR:H/AR:H/", "VC:H/VI:L/VA:H/CR:H/IR:H/AR:H/"},
			{"VC:L/VI:H/VA:L/CR:H/IR:M/AR:H/", "VC:L/VI:H/VA:H/CR:H/IR:M/AR:M/", "VC:H/VI:L/VA:H/CR:M/IR:H/AR:M/", "VC:H/VI:L/VA:L/CR:M/IR:H/AR:H/", "VC:L/VI:L/VA:H/CR:H/IR:H/AR:M/"},
		},
		{
			nil,
			{"VC:L/VI:L/VA:L/CR:H/IR:H/AR:H/"},
		},
	}
	cvss4Highest4 = [3][]string{
		{"SC:H/SI:S/SA:S/"},
		{"SC:H/SI:H/SA:H/"},
		{"SC:L/SI:L/SA:L/"},
	}
)

// cvss4Highest lists the highest vectors of a class, in the order the reference implementation tries them. The
// threat metric has no part in a severity distance and is left out.
func cvss4Highest(eq [6]int) []map[string]string {
	var out []map[string]string
	for _, a := range cvss4Highest1[eq[0]] {
		for _, b := range cvss4Highest2[eq[1]] {
			for _, c := range cvss4Highest36[eq[2]][eq[5]] {
				for _, d := range cvss4Highest4[eq[3]] {
					max := make(map[string]string, len(cvss4Distanced))
					for _, part := range strings.Split(a+b+c+d, "/") {
						if name, value, ok := strings.Cut(part, ":"); ok {
							max[name] = value
						}
					}
					out = append(out, max)
				}
			}
		}
	}
	return out
}
