package core

import (
	"fmt"
	"math"
	"strings"
)

// CVSSBaseScore computes the base score of a CVSS vector of one of the versions secgate scores: 3.0, 3.1 and
// 4.0. It is used for advisory sources that publish only a vector (RustSec).
//
// A vector of another version (2.0 among them) and a vector that is not well-formed are an error: the caller
// then chooses a deliberate fallback instead of a guessed number.
func CVSSBaseScore(vector string) (float64, error) {
	switch v := strings.TrimSpace(vector); {
	case strings.HasPrefix(v, "CVSS:3.0/"), strings.HasPrefix(v, "CVSS:3.1/"):
		return CVSS3BaseScore(v)
	case strings.HasPrefix(v, "CVSS:4.0/"):
		return CVSS4BaseScore(v)
	}
	if len(vector) > maxCVSS4Vector {
		return 0, fmt.Errorf("not a CVSS vector of a version that is scored here (3.0, 3.1, 4.0): %d characters", len(vector))
	}
	return 0, fmt.Errorf("not a CVSS vector of a version that is scored here (3.0, 3.1, 4.0): %q", vector)
}

// CVSS3BaseScore computes the base score of a CVSS v3.0 or v3.1 vector such as
// "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", following the specification's formulas.
//
// Vectors of other CVSS versions are an error: the caller then chooses a deliberate fallback instead of a
// guessed number.
func CVSS3BaseScore(vector string) (float64, error) {
	parts := strings.Split(strings.TrimSpace(vector), "/")
	if len(parts) < 9 || (parts[0] != "CVSS:3.0" && parts[0] != "CVSS:3.1") {
		return 0, fmt.Errorf("not a CVSS v3 vector: %q", vector)
	}
	metrics := make(map[string]string, 8)
	for _, p := range parts[1:] {
		k, v, ok := strings.Cut(p, ":")
		if !ok || k == "" || v == "" {
			return 0, fmt.Errorf("malformed CVSS metric %q in %q", p, vector)
		}
		if _, dup := metrics[k]; dup {
			return 0, fmt.Errorf("CVSS metric %s repeated in %q", k, vector)
		}
		metrics[k] = v
	}
	pick := func(metric string, table map[string]float64) (float64, error) {
		v, ok := metrics[metric]
		if !ok {
			return 0, fmt.Errorf("CVSS metric %s missing in %q", metric, vector)
		}
		w, ok := table[v]
		if !ok {
			return 0, fmt.Errorf("CVSS metric %s has unknown value %q", metric, v)
		}
		return w, nil
	}

	scope, ok := metrics["S"]
	if !ok || (scope != "U" && scope != "C") {
		return 0, fmt.Errorf("CVSS scope missing or unknown in %q", vector)
	}
	changed := scope == "C"

	av, err := pick("AV", map[string]float64{"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2})
	if err != nil {
		return 0, err
	}
	ac, err := pick("AC", map[string]float64{"L": 0.77, "H": 0.44})
	if err != nil {
		return 0, err
	}
	prTable := map[string]float64{"N": 0.85, "L": 0.62, "H": 0.27}
	if changed {
		prTable = map[string]float64{"N": 0.85, "L": 0.68, "H": 0.5}
	}
	pr, err := pick("PR", prTable)
	if err != nil {
		return 0, err
	}
	ui, err := pick("UI", map[string]float64{"N": 0.85, "R": 0.62})
	if err != nil {
		return 0, err
	}
	cia := map[string]float64{"H": 0.56, "L": 0.22, "N": 0}
	c, err := pick("C", cia)
	if err != nil {
		return 0, err
	}
	i, err := pick("I", cia)
	if err != nil {
		return 0, err
	}
	a, err := pick("A", cia)
	if err != nil {
		return 0, err
	}

	iss := 1 - (1-c)*(1-i)*(1-a)
	var impact float64
	if changed {
		impact = 7.52*(iss-0.029) - 3.25*math.Pow(iss-0.02, 15)
	} else {
		impact = 6.42 * iss
	}
	if impact <= 0 {
		return 0, nil
	}
	exploitability := 8.22 * av * ac * pr * ui
	if changed {
		return roundUp1(math.Min(1.08*(impact+exploitability), 10)), nil
	}
	return roundUp1(math.Min(impact+exploitability, 10)), nil
}

// roundUp1 is the specification's "Roundup": the smallest number with one decimal that is not below the input,
// computed on integers so that floating-point noise (4.000000001) does not round a score up by mistake.
func roundUp1(x float64) float64 {
	n := int64(math.Round(x * 100000))
	if n%10000 == 0 {
		return float64(n) / 100000
	}
	return (math.Floor(float64(n)/10000) + 1) / 10
}
