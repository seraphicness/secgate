package core

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// Every score expected in this file is a published one, taken from the test vectors of Red Hat's "cvss" library
// (github.com/RedHatProductSecurity/cvss, tests/vectors_*4 at commit 2f149099257ae06b98cef252efc440bddafe61e5):
// all 104,976 combinations of base metrics, and 475,000 vectors with threat, environmental and supplemental
// metrics. None was computed with the code under test. TestCVSS4ReferenceVectors compares with all of them when
// it is given those files; TestCVSS4EveryBaseVector holds every base score to them through a digest.

func TestCVSS4BaseScore(t *testing.T) {
	cases := map[string]float64{
		"CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H": 10.0,
		"CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N/SC:N/SI:N/SA:N": 0.0,
		"CVSS:4.0/AV:P/AC:H/AT:P/PR:H/UI:A/VC:N/VI:N/VA:N/SC:N/SI:N/SA:N": 0.0,
		"CVSS:4.0/AV:P/AC:H/AT:P/PR:H/UI:A/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H": 7.3,
		"CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N": 9.3,
		"CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N": 8.7,
		"CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:H/SC:N/SI:N/SA:N": 8.7,
		"CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N": 8.7,
		"CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:L/VI:L/VA:N/SC:N/SI:N/SA:N": 6.9,
		"CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:L/VA:N/SC:N/SI:N/SA:N": 6.9,
		"CVSS:4.0/AV:N/AC:H/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N": 9.2,
		"CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N": 9.2,
		"CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:P/VC:N/VI:N/VA:N/SC:L/SI:L/SA:N": 5.3,
		"CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:A/VC:N/VI:N/VA:N/SC:L/SI:L/SA:N": 5.1,
		"CVSS:4.0/AV:L/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N": 8.5,
		"CVSS:4.0/AV:L/AC:L/AT:N/PR:N/UI:P/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N": 8.5,
		"CVSS:4.0/AV:L/AC:L/AT:N/PR:L/UI:N/VC:N/VI:N/VA:H/SC:N/SI:N/SA:N": 6.8,
		"CVSS:4.0/AV:A/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N": 8.7,
		"CVSS:4.0/AV:P/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N": 7.0,
		"CVSS:4.0/AV:N/AC:L/AT:N/PR:H/UI:N/VC:L/VI:L/VA:L/SC:N/SI:N/SA:N": 5.1,
		"CVSS:4.0/AV:L/AC:H/AT:P/PR:H/UI:A/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N": 1.0,
		"CVSS:4.0/AV:P/AC:H/AT:P/PR:H/UI:A/VC:N/VI:N/VA:L/SC:N/SI:N/SA:N": 1.0,
		"CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N/SC:H/SI:H/SA:H": 7.9,
		"CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N/SC:N/SI:N/SA:L": 6.9,
		"CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:P/VC:H/VI:L/VA:N/SC:H/SI:H/SA:H": 8.6,
		"CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:N/VC:H/VI:L/VA:H/SC:H/SI:N/SA:N": 9.0,
		"CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:N/VC:H/VI:N/VA:N/SC:H/SI:N/SA:N": 8.9,
		"CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:A/VC:H/VI:L/VA:L/SC:L/SI:L/SA:L": 7.0,
		"CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:L/VI:L/VA:L/SC:L/SI:L/SA:L": 6.9,
		"CVSS:4.0/AV:N/AC:L/AT:P/PR:H/UI:A/VC:L/VI:L/VA:L/SC:H/SI:N/SA:N": 4.0,
		"CVSS:4.0/AV:A/AC:L/AT:P/PR:L/UI:P/VC:L/VI:L/VA:L/SC:L/SI:L/SA:L": 1.0,
	}
	for vector, want := range cases {
		got, err := CVSS4BaseScore(vector)
		if err != nil || got != want {
			t.Errorf("CVSS4BaseScore(%q) = %v, %v; want %v", vector, got, err, want)
		}
		// A vector of base metrics alone has one score, whichever way it is asked for.
		if got, err := cvss4Score(vector); err != nil || got != want {
			t.Errorf("cvss4Score(%q) = %v, %v; want %v", vector, got, err, want)
		}
	}

	// The base score is the score of the base metrics: what a vector says about threat, environment and the
	// rest is left out, in whatever order the metrics come, and white space around the vector is not held
	// against it.
	const plain = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"
	if cases[plain] != 9.3 {
		t.Fatalf("the table above no longer holds %s", plain)
	}
	for _, vector := range []string{
		plain + "/E:U",
		plain + "/E:P/CR:L/IR:L/AR:L",
		plain + "/MAV:P/MAC:H/MAT:P/MPR:H/MUI:A/MVC:N/MVI:N/MVA:N/MSC:N/MSI:N/MSA:N",
		plain + "/MSI:S/MSA:S",
		plain + "/S:P/AU:Y/R:I/V:C/RE:H/U:Red",
		plain + "/E:X/CR:X/IR:X/AR:X/MAV:X/MAC:X/MAT:X/MPR:X/MUI:X/MVC:X/MVI:X/MVA:X/MSC:X/MSI:X/MSA:X/S:X/AU:X/R:X/V:X/RE:X/U:X",
		"CVSS:4.0/SA:N/SI:N/SC:N/VA:H/VI:H/VC:H/UI:N/PR:N/AT:N/AC:L/AV:N",
		"CVSS:4.0/E:U/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
		"  " + plain + "\n",
		"\t" + plain + "/E:U \r\n",
	} {
		got, err := CVSS4BaseScore(vector)
		if err != nil || got != 9.3 {
			t.Errorf("CVSS4BaseScore(%q) = %v, %v; want 9.3, the score of its base metrics", vector, got, err)
		}
	}
	// Published vectors that carry everything: the base score is the published score of their base metrics,
	// and not the score of the whole vector, which is lower for some and higher for others.
	for _, c := range []struct {
		vector      string
		base, whole float64
	}{
		{"CVSS:4.0/AV:P/AC:H/AT:N/PR:N/UI:A/VC:L/VI:H/VA:L/SC:H/SI:L/SA:L/S:N/AU:Y/R:I/V:D/RE:H/U:Green/MAV:L/MAC:H/MAT:N/MPR:H/MUI:A/MVC:N/MVI:H/MVA:H/MSC:N/MSI:L/MSA:L/CR:L/IR:H/AR:M/E:U", 5.9, 0.5},
		{"CVSS:4.0/AV:P/AC:L/AT:P/PR:L/UI:N/VC:N/VI:N/VA:H/SC:L/SI:H/SA:N/S:N/AU:Y/R:U/V:C/RE:L/U:Red/MAV:P/MAC:L/MAT:P/MPR:L/MUI:A/MVC:L/MVI:L/MVA:L/MSC:N/MSI:L/MSA:N/CR:H/IR:H/AR:M/E:P", 5.7, 0.3},
		{"CVSS:4.0/AV:L/AC:L/AT:N/PR:H/UI:N/VC:N/VI:N/VA:L/SC:H/SI:H/SA:H/S:P/AU:Y/R:I/V:D/RE:H/U:Amber/MAV:N/MAC:L/MAT:P/MPR:N/MUI:N/MVC:L/MVI:N/MVA:H/MSC:H/MSI:H/MSA:L/CR:H/IR:M/AR:H/E:A", 6.2, 9.1},
		{"CVSS:4.0/AV:A/AC:H/AT:P/PR:L/UI:N/VC:H/VI:N/VA:L/SC:L/SI:L/SA:N/S:P/AU:N/R:A/V:C/RE:H/U:Green/MAV:A/MAC:H/MAT:N/MPR:N/MUI:N/MVC:L/MVI:N/MVA:L/MSC:L/MSI:L/MSA:H/CR:M/IR:M/AR:H/E:P", 5.9, 2.4},
		{"CVSS:4.0/AV:A/AC:L/AT:P/PR:N/UI:A/VC:L/VI:H/VA:L/SC:H/SI:N/SA:N/S:P/AU:Y/R:A/V:D/RE:L/U:Green/MAV:A/MAC:L/MAT:P/MPR:H/MUI:P/MVC:L/MVI:L/MVA:L/MSC:N/MSI:N/MSA:L/CR:L/IR:L/AR:M/E:A", 6.9, 1.0},
		{"CVSS:4.0/AV:A/AC:L/AT:N/PR:N/UI:A/VC:N/VI:N/VA:L/SC:L/SI:N/SA:H/S:N/AU:N/R:I/V:C/RE:H/U:Red/MAV:N/MAC:H/MAT:N/MPR:L/MUI:N/MVC:L/MVI:H/MVA:L/MSC:L/MSI:S/MSA:S/CR:M/IR:M/AR:H/E:P", 6.1, 6.6},
		{"CVSS:4.0/AV:N/AC:H/AT:N/PR:H/UI:A/VC:L/VI:N/VA:H/SC:H/SI:L/SA:N/S:N/AU:N/R:A/V:C/RE:M/U:Green/MAV:A/MAC:H/MAT:P/MPR:L/MUI:A/MVC:L/MVI:N/MVA:H/MSC:H/MSI:N/MSA:N/CR:H/IR:H/AR:H/E:A", 6.9, 5.6},
		{"CVSS:4.0/AV:L/AC:H/AT:P/PR:N/UI:N/VC:H/VI:L/VA:N/SC:H/SI:H/SA:N/S:P/AU:N/R:A/V:D/RE:M/U:Amber/MAV:A/MAC:L/MAT:P/MPR:N/MUI:A/MVC:N/MVI:L/MVA:L/MSC:H/MSI:H/MSA:S/CR:M/IR:H/AR:M/E:U", 7.1, 2.5},
		{"CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:A/VC:H/VI:N/VA:H/SC:N/SI:L/SA:N/S:P/AU:N/R:U/V:D/RE:M/U:Amber/MAV:P/MAC:H/MAT:N/MPR:H/MUI:P/MVC:N/MVI:N/MVA:H/MSC:H/MSI:H/MSA:H/CR:M/IR:M/AR:M/E:A", 5.9, 4.7},
		{"CVSS:4.0/AV:P/AC:L/AT:N/PR:H/UI:N/VC:N/VI:N/VA:H/SC:L/SI:H/SA:H/S:P/AU:Y/R:U/V:C/RE:L/U:Red/MAV:A/MAC:H/MAT:N/MPR:L/MUI:A/MVC:N/MVI:H/MVA:L/MSC:N/MSI:N/MSA:N/CR:H/IR:M/AR:M/E:P", 7.0, 0.7},
		{"CVSS:4.0/AV:P/AC:H/AT:P/PR:N/UI:P/VC:N/VI:H/VA:H/SC:L/SI:L/SA:N/S:N/AU:N/R:I/V:D/RE:H/U:Green/MAV:L/MAC:H/MAT:N/MPR:H/MUI:N/MVC:L/MVI:N/MVA:L/MSC:H/MSI:H/MSA:H/CR:L/IR:L/AR:M/E:A", 4.4, 5.0},
	} {
		if got, err := CVSS4BaseScore(c.vector); err != nil || got != c.base {
			t.Errorf("CVSS4BaseScore(%q) = %v, %v; want %v", c.vector, got, err, c.base)
		}
		if got, err := cvss4Score(c.vector); err != nil || got != c.whole {
			t.Errorf("cvss4Score(%q) = %v, %v; want %v", c.vector, got, err, c.whole)
		}
		if c.base == c.whole {
			t.Errorf("%q does not tell the two scores apart", c.vector)
		}
	}
}

// TestCVSSBaseScore: a vector is scored by the rules of the version it names, and no other version is guessed at.
func TestCVSSBaseScore(t *testing.T) {
	for vector, want := range map[string]float64{
		"CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H":                       10.0,
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H":                       9.8,
		"CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N":                       1.8,
		" CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N\n":                    0.0,
		"CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N":    9.3,
		"CVSS:4.0/AV:L/AC:H/AT:P/PR:H/UI:A/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N":    1.0,
		"\tCVSS:4.0/AV:L/AC:L/AT:P/PR:L/UI:N/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N ": 2.0,
	} {
		got, err := CVSSBaseScore(vector)
		if err != nil || got != want {
			t.Errorf("CVSSBaseScore(%q) = %v, %v; want %v", vector, got, err, want)
		}
	}
	for _, vector := range []string{
		"",
		"9.8",
		"AV:N/AC:L/Au:N/C:P/I:P/A:P",
		"CVSS:2.0/AV:N/AC:L/Au:N/C:P/I:P/A:P",
		"CVSS:3.2/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
		"CVSS:4.1/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
		"CVSS:5.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
		"cvss:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
		"CVSS:3.1",
		"CVSS:4.0",
		// the metrics of one version under the name of the other
		"CVSS:4.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
		"CVSS:3.1/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
		"CVSS:3.1/AV:X/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
		"CVSS:4.0/AV:X/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
		strings.Repeat("x", 5000),
	} {
		got, err := CVSSBaseScore(vector)
		if err == nil {
			t.Errorf("CVSSBaseScore(%q) = %v; want an error", vector, got)
		} else if len(err.Error()) > 1000 {
			t.Errorf("the error for a vector of %d characters has %d", len(vector), len(err.Error()))
		}
	}
}

func TestCVSS4Score(t *testing.T) {
	for vector, want := range map[string]float64{
		"CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N/SC:N/SI:N/SA:N/E:A":                                                                                                                0.0,
		"CVSS:4.0/AV:P/AC:H/AT:P/PR:H/UI:A/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H/E:A":                                                                                                                7.3,
		"CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N/SC:N/SI:N/SA:N/E:P":                                                                                                                0.0,
		"CVSS:4.0/AV:P/AC:H/AT:P/PR:H/UI:A/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H/E:P":                                                                                                                5.9,
		"CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N/SC:N/SI:N/SA:N/E:U":                                                                                                                0.0,
		"CVSS:4.0/AV:P/AC:H/AT:P/PR:H/UI:A/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H/E:U":                                                                                                                4.1,
		"CVSS:4.0/AV:P/AC:H/AT:P/PR:H/UI:A/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H/CR:H/IR:H/AR:H":                                                                                                     7.3,
		"CVSS:4.0/AV:P/AC:H/AT:P/PR:H/UI:A/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H/CR:H/IR:M/AR:H":                                                                                                     7.2,
		"CVSS:4.0/AV:P/AC:H/AT:P/PR:H/UI:A/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H/CR:H/IR:L/AR:H":                                                                                                     7.2,
		"CVSS:4.0/AV:P/AC:H/AT:P/PR:H/UI:A/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H/CR:M/IR:H/AR:H":                                                                                                     7.2,
		"CVSS:4.0/AV:P/AC:H/AT:P/PR:H/UI:A/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H/CR:M/IR:M/AR:H":                                                                                                     7.2,
		"CVSS:4.0/AV:P/AC:H/AT:P/PR:H/UI:A/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H/CR:M/IR:L/AR:H":                                                                                                     7.1,
		"CVSS:4.0/AV:P/AC:H/AT:P/PR:H/UI:A/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H/CR:L/IR:H/AR:H":                                                                                                     7.2,
		"CVSS:4.0/AV:P/AC:H/AT:P/PR:H/UI:A/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H/CR:L/IR:M/AR:H":                                                                                                     7.1,
		"CVSS:4.0/AV:P/AC:H/AT:P/PR:H/UI:A/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H/CR:L/IR:L/AR:H":                                                                                                     7.1,
		"CVSS:4.0/AV:P/AC:H/AT:P/PR:H/UI:A/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H/S:N/AU:N/R:A/V:D/RE:L/U:Clear":                                                                                      7.3,
		"CVSS:4.0/AV:P/AC:H/AT:P/PR:H/UI:A/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H/S:N/AU:Y/R:I/V:D/RE:M/U:Green":                                                                                      7.3,
		"CVSS:4.0/AV:P/AC:H/AT:P/PR:H/UI:A/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H/S:P/AU:Y/R:U/V:D/RE:H/U:Amber":                                                                                      7.3,
		"CVSS:4.0/AV:P/AC:H/AT:P/PR:H/UI:A/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H/MAV:N/MAC:L/MAT:N/MPR:N/MUI:N/MVC:H/MVI:H/MVA:H/MSC:H/MSI:L/MSA:S":                                                  10.0,
		"CVSS:4.0/AV:P/AC:H/AT:P/PR:H/UI:A/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H/MAV:N/MAC:L/MAT:P/MPR:H/MUI:N/MVC:L/MVI:H/MVA:N/MSC:N/MSI:L/MSA:S":                                                  8.5,
		"CVSS:4.0/AV:P/AC:H/AT:P/PR:H/UI:A/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H/MAV:N/MAC:H/MAT:P/MPR:L/MUI:N/MVC:N/MVI:L/MVA:N/MSC:L/MSI:L/MSA:S":                                                  6.9,
		"CVSS:4.0/AV:P/AC:H/AT:P/PR:H/UI:A/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H/MAV:A/MAC:L/MAT:P/MPR:N/MUI:P/MVC:H/MVI:N/MVA:N/MSC:H/MSI:L/MSA:S":                                                  8.6,
		"CVSS:4.0/AV:P/AC:H/AT:P/PR:H/UI:A/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H/MAV:A/MAC:H/MAT:N/MPR:H/MUI:P/MVC:N/MVI:H/MVA:L/MSC:N/MSI:L/MSA:S":                                                  7.0,
		"CVSS:4.0/AV:P/AC:H/AT:P/PR:H/UI:A/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H/MAV:L/MAC:L/MAT:N/MPR:L/MUI:A/MVC:H/MVI:L/MVA:L/MSC:L/MSI:L/MSA:S":                                                  8.3,
		"CVSS:4.0/AV:P/AC:H/AT:P/PR:H/UI:A/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H/MAV:L/MAC:H/MAT:N/MPR:N/MUI:A/MVC:L/MVI:N/MVA:L/MSC:H/MSI:L/MSA:S":                                                  6.5,
		"CVSS:4.0/AV:P/AC:H/AT:P/PR:H/UI:A/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H/MAV:P/MAC:L/MAT:N/MPR:N/MUI:N/MVC:H/MVI:H/MVA:H/MSC:N/MSI:L/MSA:S":                                                  9.2,
		"CVSS:4.0/AV:P/AC:H/AT:P/PR:H/UI:A/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H/MAV:P/MAC:L/MAT:P/MPR:H/MUI:N/MVC:L/MVI:L/MVA:H/MSC:L/MSI:L/MSA:S":                                                  7.2,
		"CVSS:4.0/AV:P/AC:H/AT:P/PR:H/UI:A/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H/MAV:P/MAC:H/MAT:P/MPR:L/MUI:N/MVC:N/MVI:N/MVA:H/MSC:H/MSI:L/MSA:S":                                                  7.1,
		"CVSS:4.0/AV:P/AC:H/AT:N/PR:N/UI:A/VC:L/VI:H/VA:L/SC:H/SI:L/SA:L/S:N/AU:Y/R:I/V:D/RE:H/U:Green/MAV:L/MAC:H/MAT:N/MPR:H/MUI:A/MVC:N/MVI:H/MVA:H/MSC:N/MSI:L/MSA:L/CR:L/IR:H/AR:M/E:U": 0.5,
		"CVSS:4.0/AV:P/AC:L/AT:P/PR:L/UI:N/VC:N/VI:N/VA:H/SC:L/SI:H/SA:N/S:N/AU:Y/R:U/V:C/RE:L/U:Red/MAV:P/MAC:L/MAT:P/MPR:L/MUI:A/MVC:L/MVI:L/MVA:L/MSC:N/MSI:L/MSA:N/CR:H/IR:H/AR:M/E:P":   0.3,
		"CVSS:4.0/AV:L/AC:L/AT:N/PR:H/UI:N/VC:N/VI:N/VA:L/SC:H/SI:H/SA:H/S:P/AU:Y/R:I/V:D/RE:H/U:Amber/MAV:N/MAC:L/MAT:P/MPR:N/MUI:N/MVC:L/MVI:N/MVA:H/MSC:H/MSI:H/MSA:L/CR:H/IR:M/AR:H/E:A": 9.1,
		"CVSS:4.0/AV:A/AC:H/AT:P/PR:L/UI:N/VC:H/VI:N/VA:L/SC:L/SI:L/SA:N/S:P/AU:N/R:A/V:C/RE:H/U:Green/MAV:A/MAC:H/MAT:N/MPR:N/MUI:N/MVC:L/MVI:N/MVA:L/MSC:L/MSI:L/MSA:H/CR:M/IR:M/AR:H/E:P": 2.4,
		"CVSS:4.0/AV:A/AC:L/AT:P/PR:N/UI:A/VC:L/VI:H/VA:L/SC:H/SI:N/SA:N/S:P/AU:Y/R:A/V:D/RE:L/U:Green/MAV:A/MAC:L/MAT:P/MPR:H/MUI:P/MVC:L/MVI:L/MVA:L/MSC:N/MSI:N/MSA:L/CR:L/IR:L/AR:M/E:A": 1.0,
		"CVSS:4.0/AV:A/AC:L/AT:N/PR:N/UI:A/VC:N/VI:N/VA:L/SC:L/SI:N/SA:H/S:N/AU:N/R:I/V:C/RE:H/U:Red/MAV:N/MAC:H/MAT:N/MPR:L/MUI:N/MVC:L/MVI:H/MVA:L/MSC:L/MSI:S/MSA:S/CR:M/IR:M/AR:H/E:P":   6.6,
		"CVSS:4.0/AV:N/AC:H/AT:N/PR:H/UI:A/VC:L/VI:N/VA:H/SC:H/SI:L/SA:N/S:N/AU:N/R:A/V:C/RE:M/U:Green/MAV:A/MAC:H/MAT:P/MPR:L/MUI:A/MVC:L/MVI:N/MVA:H/MSC:H/MSI:N/MSA:N/CR:H/IR:H/AR:H/E:A": 5.6,
		"CVSS:4.0/AV:L/AC:H/AT:P/PR:N/UI:N/VC:H/VI:L/VA:N/SC:H/SI:H/SA:N/S:P/AU:N/R:A/V:D/RE:M/U:Amber/MAV:A/MAC:L/MAT:P/MPR:N/MUI:A/MVC:N/MVI:L/MVA:L/MSC:H/MSI:H/MSA:S/CR:M/IR:H/AR:M/E:U": 2.5,
		"CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:P/VC:H/VI:N/VA:L/SC:N/SI:H/SA:N":                                                                                                                    8.3,
		"CVSS:4.0/AV:N/AC:H/AT:N/PR:H/UI:A/VC:N/VI:H/VA:H/SC:N/SI:H/SA:N":                                                                                                                    6.8,
		"CVSS:4.0/AV:A/AC:L/AT:P/PR:H/UI:A/VC:L/VI:L/VA:L/SC:H/SI:L/SA:N":                                                                                                                    2.0,
		"CVSS:4.0/AV:L/AC:L/AT:P/PR:N/UI:P/VC:N/VI:H/VA:L/SC:H/SI:N/SA:L":                                                                                                                    6.9,
		"CVSS:4.0/AV:P/AC:L/AT:N/PR:L/UI:N/VC:N/VI:L/VA:L/SC:L/SI:H/SA:H":                                                                                                                    4.5,
		"CVSS:4.0/AV:P/AC:H/AT:P/PR:N/UI:A/VC:N/VI:H/VA:N/SC:L/SI:N/SA:N":                                                                                                                    4.1,
		"CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N/SC:N/SI:N/SA:N/MAV:N/MAC:L/MAT:N/MPR:N/MUI:P/MVC:H/MVI:L/MVA:N/MSC:H/MSI:H/MSA:H":                                                  8.6,
		"CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:A/VC:H/VI:N/VA:H/SC:N/SI:L/SA:N/S:P/AU:N/R:U/V:D/RE:M/U:Amber/MAV:P/MAC:H/MAT:N/MPR:H/MUI:P/MVC:N/MVI:N/MVA:H/MSC:H/MSI:H/MSA:H/CR:M/IR:M/AR:M/E:A": 4.7,
		"CVSS:4.0/AV:P/AC:L/AT:N/PR:H/UI:N/VC:N/VI:N/VA:H/SC:L/SI:H/SA:H/S:P/AU:Y/R:U/V:C/RE:L/U:Red/MAV:A/MAC:H/MAT:N/MPR:L/MUI:A/MVC:N/MVI:H/MVA:L/MSC:N/MSI:N/MSA:N/CR:H/IR:M/AR:M/E:P":   0.7,
		"CVSS:4.0/AV:P/AC:H/AT:P/PR:N/UI:P/VC:N/VI:H/VA:H/SC:L/SI:L/SA:N/S:N/AU:N/R:I/V:D/RE:H/U:Green/MAV:L/MAC:H/MAT:N/MPR:H/MUI:N/MVC:L/MVI:N/MVA:L/MSC:H/MSI:H/MSA:H/CR:L/IR:L/AR:M/E:A": 5.0,
	} {
		got, err := cvss4Score(vector)
		if err != nil || got != want {
			t.Errorf("cvss4Score(%q) = %v, %v; want %v", vector, got, err, want)
		}
	}
}

// TestCVSS4ScoreOfRareClasses holds four published scores that only a vector with environmental and threat
// metrics reaches: a class whose highest vectors differ in a security requirement, and three entries of the
// score table that no vector of base metrics alone can land in or next to.
func TestCVSS4ScoreOfRareClasses(t *testing.T) {
	for vector, want := range map[string]float64{
		"CVSS:4.0/AV:P/AC:L/AT:P/PR:N/UI:N/VC:L/VI:N/VA:N/SC:H/SI:N/SA:H/S:P/AU:N/R:A/V:C/RE:M/U:Clear/MAV:P/MAC:L/MAT:N/MPR:H/MUI:A/MVC:H/MVI:H/MVA:H/MSC:N/MSI:N/MSA:H/CR:M/IR:M/AR:L/E:P": 5.6,
		"CVSS:4.0/AV:A/AC:L/AT:N/PR:H/UI:A/VC:L/VI:L/VA:N/SC:N/SI:L/SA:H/S:P/AU:N/R:A/V:D/RE:L/U:Amber/MAV:N/MAC:L/MAT:N/MPR:N/MUI:N/MVC:H/MVI:H/MVA:H/MSC:L/MSI:L/MSA:S/CR:M/IR:M/AR:M/E:A": 9.9,
		"CVSS:4.0/AV:N/AC:H/AT:P/PR:L/UI:P/VC:L/VI:N/VA:N/SC:H/SI:L/SA:H/S:N/AU:Y/R:A/V:C/RE:M/U:Clear/MAV:L/MAC:H/MAT:P/MPR:H/MUI:A/MVC:N/MVI:N/MVA:N/MSC:L/MSI:H/MSA:L/CR:L/IR:H/AR:H/E:U": 0.3,
		"CVSS:4.0/AV:A/AC:H/AT:P/PR:N/UI:N/VC:H/VI:N/VA:H/SC:L/SI:L/SA:L/S:N/AU:Y/R:I/V:D/RE:H/U:Amber/MAV:N/MAC:L/MAT:N/MPR:N/MUI:N/MVC:H/MVI:H/MVA:H/MSC:N/MSI:S/MSA:H/CR:M/IR:H/AR:M/E:P": 9.7,
	} {
		got, err := cvss4Score(vector)
		if err != nil || got != want {
			t.Errorf("cvss4Score(%q) = %v, %v; want %v", vector, got, err, want)
		}
	}
}

// TestCVSS4NotDefined: a metric written as "not defined" (X) says what leaving it out says. The published
// vectors leave such metrics out; the scores expected here are the published ones of the vectors without them.
func TestCVSS4NotDefined(t *testing.T) {
	const (
		environment  = "/CR:X/IR:X/AR:X/MAV:X/MAC:X/MAT:X/MPR:X/MUI:X/MVC:X/MVI:X/MVA:X/MSC:X/MSI:X/MSA:X"
		supplemental = "/S:X/AU:X/R:X/V:X/RE:X/U:X"
	)
	for vector, want := range map[string]float64{
		"CVSS:4.0/AV:P/AC:H/AT:P/PR:H/UI:A/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H/E:P" + environment + supplemental:                                                     5.9,
		"CVSS:4.0/AV:P/AC:H/AT:P/PR:H/UI:A/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H/E:X" + environment + supplemental:                                                     7.3,
		"CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:P/VC:H/VI:N/VA:L/SC:N/SI:H/SA:N" + supplemental + environment + "/E:X":                                                8.3,
		"CVSS:4.0/AV:P/AC:H/AT:P/PR:H/UI:A/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H/CR:L/IR:M/AR:H/MAV:X/MAC:X/MAT:X/MPR:X/MUI:X/MVC:X/MVI:X/MVA:X/E:X":                   7.1,
		"CVSS:4.0/AV:P/AC:H/AT:P/PR:H/UI:A/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H/MAV:N/MAC:L/MAT:N/MPR:N/MUI:N/MVC:H/MVI:H/MVA:H/MSC:H/MSI:L/MSA:S/E:X/CR:X/IR:X/AR:X": 10.0,
	} {
		got, err := cvss4Score(vector)
		if err != nil || got != want {
			t.Errorf("cvss4Score(%q) = %v, %v; want %v", vector, got, err, want)
		}
	}
}

// TestCVSS4HighestVectorsWeighTheSame: the highest vectors of one level of a class stand, taken together, at
// the same place of the severity scale. The distances of a vector within one class are only ever added up, so
// with these tables it cannot change a score which of the highest vectors a vector is measured from. The
// scoring still looks for the first one the vector is not above, as the specification says; this test is why
// no published score can tell the difference, and it fails when a change to the tables ends that.
func TestCVSS4HighestVectorsWeighTheSame(t *testing.T) {
	weight := func(part string) int {
		tenths := 0
		for _, pair := range strings.Split(strings.TrimSuffix(part, "/"), "/") {
			name, value, _ := strings.Cut(pair, ":")
			level, ok := cvss4Severity[name][value]
			if !ok {
				t.Fatalf("%s in %q has no place on the severity scale", pair, part)
			}
			tenths += int(math.Round(level * 10))
		}
		return tenths
	}
	classes, compared := 0, 0
	same := func(class string, parts []string) {
		if len(parts) == 0 {
			return
		}
		classes++
		for _, part := range parts[1:] {
			compared++
			if weight(part) != weight(parts[0]) {
				t.Errorf("%s: %q weighs %d tenths, %q weighs %d", class, part, weight(part), parts[0], weight(parts[0]))
			}
		}
	}
	for level, parts := range cvss4Highest1 {
		same(fmt.Sprintf("class 1, level %d", level), parts)
	}
	for level, parts := range cvss4Highest2 {
		same(fmt.Sprintf("class 2, level %d", level), parts)
	}
	for level3, row := range cvss4Highest36 {
		for level6, parts := range row {
			same(fmt.Sprintf("classes 3 and 6, levels %d and %d", level3, level6), parts)
		}
	}
	for level, parts := range cvss4Highest4 {
		same(fmt.Sprintf("class 4, level %d", level), parts)
	}
	// 3 + 2 + 5 + 3 levels have highest vectors. Six of them have more than one: ten comparisons
	// (2 + 1 in class 1, 1 in class 2, 1 + 1 + 4 in classes 3 and 6).
	if classes != 13 || compared != 10 {
		t.Errorf("%d levels with %d comparisons; the tables have 13 levels and 10 comparisons", classes, compared)
	}
}

func TestCVSS4Malformed(t *testing.T) {
	const plain = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"
	if _, err := CVSS4BaseScore(plain); err != nil {
		t.Fatalf("%s: %v", plain, err)
	}
	for _, vector := range []string{
		"",
		" ",
		"CVSS:4.0",
		"CVSS:4.0/",
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
		"CVSS:3.1/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
		"CVSS:4.1/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
		"CVSS:4/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
		"cvss:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
		"AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
		"/" + plain,
		// a base metric is missing, also when the vector is long enough without it
		"CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N",
		"CVSS:4.0/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/E:A",
		"CVSS:4.0/AV:N/AC:L/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/E:A/CR:H",
		"CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/MSA:N/E:A",
		// a base metric cannot be left undefined
		"CVSS:4.0/AV:X/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
		"CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:X",
		// values of another metric, of another version, in another case
		"CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:R/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
		"CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:S/SI:N/SA:N",
		"CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:S/SA:N",
		"CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:S/VI:H/VA:H/SC:N/SI:N/SA:N",
		"CVSS:4.0/AV:n/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
		"CVSS:4.0/av:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
		"CVSS:4.0/AV:NN/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
		plain + "/U:red",
		plain + "/U:Cle",
		plain + "/E:H",
		plain + "/MSC:S",
		plain + "/CR:N",
		// unknown, repeated, empty and misshapen metrics
		plain + "/XX:N",
		plain + "/S:U",
		plain + "/C:H",
		plain + "/ME:A",
		plain + "/AV:N",
		plain + "/E:A/E:A",
		plain + "/E:A/E:P",
		plain + "/",
		plain + "//E:A",
		plain + "/E",
		plain + "/E:",
		plain + "/:A",
		plain + "/E:A:P",
		plain + "/E=A",
		plain + " /E:A",
		plain + "/ E:A",
		plain + "/E:A /CR:H",
		strings.Replace(plain, "/", " / ", 1),
		strings.Replace(plain, "/", "\\", -1),
		// longer than any vector
		plain + strings.Repeat("/E:A", 200),
		plain + strings.Repeat(" ", 600),
	} {
		if got, err := CVSS4BaseScore(vector); err == nil {
			t.Errorf("CVSS4BaseScore(%q) = %v; want an error", vector, got)
		}
		if got, err := cvss4Score(vector); err == nil {
			t.Errorf("cvss4Score(%q) = %v; want an error", vector, got)
		}
	}
}

// oneDecimal tells whether a score is a number between 0 and 10 with one decimal.
func oneDecimal(score float64) bool {
	return score >= 0 && score <= 10 && math.Round(score*10)/10 == score
}

// TestCVSS4EveryBaseVector scores every combination of base metrics and compares a digest of all the scores with
// the digest of the published ones, which is taken over the lines "<vector> <score>" in the order of the
// published file. A change to the algorithm or to its tables that moves a single score by a tenth shows here.
func TestCVSS4EveryBaseVector(t *testing.T) {
	const published = "3e71127d206a943d510f7324d2d7fd463e43d947e834bf7d001df9779df3405f"
	sum := sha256.New()
	n := 0
	bySeverity := map[Severity]int{}
	var walk func(prefix string, rest []string)
	walk = func(prefix string, rest []string) {
		if len(rest) == 0 {
			score, err := CVSS4BaseScore(prefix)
			if err != nil {
				t.Fatalf("%s: %v", prefix, err)
			}
			if !oneDecimal(score) {
				t.Fatalf("%s: score %v is not a number with one decimal between 0 and 10", prefix, score)
			}
			fmt.Fprintf(sum, "%s %.1f\n", prefix, score)
			bySeverity[SeverityFromCVSS(score)]++
			n++
			return
		}
		for _, value := range cvss4Values[rest[0]] {
			walk(prefix+"/"+rest[0]+":"+value, rest[1:])
		}
	}
	walk("CVSS:4.0", cvss4Base)
	if n != 104976 {
		t.Fatalf("%d base vectors, want 104976", n)
	}
	if got := hex.EncodeToString(sum.Sum(nil)); got != published {
		t.Errorf("digest of all base scores: %s, want %s (by severity: %v)", got, published, bySeverity)
	}
}

// TestCVSS4ReferenceVectors holds the scoring against published scores: every line "<vector> - <score>" of the
// files whose names end in "4" in the folder SECGATE_CVSS4_VECTORS. The files this was written against are the
// test vectors of Red Hat's "cvss" library (tests/vectors_base4, _modified4, _random4, _simple4, _security4,
// _supplemental4, _threat4); they are not kept in this repository.
func TestCVSS4ReferenceVectors(t *testing.T) {
	dir := os.Getenv("SECGATE_CVSS4_VECTORS")
	if dir == "" {
		t.Skip("SECGATE_CVSS4_VECTORS is not set")
	}
	files, err := filepath.Glob(filepath.Join(dir, "vectors_*4"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no vectors_*4 files in %s (%v)", dir, err)
	}
	total := 0
	for _, file := range files {
		f, err := os.Open(file)
		if err != nil {
			t.Fatal(err)
		}
		lines, wrong := 0, 0
		scanner := bufio.NewScanner(f)
		for scanner.Scan() {
			line := strings.TrimSpace(scanner.Text())
			if line == "" {
				continue
			}
			lines++
			vector, published, ok := strings.Cut(line, " - ")
			// One of the files writes its scores as "(9.2,)".
			want, perr := strconv.ParseFloat(strings.Trim(published, "(),"), 64)
			if !ok || perr != nil {
				t.Fatalf("%s: line %d is not \"<vector> - <score>\": %q", filepath.Base(file), lines, line)
			}
			got, err := cvss4Score(vector)
			if err != nil || got != want {
				if wrong++; wrong <= 10 {
					t.Errorf("%s: %s = %v, %v; published %v", filepath.Base(file), vector, got, err, want)
				}
			}
			// A vector of base metrics alone has one score, whichever way it is asked for.
			if len(strings.Split(vector, "/")) == len(cvss4Base)+1 {
				if base, err := CVSS4BaseScore(vector); err != nil || base != want {
					if wrong++; wrong <= 10 {
						t.Errorf("%s: base score of %s = %v, %v; published %v", filepath.Base(file), vector, base, err, want)
					}
				}
			}
		}
		if err := scanner.Err(); err != nil {
			t.Fatal(err)
		}
		f.Close()
		if wrong > 0 {
			t.Errorf("%s: %d of %d vectors are wrong", filepath.Base(file), wrong, lines)
		}
		t.Logf("%s: %d vectors", filepath.Base(file), lines)
		total += lines
	}
	if total < 500000 {
		t.Errorf("only %d vectors were compared; the published sets hold more than 500,000", total)
	}
}

// TestCVSS4EveryCombination scores every combination of the values the algorithm works with (15,116,544 of
// them) when SECGATE_CVSS4_EXHAUSTIVE is set: it takes a few minutes. It shows that the two errors the scoring
// can end in, a class without a score and a class without a highest vector to measure from, are answers to
// nothing a vector can say, and that no score leaves the scale or rises above the score of its class.
func TestCVSS4EveryCombination(t *testing.T) {
	if os.Getenv("SECGATE_CVSS4_EXHAUSTIVE") == "" {
		t.Skip("SECGATE_CVSS4_EXHAUSTIVE is not set")
	}
	names := []string{"AV", "AC", "AT", "PR", "UI", "VC", "VI", "VA", "SC", "MSI", "MSA", "E", "CR", "IR", "AR"}
	values := map[string][]string{
		"MSI": {"S", "H", "L", "N"},
		"MSA": {"S", "H", "L", "N"},
		"E":   {"A", "P", "U"},
		"CR":  {"H", "M", "L"},
		"IR":  {"H", "M", "L"},
		"AR":  {"H", "M", "L"},
	}
	m := cvss4Metrics{"SI": "N", "SA": "N"}
	n, zero := 0, 0
	classes := map[string]bool{}
	var walk func(rest []string)
	walk = func(rest []string) {
		if len(rest) == 0 {
			n++
			score, err := m.score()
			if err != nil {
				t.Fatalf("%v: %v", m, err)
			}
			class := cvss4Key(m.macroVector())
			classes[class] = true
			if !oneDecimal(score) || score > cvss4Lookup[class] {
				t.Fatalf("%v: score %v (the highest of its class %s score %v)", m, score, class, cvss4Lookup[class])
			}
			if score == 0 {
				zero++
			}
			return
		}
		allowed, ok := values[rest[0]]
		if !ok {
			allowed = cvss4Values[rest[0]]
		}
		for _, value := range allowed {
			m[rest[0]] = value
			walk(rest[1:])
		}
	}
	walk(names)
	if n != 15116544 {
		t.Errorf("%d combinations, want 15116544", n)
	}
	// Every class of the table is one some vector falls into, and the vectors that score nothing are those
	// without an impact on anything.
	if len(classes) != len(cvss4Lookup) {
		t.Errorf("%d classes met, the table has %d", len(classes), len(cvss4Lookup))
	}
	if want := 4 * 2 * 2 * 3 * 3 * 3 * 3 * 3 * 3; zero != want {
		t.Errorf("%d combinations score nothing, want %d: those without an impact on anything", zero, want)
	}
}
