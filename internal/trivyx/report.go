// Package trivyx holds what every use of Trivy in secgate shares: reading its reports and its log, keeping its
// vulnerability database, and the grammar of the "ignore" comments it honours inside the files it examines.
//
// Everything here was checked against the pinned version of Trivy, by experiment and by reading its source.
// When the pin moves, the tests of this package and of the providers that use it say what changed.
package trivyx

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/seraphicness/secgate/internal/core"
)

// SchemaVersion is the report format this package reads.
const SchemaVersion = 2

// Classes of a result.
const (
	ClassLangPkgs = "lang-pkgs"
	ClassOSPkgs   = "os-pkgs"
	ClassConfig   = "config"
	ClassSecret   = "secret"
)

// StatusFail marks a configuration check that did not pass.
const StatusFail = "FAIL"

// Report is the part of a Trivy JSON report secgate reads.
//
// The report's "Metadata" is deliberately not read: for a repository it carries the branch, the commit, its
// message and the names and addresses of its author and committer.
type Report struct {
	SchemaVersion int      `json:"SchemaVersion"`
	Results       []Result `json:"Results"`
}

// Result is what Trivy found in one target: a lock file, a configuration file, a file with a secret.
type Result struct {
	// Target is the path of the examined file relative to the scanned directory, with forward slashes.
	// For a module loaded from somewhere else it may name a place that is not a file of the scanned directory.
	Target            string             `json:"Target"`
	Class             string             `json:"Class"`
	Type              string             `json:"Type"`
	Packages          []Package          `json:"Packages"`
	Vulnerabilities   []Vulnerability    `json:"Vulnerabilities"`
	MisconfSummary    *MisconfSummary    `json:"MisconfSummary"`
	Misconfigurations []Misconfiguration `json:"Misconfigurations"`
	Secrets           []Secret           `json:"Secrets"`
}

// Package is a dependency listed in a lock file.
type Package struct {
	ID           string `json:"ID"`
	Name         string `json:"Name"`
	Version      string `json:"Version"`
	Relationship string `json:"Relationship"` // "root", "workspace", "direct", "indirect", "unknown"
	Dev          bool   `json:"Dev"`
}

// Vulnerability is a published advisory that applies to a package.
type Vulnerability struct {
	VulnerabilityID  string          `json:"VulnerabilityID"`
	VendorIDs        []string        `json:"VendorIDs"`
	PkgID            string          `json:"PkgID"`
	PkgName          string          `json:"PkgName"`
	PkgPath          string          `json:"PkgPath"`
	InstalledVersion string          `json:"InstalledVersion"`
	FixedVersion     string          `json:"FixedVersion"`
	Status           string          `json:"Status"`
	Severity         string          `json:"Severity"`
	Title            string          `json:"Title"`
	Description      string          `json:"Description"`
	PrimaryURL       string          `json:"PrimaryURL"`
	References       []string        `json:"References"`
	CweIDs           []string        `json:"CweIDs"`
	CVSS             map[string]CVSS `json:"CVSS"`
}

// CVSS holds the scores one source gives an advisory.
type CVSS struct {
	V2Score  float64 `json:"V2Score"`
	V3Score  float64 `json:"V3Score"`
	V40Score float64 `json:"V40Score"`
}

// MisconfSummary counts the checks run on a configuration target.
type MisconfSummary struct {
	Successes int `json:"Successes"`
	Failures  int `json:"Failures"`
}

// Misconfiguration is the outcome of one configuration check.
type Misconfiguration struct {
	Type          string        `json:"Type"`
	ID            string        `json:"ID"`
	AVDID         string        `json:"AVDID"`
	Title         string        `json:"Title"`
	Description   string        `json:"Description"`
	Message       string        `json:"Message"`
	Resolution    string        `json:"Resolution"`
	Severity      string        `json:"Severity"`
	PrimaryURL    string        `json:"PrimaryURL"`
	References    []string      `json:"References"`
	Status        string        `json:"Status"`
	CauseMetadata CauseMetadata `json:"CauseMetadata"`
}

// CauseMetadata says where a configuration check failed. The lines of code Trivy attaches are not read.
type CauseMetadata struct {
	Resource  string `json:"Resource"`
	Provider  string `json:"Provider"`
	Service   string `json:"Service"`
	StartLine int    `json:"StartLine"`
	EndLine   int    `json:"EndLine"`
	// Occurrences lead from the failing resource outwards through the modules that contain it: the last one is
	// the outermost call.
	Occurrences []Occurrence `json:"Occurrences"`
}

// Occurrence is one step of the way from a resource inside a module to the code that uses the module.
type Occurrence struct {
	Resource string `json:"Resource"`
	Filename string `json:"Filename"`
	Location struct {
		StartLine int `json:"StartLine"`
		EndLine   int `json:"EndLine"`
	} `json:"Location"`
}

// Secret is a credential found in a file. Trivy also reports the line it stands on, with the credential it
// recognised masked — but whatever else is on that line is not, so the line is never read into secgate.
type Secret struct {
	RuleID    string `json:"RuleID"`
	Category  string `json:"Category"`
	Severity  string `json:"Severity"`
	Title     string `json:"Title"`
	StartLine int    `json:"StartLine"`
	EndLine   int    `json:"EndLine"`
}

// MaxReportBytes bounds the report read from disk.
const MaxReportBytes = 2 << 30

// ReadReport reads a report file. A report that is missing, cut short or in another format is an error, never
// "nothing found".
func ReadReport(path string) (*Report, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("Trivy 가 보고서를 남기지 않았어요: %w", err)
	}
	defer f.Close()
	return ParseReport(bufio.NewReaderSize(io.LimitReader(f, MaxReportBytes+1), 1<<20))
}

// ParseReport reads a report.
func ParseReport(r io.Reader) (*Report, error) {
	dec := json.NewDecoder(r)
	var rep Report
	if err := dec.Decode(&rep); err != nil {
		return nil, fmt.Errorf("Trivy 보고서를 읽지 못했어요: %w", err)
	}
	// Anything after the document means this is not the file Trivy wrote.
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, errors.New("Trivy 보고서 뒤에 다른 내용이 붙어 있어요")
	}
	if rep.SchemaVersion != SchemaVersion {
		return nil, fmt.Errorf("모르는 Trivy 보고서 형식이에요 (SchemaVersion %d, 읽을 수 있는 것은 %d)", rep.SchemaVersion, SchemaVersion)
	}
	for _, res := range rep.Results {
		if res.Target == "" {
			return nil, errors.New("Trivy 보고서에 대상 이름이 없는 항목이 있어요")
		}
		for _, v := range res.Vulnerabilities {
			if v.VulnerabilityID == "" || v.PkgName == "" {
				return nil, fmt.Errorf("Trivy 보고서의 %s 에 번호나 패키지 이름이 없는 취약점이 있어요", res.Target)
			}
		}
		for _, m := range res.Misconfigurations {
			if m.ID == "" {
				return nil, fmt.Errorf("Trivy 보고서의 %s 에 번호가 없는 설정 검사 결과가 있어요", res.Target)
			}
		}
		for _, s := range res.Secrets {
			if s.RuleID == "" {
				return nil, fmt.Errorf("Trivy 보고서의 %s 에 규칙 이름이 없는 비밀 값 항목이 있어요", res.Target)
			}
		}
	}
	return &rep, nil
}

// Severity maps Trivy's word onto secgate's scale. Trivy says "UNKNOWN" when it has no rating: that must not
// become "low" by accident, so the caller names what it becomes.
func Severity(word string, unknown core.Severity) core.Severity {
	if sev, ok := core.ParseSeverity(word); ok {
		return sev
	}
	return unknown
}

// VulnSeverity rates a vulnerability: Trivy's own rating, else the highest CVSS base score any source gives
// (version 3 or 4 before version 2), else high — an advisory nobody has rated yet is not known to be harmless.
func VulnSeverity(v Vulnerability) core.Severity {
	if sev, ok := core.ParseSeverity(v.Severity); ok {
		return sev
	}
	var modern, legacy float64
	for _, c := range v.CVSS {
		modern = max(modern, c.V3Score, c.V40Score)
		legacy = max(legacy, c.V2Score)
	}
	switch {
	case modern > 0:
		return core.SeverityFromCVSS(modern)
	case legacy > 0:
		return core.SeverityFromCVSS(legacy)
	}
	return core.SeverityHigh
}
