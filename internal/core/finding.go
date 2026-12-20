package core

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"
)

// Kind says what sort of problem a finding is. The gate can treat kinds differently (a secret always blocks).
type Kind string

const (
	KindVuln        Kind = "vuln"         // known-vulnerable dependency or OS package (CVE, RUSTSEC, GHSA)
	KindSecret      Kind = "secret"       // credential committed to the repository or baked into an image
	KindSAST        Kind = "sast"         // weakness in source code
	KindIaC         Kind = "iac"          // infrastructure-as-code misconfiguration
	KindCI          Kind = "ci"           // CI/CD pipeline weakness
	KindDAST        Kind = "dast"         // weakness found by probing the running application
	KindRedTeam     Kind = "redteam"      // weakness proven by an active attack test
	KindSupplyChain Kind = "supply-chain" // signature, provenance, SBOM or dependency-source problem
	KindPosture     Kind = "posture"      // misconfiguration of the live cloud account or repository settings
	KindConfig      Kind = "config"       // the security setup itself is incomplete or was weakened
	KindCoverage    Kind = "coverage"     // a control of a required standard has no evidence
	// KindGap is not a weakness but a hole in the examination: something a check was supposed to look at and
	// could not (a file it could not parse, a module it could not load). What was not examined cannot be
	// called clean, so it is reported — and judged by the gate — like any other finding.
	KindGap Kind = "gap"
)

var kinds = map[Kind]bool{
	KindVuln: true, KindSecret: true, KindSAST: true, KindIaC: true, KindCI: true, KindDAST: true,
	KindRedTeam: true, KindSupplyChain: true, KindPosture: true, KindConfig: true, KindCoverage: true,
	KindGap: true,
}

// Valid reports whether k is a known kind.
func (k Kind) Valid() bool { return kinds[k] }

// Location says where the problem is. Fill the fields that apply:
//
//	file      Path (+ Line, EndLine, Resource)
//	package   Package (+ Version, Fixed) inside Path (a lock file) or Image
//	endpoint  URL (+ Method, Param)
//	resource  Resource alone (a cloud resource or repository setting)
type Location struct {
	Path     string `json:"path,omitempty"`
	Line     int    `json:"line,omitempty"`
	EndLine  int    `json:"endLine,omitempty"`
	Resource string `json:"resource,omitempty"`
	Package  string `json:"package,omitempty"`
	Version  string `json:"version,omitempty"`
	Fixed    string `json:"fixed,omitempty"`
	Image    string `json:"image,omitempty"`
	URL      string `json:"url,omitempty"`
	Method   string `json:"method,omitempty"`
	Param    string `json:"param,omitempty"`
}

// String is the one-line form used in reports.
func (l Location) String() string {
	switch {
	case l.URL != "":
		s := l.URL
		if l.Method != "" {
			s = l.Method + " " + s
		}
		if l.Param != "" {
			s += " (" + l.Param + ")"
		}
		return s
	case l.Package != "":
		s := l.Package
		if l.Version != "" {
			s += "@" + l.Version
		}
		where := l.Image
		if where == "" {
			where = l.Path
		} else if l.Path != "" {
			where += " › " + l.Path
		}
		if where != "" {
			s += " — " + where
		}
		return s
	case l.Path != "":
		s := l.Path
		if l.Line > 0 {
			s += ":" + strconv.Itoa(l.Line)
		}
		if l.Resource != "" {
			s += " (" + l.Resource + ")"
		}
		return s
	case l.Image != "":
		return l.Image
	default:
		return l.Resource
	}
}

// Finding is one problem, in the same shape whichever provider found it.
type Finding struct {
	Provider string `json:"provider"` // who reported it, e.g. "trivy"
	Check    string `json:"check"`    // which registered check it belongs to, e.g. "sca.vuln"
	ID       string `json:"id"`       // rule or advisory id, e.g. "CVE-2024-1234", "authz.idor"
	// Aliases are other ids of the same advisory (a RUSTSEC entry and its CVE and GHSA). An exception written
	// for one id applies to the others, and reports use them to recognise the same problem from two scanners.
	Aliases  []string `json:"aliases,omitempty"`
	Kind     Kind     `json:"kind"`
	Severity Severity `json:"severity"`
	Title    string   `json:"title"`
	Location Location `json:"location"`

	Description string `json:"description,omitempty"`
	Remediation string `json:"remediation,omitempty"`
	// Evidence is a short proof. It must already be masked: never a live token, cookie or key.
	Evidence string   `json:"evidence,omitempty"`
	Refs     []string `json:"refs,omitempty"`
	CWE      []string `json:"cwe,omitempty"`
	// Controls are ids of standard requirements this finding violates (filled from the check when empty).
	Controls []string `json:"controls,omitempty"`
	// FixAvailable is set for vulnerabilities: a fixed version exists.
	FixAvailable *bool  `json:"fixAvailable,omitempty"`
	Confidence   string `json:"confidence,omitempty"` // "high" | "medium" | "low"
	Component    string `json:"component,omitempty"`  // owning part of the repository, from the configuration
	// Anchor is stable text identifying the exact spot (a hash of the matched code, a resource name).
	// It replaces the line number in the fingerprint so that unrelated edits above do not change identity.
	Anchor      string `json:"anchor,omitempty"`
	Fingerprint string `json:"fingerprint"`
}

const (
	maxTitle       = 300
	maxDescription = 2000
	maxRemediation = 1200
	maxEvidence    = 800
	maxListItems   = 12
)

// Normalize validates the finding, trims and bounds its text, and fills the fingerprint.
// A malformed finding is an error: a broken provider must fail in tests, not slip through a deploy.
func (f *Finding) Normalize() error {
	f.Provider = strings.TrimSpace(f.Provider)
	f.Check = strings.TrimSpace(f.Check)
	f.ID = strings.TrimSpace(f.ID)
	f.Title = clip(oneLine(f.Title), maxTitle)
	var missing []string
	for name, v := range map[string]string{"provider": f.Provider, "check": f.Check, "id": f.ID, "title": f.Title} {
		if v == "" {
			missing = append(missing, name)
		}
	}
	if len(missing) > 0 {
		sort.Strings(missing)
		return fmt.Errorf("finding (provider=%q id=%q) is missing %s", f.Provider, f.ID, strings.Join(missing, ", "))
	}
	if !f.Kind.Valid() {
		return fmt.Errorf("finding %s/%s: unknown kind %q", f.Provider, f.ID, f.Kind)
	}
	if !f.Severity.Valid() {
		return fmt.Errorf("finding %s/%s: unknown severity %q", f.Provider, f.ID, f.Severity)
	}
	if f.Location.Line < 0 || f.Location.EndLine < 0 {
		return errors.New("finding " + f.Provider + "/" + f.ID + ": negative line number")
	}
	f.Location.Path = cleanPath(f.Location.Path)
	f.Description = clip(strings.TrimSpace(f.Description), maxDescription)
	f.Remediation = clip(strings.TrimSpace(f.Remediation), maxRemediation)
	f.Evidence = clip(strings.TrimSpace(f.Evidence), maxEvidence)
	f.Aliases = uniq(f.Aliases, maxListItems)
	f.Refs = uniq(f.Refs, maxListItems)
	f.CWE = uniq(f.CWE, maxListItems)
	f.Controls = uniq(f.Controls, 0)
	sort.Strings(f.Controls)
	switch f.Confidence {
	case "", "high", "medium", "low":
	default:
		return fmt.Errorf("finding %s/%s: confidence %q must be high, medium or low", f.Provider, f.ID, f.Confidence)
	}
	if f.Fingerprint == "" {
		f.Fingerprint = f.computeFingerprint()
	}
	return nil
}

// computeFingerprint identifies the same problem across runs. It leaves out what drifts between runs:
// line numbers when an anchor exists, package versions, image tags and query strings.
func (f *Finding) computeFingerprint() string {
	l := f.Location
	var key string
	switch {
	case l.Package != "":
		where := l.Path
		if l.Image != "" {
			where = ImageName(l.Image) + "|" + l.Path
		}
		key = "pkg|" + where + "|" + l.Package
	case l.URL != "":
		key = "url|" + strings.ToUpper(l.Method) + "|" + stripQuery(l.URL) + "|" + l.Param
	case l.Path != "":
		spot := f.Anchor
		if spot == "" {
			spot = l.Resource
		}
		if spot == "" && l.Line > 0 {
			spot = strconv.Itoa(l.Line)
		}
		key = "file|" + l.Path + "|" + spot
	default:
		key = "other|" + ImageName(l.Image) + "|" + l.Resource + "|" + f.Anchor
	}
	sum := sha256.Sum256([]byte(f.Provider + "|" + f.ID + "|" + key))
	return hex.EncodeToString(sum[:12])
}

// ImageName drops the tag and digest: every build has a new tag, the problem is the same one.
// "registry/app/api:abc123@sha256:…" → "registry/app/api".
func ImageName(ref string) string {
	if i := strings.IndexByte(ref, '@'); i >= 0 {
		ref = ref[:i]
	}
	slash := strings.LastIndexByte(ref, '/')
	if colon := strings.LastIndexByte(ref, ':'); colon > slash {
		ref = ref[:colon]
	}
	return ref
}

// AnchorOf is a short stable hash of text, with whitespace differences ignored.
// Never store the text itself in a finding when it could be a secret.
func AnchorOf(text string) string {
	sum := sha256.Sum256([]byte(strings.Join(strings.Fields(text), " ")))
	return hex.EncodeToString(sum[:8])
}

// SortFindings orders most severe first, then by provider, id and location — the order reports use.
func SortFindings(list []Finding) {
	sort.SliceStable(list, func(i, j int) bool {
		a, b := list[i], list[j]
		if a.Severity.Rank() != b.Severity.Rank() {
			return a.Severity.Rank() < b.Severity.Rank()
		}
		if a.Provider != b.Provider {
			return a.Provider < b.Provider
		}
		if a.ID != b.ID {
			return a.ID < b.ID
		}
		return a.Location.String() < b.Location.String()
	})
}

// Dedupe drops repeats (same fingerprint), keeping the most severe copy and the original order.
func Dedupe(list []Finding) []Finding {
	index := make(map[string]int, len(list))
	out := make([]Finding, 0, len(list))
	for _, f := range list {
		if i, seen := index[f.Fingerprint]; seen {
			if f.Severity.Rank() < out[i].Severity.Rank() {
				out[i] = f
			}
			continue
		}
		index[f.Fingerprint] = len(out)
		out = append(out, f)
	}
	return out
}

// CountBySeverity returns how many findings sit at each step of the scale.
func CountBySeverity(list []Finding) map[Severity]int {
	counts := make(map[Severity]int, len(Severities))
	for _, s := range Severities {
		counts[s] = 0
	}
	for _, f := range list {
		counts[f.Severity]++
	}
	return counts
}

// Bool is a helper for the optional FixAvailable field.
func Bool(v bool) *bool { return &v }

func oneLine(s string) string { return strings.Join(strings.Fields(s), " ") }

// clip bounds text to max runes, never cutting inside a multi-byte character.
func clip(s string, max int) string {
	if utf8.RuneCountInString(s) <= max {
		return s
	}
	runes := []rune(s)
	return string(runes[:max-1]) + "…"
}

func uniq(list []string, max int) []string {
	if len(list) == 0 {
		return nil
	}
	seen := make(map[string]bool, len(list))
	out := make([]string, 0, len(list))
	for _, v := range list {
		v = strings.TrimSpace(v)
		if v == "" || seen[v] {
			continue
		}
		seen[v] = true
		out = append(out, v)
		if max > 0 && len(out) == max {
			break
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// cleanPath turns a tool's path into a repository-relative forward-slash path.
func cleanPath(p string) string {
	p = strings.ReplaceAll(strings.TrimSpace(p), `\`, "/")
	for strings.HasPrefix(p, "./") {
		p = p[2:]
	}
	return p
}

func stripQuery(u string) string {
	if i := strings.IndexAny(u, "?#"); i >= 0 {
		return u[:i]
	}
	return u
}
