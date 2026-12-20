// Package core defines the data every part of secgate exchanges: findings, check runs and results.
// Nothing here knows about any particular scanner.
package core

import (
	"strconv"
	"strings"
)

// Severity is the one five-step scale every provider maps its own wording onto.
type Severity string

const (
	SeverityCritical Severity = "critical"
	SeverityHigh     Severity = "high"
	SeverityMedium   Severity = "medium"
	SeverityLow      Severity = "low"
	SeverityInfo     Severity = "info"
)

// Severities lists the scale from most to least severe.
var Severities = []Severity{SeverityCritical, SeverityHigh, SeverityMedium, SeverityLow, SeverityInfo}

// Valid reports whether s is one of the five steps.
func (s Severity) Valid() bool {
	return s.Rank() < len(Severities)
}

// Rank is 0 for critical up to 4 for info; anything else sorts after info.
func (s Severity) Rank() int {
	for i, v := range Severities {
		if v == s {
			return i
		}
	}
	return len(Severities)
}

// AtLeast reports whether s is as severe as min or worse.
func (s Severity) AtLeast(min Severity) bool {
	return s.Rank() <= min.Rank()
}

// Lower is one step less severe (info stays info). Used when a rule's own confidence is low.
func (s Severity) Lower() Severity {
	r := s.Rank()
	if r >= len(Severities)-1 {
		return SeverityInfo
	}
	return Severities[r+1]
}

// Cap returns s, or max when s is more severe than max.
func (s Severity) Cap(max Severity) Severity {
	if s.Rank() < max.Rank() {
		return max
	}
	return s
}

var severityWords = map[string]Severity{
	"critical": SeverityCritical, "crit": SeverityCritical, "blocker": SeverityCritical,
	"high": SeverityHigh, "error": SeverityHigh, "major": SeverityHigh, "important": SeverityHigh,
	"medium": SeverityMedium, "moderate": SeverityMedium, "warning": SeverityMedium, "warn": SeverityMedium,
	"low": SeverityLow, "minor": SeverityLow, "note": SeverityLow,
	"info": SeverityInfo, "informational": SeverityInfo, "information": SeverityInfo, "none": SeverityInfo, "negligible": SeverityInfo,
}

// ParseSeverity maps a scanner's word (any case) or a CVSS score written as text onto the scale.
// ok is false when the input says nothing usable (for example "UNKNOWN"): the caller then picks its own fallback,
// deliberately — a missing severity must never silently become "low".
func ParseSeverity(word string) (sev Severity, ok bool) {
	w := strings.ToLower(strings.TrimSpace(word))
	if s, found := severityWords[w]; found {
		return s, true
	}
	if score, err := strconv.ParseFloat(w, 64); err == nil && score >= 0 && score <= 10 {
		return SeverityFromCVSS(score), true
	}
	return "", false
}

// SeverityFromCVSS uses the cut-offs NVD and GitHub use for a CVSS base score.
func SeverityFromCVSS(score float64) Severity {
	switch {
	case score >= 9:
		return SeverityCritical
	case score >= 7:
		return SeverityHigh
	case score >= 4:
		return SeverityMedium
	case score > 0:
		return SeverityLow
	default:
		return SeverityInfo
	}
}
