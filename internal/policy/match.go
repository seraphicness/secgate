package policy

import (
	"regexp"
	"slices"
	"strings"

	"github.com/seraphicness/secgate/internal/core"
	"github.com/seraphicness/secgate/internal/glob"
)

// Where is the place of a finding that the path patterns of the policy are matched against: the file it is
// in; without a file the URL, then the image, then the resource. Exceptions and raises share it, and the
// baseline shows it next to each fingerprint. It is "" for a finding that is nowhere in particular.
//
// The value is the one the provider reported, unchanged: an image keeps its tag, a URL its query. A pattern
// that should hold across builds says so with a wildcard ("registry/app/api:*").
func Where(f core.Finding) string {
	l := f.Location
	switch {
	case l.Path != "":
		return l.Path
	case l.URL != "":
		return l.URL
	case l.Image != "":
		return l.Image
	default:
		return l.Resource
	}
}

// matches reports whether a raise is about a finding: every field the rule sets has to agree. The id is
// compared as that of an exception is (idMatches).
func (r *raise) matches(f *core.Finding, where string) bool {
	if !r.sound {
		return false
	}
	rule := r.rule
	if rule.Provider != "" && rule.Provider != f.Provider {
		return false
	}
	if rule.ID != "" && !idMatches(rule.ID, f) {
		return false
	}
	if r.place != nil && !r.place(where) {
		return false
	}
	return true
}

// matches reports whether an exception is about a finding: every field the rule sets has to agree. Whether
// the rule is still in force is a separate question.
func (e *exception) matches(f *core.Finding, where string) bool {
	if !e.sound {
		return false
	}
	r := e.rule
	if r.ID != "" && !idMatches(r.ID, f) {
		return false
	}
	if r.Fingerprint != "" && r.Fingerprint != f.Fingerprint {
		return false
	}
	if r.Provider != "" && r.Provider != f.Provider {
		return false
	}
	if r.Check != "" && r.Check != f.Check {
		return false
	}
	if e.place != nil && !e.place(where) {
		return false
	}
	if r.Component != "" && r.Component != f.Component {
		return false
	}
	return true
}

// idMatches compares the id of a rule with a finding. The id may use wildcards against the finding's own id.
// A rule written for one id also covers the same advisory reported under another of its names (a RUSTSEC
// entry and its CVE) — by that exact name only: a pattern does not reach into the other names, where it
// would exempt findings whose shown id it does not even resemble.
func idMatches(id string, f *core.Finding) bool {
	return glob.Text(id, f.ID) || slices.Contains(f.Aliases, id)
}

// placeMatcher returns the test for one path pattern of the policy, or nil when the rule names no path.
//
// A finding that is nowhere matches no pattern, not even "**": a rule limited to a place says nothing about
// a finding without one.
func placeMatcher(pattern string) func(where string) bool {
	if pattern == "" {
		return nil
	}
	match := func(where string) bool { return glob.Match(pattern, where) }
	if !isASCII(pattern) {
		re := compileRunes(glob.Clean(pattern))
		match = func(where string) bool { return re.MatchString(glob.Clean(where)) }
	}
	return func(where string) bool { return where != "" && match(where) }
}

func isASCII(s string) bool {
	return strings.IndexFunc(s, func(r rune) bool { return r >= 0x80 }) < 0
}

// compileRunes compiles a path pattern by the grammar of package glob, reading it rune by rune.
//
// It exists only because glob.Match builds its expression byte by byte: a pattern with a character outside
// ASCII ("문서/**") then matches nothing — an exception for such a path would never apply and, worse, a
// rule that raises a severity there would silently not raise it. Patterns in plain ASCII go through
// glob.Match; this is for the others, until glob reads them correctly. TestPlacePatternsFollowGlob holds the
// two to the same answers.
func compileRunes(pattern string) *regexp.Regexp {
	runes := []rune(pattern)
	var b strings.Builder
	b.WriteByte('^')
	for i := 0; i < len(runes); i++ {
		switch runes[i] {
		case '*':
			if i+1 < len(runes) && runes[i+1] == '*' {
				i++
				if i+1 < len(runes) && runes[i+1] == '/' {
					i++
					b.WriteString(`(?:.*/)?`) // "**/" also matches no directory at all
				} else {
					b.WriteString(`.*`)
				}
			} else {
				b.WriteString(`[^/]*`)
			}
		case '?':
			b.WriteString(`[^/]`)
		default:
			b.WriteString(regexp.QuoteMeta(string(runes[i])))
		}
	}
	b.WriteByte('$')
	return regexp.MustCompile(b.String())
}
