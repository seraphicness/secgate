package report

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"github.com/seraphicness/secgate/internal/core"
	"github.com/seraphicness/secgate/internal/policy"
)

// This file holds every function through which text reaches a SARIF document. The structures of sarif.go have
// no field of type string for text: a field is a sarifText or a sarifURI, and those are made here.

// sarifText is text of a SARIF document: untrusted text that went through clean, or text written in the
// source code. encoding/json writes it as a JSON string, which settles quotes, backslashes and what clean
// leaves of the characters JSON cannot hold.
type sarifText string

// sarifPlain is untrusted text for a property that is shown as plain text: a description, a name, a tag.
// GitHub links places inside a result's message when they are written as a link ("Code scanning will link
// to related locations when they are embedded in the result message"), and the specification defines that
// form for every plain text message: "[text](destination)" (SARIF 2.1.0 §3.11.6). Outside a link the
// specification has no escape for a bracket, so the only way to keep text from being read as a link is to
// keep "](" from occurring: a space is put between the two.
func sarifPlain(untrusted string, maxRunes int) sarifText {
	return sarifText(clean(untrusted, maxRunes, breakLinks))
}

// sarifMessage is untrusted text for the text of a message object. On top of sarifPlain, "{" and "}" are
// doubled: a message string holds placeholders ("{0}"), and "the characters '{' and '}' SHALL be
// represented by the character sequences '{{' and '}}'" (§3.11.5).
func sarifMessage(untrusted string, maxRunes int) sarifText {
	return sarifText(clean(untrusted, maxRunes, breakLinks|doubleBraces))
}

// sarifMarkdown is Markdown of this package's own making for a property GitHub renders as Markdown.
func sarifMarkdown(m Markdown) sarifText { return sarifText(m.s) }

// sarifNumber is a number as text of a message.
func sarifNumber(n int) sarifText { return sarifText(grouped(n)) }

// sarifURI is a relative reference to a file of the repository.
type sarifURI string

// artifactURI writes a path of the repository as a relative URI reference: the segments percent-encoded and
// joined by "/". Only the unreserved characters of RFC 3986 §2.3 (letters, digits, "-", ".", "_", "~") stand
// for themselves; every other byte is written as "%XX". So a segment cannot hold ":" (and be read as a
// scheme), "?" or "#" (and end the path), and a name outside ASCII is the percent-encoding of its UTF-8.
func artifactURI(path line) sarifURI {
	const hexDigits = "0123456789ABCDEF"
	var b strings.Builder
	for i := 0; i < len(path); i++ {
		c := path[i]
		switch {
		case c == '/', c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '-', c == '.', c == '_', c == '~':
			b.WriteByte(c)
		default:
			b.WriteByte('%')
			b.WriteByte(hexDigits[c>>4])
			b.WriteByte(hexDigits[c&15])
		}
	}
	return sarifURI(b.String())
}

// maxPathBytes bounds the path of a file a report points at.
const maxPathBytes = 1024

// drive is what a path begins with when it is a Windows path with a drive letter.
var drive = regexp.MustCompile(`^[A-Za-z]:`)

// repoPath returns p when it is the path of a file inside the repository in the form the core writes paths:
// relative, separated by "/", without ".", ".." or empty segments, and made of visible characters only. A
// path that is anything else — absolute, with a drive letter, with a backslash, climbing out of the tree,
// longer than maxPathBytes, or one that clean would have to change — is not used as a place in a file: a
// viewer would attach the finding to another file or to none. The finding is then treated like one without
// a file, with its place in the text.
func repoPath(p string) (line, bool) {
	if p == "" || len(p) > maxPathBytes || strings.Contains(p, `\`) || drive.MatchString(p) {
		return "", false
	}
	cleaned := clean(p, len(p)+1, 0)
	if string(cleaned) != p {
		return "", false
	}
	for _, segment := range strings.Split(p, "/") {
		if segment == "" || segment == "." || segment == ".." {
			return "", false
		}
	}
	return cleaned, true
}

// repoFile returns the file of the repository a finding is in. A path inside an image is not one, and
// neither is anything about an address.
func repoFile(f *core.Finding) (line, bool) {
	if f.Location.Image != "" || f.Location.URL != "" {
		return "", false
	}
	return repoPath(f.Location.Path)
}

// severityText is the word of a severity in plain text.
func severityText(s core.Severity) line {
	switch s {
	case core.SeverityCritical:
		return "critical"
	case core.SeverityHigh:
		return "high"
	case core.SeverityMedium:
		return "medium"
	case core.SeverityLow:
		return "low"
	case core.SeverityInfo:
		return "info"
	}
	return "알 수 없는 심각도"
}

// sarifWords is the cleaned form of each text, one after the other with a space between. A text with nothing
// to show is left out, so that it leaves no gap behind.
func sarifWords(maxRunes int, untrusted []string) sarifText {
	var b strings.Builder
	for _, u := range untrusted {
		if text := sarifPlain(u, maxRunes); text != "" {
			if b.Len() > 0 {
				b.WriteByte(' ')
			}
			b.WriteString(string(text))
		}
	}
	return sarifText(b.String())
}

// securitySeverity is the score GitHub derives the shown severity of a rule from ("over 9.0 is critical,
// from 7.0 to 8.9 is high, from 4.0 to 6.9 is medium and from 0.1 to 3.9 is low"; SARIF support for code
// scanning, properties.security-severity). Each step of secgate's scale gets a score from the middle of its
// band. "info" gets none: "0.0 … is regarded as having no security severity", and GitHub then goes by the
// level of the result. A severity that is none of the five is shown as the worst.
func securitySeverity(s core.Severity) string {
	switch s {
	case core.SeverityHigh:
		return "8.0"
	case core.SeverityMedium:
		return "5.5"
	case core.SeverityLow:
		return "2.0"
	case core.SeverityInfo:
		return ""
	}
	return "9.5"
}

// sarifLevel maps what the gate does with a finding, and the severity it judged it with, to the level of a
// result (§3.27.10):
//
//	outcome             critical, high   medium    low, info
//	block               error            error     error
//	warn                warning          warning   warning
//	record              note             note      note
//	ignored, baselined  error            warning   note      (and the result carries a suppression)
//
// For the three outcomes of a judgement the level says what the gate did: an error is what stopped the
// deploy. A finding the gate did not judge, because an exception or the baseline took it out, keeps the
// level its severity alone gives it: a viewer that pays no attention to suppressions must not show an
// excepted critical finding as a note. An outcome or a severity that is not known counts as the worst.
func sarifLevel(o policy.Outcome, s core.Severity) string {
	switch outcomeClass(o) {
	case policy.OutcomeWarn:
		return "warning"
	case policy.OutcomeRecord:
		return "note"
	case policy.OutcomeIgnored, policy.OutcomeBaselined:
		switch s {
		case core.SeverityMedium:
			return "warning"
		case core.SeverityLow, core.SeverityInfo:
			return "note"
		}
	}
	return "error"
}

// weakness is the one form of a CWE id that becomes a tag.
var weakness = regexp.MustCompile(`^(?i:CWE)-([0-9]{1,5})$`)

// weaknessTag writes a CWE id as the tag GitHub's own analysis uses for it ("external/cwe/cwe-079").
func weaknessTag(id string) (sarifText, bool) {
	m := weakness.FindStringSubmatch(id)
	if m == nil {
		return "", false
	}
	n, _ := strconv.Atoi(m[1])
	return sarifText(fmt.Sprintf("external/cwe/cwe-%03d", n)), true
}

// sarifSlug is slug as text of a SARIF document.
func sarifSlug(name string) sarifText { return sarifText(slug(name)) }

// slug turns a name that somebody else chose (a provider, an image, a target) into a part of a run's
// identity: lower-case letters and digits, with a single "-" wherever the name has anything else. When that
// changes the name, the first characters of the name's hash are added, so that two names do not end up as
// the same slug.
func slug(name string) string {
	const maxSlug = 64
	var b strings.Builder
	dash := false
	for _, r := range strings.ToLower(string(clean(name, 200, 0))) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			if dash && b.Len() > 0 {
				b.WriteByte('-')
			}
			dash = false
			b.WriteRune(r)
		} else {
			dash = true
		}
		if b.Len() >= maxSlug {
			break
		}
	}
	s := b.String()
	if s == name && s != "" {
		return s
	}
	sum := sha256.Sum256([]byte(name))
	if s == "" {
		return hex.EncodeToString(sum[:4])
	}
	return s + "-" + hex.EncodeToString(sum[:4])
}
