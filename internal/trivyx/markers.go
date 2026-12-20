package trivyx

import (
	"bytes"
	"strings"
)

// Trivy's configuration scanners honour "ignore" comments written inside the files they examine:
//
//	#trivy:ignore:AVD-GCP-0001
//	resource "google_storage_bucket_iam_member" "public" { … }
//
// A result ignored this way disappears completely: it is reported neither as failed nor as passed, and no option
// of Trivy shows it or switches the comments off. A repository can therefore take findings out of its own
// examination. This file knows the grammar of those comments, so that secgate can find every one of them and —
// in a private copy of the file — take away its effect.
//
// The grammar is that of pkg/iac/ignore/parse.go in the pinned version, followed step by step:
//
//   - the text is split into lines at "\n", and a line into parts at every single space;
//   - of each part, white space around it and any '#', '/' and '*' in front of it are dropped;
//   - a part is a rule when it then starts with "trivy:" or "tfsec:" and the rest, split at ':' into
//     key, value, key, value, …, has the key "ignore" with a value that names something before any '['.
//
// No comment sign is needed: such a part counts wherever it stands, also inside a string of a JSON file.

// markerPrefixes are the words a rule starts with. They have the same length, which Neutralise relies on.
var markerPrefixes = []string{"trivy:", "tfsec:"}

// Marker is one "ignore" rule Trivy would honour.
type Marker struct {
	// Line is counted from 1.
	Line int
	// Offset is where the rule's prefix ("trivy:" or "tfsec:") starts in the content.
	Offset int
	// Tool is "trivy" or "tfsec".
	Tool string
	// Check is what the rule ignores: a check id, or a pattern such as "*".
	Check string
}

// MayHoldMarker reports whether text contains what every rule must contain. It is the cheap test to run before
// Markers, and the only one possible on content that cannot be read as a whole.
func MayHoldMarker(text []byte) bool {
	for _, prefix := range markerPrefixes {
		if bytes.Contains(text, []byte(prefix)) {
			return true
		}
	}
	return false
}

// MarkerOverlap is how many bytes of the previous piece to keep in front of the next one when content is tested
// with MayHoldMarker piece by piece, so that a prefix cut in two by the boundary is still seen.
const MarkerOverlap = 5

// Markers returns every "ignore" rule in content, in order.
func Markers(content []byte) []Marker {
	if !MayHoldMarker(content) {
		return nil
	}
	var found []Marker
	text := string(content)
	lineStart := 0
	for number := 1; ; number++ {
		line := text[lineStart:]
		next := -1
		if nl := strings.IndexByte(line, '\n'); nl >= 0 {
			line, next = line[:nl], lineStart+nl+1
		}
		found = append(found, lineMarkers(line, lineStart, number)...)
		if next < 0 {
			return found
		}
		lineStart = next
	}
}

// lineMarkers finds the rules of one line. base is the offset of the line in the content.
func lineMarkers(line string, base, number int) []Marker {
	trimmed := strings.TrimSpace(line)
	if trimmed == "" {
		return nil
	}
	base += strings.Index(line, trimmed)
	var found []Marker
	for partStart := 0; partStart <= len(trimmed); {
		part := trimmed[partStart:]
		if sp := strings.IndexByte(part, ' '); sp >= 0 {
			part = part[:sp]
		}
		offset := base + partStart
		partStart += len(part) + 1

		inner := strings.TrimSpace(part)
		if inner == "" {
			continue
		}
		offset += strings.Index(part, inner)
		rule := strings.TrimLeftFunc(inner, func(r rune) bool { return r == '#' || r == '/' || r == '*' })
		offset += len(inner) - len(rule)
		for _, prefix := range markerPrefixes {
			rest, ok := strings.CutPrefix(rule, prefix)
			if !ok {
				continue
			}
			if check, ok := ignoredCheck(rest); ok {
				found = append(found, Marker{Line: number, Offset: offset, Tool: strings.TrimSuffix(prefix, ":"), Check: check})
			}
			break
		}
	}
	return found
}

// ignoredCheck reads the sections of a rule ("ignore:ID", "exp:2030-01-01:ignore:ID[param=x]") and returns
// what it ignores. A rule without a usable "ignore" section is no rule.
func ignoredCheck(sections string) (string, bool) {
	segments := strings.Split(sections, ":")
	check, ok := "", false
	for i := 0; i < len(segments)-1; i += 2 {
		if segments[i] != "ignore" {
			continue
		}
		id := segments[i+1]
		if bracket := strings.Index(id, "["); bracket >= 0 {
			id = id[:bracket]
		}
		if id != "" {
			// A later "ignore" section replaces an earlier one, as in Trivy.
			check, ok = id, true
		}
	}
	return check, ok
}

// Neutralise returns a copy of content in which no "ignore" rule is in effect, and how many rules it disarmed.
// Each rule loses the ':' after its first word ("trivy;ignore:…"): the copy has the same length and the same
// lines, so everything Trivy reports about it points at the same place as in the original.
//
// ok is false when rules would remain in the copy. That cannot happen while Markers and this function agree,
// and is checked because a rule left in effect would hide findings without a trace.
func Neutralise(content []byte) (out []byte, disarmed int, ok bool) {
	markers := Markers(content)
	if len(markers) == 0 {
		return content, 0, true
	}
	out = bytes.Clone(content)
	for _, m := range markers {
		out[m.Offset+len(m.Tool)] = ';'
	}
	return out, len(markers), len(Markers(out)) == 0
}
