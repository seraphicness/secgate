package checkov

import (
	"bytes"
	"regexp"
)

// The ways a file tells the pinned Checkov to skip a check, found in its source (checkov 3.4.15):
//
//   - a comment or any text matching common/comment/enum.py COMMENT_REGEX, "checkov:skip=", "bridgecrew:skip="
//     or "cortex:skip=" followed by ids — read by the runners for Terraform (terraform/context_parsers/
//     base_parser.py), CloudFormation, Dockerfile, Ansible, the CI frameworks (common/runners/object_runner.py),
//     ARM, Bicep and serverless (common/util/suppression.py);
//   - a Kubernetes annotation whose key starts with "checkov.io/skip", "bridgecrew.io/skip" or "cortex.io/skip"
//     (kubernetes/kubernetes_utils.py SKIP_ANNOTATION_PREFIXES; helm/runner.py), also inside Helm templates and
//     what Kustomize renders;
//   - a "checkov" or "bridgecrew" key in the Metadata of a CloudFormation resource, holding a "skip" list
//     (cloudformation/context_parser.py), and a "checkov" key in the metadata of an ARM resource, holding ids
//     (arm/context_parser.py).
//
// All three match case-sensitively. disarm changes the case of one word in each, which keeps every byte offset,
// every line number and the syntax of the file as they were, and leaves Checkov nothing it recognises. Whatever
// it still skips afterwards is caught where the report is read (a skipped result is a gap, never a pass), so
// this list does not have to be complete to be safe; it has to be complete for the gate to be usable.

var (
	// skipComment is COMMENT_REGEX's prefix. The word "skip" is what changes.
	skipComment = regexp.MustCompile(`(checkov|bridgecrew|cortex):skip=`)
	// skipAnnotation is the prefix of a suppressing annotation key.
	skipAnnotation = regexp.MustCompile(`(checkov|bridgecrew|cortex)\.io/skip`)
)

// disarm returns a copy of data in which no suppression that the pinned Checkov reads takes effect, and how
// many were changed. The result has the same length as data.
func disarm(data []byte) ([]byte, int) {
	out := bytes.Clone(data)
	n := 0
	for _, loc := range skipComment.FindAllSubmatchIndex(out, -1) {
		// "skip" begins one byte after the colon that follows the first group.
		upper(out[loc[3]+1 : loc[3]+5])
		n++
	}
	for _, loc := range skipAnnotation.FindAllSubmatchIndex(out, -1) {
		upper(out[loc[1]-4 : loc[1]])
		n++
	}
	for _, word := range []string{"checkov", "bridgecrew"} {
		for from := 0; ; {
			i := bytes.Index(out[from:], []byte(word))
			if i < 0 {
				break
			}
			i += from
			from = i + len(word)
			if isMetadataKey(out, i, len(word)) {
				upper(out[i : i+len(word)])
				n++
			}
		}
	}
	return out, n
}

// isMetadataKey reports whether the word at out[i:i+n] is a mapping key "checkov" or "bridgecrew", in YAML
// (plain or quoted, in a block or a flow mapping, after a list dash) or in JSON. A key must not continue a
// longer word on its left. A quoted key may be followed by any white space before its colon (JSON allows a line
// break there); a plain key by spaces, then its colon, then white space or the end of the text (so
// "checkov:skip=" is not one). A key written with escapes ("\u0063heckov" in JSON) is not recognised: the check
// of the report catches what it suppresses.
func isMetadataKey(out []byte, i, n int) bool {
	before := i - 1
	quote := byte(0)
	if before >= 0 && (out[before] == '"' || out[before] == '\'') {
		quote = out[before]
		before--
	}
	if before >= 0 && isWordByte(out[before]) {
		return false
	}
	j := i + n
	if quote != 0 {
		if j >= len(out) || out[j] != quote {
			return false
		}
		j++
		for j < len(out) && (out[j] == ' ' || out[j] == '\t' || out[j] == '\r' || out[j] == '\n' || out[j] == '\f' || out[j] == '\v') {
			j++
		}
		return j < len(out) && out[j] == ':'
	}
	for j < len(out) && (out[j] == ' ' || out[j] == '\t') {
		j++
	}
	if j >= len(out) || out[j] != ':' {
		return false
	}
	j++
	return j == len(out) || out[j] == ' ' || out[j] == '\t' || out[j] == '\r' || out[j] == '\n'
}

// isWordByte reports a byte that can continue a key on its left.
func isWordByte(c byte) bool {
	return 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || '0' <= c && c <= '9' || c == '_' || c == '.' || c == '/' || c == '-'
}

// upper changes ASCII letters to upper case in place.
func upper(b []byte) {
	for i, c := range b {
		if 'a' <= c && c <= 'z' {
			b[i] = c - 'a' + 'A'
		}
	}
}
