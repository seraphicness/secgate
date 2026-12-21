package checkov

import (
	"regexp"
	"strings"
	"testing"
)

func TestDisarm(t *testing.T) {
	for _, tc := range []struct {
		name, in, want string
		n              int
	}{
		{"terraform comment", "  # checkov:skip=CKV_AWS_24:reason\n", "  # checkov:SKIP=CKV_AWS_24:reason\n", 1},
		{"double slash comment", "// bridgecrew:skip=CKV_AWS_1\n", "// bridgecrew:SKIP=CKV_AWS_1\n", 1},
		{"cortex comment", "# cortex:skip=CKV_X\n", "# cortex:SKIP=CKV_X\n", 1},
		{"two on one line", "# checkov:skip=A checkov:skip=B\n", "# checkov:SKIP=A checkov:SKIP=B\n", 2},
		{"annotation", "    checkov.io/skip1: CKV_K8S_16=x\n", "    checkov.io/SKIP1: CKV_K8S_16=x\n", 1},
		{"bridgecrew annotation", "    bridgecrew.io/skip2: CKV_K8S_20\n", "    bridgecrew.io/SKIP2: CKV_K8S_20\n", 1},
		{"cortex annotation", "    cortex.io/skip: CKV_K8S_20\n", "    cortex.io/SKIP: CKV_K8S_20\n", 1},
		{"annotation in json", `{"checkov.io/skip1": "CKV_K8S_16"}`, `{"checkov.io/SKIP1": "CKV_K8S_16"}`, 1},
		{"cfn yaml metadata", "    Metadata:\n      checkov:\n        skip:\n", "    Metadata:\n      CHECKOV:\n        skip:\n", 1},
		{"cfn yaml metadata, crlf", "      checkov:\r\n        skip:\r\n", "      CHECKOV:\r\n        skip:\r\n", 1},
		{"cfn yaml metadata at end of file", "checkov:", "CHECKOV:", 1},
		{"cfn yaml flow mapping", "Metadata: {checkov: {skip: [{id: X}]}}", "Metadata: {CHECKOV: {skip: [{id: X}]}}", 1},
		{"cfn yaml quoted key", "      'checkov' :\n", "      'CHECKOV' :\n", 1},
		{"cfn yaml after a dash", "- bridgecrew: {skip: []}\n", "- BRIDGECREW: {skip: []}\n", 1},
		{"cfn json metadata", `"Metadata": {"bridgecrew": {"skip": [{"id": "X"}]}}`, `"Metadata": {"BRIDGECREW": {"skip": [{"id": "X"}]}}`, 1},
		{"arm json metadata", `"metadata": {"checkov": ["CKV_AZURE_3:x"]}`, `"metadata": {"CHECKOV": ["CKV_AZURE_3:x"]}`, 1},
		{"arm json, no space", `{"checkov":["X"]}`, `{"CHECKOV":["X"]}`, 1},
		{"key at start of file", "checkov: x\n", "CHECKOV: x\n", 1},
		{"json key, line break before colon", "{\"checkov\"\r\n  : [\"X\"]}", "{\"CHECKOV\"\r\n  : [\"X\"]}", 1},
		// Not suppressions: left as they are.
		{"longer word", "mycheckov: x\nbridgecrewish: y\n", "mycheckov: x\nbridgecrewish: y\n", 0},
		{"dotted key", "app.checkov: x\n", "app.checkov: x\n", 0},
		{"value, not key", "name: checkov\n", "name: checkov\n", 0},
		{"colon without space", "url: checkov:8080\n", "url: checkov:8080\n", 0},
		{"skip with space", "# checkov:skip =CKV_X\n", "# checkov:skip =CKV_X\n", 0},
		{"upper case already", "# CHECKOV:SKIP=CKV_X\n", "# CHECKOV:SKIP=CKV_X\n", 0},
		{"plain text", "resource \"a\" \"b\" {}\n", "resource \"a\" \"b\" {}\n", 0},
		{"empty", "", "", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, n := disarm([]byte(tc.in))
			if string(got) != tc.want || n != tc.n {
				t.Fatalf("disarm(%q) = %q, %d; want %q, %d", tc.in, got, n, tc.want, tc.n)
			}
		})
	}
}

func TestDisarmDoesNotChangeItsInput(t *testing.T) {
	in := []byte("# checkov:skip=X\n")
	disarm(in)
	if string(in) != "# checkov:skip=X\n" {
		t.Fatalf("input changed: %q", in)
	}
}

// Checkov's own patterns, as Python writes them (common/comment/enum.py COMMENT_REGEX, the annotation prefixes
// of kubernetes/kubernetes_utils.py, the metadata keys looked up in cloudformation/context_parser.py and
// arm/context_parser.py). Go's syntax is the same for these. A metadata key is what YAML or JSON reads as a
// mapping key: white space there is space, tab and line breaks only.
var (
	checkovComment    = regexp.MustCompile(`(checkov:skip=|bridgecrew:skip=|cortex:skip=) *([A-Za-z_\d-]+(?:,[A-Za-z_\d-]+)*)?(:[^\n]*)?`)
	checkovAnnotation = regexp.MustCompile(`(checkov|bridgecrew|cortex)\.io/skip`)
	checkovMetaKey    = regexp.MustCompile(`(?m)(^|[ \t\r\n{,\[-])("(checkov|bridgecrew)"[ \t\r\n]*:|'(checkov|bridgecrew)'[ \t\r\n]*:|(checkov|bridgecrew)[ \t]*:([ \t\r\n]|$))`)
)

func FuzzDisarm(f *testing.F) {
	for _, seed := range []string{"# checkov:skip=CKV_AWS_24:x\n", "checkov.io/skip1: X\n", "Metadata:\n  checkov:\n    skip: []\n",
		`{"bridgecrew": {"skip": []}}`, "", "checkov:", "\xff\xfecheckov:skip="} {
		f.Add([]byte(seed))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		out, n := disarm(data)
		if len(out) != len(data) {
			t.Fatalf("length changed: %d -> %d", len(data), len(out))
		}
		if strings.Count(string(out), "\n") != strings.Count(string(data), "\n") {
			t.Fatal("line count changed")
		}
		if n < 0 {
			t.Fatal("negative count")
		}
		if n == 0 && string(out) != string(data) {
			t.Fatal("changed without counting")
		}
		if checkovComment.Match(out) || checkovAnnotation.Match(out) || checkovMetaKey.Match(out) {
			t.Fatalf("a suppression Checkov reads survived: %q", out)
		}
		// Only letters change, and only to upper case.
		for i := range out {
			if out[i] != data[i] && !(data[i] >= 'a' && data[i] <= 'z' && out[i] == data[i]-'a'+'A') {
				t.Fatalf("byte %d changed from %q to %q", i, data[i], out[i])
			}
		}
	})
}
