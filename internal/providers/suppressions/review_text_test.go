package suppressions

import (
	"fmt"
	"strings"
	"testing"

	"github.com/seraphicness/secgate/internal/providers/ptest"
)

func metadata(n int) string {
	var b strings.Builder
	for i := 0; i < n; i++ {
		fmt.Fprintf(&b, "R%d:\n  Metadata:\n    checkov:\n      skip:\n        - id: CKV_AWS_%d\n", i, i)
	}
	return b.String()
}

func TestManyTextMarkers(t *testing.T) {
	const id = "suppression.checkov.metadata-skip"
	var prints []string
	for _, n := range []int{300, 1000} {
		root := t.TempDir()
		write(t, root, map[string]string{"template.yaml": metadata(n)})
		res := ptest.Run(t, New(), root, "")
		found := ptest.Find(res, id, "template.yaml")
		rest := theRest(t, found)
		t.Logf("%d markers -> %d findings; rest title %q fingerprint %s", n, len(found), rest.Title, rest.Fingerprint)
		prints = append(prints, rest.Fingerprint)
		if !strings.Contains(rest.Title, fmt.Sprintf("%d개", n-maxPerMechanism)) {
			t.Errorf("%d markers: the rest says %q, want %d more", n, rest.Title, n-maxPerMechanism)
		}
	}
	if prints[0] == prints[1] {
		t.Errorf("the finding for the rest has the same identity for 300 and 1000 markers")
	}
}
