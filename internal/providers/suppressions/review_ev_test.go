package suppressions

import (
	"testing"

	"github.com/seraphicness/secgate/internal/providers/ptest"
)

// The rule for "nosemgrep" takes in what stands before the marker at the start of a line; the evidence is the
// marker alone.
func TestEvidenceBeforeMarker(t *testing.T) {
	root := t.TempDir()
	write(t, root, map[string]string{"a.py": "pw = '#%^&*()_+~!@$' # nosemgrep\n", "b.py": "#%^&*()_+~!@$ nosemgrep\n"})
	res := ptest.Run(t, New(), root, "")
	found := ptest.Find(res, "suppression.semgrep.inline-nosemgrep", "")
	if len(found) != 2 {
		t.Fatalf("%d findings, want 2", len(found))
	}
	for _, f := range found {
		if f.Evidence != "nosemgrep" {
			t.Errorf("%s: evidence %q", f.Location.String(), f.Evidence)
		}
	}
}
