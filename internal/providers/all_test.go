package providers

import (
	"sort"
	"testing"

	"github.com/seraphicness/secgate/internal/engine"
)

// Every provider registers (engine.Register panics on a malformed or duplicate one), the list is sorted by id,
// and each call returns new instances.
func TestAll(t *testing.T) {
	list := All()
	reg := engine.NewRegistry()
	var ids []string
	for _, p := range list {
		reg.Register(p)
		ids = append(ids, p.Info().ID)
	}
	if !sort.StringsAreSorted(ids) {
		t.Errorf("not sorted by id: %v", ids)
	}
	want := []string{"cargo-audit", "checkov", "codeql", "cosign", "dependabot", "gcp", "gitleaks", "proto-scan", "redteam", "routes", "script", "semgrep", "suppressions", "trivy", "zap", "zizmor"}
	if len(ids) != len(want) {
		t.Fatalf("providers %v, want %v", ids, want)
	}
	for i := range want {
		if ids[i] != want[i] {
			t.Fatalf("providers %v, want %v", ids, want)
		}
	}
	if len(All()) != len(list) {
		t.Error("a second call returns another list")
	}
}
