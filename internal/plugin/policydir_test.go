package plugin

import (
	"strings"
	"testing"

	"github.com/seraphicness/secgate/internal/core"
	"github.com/seraphicness/secgate/internal/providers/ptest"
)

// A relative plugin path with no policy folder is an error; it is never resolved against the working directory.
func TestRelativePathNeedsPolicyFolder(t *testing.T) {
	cfg := "version: 1\nproviders:\n  proto-scan:\n    path: bin/proto-scan\n    sha256: " + strings.Repeat("a", 64) + "\n"
	res := ptest.RunWithPolicy(t, NewProtoScan(), t.TempDir(), "", cfg)
	if res.Status != core.StatusError {
		t.Fatalf("status %s, want error", res.Status)
	}
	if !strings.Contains(res.Reason, "정책 폴더") {
		t.Errorf("error %q does not name the policy folder", res.Reason)
	}
}
