package checkov

import (
	"strings"
	"testing"

	"github.com/seraphicness/secgate/internal/providers/ptest"
)

// The tests in this file run the pinned Checkov image. They need Docker and are enabled with
// SECGATE_INTEGRATION=1. With SECGATE_CHECKOV_RECORD=1 they also keep what the image said, for the replay tests.

const honorConfig = "version: 1\npolicy:\n  suppressions: honor\n"

func TestIntegrationRecord(t *testing.T) {
	ptest.Integration(t)
	for _, tc := range []struct{ name, tree, cfg string }{
		{"insecure", "insecure", ""},
		{"suppressed", "suppressed", ""},
		{"suppressed-honor", "suppressed", honorConfig},
		{"gaps", "gaps", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := trees[tc.tree](t)
			p := provider{run: recording(t, ptest.Tools(t), tc.name), canaryName: fixedCanary}
			res := ptest.Run(t, p, dir, tc.cfg)
			t.Logf("%s %s\nfindings:\n  %s\nnotes: %v\nstats: %v", res.Status, res.Reason, strings.Join(ptest.Listing(res), "\n  "), res.Notes, res.Stats)
			ptest.MustBeOK(t, res)
		})
	}
}

// TestIntegrationRealRun runs the provider as it runs in production: the real toolchain, a random canary name,
// the tool's identity recorded.
func TestIntegrationRealRun(t *testing.T) {
	ptest.Integration(t)
	res := ptest.Run(t, New(), treeInsecure(t), "")
	ptest.MustBeOK(t, res)
	ptest.MustFind(t, res, "CKV_AWS_24", ".deploy/main.tf")
	if res.Tool == nil || res.Tool.Version != version || !strings.HasPrefix(res.Tool.Digest, "sha256:") {
		t.Errorf("tool info %+v", res.Tool)
	}
	for _, f := range res.Findings {
		if strings.Contains(f.Location.String(), "canary") {
			t.Errorf("a canary finding leaked into the result: %s @ %s", f.ID, f.Location)
		}
	}
}
