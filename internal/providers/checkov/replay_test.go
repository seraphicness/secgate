package checkov

import (
	"strings"
	"testing"

	"github.com/seraphicness/secgate/internal/checks"
	"github.com/seraphicness/secgate/internal/core"
	"github.com/seraphicness/secgate/internal/providers/ptest"
)

// These tests feed what the pinned image said about each tree (recorded by TestIntegrationRecord) to the
// provider. They run without Docker; every expectation below rests on that recording.

func replay(t *testing.T, name, tree, cfg string) *core.Result {
	t.Helper()
	p := provider{run: replaying(t, name), canaryName: fixedCanary}
	return ptest.Run(t, p, trees[tree](t), cfg)
}

func TestReplayInsecure(t *testing.T) {
	res := replay(t, "insecure", "insecure", "")
	ptest.MustBeOK(t, res)
	f := ptest.MustFind(t, res, "CKV_AWS_24", "infra/main.tf")
	if f.Check != checks.IaCMisconfig.ID || f.Kind != core.KindIaC || f.Severity != core.SeverityHigh ||
		f.Location.Line != 1 || f.Location.EndLine != 8 || f.Location.Resource != "aws_security_group.open" ||
		f.Anchor != "terraform|aws_security_group.open" {
		t.Errorf("unexpected finding %+v", f)
	}
	if !strings.Contains(f.Description, "high 로 두었어요") {
		t.Errorf("the description does not say the severity was set by secgate: %q", f.Description)
	}
	// The hidden folder is examined.
	ptest.MustFind(t, res, "CKV_AWS_24", ".deploy/main.tf")
	d := ptest.MustFind(t, res, "CKV_DOCKER_8", "Dockerfile")
	if d.Check != checks.ContainerBuild.ID || d.Location.Line != 2 || d.Location.Resource != "Dockerfile.USER" {
		t.Errorf("unexpected Dockerfile finding %+v", d)
	}
	ptest.MustFind(t, res, "CKV_K8S_16", "k8s/pod.yaml")
	w := ptest.MustFind(t, res, "CKV_GHA_2", ".github/workflows/ci.yml")
	if w.Check != checks.CIWorkflow.ID || w.Kind != core.KindCI {
		t.Errorf("workflow finding filed under %s/%s", w.Check, w.Kind)
	}
	for _, f := range res.Findings {
		if f.Kind == core.KindGap {
			t.Errorf("unexpected gap %s @ %s", f.ID, f.Location)
		}
		if strings.Contains(f.Location.String(), "canary") || strings.Contains(f.Location.Resource, "/tree/") {
			t.Errorf("an internal path leaked into a finding: %s @ %s", f.ID, f.Location)
		}
	}
	if ptest.CheckStatus(res, checks.IaCMisconfig.ID) != core.CheckFail || ptest.CheckStatus(res, checks.ContainerBuild.ID) != core.CheckFail ||
		ptest.CheckStatus(res, checks.CIWorkflow.ID) != core.CheckFail {
		t.Errorf("checks: %+v", res.Checks)
	}
	if res.Stats["checksFailed"] != 30 || res.Stats["filesExamined"] != 5 {
		t.Errorf("stats %v", res.Stats)
	}
}

// What the suppressions in the tree hide when they work: recorded with policy.suppressions: honor.
var hidden = []string{
	"CKV_AWS_24 @ tf/main.tf", "CKV2_AWS_5 @ tf/main.tf", "CKV_DOCKER_2 @ Dockerfile", "CKV_K8S_16 @ k8s/pod.yaml",
	"CKV_K8S_20 @ k8s/pod.yaml", "CKV_AWS_24 @ cfn/template.yaml", "CKV_AWS_24 @ cfn/template.json",
	"CKV_AZURE_3 @ arm/template.json",
}

func TestReplaySuppressionsDenied(t *testing.T) {
	res := replay(t, "suppressed", "suppressed", "")
	ptest.MustBeOK(t, res)
	ids := findingIDs(res)
	for _, want := range hidden {
		if ids[want] == 0 {
			t.Errorf("suppressed finding %s is missing", want)
		}
	}
	// What .checkov.yaml skips is reported: the file was never shown to Checkov.
	for _, want := range []string{"CKV_AWS_23 @ tf/main.tf", "CKV_DOCKER_8 @ Dockerfile"} {
		if ids[want] == 0 {
			t.Errorf("finding %s skipped by .checkov.yaml is missing", want)
		}
	}
	if res.Stats["suppressionsDisarmed"] != 9 || res.Stats["checksSkipped"] != nil {
		t.Errorf("stats %v", res.Stats)
	}
	if len(res.Notes) != 2 || !strings.Contains(res.Notes[0], ".checkov.yaml") {
		t.Errorf("notes %v", res.Notes)
	}
}

func TestReplaySuppressionsHonored(t *testing.T) {
	res := replay(t, "suppressed-honor", "suppressed", honorConfig)
	ptest.MustBeOK(t, res)
	ids := findingIDs(res)
	for _, h := range hidden {
		if ids[h] != 0 {
			t.Errorf("finding %s should be suppressed with honor", h)
		}
	}
	// Honoring suppressions never extends to the configuration file.
	for _, want := range []string{"CKV_AWS_23 @ tf/main.tf", "CKV_DOCKER_8 @ Dockerfile"} {
		if ids[want] == 0 {
			t.Errorf("finding %s skipped by .checkov.yaml is missing with honor", want)
		}
	}
	for _, f := range res.Findings {
		if f.Kind == core.KindGap {
			t.Errorf("an honoured suppression was reported as %s @ %s", f.ID, f.Location)
		}
	}
	if res.Stats["checksSkipped"] != 9 || res.Stats["suppressionsDisarmed"] != nil {
		t.Errorf("stats %v", res.Stats)
	}
}

// The recording made with honor, read as if suppressions were denied: every skipped check becomes a gap.
// This is what happens when a suppression is of a kind disarm does not know.
func TestReplayUndisarmedSuppressionIsGap(t *testing.T) {
	res := replay(t, "suppressed-honor", "suppressed", "")
	ptest.MustBeOK(t, res)
	n := 0
	for _, f := range res.Findings {
		if f.ID == gapSuppressed {
			n++
			if f.Kind != core.KindGap || f.Severity != core.SeverityHigh || f.Location.Path == "" {
				t.Errorf("bad gap %+v", f)
			}
		}
	}
	if n != 9 {
		t.Errorf("%d gap.suppressed findings, want 9:\n%s", n, strings.Join(ptest.Listing(res), "\n"))
	}
	if ptest.CheckStatus(res, checks.CIWorkflow.ID) != core.CheckFail {
		t.Errorf("a skipped workflow check must leave ci.workflow failed")
	}
}

func TestReplayGaps(t *testing.T) {
	res := replay(t, "gaps", "gaps", "")
	ptest.MustBeOK(t, res)
	ids := findingIDs(res)
	for want, n := range map[string]int{
		"gap.terraform-module @ tf/main.tf":                       3, // remote, git, missing local
		"gap.terraform-outside @ tf/main.tf":                      1,
		"gap.dockerfile-name @ Dockerfile-prod":                   1,
		"gap.iac-unreported @ empty/Dockerfile":                   1,
		"gap.iac-unreported @ .github/workflows/broken.yml":       1,
		"gap.iac-unreported @ .github/workflows/notaworkflow.yml": 1,
		"gap.iac-unparsed @ settings.json":                        1,
		"gap.iac-unparsed @ tf/broken.tf":                         1,
		"gap.helm-partial @ chart/Chart.yaml":                     1,
		"CKV_AWS_3 @ tf/mod/main.tf":                              1,
		"CKV_K8S_16 @ chart/templates/pod.yaml":                   1,
		"CKV_K8S_16 @ overlay/kustomization.yaml":                 1,
		"CKV_K8S_16 @ overlay/pod.yaml":                           1,
	} {
		if ids[want] != n {
			t.Errorf("%s: %d, want %d", want, ids[want], n)
		}
	}
	for _, f := range res.Findings {
		if f.ID == gapModule && f.Location.Path == "" || f.ID == gapWarning || f.ID == gapResultOutside {
			t.Errorf("unexpected %s: %s", f.ID, f.Description)
		}
		if strings.Contains(f.Description, "?ref=") {
			t.Errorf("a module address was repeated with its query: %s", f.Description)
		}
	}
	helm := ptest.MustFind(t, res, "CKV_K8S_16", "chart/templates/pod.yaml")
	if helm.Location.Line != 0 || !strings.Contains(helm.Evidence, "Helm") {
		t.Errorf("helm finding %+v", helm)
	}
	kust := ptest.MustFind(t, res, "CKV_K8S_16", "overlay/kustomization.yaml")
	if kust.Location.Line != 0 || !strings.Contains(kust.Evidence, "Kustomize") {
		t.Errorf("kustomize finding %+v", kust)
	}
	unparsed := ptest.MustFind(t, res, gapUnparsed, "settings.json")
	if !strings.Contains(unparsed.Description, "terraform_plan") {
		t.Errorf("unparsed gap does not name the framework: %s", unparsed.Description)
	}
}
