package checkov

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/seraphicness/secgate/internal/providers/ptest"
)

// TestKnownGaps pins down what the package documentation lists under "What this provider does not examine".
// Each limit sits beside a control: the same weakness written so that it is examined, which must be found. If
// a limit goes away (a new version of Checkov reads upper-case endings, say), the limit's half fails and the
// documentation has to change. All of it is one run of the real image.
func TestKnownGaps(t *testing.T) {
	ptest.Integration(t)
	dir := t.TempDir()
	// Upper-case endings are not read.
	ptest.WriteFile(t, dir, "upper/main.TF", openSG)
	ptest.WriteFile(t, dir, "lower/main.tf", openSG)
	// YAML in a file with another ending is not read.
	ptest.WriteFile(t, dir, "k8s/pod.yaml.txt", privilegedPod)
	ptest.WriteFile(t, dir, "k8s/pod.yaml", privilegedPod)
	// A workflow outside .github/workflows is not one.
	wf := "on: push\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo \"${{ github.event.issue.title }}\"\n"
	ptest.WriteFile(t, dir, "ci/workflow.yml", wf)
	ptest.WriteFile(t, dir, ".github/workflows/ci.yml", wf)
	// A Helm chart is rendered with its default values only.
	ptest.WriteFile(t, dir, "chart-off/Chart.yaml", "apiVersion: v2\nname: web-off\nversion: 0.1.0\n")
	ptest.WriteFile(t, dir, "chart-off/values.yaml", "privileged: false\n")
	ptest.WriteFile(t, dir, "chart-off/values-prod.yaml", "privileged: true\n")
	ptest.WriteFile(t, dir, "chart-off/templates/pod.yaml", "apiVersion: v1\nkind: Pod\nmetadata:\n  name: p\nspec:\n  containers:\n    - name: c\n      image: example\n      securityContext:\n        privileged: {{ .Values.privileged }}\n")
	ptest.WriteFile(t, dir, "chart-on/Chart.yaml", "apiVersion: v2\nname: web-on\nversion: 0.1.0\n")
	ptest.WriteFile(t, dir, "chart-on/values.yaml", "privileged: true\n")
	ptest.WriteFile(t, dir, "chart-on/templates/pod.yaml", "apiVersion: v1\nkind: Pod\nmetadata:\n  name: p\nspec:\n  containers:\n    - name: c\n      image: example\n      securityContext:\n        privileged: {{ .Values.privileged }}\n")
	// A file on which no check applies does not appear in the report, and is not told apart from one passed over.
	ptest.WriteFile(t, dir, "vars/variables.tf", "variable \"x\" {\n  default = 1\n}\n")
	ptest.WriteFile(t, dir, "vars/broken.tf", "variable \"x\" {\n")
	// A module from outside the tree: what it sets up is not examined; the call is reported.
	ptest.WriteFile(t, dir, "remote/main.tf", "module \"m\" {\n  source = \"terraform-aws-modules/security-group/aws\"\n}\n")
	// A link is not followed.
	linked := false
	if err := os.Symlink(filepath.Join(dir, "lower"), filepath.Join(dir, "linked")); err == nil {
		linked = true
	}

	res := ptest.Run(t, New(), dir, "")
	ptest.MustBeOK(t, res)
	listing := strings.Join(ptest.Listing(res), "\n")
	none := func(id, where string) {
		t.Helper()
		if len(ptest.Find(res, id, where)) != 0 {
			t.Errorf("limit gone: %s at %s is reported now; update the documentation\n%s", id, where, listing)
		}
	}

	none("CKV_AWS_24", "upper/main.TF")
	ptest.MustFind(t, res, "CKV_AWS_24", "lower/main.tf")

	none("CKV_K8S_16", "k8s/pod.yaml.txt")
	ptest.MustFind(t, res, "CKV_K8S_16", "k8s/pod.yaml")

	none("CKV_GHA_2", "ci/workflow.yml")
	ptest.MustFind(t, res, "CKV_GHA_2", ".github/workflows/ci.yml")

	none("CKV_K8S_16", "chart-off/")
	ptest.MustFind(t, res, "CKV_K8S_16", "chart-on/templates/pod.yaml")
	ptest.MustFind(t, res, gapHelmPartial, "chart-off/Chart.yaml")

	for _, f := range res.Findings {
		if f.Location.Path == "vars/variables.tf" {
			t.Errorf("limit gone: %s reported for a file without resources", f.ID)
		}
	}
	ptest.MustFind(t, res, gapUnparsed, "vars/broken.tf")

	ptest.MustFind(t, res, gapModule, "remote/main.tf")
	none("CKV_AWS_24", "remote/")

	if linked {
		none("CKV_AWS_24", "linked/")
	} else {
		t.Log("no symbolic link could be made here; the link half was not run")
	}
}
