package gcp

import (
	"strings"
	"testing"
)

// TestKnownGaps pins every limit the package documentation lists under "What this provider does not
// examine". Each case shows the limit and has a control showing that the test would notice if it went away.
func TestKnownGaps(t *testing.T) {
	t.Run("an export cut at a line end", func(t *testing.T) {
		a := resLine(t, typeBucket, bucket, map[string]any{})
		b := resLine(t, typeBucket, bucket+"2", map[string]any{})
		inv, _ := evaluate(t, nil, a) // b was lost with its line end
		if !inv.complete() || len(inv.gaps()) != 0 {
			t.Fatal("a cut at a line end is now noticed: update the documentation")
		}
		inv, _ = evaluate(t, nil, a, b[:len(b)/2]) // control: a cut inside a line
		if inv.complete() || len(gapsOf(inv, gapLine)) != 1 {
			t.Fatal("a cut inside a line is not noticed")
		}
	})

	t.Run("firewall deny rules and priorities", func(t *testing.T) {
		allow := fwData([]any{"0.0.0.0/0"}, tcp("22"))
		allow["priority"] = 1000
		deny := map[string]any{"direction": "INGRESS", "priority": 0, "sourceRanges": []any{"0.0.0.0/0"}, "denied": []any{tcp("22")}}
		denyName := fw + "-deny"
		_, ev := evaluate(t, nil, resLine(t, typeFirewall, fw, allow), resLine(t, typeFirewall, denyName, deny))
		if len(findingsOf(ev, "gcp.compute.firewall-open-ssh", fw)) != 1 {
			t.Fatal("an allow rule shadowed by a deny rule is no longer reported: update the documentation")
		}
		if len(findingsOf(ev, "gcp.compute.firewall-open-ssh", denyName)) != 0 { // control: deny rules are read
			t.Fatal("a deny rule is reported as open")
		}
	})

	t.Run("bucket ACLs", func(t *testing.T) {
		data := map[string]any{"iamConfiguration": map[string]any{"uniformBucketLevelAccess": map[string]any{"enabled": false}},
			"acl": []any{map[string]any{"entity": "allUsers", "role": "READER"}}}
		_, ev := evaluate(t, nil, resLine(t, typeBucket, bucket, data))
		if len(findingsOf(ev, "gcp.storage.public-bucket", bucket)) != 0 {
			t.Fatal("public ACLs are now examined: update the documentation")
		}
		if len(findingsOf(ev, "gcp.storage.uniform-access-off", bucket)) != 1 { // control: the bucket was examined
			t.Fatal("the bucket without uniform access is not reported")
		}
	})

	t.Run("inherited grants", func(t *testing.T) {
		orgName := "//cloudresourcemanager.googleapis.com/" + org
		orgPol := strings.Replace(polLine(t, typeOrganization, orgName, grant{"roles/storage.objectViewer", []string{"allUsers"}}), `["projects/1001","organizations/9001"]`, `["organizations/9001"]`, 1)
		s := baseSettings()
		s.Scope.Organizations = []string{org}
		_, ev := evaluate(t, s, orgPol, resLine(t, typeBucket, bucket, map[string]any{}))
		if len(findingsOf(ev, "gcp.storage.public-bucket", bucket)) != 0 {
			t.Fatal("inherited grants are now applied to buckets: update the documentation")
		}
		if len(findingsOf(ev, "gcp.iam.public-member", orgName)) != 1 { // control: the grant itself is seen
			t.Fatal("the organization grant is not reported")
		}
	})

	t.Run("organization policies and deny policies", func(t *testing.T) {
		line := `{"name":"//cloudresourcemanager.googleapis.com/projects/1001","assetType":"cloudresourcemanager.googleapis.com/Project","ancestors":["projects/1001"],"orgPolicy":[{"constraint":"constraints/iam.allowedPolicyMemberDomains"}]}`
		inv, ev := evaluate(t, nil, line)
		for _, f := range ev.findings {
			if !strings.HasPrefix(f.ID, "gap.") {
				t.Fatalf("an organization policy produced %s: update the documentation", f.ID)
			}
		}
		if g := gapsOf(inv, gapUnexamined); len(g) != 1 || !strings.Contains(g[0].Description, "orgPolicy") { // control
			t.Fatal("the organization policy is not listed as unexamined")
		}
	})

	t.Run("roles other than owner and editor", func(t *testing.T) {
		_, ev := evaluate(t, nil, polLine(t, typeProject, projName, grant{"roles/iam.securityAdmin", []string{"serviceAccount:app@sample.iam.gserviceaccount.com"}}))
		if len(findingsOf(ev, "gcp.iam.primitive-role-sa", projName)) != 0 {
			t.Fatal("admin roles are now judged: update the documentation")
		}
		_, ev = evaluate(t, nil, polLine(t, typeProject, projName, grant{"roles/owner", []string{"serviceAccount:app@sample.iam.gserviceaccount.com"}}))
		if len(findingsOf(ev, "gcp.iam.primitive-role-sa", projName)) != 1 { // control
			t.Fatal("roles/owner is not reported")
		}
	})

	t.Run("a credential under a neutral name", func(t *testing.T) {
		_, ev := evaluate(t, nil, resLine(t, typeRun, runSvc, runData(map[string]any{"name": "UPSTREAM_SETTING", "value": "fake-value-of-no-known-shape"})))
		if len(findingsOf(ev, "gcp.run.plain-secret-env", runSvc)) != 0 {
			t.Fatal("neutral names are now judged by value: update the documentation")
		}
		_, ev = evaluate(t, nil, resLine(t, typeRun, runSvc, runData(map[string]any{"name": "UPSTREAM_SECRET", "value": "fake-value-of-no-known-shape"})))
		if len(findingsOf(ev, "gcp.run.plain-secret-env", runSvc)) != 1 { // control
			t.Fatal("a credential name is not reported")
		}
	})

	t.Run("cloud run ingress", func(t *testing.T) {
		data := runData()
		data["metadata"] = map[string]any{"annotations": map[string]any{"run.googleapis.com/ingress": "internal"}}
		_, ev := evaluate(t, nil, resLine(t, typeRun, runSvc, data), polLine(t, typeRun, runSvc, grant{"roles/run.invoker", []string{"allUsers"}}))
		if len(findingsOf(ev, "gcp.run.public-invoker", runSvc)) != 1 {
			t.Fatal("ingress is now taken into account: update the documentation")
		}
		_, ev = evaluate(t, nil, resLine(t, typeRun, runSvc, data), polLine(t, typeRun, runSvc, grant{"roles/run.invoker", []string{"group:g@example.com"}}))
		if len(findingsOf(ev, "gcp.run.public-invoker", runSvc)) != 0 { // control
			t.Fatal("a private service is reported")
		}
	})

	t.Run("backends of other protocols", func(t *testing.T) {
		_, ev := evaluate(t, nil, resLine(t, typeBackend, backend, map[string]any{"loadBalancingScheme": "EXTERNAL", "protocol": "TCP"}))
		if len(findingsOf(ev, "gcp.lb.no-cloud-armor", backend)) != 0 {
			t.Fatal("TCP backends are now judged: update the documentation")
		}
		_, ev = evaluate(t, nil, resLine(t, typeBackend, backend, map[string]any{"loadBalancingScheme": "EXTERNAL", "protocol": "HTTP"}))
		if len(findingsOf(ev, "gcp.lb.no-cloud-armor", backend)) != 1 { // control
			t.Fatal("an HTTP backend is not reported")
		}
	})

	t.Run("keys of other purposes", func(t *testing.T) {
		_, ev := evaluate(t, nil, resLine(t, typeCryptoKey, cryptoK, map[string]any{"purpose": "ASYMMETRIC_DECRYPT"}))
		if len(findingsOf(ev, "gcp.kms.no-rotation", cryptoK)) != 0 {
			t.Fatal("asymmetric keys are now judged: update the documentation")
		}
		_, ev = evaluate(t, nil, resLine(t, typeCryptoKey, cryptoK, map[string]any{"purpose": "ENCRYPT_DECRYPT"}))
		if len(findingsOf(ev, "gcp.kms.no-rotation", cryptoK)) != 1 { // control
			t.Fatal("a symmetric key without rotation is not reported")
		}
	})

	t.Run("asset types without rules", func(t *testing.T) {
		inv, ev := evaluate(t, nil, resLine(t, "container.googleapis.com/Cluster", "//container.googleapis.com/projects/sample/locations/a/clusters/c", map[string]any{"legacyAbac": map[string]any{"enabled": true}}))
		for _, f := range ev.findings {
			if strings.Contains(f.Location.Resource, "clusters/c") {
				t.Fatalf("a cluster produced %s: update the documentation", f.ID)
			}
		}
		if g := gapsOf(inv, gapUnexamined); len(g) != 1 || !strings.Contains(g[0].Description, "container.googleapis.com/Cluster") { // control
			t.Fatal("the cluster is not listed as unexamined")
		}
	})
}
