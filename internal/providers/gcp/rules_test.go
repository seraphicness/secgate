package gcp

import (
	"strings"
	"testing"

	"github.com/seraphicness/secgate/internal/core"
)

const (
	bucket   = "//storage.googleapis.com/sample-bucket"
	fw       = "//compute.googleapis.com/projects/sample/global/firewalls/fw-1"
	vm       = "//compute.googleapis.com/projects/sample/zones/zone-a/instances/vm-1"
	sqlInst  = "//sqladmin.googleapis.com/projects/sample/instances/db-1"
	runSvc   = "//run.googleapis.com/projects/sample/locations/region-a/services/svc-1"
	fn       = "//cloudfunctions.googleapis.com/projects/sample/locations/region-a/functions/fn-1"
	saKey    = "//iam.googleapis.com/projects/sample/serviceAccounts/app@sample.iam.gserviceaccount.com/keys/k1"
	secret   = "//secretmanager.googleapis.com/projects/1001/secrets/s1"
	cryptoK  = "//cloudkms.googleapis.com/projects/sample/locations/global/keyRings/r/cryptoKeys/k"
	backend  = "//compute.googleapis.com/projects/sample/global/backendServices/be-1"
	binauthz = "//binaryauthorization.googleapis.com/projects/1001/policy"
	topic    = "//pubsub.googleapis.com/projects/sample/topics/t1"
	defSA    = "serviceAccount:1001-compute@developer.gserviceaccount.com"
)

type ruleCase struct {
	name     string
	lines    func(t testing.TB) []string
	settings func(s *settings)
	id       string
	resource string
	catch    bool
	sev      core.Severity
}

func fwData(ranges []any, allowed ...map[string]any) map[string]any {
	al := []any{}
	for _, a := range allowed {
		al = append(al, a)
	}
	d := map[string]any{"direction": "INGRESS", "allowed": al, "disabled": false}
	if ranges != nil {
		d["sourceRanges"] = ranges
	}
	return d
}

func tcp(ports ...any) map[string]any {
	if len(ports) == 0 {
		return map[string]any{"IPProtocol": "tcp"}
	}
	return map[string]any{"IPProtocol": "tcp", "ports": ports}
}

func one(fn func(t testing.TB) string) func(t testing.TB) []string {
	return func(t testing.TB) []string { return []string{fn(t)} }
}

func runData(env ...map[string]any) map[string]any {
	e := []any{}
	for _, x := range env {
		e = append(e, x)
	}
	return map[string]any{"apiVersion": "serving.knative.dev/v1", "kind": "Service",
		"spec": map[string]any{"template": map[string]any{"spec": map[string]any{"containers": []any{map[string]any{"image": "img", "env": e}}}}}}
}

func TestRules(t *testing.T) {
	var cases = []ruleCase{
		// Public buckets.
		{name: "bucket to allUsers", id: "gcp.storage.public-bucket", resource: bucket, catch: true, sev: core.SeverityHigh,
			lines: one(func(t testing.TB) string {
				return polLine(t, typeBucket, bucket, grant{"roles/storage.objectViewer", []string{"allUsers"}})
			})},
		{name: "bucket to allAuthenticatedUsers", id: "gcp.storage.public-bucket", resource: bucket, catch: true,
			lines: one(func(t testing.TB) string {
				return polLine(t, typeBucket, bucket, grant{"roles/storage.objectViewer", []string{"allAuthenticatedUsers"}})
			})},
		{name: "bucket to a group", id: "gcp.storage.public-bucket", resource: bucket,
			lines: one(func(t testing.TB) string {
				return polLine(t, typeBucket, bucket, grant{"roles/storage.objectViewer", []string{"group:team@example.com"}})
			})},
		{name: "bucket declared public", id: "gcp.storage.public-bucket", resource: bucket,
			settings: func(s *settings) { s.PublicBuckets = []string{bucket} },
			lines: one(func(t testing.TB) string {
				return polLine(t, typeBucket, bucket, grant{"roles/storage.objectViewer", []string{"allUsers"}})
			})},
		{name: "bucket matching a public prefix", id: "gcp.storage.public-bucket", resource: bucket,
			settings: func(s *settings) { s.PublicBuckets = []string{"//storage.googleapis.com/sample-bucket/**"} },
			lines: one(func(t testing.TB) string {
				return polLine(t, typeBucket, bucket, grant{"roles/storage.objectViewer", []string{"allUsers"}})
			})},
		// Uniform bucket-level access.
		{name: "UBLA off", id: "gcp.storage.uniform-access-off", resource: bucket, catch: true, sev: core.SeverityMedium,
			lines: one(func(t testing.TB) string {
				return resLine(t, typeBucket, bucket, map[string]any{"iamConfiguration": map[string]any{"uniformBucketLevelAccess": map[string]any{"enabled": false}}})
			})},
		{name: "UBLA absent", id: "gcp.storage.uniform-access-off", resource: bucket, catch: true,
			lines: one(func(t testing.TB) string {
				return resLine(t, typeBucket, bucket, map[string]any{"name": "sample-bucket"})
			})},
		{name: "UBLA on", id: "gcp.storage.uniform-access-off", resource: bucket,
			lines: one(func(t testing.TB) string {
				return resLine(t, typeBucket, bucket, map[string]any{"iamConfiguration": map[string]any{"uniformBucketLevelAccess": map[string]any{"enabled": true}}})
			})},
		{name: "UBLA as text", id: gapUnreadable, resource: bucket, catch: true,
			lines: one(func(t testing.TB) string {
				return resLine(t, typeBucket, bucket, map[string]any{"iamConfiguration": map[string]any{"uniformBucketLevelAccess": map[string]any{"enabled": "true"}}})
			})},
		// Cloud Run and functions.
		{name: "run public", id: "gcp.run.public-invoker", resource: runSvc, catch: true, sev: core.SeverityHigh,
			lines: one(func(t testing.TB) string {
				return polLine(t, typeRun, runSvc, grant{"roles/run.invoker", []string{"allUsers"}})
			})},
		{name: "run declared public", id: "gcp.run.public-invoker", resource: runSvc,
			settings: func(s *settings) { s.PublicServices = []string{runSvc} },
			lines: one(func(t testing.TB) string {
				return polLine(t, typeRun, runSvc, grant{"roles/run.invoker", []string{"allUsers"}})
			})},
		{name: "run declared public elsewhere", id: "gcp.run.public-invoker", resource: runSvc, catch: true,
			settings: func(s *settings) { s.PublicServices = []string{runSvc + "-other"} },
			lines: one(func(t testing.TB) string {
				return polLine(t, typeRun, runSvc, grant{"roles/run.invoker", []string{"allUsers"}})
			})},
		{name: "run invoker to a service account", id: "gcp.run.public-invoker", resource: runSvc,
			lines: one(func(t testing.TB) string {
				return polLine(t, typeRun, runSvc, grant{"roles/run.invoker", []string{"serviceAccount:caller@sample.iam.gserviceaccount.com"}})
			})},
		{name: "function public", id: "gcp.functions.public-invoker", resource: fn, catch: true,
			lines: one(func(t testing.TB) string {
				return polLine(t, typeFunction, fn, grant{"roles/cloudfunctions.invoker", []string{"allAuthenticatedUsers"}})
			})},
		{name: "topic public", id: "gcp.iam.public-member", resource: topic, catch: true,
			lines: one(func(t testing.TB) string {
				return polLine(t, "pubsub.googleapis.com/Topic", topic, grant{"roles/pubsub.publisher", []string{"allUsers"}})
			})},
		{name: "topic private", id: "gcp.iam.public-member", resource: topic,
			lines: one(func(t testing.TB) string {
				return polLine(t, "pubsub.googleapis.com/Topic", topic, grant{"roles/pubsub.publisher", []string{"user:someone@example.com"}})
			})},
		{name: "unknown member form", id: gapUnreadable, resource: topic, catch: true,
			lines: one(func(t testing.TB) string {
				return polLine(t, "pubsub.googleapis.com/Topic", topic, grant{"roles/pubsub.publisher", []string{"robot:someone"}})
			})},
		// Basic roles.
		{name: "editor to a service account", id: "gcp.iam.primitive-role-sa", resource: projName, catch: true, sev: core.SeverityHigh,
			lines: one(func(t testing.TB) string {
				return polLine(t, typeProject, projName, grant{"roles/editor", []string{"serviceAccount:app@sample.iam.gserviceaccount.com"}})
			})},
		{name: "owner to a user", id: "gcp.iam.primitive-role-user", resource: projName, catch: true, sev: core.SeverityMedium,
			lines: one(func(t testing.TB) string {
				return polLine(t, typeProject, projName, grant{"roles/owner", []string{"user:someone@example.com"}})
			})},
		{name: "viewer to a service account", id: "gcp.iam.primitive-role-sa", resource: projName,
			lines: one(func(t testing.TB) string {
				return polLine(t, typeProject, projName, grant{"roles/viewer", []string{"serviceAccount:app@sample.iam.gserviceaccount.com"}})
			})},
		{name: "editor to a deleted account", id: "gcp.iam.primitive-role-user", resource: projName,
			lines: one(func(t testing.TB) string {
				return polLine(t, typeProject, projName, grant{"roles/editor", []string{"deleted:user:gone@example.com?uid=1"}})
			})},
		{name: "editor to the default compute SA", id: "gcp.iam.default-sa-editor", resource: projName, catch: true, sev: core.SeverityHigh,
			lines: one(func(t testing.TB) string {
				return polLine(t, typeProject, projName, grant{"roles/editor", []string{defSA}})
			})},
		{name: "editor to the App Engine SA", id: "gcp.iam.default-sa-editor", resource: projName, catch: true,
			lines: one(func(t testing.TB) string {
				return polLine(t, typeProject, projName, grant{"roles/editor", []string{"serviceAccount:sample-app@appspot.gserviceaccount.com"}})
			})},
		{name: "default SA is not a generic SA", id: "gcp.iam.primitive-role-sa", resource: projName,
			lines: one(func(t testing.TB) string {
				return polLine(t, typeProject, projName, grant{"roles/editor", []string{defSA}})
			})},
		{name: "default SA with a narrow role", id: "gcp.iam.default-sa-editor", resource: projName,
			lines: one(func(t testing.TB) string {
				return polLine(t, typeProject, projName, grant{"roles/logging.logWriter", []string{defSA}})
			})},
		// Firewalls.
		{name: "ssh to the world", id: "gcp.compute.firewall-open-ssh", resource: fw, catch: true, sev: core.SeverityHigh,
			lines: one(func(t testing.TB) string { return resLine(t, typeFirewall, fw, fwData([]any{"0.0.0.0/0"}, tcp("22"))) })},
		{name: "ssh in a range to the world", id: "gcp.compute.firewall-open-ssh", resource: fw, catch: true,
			lines: one(func(t testing.TB) string {
				return resLine(t, typeFirewall, fw, fwData([]any{"0.0.0.0/0"}, tcp("20-25")))
			})},
		{name: "ssh to two halves", id: "gcp.compute.firewall-open-ssh", resource: fw, catch: true,
			lines: one(func(t testing.TB) string {
				return resLine(t, typeFirewall, fw, fwData([]any{"0.0.0.0/1", "128.0.0.0/1"}, tcp("22")))
			})},
		{name: "ssh over ipv6", id: "gcp.compute.firewall-open-ssh", resource: fw, catch: true,
			lines: one(func(t testing.TB) string { return resLine(t, typeFirewall, fw, fwData([]any{"::/0"}, tcp("22"))) })},
		{name: "ssh by protocol number", id: "gcp.compute.firewall-open-ssh", resource: fw, catch: true,
			lines: one(func(t testing.TB) string {
				return resLine(t, typeFirewall, fw, fwData([]any{"0.0.0.0/0"}, map[string]any{"IPProtocol": "6", "ports": []any{"22"}}))
			})},
		{name: "ssh from one half only", id: "gcp.compute.firewall-open-ssh", resource: fw,
			lines: one(func(t testing.TB) string { return resLine(t, typeFirewall, fw, fwData([]any{"0.0.0.0/1"}, tcp("22"))) })},
		{name: "ssh from IAP", id: "gcp.compute.firewall-open-ssh", resource: fw,
			lines: one(func(t testing.TB) string {
				return resLine(t, typeFirewall, fw, fwData([]any{"35.235.240.0/20"}, tcp("22")))
			})},
		{name: "ssh egress", id: "gcp.compute.firewall-open-ssh", resource: fw,
			lines: one(func(t testing.TB) string {
				d := fwData([]any{"0.0.0.0/0"}, tcp("22"))
				d["direction"] = "EGRESS"
				return resLine(t, typeFirewall, fw, d)
			})},
		{name: "ssh disabled", id: "gcp.compute.firewall-open-ssh", resource: fw,
			lines: one(func(t testing.TB) string {
				d := fwData([]any{"0.0.0.0/0"}, tcp("22"))
				d["disabled"] = true
				return resLine(t, typeFirewall, fw, d)
			})},
		{name: "https to the world", id: "gcp.compute.firewall-open-ssh", resource: fw,
			lines: one(func(t testing.TB) string { return resLine(t, typeFirewall, fw, fwData([]any{"0.0.0.0/0"}, tcp("443"))) })},
		{name: "ssh from source tags only", id: "gcp.compute.firewall-open-ssh", resource: fw,
			lines: one(func(t testing.TB) string {
				d := fwData(nil, tcp("22"))
				d["sourceTags"] = []any{"bastion"}
				return resLine(t, typeFirewall, fw, d)
			})},
		{name: "ssh without any source", id: "gcp.compute.firewall-open-ssh", resource: fw, catch: true,
			lines: one(func(t testing.TB) string { return resLine(t, typeFirewall, fw, fwData(nil, tcp("22"))) })},
		{name: "rdp to the world", id: "gcp.compute.firewall-open-rdp", resource: fw, catch: true,
			lines: one(func(t testing.TB) string {
				return resLine(t, typeFirewall, fw, fwData([]any{"0.0.0.0/0"}, map[string]any{"IPProtocol": "udp", "ports": []any{"3389"}}))
			})},
		{name: "rdp neighbour port", id: "gcp.compute.firewall-open-rdp", resource: fw,
			lines: one(func(t testing.TB) string {
				return resLine(t, typeFirewall, fw, fwData([]any{"0.0.0.0/0"}, tcp("3390")))
			})},
		{name: "all protocols", id: "gcp.compute.firewall-open-all", resource: fw, catch: true, sev: core.SeverityCritical,
			lines: one(func(t testing.TB) string {
				return resLine(t, typeFirewall, fw, fwData([]any{"0.0.0.0/0"}, map[string]any{"IPProtocol": "all"}))
			})},
		{name: "tcp without ports", id: "gcp.compute.firewall-open-all", resource: fw, catch: true,
			lines: one(func(t testing.TB) string { return resLine(t, typeFirewall, fw, fwData([]any{"0.0.0.0/0"}, tcp())) })},
		{name: "tcp full range", id: "gcp.compute.firewall-open-all", resource: fw, catch: true,
			lines: one(func(t testing.TB) string {
				return resLine(t, typeFirewall, fw, fwData([]any{"0.0.0.0/0"}, tcp("0-65535")))
			})},
		{name: "icmp to the world", id: "gcp.compute.firewall-open-all", resource: fw,
			lines: one(func(t testing.TB) string {
				return resLine(t, typeFirewall, fw, fwData([]any{"0.0.0.0/0"}, map[string]any{"IPProtocol": "icmp"}))
			})},
		{name: "source range not a CIDR", id: gapUnreadable, resource: fw, catch: true,
			lines: one(func(t testing.TB) string { return resLine(t, typeFirewall, fw, fwData([]any{"anywhere"}, tcp("22"))) })},
		{name: "reversed port range", id: gapUnreadable, resource: fw, catch: true,
			lines: one(func(t testing.TB) string {
				return resLine(t, typeFirewall, fw, fwData([]any{"0.0.0.0/0"}, tcp("30-20")))
			})},
		{name: "run password given as a secret name", id: "gcp.run.plain-secret-env", resource: runSvc,
			lines: one(func(t testing.TB) string {
				return resLine(t, typeRun, runSvc, runData(map[string]any{"name": "DB_PASSWORD", "value": "projects/1001/secrets/db/versions/latest"}))
			})},
		{name: "unknown direction", id: gapUnreadable, resource: fw, catch: true,
			lines: one(func(t testing.TB) string {
				d := fwData([]any{"0.0.0.0/0"}, tcp("22"))
				d["direction"] = "SIDEWAYS"
				return resLine(t, typeFirewall, fw, d)
			})},
		// Instances.
		{name: "vm with external ip", id: "gcp.compute.public-ip", resource: vm, catch: true, sev: core.SeverityMedium,
			lines: one(func(t testing.TB) string {
				return resLine(t, typeInstance, vm, map[string]any{"networkInterfaces": []any{map[string]any{"accessConfigs": []any{map[string]any{"type": "ONE_TO_ONE_NAT", "name": "External NAT"}}}}})
			})},
		{name: "vm with ipv6 access", id: "gcp.compute.public-ip", resource: vm, catch: true,
			lines: one(func(t testing.TB) string {
				return resLine(t, typeInstance, vm, map[string]any{"networkInterfaces": []any{map[string]any{"ipv6AccessConfigs": []any{map[string]any{"type": "DIRECT_IPV6"}}}}})
			})},
		{name: "vm internal only", id: "gcp.compute.public-ip", resource: vm,
			lines: one(func(t testing.TB) string {
				return resLine(t, typeInstance, vm, map[string]any{"networkInterfaces": []any{map[string]any{"networkIP": "10.0.0.2"}}})
			})},
		{name: "vm default SA full scope", id: "gcp.compute.default-sa-full-scope", resource: vm, catch: true, sev: core.SeverityHigh,
			lines: one(func(t testing.TB) string {
				return resLine(t, typeInstance, vm, map[string]any{"serviceAccounts": []any{map[string]any{"email": "1001-compute@developer.gserviceaccount.com", "scopes": []any{scopeCloudPlatform}}}})
			})},
		{name: "vm default SA narrow scope", id: "gcp.compute.default-sa", resource: vm, catch: true, sev: core.SeverityLow,
			lines: one(func(t testing.TB) string {
				return resLine(t, typeInstance, vm, map[string]any{"serviceAccounts": []any{map[string]any{"email": "1001-compute@developer.gserviceaccount.com", "scopes": []any{"https://www.googleapis.com/auth/logging.write"}}}})
			})},
		{name: "vm own SA full scope", id: "gcp.compute.default-sa-full-scope", resource: vm,
			lines: one(func(t testing.TB) string {
				return resLine(t, typeInstance, vm, map[string]any{"serviceAccounts": []any{map[string]any{"email": "vm@sample.iam.gserviceaccount.com", "scopes": []any{scopeCloudPlatform}}}})
			})},
		// Cloud SQL.
		{name: "sql open to all", id: "gcp.sql.open-authorized-network", resource: sqlInst, catch: true, sev: core.SeverityCritical,
			lines: one(func(t testing.TB) string {
				return resLine(t, typeSQL, sqlInst, map[string]any{"settings": map[string]any{"ipConfiguration": map[string]any{"ipv4Enabled": true, "authorizedNetworks": []any{map[string]any{"value": "0.0.0.0/0"}}}}})
			})},
		{name: "sql restricted", id: "gcp.sql.open-authorized-network", resource: sqlInst,
			lines: one(func(t testing.TB) string {
				return resLine(t, typeSQL, sqlInst, map[string]any{"settings": map[string]any{"ipConfiguration": map[string]any{"ipv4Enabled": true, "authorizedNetworks": []any{map[string]any{"value": "203.0.113.0/24"}}}}})
			})},
		{name: "sql restricted but public ip", id: "gcp.sql.public-ip", resource: sqlInst, catch: true, sev: core.SeverityLow,
			lines: one(func(t testing.TB) string {
				return resLine(t, typeSQL, sqlInst, map[string]any{"settings": map[string]any{"ipConfiguration": map[string]any{"ipv4Enabled": true, "authorizedNetworks": []any{map[string]any{"value": "203.0.113.0/24"}}}}})
			})},
		{name: "sql private", id: "gcp.sql.public-ip", resource: sqlInst,
			lines: one(func(t testing.TB) string {
				return resLine(t, typeSQL, sqlInst, map[string]any{"settings": map[string]any{"ipConfiguration": map[string]any{"ipv4Enabled": false, "authorizedNetworks": []any{map[string]any{"value": "0.0.0.0/0"}}}}})
			})},
		// Load balancers.
		{name: "external https backend without armor", id: "gcp.lb.no-cloud-armor", resource: backend, catch: true,
			lines: one(func(t testing.TB) string {
				return resLine(t, typeBackend, backend, map[string]any{"loadBalancingScheme": "EXTERNAL_MANAGED", "protocol": "HTTPS"})
			})},
		{name: "external backend with armor", id: "gcp.lb.no-cloud-armor", resource: backend,
			lines: one(func(t testing.TB) string {
				return resLine(t, typeBackend, backend, map[string]any{"loadBalancingScheme": "EXTERNAL", "protocol": "HTTP", "securityPolicy": "https://compute.googleapis.com/compute/v1/projects/sample/global/securityPolicies/p"})
			})},
		{name: "internal backend", id: "gcp.lb.no-cloud-armor", resource: backend,
			lines: one(func(t testing.TB) string {
				return resLine(t, typeBackend, backend, map[string]any{"loadBalancingScheme": "INTERNAL_MANAGED", "protocol": "HTTP"})
			})},
		// Service account keys.
		{name: "user-managed key", id: "gcp.iam.sa-user-managed-key", resource: saKey, catch: true,
			lines: one(func(t testing.TB) string {
				return resLine(t, typeSAKey, saKey, map[string]any{"keyType": "USER_MANAGED", "validAfterTime": "2026-05-01T00:00:00Z"})
			})},
		{name: "system-managed key", id: "gcp.iam.sa-user-managed-key", resource: saKey,
			lines: one(func(t testing.TB) string {
				return resLine(t, typeSAKey, saKey, map[string]any{"keyType": "SYSTEM_MANAGED", "validAfterTime": "2020-05-01T00:00:00Z"})
			})},
		{name: "disabled user-managed key", id: "gcp.iam.sa-user-managed-key", resource: saKey,
			lines: one(func(t testing.TB) string {
				return resLine(t, typeSAKey, saKey, map[string]any{"keyType": "USER_MANAGED", "disabled": true, "validAfterTime": "2020-05-01T00:00:00Z"})
			})},
		{name: "old key", id: "gcp.iam.sa-key-not-rotated", resource: saKey, catch: true, sev: core.SeverityHigh,
			lines: one(func(t testing.TB) string {
				return resLine(t, typeSAKey, saKey, map[string]any{"keyType": "USER_MANAGED", "validAfterTime": "2026-02-01T00:00:00Z"})
			})},
		{name: "young key", id: "gcp.iam.sa-key-not-rotated", resource: saKey,
			lines: one(func(t testing.TB) string {
				return resLine(t, typeSAKey, saKey, map[string]any{"keyType": "USER_MANAGED", "validAfterTime": "2026-03-05T00:00:00Z"})
			})},
		{name: "unknown key type", id: gapUnreadable, resource: saKey, catch: true,
			lines: one(func(t testing.TB) string { return resLine(t, typeSAKey, saKey, map[string]any{"keyType": "QUANTUM"}) })},
		// Plain secrets in environment variables.
		{name: "run password env", id: "gcp.run.plain-secret-env", resource: runSvc, catch: true, sev: core.SeverityHigh,
			lines: one(func(t testing.TB) string {
				return resLine(t, typeRun, runSvc, runData(map[string]any{"name": "DB_PASSWORD", "value": "not-a-real-password"}))
			})},
		{name: "run url with password", id: "gcp.run.plain-secret-env", resource: runSvc, catch: true,
			lines: one(func(t testing.TB) string {
				return resLine(t, typeRun, runSvc, runData(map[string]any{"name": "DATABASE", "value": "postgres://app:fake-pass@db.example.invalid/app"}))
			})},
		{name: "run token-shaped value", id: "gcp.run.plain-secret-env", resource: runSvc, catch: true,
			lines: one(func(t testing.TB) string {
				return resLine(t, typeRun, runSvc, runData(map[string]any{"name": "UPSTREAM", "value": "ghp_" + strings.Repeat("A", 36)}))
			})},
		{name: "run secret reference", id: "gcp.run.plain-secret-env", resource: runSvc,
			lines: one(func(t testing.TB) string {
				return resLine(t, typeRun, runSvc, runData(map[string]any{"name": "DB_PASSWORD", "valueFrom": map[string]any{"secretKeyRef": map[string]any{"name": "db", "key": "latest"}}}))
			})},
		{name: "run token url", id: "gcp.run.plain-secret-env", resource: runSvc,
			lines: one(func(t testing.TB) string {
				return resLine(t, typeRun, runSvc, runData(map[string]any{"name": "TOKEN_URL", "value": "https://auth.example.invalid/token"}))
			})},
		{name: "run plain setting", id: "gcp.run.plain-secret-env", resource: runSvc,
			lines: one(func(t testing.TB) string {
				return resLine(t, typeRun, runSvc, runData(map[string]any{"name": "LOG_LEVEL", "value": "debug"}))
			})},
		{name: "run other representation", id: gapUnreadable, resource: runSvc, catch: true,
			lines: one(func(t testing.TB) string {
				return resLine(t, typeRun, runSvc, map[string]any{"apiVersion": "v2", "template": map[string]any{}})
			})},
		{name: "function secret env", id: "gcp.functions.plain-secret-env", resource: fn, catch: true,
			lines: one(func(t testing.TB) string {
				return resLine(t, typeFunction, fn, map[string]any{"serviceConfig": map[string]any{"environmentVariables": map[string]any{"API_KEY": "fake-key-value"}}})
			})},
		{name: "function build secret env", id: "gcp.functions.plain-secret-env", resource: fn, catch: true,
			lines: one(func(t testing.TB) string {
				return resLine(t, typeFunction, fn, map[string]any{"buildConfig": map[string]any{"environmentVariables": map[string]any{"NPM_TOKEN": "fake-token-value"}}})
			})},
		{name: "function first generation", id: "gcp.functions.plain-secret-env", resource: fn, catch: true,
			lines: one(func(t testing.TB) string {
				return resLine(t, typeFunctionV1, fn, map[string]any{"environmentVariables": map[string]any{"CLIENT_SECRET": "fake-secret-value"}})
			})},
		{name: "function plain env", id: "gcp.functions.plain-secret-env", resource: fn,
			lines: one(func(t testing.TB) string {
				return resLine(t, typeFunction, fn, map[string]any{"serviceConfig": map[string]any{"environmentVariables": map[string]any{"REGION": "region-a"}}})
			})},
		// Secret Manager and KMS rotation.
		{name: "secret without rotation", id: "gcp.secretmanager.no-rotation", resource: secret, catch: true, sev: core.SeverityLow,
			lines: one(func(t testing.TB) string {
				return resLine(t, typeSecret, secret, map[string]any{"name": "projects/1001/secrets/s1"})
			})},
		{name: "secret with rotation", id: "gcp.secretmanager.no-rotation", resource: secret,
			lines: one(func(t testing.TB) string {
				return resLine(t, typeSecret, secret, map[string]any{"rotation": map[string]any{"nextRotationTime": "2026-07-01T00:00:00Z"}})
			})},
		{name: "kms without rotation", id: "gcp.kms.no-rotation", resource: cryptoK, catch: true, sev: core.SeverityMedium,
			lines: one(func(t testing.TB) string {
				return resLine(t, typeCryptoKey, cryptoK, map[string]any{"purpose": "ENCRYPT_DECRYPT"})
			})},
		{name: "kms rotating too slowly", id: "gcp.kms.no-rotation", resource: cryptoK, catch: true,
			lines: one(func(t testing.TB) string {
				return resLine(t, typeCryptoKey, cryptoK, map[string]any{"purpose": "ENCRYPT_DECRYPT", "rotationPeriod": "7776000.5s"})
			})},
		{name: "kms rotating at the limit", id: "gcp.kms.no-rotation", resource: cryptoK,
			lines: one(func(t testing.TB) string {
				return resLine(t, typeCryptoKey, cryptoK, map[string]any{"purpose": "ENCRYPT_DECRYPT", "rotationPeriod": "7776000.000s"})
			})},
		{name: "kms signing key", id: "gcp.kms.no-rotation", resource: cryptoK,
			lines: one(func(t testing.TB) string {
				return resLine(t, typeCryptoKey, cryptoK, map[string]any{"purpose": "ASYMMETRIC_SIGN"})
			})},
		{name: "kms bad period", id: gapUnreadable, resource: cryptoK, catch: true,
			lines: one(func(t testing.TB) string {
				return resLine(t, typeCryptoKey, cryptoK, map[string]any{"purpose": "ENCRYPT_DECRYPT", "rotationPeriod": "90d"})
			})},
		// Binary Authorization.
		{name: "binauthz allow all", id: "gcp.binauthz.allow-all", resource: binauthz, catch: true,
			lines: one(func(t testing.TB) string {
				return resLine(t, typeBinAuthzPolicy, binauthz, map[string]any{"defaultAdmissionRule": map[string]any{"evaluationMode": "ALWAYS_ALLOW", "enforcementMode": "ENFORCED_BLOCK_AND_AUDIT_LOG"}})
			})},
		{name: "binauthz cluster rule allow all", id: "gcp.binauthz.allow-all", resource: binauthz, catch: true,
			lines: one(func(t testing.TB) string {
				return resLine(t, typeBinAuthzPolicy, binauthz, map[string]any{
					"defaultAdmissionRule":  map[string]any{"evaluationMode": "ALWAYS_DENY", "enforcementMode": "ENFORCED_BLOCK_AND_AUDIT_LOG"},
					"clusterAdmissionRules": map[string]any{"zone-a.c1": map[string]any{"evaluationMode": "ALWAYS_ALLOW", "enforcementMode": "ENFORCED_BLOCK_AND_AUDIT_LOG"}}})
			})},
		{name: "binauthz dry run", id: "gcp.binauthz.dry-run", resource: binauthz, catch: true,
			lines: one(func(t testing.TB) string {
				return resLine(t, typeBinAuthzPolicy, binauthz, map[string]any{"defaultAdmissionRule": map[string]any{"evaluationMode": "REQUIRE_ATTESTATION", "enforcementMode": "DRYRUN_AUDIT_LOG_ONLY"}})
			})},
		{name: "binauthz enforced", id: "gcp.binauthz.allow-all", resource: binauthz,
			lines: one(func(t testing.TB) string {
				return resLine(t, typeBinAuthzPolicy, binauthz, map[string]any{"defaultAdmissionRule": map[string]any{"evaluationMode": "REQUIRE_ATTESTATION", "enforcementMode": "ENFORCED_BLOCK_AND_AUDIT_LOG"}})
			})},
		{name: "binauthz absent in another project", id: "gcp.binauthz.absent", resource: "//cloudresourcemanager.googleapis.com/projects/2002", catch: true,
			settings: func(s *settings) { s.Scope.Projects = append(s.Scope.Projects, otherPrj) },
			lines: one(func(t testing.TB) string {
				return resLine(t, typeBinAuthzPolicy, binauthz, map[string]any{"defaultAdmissionRule": map[string]any{"evaluationMode": "REQUIRE_ATTESTATION", "enforcementMode": "ENFORCED_BLOCK_AND_AUDIT_LOG"}})
			})},
		{name: "binauthz declared absent", id: "gcp.binauthz.absent", resource: projName, catch: true,
			settings: func(s *settings) { s.ExpectNone = []string{typeBinAuthzPolicy} },
			lines:    func(t testing.TB) []string { return nil }},
		{name: "binauthz unknown mode", id: gapUnreadable, resource: binauthz, catch: true,
			lines: one(func(t testing.TB) string {
				return resLine(t, typeBinAuthzPolicy, binauthz, map[string]any{"defaultAdmissionRule": map[string]any{"evaluationMode": "MAYBE", "enforcementMode": "ENFORCED_BLOCK_AND_AUDIT_LOG"}})
			})},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := baseSettings()
			if tc.settings != nil {
				tc.settings(s)
			}
			_, ev := evaluate(t, s, tc.lines(t)...)
			got := findingsOf(ev, tc.id, tc.resource)
			if tc.catch && len(got) == 0 {
				t.Fatalf("%s not reported at %s; reported:%s", tc.id, tc.resource, listing(ev.findings))
			}
			if !tc.catch && len(got) > 0 {
				t.Fatalf("%s reported at %s although it must not be:%s", tc.id, tc.resource, listing(got))
			}
			if !tc.catch {
				if u := findingsOf(ev, gapUnreadable, tc.resource); len(u) > 0 && tc.resource != "" {
					t.Fatalf("the must-not-catch case is unreadable instead of clean:%s\n%s", listing(u), u[0].Description)
				}
			}
			if tc.catch && tc.sev != "" && got[0].Severity != tc.sev {
				t.Errorf("severity %s, want %s", got[0].Severity, tc.sev)
			}
			for _, f := range ev.findings {
				f.Provider = ID
				if err := f.Normalize(); err != nil {
					t.Errorf("invalid finding: %v", err)
				}
			}
		})
	}
}
