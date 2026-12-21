// Package gcp examines the security posture of a Google Cloud estate from a Cloud Asset Inventory export: who
// is granted what, what is open to the internet, how credentials and keys are kept, whether audit logs are on,
// and whether deployments are restricted to attested images.
//
// # Input
//
// The provider never calls Google Cloud by itself (except in the experimental live mode below) and never reads
// credentials of the machine it runs on. It reads files that the pipeline produced beforehand, read-only:
//
//   - format "export": what `gcloud asset export` writes to Cloud Storage. "For Cloud Storage location
//     destinations, the output format is newline-delimited JSON" — one Asset per line [CAI exportAssets
//     reference]; an export split per asset type ("…/compute.googleapis.com/Disk/0" is the first shard) is
//     given as several files. One export carries one content type, so the resource export
//     (--content-type=resource) and the IAM policy export (--content-type=iam-policy) are two inputs; the
//     provider joins them by asset type and name. Asset fields: name, assetType, resource {version,
//     discoveryDocumentUri, discoveryName, resourceUrl, parent, data, location}, iamPolicy, orgPolicy,
//     accessPolicy/accessLevel/servicePerimeter, osInventory, relatedAssets, relatedAsset, ancestors,
//     updateTime, assetExceptions [CAI Asset reference]. resource.data is the representation of the owning
//     API, and the rules read it as that API documents it.
//   - format "iam-search": the JSON array `gcloud asset search-all-iam-policies --format=json` prints, each
//     element an IamPolicySearchResult {resource, assetType, project, folders, organization, policy,
//     explanation} [CAI searchAllIamPolicies reference]. Only IAM policies come from it.
//   - The output of `gcloud asset search-all-resources` is refused: a ResourceSearchResult does not carry the
//     resource representation unless a read mask asks for versionedResources, and its additionalAttributes
//     are documented as not to be relied on [CAI searchAllResources reference].
//
// Every record is read strictly (jsonstrict.go): invalid UTF-8, a key given twice in one object, nesting
// deeper than 64 levels, data after the value and a shape other than the documented one make the record
// unreadable. A record that cannot be read, a record longer than 4 MiB, an input above 1 GiB, more than
// 500 000 assets in all, an empty input, fields outside the documented representation, records without
// content, an asset given twice with the same content, and an asset whose project cannot be told are all
// reported as gaps under cloud.inventory. When anything of the input could not be read, every rule check is
// recorded as an error as well: a rule that did not see every asset has not passed.
//
// A relative path in the settings is taken inside the policy folder (engine.Env.PolicyDir), which for a pull
// request is the copy taken from the base branch; it may not leave that folder, and only a regular file is
// read, never a link. An absolute path — typically given through an environment variable, ${CAI_EXPORT} — is
// read as it is: the configuration is outside the examined tree, and it decides.
//
// # Scope and ownership
//
// The configuration names the projects, folders and organizations in scope by number ("projects/<number>"),
// because Asset.ancestors carries numbers, not project ids. An asset is in scope when one of its ancestors
// is. Assets out of scope are counted and said in a note; they are not examined. The configuration may list
// resources in scope that are not owned (not_owned: full resource names, or a name ending in "/**" for that
// resource and everything below it): they are excluded explicitly, named in a note (the first 10) and counted in the
// statistics, never dropped without a word. A not_owned entry that matched nothing is noted too.
//
// # Rules
//
// Each rule names the documentation it rests on; the CIS numbers are those of CIS Google Cloud Platform
// Foundation Benchmark 3.0 as the Security Command Center documentation maps its Security Health Analytics
// findings to it (the benchmark itself was not read).
//
// cloud.exposure:
//   - gcp.storage.public-bucket (high, CIS 5.1): a bucket IAM policy grants anything to allUsers or
//     allAuthenticatedUsers. Buckets listed in public_buckets are intended public and noted instead.
//   - gcp.storage.uniform-access-off (medium, CIS 5.2): iamConfiguration.uniformBucketLevelAccess.enabled is
//     not true. An absent value is not taken for "on".
//   - gcp.run.public-invoker, gcp.functions.public-invoker (high): a Cloud Run service or a Cloud Functions
//     function grants a role to allUsers or allAuthenticatedUsers, and is not listed in public_services.
//   - gcp.iam.public-member (high): the same on any other asset (a project, a secret, a key, a topic, …).
//   - gcp.compute.firewall-open-all (critical), -open-ssh (high, CIS 3.6: tcp or sctp 22), -open-rdp (high,
//     CIS 3.7: tcp or udp 3389): an enabled ingress rule whose sourceRanges together cover the whole IPv4 or
//     IPv6 space (0.0.0.0/0, ::/0, or any split of it such as two /1), or that names no source at all, allows
//     the port. "All ports" is protocol "all", or tcp/udp/sctp without ports or with 0-65535.
//   - gcp.compute.public-ip (medium, CIS 4.9): a network interface has an accessConfigs or ipv6AccessConfigs
//     entry ("If there are no accessConfigs specified, then this instance will have no external internet
//     access" [instances reference]); natIP may be empty (an ephemeral address).
//   - gcp.sql.open-authorized-network (critical, CIS 6.5): ipv4Enabled and authorizedNetworks covering every
//     address. gcp.sql.public-ip (low, CIS 6.6): ipv4Enabled with narrower networks.
//   - gcp.lb.no-cloud-armor (medium): a backend service with loadBalancingScheme EXTERNAL or EXTERNAL_MANAGED
//     and an HTTP-family protocol has no securityPolicy.
//
// cloud.iam:
//   - gcp.iam.primitive-role-sa (high, CIS 1.5), gcp.iam.primitive-role-user (medium): roles/owner or
//     roles/editor granted in any IAM policy, to a service account or to a user, group, domain or federated
//     principal. A conditional grant counts as a grant (the condition is not evaluated).
//   - gcp.iam.default-sa-editor (high): roles/owner or roles/editor granted to the Compute Engine default
//     service account (<number>-compute@developer.gserviceaccount.com) or the App Engine default service
//     account (<project id>@appspot.gserviceaccount.com).
//   - gcp.iam.sa-user-managed-key (medium, CIS 1.4): an enabled ServiceAccountKey with keyType USER_MANAGED.
//     gcp.iam.sa-key-not-rotated (high, CIS 1.7): its validAfterTime lies more than max_key_age_days back.
//   - gcp.compute.default-sa-full-scope (high, CIS 4.2): a VM runs as the Compute Engine default service
//     account with the cloud-platform scope; gcp.compute.default-sa (low, CIS 4.1) with other scopes.
//
// cloud.secrets:
//   - gcp.run.plain-secret-env, gcp.functions.plain-secret-env (high): an environment variable given as a
//     plain value (Cloud Run env[].value; Functions serviceConfig/buildConfig.environmentVariables, or the
//     first-generation environmentVariables/buildEnvironmentVariables) that holds a credential: the value has
//     a known token shape (internal/redact), or is an address with a password, or the name is a credential
//     name (PASSWORD, SECRET, TOKEN, API_KEY, …) and does not end in a suffix that names a reference (_URL,
//     _PATH, _FILE, _ID, …). A Secret Manager resource name as the value is a reference and not reported.
//     Values are never written into a result; the finding names the variables.
//   - gcp.secretmanager.no-rotation (low): a secret without rotation.nextRotationTime. Secret Manager's
//     rotation only sends a Pub/Sub notification ("At nextRotationTime, Secret Manager will send a Pub/Sub
//     notification") [secrets reference]; rotationPeriod is input only and therefore not read.
//   - gcp.kms.no-rotation (medium): a CryptoKey with purpose ENCRYPT_DECRYPT ("Keys with purpose
//     ENCRYPT_DECRYPT support automatic rotation" [cryptoKeys reference]) without rotationPeriod, or with one
//     longer than max_rotation_days. Keys of other purposes are not examined.
//
// cloud.logging:
//   - gcp.logging.audit-incomplete (medium, CIS 2.1): for an in-scope project, the auditConfigs of the project
//     and of its folders and organization together do not enable ADMIN_READ, DATA_READ and DATA_WRITE for
//     service "allServices", or exempt a principal. Configurations for single services do not count. When the
//     project's own policy falls short and an ancestor's policy is not in the input, a gap
//     (gap.audit-ancestor-unknown) is reported instead, since the ancestor may enable it.
//
// cloud.deploy:
//   - gcp.binauthz.absent, gcp.binauthz.allow-all, gcp.binauthz.dry-run (medium): an in-scope project without
//     a Binary Authorization policy ("There is at most one policy per project" [projects.policy reference]),
//     with a rule whose evaluationMode is ALWAYS_ALLOW, or with a rule enforced as DRYRUN_AUDIT_LOG_ONLY.
//     Absence is only concluded when the input holds Binary Authorization policies at all, or when
//     expect_none says the type is legitimately absent.
//
// A value a rule needs that has another type or an unknown enumeration value is a gap for that asset
// (gap.asset-unreadable) under the rule's check, never a pass. An asset type a rule needs that the input
// holds not even once is a gap under each check that needs it (gap.asset-type-missing): an export that left a
// type out looks exactly like a project without such resources. The configuration states real absence with
// expect_none. No IAM policy in the whole input is a gap under every check that reads policies.
//
// # Settings (providers.gcp)
//
//	inventory:          list of {path, format}; format is "export" or "iam-search". Required unless live is set.
//	scope:              {projects, folders, organizations}: "projects/<number>" etc. At least one entry.
//	not_owned:          full resource names (or "<name>/**") in scope that belong to others. Default none.
//	public_services:    Cloud Run services and functions meant to be public. Default none.
//	public_buckets:     buckets meant to be public. Default none.
//	expect_none:        asset types the rules read that do not exist in scope. Default none.
//	max_rotation_days:  longest acceptable KMS rotation period. Default 90.
//	max_key_age_days:   oldest acceptable user-managed service account key. Default 90.
//	live:               {endpoint, token, page_size, max_pages}; experimental, see below. Default off.
//
// # Live mode (experimental)
//
// With live set and experimental checks asked for, the provider lists the assets of every scope entry with
// the Cloud Asset Inventory API (GET {endpoint}/v1/{parent}/assets, contentType RESOURCE and IAM_POLICY,
// following nextPageToken) [CAI assets.list reference]. It sends GET requests only, to the configured
// endpoint only (https, or http to the loopback interface for tests), follows no redirect, uses no proxy,
// bounds every response to 64 MiB and the pages to max_pages, and takes the access token from an environment
// variable named in the configuration — never from files or credential helpers of the machine. It has only
// been run against a fake server; whether the real API answers in exactly this way is not verified.
//
// # Security Command Center findings (design only)
//
// Importing SCC findings is not implemented. The documented Finding resource (name, canonicalName, parent,
// resourceName, state, category, severity, findingClass, eventTime, createTime, mute) [SCC v2 findings
// reference] would map resourceName to the location, category to the id, and severity to the scale; the
// documentation fetched does not list the values of state, severity and findingClass, so a mapping could
// not be pinned. It would be one more input format filed under its own check.
//
// # What this provider does not examine
//
// Pinned by TestKnownGaps:
//   - an export cut exactly at a line end: NDJSON has no trailer, so a file that lost whole lines looks
//     complete. A cut inside a line is reported.
//   - firewall priorities and deny rules: an allowing rule is reported even when a deny rule of higher priority
//     blocks the same traffic (the strict reading); network tags and target service accounts are not related
//     to VMs, so a rule is reported whether or not any VM receives it.
//   - object ACLs and the legacy bucket ACLs: public access through ACLs is not seen; a bucket without uniform
//     bucket-level access is reported for that reason.
//   - IAM conditions, deny policies, principal access boundaries, organization policies (orgPolicy is counted
//     as unexamined content), and inherited grants: a grant is judged on the asset whose policy holds it.
//   - roles other than roles/owner and roles/editor, however broad (roles/viewer, custom roles, admin roles).
//   - environment variables whose name does not look like a credential and whose value has no known shape,
//     and secrets in other places (startup scripts, VM metadata, container arguments, build triggers).
//   - Cloud Run services whose representation is not serving.knative.dev/v1, and the run.googleapis.com/ingress
//     setting (a public invoker grant is reported even when ingress is internal).
//   - backend services of other protocols (TCP, SSL, UDP), whether a backend is attached to a forwarding rule,
//     and Cloud Armor edge policies.
//   - KMS keys of purposes other than ENCRYPT_DECRYPT, Secret Manager rotation periods (input only), and
//     whether a notified rotation is actually carried out.
//   - asset types without rules, and content types other than resource and IAM policy (listed as one info
//     gap).
//   - Security Command Center findings (design only, see above).
package gcp

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"time"

	"github.com/seraphicness/secgate/internal/core"
	"github.com/seraphicness/secgate/internal/engine"
)

// ID is the provider's name in configuration and results.
const ID = "gcp"

// The checks of this provider.
var (
	// CheckInventory: the asset inventory was read completely; holes in it are gaps.
	CheckInventory = engine.CheckSpec{ID: "cloud.inventory", Title: "클라우드 자산 목록을 빠짐없이 읽었는지", Kind: core.KindGap}
	// CheckExposure: resources open to the internet or to everyone.
	CheckExposure = engine.CheckSpec{ID: "cloud.exposure", Title: "인터넷·모든 사용자에게 열린 클라우드 자원", Kind: core.KindPosture}
	// CheckIAM: overly broad grants and long-lived credentials.
	CheckIAM = engine.CheckSpec{ID: "cloud.iam", Title: "지나치게 넓은 클라우드 권한과 오래 사는 자격 증명", Kind: core.KindPosture}
	// CheckSecrets: secrets kept in plain configuration, and keys and secrets that are not rotated.
	CheckSecrets = engine.CheckSpec{ID: "cloud.secrets", Title: "설정에 그대로 든 비밀 값과 교체되지 않는 키·비밀", Kind: core.KindPosture}
	// CheckLogging: audit logging of data access.
	CheckLogging = engine.CheckSpec{ID: "cloud.logging", Title: "클라우드 감사 로그 설정", Kind: core.KindPosture}
	// CheckDeploy: deployments restricted to attested images.
	CheckDeploy = engine.CheckSpec{ID: "cloud.deploy", Title: "배포 이미지 제한 (Binary Authorization)", Kind: core.KindPosture}
)

var ruleChecks = []engine.CheckSpec{CheckExposure, CheckIAM, CheckSecrets, CheckLogging, CheckDeploy}

type provider struct{}

// New returns the provider.
func New() engine.Provider { return provider{} }

func (provider) Info() engine.ProviderInfo {
	return engine.ProviderInfo{
		ID: ID, Title: "Google Cloud 설정 상태 (Cloud Asset Inventory)", Stage: core.StageCloud,
		Checks:  append([]engine.CheckSpec{CheckInventory}, ruleChecks...),
		Timeout: 15 * time.Minute,
	}
}

func readSettings(env *engine.Env) (*settings, error) {
	var s settings
	if err := env.Decode(&s); err != nil {
		return nil, fmt.Errorf("providers.gcp 설정을 읽지 못했어요: %w", err)
	}
	return &s, nil
}

func (provider) Applicable(_ context.Context, env *engine.Env) (bool, string, error) {
	s, err := readSettings(env)
	if err != nil {
		return false, "", err
	}
	if len(s.Inventory) == 0 && s.Live == nil {
		return false, "providers.gcp 에 자산 목록(inventory)이 설정되지 않았어요", nil
	}
	return true, "", nil
}

func (provider) Run(ctx context.Context, env *engine.Env) (*core.Result, error) {
	res := core.NewResult(ID, core.StageCloud)
	s, err := readSettings(env)
	if err != nil {
		return res, err
	}
	if err := s.validate(); err != nil {
		return res, err
	}
	inv := newInventory(s)
	for i, in := range s.Inventory {
		label := shown(string(in.Path), 160)
		p, err := env.Resolver.Text(in.Path)
		if err != nil {
			return res, fmt.Errorf("inventory[%d].path: %w", i, err)
		}
		f, err := openInput(env.PolicyDir, p)
		if err != nil {
			return res, fmt.Errorf("자산 목록 %s 을 열지 못했어요: %w", label, err)
		}
		err = inv.readInput(f, in.Format, label)
		f.Close()
		if errors.Is(err, errStop) {
			break
		}
		if err != nil {
			return res, fmt.Errorf("자산 목록 %s 을 읽지 못했어요: %w", label, pathless(err))
		}
		if err := ctx.Err(); err != nil {
			return res, err
		}
	}
	if s.Live != nil {
		if !env.Experimental {
			return res, errors.New("live 모드는 아직 실험 단계라 실험 검사를 켰을 때(--experimental)만 돌아요")
		}
		token, err := env.Resolver.Secret(s.Live.Token)
		if err != nil {
			return res, fmt.Errorf("live.token: %w", err)
		}
		parents := append(append(append([]string{}, s.Scope.Projects...), s.Scope.Folders...), s.Scope.Organizations...)
		if err := newLiveSource(s.Live, token).fetch(ctx, inv, parents); err != nil {
			return res, err
		}
		res.Note("자산 목록 일부를 Cloud Asset Inventory API 에서 직접 읽었어요 (실험 기능).")
	}

	now := time.Now()
	if env.Now != nil {
		now = env.Now()
	}
	ev := newEvaluation(s, inv, now)
	ev.run()
	res.Add(inv.gaps()...)
	res.Add(ev.findings...)
	for _, n := range ev.notes {
		res.Note("%s", n)
	}
	if inv.outOfScope > 0 {
		res.Note("검사 범위(scope) 밖의 자산 %d개는 검사하지 않았어요.", inv.outOfScope)
	}
	if inv.excludedCount > 0 {
		res.Note("설정(not_owned)에 따라 우리 것이 아닌 자원 %d개를 검사에서 뺐어요: %s", inv.excludedCount, listed(inv.excluded))
	}
	var unused []string
	for _, p := range s.NotOwned {
		if !inv.notOwnedUsed[p] {
			unused = append(unused, p)
		}
	}
	if len(unused) > 0 {
		res.Note("not_owned 가운데 자산 목록의 어떤 자원과도 맞지 않은 항목이 있어요: %s", listed(unused))
	}
	if !inv.complete() {
		for _, c := range ruleChecks {
			res.SetCheck(c.ID, core.CheckError, "자산 목록의 일부를 읽지 못해서 이 검사는 모든 자산을 보지 못했어요 (cloud.inventory 의 빈틈을 보세요)")
		}
	}
	types := make([]string, 0, len(inv.typesSeen))
	for t := range inv.typesSeen {
		types = append(types, t)
	}
	sort.Strings(types)
	res.Stats = map[string]any{
		"records": inv.records, "assetsInScope": len(inv.assets), "outOfScope": inv.outOfScope,
		"excluded": inv.excludedCount, "iamPolicies": inv.policies, "assetTypes": len(types),
	}
	return res, nil
}
