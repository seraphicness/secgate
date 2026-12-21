package gcp

import (
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/seraphicness/secgate/internal/core"
	"github.com/seraphicness/secgate/internal/engine"
	"github.com/seraphicness/secgate/internal/redact"
)

// Asset types the rules read.
const (
	typeBucket         = "storage.googleapis.com/Bucket"
	typeSAKey          = "iam.googleapis.com/ServiceAccountKey"
	typeInstance       = "compute.googleapis.com/Instance"
	typeFirewall       = "compute.googleapis.com/Firewall"
	typeBackend        = "compute.googleapis.com/BackendService"
	typeRegionBackend  = "compute.googleapis.com/RegionBackendService"
	typeSQL            = "sqladmin.googleapis.com/Instance"
	typeRun            = "run.googleapis.com/Service"
	typeFunctionV1     = "cloudfunctions.googleapis.com/CloudFunction"
	typeFunction       = "cloudfunctions.googleapis.com/Function"
	typeSecret         = "secretmanager.googleapis.com/Secret"
	typeCryptoKey      = "cloudkms.googleapis.com/CryptoKey"
	typeBinAuthzPolicy = "binaryauthorization.googleapis.com/Policy"
	typeProject        = "cloudresourcemanager.googleapis.com/Project"
	typeFolder         = "cloudresourcemanager.googleapis.com/Folder"
	typeOrganization   = "cloudresourcemanager.googleapis.com/Organization"
)

// neededTypes maps every asset type a rule reads with resource content to the checks that need it. When the
// input holds no asset of such a type at all, and the configuration does not state that there is none
// (expect_none), each of these checks gets a gap: an export that left the type out looks exactly like a
// project without such resources.
//
// cloudfunctions.googleapis.com/CloudFunction (first generation only) is read when present but not required:
// cloudfunctions.googleapis.com/Function covers both generations.
var neededTypes = map[string][]string{
	typeBucket:         {"cloud.exposure"},
	typeSAKey:          {"cloud.iam"},
	typeInstance:       {"cloud.exposure", "cloud.iam"},
	typeFirewall:       {"cloud.exposure"},
	typeBackend:        {"cloud.exposure"},
	typeRegionBackend:  {"cloud.exposure"},
	typeSQL:            {"cloud.exposure"},
	typeRun:            {"cloud.secrets"},
	typeFunction:       {"cloud.secrets"},
	typeFunctionV1:     nil,
	typeSecret:         {"cloud.secrets"},
	typeCryptoKey:      {"cloud.secrets"},
	typeBinAuthzPolicy: {"cloud.deploy"},
	typeProject:        {"cloud.logging", "cloud.deploy"},
	typeFolder:         nil,
	typeOrganization:   nil,
}

// policyChecks are the checks that read IAM policies.
var policyChecks = []string{"cloud.exposure", "cloud.iam", "cloud.logging"}

// Documentation the findings refer to.
const (
	refCIS        = "https://www.cisecurity.org/benchmark/google_cloud_computing_platform"
	refSHA        = "https://cloud.google.com/security-command-center/docs/concepts-vulnerabilities-findings"
	refBuckets    = "https://cloud.google.com/storage/docs/uniform-bucket-level-access"
	refPrincipals = "https://cloud.google.com/iam/docs/reference/rest/v1/Policy"
	refFirewall   = "https://cloud.google.com/compute/docs/reference/rest/v1/firewalls"
	refInstance   = "https://cloud.google.com/compute/docs/reference/rest/v1/instances"
	refSQL        = "https://cloud.google.com/sql/docs/mysql/admin-api/rest/v1/instances"
	refRunEnv     = "https://cloud.google.com/run/docs/reference/rest/v1/Container"
	refRunAuth    = "https://cloud.google.com/run/docs/authenticating/public"
	refFunctions  = "https://cloud.google.com/functions/docs/reference/rest/v2/projects.locations.functions"
	refSecret     = "https://cloud.google.com/secret-manager/docs/reference/rest/v1/projects.secrets"
	refKMS        = "https://cloud.google.com/kms/docs/reference/rest/v1/projects.locations.keyRings.cryptoKeys"
	refSAKey      = "https://cloud.google.com/iam/docs/reference/rest/v1/projects.serviceAccounts.keys"
	refAudit      = "https://cloud.google.com/logging/docs/audit/configure-data-access"
	refBinAuthz   = "https://cloud.google.com/binary-authorization/docs/reference/rest/v1/projects.policy"
	refArmor      = "https://cloud.google.com/compute/docs/reference/rest/v1/backendServices"
)

// cis names an item of the CIS Google Cloud Platform Foundation Benchmark 3.0, as the Security Command Center
// documentation maps its findings to it.
func cis(item string) string {
	return " (CIS Google Cloud Platform Foundation Benchmark 3.0 항목 " + item + ")"
}

// evaluation runs the rules over the assets of an inventory.
type evaluation struct {
	s        *settings
	inv      *inventory
	now      time.Time
	assets   []*asset // sorted by type, then name
	byKey    map[string]*asset
	findings []core.Finding
	notes    []string
	// publicAllowed counts grants to everyone that the configuration declared intended.
	publicAllowed []string
}

func newEvaluation(s *settings, inv *inventory, now time.Time) *evaluation {
	e := &evaluation{s: s, inv: inv, now: now, byKey: inv.assets}
	for _, a := range inv.assets {
		e.assets = append(e.assets, a)
	}
	sort.Slice(e.assets, func(i, j int) bool {
		if e.assets[i].Type != e.assets[j].Type {
			return e.assets[i].Type < e.assets[j].Type
		}
		return e.assets[i].Name < e.assets[j].Name
	})
	return e
}

func (e *evaluation) find(check engine.CheckSpec, id string, sev core.Severity, a *asset, anchor, title, desc, remediation string, refs ...string) {
	e.findings = append(e.findings, core.Finding{
		Check: check.ID, ID: id, Kind: core.KindPosture, Severity: sev,
		Title: title, Location: core.Location{Resource: shown(a.Name, maxShown)}, Anchor: anchor,
		Description: desc, Remediation: remediation, Refs: refs, Confidence: "high",
	})
}

// unreadable files a gap for an asset of which a rule needed a field it could not read.
func (e *evaluation) unreadable(check engine.CheckSpec, a *asset, rule string, err error) {
	e.findings = append(e.findings, gap(check.ID, gapUnreadable, core.SeverityHigh, a.Name, rule,
		"규칙 "+rule+" 이 이 자산의 설정을 읽지 못했어요: "+shown(a.Name, 200),
		fmt.Sprintf("이 규칙에 필요한 값이 문서와 다른 모양이라 판단하지 못했어요 (%s). 이 자산은 이 규칙으로 검사되지 않았어요. 출처: %s",
			shown(err.Error(), 300), shown(a.Where, 200)),
		exportAgain))
}

func (e *evaluation) of(typ string) []*asset {
	var out []*asset
	for _, a := range e.assets {
		if a.Type == typ && a.Data != nil {
			out = append(out, a)
		}
	}
	return out
}

// run evaluates every rule.
func (e *evaluation) run() {
	e.missing()
	e.policies()
	e.buckets()
	e.firewalls()
	e.instances()
	e.sql()
	e.backends()
	e.serviceAccountKeys()
	e.runServices()
	e.functions()
	e.secrets()
	e.cryptoKeys()
	e.auditLogging()
	e.binaryAuthorization()
	if len(e.publicAllowed) > 0 {
		e.notes = append(e.notes, fmt.Sprintf("설정(public_services, public_buckets)에서 공개로 정한 자원 %d개의 공개 권한은 문제로 보지 않았어요: %s", len(e.publicAllowed), listed(e.publicAllowed)))
	}
}

// missing reports asset types the rules need that the input does not hold at all.
func (e *evaluation) missing() {
	none := map[string]bool{}
	for _, t := range e.s.ExpectNone {
		none[t] = true
	}
	types := make([]string, 0, len(neededTypes))
	for t := range neededTypes {
		types = append(types, t)
	}
	sort.Strings(types)
	for _, t := range types {
		if e.inv.typesSeen[t] > 0 {
			if none[t] {
				e.notes = append(e.notes, fmt.Sprintf("expect_none 에 적힌 %s 자산이 자산 목록에 있어요. 있는 것은 모두 검사했어요. 설정을 고쳐 주세요.", t))
			}
			continue
		}
		if none[t] {
			e.notes = append(e.notes, fmt.Sprintf("%s 자산은 설정(expect_none)에 따라 없다고 보았어요.", t))
			continue
		}
		for _, check := range neededTypes[t] {
			e.findings = append(e.findings, gap(check, gapTypeMissing, core.SeverityMedium, t, check,
				"자산 목록에 "+t+" 자산이 하나도 없어요",
				"이 유형을 읽는 규칙이 있지만 자산 목록에 이 유형이 전혀 없어요. 내보내기에서 빠진 것인지, 정말 없는 것인지 구별할 수 없어서 검사되지 않은 것으로 보아요.",
				"내보내기에 이 유형이 포함되게 하거나(--asset-types 를 쓰지 않거나 이 유형을 넣기), 정말 없다면 providers.gcp.expect_none 에 "+t+" 를 적어 주세요."))
		}
	}
	if e.inv.policies == 0 {
		for _, check := range policyChecks {
			e.findings = append(e.findings, gap(check, gapPolicyMissing, core.SeverityHigh, "inventory", check,
				"자산 목록에 IAM 정책이 하나도 없어요",
				"공개 권한·기본 역할·감사 로그 규칙은 IAM 정책을 읽어요. 자산 목록에 IAM 정책이 없어서 이 규칙들은 검사되지 않았어요.",
				"`gcloud asset export --content-type=iam-policy` 로 내보낸 파일도 inventory 에 넣어 주세요."))
		}
	}
}

var (
	defaultComputeSA = regexp.MustCompile(`^[0-9]{1,30}-compute@developer\.gserviceaccount\.com$`)
	defaultAppSA     = regexp.MustCompile(`^[a-z][a-z0-9-]{0,62}@appspot\.gserviceaccount\.com$`)
)

func isDefaultSA(email string) bool {
	return defaultComputeSA.MatchString(email) || defaultAppSA.MatchString(email)
}

// policies examines every IAM policy: grants to everyone, and the basic roles owner and editor.
func (e *evaluation) policies() {
	for _, a := range e.assets {
		if a.Policy == nil {
			continue
		}
		for _, b := range a.Policy.Bindings {
			cond := ""
			if b.Conditional {
				cond = " 이 부여에는 조건(condition)이 붙어 있지만, 조건은 평가하지 않고 부여된 것으로 보았어요."
			}
			for _, m := range b.Members {
				anchor := core.AnchorOf(b.Role + "|" + m)
				kind, rest, known := memberKind(m)
				if !known {
					e.unreadable(CheckIAM, a, "iam-member", fmt.Errorf("모르는 주체 형식 %q (역할 %s)", shown(m, 80), shown(b.Role, 80)))
					continue
				}
				if kind == "public" {
					e.public(a, b.Role, m, anchor, cond)
					continue
				}
				if b.Role != "roles/owner" && b.Role != "roles/editor" {
					continue
				}
				switch kind {
				case "deleted":
					continue
				case "serviceAccount":
					if isDefaultSA(rest) {
						e.find(CheckIAM, "gcp.iam.default-sa-editor", core.SeverityHigh, a, anchor,
							"기본 서비스 계정에 "+b.Role+" 역할이 있어요: "+shown(rest, 120),
							"Compute Engine·App Engine 기본 서비스 계정은 그 계정으로 도는 모든 VM·앱이 쓰는 계정이에요. 여기에 기본 역할(owner·editor)이 있으면 VM 하나가 뚫려도 프로젝트 전체를 바꿀 수 있어요."+cond+cis("1.5, 4.1"),
							"기본 서비스 계정에서 "+b.Role+" 를 빼고, 워크로드마다 필요한 역할만 가진 서비스 계정을 만들어 쓰세요.", refSHA, refCIS)
						continue
					}
					e.find(CheckIAM, "gcp.iam.primitive-role-sa", core.SeverityHigh, a, anchor,
						"서비스 계정에 기본 역할 "+b.Role+" 이 있어요: "+shown(rest, 120),
						"기본 역할(owner·editor)은 거의 모든 자원을 바꿀 수 있는 넓은 권한이에요. 서비스 계정의 키나 그 계정으로 도는 워크로드가 새면 그대로 프로젝트 전체 권한이 돼요."+cond+cis("1.5"),
						"필요한 일만 하는 미리 정의된 역할이나 맞춤 역할로 바꿔 주세요.", refSHA, refCIS)
				default:
					e.find(CheckIAM, "gcp.iam.primitive-role-user", core.SeverityMedium, a, anchor,
						"사용자·그룹에 기본 역할 "+b.Role+" 이 있어요: "+shown(m, 120),
						"기본 역할(owner·editor)은 거의 모든 자원을 바꿀 수 있는 넓은 권한이에요. 사람 계정은 피싱이나 세션 탈취로 넘어갈 수 있어서 늘 갖고 있는 넓은 권한은 위험을 키워요."+cond,
						"꼭 필요한 사람만, 필요한 미리 정의된 역할을 주세요. 관리 권한이 필요하면 기간이 있는 승격(Privileged Access Manager 등)을 쓰세요.", refPrincipals)
				}
			}
		}
	}
}

// memberKind sorts a principal identifier into the kinds the rules distinguish.
func memberKind(m string) (kind, rest string, known bool) {
	switch m {
	case "allUsers", "allAuthenticatedUsers":
		return "public", m, true
	}
	for _, p := range []string{"user:", "group:", "domain:", "serviceAccount:", "deleted:", "projectOwner:", "projectEditor:", "projectViewer:"} {
		if r, ok := strings.CutPrefix(m, p); ok && r != "" {
			return strings.TrimSuffix(p, ":"), r, true
		}
	}
	for _, p := range []string{"principal://", "principalSet://"} {
		if strings.HasPrefix(m, p) && len(m) > len(p) {
			return "principal", m, true
		}
	}
	return "", "", false
}

// public files a grant to allUsers or allAuthenticatedUsers.
func (e *evaluation) public(a *asset, role, member, anchor, cond string) {
	who := "인터넷의 누구나"
	if member == "allAuthenticatedUsers" {
		who = "Google 계정이 있는 누구나"
	}
	switch a.Type {
	case typeBucket:
		if _, ok := patternMatch(e.s.PublicBuckets, a.Name); ok {
			e.publicAllowed = append(e.publicAllowed, a.Name)
			return
		}
		e.find(CheckExposure, "gcp.storage.public-bucket", core.SeverityHigh, a, anchor,
			"Cloud Storage 버킷이 공개돼 있어요: "+shown(a.Name, 200),
			who+" 이 버킷에 "+role+" 권한을 가져요 ("+member+"). 버킷 안의 파일이 그대로 밖으로 보일 수 있어요."+cond+cis("5.1"),
			"버킷 IAM 정책에서 "+member+" 를 빼 주세요. 정말 공개용 버킷이면 providers.gcp.public_buckets 에 적어 주세요.", refSHA, refCIS)
	case typeRun, typeFunction, typeFunctionV1:
		if _, ok := patternMatch(e.s.PublicServices, a.Name); ok {
			e.publicAllowed = append(e.publicAllowed, a.Name)
			return
		}
		id, what := "gcp.run.public-invoker", "Cloud Run 서비스"
		if a.Type != typeRun {
			id, what = "gcp.functions.public-invoker", "Cloud Functions 함수"
		}
		e.find(CheckExposure, id, core.SeverityHigh, a, anchor,
			what+"를 인증 없이 호출할 수 있어요: "+shown(a.Name, 200),
			who+" 이 "+role+" 권한으로 이 "+what+"를 호출할 수 있어요 ("+member+"). 공개하기로 정한 자원이 아니라면 내부용 API 가 밖에 열려 있는 거예요."+cond,
			"IAM 정책에서 "+member+" 를 빼 주세요. 공개가 맞다면 providers.gcp.public_services 에 이 자원 이름을 적어 주세요.", refRunAuth)
	default:
		e.find(CheckExposure, "gcp.iam.public-member", core.SeverityHigh, a, anchor,
			"누구나 쓸 수 있는 권한이 있어요: "+shown(a.Name, 200),
			who+" 이 이 자원에 "+role+" 권한을 가져요 ("+member+")."+cond,
			"IAM 정책에서 "+member+" 를 빼 주세요.", refPrincipals)
	}
}

func (e *evaluation) buckets() {
	for _, a := range e.of(typeBucket) {
		on, present, err := boolean(a.Data, "iamConfiguration", "uniformBucketLevelAccess", "enabled")
		if err != nil {
			e.unreadable(CheckExposure, a, "gcp.storage.uniform-access-off", err)
			continue
		}
		if on {
			continue
		}
		why := "uniformBucketLevelAccess.enabled 가 false 예요."
		if !present {
			why = "uniformBucketLevelAccess.enabled 가 없어서 켜져 있다고 볼 수 없어요."
		}
		e.find(CheckExposure, "gcp.storage.uniform-access-off", core.SeverityMedium, a, "",
			"버킷의 균일한 버킷 수준 액세스가 꺼져 있어요: "+shown(a.Name, 200),
			why+" 꺼져 있으면 IAM 정책 말고도 객체마다 붙는 ACL 로 접근이 허용될 수 있어서, IAM 정책만 보고는 누가 읽을 수 있는지 알 수 없어요. 이 제공자는 ACL 을 검사하지 않아요."+cis("5.2"),
			"버킷에 균일한 버킷 수준 액세스(uniform bucket-level access)를 켜 주세요.", refSHA, refBuckets)
	}
}

// firewalls examines ingress rules open to the whole internet.
func (e *evaluation) firewalls() {
	const rule = "gcp.compute.firewall"
	for _, a := range e.of(typeFirewall) {
		disabled, _, err := boolean(a.Data, "disabled")
		if err != nil {
			e.unreadable(CheckExposure, a, rule, err)
			continue
		}
		dir, _, err := str(a.Data, "direction")
		if err != nil {
			e.unreadable(CheckExposure, a, rule, err)
			continue
		}
		if disabled || dir == "EGRESS" {
			continue
		}
		if dir != "" && dir != "INGRESS" {
			e.unreadable(CheckExposure, a, rule, fmt.Errorf("direction 값 %q 를 몰라요", shown(dir, 40)))
			continue
		}
		ranges, err := strList(a.Data, "sourceRanges")
		if err != nil {
			e.unreadable(CheckExposure, a, rule, err)
			continue
		}
		tags, err1 := strList(a.Data, "sourceTags")
		sas, err2 := strList(a.Data, "sourceServiceAccounts")
		if err1 != nil || err2 != nil {
			e.unreadable(CheckExposure, a, rule, fmt.Errorf("sourceTags/sourceServiceAccounts 를 읽지 못했어요"))
			continue
		}
		v4, v6, bad := coversEverything(ranges)
		if len(bad) > 0 {
			e.unreadable(CheckExposure, a, rule, fmt.Errorf("sourceRanges 에 CIDR 이 아닌 값이 있어요: %s", listed(bad)))
			continue
		}
		open := v4 || v6
		source := "0.0.0.0/0"
		if !v4 && v6 {
			source = "::/0"
		}
		if len(ranges) == 0 && len(tags) == 0 && len(sas) == 0 {
			// No source at all: taken as every source (the strict reading).
			open, source = true, "출발지 지정 없음"
		}
		if !open {
			continue
		}
		allowed, err := objList(a.Data, "allowed")
		if err != nil {
			e.unreadable(CheckExposure, a, rule, err)
			continue
		}
		var ssh, rdp, all bool
		for _, al := range allowed {
			proto, _, err := str(al, "IPProtocol")
			if err != nil {
				e.unreadable(CheckExposure, a, rule, err)
				ssh, rdp, all = false, false, false
				break
			}
			ports, err := strList(al, "ports")
			if err != nil {
				e.unreadable(CheckExposure, a, rule, err)
				ssh, rdp, all = false, false, false
				break
			}
			p := strings.ToLower(proto)
			switch p {
			case "6":
				p = "tcp"
			case "17":
				p = "udp"
			case "132":
				p = "sctp"
			}
			switch p {
			case "all":
				all = true
			case "tcp", "udp", "sctp":
				if len(ports) == 0 {
					all = true
					continue
				}
				for _, pr := range ports {
					lo, hi, ok := portRange(pr)
					if !ok {
						e.unreadable(CheckExposure, a, rule, fmt.Errorf("ports 값 %q 를 읽지 못했어요", shown(pr, 40)))
						continue
					}
					if lo == 0 && hi == 65535 {
						all = true
					}
					if lo <= 22 && 22 <= hi && (p == "tcp" || p == "sctp") {
						ssh = true
					}
					if lo <= 3389 && 3389 <= hi && (p == "tcp" || p == "udp") {
						rdp = true
					}
				}
			}
		}
		where := " (출발지: " + source + ")"
		switch {
		case all:
			e.find(CheckExposure, "gcp.compute.firewall-open-all", core.SeverityCritical, a, "",
				"방화벽 규칙이 인터넷 전체에 모든 포트를 열어요: "+shown(a.Name, 200),
				"이 수신 규칙은 인터넷 어디서나 대상 VM 의 모든 포트(또는 모든 프로토콜)로 들어오는 연결을 허용해요"+where+". 관리용 포트와 내부 서비스가 모두 밖에 드러나요.",
				"출발지 범위를 필요한 주소로 좁히고, 꼭 필요한 포트만 열어 주세요.", refFirewall)
		default:
			if ssh {
				e.find(CheckExposure, "gcp.compute.firewall-open-ssh", core.SeverityHigh, a, "",
					"방화벽 규칙이 인터넷 전체에 SSH(22번)를 열어요: "+shown(a.Name, 200),
					"이 수신 규칙은 인터넷 어디서나 22번 포트로 들어오는 연결을 허용해요"+where+". 무차별 대입과 SSH 취약점 공격의 표적이 돼요."+cis("3.6"),
					"출발지를 관리용 주소나 IAP(35.235.240.0/20)로 좁혀 주세요.", refSHA, refCIS)
			}
			if rdp {
				e.find(CheckExposure, "gcp.compute.firewall-open-rdp", core.SeverityHigh, a, "",
					"방화벽 규칙이 인터넷 전체에 RDP(3389번)를 열어요: "+shown(a.Name, 200),
					"이 수신 규칙은 인터넷 어디서나 3389번 포트로 들어오는 연결을 허용해요"+where+"."+cis("3.7"),
					"출발지를 관리용 주소나 IAP 로 좁혀 주세요.", refSHA, refCIS)
			}
		}
	}
}

// portRange reads "22" or "20-30".
func portRange(s string) (lo, hi int, ok bool) {
	a, b, isRange := strings.Cut(s, "-")
	l, err := strconv.Atoi(a)
	if err != nil || l < 0 || l > 65535 {
		return 0, 0, false
	}
	if !isRange {
		return l, l, true
	}
	h, err := strconv.Atoi(b)
	if err != nil || h < l || h > 65535 {
		return 0, 0, false
	}
	return l, h, true
}

const scopeCloudPlatform = "https://www.googleapis.com/auth/cloud-platform"

func (e *evaluation) instances() {
	for _, a := range e.of(typeInstance) {
		nics, err := objList(a.Data, "networkInterfaces")
		if err != nil {
			e.unreadable(CheckExposure, a, "gcp.compute.public-ip", err)
		} else {
			public := false
			for _, nic := range nics {
				acs, err1 := list(nic, "accessConfigs")
				v6, err2 := list(nic, "ipv6AccessConfigs")
				if err1 != nil || err2 != nil {
					e.unreadable(CheckExposure, a, "gcp.compute.public-ip", fmt.Errorf("accessConfigs 를 읽지 못했어요"))
					public = false
					break
				}
				if len(acs) > 0 || len(v6) > 0 {
					public = true
				}
			}
			if public {
				e.find(CheckExposure, "gcp.compute.public-ip", core.SeverityMedium, a, "",
					"VM 에 외부(공인) IP 가 있어요: "+shown(a.Name, 200),
					"네트워크 인터페이스에 accessConfigs(또는 ipv6AccessConfigs)가 있으면 VM 이 인터넷에서 바로 닿는 주소를 가져요. 방화벽 하나만 잘못돼도 바로 노출돼요."+cis("4.9"),
					"외부 IP 를 빼고 Cloud NAT·IAP·부하 분산기를 통해 드나들게 해 주세요.", refSHA, refInstance)
			}
		}
		sas, err := objList(a.Data, "serviceAccounts")
		if err != nil {
			e.unreadable(CheckIAM, a, "gcp.compute.default-sa", err)
			continue
		}
		for _, sa := range sas {
			email, _, err := str(sa, "email")
			if err != nil {
				e.unreadable(CheckIAM, a, "gcp.compute.default-sa", err)
				continue
			}
			scopes, err := strList(sa, "scopes")
			if err != nil {
				e.unreadable(CheckIAM, a, "gcp.compute.default-sa", err)
				continue
			}
			if !defaultComputeSA.MatchString(email) {
				continue
			}
			full := false
			for _, s := range scopes {
				if s == scopeCloudPlatform {
					full = true
				}
			}
			if full {
				e.find(CheckIAM, "gcp.compute.default-sa-full-scope", core.SeverityHigh, a, "",
					"VM 이 기본 서비스 계정을 모든 Cloud API 접근 범위로 써요: "+shown(a.Name, 200),
					"기본 Compute Engine 서비스 계정에 cloud-platform 범위가 주어져 있어요. VM 안의 프로그램 하나가 뚫리면 그 계정의 모든 권한(흔히 프로젝트 편집자)이 넘어가요."+cis("4.2"),
					"필요한 역할만 가진 전용 서비스 계정을 만들어 VM 에 붙여 주세요.", refSHA, refCIS)
				continue
			}
			e.find(CheckIAM, "gcp.compute.default-sa", core.SeverityLow, a, "",
				"VM 이 기본 서비스 계정을 써요: "+shown(a.Name, 200),
				"기본 Compute Engine 서비스 계정은 프로젝트의 여러 VM 이 함께 쓰고 넓은 역할을 갖기 쉬워요."+cis("4.1"),
				"필요한 역할만 가진 전용 서비스 계정을 만들어 VM 에 붙여 주세요.", refSHA, refCIS)
		}
	}
}

func (e *evaluation) sql() {
	const rule = "gcp.sql.public"
	for _, a := range e.of(typeSQL) {
		on, _, err := boolean(a.Data, "settings", "ipConfiguration", "ipv4Enabled")
		if err != nil {
			e.unreadable(CheckExposure, a, rule, err)
			continue
		}
		if !on {
			continue
		}
		nets, err := objList(a.Data, "settings", "ipConfiguration", "authorizedNetworks")
		if err != nil {
			e.unreadable(CheckExposure, a, rule, err)
			continue
		}
		var values []string
		bad := false
		for _, n := range nets {
			v, _, err := str(n, "value")
			if err != nil {
				e.unreadable(CheckExposure, a, rule, err)
				bad = true
				break
			}
			values = append(values, v)
		}
		if bad {
			continue
		}
		v4, v6, unreadable := coversEverything(values)
		if len(unreadable) > 0 {
			e.unreadable(CheckExposure, a, rule, fmt.Errorf("authorizedNetworks 에 CIDR 이 아닌 값이 있어요: %s", listed(unreadable)))
			continue
		}
		if v4 || v6 {
			e.find(CheckExposure, "gcp.sql.open-authorized-network", core.SeverityCritical, a, "",
				"Cloud SQL 인스턴스가 인터넷 전체의 접속을 받아요: "+shown(a.Name, 200),
				"공인 IP 가 켜져 있고 허용 네트워크(authorizedNetworks)가 모든 주소를 덮어요. 데이터베이스 로그인 화면이 인터넷 전체에 열려 있는 거예요."+cis("6.5"),
				"허용 네트워크에서 0.0.0.0/0 같은 넓은 범위를 빼고, 가능하면 공인 IP 를 끄고 비공개 IP 나 Cloud SQL 커넥터를 쓰세요.", refSHA, refCIS)
			continue
		}
		e.find(CheckExposure, "gcp.sql.public-ip", core.SeverityLow, a, "",
			"Cloud SQL 인스턴스에 공인 IP 가 있어요: "+shown(a.Name, 200),
			"허용 네트워크는 좁혀져 있지만 인스턴스가 공인 IP 를 가져요."+cis("6.6"),
			"공인 IP 를 끄고 비공개 IP 나 Cloud SQL 커넥터를 쓰세요.", refSHA, refSQL)
	}
}

// backends examines external HTTP(S) load balancer backends without a Cloud Armor policy.
func (e *evaluation) backends() {
	const rule = "gcp.lb.no-cloud-armor"
	for _, a := range append(e.of(typeBackend), e.of(typeRegionBackend)...) {
		scheme, _, err := str(a.Data, "loadBalancingScheme")
		if err != nil {
			e.unreadable(CheckExposure, a, rule, err)
			continue
		}
		if scheme != "EXTERNAL" && scheme != "EXTERNAL_MANAGED" {
			continue
		}
		proto, _, err := str(a.Data, "protocol")
		if err != nil {
			e.unreadable(CheckExposure, a, rule, err)
			continue
		}
		switch proto {
		case "HTTP", "HTTPS", "HTTP2", "H2C", "GRPC", "":
		default:
			continue // not an Application Load Balancer backend; see the package documentation
		}
		policy, _, err := str(a.Data, "securityPolicy")
		if err != nil {
			e.unreadable(CheckExposure, a, rule, err)
			continue
		}
		if policy != "" {
			continue
		}
		e.find(CheckExposure, rule, core.SeverityMedium, a, "",
			"외부 부하 분산기 백엔드에 Cloud Armor 정책이 없어요: "+shown(a.Name, 200),
			"인터넷에서 들어오는 HTTP(S) 요청을 받는 백엔드 서비스(loadBalancingScheme "+shown(scheme, 30)+")에 보안 정책(securityPolicy)이 붙어 있지 않아요. 요청 수 제한·주소 차단·WAF 규칙 없이 요청이 그대로 백엔드로 가요.",
			"Cloud Armor 보안 정책을 만들어 이 백엔드 서비스에 붙여 주세요.", refArmor)
	}
}

func (e *evaluation) serviceAccountKeys() {
	const rule = "gcp.iam.sa-user-managed-key"
	maxAge := time.Duration(e.s.MaxKeyAgeDays) * 24 * time.Hour
	for _, a := range e.of(typeSAKey) {
		kt, _, err := str(a.Data, "keyType")
		if err != nil {
			e.unreadable(CheckIAM, a, rule, err)
			continue
		}
		disabled, _, err := boolean(a.Data, "disabled")
		if err != nil {
			e.unreadable(CheckIAM, a, rule, err)
			continue
		}
		switch kt {
		case "SYSTEM_MANAGED":
			continue
		case "USER_MANAGED":
		default:
			e.unreadable(CheckIAM, a, rule, fmt.Errorf("keyType 값 %q 를 몰라요", shown(kt, 40)))
			continue
		}
		if disabled {
			continue
		}
		e.find(CheckIAM, rule, core.SeverityMedium, a, "",
			"사용자가 관리하는 서비스 계정 키가 있어요: "+shown(a.Name, 200),
			"사용자 관리 키는 파일로 내려받아 쓰는 장기 자격 증명이에요. 저장소·로그·노트북에 새기 쉽고, 새어도 지울 때까지 계속 쓸 수 있어요."+cis("1.4"),
			"키 대신 워크로드 아이덴티티 제휴나 서비스 계정 가장(impersonation)을 쓰고, 이 키는 지워 주세요.", refSHA, refSAKey)
		after, present, err := str(a.Data, "validAfterTime")
		if err != nil || !present {
			if err == nil {
				err = fmt.Errorf("validAfterTime 이 없어요")
			}
			e.unreadable(CheckIAM, a, "gcp.iam.sa-key-not-rotated", err)
			continue
		}
		t, err := time.Parse(time.RFC3339Nano, after)
		if err != nil {
			e.unreadable(CheckIAM, a, "gcp.iam.sa-key-not-rotated", fmt.Errorf("validAfterTime 이 RFC 3339 시각이 아니에요"))
			continue
		}
		if age := e.now.Sub(t); age > maxAge {
			e.find(CheckIAM, "gcp.iam.sa-key-not-rotated", core.SeverityHigh, a, "",
				fmt.Sprintf("서비스 계정 키가 %d일 넘게 바뀌지 않았어요: %s", e.s.MaxKeyAgeDays, shown(a.Name, 200)),
				fmt.Sprintf("이 사용자 관리 키는 %d일 전부터 유효해요. 오래된 키일수록 어딘가에 복사돼 남아 있을 가능성이 커요.%s", int(age.Hours()/24), cis("1.7")),
				"새 키로 바꾸고 이 키를 지워 주세요. 가능하면 키를 아예 쓰지 않게 바꿔 주세요.", refSHA, refCIS)
		}
	}
}

var (
	// secretName matches environment variable names that by convention hold a credential.
	secretName = regexp.MustCompile(`(?i)(passw(or)?d|passwd|secret|token|api[_-]?key|apikey|access[_-]?key|private[_-]?key|credential|client[_-]?secret|signing[_-]?key|encryption[_-]?key)`)
	// notAValue marks names whose value is, by convention, a reference rather than the credential itself.
	notAValue = regexp.MustCompile(`(?i)(_URL|_URI|_ENDPOINT|_PATH|_FILE|_NAME|_ID|_TTL|_EXPIRY|_EXPIRES|_HEADER|_ISSUER|_AUDIENCE|_LENGTH|_SECONDS|_MINUTES)$`)
	// secretRef is a Secret Manager resource name, which names a secret without holding it.
	secretRef = regexp.MustCompile(`^projects/[^/\s]+/secrets/[^/\s]+(/versions/[^/\s]+)?$`)
)

// plainSecret decides whether one environment variable holds a credential in plain text, and says why.
// The value is never returned or shown.
func plainSecret(name, value string) (string, bool) {
	v := strings.TrimSpace(value)
	if v == "" || secretRef.MatchString(v) {
		return "", false
	}
	if redact.New().Known(v) != v {
		return "값이 알려진 토큰·키 모양이에요", true
	}
	if u, err := url.Parse(v); err == nil && u.User != nil {
		if _, hasPass := u.User.Password(); hasPass {
			return "값이 비밀번호가 들어 있는 주소예요", true
		}
	}
	if secretName.MatchString(name) && !notAValue.MatchString(name) {
		return "이름이 비밀 값을 담는 변수 이름이에요", true
	}
	return "", false
}

func (e *evaluation) runServices() {
	const rule = "gcp.run.plain-secret-env"
	for _, a := range e.of(typeRun) {
		api, _, err := str(a.Data, "apiVersion")
		if err == nil && api != "serving.knative.dev/v1" {
			err = fmt.Errorf("apiVersion %q 는 이 제공자가 읽는 모양(serving.knative.dev/v1)이 아니에요", shown(api, 40))
		}
		if err != nil {
			e.unreadable(CheckSecrets, a, rule, err)
			continue
		}
		containers, err := objList(a.Data, "spec", "template", "spec", "containers")
		if err != nil {
			e.unreadable(CheckSecrets, a, rule, err)
			continue
		}
		var hits []string
		bad := false
		for _, c := range containers {
			envs, err := objList(c, "env")
			if err != nil {
				e.unreadable(CheckSecrets, a, rule, err)
				bad = true
				break
			}
			for _, ev := range envs {
				name, _, err1 := str(ev, "name")
				value, _, err2 := str(ev, "value")
				if err1 != nil || err2 != nil {
					e.unreadable(CheckSecrets, a, rule, fmt.Errorf("env 의 name/value 가 문자열이 아니에요"))
					bad = true
					break
				}
				if why, ok := plainSecret(name, value); ok {
					hits = append(hits, shown(name, 80)+" ("+why+")")
				}
			}
			if bad {
				break
			}
		}
		if !bad && len(hits) > 0 {
			e.plainEnv(a, rule, "Cloud Run 서비스", hits, "env 의 value 대신 valueFrom.secretKeyRef 로 Secret Manager 의 비밀을 가리키게 바꿔 주세요.", refRunEnv)
		}
	}
}

func (e *evaluation) plainEnv(a *asset, id, what string, hits []string, remediation, ref string) {
	sort.Strings(hits)
	e.find(CheckSecrets, id, core.SeverityHigh, a, "",
		what+"의 환경 변수에 비밀 값이 그대로 들어 있어요: "+shown(a.Name, 200),
		"환경 변수의 값은 자원 설정의 일부라, 설정을 볼 수 있는 모든 사람·도구·내보내기(자산 목록 포함)에 그대로 보여요. 해당 변수(값은 적지 않아요): "+listed(hits),
		remediation+" 이미 드러난 값은 새로 바꿔 주세요.", ref)
}

func (e *evaluation) functions() {
	const rule = "gcp.functions.plain-secret-env"
	v2 := map[string]bool{}
	for _, a := range e.of(typeFunction) {
		v2[a.Name] = true
		var hits []string
		bad := false
		for _, p := range [][]string{{"serviceConfig", "environmentVariables"}, {"buildConfig", "environmentVariables"}} {
			envs, err := strMap(a.Data, p...)
			if err != nil {
				e.unreadable(CheckSecrets, a, rule, err)
				bad = true
				break
			}
			for name, value := range envs {
				if why, ok := plainSecret(name, value); ok {
					hits = append(hits, shown(name, 80)+" ("+why+")")
				}
			}
		}
		if !bad && len(hits) > 0 {
			e.plainEnv(a, rule, "Cloud Functions 함수", hits, "serviceConfig.secretEnvironmentVariables 로 Secret Manager 의 비밀을 가리키게 바꿔 주세요.", refFunctions)
		}
	}
	for _, a := range e.of(typeFunctionV1) {
		if v2[a.Name] {
			continue // the same function, read above in its newer representation
		}
		var hits []string
		bad := false
		for _, p := range []string{"environmentVariables", "buildEnvironmentVariables"} {
			envs, err := strMap(a.Data, p)
			if err != nil {
				e.unreadable(CheckSecrets, a, rule, err)
				bad = true
				break
			}
			for name, value := range envs {
				if why, ok := plainSecret(name, value); ok {
					hits = append(hits, shown(name, 80)+" ("+why+")")
				}
			}
		}
		if !bad && len(hits) > 0 {
			e.plainEnv(a, rule, "Cloud Functions 함수", hits, "secretEnvironmentVariables 로 Secret Manager 의 비밀을 가리키게 바꿔 주세요.", refFunctions)
		}
	}
}

func (e *evaluation) secrets() {
	const rule = "gcp.secretmanager.no-rotation"
	for _, a := range e.of(typeSecret) {
		next, _, err := str(a.Data, "rotation", "nextRotationTime")
		if err != nil {
			e.unreadable(CheckSecrets, a, rule, err)
			continue
		}
		if next != "" {
			if _, err := time.Parse(time.RFC3339Nano, next); err != nil {
				e.unreadable(CheckSecrets, a, rule, fmt.Errorf("rotation.nextRotationTime 이 RFC 3339 시각이 아니에요"))
			}
			continue
		}
		e.find(CheckSecrets, rule, core.SeverityLow, a, "",
			"Secret Manager 비밀에 교체 일정이 없어요: "+shown(a.Name, 200),
			"rotation.nextRotationTime 이 없어요. Secret Manager 의 교체 일정은 값을 바꾸지 않고 Pub/Sub 알림만 보내지만, 일정이 없으면 교체를 알려 주는 것도 없어요.",
			"rotation 일정을 정하고, 알림을 받아 값을 바꾸는 작업을 연결해 주세요.", refSecret)
	}
}

var kmsPeriod = regexp.MustCompile(`^([0-9]{1,15})(\.[0-9]{1,9})?s$`)

func (e *evaluation) cryptoKeys() {
	const rule = "gcp.kms.no-rotation"
	maxDays := e.s.MaxRotationDays
	for _, a := range e.of(typeCryptoKey) {
		purpose, _, err := str(a.Data, "purpose")
		if err != nil {
			e.unreadable(CheckSecrets, a, rule, err)
			continue
		}
		if purpose != "ENCRYPT_DECRYPT" {
			continue // only symmetric encryption keys rotate automatically
		}
		period, _, err := str(a.Data, "rotationPeriod")
		if err != nil {
			e.unreadable(CheckSecrets, a, rule, err)
			continue
		}
		why := "rotationPeriod 가 없어서 자동 교체가 꺼져 있어요."
		if period != "" {
			m := kmsPeriod.FindStringSubmatch(period)
			if m == nil {
				e.unreadable(CheckSecrets, a, rule, fmt.Errorf("rotationPeriod %q 를 읽지 못했어요", shown(period, 40)))
				continue
			}
			secs, _ := strconv.ParseInt(m[1], 10, 64)
			limit := int64(maxDays) * 86400
			fraction := strings.Trim(m[2], ".0") // empty when the fractional part is zero
			if secs < limit || (secs == limit && fraction == "") {
				continue
			}
			why = fmt.Sprintf("자동 교체 주기가 %d일로 %d일보다 길어요.", secs/86400, maxDays)
		}
		e.find(CheckSecrets, rule, core.SeverityMedium, a, "",
			"Cloud KMS 키가 자동으로 교체되지 않아요: "+shown(a.Name, 200),
			why+" 한 키 버전으로 오래 암호화할수록 그 버전이 새었을 때 드러나는 데이터가 많아져요.",
			fmt.Sprintf("rotationPeriod 를 %d일(%ds) 이하로 정해 주세요.", maxDays, maxDays*86400), refKMS)
	}
}
