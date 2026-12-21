package gcp

import (
	"fmt"
	"sort"
	"strings"

	"github.com/seraphicness/secgate/internal/core"
)

const rmPrefix = "//cloudresourcemanager.googleapis.com/"

// projects lists the in-scope projects ("projects/<number>"): those the configuration names and those any
// in-scope asset belongs to.
func (e *evaluation) projects() []string {
	seen := map[string]bool{}
	for _, p := range e.s.Scope.Projects {
		seen[p] = true
	}
	for _, a := range e.assets {
		for _, anc := range a.Ancestors {
			if strings.HasPrefix(anc, "projects/") {
				seen[anc] = true
				break
			}
		}
	}
	out := make([]string, 0, len(seen))
	for p := range seen {
		out = append(out, p)
	}
	sort.Strings(out)
	return out
}

var requiredAuditLogs = []string{"ADMIN_READ", "DATA_READ", "DATA_WRITE"}

// auditLogging requires, for every in-scope project, an audit configuration for allServices with the three
// log types and without exempted principals — on the project or on one of its folders or its organization.
func (e *evaluation) auditLogging() {
	if e.inv.policies == 0 {
		return // reported once as gap.iam-policy-missing
	}
	for _, p := range e.projects() {
		where := &asset{Name: rmPrefix + p}
		proj := e.inv.containers[rmPrefix+p]
		if proj == nil || proj.Policy == nil {
			e.findings = append(e.findings, gap(CheckLogging.ID, gapAuditUnknown, core.SeverityMedium, where.Name, "project",
				"프로젝트의 IAM 정책이 자산 목록에 없어서 감사 로그 설정을 확인하지 못했어요: "+p,
				"감사 로그 설정(auditConfigs)은 프로젝트·폴더·조직의 IAM 정책에 있어요. 이 프로젝트의 IAM 정책이 자산 목록에 없어요.",
				exportAgain))
			continue
		}
		types := map[string]bool{}
		var exempted []string
		var unknownAncestors []string
		chain := []*asset{proj}
		for _, anc := range proj.Ancestors {
			if anc == p {
				continue
			}
			c := e.inv.containers[rmPrefix+anc]
			if c == nil || c.Policy == nil {
				unknownAncestors = append(unknownAncestors, anc)
				continue
			}
			chain = append(chain, c)
		}
		for _, c := range chain {
			for _, cfg := range c.Policy.Audit {
				if cfg.Service != "allServices" {
					continue
				}
				for _, l := range cfg.Logs {
					types[l.Type] = true
					for _, m := range l.Exempted {
						exempted = append(exempted, l.Type+":"+m)
					}
				}
			}
		}
		var missing []string
		for _, t := range requiredAuditLogs {
			if !types[t] {
				missing = append(missing, t)
			}
		}
		if len(missing) == 0 && len(exempted) == 0 {
			continue
		}
		if len(unknownAncestors) > 0 && len(exempted) == 0 {
			e.findings = append(e.findings, gap(CheckLogging.ID, gapAuditUnknown, core.SeverityMedium, where.Name, "ancestors",
				"상위 폴더·조직의 IAM 정책이 없어서 감사 로그 설정을 확인하지 못했어요: "+p,
				"이 프로젝트 자신의 설정에는 "+strings.Join(missing, ", ")+" 감사 로그가 없어요. 상위 폴더나 조직에서 켜 두었을 수 있지만, 그 IAM 정책이 자산 목록에 없어요: "+listed(unknownAncestors),
				"상위 폴더·조직의 IAM 정책도 내보내거나(조직 단위로 내보내기), 프로젝트에 직접 감사 로그를 켜 주세요."))
			continue
		}
		desc := ""
		if len(missing) > 0 {
			desc = "allServices 에 대해 켜져 있지 않은 감사 로그 유형: " + strings.Join(missing, ", ") + ". "
		}
		if len(exempted) > 0 {
			desc += "감사 로그에서 빠진 주체가 있어요: " + listed(exempted) + ". "
		}
		e.find(CheckLogging, "gcp.logging.audit-incomplete", core.SeverityMedium, where, "",
			"모든 서비스의 데이터 접근 감사 로그가 켜져 있지 않아요: "+p,
			desc+"이 기록이 없으면 누가 어떤 데이터를 읽고 바꿨는지 사고 뒤에 확인할 수 없어요."+cis("2.1"),
			"프로젝트(또는 조직)의 IAM 정책 auditConfigs 에 service: allServices 로 ADMIN_READ·DATA_READ·DATA_WRITE 를 켜고, exemptedMembers 는 비워 주세요.", refSHA, refAudit)
	}
}

// binaryAuthorization requires, for every in-scope project, a Binary Authorization policy whose rules do not
// admit every image.
func (e *evaluation) binaryAuthorization() {
	if e.inv.typesSeen[typeBinAuthzPolicy] == 0 && !contains(e.s.ExpectNone, typeBinAuthzPolicy) {
		return // reported once as gap.asset-type-missing
	}
	byProject := map[string]*asset{}
	for _, a := range e.of(typeBinAuthzPolicy) {
		for _, anc := range a.Ancestors {
			if strings.HasPrefix(anc, "projects/") {
				byProject[anc] = a
				break
			}
		}
	}
	for _, p := range e.projects() {
		a := byProject[p]
		if a == nil {
			e.find(CheckDeploy, "gcp.binauthz.absent", core.SeverityMedium, &asset{Name: rmPrefix + p}, "",
				"Binary Authorization 정책이 없어요: "+p,
				"이 프로젝트에는 배포할 이미지를 서명·증명으로 제한하는 정책이 없어요. 누구든 배포 권한만 있으면 어떤 이미지든 올릴 수 있어요.",
				"Binary Authorization 을 켜고 증명(attestation)을 요구하는 정책을 만들어 주세요.", refBinAuthz)
			continue
		}
		rules := map[string]map[string]any{}
		def, err := objOf(a.Data, "defaultAdmissionRule")
		if err != nil || def == nil {
			if err == nil {
				err = fmt.Errorf("defaultAdmissionRule 이 없어요")
			}
			e.unreadable(CheckDeploy, a, "gcp.binauthz", err)
			continue
		}
		rules["defaultAdmissionRule"] = def
		bad := false
		for _, m := range []string{"clusterAdmissionRules", "kubernetesNamespaceAdmissionRules", "kubernetesServiceAccountAdmissionRules", "istioServiceIdentityAdmissionRules"} {
			v, present, err := at(a.Data, m)
			if err != nil {
				e.unreadable(CheckDeploy, a, "gcp.binauthz", err)
				bad = true
				break
			}
			if !present {
				continue
			}
			obj, ok := v.(map[string]any)
			if !ok {
				e.unreadable(CheckDeploy, a, "gcp.binauthz", fmt.Errorf("%s 가 객체가 아니에요", m))
				bad = true
				break
			}
			for k, r := range obj {
				ro, ok := r.(map[string]any)
				if !ok {
					e.unreadable(CheckDeploy, a, "gcp.binauthz", fmt.Errorf("%s.%s 가 객체가 아니에요", m, shown(k, 60)))
					bad = true
					break
				}
				rules[m+"."+k] = ro
			}
		}
		if bad {
			continue
		}
		var allow, dry []string
		for name, r := range rules {
			mode, _, err1 := str(r, "evaluationMode")
			enf, _, err2 := str(r, "enforcementMode")
			if err1 != nil || err2 != nil {
				e.unreadable(CheckDeploy, a, "gcp.binauthz", fmt.Errorf("%s 의 evaluationMode/enforcementMode 를 읽지 못했어요", shown(name, 80)))
				bad = true
				break
			}
			switch mode {
			case "ALWAYS_ALLOW":
				allow = append(allow, name)
				continue
			case "REQUIRE_ATTESTATION", "ALWAYS_DENY":
			default:
				e.unreadable(CheckDeploy, a, "gcp.binauthz", fmt.Errorf("%s 의 evaluationMode %q 를 몰라요", shown(name, 80), shown(mode, 40)))
				bad = true
			}
			switch enf {
			case "ENFORCED_BLOCK_AND_AUDIT_LOG":
			case "DRYRUN_AUDIT_LOG_ONLY":
				dry = append(dry, name)
			default:
				e.unreadable(CheckDeploy, a, "gcp.binauthz", fmt.Errorf("%s 의 enforcementMode %q 를 몰라요", shown(name, 80), shown(enf, 40)))
				bad = true
			}
		}
		if bad {
			continue
		}
		if len(allow) > 0 {
			e.find(CheckDeploy, "gcp.binauthz.allow-all", core.SeverityMedium, a, "",
				"Binary Authorization 정책이 모든 이미지를 허용해요: "+p,
				"evaluationMode 가 ALWAYS_ALLOW 인 규칙이 있어요. 그 규칙이 적용되는 곳에서는 서명·증명 없이 어떤 이미지든 배포돼요. 규칙: "+listed(allow),
				"evaluationMode 를 REQUIRE_ATTESTATION 으로 바꾸고 증명자(attestor)를 정해 주세요.", refBinAuthz)
		}
		if len(dry) > 0 {
			e.find(CheckDeploy, "gcp.binauthz.dry-run", core.SeverityMedium, a, "",
				"Binary Authorization 정책이 막지 않고 기록만 해요: "+p,
				"enforcementMode 가 DRYRUN_AUDIT_LOG_ONLY 인 규칙은 위반한 이미지도 그대로 배포하고 감사 로그만 남겨요. 규칙: "+listed(dry),
				"enforcementMode 를 ENFORCED_BLOCK_AND_AUDIT_LOG 로 바꿔 주세요.", refBinAuthz)
		}
	}
}

func objOf(root map[string]any, keys ...string) (map[string]any, error) {
	v, ok, err := at(root, keys...)
	if err != nil || !ok {
		return nil, err
	}
	o, isObj := v.(map[string]any)
	if !isObj {
		return nil, fmt.Errorf("%s 가 객체가 아니에요", strings.Join(keys, "."))
	}
	return o, nil
}

func contains(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}
