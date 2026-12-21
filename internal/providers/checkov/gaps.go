package checkov

import (
	"fmt"

	"github.com/seraphicness/secgate/internal/checks"
	"github.com/seraphicness/secgate/internal/core"
)

// The gaps this provider reports. A gap is not a weakness: it is something that was to be examined and was not
// (core.KindGap), judged like any other finding, because what was not examined cannot be called clean. Where a
// gap means the same as one of the Trivy provider's, it has the same id; the provider field tells them apart.
const (
	// gapUnreadable: a file that could not be read. Checkov never saw it.
	gapUnreadable = "gap.unreadable"
	// gapTooLarge: a file above the read limit. Checkov never saw it.
	gapTooLarge = "gap.too-large"
	// gapUnparsed: a file a framework could not parse.
	gapUnparsed = "gap.iac-unparsed"
	// gapUnreported: a container build file or workflow about which Checkov's report says nothing.
	gapUnreported = "gap.iac-unreported"
	// gapMisnamed: a file named as a container build file that Checkov does not take for one.
	gapMisnamed = "gap.dockerfile-name"
	// gapModule: a Terraform module that was not loaded. What it sets up was not examined.
	gapModule = "gap.terraform-module"
	// gapOutside: a Terraform module named by a path outside the examined tree.
	gapOutside = "gap.terraform-outside"
	// gapHelmPartial: a Helm chart, of which only the manifests rendered with the default values are examined.
	gapHelmPartial = "gap.helm-partial"
	// gapSuppressed: a check Checkov skipped because the tree told it to, which secgate could not prevent.
	gapSuppressed = "gap.suppressed"
	// gapWarning: a warning or error in Checkov's log that secgate does not know the meaning of.
	gapWarning = "gap.scanner-warning"
	// gapResultOutside: a result Checkov placed in no file of the tree.
	gapResultOutside = "gap.result-outside"
)

// maxListed bounds the gaps of one kind that are listed one by one.
const maxListed = 50

func gap(check, id, path, anchor, title, description, remediation string) core.Finding {
	return core.Finding{
		Check:       check,
		ID:          id,
		Kind:        core.KindGap,
		Severity:    core.SeverityHigh,
		Title:       title,
		Location:    core.Location{Path: path},
		Description: description,
		Remediation: remediation,
		Anchor:      anchor,
		Confidence:  "high",
	}
}

func overflowGap(check, id string, more int) core.Finding {
	return gap(check, id, "", "overflow",
		fmt.Sprintf("검사하지 못한 항목(%s)이 %d개 더 있어요", id, more),
		fmt.Sprintf("같은 종류의 항목이 너무 많아 처음 %d개만 하나씩 적었어요. 나머지 %d개도 똑같이 검사되지 않았어요.", maxListed, more),
		"앞에 적힌 항목과 같은 방법으로 해결해 주세요. 의도한 것이라면 secgate.yml 의 exclude 로 범위에서 빼 주세요.")
}

// checkForFile is the check a gap about a file belongs to: container.build for a container build file,
// ci.workflow for a workflow, iac.misconfig otherwise.
func checkForFile(rel string) string {
	switch {
	case isCheckovDockerfile(baseName(rel)) || looksLikeDockerfile.MatchString(baseName(rel)):
		return checks.ContainerBuild.ID
	case isWorkflow(rel):
		return checks.CIWorkflow.ID
	default:
		return checks.IaCMisconfig.ID
	}
}

func unreadableGap(rel string) core.Finding {
	return gap(checkForFile(rel), gapUnreadable, rel, "",
		"읽을 수 없어서 Checkov 로 검사하지 못했어요: "+rel,
		"이 파일을 열 수 없었어요(권한이 없거나 읽는 중 오류). Checkov 는 이 파일을 보지 못했어요.",
		"검사를 실행하는 계정이 읽을 수 있게 권한을 고치거나, 저장소에 있을 필요가 없는 파일이면 지워 주세요.")
}

func tooLargeGap(rel string) core.Finding {
	return gap(checkForFile(rel), gapTooLarge, rel, "",
		"파일이 너무 커서 Checkov 로 검사하지 못했어요: "+rel,
		"secgate 가 한 파일에서 읽는 크기 한도(8MiB)를 넘는 파일이라 Checkov 에 넘기지 않았어요.",
		"설정 파일을 나눠 주세요. 생성된 파일이라 검사할 필요가 없다면 secgate.yml 의 exclude 에 넣어 주세요.")
}

func unparsedGap(rel string, frameworks []string) core.Finding {
	return gap(checkForFile(rel), gapUnparsed, rel, "",
		"Checkov 가 해석하지 못한 파일이에요: "+rel,
		fmt.Sprintf("Checkov 의 %v 검사기가 이 파일을 읽다가 구문 오류를 냈어요. 이 파일에 인프라 설정이 들어 있다면 그 설정은 검사되지 않았어요. (Checkov 는 .json 파일을 모두 Terraform plan 인지 확인하려고 읽기 때문에, 주석이 든 JSON 처럼 인프라 설정이 아닌 파일도 여기에 나올 수 있어요.)", frameworks),
		"파일의 문법 오류를 고쳐 주세요. 인프라 설정이 아닌 파일이라면 secgate.yml 의 exclude 에 넣어 주세요.")
}

func unreportedGap(rel, kind string) core.Finding {
	return gap(checkForFile(rel), gapUnreported, rel, "",
		"Checkov 의 결과에 이 파일이 나오지 않았어요: "+rel,
		fmt.Sprintf("이 파일은 %s 인데, Checkov 는 이 파일에 대해 통과도 실패도 구문 오류도 보고하지 않았어요. 비어 있거나 Checkov 가 읽지 못하는 형식이면 이렇게 아무 말 없이 건너뛰어요.", kind),
		"파일 내용이 올바른지 확인해 주세요. 쓰지 않는 파일이라면 지우거나 secgate.yml 의 exclude 에 넣어 주세요.")
}

func misnamedGap(rel string) core.Finding {
	return gap(checks.ContainerBuild.ID, gapMisnamed, rel, "",
		"Checkov 가 컨테이너 빌드 파일로 알아보지 못하는 이름이에요: "+rel,
		"Checkov 는 이름이 Dockerfile, Dockerfile.<무엇>, <무엇>.Dockerfile (첫 글자 D 는 대소문자 무관) 인 파일만 컨테이너 빌드 파일로 읽어요. 이 파일은 그 밖의 이름이라 Checkov 로 검사하지 않았어요.",
		"파일 이름을 Dockerfile.<무엇> 이나 <무엇>.Dockerfile 로 바꿔 주세요.")
}

func moduleGap(m moduleRef) core.Finding {
	return gap(checks.IaCMisconfig.ID, gapModule, m.file, "module:"+m.name,
		fmt.Sprintf("Terraform 모듈 %q 의 내용은 검사하지 못했어요: %s", clip(oneLine(m.name), 80), m.file),
		fmt.Sprintf("이 모듈(%s)은 저장소 밖에서 받아 오는 모듈이에요. Checkov 는 네트워크를 끈 채로 돌기 때문에 모듈을 받지 않았고, 모듈이 만드는 자원의 설정은 검사되지 않았어요.", shownSource(m.source)),
		"모듈이 만드는 자원은 Terraform plan 을 검사하거나 모듈 저장소 자체를 검사해서 확인해 주세요.")
}

func localModuleGap(m moduleRef) core.Finding {
	return gap(checks.IaCMisconfig.ID, gapModule, m.file, "module:"+m.name,
		fmt.Sprintf("Terraform 모듈 %q 을 불러오지 못했어요: %s", clip(oneLine(m.name), 80), m.file),
		fmt.Sprintf("이 모듈은 저장소 안의 폴더(%s)를 가리키는데, Checkov 가 그 폴더를 모듈로 불러오지 못했어요. 폴더가 없거나 Terraform 파일이 없거나 검사 범위에서 빠진 폴더일 수 있어요. 모듈이 만드는 자원의 설정은 검사되지 않았어요.", clip(m.target, 200)),
		"source 의 경로를 확인해 주세요. 모듈 폴더가 secgate.yml 의 exclude 에 들어 있다면 빼 주세요.")
}

func outsideModuleGap(m moduleRef) core.Finding {
	return gap(checks.IaCMisconfig.ID, gapOutside, m.file, "module:"+m.name,
		fmt.Sprintf("Terraform 모듈 %q 이 검사 대상 밖을 가리켜요: %s", clip(oneLine(m.name), 80), m.file),
		fmt.Sprintf("이 모듈의 경로(%s)는 검사하는 저장소의 바깥이에요. Checkov 에는 저장소 안의 파일만 넘기기 때문에, 모듈이 만드는 자원의 설정은 검사되지 않았어요.", clip(oneLine(m.source), 200)),
		"모듈을 저장소 안으로 옮기거나, 모듈이 들어 있는 저장소를 따로 검사해 주세요.")
}

func unmatchedModuleGap(named string) core.Finding {
	shown := shownSource(named)
	return gap(checks.IaCMisconfig.ID, gapModule, "", "module-log:"+core.AnchorOf(shown),
		"Checkov 가 불러오지 못한 Terraform 모듈이 있어요",
		fmt.Sprintf("Checkov 의 기록에 모듈(%s)을 불러오지 못했다는 경고가 있어요. 어느 파일에서 부른 모듈인지는 secgate 가 찾지 못했어요(.tf.json 이나 한 줄로 쓴 module 블록 등). 그 모듈이 만드는 자원의 설정은 검사되지 않았어요.", shown),
		"모듈을 부르는 곳을 찾아 source 를 확인해 주세요. 저장소 밖의 모듈이라면 모듈 저장소를 따로 검사해 주세요.")
}

func helmPartialGap(chart string) core.Finding {
	where := chart
	if where == "" {
		where = "."
	}
	return gap(checks.IaCMisconfig.ID, gapHelmPartial, joinRel(chart, "Chart.yaml"), "",
		"Helm 차트는 기본값으로 만든 매니페스트만 검사했어요: "+where,
		"Checkov 는 차트를 values.yaml 의 기본값으로 렌더링한 결과만 검사해요. 다른 값(환경별 values 파일, --set)으로 배포할 때 생기는 설정과, 차트가 받아야 하는 다른 저장소의 하위 차트는 검사되지 않았어요(네트워크가 꺼져 있어요). 결과의 줄 번호는 템플릿이 아니라 렌더링된 매니페스트의 것이라 적지 않았어요.",
		"배포에 쓰는 values 로 렌더링한 매니페스트를 저장소에 두어 Kubernetes 매니페스트로 검사하거나, 이 차트를 의도적으로 기본값만 쓴다면 이 항목을 정책의 예외로 등록해 주세요.")
}

func suppressedGap(rel, check, resource, framework, anchor string) core.Finding {
	return gap(checkForFramework(framework, rel), gapSuppressed, rel, anchor,
		fmt.Sprintf("저장소 안의 표시 때문에 Checkov 가 %s 검사를 건너뛰었어요: %s", clip(check, 100), rel),
		fmt.Sprintf("Checkov 가 이 자원(%s)의 %s 검사를 저장소 안의 억제 표시(주석이나 annotation, Metadata) 때문에 하지 않았어요. secgate 는 이런 표시를 무력화한 사본을 검사하는데, 이 표시는 무력화하지 못했어요. 검사하지 않은 것을 통과로 볼 수 없어요.", clip(oneLine(resource), 200), clip(check, 100)),
		"억제 표시를 지우거나, 이런 표시를 인정하려면 policy.suppressions 를 honor 로 설정해 주세요.")
}

func warningGap(text string) core.Finding {
	text = clip(oneLine(text), 300)
	return gap(checks.IaCMisconfig.ID, gapWarning, "", "warning:"+core.AnchorOf(text),
		"Checkov 가 뜻을 알 수 없는 경고를 남겼어요",
		"Checkov 의 기록에 secgate 가 뜻을 모르는 경고나 오류가 있어요. 무언가를 검사하지 못했다는 뜻일 수 있어서 통과로 보지 않아요. 기록: "+text,
		"경고의 내용을 확인해 주세요. 검사에 영향이 없는 경고라면 secgate 에 알려 주세요.")
}

func resultOutsideGap(framework string, n int) core.Finding {
	return gap(checkForFramework(framework, ""), gapResultOutside, "", "outside:"+framework,
		fmt.Sprintf("Checkov 가 저장소의 어느 파일에도 속하지 않는 결과 %d건을 냈어요 (%s)", n, framework),
		"Checkov 가 실패라고 보고한 검사의 위치가 검사 대상 파일이 아니었어요. 어디를 고쳐야 하는지 알 수 없어서 결과로 적지 못했어요.",
		"Checkov 를 직접 돌려 이 결과가 어디서 나오는지 확인해 주세요.")
}

func baseName(rel string) string {
	for i := len(rel) - 1; i >= 0; i-- {
		if rel[i] == '/' {
			return rel[i+1:]
		}
	}
	return rel
}

func joinRel(dir, name string) string {
	if dir == "" {
		return name
	}
	return dir + "/" + name
}
