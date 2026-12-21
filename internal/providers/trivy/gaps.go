package trivy

import (
	"fmt"
	"strings"

	"github.com/seraphicness/secgate/internal/checks"
	"github.com/seraphicness/secgate/internal/core"
)

// The gaps this provider reports. A gap is not a weakness: it is something that was to be examined and was not
// (core.KindGap). It is judged like any other finding, because what was not examined cannot be called clean.
const (
	// gapUnreadable: a file or folder that cannot be opened. No scanner saw it.
	gapUnreadable = "gap.unreadable"
	// gapSecretUnread: a file the secret scan did not read to its end.
	gapSecretUnread = "gap.secret-unread"
	// gapLockUnread: a dependency lock file Trivy did not report, though it holds — or may hold — dependencies.
	gapLockUnread = "gap.lockfile-unread"
	// gapMaven: the dependencies of a pom.xml. Trivy is not given the file (leftOut).
	gapMaven = "gap.maven-unexamined"
	// gapConda: the packages of a conda environment file. Trivy is not given the file (leftOut).
	gapConda = "gap.conda-unexamined"
	// gapSBOM: the packages listed in an SBOM file, which a scan of a folder does not read.
	gapSBOM = "gap.sbom-unexamined"
	// gapJAR: Java archives, which a scan of a folder does not open.
	gapJAR = "gap.jar-unexamined"
	// gapEcosystem: packages of a kind for which Trivy has no vulnerability data.
	gapEcosystem = "gap.ecosystem-unmatched"
	// gapUnversioned: packages listed without a version, which nothing can be matched against.
	gapUnversioned = "gap.package-unversioned"
	// gapVersionUnmatched: a version Trivy could not compare. It takes such a package for not vulnerable.
	gapVersionUnmatched = "gap.version-unmatched"
	// gapPackageSkipped: an entry of a lock file Trivy passed over.
	gapPackageSkipped = "gap.package-skipped"
	// gapIaCUnparsed: a configuration file Trivy could not parse.
	gapIaCUnparsed = "gap.iac-unparsed"
	// gapTerraformModule: a Terraform module that could not be loaded. What it sets up was not examined.
	gapTerraformModule = "gap.terraform-module"
	// gapHelmPartial: a Helm chart, of which only the manifests rendered with the default values are examined.
	gapHelmPartial = "gap.helm-partial"
	// gapHelmUnrendered: a Helm chart Trivy could not render. Nothing of it was examined.
	gapHelmUnrendered = "gap.helm-unrendered"
	// gapIgnoreUnchecked: a file too large to make sure that no "ignore" comment in it hides findings.
	gapIgnoreUnchecked = "gap.ignore-unchecked"
	// gapScannerWarning: a warning of Trivy's that secgate does not know the meaning of.
	gapScannerWarning = "gap.scanner-warning"
	// gapIaCUnreported: a container build file about which Trivy's report says nothing at all.
	gapIaCUnreported = "gap.iac-unreported"
	// gapCheckError: a check of Trivy's that broke on a file instead of judging it.
	gapCheckError = "gap.check-error"
	// gapOSUnmatched: packages of an operating system found in the tree that could not be matched in full.
	gapOSUnmatched = "gap.os-unmatched"
	// gapTerraformOutside: Terraform code that uses a module from outside the tree. The folder it lies in is
	// examined without Terraform.
	gapTerraformOutside = "gap.terraform-outside"
	// gapPlanUnread: a Terraform plan that was not examined.
	gapPlanUnread = "gap.plan-unread"
	// gapPlanSuppressed: a Terraform plan in which "ignore" comments hid results.
	gapPlanSuppressed = "gap.plan-suppressed"
)

// gap builds a finding for something that was not examined. path may be empty when no file can be named; anchor
// then tells one such finding from another.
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

// gapOverflow stands for the findings of one kind that are not listed one by one.
func gapOverflow(check, id string, more int) core.Finding {
	return gap(check, id, "", "overflow",
		fmt.Sprintf("검사하지 못한 항목(%s)이 %d개 더 있어요", id, more),
		fmt.Sprintf("같은 종류의 항목이 너무 많아 처음 %d개만 하나씩 적었어요. 나머지 %d개도 똑같이 검사되지 않았어요.", maxListed, more),
		"앞에 적힌 항목과 같은 방법으로 해결해 주세요. 의도한 것이라면 secgate.yml 의 exclude 로 범위에서 빼 주세요.")
}

func unreadableGap(rel string) core.Finding {
	return gap(checks.SecretFiles.ID, gapUnreadable, rel, "",
		"읽을 수 없어서 검사하지 못했어요: "+rel,
		"이 파일이나 폴더를 열 수 없었어요(권한이 없거나 읽는 중 오류). 어떤 검사 도구도 내용을 보지 못했고, Trivy 는 이런 파일을 아무 말 없이 건너뛰어요.",
		"검사를 실행하는 계정이 읽을 수 있게 권한을 고치거나, 저장소에 있을 필요가 없는 파일이면 지워 주세요.")
}

func secretUnreadGap(rel, why string) core.Finding {
	return gap(checks.SecretFiles.ID, gapSecretUnread, rel, "",
		"비밀 값 검사가 이 파일을 끝까지 읽지 못했어요: "+rel,
		why,
		"파일을 읽을 수 있는 상태인지 확인해 주세요. 저장소에 있을 필요가 없는 파일이면 지워 주세요.")
}

func lockUnreadGap(rel, kind string) core.Finding {
	return gap(checks.SCAVuln.ID, gapLockUnread, rel, "",
		"의존성 목록을 읽지 못해 취약점을 확인하지 못했어요: "+rel,
		fmt.Sprintf("이 파일(%s)은 의존성을 적어 두는 파일인데 Trivy 의 결과에 나오지 않았어요. 형식이 깨졌거나, Trivy 가 읽지 못하는 형식이거나, 버전이 정해지지 않은 의존성만 들어 있을 때 그래요. Trivy 는 이런 파일을 오류 없이 건너뛰기 때문에, 그대로 두면 취약한 의존성이 있어도 통과해요.", kind),
		"패키지 관리자로 잠금 파일을 다시 만들어 주세요. 의존성이 정말 하나도 없는 파일이라면 지우거나 secgate.yml 의 exclude 에 넣어 주세요.")
}

func mavenGap(rel string) core.Finding {
	return gap(checks.SCAVuln.ID, gapMaven, rel, "",
		"pom.xml 의 의존성은 취약점을 확인하지 못했어요: "+rel,
		"Trivy 는 pom.xml 을 읽을 때 그 파일이 가리키는 다른 파일(모듈, 부모 POM, 로컬 Maven 저장소의 POM)을 따라가는데, 그 경로가 검사 대상 밖을 가리켜도 그대로 읽어서 거기 적힌 의존성을 이 파일의 것으로 보고해요. 검사 대상이 아닌 파일의 내용이 결과에 섞이지 않도록 Trivy 에게 pom.xml 을 읽히지 않았고, 그래서 이 파일에 적힌 의존성의 취약점은 확인하지 못했어요.",
		"Gradle 처럼 잠금 파일을 만드는 빌드라면 잠금 파일을 저장소에 두어 주세요. Maven 은 빌드한 결과물(이미지)을 이미지 검사로 확인해야 해요. 의도한 것이라면 secgate.yml 의 exclude 에 넣어 주세요.")
}

func condaGap(rel string) core.Finding {
	return gap(checks.SCAVuln.ID, gapConda, rel, "",
		"conda 환경 파일의 패키지는 취약점을 확인하지 못했어요: "+rel,
		"Trivy 는 conda 패키지의 취약점 정보를 갖고 있지 않아요. 게다가 이 파일을 읽으면 파일의 prefix 항목에 적힌 폴더(이 컴퓨터의 어느 폴더든, Windows 에서는 네트워크의 다른 서버까지)를 열어 보기 때문에, Trivy 에게 이 파일을 읽히지 않았어요.",
		"이 패키지들을 다른 방법으로 점검하거나, 취약점 정보가 있는 패키지 관리자(pip, uv, poetry 등)의 잠금 파일을 함께 두어 주세요.")
}

func sbomGap(rel string) core.Finding {
	return gap(checks.SCAVuln.ID, gapSBOM, rel, "",
		"SBOM 파일에 적힌 패키지는 취약점을 확인하지 못했어요: "+rel,
		"이 파일은 패키지 목록(CycloneDX 또는 SPDX)이에요. Trivy 는 폴더를 검사할 때 이런 파일을 읽지 않아서, 여기 적힌 패키지의 취약점은 확인하지 못했어요.",
		"이 파일의 패키지가 저장소의 잠금 파일에도 있다면 secgate.yml 의 exclude 에 이 파일을 넣어 주세요. 다른 곳에서 받은 구성 요소의 목록이라면 그 구성 요소를 다른 방법으로 점검해 주세요.")
}

func jarGap(dir string, count int) core.Finding {
	where := dir
	if where == "" {
		where = "저장소 최상위"
	}
	return gap(checks.SCAVuln.ID, gapJAR, dir, "jar",
		fmt.Sprintf("JAR 파일 %d개 안의 라이브러리를 확인하지 못했어요: %s", count, where),
		"이 폴더에 Java 압축 파일(.jar, .war, .ear, .par)이 있어요. Trivy 는 폴더를 검사할 때 이런 파일을 열어 보지 않아서, 그 안에 든 라이브러리의 취약점은 확인하지 못했어요.",
		"라이브러리를 저장소에 넣어 두지 말고 빌드 도구의 의존성으로 선언해 주세요. 꼭 필요하면 빌드한 이미지를 이미지 검사로 확인해 주세요.")
}

func ecosystemGap(rel, kind string, count int) core.Finding {
	return gap(checks.SCAVuln.ID, gapEcosystem, rel, kind,
		fmt.Sprintf("이 종류(%s)의 패키지 %d개는 취약점 정보가 없어 확인하지 못했어요: %s", kind, count, rel),
		"Trivy 는 이 파일에서 패키지 목록은 읽었지만, 이 종류의 패키지에 대해서는 취약점 데이터가 없어서 아무것도 대조하지 않았어요.",
		"이 패키지들을 다른 방법으로 점검하거나, 취약점 정보가 있는 패키지 관리자의 잠금 파일을 함께 두어 주세요.")
}

func unversionedGap(rel string, count int) core.Finding {
	return gap(checks.SCAVuln.ID, gapUnversioned, rel, "",
		fmt.Sprintf("버전이 정해지지 않은 의존성 %d개는 취약점을 확인하지 못했어요: %s", count, rel),
		"이 파일의 일부 의존성에는 버전이 적혀 있지 않아요. 어떤 버전이 설치될지 알 수 없어서 취약점 목록과 대조하지 못했어요.",
		"정확한 버전을 적거나, 버전이 고정된 잠금 파일(예: conda env export 결과)을 저장소에 두어 주세요.")
}

func iacUnparsedGap(check, rel string) core.Finding {
	where := rel
	if where == "" {
		where = "(최상위 폴더)"
	}
	return gap(check, gapIaCUnparsed, rel, "",
		"설정 파일을 해석하지 못해 검사하지 못했어요: "+where,
		"Trivy 가 이 파일(또는 폴더)을 읽다가 문법 오류로 멈췄어요. 이 파일이 만드는 자원은 하나도 검사되지 않았어요. Trivy 는 이것을 실패로 치지 않고 넘어가요.",
		"파일의 문법 오류를 고쳐 주세요. 설정 파일이 아닌데 이름 때문에 설정 파일로 읽힌 것이라면 secgate.yml 의 exclude 에 넣어 주세요.")
}

func unreportedGap(rel string) core.Finding {
	return gap(checks.ContainerBuild.ID, gapIaCUnreported, rel, "",
		"컨테이너 빌드 파일인데 검사 결과에 나오지 않았어요: "+rel,
		"이 파일은 이름으로 보아 컨테이너 빌드 파일(Dockerfile)인데, Trivy 의 결과에 통과한 검사도 실패한 검사도 없고 해석하지 못했다는 기록도 없어요. Trivy 가 이 파일을 읽지 않았다는 뜻이에요.",
		"파일이 읽을 수 있는 일반 파일인지 확인해 주세요. 컨테이너 빌드 파일이 아니라면 secgate.yml 의 exclude 에 넣어 주세요.")
}

func moduleGap(rel string, line, endLine int, anchor string) core.Finding {
	f := gap(checks.IaCMisconfig.ID, gapTerraformModule, rel, anchor,
		"Terraform 모듈을 불러오지 못해 그 안을 검사하지 못했어요",
		"이 모듈은 저장소 밖(레지스트리·Git·압축 파일 주소)에서 받아야 하거나 찾을 수 없는 위치에 있어요. 검사 대상 파일을 읽는 동안에는 네트워크와 다른 프로그램 실행을 막아 두기 때문에 받지 않았고, 모듈이 만드는 자원은 검사되지 않았어요.",
		"검사 전에 `terraform init` 을 실행해 모듈을 .terraform 폴더에 받아 두면 그 안까지 검사해요. 또는 모듈을 저장소 안의 경로로 참조해 주세요.")
	f.Location.Line, f.Location.EndLine = line, endLine
	return f
}

// outsideModuleGap reports that the folder sub ("" is the tree itself) was examined without Terraform. module
// is the first module block that led out of the tree, as Trivy names it ("module.network"). Nothing else of
// the run that found it is passed on, so the finding is the same on every machine.
func outsideModuleGap(sub, module string) core.Finding {
	where := "검사 대상 폴더"
	if sub != "" {
		where = sub + " 폴더"
	}
	return gap(checks.IaCMisconfig.ID, gapTerraformOutside, sub, "outside",
		"검사 대상 밖의 폴더를 Terraform 모듈로 쓰고 있어서 Terraform 을 검사하지 않았어요",
		fmt.Sprintf("%s의 Terraform 코드가 검사 대상 밖에 있는 폴더를 모듈로 불러와요 (처음 발견된 것: %s). Trivy 는 그런 폴더의 파일도 읽어서 계산에 쓰는데, 그러면 검사 대상이 아닌 파일의 내용이 결과에 섞여요. 그래서 이 폴더는 Terraform 을 빼고 다시 검사했어요: Terraform 코드는 검사되지 않았고, 나머지 설정 파일(Dockerfile, Kubernetes, Helm, CloudFormation, ARM)과 Terraform plan 파일은 검사했어요. 링크(심볼릭 링크, 정션)를 거쳐서 닿는 폴더와, source 에 적힌 경로에 폴더가 없어서 Trivy 가 검사 대상 밖에서 찾아보는 경우도 여기에 들어가요.", where, moduleName(module)),
		"모듈을 검사 대상 폴더 안에 링크 없이 두거나, 모듈까지 들어 있는 위쪽 폴더(보통 저장소의 맨 위)를 검사 대상으로 지정해 주세요. source 에 적은 경로가 맞는지도 확인해 주세요.")
}

// moduleName makes the name of a module block fit to be shown: it is text from the examined tree.
func moduleName(name string) string {
	var b strings.Builder
	for _, r := range name {
		if b.Len() >= 64 {
			b.WriteString("…")
			break
		}
		switch {
		case r == '.' || r == '_' || r == '-' || r == '[' || r == ']' || (r >= '0' && r <= '9') || (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z'):
			b.WriteRune(r)
		default:
			b.WriteRune('?')
		}
	}
	if b.Len() == 0 {
		return "(이름 없음)"
	}
	return b.String()
}

func helmPartialGap(rel string) core.Finding {
	return gap(checks.IaCMisconfig.ID, gapHelmPartial, rel, "",
		"Helm 차트는 일부만 검사했어요: "+rel,
		"Helm 차트는 기본 값(values.yaml)으로 만들어지는 매니페스트만 검사했어요. 훅(helm.sh/hook)으로 실행되는 매니페스트와, 다른 값을 넣었을 때만 만들어지는 부분은 검사하지 못했어요. 또 템플릿이 값을 넣어 만들어 내는 \"trivy:ignore\" 주석과 압축된 차트 안에 적힌 주석은 막을 수 없어서, 그런 주석이 결과를 숨겼는지도 알 수 없어요.",
		"실제 배포에 쓰는 값으로 `helm template` 한 결과(훅 포함)를 저장소에 두면 Kubernetes 매니페스트로 전부 검사해요.")
}

func helmUnrenderedGap(rel string) core.Finding {
	return gap(checks.IaCMisconfig.ID, gapHelmUnrendered, rel, "",
		"Helm 차트를 만들어 보지 못해 검사하지 못했어요: "+rel,
		"Trivy 가 이 차트를 매니페스트로 만들다가 실패했어요(템플릿 오류, 빠진 값, 받아 두지 않은 하위 차트 등). 이 차트는 하나도 검사되지 않았고, Trivy 는 경고 한 줄만 남기고 넘어가요.",
		"`helm template` 이 성공하도록 차트를 고치거나 하위 차트를 받아 두어 주세요(helm dependency build).")
}

func ignoreUncheckedGap(rel string) core.Finding {
	return gap(checks.IaCMisconfig.ID, gapIgnoreUnchecked, rel, "",
		"파일이 너무 커서 검사 결과를 숨기는 주석이 있는지 확인하지 못했어요: "+rel,
		fmt.Sprintf("이 파일에는 \"trivy:\" 또는 \"tfsec:\" 라는 글자가 있는데, %d MiB 를 넘어서 그것이 검사 결과를 숨기는 주석인지 확인하지 못했어요. 그런 주석이 있으면 Trivy 는 해당 결과를 아무 표시 없이 지워요.", maxMarkerFile>>20),
		"설정 파일이 이렇게 클 이유가 없다면 나누거나 지워 주세요. 설정 파일이 아니라면 secgate.yml 의 exclude 에 넣어 주세요.")
}

// planGap reports a Terraform plan that was not examined, and why. detail is what the run that failed had to
// say; it is no part of what identifies the finding.
func planGap(rel string, why planUnfit, detail string) core.Finding {
	title, description := "Terraform plan 을 검사하지 못했어요: "+rel, ""
	remediation := "plan 을 저장소에 둘 필요가 없으면 지워 주세요. 검사하려면 `terraform show -json <plan>` 으로 만든 JSON 을 두어 주세요. plan 이 아닌 파일이면 secgate.yml 의 exclude 에 넣어 주세요."
	switch why {
	case planUnreadable:
		description = "이 파일은 이름(.tfplan 또는 tfplan)으로 보아 저장된 Terraform plan 인데, plan 을 담은 압축 파일도 아니고 JSON 으로 적은 plan 도 아니에요. 암호화됐거나 깨졌거나 다른 형식의 파일일 수 있어요. Trivy 는 이런 파일을 아무 말 없이 건너뛰어서, 이 plan 이 무엇을 만드는지는 확인하지 못했어요."
	case planTooLarge:
		description = fmt.Sprintf("plan 은 통째로 메모리에 올려서 읽어요. 이 파일은 secgate 가 정한 한도(저장된 plan: 안에 든 파일 %d개, 코드와 plan 을 푼 크기 %d MiB, 파일 목록 %d MiB / JSON 으로 적은 plan: %d MiB)를 넘어서 검사하지 않았어요.", maxPlanEntries, maxPlanCode>>20, maxPlanDirectory>>20, maxPlanJSON>>20)
	case planTooMany:
		description = fmt.Sprintf("plan 은 하나씩 따로 검사하는데, 한 번의 검사에서 %d개까지만 해요. 이 plan 은 그 뒤에 있어서 검사하지 못했어요.", maxPlanRuns)
		remediation = "지난 plan 을 저장소에서 지우거나, 검사할 필요가 없는 plan 의 위치를 secgate.yml 의 exclude 에 넣어 주세요."
	case planNotCopied:
		description = "이 plan 을 검사용 폴더에 옮기지 못했어요. 파일을 읽을 수 없거나, 검사하는 동안 파일이 바뀌었거나, 옮겨야 하는 plan 들의 크기가 한도를 넘었을 때 그래요."
		remediation = "파일을 읽을 수 있는 상태인지 확인하고 다시 실행해 주세요. plan 을 저장소에 둘 필요가 없으면 지워 주세요."
	case planFailed:
		description = "Trivy 가 이 plan(JSON plan 은 secgate 가 옮겨 적은 코드)을 검사하다가 실패했거나, 일부를 검사하지 못했어요. 다른 파일의 검사에는 영향이 없지만, 이 plan 이 무엇을 만드는지는 확인하지 못했어요."
		if detail != "" {
			description += " (" + detail + ")"
		}
		remediation = "plan 을 다시 만들어 주세요(`terraform plan -out`, `terraform show -json`). 저장소에 둘 필요가 없으면 지워 주세요."
	case planSilent:
		description = "Trivy 가 이 plan 에 대해 아무 결과도 내지 않았거나, JSON plan 을 옮겨 적은 코드를 끝까지 읽었다는 기록을 남기지 않았어요. plan 으로 받아들이지 않았거나 검사할 코드가 없다는 뜻이에요. Trivy 는 이런 파일을 아무 말 없이 건너뛰어요."
		remediation = "plan 을 다시 만들어 주세요(`terraform plan -out`, `terraform show -json`). plan 이 아닌 파일이면 secgate.yml 의 exclude 에 넣어 주세요."
	case planNotWritten:
		description = "secgate 는 JSON 으로 적은 plan 을 직접 Terraform 코드로 옮겨 적어 검사하는데, 이 plan 은 옮겨 적을 수 없었어요: " + detail + ". plan 의 일부만 검사하면 빠진 부분이 통과한 것처럼 보이므로, 이 plan 은 통째로 검사하지 않았어요."
		remediation = "plan 을 다시 만들어 주세요(`terraform show -json <plan>`). Terraform 이 만든 그대로의 파일이어야 해요. plan 이 아닌 파일이면 secgate.yml 의 exclude 에 넣어 주세요."
	}
	return gap(checks.IaCMisconfig.ID, gapPlanUnread, rel, "", title, description, remediation)
}

// planSuppressedGap reports that "ignore" comments in the code of a plan hid results of its examination.
func planSuppressedGap(rel string, hidden int) core.Finding {
	return gap(checks.IaCMisconfig.ID, gapPlanSuppressed, rel, "",
		fmt.Sprintf("plan 안의 주석이 검사 결과 %d건을 숨겼어요: %s", hidden, rel),
		"이 plan 을 검사할 때 \"trivy:ignore\"·\"tfsec:ignore\" 주석이 적용돼서 Trivy 가 결과를 지웠어요. 저장소의 파일에 적힌 주석은 secgate 가 효과를 없앤 사본으로 다시 검사하지만, plan 안의 것은 그렇게 하지 못해요. 지워진 결과가 무엇인지는 알 수 없어요. (저장된 plan 에는 만들 때의 코드가 주석까지 그대로 들어 있고, JSON 으로 적은 plan 은 값에 적힌 글자가 Trivy 안에서 코드로 바뀌면서 주석이 될 수 있어요.)",
		"코드에서 그 주석을 지우고 plan 을 다시 만들어 주세요. 이런 주석을 인정하려면 policy.suppressions 를 honor 로 설정해 주세요.")
}

// planPartGap reports that a part of a plan was not examined: what a line of the log of the run over it means
// (rule). One finding of a kind for each plan, however many lines say so.
func planPartGap(rel string, rule logRule) core.Finding {
	id, what := rule.gap, rule.what
	switch {
	case rule.verdict == logModuleGap:
		id = gapTerraformModule
		what = "이 plan 의 코드가 부르는 모듈 가운데 불러오지 못한 것이 있어요(plan 안에 그 모듈의 코드가 없음). 그 모듈이 만드는 자원은 검사되지 않았어요."
	case rule.verdict == logFileGap:
		id = gapIaCUnparsed
		what = "Trivy 가 이 plan 에서 꺼낸 코드의 일부를 해석하지 못했어요. 그 부분이 만드는 자원은 검사되지 않았어요."
	}
	return gap(checks.IaCMisconfig.ID, id, rel, "plan",
		"Terraform plan 의 일부를 검사하지 못했어요: "+rel, what,
		"plan 을 만든 코드의 오류를 고치고 plan 을 다시 만들어 주세요. plan 을 저장소에 둘 필요가 없으면 지워 주세요.")
}

// treeGap is a gap that no single file can be named for.
func treeGap(check, id, title, description string) core.Finding {
	return gap(check, id, "", core.AnchorOf(title),
		title, description,
		"원인이 된 파일을 고쳐 주세요. 어떤 파일인지 알 수 없으면 Trivy 를 직접 실행해 같은 경고를 확인해 주세요.")
}

// quoted sets text that comes from a tool apart from the sentence around it.
func quoted(text string) string {
	return "«" + strings.TrimSpace(text) + "»"
}
