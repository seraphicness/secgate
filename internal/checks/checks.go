// Package checks is the catalogue of checks that more than one provider implements, described once so that
// every provider means the same thing by the same id. A check that only one provider implements may be
// declared by that provider alone.
//
// An id names what is verified, never the tool: swapping a scanner must not change ids, exceptions that refer
// to them, or the mapping to requirements of standards.
package checks

import (
	"github.com/seraphicness/secgate/internal/core"
	"github.com/seraphicness/secgate/internal/engine"
)

var (
	// SecretHistory: a credential anywhere in the Git history, including commits that later removed it.
	SecretHistory = engine.CheckSpec{ID: "secret.history", Title: "Git 기록 전체에 남은 비밀 값", Kind: core.KindSecret}
	// SecretFiles: a credential in the files as they are now.
	SecretFiles = engine.CheckSpec{ID: "secret.files", Title: "현재 파일에 들어 있는 비밀 값", Kind: core.KindSecret}

	// SCAVuln: a dependency with a published vulnerability.
	SCAVuln = engine.CheckSpec{ID: "sca.vuln", Title: "알려진 취약점이 있는 의존성", Kind: core.KindVuln}
	// SCAHealth: a dependency that is unmaintained, unsound or withdrawn by its author.
	SCAHealth = engine.CheckSpec{ID: "sca.health", Title: "관리가 중단됐거나 철회된 의존성", Kind: core.KindSupplyChain}

	// SASTCode: a weakness in first-party source code found by static analysis.
	SASTCode = engine.CheckSpec{ID: "sast.code", Title: "소스 코드 약점 (정적 분석)", Kind: core.KindSAST}

	// IaCMisconfig: infrastructure-as-code that provisions something insecure.
	IaCMisconfig = engine.CheckSpec{ID: "iac.misconfig", Title: "인프라 코드(IaC) 설정 오류", Kind: core.KindIaC}
	// ContainerBuild: a container build file that produces an insecure image.
	ContainerBuild = engine.CheckSpec{ID: "container.build", Title: "컨테이너 빌드 파일(Dockerfile) 설정 오류", Kind: core.KindIaC}

	// CIWorkflow: a CI/CD workflow that can be abused (injection, untrusted checkout, unpinned actions, excess permissions).
	CIWorkflow = engine.CheckSpec{ID: "ci.workflow", Title: "CI/CD 워크플로 약점", Kind: core.KindCI}
)
