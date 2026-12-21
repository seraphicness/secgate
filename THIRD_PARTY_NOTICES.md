# 외부 구성 요소와 라이선스

secgate 가 내려받거나 실행하는 외부 도구, 함께 쓰는 데이터, 빌드에 들어가는 Go 모듈의 라이선스입니다.

- secgate 는 이 도구들을 **저장소에 담거나 다시 배포하지 않습니다.** 바이너리 도구는 실행하는 컴퓨터가 각 프로젝트의 GitHub 릴리스에서 직접 받고(SHA-256 고정, `internal/pins/pins.json`), 컨테이너 도구는 Docker 가 레지스트리에서 다이제스트로 받습니다. 쓰는 사람이 각 라이선스의 조건을 지켜야 합니다.
- 라이선스는 2026-12-21 에 각 프로젝트의 GitHub 저장소(라이선스 API 와 LICENSE 파일), 그리고 아래 적은 파일로 확인했습니다. 확인하지 못한 것은 **확인 필요**로 표시했습니다.
- 법률 자문이 아닙니다. secgate 자체의 라이선스는 아직 정하지 않았습니다.

## 실행하는 도구

| 도구 | 고정 버전 | 받는 곳 | 라이선스 | 주의할 점 |
|---|---|---|---|---|
| Trivy | 0.77.0 | `aquasecurity/trivy` 릴리스 | Apache-2.0 | 아래 "Trivy 취약점 DB" 참고 |
| Gitleaks | 8.30.1 | `gitleaks/gitleaks` 릴리스 | MIT | |
| zizmor | 1.33.1 | `zizmorcore/zizmor` 릴리스 | MIT | |
| cargo-audit | 0.23.0 | `rustsec/rustsec` 릴리스 (`cargo-audit/v0.23.0`) | Apache-2.0 OR MIT (`cargo-audit/Cargo.toml` 의 `license`) | 아래 "RustSec 권고 DB" 참고 |
| Cosign | 3.1.7 | `sigstore/cosign` 릴리스 | Apache-2.0 | |
| Semgrep (Community Edition) | 1.190.0 | 컨테이너 `semgrep/semgrep@sha256:7addb2e7…` | LGPL-2.1 (`semgrep/semgrep` 저장소) | 이미지 안의 다른 구성 요소(파이썬 런타임과 패키지 등)의 라이선스는 **확인 필요**. 아래 "Semgrep 규칙" 참고 |
| Checkov | 3.4.15 | 컨테이너 `bridgecrew/checkov@sha256:acd111fb…` | Apache-2.0 | 이미지 안의 다른 구성 요소의 라이선스는 **확인 필요**. 상용 플랫폼 계정이 필요한 기능(SCA·SAST 프레임워크)은 쓰지 않습니다. |
| OWASP ZAP | 2.17.1 | 컨테이너 `ghcr.io/zaproxy/zaproxy@sha256:d0fa70b1…` | Apache-2.0 | 이미지 안의 Java 런타임·애드온의 라이선스는 **확인 필요** |
| CodeQL CLI | 고정 전 (아래) | `github/codeql-cli-binaries` 번들 | **GitHub CodeQL Terms and Conditions** (오픈 소스 라이선스가 아님) | 아래 "CodeQL" 참고 |
| Git | 실행하는 컴퓨터에 설치된 것 | — | GPL-2.0 (확인 필요: secgate 는 Git 을 받거나 담지 않고, 설치된 `git` 을 실행만 합니다) | |
| Docker | 실행하는 컴퓨터에 설치된 것 | — | Docker CLI (`docker/cli`) 는 Apache-2.0. 엔진·Docker Desktop 은 확인 필요 (secgate 는 `docker` 를 실행만 합니다) | Docker Desktop 은 별도의 이용 약관이 있습니다. |

### CodeQL

CodeQL 은 오픈 소스가 아닙니다. 번들의 `LICENSE.md` (GitHub CodeQL Terms and Conditions)에 따르면, 유료 라이선스 없이 허용되는 것은

- 학술 연구, CodeQL 시연, OSI 승인 라이선스로 공개된 쿼리의 시험,
- **OSI 승인 라이선스로 공개된 코드(Open Source Codebase)** 의 분석,
- 그 코드가 **GitHub.com 에 호스팅·관리될 때만** 자동 분석·CI·CD 용 데이터베이스 생성

뿐입니다. 그 밖의 사용 — **비공개 코드의 분석**, 위 조건 밖의 CI 사용 — 에는 **GitHub Advanced Security**(현재 GitHub Code Security 로 판매) 라이선스가 필요합니다. 약관은 CodeQL 을 다른 사람에게 호스팅 서비스로 제공하는 것도 금지합니다.

secgate 는 어느 경우인지 알 수 없으므로, 설정의 `providers.codeql.license` (`advanced-security` · `open-source-github` · `open-source` · `research`)로 사용자가 선언해야만 CodeQL 을 돌립니다. secgate 는 이 선언을 확인하지 않습니다. 선언이 사실인지는 설정을 쓴 사람의 책임입니다.

지금 빌드는 CodeQL 번들을 아직 고정해 받지 못합니다(`internal/providers/codeql` 패키지 문서 "Obtaining CodeQL").

CodeQL 의 쿼리 저장소 `github/codeql` 은 MIT 이지만, secgate 는 번들에 든 쿼리 묶음만 쓰고 번들 전체가 위 약관을 따릅니다(번들 안의 쿼리에 MIT 가 따로 적용되는지는 **확인 필요**).

### Semgrep 규칙

Semgrep 레지스트리(`p/default`, `auto` 등)와 `semgrep/semgrep-rules` 의 규칙은 **Semgrep Rules License v1.0** 을 따릅니다(자기 조직의 내부 업무 목적으로만 사용, 배포 금지, 다른 사람에게 서비스로 제공 금지). **secgate 는 레지스트리 규칙을 담지도, 받지도, 쓰지도 않습니다.** Semgrep 컨테이너는 네트워크 없이 돌고, 실행하는 규칙은 secgate 가 직접 쓴 규칙 7개(`internal/providers/semgrep/rules/`)와 사용자가 설정에 넣은 규칙 파일뿐입니다. 사용자가 레지스트리 규칙을 내려받아 `providers.semgrep.rules` 에 넣는다면 그 규칙의 라이선스는 사용자가 지켜야 합니다.

## 도구가 쓰는 데이터

| 데이터 | 받는 곳 | 라이선스 | 비고 |
|---|---|---|---|
| RustSec 권고 DB | `https://github.com/RustSec/advisory-db/archive/HEAD.tar.gz` (secgate 가 받아 cargo-audit 에 넘김) | CC0-1.0. 단, GitHub Security Advisory 에서 가져온 내용은 CC-BY-4.0 (`advisory-db` 의 `LICENSE.txt`) | 캐시에만 두고 다시 배포하지 않습니다. |
| Trivy 취약점 DB | Trivy 가 자기 기본 저장소에서 받음(`trivy --download-db-only`) | DB 를 만드는 코드 `aquasecurity/trivy-db` 는 Apache-2.0. DB 에 든 자료는 여러 상류 출처(각 배포판·언어 생태계의 권고 등)의 것이라 출처마다 조건이 다를 수 있음 — **확인 필요** | 캐시에만 두고 다시 배포하지 않습니다. Java DB 는 받지 않습니다(`--skip-java-db-update`). |
| Trivy 설정 검사(checks) | Trivy 바이너리에 들어 있는 것만 씀(`--skip-check-update`) | `aquasecurity/trivy-checks` 저장소는 GitHub 기준 MIT. 바이너리에 든 사본에 어떤 라이선스가 적용되는지는 **확인 필요** | |
| CodeQL 쿼리 묶음 | CodeQL 번들 안 | 위 "CodeQL" | |
| Sigstore trusted root | 사용자가 정책 폴더에 둠 (secgate 가 받지 않음) | 사용자 책임 | |

## secgate 에 들어가는 데이터

| 데이터 | 위치 | 라이선스 |
|---|---|---|
| OWASP ASVS 5.0 · WSTG 4.2 · API Security Top 10 2023 · MASVS 2.1 의 요구 사항 | `standards/*.json` (바이너리에 포함) | CC BY-SA 4.0. 출처·저작권·변경 내용은 각 파일의 `license` 항목과 [standards/README.md](standards/README.md) 에 있습니다. 코드의 라이선스와 별개입니다. |
| 테스트용 자료 | `internal/**/testdata/` (바이너리에 포함되지 않음) | 예: `internal/providers/dependabot/testdata/schemastore/dependabot-2.0.json` 은 SchemaStore 의 스키마(SchemaStore 저장소는 Apache-2.0), ZAP · zizmor · Semgrep 등의 실제 출력 기록. 각 testdata 의 출처는 그 폴더의 README 에 있습니다. 개별 파일의 라이선스는 **확인 필요** |

## Go 모듈 (`go.mod`)

| 모듈 | 버전 | 라이선스 | 확인한 파일 |
|---|---|---|---|
| `go.starlark.net` | v0.0.0-20261216210017-a2370b75088e | BSD-3-Clause (Copyright The Bazel Authors) | 모듈 캐시의 `LICENSE` |
| `go.yaml.in/yaml/v3` | v3.0.6 | MIT 와 Apache-2.0 이중: libyaml 에서 옮긴 파일(`apic.go`, `emitterc.go`, `parserc.go`, `readerc.go`, `scannerc.go`, `writerc.go`, `yamlh.go`, `yamlprivateh.go`)은 MIT, 나머지는 Apache-2.0. `NOTICE` 파일 있음 (Copyright 2011-2016 Canonical Ltd.) | 모듈 캐시의 `LICENSE`, `NOTICE` |
| `golang.org/x/sys` | v0.51.0 | BSD-3-Clause | 모듈 캐시의 `LICENSE` |
| Go 표준 라이브러리 | go 1.26 | BSD-3-Clause | |

secgate 를 바이너리로 배포한다면 위 모듈의 저작권 표시와 라이선스 전문(그리고 `go.yaml.in/yaml/v3` 의 `NOTICE`)을 함께 넣어야 합니다.

## Rust 플러그인 (`plugins/`)

`secgate-plugin` 과 `proto-scan` 은 표준 라이브러리만 씁니다(`plugins/Cargo.lock` 에 외부 크레이트 없음). Rust 표준 라이브러리는 MIT OR Apache-2.0 입니다.

## CI 에서 쓰는 GitHub Actions

| 액션 | 버전 | 라이선스 |
|---|---|---|
| `actions/checkout` | v7.0.1 | MIT |
| `actions/setup-go` | v7.1.0 | MIT |
