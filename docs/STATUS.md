# 진행 상태

설계는 [architecture.md](architecture.md) 가 기준이다. 이 문서는 "지금 어디까지 됐는가"만 적는다.
상태 표기: **완료** = 구현 + 테스트 통과 · **진행 중** · **예정**.

## 기반

| 부분 | 폴더 | 상태 | 비고 |
|---|---|---|---|
| 결과 규격 (Finding · CheckRun · Result · 심각도 · CVSS 3 점수) | `internal/core` | 완료 | |
| 비밀 값 가림 | `internal/redact` | 완료 | |
| 경로 패턴 | `internal/glob` | 완료 | |
| 설정 (엄격한 YAML, 환경 변수 치환, 검증) | `internal/config` | 완료 | |
| 도구 고정 목록 | `internal/pins` | 완료 | Windows 실행 파일까지 실제로 받아 해시 확인 |
| 도구 내려받기 · 해시 검증 · 격리 실행 · 도커 실행 | `internal/toolchain` | 완료 | 도커 경로는 CI(Linux)에서만 검증 가능 |
| 제공자 등록 · 실행기 · 검사 범위(Git 추적 기준) | `internal/engine` | 완료 | 플러그인 호스트는 예정. 범위 규칙은 architecture.md §12 |
| Git 질의 · 기록 사본 | `internal/gitx` | 완료 | |
| 취약 예제 저장소 조립 | `internal/fixture`, `fixtures/` | 완료 | |
| 제공자 테스트 도우미 | `internal/providers/ptest` | 완료 | |

## 제공자

| 제공자 | 상태 | 비고 |
|---|---|---|
| `gitleaks` | 완료 | 실제 도구로 통합 테스트. 보호 장치를 하나씩 빼면 테스트가 실패하는 것까지 확인 |
| `objects` (자체 검사) | 예정 | gitleaks 의 알려진 한계를 메운다 — architecture.md §11 |
| `trivy` (파일 · 이미지 · SBOM) | 예정 | 실제 출력 수집 완료 |
| `cargo-audit` | 예정 | 실제 출력 수집 완료 |
| `zizmor` | 예정 | 실제 출력 수집 완료 |
| `semgrep` | 예정 | 실제 출력 수집 완료, 도커 실행은 CI 에서 검증 |
| `checkov` | 예정 | 실제 출력 수집 완료, 도커 실행은 CI 에서 검증 |
| `codeql` · `dependabot` · `cosign` · `zap` | 예정 | |
| 자체 검사 `suppressions` · `routes` · `lockfile` · `appconfig` · `repo` | 예정 | |
| 레드팀 엔진 · 시나리오 | 예정 | |
| Rust `proto` · Go `voice` 플러그인 | 예정 | |
| `gcp` (클라우드 상태 · Binary Authorization) | 예정 | |

## 그 밖

| 부분 | 상태 |
|---|---|
| 게이트 판정 (`internal/policy`) | 예정 |
| 보고서 (`internal/report`) | 예정 |
| 기준 대조표 · 커버리지 (`internal/coverage`, `standards/`) | 예정 |
| 명령줄 (`cmd/secgate`) | 예정 |
| 스크립트 실행기 — Starlark (`internal/script`) | 예정 (언어 확정, 설계 원칙은 architecture.md §4) |
| GitHub Actions · 자체 시험 워크플로 · 릴리스 서명 | 예정 |
| Terraform (KMS · Binary Authorization) | 예정 |
| 사용 설명서 | 예정 |

## 알려진 한계 (숨기지 않고 적는다)

- **Git 기록 비밀 값 검사**가 못 보는 곳 — architecture.md §11 의 목록. `objects` 검사가 생기기 전까지는 실제로 비어 있는 부분이다.
- **도커로 도는 도구**(Semgrep · Checkov · ZAP), 레지스트리를 쓰는 Cosign 흐름, CodeQL 은 개발 PC 에서 돌려 보지 못했다. CI(Linux)에서 처음 검증된다.

## 아직 정하지 않은 것

- 스캐너가 일부를 검사하지 못했을 때(읽을 수 없는 파일, 분석 실패한 파일)를 결과에 어떻게 남길지. 지금은 "하나라도 못 보면 그 검사는 오류"다. 파일 단위로 남기고 예외를 줄 수 있게 할지는 Semgrep · Trivy 연동 때 정한다.
- gitleaks 의 압축 파일 검사 기능을 켤지. 시험해 보니 깨진 압축 파일은 아무 표시 없이 건너뛴다. `objects` 검사 설계 때 함께 정한다.
- 공개 여부와 라이선스 (지금은 비공개로 만들 예정).

## 테스트 돌리는 법

```bash
go vet ./... && go test ./...                 # 네트워크 없이 도는 테스트
SECGATE_INTEGRATION=1 go test ./...           # 고정된 실제 도구를 내려받아 예제 저장소에 돌린다
```
