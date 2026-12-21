# 진행 상태

설계는 [architecture.md](architecture.md) 가 기준이다. 이 문서는 "지금 어디까지 됐는가"만 적는다.
상태 표기: **완료** = 구현 + 단위 테스트 · **진행 중** · **예정**. 이 빌드에 실제로 들어 있는 제공자는 `secgate checks` 가 보여 준다.

## 기반

| 부분 | 폴더 | 상태 | 비고 |
|---|---|---|---|
| 결과 규격 (Finding · CheckRun · Result · 심각도 · CVSS 3/4 점수) | `internal/core` | 완료 | |
| 비밀 값 가림 | `internal/redact` | 완료 | |
| 경로 패턴 | `internal/glob` | 완료 | |
| 설정 (엄격한 YAML, 환경 변수 치환, 검증) | `internal/config` | 완료 | 키 전체는 [config.md](config.md) |
| 도구 고정 목록 | `internal/pins` | 완료 | |
| 도구 내려받기 · 해시 검증 · 격리 실행 · 도커 실행 | `internal/toolchain` | 완료 | 폴더 번들(CodeQL) 고정은 진행 중 |
| 제공자 등록 · 실행기 · 검사 범위(Git 추적 기준) | `internal/engine` | 완료 | 범위 규칙은 architecture.md §12 |
| 플러그인 호스트 · 프로토콜 | `internal/plugin`, `plugins/` | 완료 | architecture.md §4 |
| 보안 테스트 환경 잠금 | `internal/testenv` | 완료 | architecture.md §13 |
| Git 질의 · 기록 사본 | `internal/gitx` | 완료 | |
| 취약 예제 저장소 조립 | `internal/fixture`, `fixtures/` | 완료 | |
| 제공자 테스트 도우미 | `internal/providers/ptest` | 완료 | |

## 제공자

| 제공자 | 상태 | 비고 |
|---|---|---|
| `gitleaks` | 완료 | |
| `trivy` (파일) | 완료 | 이미지 · SBOM 은 예정 |
| `cargo-audit` | 완료 | |
| `zizmor` | 완료 | |
| `semgrep` | 완료 | |
| `checkov` | 완료 | |
| `dependabot` | 완료 | |
| `suppressions` | 완료 | |
| `script` (Starlark 저장소 규칙) | 완료 | 별도 프로세스·메모리 한도는 예정 |
| `proto-scan` (Rust 플러그인) | 완료 | |
| `cosign` | 완료 | 서명 Go API 는 있음, 명령줄 명령은 예정 |
| `zap` | 완료 | 능동 검사는 테스트 환경 증명(`proofSha256`) 필수 |
| `redteam` (권한 · IDOR · JWT · 시나리오) | 완료 | |
| `gcp` | 완료 | 실시간 조회는 실험 기능 |
| `codeql` | 진행 중 | 제공자는 있으나 번들을 고정해 받지 못해 실행은 오류 |
| `routes` | 진행 중 | 아직 제공자 목록에 등록되지 않음 |
| `objects` (자체 검사) | 예정 | gitleaks 의 알려진 한계를 메운다 — architecture.md §11 |
| `lockfile` · `appconfig` · `repo` | 예정 | |
| `voice` 플러그인 | 예정 | |

## 그 밖

| 부분 | 상태 |
|---|---|
| 게이트 판정 (`internal/policy`) | 완료 |
| 보고서 (`internal/report`) | 완료 |
| 기준 대조표 · 커버리지 (`internal/coverage`, `standards/`) | 완료 |
| 명령줄 (`cmd/secgate`) | 완료 |
| CI 워크플로 (`.github/workflows/ci.yml`) | 완료 |
| 자체 시험 워크플로(엔진 저장소가 자기 게이트 통과) · 릴리스 서명 · SBOM | 예정 |
| PR 댓글 게시 · 경고 이슈 (`report.*` 설정) | 예정 (설정 키만 있음) |
| Terraform (KMS · Binary Authorization) | 예정 |
| 라이선스 | Apache-2.0 (`LICENSE`) |

## 알려진 한계 (숨기지 않고 적는다)

- **Git 기록 비밀 값 검사**가 못 보는 곳 — architecture.md §11 의 목록. `objects` 검사가 생기기 전까지는 실제로 비어 있는 부분이다.
- 제공자마다의 한계는 각 패키지 문서의 "does not examine" 목록과 `TestKnownGaps` 에 있다. README 의 "알려진 한계"가 요약이다.
- Semgrep 은 Windows + Docker Desktop 에서만 돌려 봤다(패키지 문서). Linux · macOS 에서의 동작은 CI 에서 확인할 일이다.

## 아직 정하지 않은 것

- gitleaks 의 압축 파일 검사 기능을 켤지. 시험해 보니 깨진 압축 파일은 아무 표시 없이 건너뛴다. `objects` 검사 설계 때 함께 정한다.

## 테스트 돌리는 법

```bash
go vet ./... && go test ./...                 # 네트워크 없이 도는 테스트
SECGATE_INTEGRATION=1 go test ./...           # 고정된 실제 도구를 내려받아 예제 저장소에 돌린다
cd plugins && cargo test --locked             # Rust 플러그인
```
