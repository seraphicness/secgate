# secgate

배포 전에 보안 문제를 찾아 **배포를 막는 보안 게이트**와, 실행 중인 테스트 환경을 실제로 공격해 보는 **레드팀 테스트**를 한 엔진으로 묶은 도구입니다. 특정 프로젝트 전용이 아니라 여러 프로젝트에서 쓰는 범용 엔진입니다.

- 검증된 공개 도구를 해시로 고정해 격리 실행하고, 결과를 한 규격(`secgate.result/v1`)으로 모아 하나의 정책으로 판정합니다.
- 도구가 못 잡는 것은 자체 검사(Starlark 스크립트, 레드팀, Rust 플러그인)로 채웁니다.
- "검사하지 않은 항목"이 조용히 남지 않게, 보안 기준(OWASP ASVS · WSTG · API Top 10 · MASVS) 항목마다 증거가 있는지 판정합니다.
- 도구가 죽거나 일부만 검사했으면 통과가 아니라 차단이나 오류입니다. 검사받는 트리가 자기 설정·예외·규칙을 고를 수 없습니다.

설계: [docs/architecture.md](docs/architecture.md) · 설정 전체: [docs/config.md](docs/config.md) · 진행 상태: [docs/STATUS.md](docs/STATUS.md) · 외부 도구 라이선스: [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)

## 차단 정책 (기본값)

| 결과 | 처리 |
|---|---|
| Critical · High | **차단** (`policy.block`) |
| Medium | 경고 (`policy.warn`) |
| Low · Info | 기록 |
| 비밀 값 유출 (`kind: secret`, 심각도와 무관) | **차단**. 예외는 그 문제의 `fingerprint` 로만 넣을 수 있고, 기준선(baseline)으로는 빠지지 않음 |
| 서명·증명 검증 실패 (cosign 의 `signature.*` · `attestation.missing`) | **차단** (high · critical 로 보고됨) |
| 필수 제공자(`policy.required`)가 오류·건너뜀·결과 없음 | **차단** |
| 그 밖의 제공자가 돌다가 오류 | 차단 (`policy.optional` 에 있으면 경고) |
| 고친 버전이 아직 없는 취약점 | 차단 (`policy.unfixed: warn` 이면 경고) |
| 기준 항목에 증거 없음 (`coverage.enforce: true`) | high 문제로 보고 → 차단 |
| 아무 검사도 끝까지 돌지 않음 | 오류 (통과가 아님) |

예외는 설정의 `policy.ignore` 로만 넣고, **이유(10자 이상)와 만료일이 필수**입니다(기본 최대 180일 뒤까지). 만료되면 다시 차단됩니다. 도구별 무시 주석(`nosemgrep`, `trivy:ignore`, `.gitleaksignore` …)은 기본으로 무효(`policy.suppressions: deny`)이고, `suppressions` 검사가 그런 표식을 보고합니다.

## 제공자와 검사

`secgate checks` 가 이 빌드의 실제 목록을 보여 줍니다.

| 단계 | 제공자 | 도구 (고정 버전) | 검사 |
|---|---|---|---|
| source | `gitleaks` | Gitleaks 8.30.1 | `secret.history` — Git 기록 전체의 비밀 값 |
| | `trivy` | Trivy 0.77.0 | `sca.vuln` · `secret.files` · `iac.misconfig` · `container.build` |
| | `semgrep` | Semgrep 1.190.0 (컨테이너) | `sast.code` — 동봉 규칙 7개 + 설정한 규칙. 레지스트리 규칙은 쓰지 않음 |
| | `codeql` | CodeQL | `sast.code` — 라이선스 선언(`providers.codeql.license`)이 있어야 실행 |
| | `cargo-audit` | cargo-audit 0.23.0 + RustSec 권고 DB | `sca.vuln` · `sca.health` |
| | `zizmor` | zizmor 1.33.1 | `ci.workflow` — GitHub Actions 워크플로 |
| | `checkov` | Checkov 3.4.15 (컨테이너) | `iac.misconfig` · `container.build` · `ci.workflow` |
| | `dependabot` | 자체 (설정 분석, Dependabot 을 실행하지 않음) | `sca.updates` — Dependabot 설정이 모든 매니페스트를 덮는지 |
| | `suppressions` | 자체 | `gate.suppression` — 검사를 끄는 표식·무시 파일 |
| | `script` | 자체 (Starlark) | `script.custom` — 사용자가 쓴 저장소 규칙 |
| | `proto-scan` | 자체 Rust 플러그인 | `secret.binary-keys` — 바이너리 파일에 박힌 개인 키 |
| artifact | `cosign` | Cosign 3.1.7 | `artifact.signature` · `artifact.attestation` |
| runtime | `zap` | OWASP ZAP 2.17.1 (컨테이너) | `dast.passive` · `dast.active` |
| | `redteam` | 자체 | `rt.authz.role` · `rt.authz.owner` · `rt.authn.jwt` · `rt.logic` |
| cloud | `gcp` | 자체 (Cloud Asset Inventory 내보내기 분석) | `cloud.inventory` · `cloud.exposure` · `cloud.iam` · `cloud.secrets` · `cloud.logging` · `cloud.deploy` |
| meta | `coverage` | 자체 | `coverage.evidence` — 기준 항목마다 증거가 있는지 |

- 바이너리 도구는 GitHub 릴리스 파일을 SHA-256 으로 고정해 받고(`internal/pins/pins.json`), 컨테이너 도구는 다이제스트로 고정합니다. Semgrep · Checkov · ZAP 은 Docker 가 필요합니다.
- **CodeQL**: 번들(약 1.3 GB 의 폴더)을 아직 고정해 받지 못해서, 지금 빌드에서는 켜면 실행 오류로 끝납니다.
- **routes** (코드에서 API 경로를 모두 뽑고 접근 규칙이 없는 경로를 보고)는 개발 중이며 아직 이 빌드에 등록되지 않았습니다.

## 빠른 시작

Go 1.26 이상, Git 2.31 이상이 필요합니다. 컨테이너 도구를 쓰려면 Docker 도 필요합니다.

```bash
go build -o secgate ./cmd/secgate

./secgate checks                 # 제공자와 검사 목록
./secgate tools                  # 고정된 도구를 캐시에 받고 해시 확인 (캐시 위치: SECGATE_CACHE_DIR)

# 설정 파일 없이 기본 설정으로 source 단계 검사
./secgate scan --defaults --out ../gate-out .

# 트리 밖의 설정 파일로 검사 (PR 에서는 기준 브랜치의 설정을 씁니다)
./secgate scan --config ../policy/secgate.yml --out ../gate-out .

# 실행 중인 테스트 환경 검사 (ZAP · 레드팀)
./secgate scan --stage runtime --config ../policy/secgate.yml --out ../gate-out-rt .

# 저장된 결과로 다른 보고서 만들기
./secgate report --in ../gate-out --format comment
```

- 설정은 **검사받는 트리 밖**에서 읽습니다. 트리 안의 설정 파일은 `--trust-tree-config` 없이는 거부합니다(기준 브랜치를 검사할 때만 쓰세요). 트리에 `secgate.yml` 이 있는데 `--config` 도 `--defaults` 도 없으면 오류입니다.
- 설정이 가리키는 파일(기준선, 확인 기록, 스크립트, 시나리오, 키)은 **정책 폴더**(`--policy-dir`, 기본은 설정 파일의 폴더)에서 읽습니다.
- `--out` 은 없는 폴더나 빈 폴더여야 하고, 트리 안이면 `--allow-out-in-tree` 가 필요합니다. 여기에 `results/<제공자>.json`, `decision.json`, `run.json`, `summary.md`, `sarif/` 등이 써집니다.
- 단계는 `--stage source|artifact|runtime|cloud` 로, 제공자는 `--only` · `--skip` 으로 고릅니다. 나머지 옵션은 `secgate scan -h`.

## 설정 예

전체 키는 [docs/config.md](docs/config.md) 에 있습니다. 비밀 값은 파일에 직접 쓸 수 없고 `${환경변수}` 로만 가리킵니다. 모르는 키는 오류입니다.

```yaml
version: 1

components:
  - name: api
    paths: ["services/api/**"]

exclude: ["docs/**"]

policy:
  block: [critical, high]          # 기본값
  warn: [medium]                   # 기본값
  required: [gitleaks, trivy]      # 반드시 끝까지 돌아야 하는 제공자
  ignore:
    - id: CVE-2026-12345
      reason: "취약한 함수를 호출하지 않음을 확인했어요"
      expires: 2027-03-31
  baseline: baseline.json          # 정책 폴더 기준

coverage:
  standards: ["asvs-5.0@L2", "api-top10-2023"]
  enforce: true
  attestations: attestations.yml   # 정책 폴더 기준

# runtime 단계에서 쓰는 것
authorization:
  confirmed: true
  by: "보안 담당자, 2026-12 스테이징 점검 승인"

targets:
  staging:
    environment: staging
    apiUrl: https://api.staging.example.com
    limits: { rps: 5, maxRequests: 5000 }
  prod:
    environment: production        # 운영: ZAP 수동 검사만, 레드팀은 거부
    baseUrl: https://www.example.com

identities:
  alice: { role: user, token: "${ALICE_TOKEN}", vars: { userId: "u-alice" } }
  bob:   { role: user, token: "${BOB_TOKEN}",   vars: { userId: "u-bob" } }
  admin: { role: admin, token: "${ADMIN_TOKEN}" }

access:
  roles: [user, admin]
  rules:
    - route: "GET /v1/me"
      allow: [user, admin]
    - route: "GET /v1/users/{userId}"
      allow: [user, admin]
      owner: userId                # 다른 사람의 자원은 거부돼야 함 (IDOR 시험)
    - route: "* /v1/admin/**"
      allow: [admin]

providers:
  codeql:
    enabled: false
  semgrep:
    rules: [rules/semgrep]         # 정책 폴더 기준
  script:
    dir: scripts
    scripts: [dockerfile_digest.star]
  zap:
    targets: [staging, prod]
    active: [staging]
    proofSha256: { staging: "${STAGING_PROOF_SHA256}" }
  redteam:
    targets:
      staging:
        proofSha256: "${STAGING_PROOF_SHA256}"
        destructive: true
        scenarios: [logic/coupon.star]
```

## 보안 테스트 환경 규칙

공격 모양의 요청을 보내는 검사 — **ZAP 능동 검사, 레드팀, 비즈니스 로직 시나리오** — 는 다음을 모두 만족하는 대상에만 요청을 보냅니다(`internal/testenv`).

1. 대상이 범위(scope)의 모든 호스트에서 `/.well-known/secgate-test-environment` 로 증명 문서를 내놓습니다.
   ```json
   {"schema": "secgate.test-environment/v1", "token": "<32~256자의 임의 값>"}
   ```
   설정에는 토큰 자체가 아니라 그 **SHA-256**(16진수 64자)을 적습니다(`proofSha256`). 문서가 없거나, 다르거나, 리다이렉트·오류가 나면 대상을 거부합니다. 운영 배포는 이 문서를 내놓지 않으므로 실수로 운영 주소를 적어도 공격하지 않습니다.
2. `environment` 가 운영 이름(`production` · `prod` · `live` · `prd`)이 아닙니다. 레드팀은 `staging` · `test` · `security-test` 만 받고, **ZAP 능동 검사는 `staging` 만** 받습니다.
3. 설정에 소유자의 허락이 있습니다: `authorization.confirmed: true` 와 `authorization.by`.

실행 중에도 증명을 다시 확인하고(기본 5분마다, 끝날 때도), 사라지거나 바뀌면 모든 요청을 즉시 멈추고 실행을 오류로 끝냅니다. 증명할 때 확인한 IP 로 연결을 고정해 DNS 를 바꿔도 요청이 옮겨 가지 않고, 범위 밖 호스트와 리다이렉트는 따라가지 않으며, 속도·총량·시간 한도가 있습니다.

**운영 대상은 ZAP 수동 검사만** 받습니다(GET · HEAD 로 크롤링하고 응답만 봄). 레드팀은 운영 대상을 아예 공격하지 않습니다.

## 비즈니스 로직 시나리오 쓰기 (`rt.logic`)

결제·잔액·쿠폰·일회용 토큰·한도 같은 앱 고유의 규칙은 Starlark 시나리오로 시험합니다.

- 시나리오는 정책 폴더 안의 `.star` 파일(64 KiB 까지)이고, `providers.redteam.targets.<대상>.scenarios` 에 나열합니다. 정책 폴더가 검사받는 트리 안이면 거부합니다(`treeScenarios: true` 로 허용).
- 파일마다 매개변수 없는 `check()` 함수를 정의합니다. `load("helpers.star", "fn")` 로 같은 폴더의 모듈을 쓸 수 있습니다.
- 쓸 수 있는 함수 (그 밖에 `internal/script` 의 Starlark 기본 기능):

| 함수 | 뜻 |
|---|---|
| `request(method, path, as_=, json=, form=, headers=, query=)` | 요청 하나. 응답의 `status` · `ok` · `text` · `json` · `headers` · `error` 를 돌려줌 |
| `race(n, method, path, ...)` | 같은 요청 n개(2~10)를 동시에 보냄 — 경쟁 조건 시험 |
| `identity(name)` | 테스트 계정의 이름·역할·변수 (자격 증명은 주지 않음) |
| `finding(id, severity, title, description, evidence=)` | 깨진 규칙 보고 → 문제 ID `rt.logic.<시나리오>.<id>` |
| `inconclusive(id, title, description)` | 판정하지 못한 규칙 보고 (gap) |

- `path` 는 대상 API 주소 아래의 경로만 됩니다(스킴·호스트·`..`·`//`·`?`·`#`·`\` 불가, 쿼리는 `query=`). 자격 증명은 `as_` 로 고른 계정(`identities`)의 것을 엔진이 붙이고, `Host` · `Authorization` · `Cookie` 처럼 목적지·신원을 바꾸는 헤더는 거부합니다.
- GET · HEAD 외의 메서드(POST · PUT · PATCH · DELETE)는 대상 설정에 `destructive: true` 가 있어야 보냅니다.
- 시나리오가 끝까지 돌지 못하면(오류·한도 초과·10분 초과·잘못된 보고) 통과가 아니라 gap 입니다.

예 (실제 테스트 `internal/providers/redteam/scenario_test.go` 에서 가져옴):

```python
# logic/coupon.star — 같은 쿠폰을 동시에 여러 번 쓸 수 있는지
def check():
    request("POST", "/v1/test/reset", as_ = "alice")
    before = request("GET", "/v1/wallet", as_ = "alice").json["coins"]
    answers = race(5, "POST", "/v1/coupons/redeem", as_ = "alice", json = {"code": "WELCOME"})
    won = len([a for a in answers if a.ok])
    after = request("GET", "/v1/wallet", as_ = "alice").json["coins"]
    if won > 1 or after - before > 50:
        finding("coupon-race", "high", "쿠폰을 동시에 여러 번 쓸 수 있어요",
                "같은 쿠폰을 동시에 5번 요청해 %d번 성공했고, 코인이 %d 늘었어요." % (won, after - before))
```

```python
# logic/price.star — 클라이언트가 보낸 가격으로 결제되는지
def check():
    before = request("GET", "/v1/wallet", as_ = "alice").json["coins"]
    r = request("POST", "/v1/shop/buy", as_ = "alice", json = {"item": "gem", "price": 1})
    if not r.ok:
        inconclusive("no-purchase", "구매가 되지 않았어요", "status %d" % r.status)
        return
    after = request("GET", "/v1/wallet", as_ = "alice").json["coins"]
    if before - after < 100:
        finding("client-price", "critical", "클라이언트가 보낸 가격으로 결제돼요",
                "100 코인짜리 물건이 %d 코인 빠지고 팔렸어요." % (before - after),
                evidence = "before=%d after=%d" % (before, after))
```

저장소 규칙 스크립트(`providers.script`)도 같은 방식으로 `check()` 를 정의하고, 트리의 파일을 `files()` · `read()` · `lines()` · `grep()` · `read_json()` 등으로 읽어 `report(id=, severity=, title=, path=, line=, ...)` 로 보고합니다. 스크립트는 파일 시스템·네트워크·프로세스·환경 변수·시계에 직접 닿지 못합니다.

## 종료 코드

| 코드 | 뜻 |
|---|---|
| 0 | 통과 (`scan`) · 요청한 일을 마침 (그 밖의 명령. `report` 는 저장된 판정이 차단이어도 0) |
| 1 | 정책이 배포를 막음 (`scan` 만) |
| 2 | 오류 또는 끝나지 않은 실행: 판정 불가, 중간 취소(Ctrl-C), 결과·보고서를 못 씀, 경로·설정 거부, 도구를 받거나 확인하지 못함 |
| 3 | 명령줄 오류: 모르는 옵션, 빠지거나 잘못된 값, 빠지거나 남는 인자 |

끝나지 않은 실행은 판정과 상관없이 0 으로 끝나지 않습니다.

## 알려진 한계

각 제공자의 패키지 문서에 "does not examine" 목록이 있고, 대부분 `TestKnownGaps` 로 고정돼 있습니다. 요약하면:

- **비밀 값**: Git 이 바이너리로 보는 파일(UTF-16 포함)과 압축 파일 속, gitleaks 기본 규칙이 건너뛰는 경로(`node_modules`, vendor, 잠금 파일), 여러 커밋에 나뉜 값, 어떤 ref 도 가리키지 않는 커밋, 서브모듈·Git LFS 의 내용은 기록 검사가 못 봅니다. 저장된 모든 객체를 직접 훑는 `objects` 검사는 아직 없습니다.
- **의존성**: 잠금 파일 없이 선언된 의존성, Git 주소나 다른 레지스트리에서 온 패키지는 보지 않고, `pom.xml` · conda · JAR · SBOM 의 패키지는 gap 으로만 알립니다. cargo-audit 은 yanked 버전을 확인하지 않습니다(트리가 조종하는 네트워크 조회가 필요해서).
- **정적 분석**: Semgrep 은 파일 하나씩만 보고(파일·함수를 넘는 흐름 없음) 동봉 규칙이 7개뿐이라, 실제 범위는 설정에 넣은 규칙에 달려 있습니다. CodeQL 은 지금 실행되지 않습니다.
- **IaC**: 트리 밖의 Terraform 모듈, 값이 없는 변수에 달린 설정, Helm 의 기본값이 아닌 값, Kustomize 원격 베이스, Ansible 은 보지 않습니다.
- **워크플로**: zizmor 는 오프라인으로 돌아 GitHub 에 물어야 하는 감사 5개를 하지 않고, 단계가 실행하는 스크립트나 다른 저장소의 액션 내용은 보지 않습니다.
- **ZAP**: POST 폼 뒤, PUT · PATCH · DELETE 로만 닿는 엔드포인트, WebSocket, JavaScript 로 그리는 내용, 로그인 흐름은 보지 않습니다. 저장형 XSS · 시간 기반 블라인드 주입 · 서비스 거부 · 외부 콜백 공격은 일부러 뺐습니다. ZAP 컨테이너가 게이트를 거치지 않고 연결하는 것을 막지는 못합니다(설정과 테스트로만 확인).
- **레드팀**: 접근 규칙에 없는 경로, 와일드카드 경로, `destructive: true` 없는 GET 외 메서드, 요청 본문이 있어야 하는 엔드포인트는 시험하지 않습니다. 2xx 응답에 실제 자원이 들었는지는 보지 않습니다. 시나리오가 없는 비즈니스 규칙은 알 수 없습니다. 테스트 환경이 운영과 DB 같은 뒷단을 공유하는지는 증명 문서가 말해 주지 않습니다.
- **서명**: 서명은 누가 냈는지만 말하고 내용이 안전한지는 말하지 않습니다. 증명(SBOM·출처)의 내용은 판정하지 않고, 키 폐기는 Sigstore 에 없으며, 멀티 플랫폼 이미지는 인덱스 다이제스트만 확인합니다. 인증이 필요한 레지스트리는 쓸 수 없습니다.
- **클라우드(gcp)**: 방화벽 우선순위·거부 규칙, 객체 ACL, IAM 조건·거부 정책·상속 권한, owner · editor 외의 넓은 역할은 판정하지 않습니다. 실시간 조회(`live`)는 실험 기능입니다.
- **스크립트**: 메모리 한도가 없고(엔진 프로세스 안에서 실행), 스크립트에 "잡아야 하는 예 / 잡지 말아야 하는 예"가 딸려 있는지 확인하지 않습니다.
- **공통**: 심볼릭 링크는 따라가지 않습니다. 도구 격리는 장벽이지 샌드박스가 아닙니다(도구가 스스로 소켓을 열 수는 있음).

## 개발

```bash
go vet ./... && go test ./...                 # 네트워크 없이 도는 테스트
SECGATE_INTEGRATION=1 go test ./...           # 고정된 실제 도구를 내려받아 예제 저장소에 돌립니다
cd plugins && cargo test --locked             # Rust 플러그인
```

CI(`.github/workflows/ci.yml`)는 Ubuntu · Windows 에서 gofmt · go vet · go test 를, Ubuntu 에서 Rust 플러그인의 fmt · clippy · test 를 돌립니다.

`fixtures/` 는 일부러 취약하게 만든 시험 대상입니다. 다른 곳에 쓰지 마세요.

## 라이선스

secgate 의 코드는 [Apache License 2.0](LICENSE) 입니다. 외부 도구와 데이터의 라이선스는 [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md), `standards/` 의 기준 데이터는 [standards/README.md](standards/README.md)(CC BY-SA 4.0)를 보세요.
