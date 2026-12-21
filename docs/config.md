# 설정 참조 (`secgate.yml`)

이 문서는 코드(`internal/config` 와 각 제공자의 설정 구조체)를 읽고 만든 것입니다. 여기 없는 키는 존재하지 않습니다. 코드와 다르면 코드가 맞고, 이 문서를 고칩니다.

## 읽는 방식

- **엄격합니다.** 모르는 키, 잘못된 값, 모르는 제공자 이름(`providers.<이름>`)은 경고가 아니라 오류입니다. 문제는 한 번에 모두 보고합니다.
- 파일에는 YAML 문서가 **하나만** 있어야 합니다(`---` 로 나눈 두 번째 문서는 오류).
- 맨 위에 `version: 1` 이 꼭 있어야 합니다.
- `secgate scan` 은 설정을 `--config` 로 받고, **검사받는 트리 안의 설정은 거부**합니다(`--trust-tree-config` 로만 허용). `--trust-tree-config` 일 때 트리에서 찾는 이름은 순서대로 `secgate.yml`, `secgate.yaml`, `.secgate/config.yml`, `.secgate/config.yaml` 입니다.
- 설정이 가리키는 상대 경로(기준선, 확인 기록, 규칙, 스크립트, 시나리오, 키, 플러그인 실행 파일, 자산 목록)는 **정책 폴더**를 기준으로 합니다. 정책 폴더는 `--policy-dir`, 없으면 설정 파일의 폴더입니다. 트리와 겹치면 거부합니다.

## 값의 형식

| 형식 | 쓰는 법 |
|---|---|
| 텍스트 (Text) | 환경 변수를 쓸 수 있음: `${NAME}` (없으면 오류), `${NAME:-기본값}`, `$$` (글자 `$`). 값이 실제로 필요할 때만 풀기 때문에, source 단계에는 runtime 단계의 자격 증명이 없어도 됩니다. |
| 비밀 (Secret) | 텍스트와 같지만 **반드시 `${NAME}` 로 환경에서** 가져와야 합니다. 파일에 값을 직접 쓰면 오류입니다. 푼 값은 로그·결과·보고서에서 가려집니다. |
| 시간 (Duration) | `30s`, `20m`, `1h30m` |
| 날짜 (Date) | `2027-01-31`. 만료일은 그날 하루(UTC) 끝까지 유효합니다. |
| 심각도 | `critical` · `high` · `medium` · `low` · `info` |
| 단계 | `source` · `artifact` · `runtime` · `cloud` · `meta` |
| 경로 패턴 | `**` (여러 폴더), `*`, `?` 를 쓰는 glob. 저장소 기준, `/` 구분 |

## 최상위 키

| 키 | 형식 | 뜻 |
|---|---|---|
| `version` | 정수, 필수 | `1` 만 읽습니다. |
| `project` | 문자열 | 프로젝트 이름. 지금은 읽기만 하고 쓰는 곳이 없습니다. |
| `components` | 목록 | [저장소의 구성 요소](#components) |
| `exclude` | 경로 패턴 목록 | 파일을 훑는 검사가 건너뛸 경로. `docs/**` 처럼 폴더 전체를 가리키는 패턴은 폴더를 통째로, `src/*` 같은 패턴은 그 파일만 뺍니다. **비밀 값 검사에는 적용되지 않습니다**(일부 제공자는 설명 참고). |
| `policy` | 맵 | [게이트 판정](#policy) |
| `providers` | 맵 | [제공자별 설정](#providers) |
| `images` | 목록 | [artifact 단계에서 검사할 이미지](#images) |
| `authorization` | 맵 | [능동 테스트 허락](#authorization) |
| `targets` | 맵 | [runtime 단계의 대상](#targets) |
| `identities` | 맵 | [테스트 계정](#identities) |
| `access` | 맵 | [접근 규칙표](#access) |
| `coverage` | 맵 | [기준 항목 채움 판정](#coverage) |
| `plugins` | 목록 | [플러그인 목록 (지금은 쓰지 않음)](#plugins) |
| `report` | 맵 | [보고서 게시 (지금은 쓰지 않음)](#report) |

## components

| 키 | 형식 | 뜻 |
|---|---|---|
| `name` | 문자열, 필수 | 겹치면 안 됩니다. 문제의 `component` 로 기록되고 `policy.ignore[].component` 에서 씁니다. |
| `paths` | 경로 패턴 목록, 필수 | 문제는 경로가 맞는 **첫** 구성 요소에 속합니다. |
| `owners` | 문자열 목록 | 지금은 읽기만 하고 쓰는 곳이 없습니다. |

## policy

| 키 | 형식 | 기본값 | 뜻 |
|---|---|---|---|
| `block` | 심각도 목록 | `[critical, high]` | 배포를 막는 심각도 |
| `warn` | 심각도 목록 | `[medium]` | 경고하는 심각도. `block` 과 겹치면 오류. 더 심각한 등급을 덜 심각한 등급보다 가볍게 다루면 오류(예: high 는 block, critical 은 warn). 어디에도 없는 심각도는 기록만 됩니다. |
| `unfixed` | `block` · `warn` | `block` | 고친 버전이 아직 없는 취약 의존성. `warn` 이면 차단될 것을 경고로 낮춥니다. |
| `suppressions` | `deny` · `honor` | `deny` | 저장소 안의 도구별 무시 표식(`nosemgrep`, `trivy:ignore`, `.gitleaksignore` …)을 인정할지. `deny` 면 `policy.ignore` 만 예외가 됩니다. |
| `required` | 제공자 이름 목록 | 없음 | 반드시 끝까지 돌아야 하는 제공자. 오류·건너뜀(어떤 이유든)·결과 없음이면 차단. |
| `optional` | 제공자 이름 목록 | 없음 | 돌지 못해도 경고만 하는 제공자. `required` 와 겹치면 오류. 그 밖의 제공자는 돌다가 오류가 나면 차단합니다. |
| `maxIgnoreDays` | 정수 1–730 | `180` | 예외 만료일을 오늘부터 며칠 뒤까지 허용할지 |
| `ignore` | 목록 | 없음 | [예외](#policyignore) |
| `raise` | 목록 | 없음 | [심각도 올리기](#policyraise) |
| `baseline` | 경로 (정책 폴더 기준) | 없음 | 게이트를 처음 들일 때 있던 문제의 fingerprint 목록(`secgate.baseline/v1` JSON: `schema`, `createdAt`, `entries[]` 의 `fingerprint` · `provider` · `id` · `where`). 기준선에 든 문제는 막지 않고 보고합니다. **비밀 값 유출에는 적용되지 않습니다.** 파일이 없거나 깨졌으면 오류입니다. |

### policy.ignore

규칙이 정한 필드가 **모두** 맞는 문제를 만료일까지 판정에서 뺍니다.

| 키 | 형식 | 뜻 |
|---|---|---|
| `id` | 문자열 | 규칙·권고 ID. `*` 와일드카드 가능(단, `*` 만으로 된 ID 는 오류). 같은 권고의 다른 이름(RUSTSEC ↔ CVE ↔ GHSA)에도 그 정확한 이름으로는 적용됩니다. |
| `fingerprint` | 24자리 16진수 | 보고서에 나온 문제 하나의 지문. **비밀 값 유출은 이것으로만 예외가 됩니다.** |
| `provider` | 문자열 | 제공자 이름 |
| `check` | 문자열 | 검사 ID (`sca.vuln` 등) |
| `path` | 경로 패턴 | 문제가 있는 곳(파일, 없으면 URL · 이미지 · 자원). 위치가 없는 문제에는 맞지 않습니다. |
| `component` | 문자열 | `components[].name` 중 하나 |
| `reason` | 문자열, 필수 | 10자 이상 |
| `owner` | 문자열 | 담당자 |
| `expires` | 날짜, 필수 | `maxIgnoreDays` 안이어야 합니다. 지나면 다시 판정됩니다. |

`id` 와 `fingerprint` 중 하나는 꼭 있어야 합니다.

### policy.raise

맞는 문제를 적어도 이 심각도로 판정합니다. **낮추지는 못합니다.**

| 키 | 형식 | 뜻 |
|---|---|---|
| `provider` | 문자열 | |
| `id` | 문자열 | `*` 와일드카드 가능 |
| `path` | 경로 패턴 | |
| `severity` | 심각도, 필수 | `info` 는 오류(올릴 것이 없음) |
| `reason` | 문자열, 필수 | 10자 이상 |

`provider` · `id` · `path` 중 하나는 꼭 있어야 합니다.

## images

artifact 단계는 이미지마다 한 번씩 돕니다(`cosign`).

| 키 | 형식 | 뜻 |
|---|---|---|
| `name` | 문자열, 필수 | 겹치면 안 됩니다. |
| `ref` | 텍스트, 필수 | 이미지 참조. 레지스트리 호스트를 적어야 하고(`app:1` 같은 짧은 이름은 거부), 다이제스트(`@sha256:…`)가 없으면 `image.ref-not-digest`(high)로 보고합니다. |

## authorization

능동 테스트(ZAP 능동 검사, 레드팀)에 대한 소유자의 허락입니다.

| 키 | 형식 | 뜻 |
|---|---|---|
| `confirmed` | 불리언 | `true` 가 아니면 능동 테스트를 하지 않습니다. |
| `by` | 문자열 | 누가 허락했는지. `confirmed: true` 면 필수. 결과에 기록됩니다. |
| `note` | 문자열 | 메모 |

## targets

`targets.<이름>` — 이름은 영어 소문자·숫자·`-`.

| 키 | 형식 | 뜻 |
|---|---|---|
| `environment` | 문자열, 필수 | `production` · `prod` · `live` · `prd` 는 운영으로 보고 능동 테스트를 하지 않습니다. 레드팀은 `staging` · `test` · `security-test` 만, ZAP 능동 검사는 `staging` 만 받습니다. |
| `baseUrl` | 텍스트 (http/https) | `baseUrl` 과 `apiUrl` 중 하나는 필수 |
| `apiUrl` | 텍스트 (http/https) | 레드팀은 `apiUrl`(없으면 `baseUrl`) 아래로 요청합니다. |
| `wsUrl` | 텍스트 (ws/wss) | 형식만 검사합니다. 지금 이 값을 쓰는 제공자는 없습니다. |
| `scope` | 텍스트 목록 | 요청을 보낼 수 있는 호스트(`host` 또는 `host:port`). 기본은 위 주소들의 호스트입니다. |
| `limits.rps` | 실수 0–50 | 초당 요청 수. 0 이면 제공자 기본값(ZAP 10, 레드팀 5) |
| `limits.maxRequests` | 정수 0–200000 | 총 요청 수. 0 이면 기본값(ZAP 10000, 레드팀 5000) |
| `limits.timeout` | 시간 | 요청 하나의 시간 제한(ZAP, 기본 30s). 레드팀은 쓰지 않고 요청마다 30초로 고정입니다. |
| `limits.concurrency` | 정수 0–32 | 동시 요청 수(ZAP, 기본 2). 레드팀은 쓰지 않습니다. |
| `headers` | 이름 → 비밀 | 이 대상에 보내는 모든 요청에 붙일 헤더(예: 스테이징 접근 키). ZAP 이 씁니다(게이트가 붙이고 컨테이너에는 들어가지 않음). 레드팀은 쓰지 않습니다. |

## identities

`identities.<이름>` — runtime 단계가 행세하는 테스트 계정. `anonymous` 는 "인증 없음"을 뜻하는 예약어라 쓸 수 없습니다.

| 키 | 형식 | 뜻 |
|---|---|---|
| `role` | 문자열 | `access.roles` 가 있으면 그중 하나여야 합니다. |
| `token` | 비밀 | `token` · `cookie` · `login` 중 **정확히 하나** |
| `cookie` | 비밀 | |
| `login` | 맵 | 요청 하나로 자격 증명을 얻습니다. `login.request` (아래 [요청](#요청-형식)) 와 `login.token`: 응답에서 꺼낼 곳 `json:<점.경로>` · `header:<이름>` · `cookie:<이름>` |
| `attach.type` | `bearer` · `cookie` · `header` | 기본은 `Authorization: Bearer <자격 증명>` |
| `attach.name` | 문자열 | 쿠키·헤더 이름. `type: header` 면 필수 |
| `attach.prefix` | 문자열 | 헤더 값 앞에 붙일 글자 |
| `vars` | 이름 → 텍스트 | 이 계정에 딸린 값(자기 사용자 ID, 가진 방). 접근 규칙의 경로에서 `{이름}` 으로 씁니다. |

### 요청 형식

| 키 | 형식 | 뜻 |
|---|---|---|
| `method` | HTTP 메서드 | GET · POST · PUT · PATCH · DELETE · HEAD · OPTIONS |
| `path` | 텍스트 | 대상 API 주소 기준, `/` 로 시작. `path` 와 `url` 중 정확히 하나 |
| `url` | 텍스트 | 절대 주소. 대상의 범위 안이어야 합니다. |
| `headers` | 이름 → 비밀 | |
| `query` | 이름 → 텍스트 | |
| `json` | 아무 YAML 값 | 본문. 안의 문자열은 `${ENV}` 를 쓸 수 있습니다. `form` 과 함께 못 씀 |
| `form` | 이름 → 비밀 | 폼 본문 |

## access

누가 무엇을 부를 수 있는지의 표입니다. 레드팀(`rt.authz.role` · `rt.authz.owner` · `rt.authn.jwt`)이 이 표대로인지 실제 요청으로 확인합니다.

| 키 | 형식 | 뜻 |
|---|---|---|
| `roles` | 문자열 목록 | 역할 이름. `anonymous` 는 늘 있습니다. |
| `rules[].route` | 문자열, 필수 | `"<메서드> <경로 패턴>"`. 메서드는 `*` 또는 HTTP 메서드. 예: `"GET /v1/me"`, `"* /v1/admin/**"`, `"GET /v1/users/{userId}"`. 와일드카드가 든 경로는 요청으로 바꿀 수 없어 "시험하지 않음"(gap)으로 보고됩니다. |
| `rules[].allow` | 역할 목록 | 부를 수 있는 역할. `roles` 에 있는 이름(또는 `anonymous`)만 |
| `rules[].owner` | 문자열 | 자원의 주인을 가리키는 경로 변수. 다른 계정은 거부돼야 합니다(IDOR 시험). 이 변수의 값이 서로 다른 허락된 계정이 둘 이상 있어야 시험됩니다. |
| `rules[].untested` | 문자열 | 규칙을 선언만 하고 실제로 시험하지 않는 이유. 결과에 메모로 남습니다. |
| `rules[].note` | 문자열 | 메모 |

## coverage

| 키 | 형식 | 뜻 |
|---|---|---|
| `standards` | 문자열 목록 | 판정할 기준. `<기준>` 은 전체, `<기준>@<수준>` 은 그 수준 이하(예: `asvs-5.0@L2`). 들어 있는 기준: `asvs-5.0`, `wstg-4.2`, `api-top10-2023`, `masvs-2.1` |
| `enforce` | 불리언 | `true` 면 증거 없는(unmapped)·확인 만료(expired) 항목마다 high 문제를 만들어 차단합니다. `standards` 가 비어 있으면 오류 |
| `attestations` | 경로 (정책 폴더 기준) | 사람이 확인한 항목의 기록 파일. 형식은 아래 |

확인 기록 파일 (`internal/coverage/doc.go`):

```yaml
version: 1
attestations:
  - control: asvs-5.0:6.4.3        # 기준 목록에 적힌 그대로 하나
    status: verified               # 또는 not_applicable
    evidence: "무엇을 어디서 확인했는지"   # verified 면 필수, 10–1000자
    by: "확인한 사람"                     # 1–100자
    date: 2026-11-30
    expires: 2027-05-31            # date 로부터 1년 안
  - control: masvs-2.1:MASVS-RESILIENCE-1
    status: not_applicable
    reason: "해당하지 않는 이유"          # not_applicable 이면 필수
    by: "확인한 사람"
    date: 2026-11-30
    expires: 2027-05-31
```

커버리지 판정은 `secgate scan` 이 언제나 마지막에 돌립니다. `--only` · `--skip` 으로 고를 수 없고, `providers.coverage` 는 모르는 제공자로 거부됩니다.

## plugins

최상위 `plugins[]` 는 읽고 검증하지만 **지금 이 값을 쓰는 곳은 없습니다.** 플러그인은 `providers.<플러그인 이름>` 으로 설정합니다([proto-scan](#proto-scan) 참고).

| 키 | 형식 | 검증 |
|---|---|---|
| `id` | 문자열 | 영어 소문자·숫자·`-`, 겹치면 안 됨 |
| `command` | 문자열 목록 | 비어 있으면 안 됨 |
| `sha256` | 64자리 16진수 | 필수 |
| `stage` | 단계 | 필수 |
| `timeout` | 시간 | |

## report

읽기만 하고 **지금 이 값을 쓰는 곳은 없습니다.** 보고서 형식은 `secgate scan --format` · `secgate report` 로 고릅니다.

| 키 | 형식 |
|---|---|
| `title` | 문자열 |
| `prComment` | 불리언 |
| `issue.enabled` | 불리언 |
| `issue.labels` | 문자열 목록 |

## providers

`providers.<제공자 이름>` 아래에 씁니다. 언급하지 않은 제공자는 기본값(`enabled: auto`)으로 돕니다. 모든 제공자에 공통인 키:

| 키 | 값 | 뜻 |
|---|---|---|
| `enabled` | `auto` (기본) · `true` · `false` | `auto`: 볼 것이 있으면 돎. `true`: 반드시 돎 — 볼 것이 없으면 오류. `false`: 끔(건너뜀으로 기록) |
| `timeout` | 시간 | 한 번 실행의 시간 제한. 기본값은 제공자마다 다름(아래) |

그 밖의 키는 제공자가 자기 구조체로 엄격하게 읽습니다. 아래에 없는 키를 쓰면 그 제공자의 실행이 오류로 끝납니다.

### 추가 설정이 없는 제공자

`checkov` (기본 시간 45m), `dependabot` (5m), `gitleaks` (30m), `suppressions` (10m), `zizmor` (10m) 는 `enabled` · `timeout` 말고 받는 키가 없습니다.

### cargo-audit

기본 시간 20m.

| 키 | 형식 | 기본값 | 뜻 |
|---|---|---|---|
| `maxDbAge` | 시간 | `72h` | 새 RustSec 권고 DB 를 받지 못했을 때 이전 실행의 DB 를 얼마나 오래 된 것까지 쓸지 |

### trivy

기본 시간 45m.

| 키 | 형식 | 기본값 | 뜻 |
|---|---|---|---|
| `devDependencies` | 불리언 | `true` | 개발·테스트에만 쓰는 의존성도 검사할지 |
| `maxDbAge` | 시간 | `72h` | 취약점 DB 가 얼마나 오래 된 것까지 인정할지 |

### semgrep

기본 시간 30m. 컨테이너(Docker)로 돕니다.

| 키 | 형식 | 기본값 | 뜻 |
|---|---|---|---|
| `rules` | 경로 목록 (정책 폴더 기준) | `[]` | 규칙 파일이나 폴더. 정책 폴더를 벗어나는 경로·링크는 거부. 규칙 ID 는 `secgate.` 로 시작할 수 없음 |
| `builtin` | 불리언 | `true` | secgate 에 동봉된 규칙 7개를 돌릴지. `false` 인데 `rules` 도 비면 오류 |
| `ruleTimeout` | 정수 (초) 1–600 | `30` | 규칙 하나가 파일 하나에 쓸 시간 |
| `allowUncovered` | 확장자 목록 (`.sh`) | `[]` | 어떤 규칙도 보지 않아도 되는 파일 확장자 |

### codeql

기본 시간 2h. **`license` 가 없으면 꺼진 것으로 기록**되고, `enabled: true` 인데 없으면 오류입니다. 지금 빌드는 CodeQL 번들을 고정해 받지 못해 실행하면 오류로 끝납니다.

| 키 | 형식 | 기본값 | 뜻 |
|---|---|---|---|
| `license` | `advanced-security` · `open-source-github` · `open-source` · `research` | 없음 (필수) | 어떤 사용 조건으로 쓰는지의 선언. `open-source` · `research` 는 CI 에서 오류. secgate 는 이 선언을 확인할 수 없습니다. |
| `languages` | 문자열 목록 | 있는 언어 전부 | 이 언어만 검사 |
| `skipLanguages` | 문자열 목록 | `[]` | 이 언어는 gap 없이 건너뜀 |
| `buildModes` | 언어 → `none` · `autobuild` | `none` (지원하는 언어) | `autobuild` 는 트리의 빌드를 실행합니다. Go · Swift 는 `autobuild` 일 때만 검사(아니면 gap). `manual` 은 지원하지 않음 |
| `hostPrograms` | 프로그램 이름 목록 | `[]` | 추출기가 띄울 수 있는 이 컴퓨터의 프로그램. `node` · `python` · `py` 는 바로 허용, 그 밖(`dotnet`, `powershell` 등)은 `autobuild` 가 함께 있어야 함 |
| `suite` | `security-extended` · `code-scanning` · `security-and-quality` · `security-experimental` | `security-extended` | 쿼리 묶음 |
| `threads` | 정수 1–256 | `2` | |
| `ram` | 정수 (MB) 1024–1048576 | `4096` | |
| `languageTimeout` | 시간 1m–24h | `30m` | 언어 하나(DB 생성 + 분석)의 시간 |
| `maxSourceFiles` | 정수 | `200000` | 복사할 파일 수 |
| `maxSourceBytes` | 정수 (바이트) | `1073741824` (1 GiB) | 복사할 크기 |
| `maxDatabaseBytes` | 정수 (바이트) | `8589934592` (8 GiB) | DB 하나의 크기 |
| `maxResults` | 정수 | `20000` | 남길 결과 수 |
| `treeConfig` | 불리언 | `false` | 트리 안의 CodeQL 설정(`qlpack.yml`, `.github/codeql/**`, `.ql` 등)을 적용할지 |

### script

기본 시간 30m. 사용자가 쓴 Starlark 규칙(`script.custom`). `scripts` 가 없으면 볼 것이 없는 것으로 봅니다.

| 키 | 형식 | 기본값 | 뜻 |
|---|---|---|---|
| `dir` | 경로 (정책 폴더 기준) | 없음 | 스크립트 폴더. `scripts` 가 있으면 필수 |
| `scripts` | 파일 이름 목록 | `[]` | 차례로 돌릴 `.star` 파일. 이름(확장자 빼고 `_` 를 `-` 로)은 영어 소문자·숫자·`-` |
| `treeScripts` | 불리언 | `false` | 스크립트 폴더가 검사받는 트리 안에 있어도 허용할지 |
| `maxSteps` | 정수 1–1000000000 | `50000000` | 스크립트 하나의 실행 단계 수 |
| `scriptTimeout` | 시간, 10m 까지 | `60s` | 스크립트 하나의 시간 |
| `maxReadBytes` | 정수 (바이트) | `1048576` (1 MiB) | 스크립트에 넘기는 파일 하나의 크기 |
| `maxFindings` | 정수, 10000 까지 | `1000` | 스크립트 하나가 보고할 수 있는 문제 수 |

### proto-scan

기본 시간 20m. Rust 플러그인(`plugins/proto-scan`)을 돌립니다. `path` 와 `sha256` 이 없으면 볼 것이 없는 것으로 보고(`enabled: true` 면 오류), 둘 중 하나만 있으면 오류입니다.

| 키 | 형식 | 기본값 | 뜻 |
|---|---|---|---|
| `path` | 경로 | 없음 (필수) | 플러그인 실행 파일. 절대 경로 또는 정책 폴더 기준 |
| `sha256` | 64자리 소문자 16진수 | 없음 (필수) | 실행 파일의 SHA-256. 다르면 실행하지 않음 |
| `maxFindings` | 정수 1–100000 | `1000` | 한 번 실행이 보고할 수 있는 문제와 gap 수 |
| `batchBytes` | 정수 (바이트) 1 MiB–256 MiB | 32 MiB | 한 번 실행에 보내는 파일 내용의 크기 |

`exclude` 는 이 제공자에 적용되지 않습니다(개인 키는 어느 폴더에 있어도 유출).

### cosign

기본 시간 15m. artifact 단계.

| 키 | 형식 | 기본값 | 뜻 |
|---|---|---|---|
| `identities` | 목록, 필수 (32개까지) | | 믿는 서명자. `{key: <PEM 공개 키 파일>}` 또는 `{certificateIdentity: <정확한 SAN>, oidcIssuer: <정확한 https 주소>}`. 정규식처럼 보이는 값은 거부 |
| `trustedRoot` | 경로 (정책 폴더 기준) | 없음 | Sigstore trusted root(JSON). 키리스 서명자가 있거나 투명성 로그·타임스탬프를 요구하면 필수. 실행 중에 받아 오지 않음 |
| `requireTlog` | 불리언 | `true` | 검증된 투명성 로그 항목 요구 |
| `requireTimestamp` | 불리언 | `false` | 검증된 RFC 3161 타임스탬프 요구 |
| `requireSct` | 불리언 | `true` | 키리스 인증서에 검증된 SCT 요구 |
| `attestations` | URI 목록 (16개까지) | `[]` | 모든 이미지·레이아웃이 가져야 할 in-toto predicate 형식 |
| `layouts` | 목록 | `[]` | `cosign save` 로 저장한 OCI 레이아웃: `{path: <트리 안 폴더>, digest: sha256:<hex>}` |
| `blobs` | 목록 | `[]` | 파일과 그 Sigstore 번들: `{path: <트리 안 파일>, bundle: <트리 안 번들>}` |

### zap

기본 시간 3h. runtime 단계, 컨테이너(Docker)로 돕니다. 대상은 최상위 `targets` 에서만 옵니다.

| 키 | 형식 | 기본값 | 뜻 |
|---|---|---|---|
| `targets` | 대상 이름 목록 | 설정된 대상 전부 | 검사할 대상 |
| `active` | 대상 이름 목록 | `[]` | 능동 검사할 대상. 각각 `targets` 에 들고, `environment: staging` 이고, `authorization.confirmed` · `by` 가 있고, `proofSha256` 이 있어야 함. 하나라도 아니면 오류(조용히 수동으로 낮추지 않음) |
| `proofSha256` | 대상 이름 → 텍스트 | 없음 | 능동 대상마다 증명 토큰의 SHA-256. 능동 대상에만, 능동 대상 모두에 있어야 함 |
| `paths` | 대상 이름 → 경로 접두사 목록 | `baseUrl` · `apiUrl` 의 경로 | 범위 안에서 허용할 경로 접두사 (32개까지) |
| `maxDuration` | 시간 2m–2h | `15m` | 대상 하나의 검사 시간 |
| `proxyBind` | IP 주소 | `127.0.0.1` | secgate 프록시가 들을 주소. `0.0.0.0` 같은 미지정 주소는 거부 |
| `proxyHost` | 호스트 이름 | `host.docker.internal` | ZAP 컨테이너가 그 프록시에 닿는 이름 |

### redteam

기본 시간 2h. runtime 단계. `authorization.confirmed` 와 `by` 가 없으면 실행이 오류입니다.

`providers.redteam.targets.<대상 이름>` (최상위 `targets` 에 있는 이름):

| 키 | 형식 | 기본값 | 뜻 |
|---|---|---|---|
| `proofSha256` | 텍스트, 필수 | | 대상이 `/.well-known/secgate-test-environment` 로 내놓는 토큰의 SHA-256(16진수 64자) |
| `identities` | 계정 이름 목록 | 설정된 계정 전부 | 쓸 계정 |
| `destructive` | 불리언 | `false` | GET 외의 메서드를 보낼지(접근 규칙 시험과 시나리오 모두). `false` 면 그런 규칙은 "시험하지 않음"(gap) |
| `scenarios` | 경로 목록 | `[]` | 비즈니스 로직 시나리오(`.star`, 정책 폴더 기준, 영문·숫자·`_`·`-` 와 `/` 만) |
| `treeScenarios` | 불리언 | `false` | 정책 폴더가 검사받는 트리 안에 있어도 시나리오를 쓸지 |

대상이 하나도 없으면 볼 것이 없는 것으로 봅니다. 요청 한도는 `targets.<이름>.limits.rps` · `maxRequests` 를 따르고, 전체 실행은 30분, 증명 재확인은 5분마다입니다.

### gcp

기본 시간 15m. cloud 단계. 키 이름이 다른 제공자와 달리 `snake_case` 입니다.

| 키 | 형식 | 기본값 | 뜻 |
|---|---|---|---|
| `inventory` | 목록 | | `{path: <텍스트>, format: export 또는 iam-search}`. `live` 가 없으면 필수. 상대 경로는 정책 폴더 기준, 절대 경로(예: `${CAI_EXPORT}`)는 그대로 |
| `scope.projects` · `scope.folders` · `scope.organizations` | 문자열 목록 | | `projects/<번호>` · `folders/<번호>` · `organizations/<번호>`. 합쳐서 하나 이상 |
| `not_owned` | 문자열 목록 | `[]` | 범위 안이지만 우리 것이 아닌 자원의 전체 이름(`//….googleapis.com/…`, 끝에 `/**` 가능) |
| `public_services` | 문자열 목록 | `[]` | 공개가 의도된 Cloud Run 서비스·함수 |
| `public_buckets` | 문자열 목록 | `[]` | 공개가 의도된 버킷 |
| `expect_none` | 문자열 목록 | `[]` | 범위 안에 정말 없는 자산 형식(없으면 gap 대신 "없음"으로 판정) |
| `max_rotation_days` | 정수 | `90` | KMS 키 교체 주기의 최대 |
| `max_key_age_days` | 정수 | `90` | 사용자 관리 서비스 계정 키의 최대 나이 |
| `live` | 맵 | 없음 | 실험 기능(`--experimental` 필요): `endpoint` (기본 `https://cloudasset.googleapis.com`), `token` (비밀), `page_size` (기본 500), `max_pages` (기본 2000) |
