package zizmor

// offlineSkipped are the audits zizmor leaves out when it has no GitHub API token: it says so for exactly these
// five when it starts ("skipping <audit>: can't run without a GitHub API token"). secgate gives zizmor no token
// and no network, so none of them ever runs here. A run that leaves out anything else, or does not leave out
// one of these, is not the run that was verified and does not count.
var offlineSkipped = []string{
	"impostor-commit",
	"known-vulnerable-actions",
	"ref-confusion",
	"ref-version-mismatch",
	"stale-action-refs",
}

// skipReason is why zizmor says it leaves those audits out.
const skipReason = "can't run without a GitHub API token"

// auditText is what secgate says about an audit of zizmor, in the reader's language.
type auditText struct {
	title string // what was found
	what  string // why it matters
	fix   string // what to do about it
}

// auditTexts covers every audit of the pinned version (the list is pinned by a test). A finding of an audit that
// is not here is reported with zizmor's own words.
var auditTexts = map[string]auditText{
	"adhoc-packages": {
		title: "잠금 파일 없이 패키지를 그때그때 설치해요",
		what:  "run 단계에서 'npm install <패키지>'나 'gem install <패키지>'처럼 잠금 파일을 거치지 않고 패키지를 설치해요. 실행할 때마다 그 시점의 버전을 받아 오기 때문에, 패키지나 그 하위 의존성이 오염되면 CI 안에서 그대로 실행돼요.",
		fix:   "패키지를 매니페스트(package.json, Gemfile 등)에 넣고 잠금 파일을 커밋한 다음, 'npm ci'나 'bundle install'처럼 잠금 파일을 따르는 명령으로 설치하세요.",
	},
	"anonymous-definition": {
		title: "워크플로·액션·작업(job)에 name 이 없어요",
		what:  "name 이 없으면 GitHub Actions 화면에 이름 없이 표시돼서 무엇이 실행 중인지 알아보기 어려워요. 보안에 직접 영향은 없어요.",
		fix:   "'name:' 을 추가하세요.",
	},
	"archived-uses": {
		title: "보관(archived) 처리된 저장소의 액션을 써요",
		what:  "보관된 저장소는 읽기 전용이라 더는 관리되지 않아요. 그 액션이나 재사용 워크플로에서 취약점이 발견돼도 고쳐지지 않아요.",
		fix:   "관리되는 다른 액션으로 바꾸거나, run 단계에서 같은 일을 직접 하도록 고치세요. GitHub API 를 감싼 액션이라면 러너에 들어 있는 gh CLI 로 대신할 수 있어요.",
	},
	"artipacked": {
		title: "actions/checkout 이 인증 정보를 디스크에 남겨요",
		what:  "actions/checkout 은 기본으로 Git 인증 정보를 디스크에 남겨요 (v6 전에는 체크아웃한 저장소의 .git/config, v6 부터는 $RUNNER_TEMP 아래). 뒤 단계가 그 파일을 아티팩트에 함께 올리면 토큰이 밖으로 나가요.",
		fix:   "Git 작업에 꼭 필요하지 않다면 actions/checkout 에 'persist-credentials: false' 를 주세요. 필요하다면 'persist-credentials: true' 로 의도를 분명히 적으세요.",
	},
	"bot-conditions": {
		title: "봇인지 확인하는 조건을 속일 수 있어요",
		what:  "'github.actor == dependabot[bot]' 같은 조건은 믿을 수 없어요. github.actor 는 트리거를 일으킨 주체가 아니라 마지막으로 동작한 주체라서, 공격자가 봇의 커밋을 맨 끝에 두고 자기 코드를 섞은 PR 로 이 조건을 통과할 수 있어요.",
		fix:   "github.actor 대신 github.event.pull_request.user.login 처럼 PR 을 만든 주체를 가리키는 값을 확인하세요. 자동 병합 워크플로에는 pull_request_target 을 쓰지 마세요.",
	},
	"cache-poisoning": {
		title: "캐시 오염 공격에 노출될 수 있어요",
		what:  "릴리스를 만드는 워크플로가 GitHub Actions 캐시를 읽거나, 위험한 트리거로 도는 작업이 캐시를 쓰도록 켜져 있어요. 권한이 낮은 워크플로에서 오염시킨 캐시가 릴리스 빌드로 흘러 들어갈 수 있어요.",
		fix:   "릴리스 워크플로에는 워크플로나 작업 수준에 'cache-mode: none' 을 주세요. 아니면 캐시를 쓰는 액션을 빼거나, 릴리스일 때는 그 액션의 캐시 옵션을 끄세요.",
	},
	"concurrency-limits": {
		title: "동시 실행 제한(concurrency)이 없거나 부족해요",
		what:  "같은 워크플로가 여러 번 겹쳐 실행될 수 있어요. 과금되는 러너의 자원을 낭비시키는 데 쓰일 수 있고, 실행 ID 가 아닌 이름으로 아티팩트를 찾을 때 경쟁 상태가 생길 수 있어요.",
		fix:   "워크플로에 'concurrency' 를 두고 'cancel-in-progress' 를 true (또는 대부분 참이 되는 표현식)로 설정하세요.",
	},
	"dangerous-triggers": {
		title: "안전하게 쓰기 어려운 트리거를 써요",
		what:  "pull_request_target, workflow_run, issue_comment 는 포크나 외부 사용자가 일으킬 수 있으면서도 대상 저장소의 권한과 비밀 값으로 실행돼요. PR 의 코드를 직접 실행하지 않아도 인자·환경 변수·파일을 통해 공격자의 코드가 실행될 수 있어요.",
		fix:   "pull_request_target 은 저장소에 쓸 권한이 꼭 필요할 때가 아니면 pull_request 로, workflow_run 은 workflow_call(재사용 워크플로)로 바꾸세요. issue_comment 로 돌리는 작업은 권한 있는 사람이 라벨을 붙여야 도는 방식을 검토하세요. 꼭 써야 한다면 PR 이 보낸 코드를 절대 실행하지 말고, 대상 브랜치와 저장소를 조건으로 제한하세요.",
	},
	"dependabot-cooldown": {
		title: "Dependabot 업데이트에 대기 기간(cooldown)이 없거나 짧아요",
		what:  "새 버전이 나오자마자 올리면, 곧 내려갈 오염된 버전을 자동으로 받아들일 위험이 커요. zizmor 는 기본으로 7일 이상을 권해요.",
		fix:   "모든 업데이트 항목에 'cooldown' 을 두고 'default-days' 를 7 이상으로 설정하세요.",
	},
	"dependabot-execution": {
		title: "Dependabot 이 업데이트 중에 외부 코드를 실행하게 허용했어요",
		what:  "'insecure-external-code-execution: allow' 는 의존성을 풀 때 매니페스트의 코드를 실행하게 해요. 의존성이 오염되면 Dependabot 작업의 인증 정보나 비공개 소스에 접근할 수 있어요.",
		fix:   "'insecure-external-code-execution' 을 deny 로 두거나 항목을 지우세요 (기본값이 deny 예요).",
	},
	"excessive-permissions": {
		title: "워크플로나 작업의 권한이 필요 이상으로 넓어요",
		what:  "GITHUB_TOKEN 에 넓은 권한을 주면(또는 permissions 를 적지 않아 기본 권한을 쓰면) 한 단계가 뚫렸을 때 그 권한이 통째로 넘어가요. 워크플로 수준에 적은 권한은 모든 작업이 물려받아요.",
		fix:   "워크플로 맨 위에 'permissions: {}' 를 두어 기본 권한을 모두 끄고, 각 작업에 필요한 권한만 적으세요.",
	},
	"forbidden-uses": {
		title: "설정에서 금지한 액션을 써요",
		what:  "zizmor 설정(rules.forbidden-uses)의 허용·금지 목록에 어긋나는 'uses:' 예요.",
		fix:   "그 'uses:' 를 지우거나, 의도한 것이라면 zizmor 설정의 목록을 고치세요.",
	},
	"github-app": {
		title: "GitHub App 토큰을 위험하게 발급해요",
		what:  "토큰 폐기를 끄거나(skip-token-revoke), 저장소를 지정하지 않아 앱이 설치된 모든 저장소에 접근하게 하거나, 권한을 좁히지 않고 앱의 모든 권한으로 토큰을 발급하고 있어요.",
		fix:   "토큰은 필요한 저장소와 권한만으로 발급하고, 작업이 끝나면 폐기되게 두세요.",
	},
	"github-env": {
		title: "GITHUB_ENV·GITHUB_PATH 에 위험하게 써요",
		what:  "pull_request_target 이나 workflow_run 처럼 공격자가 일으킬 수 있는 워크플로에서 GITHUB_ENV·GITHUB_PATH 에 쓰면, 공격자가 LD_PRELOAD 같은 변수를 넣거나 PATH 앞에 폴더를 끼워 넣어 뒤 단계에서 코드를 실행할 수 있어요.",
		fix:   "이런 워크플로에서는 GITHUB_ENV·GITHUB_PATH 를 고치지 마세요. 꼭 써야 하면 고정된 값이나 믿을 수 있는 값만 쓰고, 단계 사이에 값을 넘길 때는 GITHUB_OUTPUT 을 쓰세요.",
	},
	"hardcoded-container-credentials": {
		title: "컨테이너 레지스트리 인증 정보가 워크플로에 그대로 적혀 있어요",
		what:  "container 나 services 의 credentials 에 비밀번호가 직접 적혀 있어요. 저장소를 읽을 수 있는 누구나 볼 수 있어요.",
		fix:   "그 비밀번호를 폐기하고 새로 발급한 다음, 암호화된 secrets 로 옮겨 '${{ secrets.이름 }}' 으로 참조하세요.",
	},
	"impostor-commit": {
		title: "참조한 저장소에 없는 커밋(사칭 커밋)을 가리켜요",
		what:  "GitHub 은 저장소와 그 포크의 커밋을 한 그물로 다뤄서, 포크에만 있는 커밋도 원본 저장소 이름으로 가리킬 수 있어요. 해시로 고정한 것처럼 보이지만 실제로는 공격자의 포크에 있는 코드일 수 있어요.",
		fix:   "그 커밋이 실제로 그 저장소에 있는지 확인하고, 진짜 커밋(또는 진짜 태그·브랜치)으로 바꾸세요.",
	},
	"insecure-commands": {
		title: "안전하지 않은 워크플로 명령을 다시 켰어요",
		what:  "ACTIONS_ALLOW_UNSECURE_COMMANDS 는 2020년에 막힌 '::set-env', '::add-path' 명령을 다시 허용해요. 표준 출력에 쓸 수 있는 어떤 명령이든 환경 변수를 주입할 수 있어서 코드 실행으로 이어져요.",
		fix:   "이 환경 변수를 지우고, 워크플로 명령 대신 GITHUB_ENV·GITHUB_PATH·GITHUB_OUTPUT 같은 환경 파일을 쓰세요.",
	},
	"insecure-url-scheme": {
		title: "암호화되지 않는 주소(http, git)를 써요",
		what:  "pre-commit 설정의 'repo:' 주소가 http:// 나 git:// 예요. 전송 중에 내용이 바뀌어도 알 수 없어서, 훅으로 실행되는 코드가 바꿔치기될 수 있어요.",
		fix:   "주소를 https:// 로 바꾸세요.",
	},
	"known-vulnerable-actions": {
		title: "알려진 취약점이 있는 액션을 써요",
		what:  "이 액션 버전에는 GitHub Advisory Database 에 공개된 취약점이 있어요.",
		fix:   "고쳐진 버전으로 올리거나, 그 액션을 쓰지 않게 고치세요.",
	},
	"misfeature": {
		title: "쓰지 않는 편이 좋은 GitHub Actions 기능을 써요",
		what:  "actions/setup-python 의 pip-install 입력(전역 환경에 의존성을 넣어요), Windows CMD 셸, GitHub 문서에 없는 셸처럼 분석하기 어렵고 문제를 일으키기 쉬운 기능이에요.",
		fix:   "그 기능을 빼거나 다른 방법으로 바꾸세요 (예: 'shell: cmd' 대신 pwsh 나 bash).",
	},
	"obfuscation": {
		title: "GitHub Actions 기능을 알아보기 어렵게 썼어요",
		what:  "'uses:' 경로에 불필요한 '/'·'.'·'..' 가 있거나, fromJSON(toJSON(…)) 처럼 아무 일도 하지 않는 표현식을 썼어요. 이런 표기는 다른 검사와 사람의 눈을 피해 갈 수 있어요.",
		fix:   "표현식이나 'uses:' 를 단순한 원래 형태로 고치세요.",
	},
	"overprovisioned-secrets": {
		title: "secrets 전체를 한꺼번에 넘겨요",
		what:  "'toJSON(secrets)' 나 'secrets[표현식]' 처럼 secrets 컨텍스트 전체를 읽으면, 실제로 쓰는 값이 하나뿐이어도 모든 비밀 값이 러너에 노출돼요.",
		fix:   "필요한 비밀 값만 이름으로 하나씩 참조하세요 ('secrets.이름').",
	},
	"ref-confusion": {
		title: "브랜치인지 태그인지 헷갈릴 수 있는 이름으로 액션을 고정했어요",
		what:  "'@v1' 같은 이름은 브랜치일 수도 태그일 수도 있어요. 같은 이름의 브랜치와 태그가 함께 있으면, 공격자가 우선하는 쪽을 만들어 기존 사용자에게 다른 코드를 실행시킬 수 있어요.",
		fix:   "커밋 해시로 고정하세요.",
	},
	"ref-version-mismatch": {
		title: "해시로 고정한 액션의 버전 주석이 맞지 않거나 없어요",
		what:  "'uses:' 옆의 버전 주석(예: '# v4.2.2')이 고정한 커밋과 다르거나 없어요. 주석이 어긋나면 Dependabot 같은 도구가 갱신을 건너뛸 수 있고, 사람은 어느 버전을 쓰는지 알 수 없어요.",
		fix:   "주석을 고정한 커밋의 태그에 맞게 고치거나 추가하세요.",
	},
	"secrets-inherit": {
		title: "재사용 워크플로에 모든 비밀 값을 물려줘요",
		what:  "'secrets: inherit' 는 호출하는 쪽의 비밀 값을 전부 넘겨요. 호출된 워크플로가 실제로 어떤 값으로 실행됐는지 알 수 없고, 최소 권한 원칙에도 어긋나요.",
		fix:   "'secrets:' 블록에 필요한 비밀 값만 하나씩 적어 넘기세요.",
	},
	"secrets-outside-env": {
		title: "환경(environment) 없이 비밀 값을 써요",
		what:  "저장소·조직 수준의 비밀 값은 그 저장소의 모든 워크플로가 쓸 수 있어요. 환경에 둔 비밀 값은 그 환경의 보호 규칙을 통과한 작업만 쓸 수 있어요.",
		fix:   "비밀 값을 환경(environment)의 secrets 로 옮기고, 그 값이 필요한 작업에만 'environment:' 를 지정하세요. 옮긴 뒤에는 저장소·조직 수준에서 지워야 효과가 있어요.",
	},
	"self-hosted-runner": {
		title: "자체 호스팅 러너에서 실행해요",
		what:  "자체 호스팅 러너는 기본 상태로는 안전하게 운영하기 어려워요. 공개 저장소에서 쓰면 외부 기여자의 코드가 그 머신에서 실행될 수 있어요.",
		fix:   "공개 저장소에서는 쓰지 마세요. 꼭 써야 하면 외부 기여자의 워크플로는 승인 뒤에만 돌게 하고, 작업 하나만 처리하고 사라지는 일회용(ephemeral) 러너를 쓰세요.",
	},
	"self-repository": {
		title: "같은 저장소의 액션을 './' 경로로 참조해요",
		what:  "'uses: ./…' 는 실행 시점의 작업 폴더에서 액션을 읽어서, 앞 단계가 받아 둔 코드가 대신 실행될 수 있어요. GitHub 의 고정 정책에서도 고정된 참조로 인정되지 않아요.",
		fix:   "같은 저장소 전용 문법인 'uses: $/…' 로 바꾸세요.",
	},
	"stale-action-refs": {
		title: "고정한 커밋이 릴리스 태그를 가리키지 않아요",
		what:  "태그가 붙지 않은 중간 커밋에는 다음 릴리스 전에 고쳐진 버그나 취약점이 남아 있을 수 있고, 어떤 변경이 들어 있는지 알기 어려워요.",
		fix:   "릴리스 태그가 가리키는 커밋의 해시로 고정하세요.",
	},
	"superfluous-actions": {
		title: "러너에 이미 있는 기능을 액션으로 써요",
		what:  "이 액션이 하는 일은 GitHub 러너 이미지에 이미 들어 있는 도구로 할 수 있어요. 액션을 하나 더 쓰면 그만큼 공급망 위험이 늘어요.",
		fix:   "액션을 빼고 러너에 설치돼 있는 도구로 바꾸세요.",
	},
	"template-injection": {
		title: "'${{ … }}' 로 넣은 값이 코드로 실행될 수 있어요",
		what:  "'${{ … }}' 는 실행 전에 글자 그대로 끼워 넣어져요. run 스크립트 같은 코드 안에 이슈 제목처럼 공격자가 정할 수 있는 값을 넣으면 그 값이 명령으로 실행돼요.",
		fix:   "값을 'env:' 로 환경 변수에 담고, 스크립트에서는 셸 변수(\"${VAR}\")로 읽으세요. '${{ env.VAR }}' 는 여전히 끼워 넣기라서 안 돼요.",
	},
	"typosquat-uses": {
		title: "유명한 저장소와 이름이 아주 비슷한 다른 저장소를 가리켜요",
		what:  "'actions/checkout' 을 'action/checkout' 으로 쓰는 식의 오타로 보여요. 공격자가 그 이름을 선점해 두면 그 코드가 실행돼요.",
		fix:   "'uses:' 나 pre-commit 의 'repo:' 를 원래 의도한 저장소 이름으로 고치세요.",
	},
	"undocumented-permissions": {
		title: "권한에 설명 주석이 없어요",
		what:  "permissions 블록의 권한마다 왜 필요한지 적어 두지 않았어요. 보안 약점은 아니고, 권한이 불필요하게 넓어지는 것을 막기 위한 권고예요.",
		fix:   "각 권한 옆에 필요한 이유를 주석으로 적으세요.",
	},
	"unpinned-images": {
		title: "컨테이너 이미지가 고정돼 있지 않아요",
		what:  "태그가 없거나 latest 인 이미지(더 엄격하게는 다이제스트로 고정하지 않은 이미지)는 레지스트리에서 내용이 바뀔 수 있어요. 바뀐 이미지가 워크플로 안에서 그대로 실행돼요.",
		fix:   "이미지를 '@sha256:…' 다이제스트로 고정하세요.",
	},
	"unpinned-tools": {
		title: "액션이 고정되지 않은 버전의 도구를 내려받아요",
		what:  "액션 자체는 고정했더라도, 도구 버전을 주지 않으면(또는 latest 를 주면) 실행할 때마다 최신 도구를 받아 와요.",
		fix:   "액션의 'with.version' 에 정확한 도구 버전을 적으세요.",
	},
	"unpinned-uses": {
		title: "액션을 커밋 해시로 고정하지 않았어요",
		what:  "'@v4' 나 '@main' 같은 태그·브랜치는 원본 저장소에서 다른 커밋으로 옮길 수 있어요. 그 저장소가 탈취되면 워크플로를 고치지 않아도 공격자의 코드가 실행돼요.",
		fix:   "'uses:' 를 40자 커밋 해시로 고정하고 옆에 버전 주석을 다세요 (예: 'actions/checkout@<해시> # v4.2.2'). Dependabot 이나 Renovate 가 해시를 계속 갱신해 줘요.",
	},
	"unredacted-secrets": {
		title: "로그에서 가려지지 않는 방식으로 비밀 값을 써요",
		what:  "'fromJSON(secrets.X).field' 처럼 비밀 값의 일부를 꺼내 쓰면, 러너는 그 일부가 비밀 값인지 몰라서 로그에서 가리지 못해요.",
		fix:   "구조가 있는 값(JSON)을 하나의 비밀 값으로 두지 말고, 필드마다 따로 비밀 값으로 저장하세요.",
	},
	"unsafe-checkout": {
		title: "actions/checkout 의 포크 코드 차단을 껐어요",
		what:  "actions/checkout v7 부터는 pull_request_target·workflow_run 에서 포크의 코드를 체크아웃하지 못하게 막아요. 'allow-unsafe-pr-checkout: true' 는 그 보호를 꺼요.",
		fix:   "'allow-unsafe-pr-checkout: true' 를 지우세요.",
	},
	"unsound-condition": {
		title: "항상 참이 되는 조건이에요",
		what:  "여러 줄 문자열('|', '>') 안에 '${{ … }}' 로 쓴 if 조건은 뒤에 줄바꿈이 붙어서, 결과가 false 여도 참으로 평가돼요.",
		fix:   "if 에는 '${{ }}' 없이 표현식만 쓰거나, 줄바꿈이 붙지 않는 '|-'·'>-' 를 쓰세요.",
	},
	"unsound-contains": {
		title: "contains() 조건을 우회할 수 있어요",
		what:  "contains('refs/heads/main refs/heads/develop', github.ref) 처럼 문자열 안에서 찾으면 부분 문자열도 통과해요. 예를 들어 'mai' 라는 브랜치도 조건을 만족해요.",
		fix:   "첫 인자를 fromJSON('[\"…\", \"…\"]') 로 만든 목록으로 바꾸거나, 값마다 '==' 로 비교해 '||' 로 묶으세요.",
	},
	"unsound-ternary": {
		title: "'&&'·'||' 로 흉내 낸 삼항식이 뜻대로 동작하지 않아요",
		what:  "'조건 && 값 || 대체값' 은 값이 빈 문자열·0·false·null 이면 조건이 참이어도 대체값이 돼요.",
		fix:   "case(…) 함수를 쓰거나, 참일 때의 값이 거짓으로 평가되지 않게 고치세요.",
	},
	"use-trusted-publishing": {
		title: "패키지 배포에 Trusted Publishing 을 쓸 수 있어요",
		what:  "패키지를 올리는 단계가 Trusted Publishing 을 쓰지 않는 것으로 보여요. PyPI, RubyGems, crates.io, npm 등은 오래 쓰는 API 토큰 없이 OIDC 로 인증하는 Trusted Publishing 을 지원해요.",
		fix:   "패키지 저장소에서 Trusted Publisher 를 설정하고, 워크플로에서 API 토큰 대신 OIDC 인증을 쓰세요.",
	},
}
