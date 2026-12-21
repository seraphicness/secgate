package suppressions

import (
	"regexp"
	"strings"
	"unicode"
)

// toolList names every tool the catalogue has an entry for. "wrapped" and "planned" follow the table of
// providers in docs/architecture.md §5 and the providers that exist in internal/providers.
var toolList = []tool{
	{id: "gitleaks", name: "gitleaks", run: wrapped},
	{id: "trivy", name: "Trivy", run: wrapped},
	{id: "zizmor", name: "zizmor", run: wrapped},
	{id: "cargo-audit", name: "cargo-audit", run: wrapped},
	{id: "semgrep", name: "Semgrep", run: planned},
	{id: "checkov", name: "Checkov", run: planned},
	{id: "codeql", name: "CodeQL", run: planned},
	{id: "zap", name: "OWASP ZAP", run: planned},
	{id: "gosec", name: "gosec"},
	{id: "bandit", name: "Bandit"},
	{id: "ruff", name: "ruff·flake8"},
	{id: "eslint", name: "ESLint"},
	{id: "sonar", name: "SonarQube"},
	{id: "spotbugs", name: "SpotBugs"},
	{id: "detect-secrets", name: "detect-secrets"},
	{id: "kics", name: "KICS"},
	{id: "tfsec", name: "tfsec"},
	{id: "terrascan", name: "Terrascan"},
	{id: "hadolint", name: "hadolint"},
	{id: "kube-linter", name: "kube-linter"},
	{id: "trufflehog", name: "TruffleHog"},
	{id: "gitguardian", name: "GitGuardian ggshield"},
	{id: "snyk", name: "Snyk"},
	{id: "osv-scanner", name: "OSV-Scanner"},
	{id: "npm-audit", name: "better-npm-audit"},
	{id: "cargo-deny", name: "cargo-deny"},
	{id: "github-secret-scanning", name: "GitHub secret scanning"},
}

// uniSpace is, for use inside a character class, the white space of Unicode: what "\s" means to the regular
// expressions of Python and Rust, which is more than it means to Go. A rule written with it accepts at least
// what the tool's own rule accepts.
const uniSpace = `\s\x0B\x1C-\x1F\x{85}\x{A0}\x{1680}\x{2000}-\x{200A}\x{2028}\x{2029}\x{202F}\x{205F}\x{3000}`

// Extensions of the languages some tools are bound to.
var (
	pythonFiles = fileRule{exts: []string{".py", ".pyw", ".pyi"}, shebang: "python"}
	goFiles     = fileRule{exts: []string{".go"}}
	jsFiles     = fileRule{exts: []string{".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts", ".vue", ".svelte", ".astro", ".html", ".htm"}}
	jvmFiles    = fileRule{exts: []string{".java", ".kt", ".kts", ".scala", ".groovy"}}
)

// Code of secgate's providers that keeps a marker from taking effect when suppressions are not honoured.
var (
	citeGitleaksAllow  = cite{"internal/providers/gitleaks/gitleaks.go", `"--ignore-gitleaks-allow"`}
	citeTrivyMirror    = cite{"internal/providers/trivy/mirror.go", `trivyx.Neutralise(content)`}
	citeZizmorNeutral  = cite{"internal/providers/zizmor/run.go", `args = append(args, "--no-config", "--no-ignores")`}
	citeGitleaksIgnore = cite{"internal/providers/gitleaks/gitleaks.go", `"--gitleaks-ignore-path", ignorePath`}
	citeGitleaksConfig = cite{"internal/providers/gitleaks/gitleaks.go", `rules, ignorePath, dir := defaultConfig, filepath.Join(env.WorkDir, "no-ignore-file"), env.WorkDir`}
	citeTrivyIgnore    = cite{"internal/providers/trivy/scan.go", `"--ignorefile", ignoreFile`}
	citeTrivyConfig    = cite{"internal/providers/trivy/scan.go", `"--config", ""`}
	citeTrivySecret    = cite{"internal/providers/trivy/secret.go", `s.honor && s.env.Exists(repositorySecretConfig)`}
	citeCargoAudit     = cite{"internal/providers/cargoaudit/cargoaudit.go", `cwd, configured := s.neutral, ""`}
)

// inlineMechanisms are the markers written inside files.
var inlineMechanisms = []mechanism{
	// ------------------------------------------------------------------ tools secgate runs
	{
		tool: "gitleaks", id: "inline-allow", kind: inlineLine,
		label: "허용 표식(gitleaks:allow)", disables: "이 표식이 있는 줄에서 찾은 비밀 값을 gitleaks 가 보고하지 않아요",
		needles: []string{"gitleaks:allow"},
		// The tool asks whether the line of a finding contains the text; nothing has to stand around it.
		line: regexp.MustCompile(`gitleaks:allow`),
		deny: neutralised, honor: active, cite: citeGitleaksAllow, despiteExclude: true,
		proofs: []proof{
			{bySource, "gitleaks v8.30.1 detect/detect.go:28 (gitleaksAllowSignature) and :510 (strings.Contains(finding.Line, …))"},
			{byExperiment, "TestGitleaksHonoursWhatIsReported"},
		},
	},
	{
		tool: "trivy", id: "inline-ignore", kind: inlineLine,
		label: "무시 주석(trivy:ignore)", disables: "주석이 가리키는 설정 오류 검사 결과(Terraform·CloudFormation·Dockerfile·Helm·Kubernetes 등)가 Trivy 보고서에서 사라져요",
		needles: []string{"trivy:"},
		find:    trivyMarks("trivy:"),
		deny:    neutralised, honor: active, cite: citeTrivyMirror,
		proofs: []proof{
			{bySource, "Trivy v0.77.0 pkg/iac/ignore/parse.go:22-126; read by pkg/iac/scanners/terraform/parser/parser.go:424, cloudformation/parser/parser.go:136, helm/scanner.go:200, generic/scanner.go:197"},
			{byExperiment, "TestTrivyHonoursWhatIsReported"},
		},
	},
	{
		tool: "trivy", id: "tfsec-ignore", kind: inlineLine,
		label: "무시 주석(tfsec:ignore)", disables: "tfsec 의 표기지만 Trivy 도 그대로 인정해서, 주석이 가리키는 설정 오류 검사 결과가 Trivy 보고서에서 사라져요",
		needles: []string{"tfsec:"},
		find:    trivyMarks("tfsec:"),
		deny:    neutralised, honor: active, cite: citeTrivyMirror,
		proofs: []proof{
			{bySource, "Trivy v0.77.0 pkg/iac/ignore/parse.go:77-90 (hasIgnoreRulePrefix: \"tfsec:\", \"trivy:\")"},
			{byExperiment, "TestTrivyHonoursWhatIsReported"},
		},
	},
	{
		tool: "zizmor", id: "inline-ignore", kind: inlineLine,
		label: "무시 주석(zizmor: ignore[…])", disables: "주석이 달린 위치에서 대괄호 안의 검사(audit) 결과가 zizmor 보고서에서 사라져요",
		needles:  []string{"# zizmor: ignore["},
		line:     regexp.MustCompile(`# zizmor: ignore\[(.+)\](?:[` + uniSpace + `]+.*)?$`),
		rules:    1,
		superset: "the expression is zizmor's own; zizmor applies it to YAML comments only, and here it is applied to every line, so the same text inside a string or a block scalar is reported too",
		deny:     neutralised, honor: active, cite: citeZizmorNeutral,
		proofs: []proof{
			{bySource, "zizmor v1.33.1 crates/zizmor/src/finding/location.rs:301 (IGNORE_EXPR) and :333-346"},
			{byExperiment, "TestZizmorHonoursWhatIsReported"},
		},
	},

	// ------------------------------------------------------------------ tools the design plans a provider for
	{
		tool: "semgrep", id: "inline-nosemgrep", kind: inlineLine,
		label: "무시 주석(nosemgrep)", disables: "이 줄이나 다음 줄에서 찾은 Semgrep 결과가(규칙 이름이 있으면 그 규칙만) 무시돼요",
		needles: []string{"nosem"}, fold: true, startAtNeedle: true,
		// Semgrep looks for " nosem" anywhere in the first line of a match, and for a line that begins with
		// "nosem" after any characters that are no letters or digits just above it. Neither demands a
		// comment sign or the end of a word, so neither does this.
		line:  regexp.MustCompile(`(?:^[^a-zA-Z0-9]*| )(?i:nosem(?:grep)?)(?:[:=][\s\x0B]?((?:[^,\s\x0B](?:[,\s\x0B]+)?)+))?`),
		rules: 1,
		proofs: []proof{
			{bySource, "Semgrep v1.190.0 src/reporting/Nosemgrep.ml:39-78 (nosem_inline_re, nosem_previous_line_re); cli/src/semgrep/constants.py:82-121"},
			{byDocs, "https://docs.semgrep.dev/ignoring-files-folders-code"},
		},
	},
	{
		tool: "checkov", id: "inline-skip", kind: inlineLine,
		label: "건너뛰기 주석(checkov:skip)", disables: "주석이 든 리소스에서 적힌 검사(check)가 Checkov 결과에서 건너뛴 것으로 처리돼요",
		needles: []string{"checkov:skip=", "bridgecrew:skip=", "cortex:skip="},
		line:    regexp.MustCompile(`(?:checkov:skip=|bridgecrew:skip=|cortex:skip=) *([A-Za-z_0-9-]+(?:,[A-Za-z_0-9-]+)*)?(?::[^\n]*)?`),
		rules:   1,
		proofs: []proof{
			{bySource, "Checkov 3.4.15 checkov/common/comment/enum.py (COMMENT_REGEX)"},
			{byDocs, "https://www.checkov.io/2.Basics/Suppressing%20and%20Skipping%20Policies.html"},
		},
	},
	{
		tool: "checkov", id: "annotation-skip", kind: inlineLine,
		label: "건너뛰기 애너테이션(checkov.io/skip)", disables: "이 애너테이션이 붙은 Kubernetes 리소스에서 적힌 검사가 Checkov 결과에서 건너뛴 것으로 처리돼요",
		needles:  []string{"checkov.io/skip", "bridgecrew.io/skip", "cortex.io/skip"},
		line:     regexp.MustCompile(`(?:checkov|bridgecrew|cortex)\.io/skip[^\s"':=]*(?:["']?\s*[:=]\s*["']?([A-Za-z_0-9-]+))?`),
		rules:    1,
		superset: "Checkov reads the annotations of a parsed manifest; here the key is looked for as text in every line",
		proofs: []proof{
			{bySource, "Checkov 3.4.15 checkov/kubernetes/kubernetes_utils.py:27 (SKIP_ANNOTATION_PREFIXES) and :83-114"},
			{byDocs, "https://www.checkov.io/2.Basics/Suppressing%20and%20Skipping%20Policies.html"},
		},
	},
	{
		tool: "checkov", id: "metadata-skip", kind: inlineText,
		label: "건너뛰기 메타데이터(Metadata.checkov.skip)", disables: "이 메타데이터가 붙은 CloudFormation 리소스에서 적힌 검사가 Checkov 결과에서 건너뛴 것으로 처리돼요",
		needles:  []string{"checkov", "bridgecrew"},
		text:     regexp.MustCompile(`(?:^|[\s{,])["']?(?:checkov|bridgecrew)["']?\s*:\s*\{?\s*["']?skip["']?\s*:`),
		superset: "Checkov reads the Metadata of a parsed template; here the two keys are looked for as text, one right after the other",
		proofs: []proof{
			{bySource, "Checkov 3.4.15 checkov/cloudformation/context_parser.py:117-145"},
			{byDocs, "https://www.checkov.io/2.Basics/Suppressing%20and%20Skipping%20Policies.html"},
		},
	},
	{
		tool: "codeql", id: "inline-suppression", kind: inlineLine,
		label: "경고 억제 주석(lgtm / codeql[…])", disables: "억제 쿼리(AlertSuppression)를 함께 돌리는 설정에서는, 주석이 달린 줄의 CodeQL 경고가(대괄호 안에 쿼리 이름이 있으면 그 쿼리만) 억제돼요",
		needles:  []string{"lgtm", "codeql"},
		line:     regexp.MustCompile(`(?i)(?:\b(?:lgtm|codeql)\s*\[([^\]]*)\]|(?://|#|/\*|--|<!--|;|%)\s*lgtm(?:$|[^\w\[]))`),
		rules:    1,
		superset: "CodeQL applies its expressions to the text of a comment as its extractor for the language sees it; here a comment is taken to start at //, #, /*, --, <!--, ; or %, and the bracket form is accepted anywhere in a line",
		proofs: []proof{
			{bySource, "github/codeql codeql-cli/v2.27.7 shared/util/codeql/util/suppression/AlertSuppression.qll:61-65 and :97"},
		},
	},

	// ------------------------------------------------------------------ tools secgate does not run
	{
		tool: "gosec", id: "inline-nosec", kind: inlineLine, files: goFiles,
		label: "무시 주석(#nosec)", disables: "주석이 달린 코드의 gosec 결과가(규칙 번호가 있으면 그 규칙만) 무시돼요",
		needles:  []string{"#nosec", "gosec:disable"},
		line:     regexp.MustCompile(`(?:#nosec|//gosec:disable(?:$| ))(?:[ \t]*G[0-9]+,?)*`),
		superset: "gosec wants the tag at the start of a comment or of a line of one; here it is accepted anywhere in a line. A tag renamed in gosec's own configuration is not known here",
		proofs:   []proof{{bySource, "gosec v2.30.0 analyzer.go:72 (directivePrefix) and :797-850 (findNoSecDirective, findNoSecTag)"}},
	},
	{
		tool: "bandit", id: "inline-nosec", kind: inlineLine, files: pythonFiles,
		label: "무시 주석(# nosec)", disables: "이 줄의 Bandit 결과가(검사 번호가 있으면 그 검사만) 무시돼요",
		needles: []string{"nosec"},
		line:    regexp.MustCompile(`#[` + uniSpace + `]*nosec:?((?:[ \t,]*B[0-9]+)*)`),
		rules:   1,
		proofs:  []proof{{bySource, "Bandit 1.9.4 bandit/core/manager.py:27-28 (NOSEC_COMMENT) and :308-320"}},
	},
	{
		tool: "ruff", id: "inline-noqa", kind: inlineLine, files: pythonFiles,
		label: "무시 주석(# noqa: S…)", disables: "이 줄에서 적힌 보안 규칙(S 로 시작하는 flake8-bandit 규칙)이 꺼져요",
		needles: []string{"noqa"},
		line:    regexp.MustCompile(`(?i)#[` + uniSpace + `]*noqa:[` + uniSpace + `]*([A-Z]+[0-9]+(?:[,` + uniSpace + `]+[A-Z]+[0-9]+)*)`),
		rules:   1, accept: noqaSecurity,
		proofs: []proof{
			{bySource, "flake8 7.3.0 src/flake8/defaults.py:27-41 (NOQA_INLINE_REGEXP); ruff 0.17.8 crates/ruff_linter/src/noqa.rs"},
			{byReasoning, "that a code starting with S is a security rule (flake8-bandit, ruff's S rules) is the naming convention of those rule sets; it was not looked up"},
		},
	},
	{
		tool: "ruff", id: "file-noqa", kind: inlineLine, files: pythonFiles,
		label: "파일 전체 무시 주석(# flake8: noqa / # ruff: noqa)", disables: "이 파일 전체에서 규칙이(코드가 적혀 있으면 그 규칙만, 없으면 보안 규칙을 포함한 전부) 꺼져요",
		needles: []string{"noqa"},
		line:    regexp.MustCompile(`(?i)#[` + uniSpace + `]*(?:ruff|flake8)[` + uniSpace + `]*[:=][` + uniSpace + `]*noqa(?::[` + uniSpace + `]*([A-Z]+[0-9]+(?:[,` + uniSpace + `]+[A-Z]+[0-9]+)*))?`),
		rules:   1, accept: func(sub []string) bool { return sub[1] == "" || noqaSecurity(sub) },
		proofs: []proof{{bySource, "flake8 7.3.0 src/flake8/defaults.py:43 (NOQA_FILE); ruff 0.17.8 crates/ruff_linter/src/noqa.rs:486-520"}},
	},
	{
		tool: "eslint", id: "inline-disable", kind: inlineLine, files: jsFiles,
		label: "규칙 끄기 주석(eslint-disable)", disables: "적힌 보안 규칙이(규칙 없이 블록·파일 전체에 쓰면 모든 규칙이) ESLint 에서 꺼져요",
		needles: []string{"eslint-disable"},
		line:    regexp.MustCompile(`(?:/\*+|//+|<!--)[ \t]*eslint-disable(-next-line|-line)?(?:$|\*/|-->|[ \t]+(.*))`),
		rules:   2, accept: eslintSecurity,
		proofs: []proof{
			{bySource, "ESLint v9.39.1 lib/linter/linter.js:429-479 (the directives eslint-disable, eslint-disable-line, eslint-disable-next-line)"},
			{byReasoning, "which rules count as security rules (securityRules in inline.go) is a selection made here from the rule names of well-known plugins; it was not looked up"},
		},
	},
	{
		tool: "sonar", id: "inline-nosonar", kind: inlineLine,
		label: "무시 주석(NOSONAR)", disables: "이 줄의 SonarQube 이슈가 전부 무시돼요",
		needles: []string{"nosonar"}, fold: true,
		line:     regexp.MustCompile(`(?i)nosonar`),
		superset: "the documentation shows the comment in upper case at the end of a line and does not say whether case matters; here any case, anywhere in a line",
		proofs:   []proof{{byDocs, "https://docs.sonarsource.com/sonarqube-server/user-guide/issues/managing/"}},
	},
	{
		tool: "spotbugs", id: "suppress-annotation", kind: inlineLine, files: jvmFiles,
		label: "경고 억제 애너테이션(@SuppressFBWarnings)", disables: "이 애너테이션이 붙은 코드에서 적힌 SpotBugs·FindSecBugs 경고가(값이 없으면 전부) 억제돼요",
		needles: []string{"suppressfbwarnings"},
		line:    regexp.MustCompile(`@(?:[A-Za-z_]\w*\.)*SuppressFBWarnings\b(?:[ \t]*\(([^)\n]*)\)?)?`),
		rules:   1,
		proofs:  []proof{{bySource, "SpotBugs 4.10.5 spotbugs-annotations/src/main/java/edu/umd/cs/findbugs/annotations/SuppressFBWarnings.java:19-39"}},
	},
	{
		tool: "detect-secrets", id: "inline-allowlist", kind: inlineLine,
		label: "허용 주석(pragma: allowlist secret)", disables: "이 줄(nextline 이면 다음 줄)의 비밀 값을 detect-secrets 가 보고하지 않아요",
		needles:  []string{"allowlist secret", "allowlist-secret", "whitelist secret", "whitelist-secret", "allowlist nextline", "allowlist-nextline"},
		line:     regexp.MustCompile(`pragma: ?(?:(?:allow|white)list[ -]secret|allowlist[ -]nextline[ -]secret)`),
		superset: "detect-secrets wants the pragma inside a comment of one of six styles, at the end of the line; here the pragma alone is enough",
		proofs:   []proof{{bySource, "detect-secrets v1.5.0 detect_secrets/filters/allowlist.py (get_allowlist_regexes)"}},
	},
	{
		tool: "kics", id: "inline-command", kind: inlineLine,
		label: "검사 제어 주석(kics-scan)", disables: "주석의 명령(ignore-line, ignore-block 등)에 따라 그 줄·블록·파일의 KICS 결과가 무시돼요",
		needles:  []string{"kics-scan"},
		line:     regexp.MustCompile(`(?:^|[\s/#;])kics-scan(?:$|[ \t]+(\S+))`),
		rules:    1,
		superset: "KICS reads the command from a comment; here the word is accepted after any white space, and the command after it is shown, not judged",
		proofs:   []proof{{bySource, "KICS v2.2.3 pkg/model/model.go:29-31 (ignore-line, ignore-block) and :71-75 (KICSCommentRgxp)"}},
	},
	{
		tool: "terrascan", id: "inline-skip", kind: inlineLine,
		label: "건너뛰기 주석(#ts:skip)", disables: "주석이 든 리소스에서 적힌 Terrascan 규칙이 건너뛴 것으로 처리돼요",
		needles: []string{"#ts:skip="},
		line:    regexp.MustCompile(`#ts:skip=((?:[ A-Za-z0-9]+[.-]){2,5}[0-9]+|AC_(?:AWS|AZURE|GCP|K8S|GITHUB|DOCKER)_[0-9]{4})(?:[ \t]+.*)?`),
		rules:   1,
		proofs:  []proof{{bySource, "Terrascan v1.19.9 pkg/utils/skip_rules.go:36-49 (skipRulesPattern)"}},
	},
	{
		tool: "terrascan", id: "annotation-skip", kind: inlineLine,
		label: "건너뛰기 애너테이션(runterrascan.io/skip)", disables: "이 애너테이션이 붙은 리소스에서 적힌 Terrascan 규칙이 건너뛴 것으로 처리돼요",
		needles:  []string{"runterrascan.io/skip"},
		line:     regexp.MustCompile(`runterrascan\.io/skip`),
		superset: "Terrascan reads the annotation of a parsed manifest; here the key is looked for as text in every line",
		proofs:   []proof{{bySource, "Terrascan v1.19.9 pkg/utils/skip_rules.go:31 (TerrascanSkip) and :94-115"}},
	},
	{
		tool: "hadolint", id: "inline-ignore", kind: inlineLine,
		label: "무시 주석(hadolint ignore=)", disables: "다음 명령(global 이면 Dockerfile 전체)에서 적힌 hadolint 규칙이 꺼져요",
		needles: []string{"hadolint"},
		line:    regexp.MustCompile(`#[` + uniSpace + `]*hadolint[` + uniSpace + `]+(?:(?:global|stage)[` + uniSpace + `]+)?ignore[` + uniSpace + `]*=[` + uniSpace + `]*([A-Za-z0-9]+(?:[` + uniSpace + `]*,[` + uniSpace + `]*[A-Za-z0-9]+)*)`),
		rules:   1,
		proofs:  []proof{{bySource, "hadolint v2.17.0 src/Hadolint/Pragma.hs:54-84 (ignoreParser, globalIgnoreParser)"}},
	},
	{
		tool: "kube-linter", id: "annotation-ignore", kind: inlineLine,
		label: "무시 애너테이션(ignore-check.kube-linter.io)", disables: "이 애너테이션이 붙은 리소스에서 적힌 kube-linter 검사가(ignore-all 이면 전부) 무시돼요",
		needles:  []string{"ignore-check.kube-linter.io/", "kube-linter.io/ignore-all"},
		line:     regexp.MustCompile(`ignore-check\.kube-linter\.io/([A-Za-z0-9._-]+)|kube-linter\.io/ignore-all`),
		rules:    1,
		superset: "kube-linter reads the annotations of a parsed manifest; here the key is looked for as text in every line",
		proofs:   []proof{{bySource, "kube-linter v0.8.3 pkg/ignore/ignore.go:9-12 (AnnotationKeyPrefix, AllAnnotationKey)"}},
	},
	{
		tool: "trufflehog", id: "inline-ignore", kind: inlineLine,
		label: "무시 표식(trufflehog:ignore)", disables: "이 표식이 있는 줄에서 찾은 비밀 값을 TruffleHog 가 보고하지 않아요",
		needles: []string{"trufflehog:ignore"},
		line:    regexp.MustCompile(`trufflehog:ignore`),
		proofs:  []proof{{bySource, "TruffleHog v3.100.2 pkg/engine/engine.go:632 (ignoreTag) and :1606 (bytes.Contains)"}},
	},
}

// trivyMarks returns the reader for the "ignore" rules that Trivy's configuration scanners honour, for the
// rules that start with prefix. It follows pkg/iac/ignore/parse.go of Trivy 0.77.0 step by step:
//
//   - a line is trimmed of white space and split at every single space;
//   - of each part, white space around it and any '#', '/' and '*' in front of it are dropped;
//   - a part is a rule when it then starts with the prefix and the rest, split at ':' into key, value, key,
//     value, …, has the key "ignore" with a value that names something before any '['.
//
// No comment sign is needed: such a part counts wherever it stands. internal/trivyx knows the same grammar
// for the trivy provider, which takes the markers out of effect; TestTrivyGrammarAgreesWithTrivyx holds the
// two against each other.
func trivyMarks(prefix string) func(line string) []mark {
	return func(line string) []mark {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			return nil
		}
		base := strings.Index(line, trimmed)
		var out []mark
		for start := 0; start <= len(trimmed); {
			part := trimmed[start:]
			if sp := strings.IndexByte(part, ' '); sp >= 0 {
				part = part[:sp]
			}
			at := base + start
			start += len(part) + 1

			inner := strings.TrimSpace(part)
			if inner == "" {
				continue
			}
			at += strings.Index(part, inner)
			rule := strings.TrimLeftFunc(inner, func(r rune) bool { return r == '#' || r == '/' || r == '*' })
			at += len(inner) - len(rule)
			rest, ok := strings.CutPrefix(rule, prefix)
			if !ok {
				continue
			}
			if check, ok := trivyIgnored(rest); ok {
				out = append(out, mark{start: at, end: at + len(rule), rules: check})
			}
		}
		return out
	}
}

// trivyIgnored reads the sections of a rule ("ignore:ID", "exp:2030-01-01:ignore:ID[param=x]") and returns
// what it ignores. A rule without a usable "ignore" section is no rule.
func trivyIgnored(sections string) (string, bool) {
	segments := strings.Split(sections, ":")
	check, ok := "", false
	for i := 0; i < len(segments)-1; i += 2 {
		if segments[i] != "ignore" {
			continue
		}
		id := segments[i+1]
		if bracket := strings.Index(id, "["); bracket >= 0 {
			id = id[:bracket]
		}
		if id != "" {
			// A later "ignore" section replaces an earlier one, as in Trivy.
			check, ok = id, true
		}
	}
	return check, ok
}

// noqaSecurity reports whether a "noqa" names a security rule: a code that starts with S and a digit.
func noqaSecurity(sub []string) bool {
	codes := strings.FieldsFunc(sub[1], func(r rune) bool { return r == ',' || unicode.IsSpace(r) })
	for _, code := range codes {
		if len(code) >= 2 && (code[0] == 'S' || code[0] == 's') && code[1] >= '0' && code[1] <= '9' {
			return true
		}
	}
	return false
}

var (
	// eslintJustification is where the reason given in a directive starts.
	eslintJustification = regexp.MustCompile(`\s-{2,}\s`)
	// securityRulePrefixes and securityRules say which ESLint rules count as security rules.
	securityRulePrefixes = []string{"security/", "security-node/", "no-unsanitized/", "no-secrets/", "xss/", "scanjs-rules/", "@microsoft/sdl/"}
	securityRules        = map[string]bool{
		"no-eval": true, "no-implied-eval": true, "no-new-func": true, "no-script-url": true,
		"@typescript-eslint/no-implied-eval": true,
		"react/no-danger":                    true, "react/no-danger-with-children": true,
		"react/jsx-no-target-blank": true, "react/jsx-no-script-url": true,
		"vue/no-v-html": true,
	}
)

// eslintSecurity decides whether an eslint-disable directive is a suppression of security rules. sub[1] is
// "-line", "-next-line" or empty; sub[2] is what follows on the line.
//
// A directive that names rules counts when one of them is a security rule. One that names none switches every
// rule off; it counts when it is the block form (a whole file, or everything up to an "eslint-enable"). The
// line forms without rules are left out: they are written in large numbers for reasons of style, and one of
// them tells nothing about security (see the package documentation).
func eslintSecurity(sub []string) bool {
	list := sub[2]
	for _, end := range []string{"*/", "-->"} {
		if i := strings.Index(list, end); i >= 0 {
			list = list[:i]
		}
	}
	if loc := eslintJustification.FindStringIndex(" " + list + " "); loc != nil {
		list = (" " + list + " ")[:loc[0]]
	}
	rules := strings.FieldsFunc(list, func(r rune) bool { return r == ',' || unicode.IsSpace(r) })
	if len(rules) == 0 {
		return sub[1] == ""
	}
	for _, rule := range rules {
		if securityRules[rule] {
			return true
		}
		for _, prefix := range securityRulePrefixes {
			if strings.HasPrefix(rule, prefix) {
				return true
			}
		}
	}
	return false
}
