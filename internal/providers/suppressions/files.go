package suppressions

import "strings"

// fileMechanisms are the files of a tool's own in which the tree tells it what to leave out: lists of
// exceptions, and configuration.
//
// A file is known by its name. The names are the ones the tool looks for by itself, or — where the tool is
// told the file on the command line and the name is a convention — the names its documentation uses. A file of
// such a name is reported wherever it lies in the tree: whether the tool is started in that folder is not
// something the tree shows.
var fileMechanisms = []mechanism{
	// ------------------------------------------------------------------ gitleaks
	{
		tool: "gitleaks", id: "ignore-file", kind: entryFile, files: fileRule{tails: []string{".gitleaksignore"}},
		label: "무시 파일(.gitleaksignore) 항목", disables: "이 지문(파일:규칙:줄 또는 커밋:파일:규칙:줄)에 해당하는 비밀 값을 gitleaks 가 보고하지 않아요",
		entries: plainEntries,
		deny:    neutralised, honor: active, cite: citeGitleaksIgnore, despiteExclude: true, readAt: []string{"/.gitleaksignore"},
		proofs: []proof{
			{bySource, "gitleaks v8.30.1 detect/detect.go:153-193 (AddGitleaksIgnore); cmd/root.go:302-321 (where the file is looked for)"},
			{byExperiment, "TestGitleaksHonoursWhatIsReported"},
		},
	},
	{
		tool: "gitleaks", id: "config-allowlist", kind: configKey, format: formatTOML, foldKeys: true,
		files: fileRule{tails: []string{".gitleaks.toml", "gitleaks.toml"}},
		label: "설정(.gitleaks.toml)의 허용 목록(allowlist)", disables: "허용 목록의 경로·커밋·정규식·금칙어에 걸리는 비밀 값을 gitleaks 가 보고하지 않아요",
		paths:     []string{"allowlist", "allowlists[]", "rules[].allowlist", "rules[].allowlists[]"},
		sensitive: true,
		deny:      neutralised, honor: active, cite: citeGitleaksConfig, despiteExclude: true, readAt: gitleaksConfigAt,
		proofs: []proof{
			{bySource, "gitleaks v8.30.1 config/config.go:32-83 (ViperConfig: AllowList, Allowlists, per rule and global)"},
			{byExperiment, "TestGitleaksHonoursWhatIsReported"},
		},
	},
	{
		tool: "gitleaks", id: "config-disabled-rules", kind: configKey, format: formatTOML, foldKeys: true,
		files: fileRule{tails: []string{".gitleaks.toml", "gitleaks.toml"}},
		label: "설정(.gitleaks.toml)에서 끈 규칙(extend.disabledRules)", disables: "적힌 기본 규칙이 꺼져서 그 종류의 비밀 값을 gitleaks 가 찾지 않아요",
		paths: []string{"extend.disabledRules[]"},
		deny:  neutralised, honor: active, cite: citeGitleaksConfig, despiteExclude: true, readAt: gitleaksConfigAt,
		proofs: []proof{
			{bySource, "gitleaks v8.30.1 config/config.go:102-107 (Extend.DisabledRules)"},
			{byExperiment, "TestGitleaksHonoursWhatIsReported"},
		},
	},
	{
		tool: "gitleaks", id: "config-default-rules-off", kind: configCheck, format: formatTOML, foldKeys: true,
		files: fileRule{tails: []string{".gitleaks.toml", "gitleaks.toml"}},
		label: "설정(.gitleaks.toml)이 기본 규칙을 대신해요", disables: "extend.useDefault 가 켜져 있지 않아서, gitleaks 가 기본 규칙 전부를 버리고 이 파일에 적힌 규칙만 써요",
		check: func(root *node, fold bool) []docHit {
			if extend, _, ok := root.get("extend", fold); ok {
				if use, _, ok := extend.get("useDefault", fold); ok && use.truthy() {
					return nil
				}
			}
			return []docHit{{line: 1, path: "extend.useDefault"}}
		},
		deny: neutralised, honor: active, cite: citeGitleaksConfig, despiteExclude: true, readAt: gitleaksConfigAt,
		proofs: []proof{
			{bySource, "gitleaks v8.30.1 config/config.go:102-107 (Extend.UseDefault) and cmd/root.go:132-190 (the file replaces the built-in configuration)"},
			{byExperiment, "TestGitleaksHonoursWhatIsReported"},
		},
	},
	{
		tool: "gitleaks", id: "config-rule", kind: configKey, format: formatTOML, foldKeys: true,
		files: fileRule{tails: []string{".gitleaks.toml", "gitleaks.toml"}},
		label: "설정(.gitleaks.toml)의 사용자 규칙", disables: "같은 id 의 기본 규칙에 이 규칙의 값이 덮어씌워져요. 더 느슨한 값이면 그 종류의 비밀 값을 놓쳐요",
		paths:     []string{"rules[]"},
		sensitive: true,
		deny:      neutralised, honor: active, cite: citeGitleaksConfig, despiteExclude: true, readAt: gitleaksConfigAt,
		proofs: []proof{
			{bySource, "gitleaks v8.30.1 config/config.go:36-52 (ViperConfig.Rules) and :420-493 (extend: the values of a rule of the file are laid over the built-in rule of the same id)"},
		},
	},
	{
		tool: "gitleaks", id: "config-other", kind: configRest, format: formatTOML, foldKeys: true,
		files: fileRule{tails: []string{".gitleaks.toml", "gitleaks.toml"}},
		label: "설정(.gitleaks.toml)의 그 밖의 항목", disables: "secgate 가 뜻을 정해 두지 않은 설정이라, gitleaks 가 찾는 범위를 줄이는지 알 수 없어요",
		harmless: []string{"title", "description", "minVersion", "extend.useDefault"},
		deny:     neutralised, honor: active, cite: citeGitleaksConfig, despiteExclude: true, readAt: gitleaksConfigAt,
		proofs: []proof{{bySource, "gitleaks v8.30.1 config/config.go:32-107 (every key of the file)"}},
	},

	// ------------------------------------------------------------------ Trivy
	{
		tool: "trivy", id: "ignore-file", kind: entryFile, files: fileRule{tails: []string{".trivyignore"}},
		label: "무시 파일(.trivyignore) 항목", disables: "이 id 의 취약점·설정 오류·비밀 값·라이선스 결과가 Trivy 보고서에서 사라져요",
		entries: trivyIgnoreEntries,
		deny:    neutralised, honor: active, cite: citeTrivyIgnore, despiteExclude: true, readAt: []string{"/.trivyignore"},
		proofs: []proof{
			{bySource, "Trivy v0.77.0 pkg/result/ignore.go:222-330 (ParseIgnoreFile, parseIgnore)"},
			{byExperiment, "TestTrivyHonoursWhatIsReported"},
		},
	},
	{
		tool: "trivy", id: "ignore-yaml", kind: configKey, format: formatYAML,
		files: fileRule{tails: []string{".trivyignore.yaml", ".trivyignore.yml"}},
		label: "무시 파일(.trivyignore.yaml) 항목", disables: "이 id 의 결과가(paths·purls 가 있으면 그 범위에서) Trivy 보고서에서 사라져요",
		paths: []string{"vulnerabilities[]", "misconfigurations[]", "secrets[]", "licenses[]", "crypto[]"},
		deny:  neutralised, honor: active, cite: citeTrivyIgnore, despiteExclude: true,
		readAt: []string{"/.trivyignore.yaml", "/.trivyignore.yml"},
		proofs: []proof{
			{bySource, "Trivy v0.77.0 pkg/result/ignore.go:24-88 and :143-151 (IgnoreConfig), :265-281 (parseIgnoreYAML)"},
			{byExperiment, "TestTrivyHonoursWhatIsReported"},
		},
	},
	{
		tool: "trivy", id: "config-filter", kind: configKey, format: formatYAML,
		files: fileRule{tails: []string{"trivy.yaml"}},
		label: "설정(trivy.yaml)의 검사 범위·결과 거르기", disables: "이 설정에 따라 Trivy 가 건너뛰는 경로·검사 종류·심각도·상태의 결과가 보고서에 나오지 않아요",
		paths: []string{
			"severity", "ignorefile", "ignore-policy",
			"scan.skip-dirs[]", "scan.skip-files[]", "scan.scanners", "scan.security-checks", "scan.file-patterns",
			"vulnerability.ignore-unfixed", "vulnerability.ignore-status", "vulnerability.type", "vulnerability.vex",
			"pkg.types", "misconfiguration.scanners", "secret.config",
		},
		when: notFalse,
		deny: neutralised, honor: neutralised, cite: citeTrivyConfig,
		proofs: []proof{
			{bySource, "Trivy v0.77.0 pkg/flag/*.go (the ConfigName of each option)"},
			{byExperiment, "TestTrivyHonoursWhatIsReported (severity)"},
		},
	},
	{
		tool: "trivy", id: "config-other", kind: configRest, format: formatYAML,
		files: fileRule{tails: []string{"trivy.yaml"}},
		label: "설정(trivy.yaml)의 그 밖의 항목", disables: "secgate 가 뜻을 정해 두지 않은 설정이라, Trivy 의 검사 범위나 결과를 줄이는지 알 수 없어요",
		harmless: []string{
			"format", "output", "quiet", "debug", "timeout", "table-mode", "template", "dependency-tree",
			"list-all-pkgs", "report", "version", "cache.dir", "scan.parallel", "scan.disable-telemetry",
			"scan.skip-version-check", "db.no-progress", "exit-code", "exit-on-eol",
		},
		deny: neutralised, honor: neutralised, cite: citeTrivyConfig,
		proofs: []proof{{bySource, "Trivy v0.77.0 pkg/flag/*.go (the ConfigName of each option)"}},
	},
	{
		tool: "trivy", id: "secret-config", kind: configKey, format: formatYAML,
		files: fileRule{tails: []string{"trivy-secret.yaml"}},
		label: "비밀 값 검사 설정(trivy-secret.yaml)", disables: "끈 규칙, 허용 규칙(allow-rules), 제외 구간, 바꿔 쓴 규칙에 걸리는 비밀 값을 Trivy 가 보고하지 않아요",
		paths:     []string{"disable-rules[]", "enable-builtin-rules", "allow-rules[]", "exclude-block", "rules[]"},
		sensitive: true,
		deny:      neutralised, honor: active, cite: citeTrivySecret, despiteExclude: true, readAt: []string{"/trivy-secret.yaml"},
		proofs: []proof{
			{bySource, "Trivy v0.77.0 pkg/fanal/secret/scanner.go:81-101 (the keys of the file)"},
			{byExperiment, "TestTrivyHonoursWhatIsReported"},
		},
	},
	{
		tool: "trivy", id: "secret-config-other", kind: configRest, format: formatYAML,
		files: fileRule{tails: []string{"trivy-secret.yaml"}},
		label: "비밀 값 검사 설정(trivy-secret.yaml)의 그 밖의 항목", disables: "secgate 가 뜻을 정해 두지 않은 설정이라, Trivy 의 비밀 값 검사를 줄이는지 알 수 없어요",
		// disable-allow-rules takes built-in exceptions away: it makes the scan stricter.
		harmless: []string{"disable-allow-rules"},
		deny:     neutralised, honor: active, cite: citeTrivySecret, despiteExclude: true, readAt: []string{"/trivy-secret.yaml"},
		proofs: []proof{{bySource, "Trivy v0.77.0 pkg/fanal/secret/scanner.go:81-101"}},
	},

	// ------------------------------------------------------------------ zizmor
	{
		tool: "zizmor", id: "config-disable", kind: configKey, format: formatYAML, files: zizmorConfig,
		label: "설정(zizmor.yml)에서 끈 검사", disables: "이 검사(audit)가 통째로 꺼져요",
		paths: []string{"rules.*.disable"},
		when:  (*node).truthy,
		deny:  neutralised, honor: active, cite: citeZizmorNeutral, readAt: zizmorConfigAt,
		proofs: []proof{
			{bySource, "zizmor v1.33.1 crates/zizmor/src/config/mod.rs:36-39 (the file names), :175-197 (AuditRuleConfig)"},
			{byExperiment, "TestZizmorHonoursWhatIsReported"},
		},
	},
	{
		tool: "zizmor", id: "config-ignore", kind: configKey, format: formatYAML, files: zizmorConfig,
		label: "설정(zizmor.yml)의 무시 위치", disables: "이 검사(audit)의 결과 가운데 적힌 파일·줄에 있는 것이 zizmor 보고서에서 사라져요",
		paths: []string{"rules.*.ignore[]"},
		deny:  neutralised, honor: active, cite: citeZizmorNeutral, readAt: zizmorConfigAt,
		proofs: []proof{
			{bySource, "zizmor v1.33.1 crates/zizmor/src/config/mod.rs:85-140 (WorkflowRule), :175-197"},
			{byExperiment, "TestZizmorHonoursWhatIsReported"},
		},
	},
	{
		tool: "zizmor", id: "config-other", kind: configRest, format: formatYAML, files: zizmorConfig,
		label: "설정(zizmor.yml)의 그 밖의 항목", disables: "검사의 정책이나 심각도를 바꾸는 설정이에요. 더 엄격하게도, 더 느슨하게도 만들 수 있어요",
		deny: neutralised, honor: active, cite: citeZizmorNeutral, readAt: zizmorConfigAt,
		proofs: []proof{{bySource, "zizmor v1.33.1 crates/zizmor/src/config/mod.rs:165-197 (RemapConfig, AuditRuleConfig.config)"}},
	},

	// ------------------------------------------------------------------ cargo-audit
	{
		tool: "cargo-audit", id: "config-ignore", kind: configKey, format: formatTOML, files: cargoAuditConfig,
		label: "설정(.cargo/audit.toml)의 무시 목록", disables: "이 권고(RUSTSEC id)를 cargo-audit 가 보고하지 않아요",
		paths: []string{"advisories.ignore[]"},
		deny:  neutralised, honor: active, cite: citeCargoAudit, despiteExclude: true, readAt: []string{".cargo/audit.toml"},
		proofs: []proof{
			{bySource, "cargo-audit v0.23.0 cargo-audit/src/config.rs:93-108 (AdvisoryConfig.ignore)"},
			{byExperiment, "TestCargoAuditHonoursWhatIsReported"},
		},
	},
	{
		tool: "cargo-audit", id: "config-filter", kind: configKey, format: formatTOML, files: cargoAuditConfig,
		label: "설정(.cargo/audit.toml)의 결과 거르기", disables: "권고의 종류·심각도·대상 플랫폼으로 결과를 거르거나 다른 권고 DB를 쓰게 해서, cargo-audit 가 보고하는 권고가 줄어요",
		paths: []string{"advisories.informational_warnings", "advisories.severity_threshold", "target.arch", "target.os", "database.path", "database.url"},
		deny:  neutralised, honor: active, cite: citeCargoAudit, despiteExclude: true, readAt: []string{".cargo/audit.toml"},
		proofs: []proof{
			{bySource, "cargo-audit v0.23.0 cargo-audit/src/config.rs:93-140 (AdvisoryConfig, DatabaseConfig) and the [target] table"},
			{byExperiment, "TestCargoAuditHonoursWhatIsReported (severity_threshold)"},
		},
	},
	{
		tool: "cargo-audit", id: "config-other", kind: configRest, format: formatTOML, files: cargoAuditConfig,
		label: "설정(.cargo/audit.toml)의 그 밖의 항목", disables: "secgate 가 뜻을 정해 두지 않은 설정이라, cargo-audit 의 결과를 줄이는지 알 수 없어요",
		// The [output] table decides how the report looks and what makes the exit code a failure.
		harmless: []string{"output"},
		deny:     neutralised, honor: active, cite: citeCargoAudit, despiteExclude: true, readAt: []string{".cargo/audit.toml"},
		proofs: []proof{{bySource, "cargo-audit v0.23.0 cargo-audit/src/config.rs:11-35 (AuditConfig, deny_unknown_fields)"}},
	},

	// ------------------------------------------------------------------ Semgrep, Checkov, CodeQL, ZAP
	{
		tool: "semgrep", id: "ignore-file", kind: entryFile, files: fileRule{tails: []string{".semgrepignore"}},
		label: "무시 파일(.semgrepignore) 항목", disables: "이 패턴에 걸리는 파일을 Semgrep 이 검사하지 않아요",
		entries: semgrepIgnoreEntries,
		proofs: []proof{
			{bySource, "Semgrep v1.190.0 src/targeting/Semgrepignore.ml:14-70"},
			{byDocs, "https://docs.semgrep.dev/ignoring-files-folders-code"},
		},
	},
	{
		tool: "checkov", id: "config-skip", kind: configKey, format: formatYAML,
		files: fileRule{tails: []string{".checkov.yaml", ".checkov.yml"}},
		label: "설정(.checkov.yaml)의 건너뛰기", disables: "적힌 검사·경로·프레임워크·패키지를 Checkov 가 건너뛰거나, 실패를 실패로 치지 않아요",
		paths: []string{"skip-check[]", "check[]", "skip-path[]", "skip-framework[]", "framework[]", "soft-fail", "soft-fail-on[]",
			"skip-cve-package[]", "baseline", "block-list-secret-scan[]"},
		when: notFalse,
		proofs: []proof{
			{bySource, "Checkov 3.4.15 checkov/common/util/config_utils.py (the file names); checkov/common/util/ext_argument_parser.py (the options a configuration file may set)"},
		},
	},
	{
		tool: "checkov", id: "config-other", kind: configRest, format: formatYAML,
		files: fileRule{tails: []string{".checkov.yaml", ".checkov.yml"}},
		label: "설정(.checkov.yaml)의 그 밖의 항목", disables: "secgate 가 뜻을 정해 두지 않은 설정이라, Checkov 의 검사 범위나 결과를 줄이는지 알 수 없어요",
		harmless: []string{"quiet", "compact", "output", "output-file-path", "output-bc-ids", "no-guide", "summary-position",
			"branch", "repo-id", "hard-fail-on"},
		proofs: []proof{{bySource, "Checkov 3.4.15 checkov/common/util/ext_argument_parser.py"}},
	},
	{
		tool: "codeql", id: "config-filter", kind: configKey, format: formatYAML, files: codeqlConfig,
		label: "설정(codeql-config.yml)의 분석 범위·쿼리 거르기", disables: "적힌 경로를 CodeQL 이 분석하지 않거나, 적힌 쿼리·기본 쿼리 묶음을 돌리지 않아요",
		paths: []string{"paths-ignore[]", "paths[]", "query-filters[]", "disable-default-queries"},
		when:  notFalse,
		proofs: []proof{
			{byDocs, "https://docs.github.com/en/code-security/code-scanning/creating-an-advanced-setup-for-code-scanning/customizing-your-advanced-setup-for-code-scanning"},
			{bySource, "github/codeql-action codeql-bundle-v2.27.7 src/config-utils.ts (paths-ignore, query-filters, disable-default-queries)"},
		},
	},
	{
		tool: "codeql", id: "config-other", kind: configRest, format: formatYAML, files: codeqlConfig,
		label: "설정(codeql-config.yml)의 그 밖의 항목", disables: "어떤 쿼리와 팩을 돌릴지 정하는 설정이에요. 분석을 줄이는지는 내용에 달려 있어요",
		harmless: []string{"name"},
		proofs: []proof{
			{byDocs, "https://docs.github.com/en/code-security/code-scanning/creating-an-advanced-setup-for-code-scanning/customizing-your-advanced-setup-for-code-scanning"},
		},
	},
	{
		tool: "zap", id: "rules-file", kind: entryFile, files: fileRule{tails: []string{".zap/*.tsv", ".zap/*.conf"}},
		label: "규칙 설정 파일(.zap/rules.tsv) 항목", disables: "이 규칙의 경고를 ZAP 기본·API·전체 검사가 무시하거나(IGNORE), 정보로만 남기거나(INFO), 적힌 주소에서는(OUTOFSCOPE) 보지 않아요",
		entries: zapRuleEntries,
		proofs: []proof{
			{bySource, "zaproxy v2.17.1 docker/zap_common.py:57 (zap_conf_lvls) and :148-176 (load_config)"},
			{byDocs, "https://www.zaproxy.org/docs/docker/baseline-scan/ ; https://github.com/zaproxy/action-baseline (rules_file_name, example .zap/rules.tsv)"},
		},
	},

	// ------------------------------------------------------------------ tools secgate does not run
	{
		tool: "snyk", id: "policy-ignore", kind: configKey, format: formatYAML, files: fileRule{tails: []string{".snyk"}},
		label: "정책 파일(.snyk)의 무시·제외", disables: "이 취약점 id(ignore) 나 이 경로(exclude)의 결과를 Snyk 이 보고하지 않아요",
		paths:  []string{"ignore.*", "exclude.*[]"},
		proofs: []proof{{byDocs, "https://docs.snyk.io/manage-risk/policies/the-.snyk-file"}},
	},
	{
		tool: "github-secret-scanning", id: "paths-ignore", kind: configKey, format: formatYAML,
		files: fileRule{tails: []string{".github/secret_scanning.yml"}},
		label: "설정(.github/secret_scanning.yml)의 제외 경로", disables: "이 경로를 GitHub 의 비밀 값 검사가 보지 않아요",
		paths:  []string{"paths-ignore[]"},
		proofs: []proof{{byDocs, "https://docs.github.com/en/code-security/secret-scanning/using-advanced-secret-scanning-and-push-protection-features/excluding-folders-and-files-from-secret-scanning"}},
	},
	{
		tool: "osv-scanner", id: "config-ignore", kind: configKey, format: formatTOML, files: fileRule{tails: []string{"osv-scanner.toml"}},
		label: "설정(osv-scanner.toml)의 무시 목록", disables: "이 취약점 id 나 이 패키지의 결과를 OSV-Scanner 가 보고하지 않아요",
		paths:  []string{"IgnoredVulns[]", "PackageOverrides[]"},
		proofs: []proof{{bySource, "osv-scanner v2.8.0 internal/config/config.go:15-18 (IgnoredVulns, PackageOverrides)"}},
	},
	{
		tool: "npm-audit", id: "nsprc", kind: configKey, format: formatYAML, files: fileRule{tails: []string{".nsprc"}},
		label: "예외 파일(.nsprc) 항목", disables: "이 권고 id 를 better-npm-audit 가 보고하지 않아요",
		paths:  []string{"*"},
		proofs: []proof{{bySource, "better-npm-audit v4.2.3 src/utils/file.ts:6-26 (readFile: YAML.parse, so the file is JSON or YAML)"}},
	},
	{
		tool: "tfsec", id: "config-exclude", kind: configKey, format: formatByName,
		files: fileRule{tails: []string{".tfsec/config.yml", ".tfsec/config.yaml", ".tfsec/config.json"}},
		label: "설정(.tfsec/config)의 제외·심각도", disables: "적힌 검사를 tfsec 이 돌리지 않거나, 심각도를 낮추거나, 낮은 심각도의 결과를 버려요",
		paths:  []string{"exclude[]", "minimum_severity", "severity_overrides.*"},
		proofs: []proof{{bySource, "tfsec v1.28.14 internal/pkg/config/config.go:16-21"}},
	},
	{
		tool: "hadolint", id: "config-ignored", kind: configKey, format: formatYAML,
		files: fileRule{tails: []string{".hadolint.yaml", ".hadolint.yml", "hadolint.yaml", "hadolint.yml"}},
		label: "설정(.hadolint.yaml)의 무시·심각도 변경", disables: "적힌 규칙을 hadolint 가 보고하지 않거나 다른 심각도로 보고해요",
		paths:  []string{"ignored[]", "override"},
		proofs: []proof{{bySource, "hadolint v2.17.0 src/Hadolint/Config/Configfile.hs:48-65 (ignored, override) and :102-104 (the file names)"}},
	},
	{
		tool: "kube-linter", id: "config-exclude", kind: configKey, format: formatYAML,
		files: fileRule{tails: []string{".kube-linter.yaml", ".kube-linter.yml"}},
		label: "설정(.kube-linter.yaml)의 제외", disables: "적힌 검사·경로를 kube-linter 가 건너뛰거나, 기본 검사를 넣지 않아요",
		paths:  []string{"checks.exclude[]", "checks.ignorePaths[]", "checks.doNotAutoAddDefaults"},
		when:   notFalse,
		proofs: []proof{{bySource, "kube-linter v0.8.3 pkg/config/config.go:18-38"}},
	},
	{
		tool: "gitguardian", id: "config-ignore", kind: configKey, format: formatYAML,
		files: fileRule{tails: []string{".gitguardian.yaml", ".gitguardian.yml"}},
		label: "설정(.gitguardian.yaml)의 무시 목록", disables: "적힌 경로·값·탐지기의 비밀 값을 ggshield 가 보고하지 않아요",
		paths:     []string{"secret.ignored_paths[]", "secret.ignored_matches[]", "secret.ignored_detectors[]", "secret.ignore_known_secrets"},
		when:      notFalse,
		sensitive: true,
		proofs: []proof{
			{bySource, "ggshield v1.57.0 ggshield/core/config/user_config.py:34-46 (SecretConfig)"},
			{byDocs, "https://docs.gitguardian.com/ggshield-docs/configuration"},
		},
	},
	{
		tool: "bandit", id: "config-skips", kind: configKey, format: formatYAML,
		files: fileRule{tails: []string{"bandit.yaml", "bandit.yml", ".bandit.yaml", ".bandit.yml"}},
		label: "설정(bandit.yaml)의 건너뛰기", disables: "적힌 검사를 Bandit 이 돌리지 않거나(skips), 적힌 것만 돌리거나(tests), 적힌 폴더를 보지 않아요",
		paths:  []string{"skips[]", "tests[]", "exclude_dirs[]"},
		proofs: []proof{{bySource, "Bandit 1.9.4 bandit/core/config.py:40-70 (the file is YAML or, with the extension .toml, the table tool.bandit)"}},
	},
	{
		tool: "bandit", id: "pyproject-skips", kind: configKey, format: formatTOML,
		files: fileRule{tails: []string{"pyproject.toml"}},
		label: "설정(pyproject.toml [tool.bandit])의 건너뛰기", disables: "적힌 검사를 Bandit 이 돌리지 않거나(skips), 적힌 것만 돌리거나(tests), 적힌 폴더를 보지 않아요",
		paths:  []string{"tool.bandit.skips[]", "tool.bandit.tests[]", "tool.bandit.exclude_dirs[]"},
		proofs: []proof{{bySource, "Bandit 1.9.4 bandit/core/config.py:46-58 (tomllib.load(f).get(\"tool\", {}).get(\"bandit\", {}))"}},
	},
	{
		tool: "cargo-deny", id: "config-ignore", kind: configKey, format: formatTOML, files: fileRule{tails: []string{"deny.toml"}},
		label: "설정(deny.toml)의 권고 무시 목록", disables: "이 권고를 cargo-deny 가 보고하지 않아요",
		paths:  []string{"advisories.ignore[]"},
		proofs: []proof{{bySource, "cargo-deny 0.22.3 src/advisories/cfg.rs:252-264"}},
	},
}

// Where secgate's providers read a file of the tree when suppressions are honoured (see readAt).
var (
	// gitleaks: ".gitleaks.toml" at the top of the repository (gitleaks.go: repo.ReadTopFile).
	gitleaksConfigAt = []string{"/.gitleaks.toml"}
	// zizmor: the first of these that exists (zizmor/stage.go: configFiles).
	zizmorConfigAt = []string{"/.github/zizmor.yml", "/.github/zizmor.yaml", "/zizmor.yml", "/zizmor.yaml"}
)

var (
	// zizmorConfig: the names zizmor looks for. A file of that name among the workflows is a workflow.
	zizmorConfig = fileRule{
		tails:  []string{"zizmor.yml", "zizmor.yaml"},
		except: []string{".github/workflows/zizmor.yml", ".github/workflows/zizmor.yaml"},
	}
	// cargoAuditConfig: ".cargo/audit.toml" beside where cargo-audit runs, "audit.toml" in CARGO_HOME.
	cargoAuditConfig = fileRule{tails: []string{"audit.toml"}}
	// codeqlConfig: the file is named in a workflow and may be called anything; these are the folder and the
	// name GitHub's documentation uses.
	codeqlConfig = fileRule{tails: []string{".github/codeql/*.yml", ".github/codeql/*.yaml", "codeql-config.yml", "codeql-config.yaml"}}
)

// notFalse is the condition of a setting that switches something off unless it says "no" or nothing:
// "soft-fail: false" is no suppression, and neither is a key without a value.
func notFalse(n *node) bool { return n.kind != scalarNode || !isFalse(n) }

// isFalse reports whether a scalar says "no", or nothing.
func isFalse(n *node) bool {
	switch strings.ToLower(n.text) {
	case "false", "no", "off", "n", "0", "", "null", "~":
		return !n.str
	}
	return false
}

// eachLine calls visit for every line of text with its number, the line end taken off.
func eachLine(text string, visit func(number int, line string)) {
	for number := 1; ; number++ {
		line, rest, more := strings.Cut(text, "\n")
		visit(number, strings.TrimSuffix(line, "\r"))
		if !more {
			return
		}
		text = rest
	}
}

// plainEntries reads a list in which every line that is not empty and does not start with "#" is an entry:
// the rule of gitleaks for ".gitleaksignore", which stores such a line even when it is no valid fingerprint.
func plainEntries(text string) []entry {
	var out []entry
	eachLine(text, func(number int, line string) {
		line = strings.TrimSpace(line)
		if line != "" && !strings.HasPrefix(line, "#") {
			out = append(out, entry{line: number, text: line})
		}
	})
	return out
}

// trivyIgnoreEntries reads ".trivyignore" the way Trivy does: the first word of a line is the id, further
// words may give an expiry date. Trivy drops an entry whose date it cannot read and one whose date has
// passed; both are reported here all the same — the first is one edit away from taking effect, and what the
// second means depends on the day.
func trivyIgnoreEntries(text string) []entry {
	var out []entry
	eachLine(text, func(number int, line string) {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			return
		}
		out = append(out, entry{line: number, text: line, rules: strings.Fields(line)[0]})
	})
	return out
}

// semgrepIgnoreEntries reads ".semgrepignore": patterns in the syntax of .gitignore, and ":include" lines
// that pull in another file. A pattern that starts with "!" takes files back in and is no suppression.
func semgrepIgnoreEntries(text string) []entry {
	var out []entry
	eachLine(text, func(number int, line string) {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "!") {
			return
		}
		out = append(out, entry{line: number, text: line})
	})
	return out
}

// zapRuleEntries reads the rule file of ZAP's packaged scans: "<rule ids><TAB><level><TAB>…". The scans
// report every alert as a warning unless told otherwise, so a line that says WARN or FAIL hides nothing; any
// other level (IGNORE, INFO, PASS, OUTOFSCOPE) does, and so might a line the scans cannot read.
func zapRuleEntries(text string) []entry {
	var out []entry
	eachLine(text, func(number int, line string) {
		if strings.HasPrefix(line, "#") || strings.TrimSpace(line) == "" {
			return
		}
		fields := strings.Split(line, "\t")
		if len(fields) >= 2 {
			switch fields[1] {
			case "WARN", "FAIL":
				return
			}
			out = append(out, entry{line: number, text: line, rules: fields[0] + " " + fields[1]})
			return
		}
		out = append(out, entry{line: number, text: line})
	})
	return out
}
