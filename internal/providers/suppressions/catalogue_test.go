package suppressions

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"

	"github.com/seraphicness/secgate/internal/core"
	"github.com/seraphicness/secgate/internal/trivyx"
)

// examineText examines the content of one file the way a run does, without a tree around it.
func examineText(t testing.TB, rel, content string, honor, excluded bool) []core.Finding {
	t.Helper()
	s := newScan(nil, core.NewResult(ID, core.StageSource), theCatalogue, honor)
	if err := s.examine(rel, strings.ToLower(rel), excluded, []byte(content)); err != nil {
		t.Fatal(err)
	}
	return s.res.Findings
}

// withID returns the findings that carry an id.
func withID(findings []core.Finding, id string) []core.Finding {
	var out []core.Finding
	for _, f := range findings {
		if f.ID == id {
			out = append(out, f)
		}
	}
	return out
}

// proving holds the cases of one catalogue entry: content in which the mechanism must be reported, and
// content — as close to it as the tool's rule allows — in which it must not.
type proving struct {
	// file is where the content lies.
	file  string
	catch []string
	miss  []string
	// elsewhere are files in which the first catch must not be reported, because the tool does not read
	// a file of that kind or name.
	elsewhere []string
}

const anyFile = "notes/readme.txt"

var provings = map[string]proving{
	"suppression.gitleaks.inline-allow": {
		file:  anyFile,
		catch: []string{`key = "x" # gitleaks:allow`, `gitleaks:allow`, `#xgitleaks:allowx`},
		miss:  []string{`# GITLEAKS:ALLOW`, `# gitleaks: allow`, `# gitleaks-allow`, `# gitleaks:allo`},
	},
	"suppression.trivy.inline-ignore": {
		file: anyFile,
		catch: []string{`#trivy:ignore:AVD-DS-0002`, `# trivy:ignore:*`, `# trivy:exp:2099-01-01:ignore:AVD-DS-0002`,
			`resource "a" "b" { // trivy:ignore:aws-s3-enable-versioning[bucket=x]`, `USER root /*trivy:ignore:DS002`},
		miss: []string{`# TRIVY:IGNORE:AVD-DS-0002`, `# trivy: ignore:AVD-DS-0002`, "# see\ttrivy:ignore:AVD-DS-0002",
			`# trivy:ignore:`, `# trivy:ignore`, `# trivy:exp:2099-01-01`, `# xtrivy:ignore:AVD-DS-0002`, `# trivy:ignore:[a=b]`},
	},
	"suppression.trivy.tfsec-ignore": {
		file:  anyFile,
		catch: []string{`# tfsec:ignore:AVD-DS-0002`, `//tfsec:ignore:aws-s3-enable-versioning`},
		miss:  []string{`# tfsec: ignore:x`, `# TFSEC:ignore:x`, `# tfsec:ignore:`},
	},
	"suppression.zizmor.inline-ignore": {
		file:  anyFile,
		catch: []string{`run: x # zizmor: ignore[template-injection]`, `# x # zizmor: ignore[other, template-injection] because`},
		miss: []string{`# zizmor: ignore[template-injection]trailing`, `#zizmor: ignore[template-injection]`,
			`# ZIZMOR: IGNORE[template-injection]`, `# zizmor: ignore[]`, `# zizmor:ignore[template-injection]`},
	},
	"suppression.semgrep.inline-nosemgrep": {
		file:  anyFile,
		catch: []string{`x = eval(y)  # nosemgrep`, `// nosemgrep: rule-id-1, rule-id-2`, `# NoSem`, `eval(x) # nosem: a.b.c`, `#nosemgrep`, `nosemgrep`, `// NOſEMGREP`},
		miss:  []string{`x=1 #nosemgrep`, `xnosemgrep`, `# no semgrep`, `# nose`},
	},
	"suppression.checkov.inline-skip": {
		file:  anyFile,
		catch: []string{`#checkov:skip=CKV_AWS_20:reason`, `# bridgecrew:skip=BC_AWS_1`, `// cortex:skip=CKV2_X_1`, `# checkov:skip= CKV_AWS_1`},
		miss:  []string{`# checkov:skip CKV_AWS_20`, `# CHECKOV:SKIP=CKV_AWS_20`, `# checkov: skip=CKV_AWS_20`},
	},
	"suppression.checkov.annotation-skip": {
		file:  anyFile,
		catch: []string{`    checkov.io/skip1: CKV_K8S_20=reason`, `bridgecrew.io/skip: x`, `"cortex.io/skip2": "CKV_K8S_1"`},
		miss:  []string{`checkov.io/other: x`, `checkov.io skip`, `Checkov.IO/Skip1: x`},
	},
	"suppression.checkov.metadata-skip": {
		file: anyFile,
		catch: []string{"Metadata:\n  checkov:\n    skip:\n      - id: CKV_AWS_18\n", `"Metadata": {"checkov": {"skip": [{"id": "CKV_AWS_18"}]}}`,
			"    bridgecrew:\n      skip:\n        - id: x\n"},
		miss: []string{"checkov:\n  other: 1\n", `# checkov is a tool; skip: nothing`, "xcheckov:\n  skip:\n"},
	},
	"suppression.codeql.inline-suppression": {
		file:  anyFile,
		catch: []string{`x = y // lgtm`, `# lgtm[py/sql-injection]`, `// codeql[js/xss]`, `/* LGTM */`, `-- lgtm`, `x // CodeQL [ java/x ]`},
		miss:  []string{`// lgtmx`, `lgtm is fine`, `// see codeql docs`, `// xlgtm[a]`, `// lgtm_ok`},
	},
	"suppression.gosec.inline-nosec": {
		file:      "cmd/main.go",
		catch:     []string{`x := y // #nosec G101`, `//gosec:disable G101`, `/* #nosec */`, `//gosec:disable`},
		miss:      []string{`// nosec`, `// gosec:disable G101`, `// # nosec`, `//gosec:disabled`},
		elsewhere: []string{anyFile, "main.py"},
	},
	"suppression.bandit.inline-nosec": {
		file:      "app/run.py",
		catch:     []string{`x = 1  # nosec`, `#nosec B101`, `# nosec: B602, B607`},
		miss:      []string{`# no sec`, `nosec`, `# NOSEC`},
		elsewhere: []string{anyFile, "main.go"},
	},
	"suppression.ruff.inline-noqa": {
		file:      "app/run.py",
		catch:     []string{`assert x  # noqa: S101`, `# NOQA:S608,E501`, `x = 1  # noqa: E501, S105`},
		miss:      []string{`# noqa`, `# noqa: E501`, `# noqa:`, `# noqa: SIM101`, `noqa: S101`},
		elsewhere: []string{anyFile},
	},
	"suppression.ruff.file-noqa": {
		file:      "app/run.py",
		catch:     []string{`# flake8: noqa`, `# ruff: noqa`, `# ruff: noqa: S101`, `# flake8=noqa`, `# RUFF: NOQA`},
		miss:      []string{`# ruff: noqa: E501`, `# flake9: noqa`, `# noqa`, `ruff: noqa`},
		elsewhere: []string{anyFile},
	},
	"suppression.eslint.inline-disable": {
		file: "web/app.js",
		catch: []string{`/* eslint-disable */`, `/* eslint-disable security/detect-object-injection */`, `// eslint-disable-next-line no-eval`,
			`// eslint-disable-line security/detect-non-literal-regexp -- reviewed`, `<!-- eslint-disable -->`, `/* eslint-disable no-console, no-eval */`},
		miss: []string{`// eslint-disable-next-line`, `// eslint-disable-line no-console`, `/* eslint-disable no-console */`, `// eslint-enable`,
			`// eslint-disable-next-line no-console -- no-eval is fine`, `eslint-disable`, `/* eslint-disablex */`},
		elsewhere: []string{anyFile, "app.py"},
	},
	"suppression.sonar.inline-nosonar": {
		file:  anyFile,
		catch: []string{`int x = 1; // NOSONAR`, `# nosonar`, `// NOſONAR`},
		miss:  []string{`// NO SONAR`, `// sonar`, `// nosona`},
	},
	"suppression.spotbugs.suppress-annotation": {
		file: "src/A.java",
		catch: []string{`@SuppressFBWarnings("SQL_INJECTION")`, `@edu.umd.cs.findbugs.annotations.SuppressFBWarnings(value = {"A", "B"}, justification = "x")`,
			`@SuppressFBWarnings`},
		miss:      []string{`@SuppressWarnings("unchecked")`, `// SuppressFBWarnings`, `@SuppressFBWarningsX`},
		elsewhere: []string{anyFile},
	},
	"suppression.detect-secrets.inline-allowlist": {
		file:  anyFile,
		catch: []string{`key = "x"  # pragma: allowlist secret`, `// pragma: whitelist secret`, `# pragma: allowlist nextline secret`, `# pragma:allowlist-secret`},
		miss:  []string{`# pragma: allow secret`, `# allowlist secret`, `# pragma: no cover`, `# pragma: whitelist nextline secret`},
	},
	"suppression.kics.inline-command": {
		file:  anyFile,
		catch: []string{`# kics-scan ignore-line`, `// kics-scan ignore-block`, `# kics-scan disable=abc123`, `#kics-scan ignore`},
		miss:  []string{`# kics scan ignore`, `xkics-scan ignore`, `# kics-scanner ignore`},
	},
	"suppression.terrascan.inline-skip": {
		file:  anyFile,
		catch: []string{`#ts:skip=AWS.S3Bucket.DS.High.1043 reason`, `#ts:skip=AC_AWS_0207`},
		miss:  []string{`# ts:skip=AC_AWS_0207`, `#ts:skip=`, `#ts:skip=foo`, `#TS:SKIP=AC_AWS_0207`},
	},
	"suppression.terrascan.annotation-skip": {
		file:  anyFile,
		catch: []string{`runterrascan.io/skip: "[{\"rule\": \"AC_K8S_0001\"}]"`},
		miss:  []string{`runterrascan.io/other: x`, `terrascan.io/skip: x`},
	},
	"suppression.hadolint.inline-ignore": {
		file:  anyFile,
		catch: []string{`# hadolint ignore=DL3008`, `# hadolint global ignore=DL3008,DL3009`, `#hadolint ignore = DL3006`},
		miss:  []string{`# hadolint shell=bash`, `# hadolintignore=DL3008`, `hadolint ignore=DL3008`, `# hadolint ignore=`},
	},
	"suppression.kube-linter.annotation-ignore": {
		file:  anyFile,
		catch: []string{`ignore-check.kube-linter.io/run-as-non-root: "reason"`, `kube-linter.io/ignore-all: "x"`},
		miss:  []string{`kube-linter.io/other: x`, `ignore-check.kube-linter.io/: x`},
	},
	"suppression.trufflehog.inline-ignore": {
		file:  anyFile,
		catch: []string{`token = "x" # trufflehog:ignore`},
		miss:  []string{`# trufflehog: ignore`, `# TRUFFLEHOG:IGNORE`},
	},

	"suppression.gitleaks.ignore-file": {
		file:      ".gitleaksignore",
		catch:     []string{"a.txt:generic-api-key:1\n", "# c\n\nnot-a-fingerprint\n"},
		miss:      []string{"# only a comment\n\n", ""},
		elsewhere: []string{"gitleaksignore", ".gitleaksignore.bak"},
	},
	"suppression.gitleaks.config-allowlist": {
		file: ".gitleaks.toml",
		catch: []string{"[extend]\nuseDefault = true\n[allowlist]\npaths = ['''x''']\n", "[extend]\nuseDefault = true\n[[allowlists]]\nregexes = ['''abc''']\n",
			"[extend]\nuseDefault=true\n[[rules]]\nid = \"x\"\nregex = '''y'''\n[[rules.allowlists]]\nstopwords = [\"a\"]\n", "[AllowList]\npaths=['a']\n"},
		miss: []string{"[extend]\nuseDefault = true\n", "title = \"x\"\n[extend]\nuseDefault = true\n"},
	},
	"suppression.gitleaks.config-disabled-rules": {
		file:  ".gitleaks.toml",
		catch: []string{"[extend]\nuseDefault = true\ndisabledRules = [\"generic-api-key\"]\n"},
		miss:  []string{"[extend]\nuseDefault = true\n", "[extend]\nuseDefault = true\ndisabledRules = []\n"},
	},
	"suppression.gitleaks.config-default-rules-off": {
		file:  ".gitleaks.toml",
		catch: []string{"title = \"x\"\n", "[extend]\nuseDefault = false\n", ""},
		miss:  []string{"[extend]\nuseDefault = true\n", "[Extend]\nUseDefault = true\n"},
	},
	"suppression.gitleaks.config-rule": {
		file:  ".gitleaks.toml",
		catch: []string{"[extend]\nuseDefault = true\n[[rules]]\nid = \"generic-api-key\"\nregex = '''never'''\n"},
		miss:  []string{"[extend]\nuseDefault = true\n"},
	},
	"suppression.gitleaks.config-other": {
		file:  ".gitleaks.toml",
		catch: []string{"[extend]\nuseDefault = true\npath = \"other.toml\"\n", "unknownKey = 1\n[extend]\nuseDefault = true\n"},
		miss:  []string{"title = \"t\"\ndescription = \"d\"\n[extend]\nuseDefault = true\n"},
	},
	"suppression.trivy.ignore-file": {
		file:      ".trivyignore",
		catch:     []string{"CVE-2024-0001\n", "AVD-DS-0002 exp:2020-01-01\n"},
		miss:      []string{"# CVE-2024-0001\n", "\n\n"},
		elsewhere: []string{"trivyignore.txt"},
	},
	"suppression.trivy.ignore-yaml": {
		file:  ".trivyignore.yaml",
		catch: []string{"misconfigurations:\n  - id: AVD-DS-0002\n", "vulnerabilities:\n  - id: CVE-2024-0001\n    paths: [\"a\"]\n"},
		miss:  []string{"vulnerabilities: []\n", ""},
	},
	"suppression.trivy.config-filter": {
		file:  "trivy.yaml",
		catch: []string{"severity:\n  - CRITICAL\n", "scan:\n  skip-dirs:\n    - src\n", "vulnerability:\n  ignore-unfixed: true\n"},
		miss:  []string{"format: json\n", "", "vulnerability:\n  ignore-unfixed: false\n", "Severity:\n  - CRITICAL\n"},
	},
	"suppression.trivy.config-other": {
		file:  "trivy.yaml",
		catch: []string{"db:\n  repository: registry.invalid/db\n"},
		miss:  []string{"format: json\nquiet: true\n", "severity: [HIGH]\n"},
	},
	"suppression.trivy.secret-config": {
		file:  "trivy-secret.yaml",
		catch: []string{"disable-rules:\n  - github-pat\n", "allow-rules:\n  - id: x\n    path: sub/.*\n", "enable-builtin-rules:\n  - aws-access-key-id\n"},
		miss:  []string{"disable-allow-rules:\n  - markdown\n", "disable-rules: []\n"},
	},
	"suppression.trivy.secret-config-other": {
		file:  "trivy-secret.yaml",
		catch: []string{"unknown-key: 1\n"},
		miss:  []string{"disable-allow-rules: [x]\n", "disable-rules: [x]\n"},
	},
	"suppression.zizmor.config-disable": {
		file:      "zizmor.yml",
		catch:     []string{"rules:\n  template-injection:\n    disable: true\n"},
		miss:      []string{"rules:\n  template-injection:\n    disable: false\n", "rules: {}\n"},
		elsewhere: []string{".github/workflows/zizmor.yml"},
	},
	"suppression.zizmor.config-ignore": {
		file:  ".github/zizmor.yml",
		catch: []string{"rules:\n  template-injection:\n    ignore:\n      - a.yml:10\n"},
		miss:  []string{"rules:\n  template-injection:\n    ignore: []\n"},
	},
	"suppression.zizmor.config-other": {
		file:  "zizmor.yaml",
		catch: []string{"rules:\n  unpinned-uses:\n    config:\n      policies:\n        \"*\": ref-pin\n"},
		miss:  []string{"rules:\n  template-injection:\n    disable: false\n", ""},
	},
	"suppression.cargo-audit.config-ignore": {
		file:  ".cargo/audit.toml",
		catch: []string{"[advisories]\nignore = [\"RUSTSEC-2099-0001\"]\n"},
		miss:  []string{"[advisories]\nignore = []\n"},
	},
	"suppression.cargo-audit.config-filter": {
		file:  ".cargo/audit.toml",
		catch: []string{"[advisories]\nseverity_threshold = \"high\"\n", "[target]\nos = \"linux\"\n", "[database]\nurl = \"https://registry.invalid/db\"\n"},
		miss:  []string{"[output]\nquiet = true\n"},
	},
	"suppression.cargo-audit.config-other": {
		file:  ".cargo/audit.toml",
		catch: []string{"[yanked]\nenabled = false\n", "[database]\nfetch = false\n"},
		miss:  []string{"[output]\nformat = \"json\"\n"},
	},
	"suppression.semgrep.ignore-file": {
		file:  ".semgrepignore",
		catch: []string{"tests/\n", ":include .gitignore\n"},
		miss:  []string{"# comment\n", "!keep.py\n"},
	},
	"suppression.checkov.config-skip": {
		file:  ".checkov.yaml",
		catch: []string{"skip-check:\n  - CKV_AWS_20\n", "soft-fail: true\n", "framework: [terraform]\n"},
		miss:  []string{"quiet: true\n", "soft-fail: false\n", "skip-check:\n"},
	},
	"suppression.checkov.config-other": {
		file:  ".checkov.yml",
		catch: []string{"external-checks-dir: [x]\n", "directory:\n  - src\n", "file: [main.tf]\n"},
		miss:  []string{"quiet: true\ncompact: true\n", "hard-fail-on: [HIGH]\n"},
	},
	"suppression.codeql.config-filter": {
		file:  ".github/codeql/codeql-config.yml",
		catch: []string{"paths-ignore:\n  - tests\n", "query-filters:\n  - exclude:\n      id: js/xss\n", "disable-default-queries: true\n"},
		miss:  []string{"name: x\n", "disable-default-queries: false\n"},
	},
	"suppression.codeql.config-other": {
		file:  "codeql-config.yaml",
		catch: []string{"queries:\n  - uses: security-extended\n"},
		miss:  []string{"name: x\n"},
	},
	"suppression.zap.rules-file": {
		file:      ".zap/rules.tsv",
		catch:     []string{"10020\tIGNORE\t(x)\n", "10021\tINFO\n", "10098\tOUTOFSCOPE\thttp://site.invalid/.*\n", "garbage line\n"},
		miss:      []string{"# c\n10020\tWARN\t(x)\n10021\tFAIL\n", "\n"},
		elsewhere: []string{"rules.tsv"},
	},
	"suppression.snyk.policy-ignore": {
		file:  ".snyk",
		catch: []string{"version: v1.25.0\nignore:\n  SNYK-JS-X-1:\n    - '*':\n        reason: none\n", "exclude:\n  global:\n    - tests/**\n"},
		miss:  []string{"version: v1.25.0\nignore: {}\npatch: {}\n"},
	},
	"suppression.github-secret-scanning.paths-ignore": {
		file:  ".github/secret_scanning.yml",
		catch: []string{"paths-ignore:\n  - \"docs/**\"\n"},
		miss:  []string{"paths-ignore: []\n"},
	},
	"suppression.osv-scanner.config-ignore": {
		file:  "osv-scanner.toml",
		catch: []string{"[[IgnoredVulns]]\nid = \"GHSA-xxxx-xxxx-xxxx\"\nreason = \"r\"\n", "[[PackageOverrides]]\nname = \"lib\"\nignore = true\n"},
		miss:  []string{"GoVersionOverride = \"1.20\"\n"},
	},
	"suppression.npm-audit.nsprc": {
		file:  ".nsprc",
		catch: []string{`{"1064843": {"active": true, "notes": "x"}}`, "1064843:\n  active: true\n  notes: x\n"},
		miss:  []string{`{}`},
	},
	"suppression.tfsec.config-exclude": {
		file:  ".tfsec/config.yml",
		catch: []string{"exclude:\n  - aws-s3-enable-versioning\n", "minimum_severity: HIGH\n"},
		miss:  []string{"include:\n  - x\n"},
	},
	"suppression.hadolint.config-ignored": {
		file:  ".hadolint.yaml",
		catch: []string{"ignored:\n  - DL3008\n", "override:\n  info:\n    - DL3008\n"},
		miss:  []string{"trustedRegistries:\n  - registry.invalid\n"},
	},
	"suppression.kube-linter.config-exclude": {
		file:  ".kube-linter.yaml",
		catch: []string{"checks:\n  exclude:\n    - run-as-non-root\n", "checks:\n  doNotAutoAddDefaults: true\n"},
		miss:  []string{"checks:\n  doNotAutoAddDefaults: false\n  include:\n    - x\n"},
	},
	"suppression.gitguardian.config-ignore": {
		file:  ".gitguardian.yaml",
		catch: []string{"version: 2\nsecret:\n  ignored_paths:\n    - tests/**\n", "secret:\n  ignored_matches:\n    - name: x\n      match: abc\n"},
		miss:  []string{"version: 2\nsecret:\n  show_secrets: false\n"},
	},
	"suppression.bandit.config-skips": {
		file:  "bandit.yaml",
		catch: []string{"skips: ['B101']\n", "exclude_dirs: ['tests']\n"},
		miss:  []string{"assert_used:\n  skips: ['*_test.py']\n"},
	},
	"suppression.bandit.pyproject-skips": {
		file:  "pyproject.toml",
		catch: []string{"[tool.bandit]\nskips = [\"B101\"]\n"},
		miss:  []string{"[tool.black]\nline-length = 88\n"},
	},
	"suppression.cargo-deny.config-ignore": {
		file:  "deny.toml",
		catch: []string{"[advisories]\nignore = [\"RUSTSEC-2099-0001\"]\n", "[advisories]\nignore = [{ id = \"RUSTSEC-2099-0001\", reason = \"r\" }]\n"},
		miss:  []string{"[advisories]\nyanked = \"deny\"\n"},
	},
}

var findingIDPattern = regexp.MustCompile(`^suppression\.[a-z][a-z0-9]*(-[a-z0-9]+)*\.[a-z][a-z0-9]*(-[a-z0-9]+)*$`)

// TestEveryMechanismIsProven holds every catalogue entry to its cases: content it must report and content,
// one step away, it must not. An entry without cases fails here, so a mechanism cannot be added unproven.
// TestLineEndsDoNotChangeWhatIsFound: a file checked out with other line ends holds the same suppressions
// with the same identity. Otherwise an ignore rule written on one machine would not match on another.
func TestLineEndsDoNotChangeWhatIsFound(t *testing.T) {
	list := func(findings []core.Finding) []string {
		out := make([]string, 0, len(findings))
		for _, f := range findings {
			out = append(out, strings.Join([]string{f.ID, f.Location.String(), string(f.Severity), f.Anchor, f.Title, f.Evidence}, " | "))
		}
		return out
	}
	for id, p := range provings {
		compared := 0
		for _, content := range p.catch {
			if strings.Contains(content, "\r") {
				continue
			}
			// A last line without an end is given one, so that every line of every content ends both ways.
			if !strings.HasSuffix(content, "\n") {
				content += "\n"
			}
			unix := list(examineText(t, p.file, content, false, false))
			dos := list(examineText(t, p.file, strings.ReplaceAll(content, "\n", "\r\n"), false, false))
			if len(withID(examineText(t, p.file, content, false, false), id)) == 0 || strings.Join(unix, "\n") != strings.Join(dos, "\n") {
				t.Errorf("%s: %q is read differently with other line ends:\n%s\n--\n%s", id, content, strings.Join(unix, "\n"), strings.Join(dos, "\n"))
			}
			compared++
		}
		if compared == 0 {
			t.Errorf("%s: no content to compare", id)
		}
	}
}

func TestEveryMechanismIsProven(t *testing.T) {
	known := map[string]bool{}
	for _, m := range theCatalogue.all {
		id := m.findingID()
		known[id] = true
		p, ok := provings[id]
		if !ok || len(p.catch) == 0 || len(p.miss) == 0 {
			t.Errorf("%s: the catalogue entry has no must-catch and must-not-catch cases", id)
			continue
		}
		if !findingIDPattern.MatchString(id) {
			t.Errorf("%s: malformed finding id", id)
		}
		for _, content := range p.catch {
			found := withID(examineText(t, p.file, content, false, false), id)
			if len(found) == 0 {
				t.Errorf("%s: not reported in %s for %q", id, p.file, content)
				continue
			}
			for _, f := range found {
				wellFormed(t, f, content)
				// A rule that is wider than the tool's says so in the confidence of what it finds.
				if (f.Confidence == "medium") != (m.superset != "") || f.Confidence == "" {
					t.Errorf("%s: confidence %q for a rule that is %q", id, f.Confidence, m.superset)
				}
			}
		}
		for _, content := range p.miss {
			if found := withID(examineText(t, p.file, content, false, false), id); len(found) != 0 {
				t.Errorf("%s: reported in %s for %q, which the tool's rule does not accept (evidence %q)", id, p.file, content, found[0].Evidence)
			}
		}
		for _, file := range p.elsewhere {
			if found := withID(examineText(t, file, p.catch[0], false, false), id); len(found) != 0 {
				t.Errorf("%s: reported in %s, a file the tool does not read", id, file)
			}
		}
	}
	for id := range provings {
		if !known[id] {
			t.Errorf("%s: cases for a mechanism the catalogue does not have", id)
		}
	}
}

// wellFormed checks what every finding of a suppression must be.
func wellFormed(t *testing.T, f core.Finding, content string) {
	t.Helper()
	g := f
	if err := g.Normalize(); err != nil {
		t.Errorf("%s: %v", f.ID, err)
	}
	switch {
	case f.Provider != ID || f.Check != Check.ID || f.Kind != core.KindConfig:
		t.Errorf("%s: provider %q, check %q, kind %q", f.ID, f.Provider, f.Check, f.Kind)
	case f.Severity != core.SeverityLow && f.Severity != core.SeverityMedium:
		t.Errorf("%s: severity %q", f.ID, f.Severity)
	case f.Location.Path == "" || f.Location.Line < 1 || f.Location.Line > strings.Count(content, "\n")+1:
		t.Errorf("%s: location %+v for %q", f.ID, f.Location, content)
	case f.Anchor == "" || f.Evidence == "" || f.Remediation == "" || f.Description == "":
		t.Errorf("%s: anchor, evidence, description and remediation are all required: %+v", f.ID, f)
	case !strings.Contains(f.Remediation, "policy.ignore") || !strings.Contains(f.Remediation, f.ID):
		t.Errorf("%s: the remediation must name policy.ignore and the id: %q", f.ID, f.Remediation)
	case !shown(f.Evidence) || !shown(f.Title):
		t.Errorf("%s: text that is not fit to be shown: title %q, evidence %q", f.ID, f.Title, f.Evidence)
	}
}

// shown reports whether text is what clean lets through: valid UTF-8 on one line without characters that
// are not printed.
func shown(text string) bool {
	if !utf8.ValidString(text) {
		return false
	}
	for _, r := range text {
		if r != ' ' && r != utf8.RuneError && !unicode.IsPrint(r) {
			return false
		}
	}
	return true
}

// TestCatalogueEntriesAreComplete checks what an entry has to say besides its rule.
func TestCatalogueEntriesAreComplete(t *testing.T) {
	experiments, err := os.ReadFile("integration_test.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range theCatalogue.all {
		id := m.findingID()
		tl := theCatalogue.tools[m.tool]
		for _, p := range m.proofs {
			switch p.kind {
			case byExperiment:
				name, _, _ := strings.Cut(p.ref, " ")
				if !strings.Contains(string(experiments), "func "+name+"(") {
					t.Errorf("%s: the experiment %s it names does not exist", id, name)
				}
				if tl.run != wrapped {
					t.Errorf("%s: an experiment is claimed for a tool that is not among the pinned ones", id)
				}
			case bySource, byDocs, byReasoning:
			default:
				t.Errorf("%s: unknown kind of evidence %q", id, p.kind)
			}
		}
		if strings.HasSuffix(m.disables, ".") || !strings.HasSuffix(m.disables, "요") {
			t.Errorf("%s: \"disables\" is a Korean sentence without its full stop: %q", id, m.disables)
		}
		if m.kind == configRest {
			// A catch-all exists so that nothing passes unseen; it must not be bound to a condition.
			if m.when != nil || len(m.paths) != 0 {
				t.Errorf("%s: a catch-all entry takes no paths and no condition", id)
			}
		}
	}
	// Every configuration of a tool secgate runs or will run has a catch-all.
	for _, m := range theCatalogue.all {
		if m.kind != configKey || theCatalogue.tools[m.tool].run == notRun {
			continue
		}
		for _, tail := range m.files.tails {
			caught := false
			for _, other := range theCatalogue.all {
				if other.kind == configRest && other.tool == m.tool && other.files.match(tail, nil) {
					caught = true
				}
			}
			// ".trivyignore.yaml" is a list of exceptions in YAML, not a configuration: all its keys are named.
			if !caught && m.findingID() != "suppression.trivy.ignore-yaml" {
				t.Errorf("%s: no catch-all entry covers %s", m.findingID(), tail)
			}
		}
	}
}

// TestCitationsStillHold reads the code of the other packages that catalogue entries rest on when they say
// that secgate takes a mechanism out of effect.
func TestCitationsStillHold(t *testing.T) {
	root := filepath.Join("..", "..", "..")
	files := map[string]string{}
	cited := 0
	for _, m := range theCatalogue.all {
		if theCatalogue.tools[m.tool].run != wrapped {
			continue
		}
		cited++
		content, ok := files[m.cite.file]
		if !ok {
			data, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(m.cite.file)))
			if err != nil {
				t.Errorf("%s: %v", m.findingID(), err)
				continue
			}
			content = string(data)
			files[m.cite.file] = content
		}
		if !strings.Contains(content, m.cite.text) {
			t.Errorf("%s says %s takes it out of effect, but that file no longer holds %q", m.findingID(), m.cite.file, m.cite.text)
		}
		if !strings.HasPrefix(m.cite.file, "internal/providers/"+strings.ReplaceAll(m.tool, "-", "")+"/") {
			t.Errorf("%s: cites %s, which is not the provider of %s", m.findingID(), m.cite.file, m.tool)
		}
	}
	if cited == 0 {
		t.Fatal("no entry of a wrapped tool: the test checks nothing")
	}
}

// TestSeverityTable pins the table of the package documentation.
func TestSeverityTable(t *testing.T) {
	for _, c := range []struct {
		run  runState
		eff  effect
		want core.Severity
	}{
		{wrapped, active, core.SeverityMedium},
		{wrapped, unknownEffect, core.SeverityMedium},
		{wrapped, neutralised, core.SeverityLow},
		{wrapped, notRead, core.SeverityLow},
		{planned, unknownEffect, core.SeverityMedium},
		{notRun, unknownEffect, core.SeverityLow},
	} {
		if got := severityOf(c.run, c.eff); got != c.want {
			t.Errorf("severityOf(%v, %v) = %s, want %s", c.run, c.eff, got, c.want)
		}
	}
}

// severities returns the severity of the first finding with id in both modes of policy.suppressions.
func severities(t *testing.T, file, content, id string) (deny, honor core.Severity) {
	t.Helper()
	d := withID(examineText(t, file, content, false, false), id)
	h := withID(examineText(t, file, content, true, false), id)
	if len(d) == 0 || len(h) == 0 {
		t.Fatalf("%s is not reported in %s", id, file)
	}
	return d[0].Severity, h[0].Severity
}

// TestSeverityFollowsTheModeAndThePlace runs the table against the catalogue as it is.
func TestSeverityFollowsTheModeAndThePlace(t *testing.T) {
	low, medium := core.SeverityLow, core.SeverityMedium
	for _, c := range []struct {
		file, content, id string
		deny, honor       core.Severity
	}{
		// A tool secgate runs: out of effect by default, in effect when honoured.
		{"a.txt", "x # gitleaks:allow", "suppression.gitleaks.inline-allow", low, medium},
		{"Dockerfile", "# trivy:ignore:AVD-DS-0002", "suppression.trivy.inline-ignore", low, medium},
		{".github/workflows/a.yml", "# zizmor: ignore[template-injection]", "suppression.zizmor.inline-ignore", low, medium},
		{".trivyignore", "CVE-2024-0001\n", "suppression.trivy.ignore-file", low, medium},
		{".gitleaksignore", "a:b:1\n", "suppression.gitleaks.ignore-file", low, medium},
		{".cargo/audit.toml", "[advisories]\nignore = [\"RUSTSEC-2099-0001\"]\n", "suppression.cargo-audit.config-ignore", low, medium},
		{"sub/.cargo/audit.toml", "[advisories]\nignore = [\"RUSTSEC-2099-0001\"]\n", "suppression.cargo-audit.config-ignore", low, medium},
		{".github/zizmor.yml", "rules:\n  x:\n    disable: true\n", "suppression.zizmor.config-disable", low, medium},
		// The same files where the provider does not read them: no effect on secgate in either mode.
		{"sub/.trivyignore", "CVE-2024-0001\n", "suppression.trivy.ignore-file", low, low},
		{"sub/.gitleaksignore", "a:b:1\n", "suppression.gitleaks.ignore-file", low, low},
		{"sub/trivy-secret.yaml", "disable-rules: [x]\n", "suppression.trivy.secret-config", low, low},
		{"audit.toml", "[advisories]\nignore = [\"RUSTSEC-2099-0001\"]\n", "suppression.cargo-audit.config-ignore", low, low},
		{"sub/zizmor.yml", "rules:\n  x:\n    disable: true\n", "suppression.zizmor.config-disable", low, low},
		// trivy.yaml is never given to Trivy.
		{"trivy.yaml", "severity: [CRITICAL]\n", "suppression.trivy.config-filter", low, low},
		// A tool the design plans a provider for: nothing is known to stop the marker.
		{"a.py", "x = 1 # nosemgrep", "suppression.semgrep.inline-nosemgrep", medium, medium},
		{"a.tf", "# checkov:skip=CKV_AWS_20", "suppression.checkov.inline-skip", medium, medium},
		{"a.js", "// lgtm[js/xss]", "suppression.codeql.inline-suppression", medium, medium},
		{".zap/rules.tsv", "10020\tIGNORE\n", "suppression.zap.rules-file", medium, medium},
		// A tool secgate does not run.
		{"a.go", "// #nosec G101", "suppression.gosec.inline-nosec", low, low},
		{".snyk", "ignore:\n  SNYK-1:\n    - '*': {}\n", "suppression.snyk.policy-ignore", low, low},
	} {
		deny, honor := severities(t, c.file, c.content, c.id)
		if deny != c.deny || honor != c.honor {
			t.Errorf("%s in %s: %s by default and %s when honoured; want %s and %s", c.id, c.file, deny, honor, c.deny, c.honor)
		}
	}
}

// TestExcludedFilesKeepWhatStillTakesEffect: in a file the configuration excludes, only the mechanisms that
// work there all the same are reported.
func TestExcludedFilesKeepWhatStillTakesEffect(t *testing.T) {
	for _, m := range theCatalogue.all {
		p := provings[m.findingID()]
		found := withID(examineText(t, p.file, p.catch[0], false, true), m.findingID())
		if (len(found) > 0) != m.despiteExclude {
			t.Errorf("%s in an excluded file: reported %v, want %v", m.findingID(), len(found) > 0, m.despiteExclude)
		}
	}
	// What is kept is exactly: gitleaks (the secret checks pass over "exclude") and the files a provider
	// opens by name.
	var kept []string
	for _, m := range theCatalogue.all {
		if m.despiteExclude {
			kept = append(kept, m.tool)
			if theCatalogue.tools[m.tool].run != wrapped {
				t.Errorf("%s: only a mechanism of a tool secgate runs can work despite \"exclude\"", m.findingID())
			}
		}
	}
	sort.Strings(kept)
	if got := strings.Join(compact(kept), " "); got != "cargo-audit gitleaks trivy" {
		t.Errorf("tools with mechanisms that work in excluded files: %s", got)
	}
}

func compact(sorted []string) []string {
	var out []string
	for i, s := range sorted {
		if i == 0 || s != sorted[i-1] {
			out = append(out, s)
		}
	}
	return out
}

// trivyBoth returns what this package finds of Trivy's rules in a line, in the order of their place.
func trivyBoth(line string) []mark {
	marks := append(trivyMarks("trivy:")(line), trivyMarks("tfsec:")(line)...)
	sort.Slice(marks, func(i, j int) bool { return marks[i].start < marks[j].start })
	return marks
}

// agreesWithTrivyx compares the grammar here with the port the trivy provider neutralises markers with.
func agreesWithTrivyx(t *testing.T, line string) {
	t.Helper()
	if strings.Contains(line, "\n") {
		return
	}
	got, want := trivyBoth(line), trivyx.Markers([]byte(line))
	if len(got) != len(want) {
		t.Fatalf("%q: %d rules here, %d in trivyx", line, len(got), len(want))
	}
	for i := range got {
		if got[i].start != want[i].Offset || got[i].rules != want[i].Check {
			t.Fatalf("%q: rule %d is {%d %q} here and {%d %q} in trivyx", line, i, got[i].start, got[i].rules, want[i].Offset, want[i].Check)
		}
	}
}

var trivyLines = []string{
	"#trivy:ignore:AVD-DS-0002", "# trivy:ignore:*", "# trivy:exp:2099-01-01:ignore:AVD-DS-0002", "# tfsec:ignore:a trivy:ignore:b",
	"# TRIVY:IGNORE:x", "# trivy: ignore:x", "# see\ttrivy:ignore:x", "trivy:ignore:", "trivy:ignore", "/*trivy:ignore:x*/", "\t # trivy:ignore:x[a=b] \r",
	"trivy:ignore:a:ignore:b", "trivy:ws:dev:ignore:x", "  trivy:ignore:x  tfsec:ignore:y  ", "#/*#trivy:ignore:[x]", "trivy:ignore:x:ignore:", "trivy::ignore:x",
	"\u00a0trivy:ignore:x", "a\u2003trivy:ignore:x", "trivy:ignore:x\u00a0y",
}

func TestTrivyGrammarAgreesWithTrivyx(t *testing.T) {
	for _, line := range trivyLines {
		agreesWithTrivyx(t, line)
	}
}

func FuzzTrivyGrammar(f *testing.F) {
	for _, line := range trivyLines {
		f.Add(line)
	}
	f.Fuzz(func(t *testing.T, line string) { agreesWithTrivyx(t, line) })
}

// accepts reports whether the rule of a marker accepts anything in a text.
func accepts(m *mechanism, text string) bool {
	if m.kind == inlineText {
		for _, loc := range m.text.FindAllStringSubmatchIndex(text, 8) {
			if _, ok := m.markOf(text, loc); ok {
				return true
			}
		}
		return false
	}
	return len(m.marks(text, 2)) > 0
}

// needlesCover is the property the prefilter rests on: a rule accepts nothing in a text in which the
// prefilter finds none of its mechanism's needles.
func needlesCover(t *testing.T, text string) {
	t.Helper()
	hits := theCatalogue.prefilter.newHits()
	theCatalogue.prefilter.scan(0, []byte(text), hits)
	for _, m := range theCatalogue.inline {
		if accepts(m, text) && !hits.has(m.index) {
			t.Fatalf("%s accepts %q, in which the prefilter finds none of its needles %q", m.findingID(), text, m.needles)
		}
	}
}

// samples returns the cases of the markers: what must be caught, and what must not.
func samples() []string {
	var out []string
	for _, m := range theCatalogue.inline {
		p := provings[m.findingID()]
		out = append(append(out, p.catch...), p.miss...)
	}
	return out
}

func TestNeedlesCoverTheRules(t *testing.T) {
	for _, content := range samples() {
		needlesCover(t, content)
		needlesCover(t, strings.ToUpper(content))
		needlesCover(t, strings.ToLower(content))
	}
}

func FuzzNeedles(f *testing.F) {
	for _, content := range samples() {
		f.Add(content)
	}
	f.Add("# NOſEM  NOſONAR \u212a")
	f.Fuzz(func(t *testing.T, text string) { needlesCover(t, text) })
}

// TestPrefilter compares the automaton with a plain search.
func TestPrefilter(t *testing.T) {
	needles := [][]byte{[]byte("abc"), []byte("bcd"), []byte("c"), []byte("abcde"), []byte("zz")}
	owners := []int{0, 1, 2, 3, 70}
	m := newMatcher(needles, owners, 71)
	for _, text := range []string{"", "abc", "xABCDx", "ab\x00cd", "bcde", "zabcdez", "z\x00Z", "abd", "a b c", "zabz"} {
		hits := m.newHits()
		// In two pieces, cut at every place: the state carries over.
		for cut := 0; cut <= len(text); cut++ {
			got := m.newHits()
			state := m.scan(0, []byte(text[:cut]), got)
			m.scan(state, []byte(text[cut:]), got)
			if cut == 0 {
				copy(hits, got)
			}
			for i := range needles {
				plain := strings.Contains(strings.ToLower(strings.ReplaceAll(text, "\x00", "")), string(needles[i]))
				if got.has(owners[i]) != plain {
					t.Errorf("%q cut at %d: needle %q found %v, want %v", text, cut, needles[i], got.has(owners[i]), plain)
				}
			}
		}
		if hits.any() != (strings.ContainsAny(strings.ToLower(text), "c") || strings.Contains(strings.ToLower(strings.ReplaceAll(text, "\x00", "")), "zz")) {
			t.Errorf("%q: any() = %v", text, hits.any())
		}
	}
}

func TestFoldVariants(t *testing.T) {
	got := foldVariants("ask")
	sort.Strings(got)
	want := []string{"ask", "as\u212a", "a\u017fk", "a\u017f\u212a"}
	sort.Strings(want)
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Errorf("foldVariants(ask) = %q, want %q", got, want)
	}
	// Go's case-insensitive matching is what makes the variants necessary.
	if !regexp.MustCompile(`(?i)nosonar`).MatchString("NO\u017fONAR") || !regexp.MustCompile(`(?i)k`).MatchString("\u212a") {
		t.Error("the regular expressions no longer fold U+017F and U+212A; foldVariants may go")
	}
}

func TestFileRule(t *testing.T) {
	first := func(line string) func() string { return func() string { return line } }
	for _, c := range []struct {
		rule  fileRule
		path  string
		first string
		want  bool
	}{
		{fileRule{}, "any/file", "", true},
		{fileRule{tails: []string{".trivyignore"}}, ".trivyignore", "", true},
		{fileRule{tails: []string{".trivyignore"}}, "a/b/.trivyignore", "", true},
		{fileRule{tails: []string{".trivyignore"}}, "a/x.trivyignore", "", false},
		{fileRule{tails: []string{".cargo/audit.toml"}}, "a/.cargo/audit.toml", "", true},
		{fileRule{tails: []string{".cargo/audit.toml"}}, "a/cargo/audit.toml", "", false},
		{fileRule{tails: []string{".cargo/audit.toml"}}, "audit.toml", "", false},
		{fileRule{tails: []string{".zap/*.tsv"}}, ".zap/rules.tsv", "", true},
		{fileRule{tails: []string{".zap/*.tsv"}}, ".zap/sub/rules.tsv", "", false},
		{zizmorConfig, ".github/zizmor.yml", "", true},
		{zizmorConfig, ".github/workflows/zizmor.yml", "", false},
		{pythonFiles, "a/b.py", "", true},
		{pythonFiles, "a/b.pyx", "", false},
		{pythonFiles, "bin/tool", "#!/usr/bin/env python3", true},
		{pythonFiles, "bin/tool", "#!/bin/sh", false},
		{pythonFiles, "bin/tool.sh", "#!/usr/bin/env python3", false},
		{pythonFiles, "bin/tool", "python", false},
	} {
		if got := c.rule.match(c.path, first(c.first)); got != c.want {
			t.Errorf("%+v matches %q (first line %q): %v, want %v", c.rule, c.path, c.first, got, c.want)
		}
	}
}

func TestClean(t *testing.T) {
	for _, c := range []struct {
		in   string
		max  int
		want string
	}{
		{"plain", 20, "plain"},
		{"  two   words \n", 20, "two words"},
		{"a\x1b[2Jb", 20, "a\uFFFD[2Jb"},
		{"a\u202eb\u200bc", 20, "a\uFFFDb\uFFFDc"},
		{"a\xffb", 20, "a\uFFFDb"},
		{"abcdef", 3, "abc…"},
		{"한글이에요", 7, "한글…"},
		{"a b", 2, "a…"},
		{"a\u2028b\u0085c", 20, "a b c"},
	} {
		if got := clean(c.in, c.max); got != c.want {
			t.Errorf("clean(%q, %d) = %q, want %q", c.in, c.max, got, c.want)
		}
	}
}

func FuzzClean(f *testing.F) {
	f.Add("a\x1b[2J\u202e\xff b", 12)
	f.Add("한글 text\r\n\ttab", 5)
	f.Fuzz(func(t *testing.T, text string, max int) {
		if max < 0 || max > 4096 {
			return
		}
		got := clean(text, max)
		if !shown(strings.TrimSuffix(got, "…")) {
			t.Fatalf("clean(%q) = %q is not fit to be shown", text, got)
		}
		if len(strings.TrimSuffix(got, "…")) > max {
			t.Fatalf("clean(%q, %d) = %q is longer than the bound", text, max, got)
		}
		if strings.Contains(got, "  ") || strings.HasPrefix(got, " ") {
			t.Fatalf("clean(%q) = %q keeps white space it should fold", text, got)
		}
	})
}

// TestExamined: which entries of a folder are read.
func TestExamined(t *testing.T) {
	for _, c := range []struct {
		mode fs.FileMode
		path string
		want bool
	}{
		{0, "a/b.txt", true},
		{0, ".trivyignore", true},
		{fs.ModeSymlink, ".trivyignore", true},
		{fs.ModeSymlink, "a/.cargo/audit.toml", true},
		{fs.ModeSymlink, "a/b.txt", false},
		{fs.ModeDir, ".trivyignore", false},
		{fs.ModeDir | fs.ModeSymlink, "a", false},
		{fs.ModeNamedPipe, ".trivyignore", false},
		{fs.ModeIrregular, ".trivyignore", false},
	} {
		if got := examined(c.mode, c.path, theCatalogue); got != c.want {
			t.Errorf("examined(%v, %q) = %v, want %v", c.mode, c.path, got, c.want)
		}
	}
}

// TestUnread: a file that cannot be read is a gap, and the gap does not repeat a path of the machine.
func TestUnread(t *testing.T) {
	s := newScan(nil, core.NewResult(ID, core.StageSource), theCatalogue, false)
	secret := filepath.Join(t.TempDir(), "elsewhere", "file")
	_, err := os.Open(secret)
	if err == nil {
		t.Fatal("a file that does not exist was opened")
	}
	if err := s.unread("a/b.txt", err); err != nil {
		t.Fatal(err)
	}
	if err := s.unread("c.txt", errors.New("something at "+secret)); err != nil {
		t.Fatal(err)
	}
	if len(s.res.Findings) != 2 || s.gaps != 2 || s.marked != 0 {
		t.Fatalf("findings %d, gaps %d", len(s.res.Findings), s.gaps)
	}
	for _, f := range s.res.Findings {
		g := f
		if err := g.Normalize(); err != nil {
			t.Error(err)
		}
		if f.ID != gapUnread || f.Kind != core.KindGap || f.Severity != core.SeverityMedium || f.Anchor == "" {
			t.Errorf("gap: %+v", f)
		}
		if strings.Contains(f.Description, filepath.Dir(secret)) || strings.Contains(f.Description, "elsewhere") {
			t.Errorf("the gap repeats a path of the machine: %q", f.Description)
		}
	}
	if s.res.Findings[0].Location.Path != "a/b.txt" || !strings.Contains(s.res.Findings[1].Description, "읽기 오류") {
		t.Errorf("gaps: %+v", s.res.Findings)
	}
}

func TestStripIndexes(t *testing.T) {
	for in, want := range map[string]string{
		"rules[3].ignore[10]": "rules[].ignore[]", "plain.key": "plain.key", "a[x].b": "a[x].b", "a[].b[0]": "a[].b[]", "a[12": "a[12",
	} {
		if got := stripIndexes(in); got != want {
			t.Errorf("stripIndexes(%q) = %q, want %q", in, got, want)
		}
	}
}
