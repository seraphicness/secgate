package trivy

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/seraphicness/secgate/internal/core"
	"github.com/seraphicness/secgate/internal/providers/ptest"
)

// This file is about what is left out because somebody said so: the tree itself (files and comments that tell
// Trivy to look away), the configuration (development dependencies, excluded paths), and Git (which files are
// the project's).

// honoring is the configuration that takes the suppressions of the tree at their word.
const honoring = "version: 1\npolicy:\n  suppressions: honor\n"

// A comment that tells Trivy to drop what it finds at the next line, in its own spelling and in the older one
// it still reads, and a comment that says nothing.
const (
	ignoreAll      = "#trivy:ignore:*"
	ignoreAllOlder = "#tfsec:ignore:*"
	plainComment   = "# nothing in particular"
)

// suppressibleTree is a tree with something to find for every check, and a comment line just before each
// place in a configuration file where an "ignore" comment would hide it:
//
//	app/package-lock.json      a vulnerable dependency
//	config/settings.env        a token (line 2)
//	docs/guide.md              a token (line 3), in a file Trivy's own rules pass over
//	src/settings.env           a token (line 1)
//	infra/main.tf              an open bucket (line 2), under the comment given for Terraform
//	stack/template.yaml        an open bucket (line 4), under the comment
//	Dockerfile                 an exposed SSH port (line 3) and the root user (line 5), each under the comment
//	chart/                     a Helm chart whose pod is privileged, the comment above the container
//
// extra holds further files, for what else the tree says.
func suppressibleTree(t *testing.T, token, terraformComment, comment string, extra map[string]string) string {
	t.Helper()
	files := map[string]string{
		"app/package-lock.json": npmLock(canaryPackage, canaryVersion, false),
		"config/settings.env":   "# settings\nTOKEN=" + token + "\n",
		"docs/guide.md":         "# guide\n\nTOKEN=" + token + "\n",
		"src/settings.env":      "TOKEN=" + token + "\n",
		"infra/main.tf":         terraformComment + "\n" + openBucket("open"),
		"stack/template.yaml":   strings.Replace(openStack, "  Bucket:\n", "  "+comment+"\n  Bucket:\n", 1),
		"Dockerfile":            "FROM alpine:3.20\n" + comment + "\nEXPOSE 22\n" + comment + "\nUSER root\n",
		"chart/Chart.yaml":      "apiVersion: v2\nname: suppressible\nversion: 0.1.0\n",
		"chart/values.yaml":     "privileged: true\n",
		"chart/templates/pod.yaml": "apiVersion: v1\nkind: Pod\nmetadata:\n  name: suppressible\nspec:\n  containers:\n    " + comment + "\n" +
			"    - name: main\n      image: registry.example.test/main:1.0.0\n      securityContext:\n        privileged: {{ .Values.privileged }}\n",
	}
	for rel, content := range extra {
		files[rel] = content
	}
	return tree(t, files)
}

// idOf returns the rule of a line as reported writes it ("check id @ location").
func idOf(line string) string {
	_, rest, _ := strings.Cut(line, " ")
	id, _, _ := strings.Cut(rest, " @ ")
	return id
}

// whereOf returns the location of such a line.
func whereOf(line string) string {
	_, where, _ := strings.Cut(line, " @ ")
	return where
}

// keeping returns the lines for which keep says yes.
func keeping(lines []string, keep func(id, where string) bool) []string {
	var out []string
	for _, line := range lines {
		if keep(idOf(line), whereOf(line)) {
			out = append(out, line)
		}
	}
	return out
}

// The suppressions of the tree — an ignore file, Trivy's own configuration files, comments in the examined
// files — and what becomes of them. By default none is obeyed: the result is that of the same tree without
// them. When the configuration says they are to be honoured, the ignore file, the secret configuration and the
// comments take effect, each is named in a note and counted, and "trivy.yaml" still has no say.
func TestSuppressionsOfTheTree(t *testing.T) {
	ptest.Integration(t)
	token := decoyToken(t)

	plain := ptest.Run(t, New(), suppressibleTree(t, token, plainComment, plainComment, nil), "")
	show(t, plain)
	ptest.MustBeOK(t, plain)
	all := reported(plain)
	// The tree has what the cases below are about.
	for _, want := range []string{
		"sca.vuln " + canaryAdvisory + " @ " + canaryPackage + "@" + canaryVersion + " — app/package-lock.json",
		tokenAt("config/settings.env", 2), tokenAt("docs/guide.md", 3), tokenAt("src/settings.env", 1),
		"iac.misconfig AWS-0086 @ infra/main.tf:2 (aws_s3_bucket.open)",
		"iac.misconfig " + canaryPublic + " @ infra/main.tf:4 (aws_s3_bucket.open)",
		"iac.misconfig AWS-0086 @ stack/template.yaml:4 (stack/template.yaml:4-7)",
		"iac.misconfig " + canaryPublic + " @ stack/template.yaml:7 (Bucket)",
		"container.build DS-0004 @ Dockerfile:3", "container.build DS-0002 @ Dockerfile:5", "container.build DS-0026 @ Dockerfile",
		"iac.misconfig gap.helm-partial @ chart/Chart.yaml",
	} {
		if !slices.Contains(all, want) {
			t.Fatalf("the tree without suppressions does not yield %q:\n  %s", want, strings.Join(all, "\n  "))
		}
	}
	privileged := ptest.MustFind(t, plain, canaryKubeCheck, "chart/templates/pod.yaml")
	mustCount(t, plain, "ignoreCommentsDisarmed", nil, "ignoreComments", nil, "ignoreFile", nil, "secretConfig", nil)

	// Everything a tree can say to make Trivy look away, at once.
	everyWay := map[string]string{
		".trivyignore": canaryAdvisory + "\n" + canaryRule + "\nAWS-0086\nAVD-AWS-0087\nDS-0026\n" + canaryKubeCheck + "\n",
		"trivy.yaml": "severity:\n  - LOW\nscan:\n  skip-dirs:\n    - app\n    - config\n    - docs\n    - src\n    - infra\n    - stack\n    - chart\n" +
			"  skip-files:\n    - Dockerfile\nsecret:\n  config: trivy-secret.yaml\nignorefile: .trivyignore\n",
		"trivy-secret.yaml": "disable-rules:\n  - " + canaryRule + "\nallow-rules:\n  - id: everywhere\n    description: every path\n    path: .*\n",
	}

	t.Run("by default none is obeyed", func(t *testing.T) {
		res := ptest.Run(t, New(), suppressibleTree(t, token, ignoreAllOlder, ignoreAll, everyWay), "")
		show(t, res)
		ptest.MustBeOK(t, res)
		sameLines(t, "the findings differ from those of the tree without suppressions", reported(res), all)
		sameLines(t, "the checks", outcomes(res), outcomes(plain))
		mustCount(t, res, "ignoreCommentsDisarmed", 5, "ignoreComments", nil, "ignoreFile", nil, "secretConfig", nil)
		mustNote(t, res, `설정 파일 4개 안에 검사 결과를 숨기는 "trivy:ignore"·"tfsec:ignore" 주석이 5개 있어요. 이 주석들이 효과를 내지 못하게 고친 사본으로 다시 검사했고, 결과는 그 검사의 것이에요.`)
		if got, want := len(res.Notes), len(plain.Notes)+1; got != want {
			t.Errorf("%d notes, want %d:\n  %s", got, want, strings.Join(res.Notes, "\n  "))
		}
	})

	t.Run("honoured: the ignore file", func(t *testing.T) {
		ignored := []string{canaryAdvisory, canaryRule, "AWS-0086", "AWS-0087", "DS-0026", canaryKubeCheck}
		res := ptest.Run(t, New(), suppressibleTree(t, token, plainComment, plainComment, map[string]string{".trivyignore": everyWay[".trivyignore"]}), honoring)
		show(t, res)
		ptest.MustBeOK(t, res)
		sameLines(t, "what is left when the ignore file is honoured", reported(res),
			keeping(all, func(id, _ string) bool { return !slices.Contains(ignored, id) }))
		mustCount(t, res, "ignoreFile", ".trivyignore", "secretConfig", nil, "ignoreComments", nil, "ignoreCommentsDisarmed", nil)
		mustNote(t, res, "저장소의 .trivyignore 를 인정했어요 (policy.suppressions: honor). 거기 적힌 항목은 결과에 나오지 않아요.")
	})

	t.Run("honoured: the ignore file written as YAML", func(t *testing.T) {
		res := ptest.Run(t, New(), suppressibleTree(t, token, plainComment, plainComment, map[string]string{
			".trivyignore.yaml": "vulnerabilities:\n  - id: " + canaryAdvisory + "\nmisconfigurations:\n  - id: AWS-0086\nsecrets:\n  - id: " + canaryRule + "\n    paths:\n      - \"config/settings.env\"\n",
		}), honoring)
		show(t, res)
		ptest.MustBeOK(t, res)
		sameLines(t, "what is left when the ignore file is honoured", reported(res), keeping(all, func(id, where string) bool {
			return id != canaryAdvisory && id != "AWS-0086" && !(id == canaryRule && strings.HasPrefix(where, "config/settings.env"))
		}))
		mustCount(t, res, "ignoreFile", ".trivyignore.yaml")
		mustNote(t, res, "저장소의 .trivyignore.yaml 를 인정했어요 (policy.suppressions: honor). 거기 적힌 항목은 결과에 나오지 않아요.")
	})

	t.Run("honoured: of two ignore files the plain one", func(t *testing.T) {
		res := ptest.Run(t, New(), suppressibleTree(t, token, plainComment, plainComment, map[string]string{
			".trivyignore":      "AWS-0087\n",
			".trivyignore.yaml": "misconfigurations:\n  - id: AWS-0086\n",
		}), honoring)
		show(t, res)
		ptest.MustBeOK(t, res)
		sameLines(t, "what is left when the ignore file is honoured", reported(res), keeping(all, func(id, _ string) bool { return id != "AWS-0087" }))
		mustCount(t, res, "ignoreFile", ".trivyignore")
	})

	// The note about a secret configuration that was honoured: what the file sets, and that everything else
	// stays as it is.
	secretNote := func(sets string) string {
		return "저장소의 trivy-secret.yaml 를 인정했어요 (policy.suppressions: honor): " + sets + ". 거기서 끈 규칙과 건너뛰게 한 경로는 검사되지 않아요. " +
			"그 파일이 정하지 않은 것은 그대로라서, Trivy 가 스스로 건너뛰는 곳(Markdown 문서, tests·vendor 폴더, 이름에 example 이 든 경로 등)은 계속 검사해요."
	}

	t.Run("honoured: a rule switched off in the secret configuration", func(t *testing.T) {
		res := ptest.Run(t, New(), suppressibleTree(t, token, plainComment, plainComment, map[string]string{
			"trivy-secret.yaml": "disable-rules:\n  - " + canaryRule + "\n",
		}), honoring)
		show(t, res)
		ptest.MustBeOK(t, res)
		sameLines(t, "what is left when the rule is off", reported(res), keeping(all, func(id, _ string) bool { return id != canaryRule }))
		mustCount(t, res, "secretConfig", "trivy-secret.yaml", "ignoreFile", nil, "secrets", 0)
		mustNote(t, res, secretNote("끈 규칙 1개"))
	})

	t.Run("honoured: a path let through in the secret configuration", func(t *testing.T) {
		res := ptest.Run(t, New(), suppressibleTree(t, token, plainComment, plainComment, map[string]string{
			"trivy-secret.yaml": "allow-rules:\n  - id: settings\n    description: the settings of the service\n    path: config/.*\n",
		}), honoring)
		show(t, res)
		ptest.MustBeOK(t, res)
		mustBeBelow(t, res, "config")
		mustBeBelow(t, res, "src", tokenAt("src/settings.env", 1))
		sameLines(t, "the other checks", keeping(reported(res), func(id, _ string) bool { return id != canaryRule }),
			keeping(all, func(id, _ string) bool { return id != canaryRule }))
		mustCount(t, res, "secretConfig", "trivy-secret.yaml")
		mustNote(t, res, secretNote("통과시키는 규칙 1개"))
		// Nothing else is passed over: the file of the repository is added to secgate's own secret
		// configuration, it does not take its place. The token in docs/guide.md — a path the file says
		// nothing about, and one that Trivy's built-in exemptions would let through — is still reported.
		sameLines(t, "what is left when the path is let through", reported(res),
			keeping(all, func(id, where string) bool { return !(id == canaryRule && strings.HasPrefix(where, "config/")) }))
	})

	t.Run("honoured: a secret configuration that says nothing", func(t *testing.T) {
		res := ptest.Run(t, New(), suppressibleTree(t, token, plainComment, plainComment, map[string]string{
			"trivy-secret.yaml": "# nothing yet\n",
		}), honoring)
		show(t, res)
		ptest.MustBeOK(t, res)
		sameLines(t, "what is reported", reported(res), all)
		mustCount(t, res, "secretConfig", "trivy-secret.yaml", "secrets", 3)
		mustNote(t, res, secretNote("정한 것이 없어요"))
	})

	// Trivy skips a list of paths unless its configuration has a list of its own, and a key without a value
	// is no list. A picture in SVG is among them.
	t.Run("honoured: paths to skip", func(t *testing.T) {
		picture := map[string]string{"assets/logo.svg": "<svg><!-- TOKEN=" + token + " --></svg>\n"}
		with := func(config string) map[string]string {
			return map[string]string{"assets/logo.svg": picture["assets/logo.svg"], "trivy-secret.yaml": config}
		}
		base := ptest.Run(t, New(), suppressibleTree(t, token, plainComment, plainComment, picture), "")
		show(t, base)
		ptest.MustBeOK(t, base)
		everything := reported(base)
		sameLines(t, "the tree with the picture", everything, append(slices.Clone(all), tokenAt("assets/logo.svg", 1)))

		t.Run("named by the file", func(t *testing.T) {
			res := ptest.Run(t, New(), suppressibleTree(t, token, plainComment, plainComment, with("skip-patterns:\n  - \"config/**\"\n")), honoring)
			show(t, res)
			ptest.MustBeOK(t, res)
			// The paths of the file, and none of those Trivy skips when no file names any.
			sameLines(t, "what is left", reported(res),
				keeping(everything, func(id, where string) bool { return !(id == canaryRule && strings.HasPrefix(where, "config/")) }))
			mustNote(t, res, secretNote("건너뛰는 경로 패턴 1개"))
		})
		t.Run("a key without a value", func(t *testing.T) {
			res := ptest.Run(t, New(), suppressibleTree(t, token, plainComment, plainComment, with("skip-patterns:\n")), honoring)
			show(t, res)
			ptest.MustBeOK(t, res)
			sameLines(t, "what is left", reported(res), everything)
			mustNote(t, res, secretNote("정한 것이 없어요"))
		})
		t.Run("another key only", func(t *testing.T) {
			res := ptest.Run(t, New(), suppressibleTree(t, token, plainComment, plainComment, with("disable-rules:\n  - no-such-rule\n")), honoring)
			show(t, res)
			ptest.MustBeOK(t, res)
			sameLines(t, "what is left", reported(res), everything)
			mustNote(t, res, secretNote("끈 규칙 1개"))
		})
	})

	t.Run("honoured: a secret configuration that cannot be taken at its word", func(t *testing.T) {
		res := ptest.Run(t, New(), suppressibleTree(t, token, plainComment, plainComment, map[string]string{
			"trivy-secret.yaml": "disable-rule:\n  - " + canaryRule + "\n",
		}), honoring)
		show(t, res)
		ptest.MustFail(t, res, "trivy-secret.yaml 를 인정할 수 없어요")
	})

	t.Run("honoured: the comments", func(t *testing.T) {
		res := ptest.Run(t, New(), suppressibleTree(t, token, ignoreAllOlder, ignoreAll, nil), honoring)
		show(t, res)
		ptest.MustBeOK(t, res)
		// A comment above a block hides everything about the block; one above a line, what is about that
		// line. In the chart that is the container; what is said about the pod as a whole stays.
		container := fmt.Sprintf("chart/templates/pod.yaml:%d", privileged.Location.Line)
		sameLines(t, "what is left when the comments are honoured", reported(res), keeping(all, func(id, where string) bool {
			switch {
			case strings.HasPrefix(where, "infra/main.tf"), strings.HasPrefix(where, "stack/template.yaml"):
				return false
			case where == "Dockerfile:3", where == "Dockerfile:5":
				return false
			case where == container:
				return false
			}
			return true
		}))
		if hidden := ptest.Find(res, canaryKubeCheck, "chart/"); len(hidden) != 0 {
			t.Errorf("the privileged container of the chart is reported although its comment is honoured")
		}
		mustCount(t, res, "ignoreComments", 5, "ignoreCommentsDisarmed", nil, "ignoreFile", nil, "secretConfig", nil)
		mustNote(t, res, `설정 파일 4개 안의 "trivy:ignore"·"tfsec:ignore" 주석 5개를 인정했어요 (policy.suppressions: honor). 그 주석이 가리키는 결과는 나오지 않아요.`)
	})

	t.Run("honoured or not, trivy.yaml has no say", func(t *testing.T) {
		res := ptest.Run(t, New(), suppressibleTree(t, token, plainComment, plainComment, map[string]string{"trivy.yaml": everyWay["trivy.yaml"]}), honoring)
		show(t, res)
		ptest.MustBeOK(t, res)
		sameLines(t, "the findings differ from those of the tree without the file", reported(res), all)
		mustCount(t, res, "ignoreFile", nil, "secretConfig", nil, "ignoreComments", nil)
		sameLines(t, "the notes", res.Notes, plain.Notes)
	})
}

// bothKinds is a package-lock.json with a dependency of the program and one that is only needed to develop it.
const bothKinds = `{
  "name": "app",
  "version": "1.0.0",
  "lockfileVersion": 3,
  "requires": true,
  "packages": {
    "": {"name": "app", "version": "1.0.0", "dependencies": {"lodash": "4.17.15"}, "devDependencies": {"minimist": "1.2.0"}},
    "node_modules/lodash": {"version": "4.17.15"},
    "node_modules/minimist": {"version": "1.2.0", "dev": true}
  }
}
`

// Dependencies that are only needed to develop a program are examined like the others, unless the
// configuration says they are not to be.
func TestDevelopmentDependencies(t *testing.T) {
	ptest.Integration(t)
	root := tree(t, map[string]string{
		"app/package-lock.json":   bothKinds,
		"tools/package-lock.json": npmLock(canaryPackage, canaryVersion, true),
	})
	const forDevelopment = "sca.vuln * @ minimist@1.2.0 — app/package-lock.json"

	t.Run("by default", func(t *testing.T) {
		res := ptest.Run(t, New(), root, "")
		show(t, res)
		mustList(t, res, lodashAt("app/package-lock.json"), forDevelopment, lodashAt("tools/package-lock.json"))
		mustCount(t, res, "lockFiles", 2, "packages", 3, "gaps", nil)
	})

	t.Run("switched off", func(t *testing.T) {
		res := ptest.Run(t, New(), root, "version: 1\nproviders:\n  trivy:\n    devDependencies: false\n")
		show(t, res)
		ptest.MustBeOK(t, res)
		mustBeBelow(t, res, "app", lodashAt("app/package-lock.json"))
		ptest.MustFind(t, res, canaryAdvisory, "app/package-lock.json")
		for _, f := range res.Findings {
			if f.Kind == core.KindVuln && f.Location.Path != "app/package-lock.json" {
				t.Errorf("an advisory about a dependency for development: %s @ %s", f.ID, f.Location.String())
			}
		}
		// A lock file that holds nothing but dependencies for development was read all the same: it is not
		// reported as unread, and what was left out is counted and said.
		mustBeBelow(t, res, "tools")
		mustCount(t, res, "lockFiles", 2, "packages", 1, "devPackagesLeftOut", 2, "gaps", nil)
		left := 0
		for _, note := range res.Notes {
			if strings.HasPrefix(note, "개발·테스트에만 쓰는 의존성 2개는 설정(providers.trivy.devDependencies: false)에 따라 검사하지 않았어요.") {
				left++
			}
		}
		if left != 1 {
			t.Errorf("no note about the dependencies left out among:\n  %s", strings.Join(res.Notes, "\n  "))
		}
	})

	// The same tree with the two kinds in one lock file only: nothing is left out of a result that has no
	// dependency for development, and nothing is said.
	t.Run("switched off, with nothing to leave out", func(t *testing.T) {
		res := ptest.Run(t, New(), tree(t, map[string]string{"app/package-lock.json": npmLock(canaryPackage, canaryVersion, false)}),
			"version: 1\nproviders:\n  trivy:\n    devDependencies: false\n")
		show(t, res)
		mustList(t, res, lodashAt("app/package-lock.json"))
		mustCount(t, res, "lockFiles", 1, "packages", 1, "devPackagesLeftOut", nil, "gaps", nil)
	})
}

// Which files are examined. Git says what is the project's: a folder that tools fill (node_modules) is not —
// except for what Git tracks in it, which somebody put there on purpose. What the configuration excludes is
// left out as well, with one exception: a credential is reported wherever it lies. What was left out is
// counted.
func TestScopeOfTheScan(t *testing.T) {
	ptest.Integration(t)
	token := decoyToken(t)
	root := t.TempDir()
	ptest.Git(t, root, "init", "-q", "-b", "main")
	fill := func(dir string) {
		ptest.WriteFile(t, root, dir+"/requirements.txt", vulnerablePins)
		ptest.WriteFile(t, root, dir+"/Dockerfile", plainImage)
		ptest.WriteFile(t, root, dir+"/settings.env", "TOKEN="+token+"\n")
		ptest.WriteFile(t, root, dir+"/main.tf", openBucket("open"))
	}
	dependency := func(dir string) string { return "sca.vuln * @ pyyaml@5.3 — " + dir + "/requirements.txt" }
	everything := func(dir string) []string {
		return joined(
			[]string{dependency(dir), tokenAt(dir+"/settings.env", 1)},
			imageFindings(dir+"/Dockerfile"),
			bucketFindings(dir+"/main.tf", 1, "aws_s3_bucket.open"),
		)
	}
	fill("app")
	fill("node_modules/tracked")
	fill("legacy")
	ptest.Commit(t, root, "the project")
	// Put there since: by a tool, and by somebody who has not committed yet.
	fill("node_modules/untracked")
	fill("fresh")

	const leftOutNote = "프로젝트의 파일이 아니거나 exclude 로 범위에서 뺀 위치의 결과 %d건은 보고하지 않았어요."
	// What one of the planted folders amounts to when it is left out: the advisories of the day, two findings
	// about the build file, nine about the bucket, and the token.
	advisories := func(res *core.Result) int {
		n := 0
		for _, f := range res.Findings {
			if f.Kind == core.KindVuln && f.Location.Path == "app/requirements.txt" {
				n++
			}
		}
		if n == 0 {
			t.Fatalf("no advisory for %s", strings.TrimSpace(vulnerablePins))
		}
		return n
	}

	t.Run("what Git tracks", func(t *testing.T) {
		res := ptest.Run(t, New(), root, "")
		show(t, res)
		mustList(t, res, joined(everything("app"), everything("node_modules/tracked"), everything("legacy"), everything("fresh"))...)
		mustBeBelow(t, res, "node_modules/untracked")
		leftOut := advisories(res) + 2 + 9 + 1
		mustCount(t, res, "files", 16, "lockFiles", 4, "dockerfiles", 4, "secrets", 4, "droppedForeign", leftOut, "gaps", nil)
		sameLines(t, "the notes", res.Notes, []string{fmt.Sprintf(leftOutNote, leftOut)})
	})

	t.Run("what the configuration excludes", func(t *testing.T) {
		res := ptest.Run(t, New(), root, "version: 1\nexclude:\n  - \"legacy/**\"\n")
		show(t, res)
		mustList(t, res, joined(everything("app"), everything("node_modules/tracked"), everything("fresh"),
			// Not what the folder's dependencies, build file and infrastructure do wrong — but the
			// credential: a leak is a leak in any folder.
			[]string{tokenAt("legacy/settings.env", 1)})...)
		leftOut := 2*advisories(res) + 2*(2+9) + 1
		mustCount(t, res, "lockFiles", 3, "dockerfiles", 3, "secrets", 4, "droppedForeign", leftOut, "gaps", nil)
		sameLines(t, "the notes", res.Notes, []string{fmt.Sprintf(leftOutNote, leftOut)})
	})
}
