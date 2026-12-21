package trivy

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/seraphicness/secgate/internal/decoy"
	"github.com/seraphicness/secgate/internal/trivyx"
)

// A scan that did not work looks like a scan that found nothing. So before each kind of scan Trivy is run, with
// the options of the real scan, over a small tree made for the purpose — and has to report everything that was
// planted there. What is planted is chosen to fail when one of the things the real scan relies on is not so:
// the database has entries, the options are understood the way they are meant, files Trivy would pass over by
// default are read, an "ignore" comment secgate has disarmed stays disarmed, and one that is in effect is logged.

// plant writes the files of a planted tree.
func plant(root string, files map[string]string) error {
	for rel, content := range files {
		file := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(file), 0o700); err != nil {
			return err
		}
		if err := os.WriteFile(file, []byte(content), 0o600); err != nil {
			return err
		}
	}
	return nil
}

// canaryDir makes the folder for the planted tree of one kind of scan.
func (s *scan) canaryDir(kind string) (string, error) {
	dir := filepath.Join(s.env.WorkDir, "canary", kind)
	// What is planted names files of this folder by their full path, in code and in JSON. A path that is no
	// valid text would be written there as another path, and what is asked about that one proves nothing.
	if !utf8.ValidString(dir) {
		return "", fmt.Errorf("임시 작업 폴더의 경로(%q)에 UTF-8 로 읽을 수 없는 글자가 있어요. 시험용으로 심는 파일에 이 경로를 그대로 적을 수 없으니, 임시 폴더(TMP, TMPDIR)를 다른 곳으로 옮겨 주세요", s.env.WorkDir)
	}
	return dir, os.MkdirAll(dir, 0o700)
}

// resultAt returns what a report says about one target.
func resultAt(report *trivyx.Report, target string) *trivyx.Result {
	for i := range report.Results {
		if report.Results[i].Target == target {
			return &report.Results[i]
		}
	}
	return nil
}

func canaryFailed(kind string, missing []string) error {
	sort.Strings(missing)
	return fmt.Errorf("Trivy 가 시험용으로 심어 둔 것을 기대한 대로 보고하지 않았어요 (%s 검사: %s). 이 상태에서는 \"아무것도 없음\"이 정말 없다는 뜻인지 알 수 없어서 검사 결과를 쓸 수 없어요", kind, strings.Join(missing, "; "))
}

const (
	// A package with an advisory that has been in the database for years, and a name nothing was ever published
	// under.
	canaryPackage  = "lodash"
	canaryVersion  = "4.17.15"
	canaryAdvisory = "CVE-2021-23337"
	canaryQuiet    = "secgate-canary-quiet"
)

// What the canaries plant to prove that the part of Trivy that reads dependencies is kept from the files that
// send it out of the tree (leftOut): a pom.xml and a conda environment file with a dependency each, and a list
// of packages (CycloneDX) that names the package with the advisory. A report shows every package that was
// read. So were one of these files read, read would refuse the report — or the vulnerability canary would,
// for results nobody planted (vulnCanaryMissing).
const (
	canaryPOM = `<project xmlns="http://maven.apache.org/POM/4.0.0">
  <modelVersion>4.0.0</modelVersion>
  <groupId>invalid.secgate</groupId>
  <artifactId>canary</artifactId>
  <version>1.0.0</version>
  <dependencies>
    <dependency>
      <groupId>invalid.secgate</groupId>
      <artifactId>canary-dependency</artifactId>
      <version>1.0.0</version>
    </dependency>
  </dependencies>
</project>
`
	canaryConda = "name: secgate-canary\ndependencies:\n  - " + canaryQuiet + "=1.0.0\n"
	canarySBOM  = `{
  "bomFormat": "CycloneDX",
  "specVersion": "1.5",
  "version": 1,
  "metadata": {"component": {"bom-ref": "root", "type": "application", "name": "secgate-canary"}},
  "components": [
    {"bom-ref": "pkg:npm/` + canaryPackage + `@` + canaryVersion + `", "type": "library", "name": "` + canaryPackage + `", "version": "` + canaryVersion + `", "purl": "pkg:npm/` + canaryPackage + `@` + canaryVersion + `"}
  ],
  "dependencies": [{"ref": "root", "dependsOn": ["pkg:npm/` + canaryPackage + `@` + canaryVersion + `"]}]
}
`
)

// leftOutFiles are the planted files Trivy must not read as lists of dependencies: one for every pattern of
// leftOut. (Trivy tells the format of an SBOM by what is in the file, not by its name.)
func leftOutFiles() map[string]string {
	return map[string]string{
		"maven/pom.xml":          canaryPOM,
		"conda/environment.yml":  canaryConda,
		"conda/environment.yaml": canaryConda,
		"listed/bom.cdx":         canarySBOM,
		"listed/bom.cdx.json":    canarySBOM,
		"listed/bom.spdx":        canarySBOM,
		"listed/bom.spdx.json":   canarySBOM,
	}
}

// vulnCanaryLocks are the lock files the vulnerability canary plants: the only places its report may name.
var vulnCanaryLocks = map[string]bool{
	"hit/package-lock.json": true, "tooling/package-lock.json": true, "quiet/package-lock.json": true,
	"pins/dev-requirements.txt": true, "floor/requirements.txt": true,
}

// npmLock is a package-lock.json with one dependency.
func npmLock(name, version string, dev bool) string {
	section, flag := "dependencies", ""
	if dev {
		section, flag = "devDependencies", `, "dev": true`
	}
	return fmt.Sprintf(`{
  "name": "secgate-canary",
  "version": "1.0.0",
  "lockfileVersion": 3,
  "requires": true,
  "packages": {
    "": {"name": "secgate-canary", "version": "1.0.0", %q: {%q: %q}},
    "node_modules/%s": {"version": %q%s}
  }
}
`, section, name, version, name, version, flag)
}

// vulnCanary proves, with the options of the real scan:
//
//   - a package with a published advisory is reported (the database is there and has entries);
//   - a lock file without any advisory is listed all the same, with its packages — the comparison of the report
//     with the inventory rests on that;
//   - dependencies for development are listed and examined, and carry the mark by which they are left out
//     when the configuration says so (withoutDevelopment) — and a dependency of the program does not carry it;
//   - the extra file names for requirements files are in effect, and so is the reading of ">=";
//   - the files that would send Trivy out of the tree are not read (leftOut).
func (s *scan) vulnCanary(ctx context.Context, cache string) error {
	dir, err := s.canaryDir("vuln")
	if err != nil {
		return err
	}
	// No folder here is called "dev", "proc" or "sys": Trivy would pass it over (isSubRoot).
	files := map[string]string{
		"hit/package-lock.json":     npmLock(canaryPackage, canaryVersion, false),
		"tooling/package-lock.json": npmLock(canaryPackage, canaryVersion, true),
		"quiet/package-lock.json":   npmLock(canaryQuiet, "1.0.0", false),
		"pins/dev-requirements.txt": canaryQuiet + "==1.0.0\n",
		"floor/requirements.txt":    canaryQuiet + ">=1.0.0\n",
	}
	for rel := range files {
		if !vulnCanaryLocks[rel] {
			return fmt.Errorf("시험용 잠금 파일 %s 이(가) 목록에 없어요", rel)
		}
	}
	for rel, content := range leftOutFiles() {
		files[rel] = content
	}
	if err := plant(dir, files); err != nil {
		return err
	}
	out, err := s.trivy(ctx, trivyRun{
		name: "canary-vuln", scanner: scannerVuln, target: dir, cache: cache, flags: s.vulnFlags(), planted: true,
	})
	if err != nil {
		return err
	}
	if missing := vulnCanaryMissing(out.report); len(missing) > 0 {
		return canaryFailed("의존성 취약점", missing)
	}
	return nil
}

// vulnCanaryMissing lists what the report of the vulnerability canary lacks.
func vulnCanaryMissing(report *trivyx.Report) (missing []string) {
	reported := func(target string) bool {
		result := resultAt(report, target)
		if result == nil {
			return false
		}
		for _, v := range result.Vulnerabilities {
			if v.VulnerabilityID == canaryAdvisory && v.PkgName == canaryPackage {
				return true
			}
		}
		return false
	}
	listed := func(target string) bool {
		result := resultAt(report, target)
		return result != nil && len(result.Packages) > 0
	}
	if !reported("hit/package-lock.json") {
		missing = append(missing, fmt.Sprintf("%s %s 의 %s 를 찾지 못함", canaryPackage, canaryVersion, canaryAdvisory))
	}
	// marked reports whether the planted package of a lock file is listed, and with the mark of a dependency
	// for development.
	marked := func(target string) (dev, found bool) {
		result := resultAt(report, target)
		if result == nil {
			return false, false
		}
		for _, pkg := range result.Packages {
			if pkg.Name == canaryPackage {
				return pkg.Dev, true
			}
		}
		return false, false
	}
	if !reported("tooling/package-lock.json") {
		missing = append(missing, "개발용 의존성을 검사하지 않음")
	}
	if dev, found := marked("tooling/package-lock.json"); !found || !dev {
		missing = append(missing, "개발용 의존성에 개발용이라는 표시가 없음")
	}
	if dev, found := marked("hit/package-lock.json"); !found || dev {
		missing = append(missing, "프로그램의 의존성에 개발용이라는 표시가 있음")
	}
	if !listed("quiet/package-lock.json") {
		missing = append(missing, "취약점이 없는 잠금 파일이 결과 목록에 없음")
	}
	if !listed("pins/dev-requirements.txt") {
		missing = append(missing, "이름이 다른 requirements 파일을 읽지 않음")
	}
	if !listed("floor/requirements.txt") {
		missing = append(missing, "\">=\" 로 적힌 의존성을 읽지 않음")
	}
	for _, result := range report.Results {
		if !vulnCanaryLocks[result.Target] {
			// Where is not said: what an SBOM gives as the place of a package is whatever the SBOM says.
			missing = append(missing, "심어 둔 잠금 파일이 아닌 곳의 의존성을 보고함 (읽지 않게 해 둔 파일을 읽음)")
			break
		}
	}
	return missing
}

// The paths at which Trivy does not look for credentials unless it is told to: one for each of its built-in
// "allow" rules, and one for each of the patterns it skips by default (builtin-allow-rules.go and
// defaultSkipPatterns in pkg/fanal/secret of the pinned version). A token is planted at every one of them.
var (
	canaryAllowed = []string{
		"lib/canary-1.0.dist-info/RECORD", // dist-info
		"tests/canary.env",                // tests
		"example/canary.env",              // examples
		"src/vendor/canary.env",           // vendor
		"usr/share/canary.env",            // usr-dirs
		"src/locales/canary.env",          // locale-dir
		"canary.md",                       // markdown
		"opt/yarn-v1.22.0/canary.env",     // node.js
		"usr/local/go/canary.env",         // golang
		"usr/local/lib/python3.12/c.env",  // python
		"usr/lib/gems/canary.env",         // rubygems
		"usr/src/wordpress/canary.env",    // wordpress
		"var/log/anaconda/canary.env",     // anaconda-log
	}
	canarySkipped = []string{
		"node_modules/canary/canary.env",
		"mod/go.mod", "mod/go.sum", "mod/package-lock.json", "mod/yarn.lock", "mod/pnpm-lock.yaml",
		"mod/Pipfile.lock", "mod/Gemfile.lock",
		"bin/c.jpg", "bin/c.png", "bin/c.gif", "bin/c.doc", "bin/c.pdf", "bin/c.bin", "bin/c.svg", "bin/c.socket",
		"bin/c.deb", "bin/c.rpm", "bin/c.zip", "bin/c.gz", "bin/c.gzip", "bin/c.tar",
	}
)

// canaryWorded is where a token is planted that has the word "example" in it: Trivy's "examples" rule lets
// through every credential that does, wherever it is found.
const canaryWorded = "worded.env"

// secretCanaryPaths lists where the secret canary plants a token: a path nothing is special about, the path of
// the token with the word in it, and every path Trivy would pass over by default.
func secretCanaryPaths() []string {
	return append(append([]string{"canary.env", canaryWorded}, canaryAllowed...), canarySkipped...)
}

// canaryRule is the name of Trivy's rule for the kind of token that is planted.
const canaryRule = "github-pat"

// secretCanary proves that Trivy reads the rules secgate gave it and that, with them, no path, no file name and
// no word in the credential keeps it from being reported. It is always run with secgate's own rules: what a repository's own
// configuration does to the real scan, when that is honoured, is the repository's business.
func (s *scan) secretCanary(ctx context.Context, config, cache string) error {
	dir, err := s.canaryDir("secret")
	if err != nil {
		return err
	}
	paths := secretCanaryPaths()
	files := make(map[string]string, len(paths))
	for _, rel := range paths {
		// A new token for every file and every run: nothing in secgate's source is shaped like a credential, and
		// nothing can be allow-listed in advance.
		token, err := decoy.GitHubToken()
		if err != nil {
			return err
		}
		if rel == canaryWorded {
			token = token[:14] + "example" + token[21:]
		}
		s.env.Redactor.Add(token)
		// On the third line: the line Trivy reports is checked too.
		files[rel] = "# planted by secgate\n\nCANARY_TOKEN=" + token + "\n"
	}
	// Lists of dependencies: this scan reads none (read).
	for rel, content := range leftOutFiles() {
		files[rel] = content
	}
	if err := plant(dir, files); err != nil {
		return err
	}
	out, err := s.trivy(ctx, trivyRun{
		name: "canary-secret", scanner: scannerSecret, target: dir, cache: cache,
		flags: []string{"--secret-config", config}, secretConfig: config, planted: true,
	})
	if err != nil {
		return err
	}
	if missing := secretCanaryMissing(out.report, paths); len(missing) > 0 {
		return canaryFailed("비밀 값", missing)
	}
	return nil
}

// secretCanaryMissing lists the planted tokens the report of the secret canary lacks.
func secretCanaryMissing(report *trivyx.Report, paths []string) (missing []string) {
	for _, rel := range paths {
		found := false
		if result := resultAt(report, rel); result != nil {
			for _, secret := range result.Secrets {
				found = found || (secret.RuleID == canaryRule && secret.StartLine == 3)
			}
		}
		if !found {
			missing = append(missing, rel+" 의 토큰을 찾지 못함")
		}
	}
	if len(missing) > 6 {
		missing = append(missing[:6], fmt.Sprintf("그 밖에 %d곳", len(missing)-6))
	}
	return missing
}

// What the configuration canary plants. The ids are those of the checks built into the pinned version.
const (
	canaryDockerCheck = "DS-0002"  // the image runs as root
	canaryCloudCheck  = "GCP-0001" // a storage bucket is open to everyone
	canaryKubeCheck   = "KSV-0017" // a container is privileged
	canaryStackCheck  = "AWS-0092" // a bucket can be read by everyone
	canaryDockerfile  = "FROM node:14.15.0\nRUN echo hi\n"
	canaryBucket      = `resource "google_storage_bucket" "canary" {
  name     = "secgate-canary"
  location = "US"
}

%s
resource "google_storage_bucket_iam_member" "canary" {
  bucket = google_storage_bucket.canary.name
  role   = "roles/storage.objectViewer"
  member = "allUsers"
}
`
	canaryTemplate = `AWSTemplateFormatVersion: "2010-09-09"
Resources:
%s  Canary:
    Type: AWS::S3::Bucket
    Properties:
      AccessControl: PublicRead
`
	// canaryPod is a manifest, and with the last line taken from a value, the template of a Helm chart.
	canaryPod = `apiVersion: v1
kind: Pod
metadata:
  name: secgate-canary
spec:
  containers:
    - name: canary
      image: registry.example.test/canary:1.0.0
      securityContext:
        privileged: %s
`
)

// misconfigCanary proves:
//
//   - the checks built into Trivy run: on a container build file, on Terraform, on a Kubernetes manifest, on a
//     CloudFormation template, and on a Helm chart, which has to be rendered with its values first;
//   - a build file is recognised by the extra names secgate adds;
//   - an "ignore" comment in the form secgate rewrites it to has no effect;
//   - an "ignore" comment that is in effect, in Terraform and in CloudFormation, is logged — which is how a
//     comment secgate failed to disarm would be noticed.
func (s *scan) misconfigCanary(ctx context.Context, cache string) error {
	dir, err := s.canaryDir("misconfig")
	if err != nil {
		return err
	}
	disarmed, _, ok := trivyx.Neutralise([]byte("# trivy:ignore:*"))
	if !ok {
		return errors.New("\"ignore\" 주석을 무력화하지 못했어요")
	}
	files := map[string]string{
		"docker/Dockerfile":            canaryDockerfile,
		"named/Dockerfile-canary":      canaryDockerfile,
		"dotted/Dockerfile.canary.one": canaryDockerfile,
		"plain/main.tf":                fmt.Sprintf(canaryBucket, string(disarmed)),
		"armed/main.tf":                fmt.Sprintf(canaryBucket, "# trivy:ignore:*"),
		"open/template.yaml":           fmt.Sprintf(canaryTemplate, ""),
		"stack/template.yaml":          fmt.Sprintf(canaryTemplate, "  # trivy:ignore:*\n"),
		"kube/pod.yaml":                fmt.Sprintf(canaryPod, "true"),
		"chart/Chart.yaml":             "apiVersion: v2\nname: secgate-canary\nversion: 0.1.0\n",
		"chart/values.yaml":            "privileged: true\n",
		"chart/templates/pod.yaml":     fmt.Sprintf(canaryPod, "{{ .Values.privileged }}"),
	}
	// Lists of dependencies: this scan reads none (read).
	for rel, content := range leftOutFiles() {
		files[rel] = content
	}
	if err := plant(dir, files); err != nil {
		return err
	}
	out, err := s.trivy(ctx, trivyRun{
		name: "canary-misconfig", scanner: scannerMisconfig, target: dir, cache: cache, flags: misconfigFlags(misconfigScanners), planted: true,
	})
	if err != nil {
		return err
	}
	if missing := misconfigCanaryMissing(out); len(missing) > 0 {
		return canaryFailed("설정 파일", missing)
	}
	return nil
}

// misconfigCanaryMissing lists what the run of the configuration canary lacks.
func misconfigCanaryMissing(out *trivyOutput) (missing []string) {
	failed := func(target, id string) bool {
		result := resultAt(out.report, target)
		if result == nil {
			return false
		}
		for _, m := range result.Misconfigurations {
			if m.ID == id && m.Status == trivyx.StatusFail {
				return true
			}
		}
		return false
	}
	logged := func(file string) bool {
		for _, ignored := range out.ignored {
			if strings.HasPrefix(ignored.where, file+":") {
				return true
			}
		}
		return false
	}
	if !failed("docker/Dockerfile", canaryDockerCheck) {
		missing = append(missing, "Dockerfile 의 "+canaryDockerCheck+" 를 찾지 못함")
	}
	if !failed("named/Dockerfile-canary", canaryDockerCheck) || !failed("dotted/Dockerfile.canary.one", canaryDockerCheck) {
		missing = append(missing, "이름이 다른 Dockerfile 을 읽지 않음")
	}
	if !failed("kube/pod.yaml", canaryKubeCheck) {
		missing = append(missing, "Kubernetes 매니페스트의 "+canaryKubeCheck+" 를 찾지 못함")
	}
	if !failed("open/template.yaml", canaryStackCheck) {
		missing = append(missing, "CloudFormation 의 "+canaryStackCheck+" 를 찾지 못함")
	}
	if !failed("chart/templates/pod.yaml", canaryKubeCheck) {
		missing = append(missing, "Helm 차트를 값으로 만들어 검사하지 못함")
	}
	if !failed("plain/main.tf", canaryCloudCheck) {
		missing = append(missing, "Terraform 의 "+canaryCloudCheck+" 를 찾지 못함 (무력화한 주석이 적용됐을 수 있음)")
	}
	if failed("armed/main.tf", canaryCloudCheck) || !logged("armed/main.tf") {
		missing = append(missing, "Terraform 의 \"ignore\" 주석이 적용될 때 로그가 남지 않음")
	}
	if !logged("stack/template.yaml") {
		missing = append(missing, "CloudFormation 의 \"ignore\" 주석이 적용될 때 로그가 남지 않음")
	}
	return missing
}
