package trivy

import (
	"encoding/json"
	"fmt"
	"os"
	"slices"
	"sort"
	"strings"
	"testing"

	"github.com/seraphicness/secgate/internal/checks"
	"github.com/seraphicness/secgate/internal/core"
	"github.com/seraphicness/secgate/internal/decoy"
	"github.com/seraphicness/secgate/internal/providers/ptest"
)

// The tests in this file and in trees_, suppress_ and gaps_integration_test.go run the pinned Trivy, through
// the engine, over trees that are built for the purpose (SECGATE_INTEGRATION=1). What they share is here.

// reported lists the findings of a result, sorted, each as "check id @ location".
func reported(res *core.Result) []string {
	out := make([]string, 0, len(res.Findings))
	for _, f := range res.Findings {
		out = append(out, f.Check+" "+f.ID+" @ "+f.Location.String())
	}
	sort.Strings(out)
	return out
}

// reportedOf lists the findings of the given checks the way reported does.
func reportedOf(res *core.Result, ids ...string) []string {
	var out []string
	for _, line := range reported(res) {
		if check, _, _ := strings.Cut(line, " "); slices.Contains(ids, check) {
			out = append(out, line)
		}
	}
	return out
}

// sameLines fails the test unless two lists hold the same lines, in any order.
func sameLines(t *testing.T, what string, got, want []string) {
	t.Helper()
	got, want = slices.Clone(got), slices.Clone(want)
	sort.Strings(got)
	sort.Strings(want)
	count := make(map[string]int)
	for _, line := range want {
		count[line]++
	}
	var diff []string
	for _, line := range got {
		if count[line] > 0 {
			count[line]--
		} else {
			diff = append(diff, "+ "+line)
		}
	}
	for _, line := range want {
		if count[line] > 0 {
			count[line]--
			diff = append(diff, "- "+line)
		}
	}
	if len(diff) > 0 {
		t.Errorf("%s (+ there and not expected, - expected and not there):\n%s", what, strings.Join(diff, "\n"))
	}
}

// mustReport fails the test unless the run succeeded with exactly the findings given, each written the way
// reported writes it.
func mustReport(t *testing.T, res *core.Result, want ...string) {
	t.Helper()
	ptest.MustBeOK(t, res)
	sameLines(t, "the findings are not the expected ones", reported(res), want)
}

// outcomes lists how the checks of a result ended, each as "id status findings".
func outcomes(res *core.Result) []string {
	out := make([]string, 0, len(res.Checks))
	for _, c := range res.Checks {
		out = append(out, fmt.Sprintf("%s %s %d", c.ID, c.Status, c.Findings))
	}
	sort.Strings(out)
	return out
}

// whole is everything a result says, as the report file holds it.
func whole(t *testing.T, res *core.Result) string {
	t.Helper()
	data, err := json.Marshal(res)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// mustNotSay fails the test when any of the words is anywhere in a result: in a finding, a note, a statistic.
func mustNotSay(t *testing.T, res *core.Result, words ...string) {
	t.Helper()
	text := whole(t, res)
	for _, word := range words {
		if strings.Contains(text, word) {
			t.Errorf("the result says %q", word)
		}
	}
}

// stat returns a statistic of a result as text ("<nil>" when there is none of that name).
func stat(res *core.Result, name string) string {
	return fmt.Sprint(res.Stats[name])
}

// mustCount fails the test unless the statistics given have the values given ("name", value, …).
func mustCount(t *testing.T, res *core.Result, pairs ...any) {
	t.Helper()
	for i := 0; i+1 < len(pairs); i += 2 {
		name := pairs[i].(string)
		if got, want := stat(res, name), fmt.Sprint(pairs[i+1]); got != want {
			t.Errorf("statistic %s is %s, want %s", name, got, want)
		}
	}
}

// show logs everything a result says when the test fails, or when the tests are run with -v.
func show(t *testing.T, res *core.Result) {
	t.Helper()
	t.Cleanup(func() {
		if !t.Failed() && !testing.Verbose() {
			return
		}
		stats, _ := json.Marshal(res.Stats)
		t.Logf("status %s %s\nchecks:\n  %s\nfindings:\n  %s\nnotes:\n  %s\nstats: %s", res.Status, res.Reason,
			strings.Join(outcomes(res), "\n  "), strings.Join(reported(res), "\n  "), strings.Join(res.Notes, "\n  "), stats)
	})
}

// decoyToken returns text in the shape of a credential that is valid nowhere, made now.
func decoyToken(t *testing.T) string {
	t.Helper()
	token, err := decoy.GitHubToken()
	if err != nil {
		t.Fatal(err)
	}
	return token
}

// tree writes the files given (path below the root → content) into a new folder and returns it.
func tree(t *testing.T, files map[string]string) string {
	t.Helper()
	root := t.TempDir()
	for rel, content := range files {
		ptest.WriteFile(t, root, rel, content)
	}
	return root
}

// listing lists the findings of a result the way reported does, with the advisories about one package at one
// place folded into a single line, "sca.vuln * @ place". Which advisories are published for a version changes
// from day to day; what the trees below are about is where something is found.
func listing(res *core.Result) []string {
	seen := make(map[string]bool)
	out := make([]string, 0, len(res.Findings))
	for _, f := range res.Findings {
		line := f.Check + " " + f.ID + " @ " + f.Location.String()
		if f.Kind == core.KindVuln {
			line = f.Check + " * @ " + f.Location.String()
			if seen[line] {
				continue
			}
			seen[line] = true
		}
		out = append(out, line)
	}
	sort.Strings(out)
	return out
}

// mustList fails the test unless the run succeeded with exactly the findings given, each written the way
// listing writes it.
func mustList(t *testing.T, res *core.Result, want ...string) {
	t.Helper()
	ptest.MustBeOK(t, res)
	sameLines(t, "the findings are not the expected ones", listing(res), want)
}

// below lists, the way listing does, the findings at a folder of the tree and in it.
func below(res *core.Result, dir string) []string {
	part := &core.Result{}
	for _, f := range res.Findings {
		if f.Location.Path == dir || strings.HasPrefix(f.Location.Path, dir+"/") {
			part.Findings = append(part.Findings, f)
		}
	}
	return listing(part)
}

// mustBeBelow fails the test unless the findings at a folder of the tree and in it are exactly the ones given.
func mustBeBelow(t *testing.T, res *core.Result, dir string, want ...string) {
	t.Helper()
	sameLines(t, "what is reported in "+dir, below(res, dir), want)
}

// mustNote fails the test unless one of the notes of a result is the text given.
func mustNote(t *testing.T, res *core.Result, want string) {
	t.Helper()
	if !slices.Contains(res.Notes, want) {
		t.Errorf("no note %q among:\n  %s", want, strings.Join(res.Notes, "\n  "))
	}
}

// defectsToo is the variable that makes the tests marked with knownDefect run.
const defectsToo = "SECGATE_DEFECTS"

// knownDefect marks a test that asserts what would be right and fails today, for a defect of the provider that
// is known and not fixed: the test is skipped, with the defect as the reason, so that the suite stays green.
// With SECGATE_DEFECTS=1 it runs, and fails for as long as the defect is there. The mark comes out with the fix.
func knownDefect(t *testing.T, what string) {
	t.Helper()
	if os.Getenv(defectsToo) != "" {
		t.Logf("a known defect, run all the same (%s): %s", defectsToo, what)
		return
	}
	t.Skip("DEFECT: " + what)
}

// What the trees of these tests are made of, and what the pinned Trivy reports for each piece.
const (
	// plainImage is a container build file that runs as root and declares no health check.
	plainImage = "FROM alpine:3.20\nRUN echo hello\n"
	// openStack is a CloudFormation template with a storage bucket anyone can read.
	openStack = "AWSTemplateFormatVersion: \"2010-09-09\"\nResources:\n  Bucket:\n    Type: AWS::S3::Bucket\n    Properties:\n      AccessControl: PublicRead\n"
	// vulnerablePins is a requirements file with a version of a package that has published advisories.
	vulnerablePins = "pyyaml==5.3\n"
)

// openBucket is Terraform code for a storage bucket anyone can read: four lines.
func openBucket(name string) string {
	return fmt.Sprintf("resource \"aws_s3_bucket\" %q {\n  bucket = %q\n  acl    = \"public-read\"\n}\n", name, strings.ReplaceAll(name, "_", "-"))
}

// bucketChecks are the checks that fail for the declaration of such a bucket. One more, canaryPublic, fails for
// the line that opens it to everybody.
var bucketChecks = []string{"AWS-0086", "AWS-0087", "AWS-0089", "AWS-0090", "AWS-0091", "AWS-0093", "AWS-0094", "AWS-0132"}

// bucketFindings lists what is reported for an open bucket that is declared at a line of a Terraform file.
func bucketFindings(file string, line int, resource string) []string {
	out := make([]string, 0, len(bucketChecks)+1)
	for _, id := range bucketChecks {
		out = append(out, fmt.Sprintf("iac.misconfig %s @ %s:%d (%s)", id, file, line, resource))
	}
	return append(out, fmt.Sprintf("iac.misconfig %s @ %s:%d (%s)", canaryPublic, file, line+2, resource))
}

// stackFindings lists what is reported for openStack when its bucket starts at a line of the template (the
// third, unless something was put before it).
func stackFindings(file string, line int) []string {
	out := make([]string, 0, len(bucketChecks)+1)
	for _, id := range bucketChecks {
		out = append(out, fmt.Sprintf("iac.misconfig %s @ %s:%d (%s:%d-%d)", id, file, line, file, line, line+3))
	}
	return append(out, fmt.Sprintf("iac.misconfig %s @ %s:%d (Bucket)", canaryPublic, file, line+3))
}

// imageFindings lists what is reported for plainImage.
func imageFindings(file string) []string {
	return []string{"container.build DS-0002 @ " + file, "container.build DS-0026 @ " + file}
}

// lodashAt is the line listing writes for the vulnerable package of npmLock(canaryPackage, canaryVersion, …).
func lodashAt(file string) string {
	return "sca.vuln * @ " + canaryPackage + "@" + canaryVersion + " — " + file
}

// tokenAt is the line reported for a decoy token on a line of a file.
func tokenAt(file string, line int) string {
	return fmt.Sprintf("secret.files %s @ %s:%d", canaryRule, file, line)
}

// joined puts lists of lines together.
func joined(lists ...[]string) []string {
	var out []string
	for _, list := range lists {
		out = append(out, list...)
	}
	return out
}

// fixtureAdvisories are the advisories published for the dependencies of the vulnerable fixture, by where the
// dependency is declared.
var fixtureAdvisories = map[string][]string{
	"smallvec@0.6.9 — svc/Cargo.lock":        {"CVE-2018-25023", "CVE-2019-15551", "CVE-2019-15554", "CVE-2021-25900", "GHSA-66p5-j55p-32r9"},
	"time@0.1.43 — svc/Cargo.lock":           {"CVE-2020-26235"},
	"lodash@4.17.15 — app/package-lock.json": {"CVE-2020-8203", "CVE-2020-28500", "CVE-2021-23337", "CVE-2025-13465", "CVE-2026-4800", "NSWG-ECO-516"},
	"minimist@1.2.0 — app/package-lock.json": {"CVE-2020-7598", "CVE-2021-44906"},
}

// The vulnerable fixture, in full: which check reports what, and where.
//
// What the checks built into the pinned Trivy and its secret rules report is the same on every run, and is
// held to the line. The vulnerability database is not pinned — it is refreshed from day to day — so of the
// advisories every one known when this was written must be reported, and one that was published since is let
// through as long as it is about one of the fixture's four dependencies. Anything else — another package,
// another file, a gap — fails.
func TestVulnerableFixture(t *testing.T) {
	ptest.Integration(t)
	res := ptest.Run(t, New(), ptest.Vulnerable(t), "")
	ptest.MustBeOK(t, res)

	sameLines(t, "container build files", reportedOf(res, checks.ContainerBuild.ID), []string{
		"container.build DS-0002 @ Dockerfile",
		"container.build DS-0004 @ Dockerfile:7",
		"container.build DS-0026 @ Dockerfile",
		"container.build DS-0002 @ image/Dockerfile",
		"container.build DS-0026 @ image/Dockerfile",
		"container.build DS-0002 @ image/Dockerfile.clean",
		"container.build DS-0026 @ image/Dockerfile.clean",
	})
	sameLines(t, "infrastructure files", reportedOf(res, checks.IaCMisconfig.ID), []string{
		"iac.misconfig GCP-0001 @ infra/main.tf:10 (google_storage_bucket_iam_member.public)",
		"iac.misconfig GCP-0002 @ infra/main.tf:2 (google_storage_bucket.public)",
		"iac.misconfig GCP-0027 @ infra/main.tf:22 (google_compute_firewall.ssh_world)",
		"iac.misconfig GCP-0030 @ infra/main.tf:41 (google_compute_instance.vm)",
		"iac.misconfig GCP-0031 @ infra/main.tf:38 (network_interface)",
		"iac.misconfig GCP-0032 @ infra/main.tf:41 (google_compute_instance.vm)",
		"iac.misconfig GCP-0033 @ infra/main.tf:30 (google_compute_instance.vm)",
		"iac.misconfig GCP-0036 @ infra/main.tf:41 (google_compute_instance.vm)",
		"iac.misconfig GCP-0041 @ infra/main.tf:25 (google_compute_instance.vm)",
		"iac.misconfig GCP-0044 @ infra/main.tf:47 (google_compute_instance.vm)",
		"iac.misconfig GCP-0045 @ infra/main.tf:25 (google_compute_instance.vm)",
		"iac.misconfig GCP-0066 @ infra/main.tf:2 (google_storage_bucket.public)",
		"iac.misconfig GCP-0067 @ infra/main.tf:25 (google_compute_instance.vm)",
		"iac.misconfig GCP-0070 @ infra/main.tf:22 (google_compute_firewall.ssh_world)",
		"iac.misconfig GCP-0071 @ infra/main.tf:22 (google_compute_firewall.ssh_world)",
		"iac.misconfig GCP-0073 @ infra/main.tf:13 (google_compute_firewall.ssh_world)",
		"iac.misconfig GCP-0077 @ infra/main.tf:2 (google_storage_bucket.public)",
		"iac.misconfig GCP-0078 @ infra/main.tf:2 (google_storage_bucket.public)",
	})
	sameLines(t, "credentials", reportedOf(res, checks.SecretFiles.ID), []string{
		"secret.files github-pat @ config/settings.env:2",
	})

	// Dependencies: every advisory known, and nothing about anything but the four packages.
	known := 0
	for where, ids := range fixtureAdvisories {
		for _, id := range ids {
			known++
			if !slices.Contains(reported(res), "sca.vuln "+id+" @ "+where) {
				t.Errorf("%s is not reported for %s", id, where)
			}
		}
	}
	vulns := reportedOf(res, checks.SCAVuln.ID)
	for _, line := range vulns {
		_, where, _ := strings.Cut(line, " @ ")
		if _, planted := fixtureAdvisories[where]; !planted {
			t.Errorf("a finding about dependencies that is not about one of the fixture's packages: %s", line)
		}
	}
	if len(vulns) > known {
		t.Logf("%d advisories were published for the fixture's packages since this test was written", len(vulns)-known)
	}
	for _, f := range res.Findings {
		if f.Kind == core.KindGap {
			t.Errorf("something was not examined: %s @ %s", f.ID, f.Location.String())
		}
	}

	sameLines(t, "the checks", outcomes(res), []string{
		"container.build fail 7",
		"iac.misconfig fail 18",
		fmt.Sprintf("sca.vuln fail %d", len(vulns)),
		"secret.files fail 1",
	})
	mustCount(t, res,
		"files", 15, "lockFiles", 2, "packages", 5, "vulnerabilities", len(vulns), "secrets", 1,
		"dockerfiles", 3, "configFiles", 5, "configChecksFailed", 25, "configChecksPassed", 124,
		"gaps", nil, "droppedForeign", nil)
}

// The harmless fixture: every check ran, and none has anything to say.
func TestCleanFixture(t *testing.T) {
	ptest.Integration(t)
	res := ptest.Run(t, New(), ptest.Clean(t), "")
	ptest.MustBeClean(t, res)
	sameLines(t, "the checks", outcomes(res), []string{
		"container.build pass 0", "iac.misconfig pass 0", "sca.vuln pass 0", "secret.files pass 0",
	})
	mustCount(t, res,
		"files", 3, "lockFiles", 0, "packages", 0, "vulnerabilities", 0, "secrets", 0,
		"dockerfiles", 0, "configFiles", 0, "configChecksFailed", 0, "configChecksPassed", 0,
		"gaps", nil, "droppedForeign", nil)
	if len(res.Notes) != 0 {
		t.Errorf("notes about a tree with nothing to note: %q", res.Notes)
	}
}
