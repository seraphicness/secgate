package trivy

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/seraphicness/secgate/internal/core"
	"github.com/seraphicness/secgate/internal/decoy"
	"github.com/seraphicness/secgate/internal/providers/ptest"
	"github.com/seraphicness/secgate/internal/trivyx"
)

// The tests in this file run the pinned Trivy (SECGATE_INTEGRATION=1).

// liveScan makes the state of a run over root with the pinned Trivy, the way Run makes it.
func liveScan(t *testing.T, root string) *scan {
	t.Helper()
	ptest.Integration(t)
	made := newScan(t, root, "")
	s, err := begin(context.Background(), made.env, made.res)
	if err != nil {
		t.Fatal(err)
	}
	s.inv = made.inv
	return s
}

// database returns a cache that holds the vulnerability database.
func database(t *testing.T, s *scan) string {
	t.Helper()
	db, err := trivyx.Prepare(context.Background(), s.env.Tools, s.tool, s.cwd, s.maxDBAge(), s.now())
	if err != nil {
		t.Fatal(err)
	}
	return db.CacheDir
}

// unprotected takes from a command line what keeps Trivy from the files that send it out of the tree.
func unprotected(args []string) []string {
	var out []string
	for i := 0; i < len(args); i++ {
		if (args[i] == "--skip-files" || args[i] == "--pkg-types") && i+1 < len(args) {
			i++
			continue
		}
		out = append(out, args[i])
	}
	return out
}

// everyKind returns one run of each kind over a folder, with the options of the real scans.
func everyKind(t *testing.T, s *scan, tree string) []trivyRun {
	t.Helper()
	return []trivyRun{
		{name: "vuln", scanner: scannerVuln, target: tree, root: tree, cache: database(t, s), flags: s.vulnFlags()},
		{name: "secret", scanner: scannerSecret, target: tree, root: tree, cache: filepath.Join(s.env.WorkDir, "secret-cache")},
		{
			name: "misconfig", scanner: scannerMisconfig, target: tree, root: tree, cache: filepath.Join(s.env.WorkDir, "misconfig-cache"),
			flags: misconfigFlags(misconfigScanners), plain: misconfigFlags(plainScanners),
		},
	}
}

// What the canaries plant for the files Trivy is kept from is read by the pinned Trivy the moment it is let at
// it, in every kind of scan — and then the report is refused. So a canary fails when the options that keep
// Trivy from those files stop working; with them, nothing of the files is read.
func TestKeptFromWhatSendsItOut(t *testing.T) {
	ptest.Integration(t)
	tree := filepath.Join(t.TempDir(), "tree")
	if err := plant(tree, leftOutFiles()); err != nil {
		t.Fatal(err)
	}
	s := liveScan(t, tree)
	ctx := context.Background()
	for _, run := range everyKind(t, s, tree) {
		out, err := s.trivy(ctx, run)
		if err != nil {
			t.Errorf("%s: %v", run.name, err)
			continue
		}
		for _, result := range out.report.Results {
			if result.Class == trivyx.ClassLangPkgs || len(result.Packages) > 0 {
				t.Errorf("%s: dependencies were read from %q (%s)", run.name, result.Target, result.Type)
			}
		}

		// The same run without the options.
		report := filepath.Join(t.TempDir(), "report.json")
		args, err := s.arguments(run, report, time.Minute)
		if err != nil {
			t.Fatal(err)
		}
		bare := unprotected(args)
		if len(bare) == len(args) {
			t.Fatalf("%s: nothing on the command line keeps Trivy from these files: %q", run.name, args)
		}
		log, err := s.launch(ctx, bare, 2*time.Minute)
		if err != nil {
			t.Fatalf("%s without the options: %v", run.name, err)
		}
		if _, _, err := s.read(run, log, report); err == nil || !strings.Contains(err.Error(), "읽지 않게 해 둔") {
			t.Errorf("%s without the options: the report was not refused: %v", run.name, err)
		}
		got, err := trivyx.ReadReport(report)
		if err != nil {
			t.Fatal(err)
		}
		read := map[string]string{
			"maven/pom.xml": "pom", "conda/environment.yml": "conda-environment", "conda/environment.yaml": "conda-environment",
		}
		for rel, kind := range read {
			result := resultAt(got, rel)
			if result == nil || result.Class != trivyx.ClassLangPkgs || result.Type != kind || len(result.Packages) == 0 {
				t.Errorf("%s without the options: %s is not reported as read (%+v)", run.name, rel, result)
			}
		}
		// The pinned Trivy does not read SBOM files when it scans a folder. Should that change, the packages
		// they list show up here — and the vulnerability canary fails on a result nobody planted a lock file
		// for.
		for _, result := range got.Results {
			if _, known := read[result.Target]; !known && (result.Class == trivyx.ClassLangPkgs || len(result.Packages) > 0) {
				t.Errorf("%s without the options: packages at %q (%s): Trivy reads SBOM files now", run.name, result.Target, result.Type)
			}
		}
	}
}

const (
	// A project whose files name places outside of it.
	leavingPOM = `<project xmlns="http://maven.apache.org/POM/4.0.0">
  <modelVersion>4.0.0</modelVersion>
  <groupId>com.example</groupId>
  <artifactId>app</artifactId>
  <version>1.0.0</version>
  <packaging>pom</packaging>
  <modules>
    <module>../outside</module>
  </modules>
</project>
`
	outsidePOM = `<project xmlns="http://maven.apache.org/POM/4.0.0">
  <modelVersion>4.0.0</modelVersion>
  <groupId>com.elsewhere</groupId>
  <artifactId>outside-only</artifactId>
  <version>9.9.9</version>
  <dependencies>
    <dependency>
      <groupId>org.apache.logging.log4j</groupId>
      <artifactId>log4j-core</artifactId>
      <version>2.14.1</version>
    </dependency>
  </dependencies>
</project>
`
	outsideConda = `{"name":"numpy","version":"1.21.0","license":"LICENSE-READ-FROM-OUTSIDE"}` + "\n"
)

// outsideWords are what only the files outside the tree say.
var outsideWords = []string{"outside-only", "com.elsewhere", "9.9.9", "log4j", "CVE-2021-44228", "LICENSE-READ-FROM-OUTSIDE", "numpy"}

// leavingTree makes a project below base whose pom.xml names a module beside the tree and whose conda
// environment file names a folder there, with one lock file that is examined as usual. The folder beside the
// tree is made only when asked for.
func leavingTree(t *testing.T, base string, withOutside bool) (root string) {
	t.Helper()
	root = filepath.Join(base, "tree")
	outside := filepath.Join(base, "outside")
	ptest.WriteFile(t, root, "pom.xml", leavingPOM)
	ptest.WriteFile(t, root, "environment.yml", "name: app\ndependencies:\n  - numpy=1.21.0\nprefix: "+filepath.ToSlash(filepath.Join(outside, "condaenv"))+"\n")
	ptest.WriteFile(t, root, "service/pom.xml", strings.Replace(leavingPOM, "../outside", "../../outside", 1))
	ptest.WriteFile(t, root, "app/package-lock.json", npmLock(canaryPackage, canaryVersion, false))
	if withOutside {
		ptest.WriteFile(t, outside, "pom.xml", outsidePOM)
		ptest.WriteFile(t, outside, "condaenv/conda-meta/numpy-1.21.0-py39.json", outsideConda)
	}
	return root
}

// comparable is a result without what differs from one run to the next, and without the statistics named.
func comparable(t *testing.T, res *core.Result, without ...string) string {
	t.Helper()
	type finding struct {
		Check, ID, Severity, Title, Where, Description, Remediation, Evidence string
	}
	var findings []finding
	for _, f := range res.Findings {
		findings = append(findings, finding{f.Check, f.ID, string(f.Severity), f.Title, f.Location.String(), f.Description, f.Remediation, f.Evidence})
	}
	sort.Slice(findings, func(i, j int) bool {
		a, b := findings[i], findings[j]
		return a.Check+a.ID+a.Where < b.Check+b.ID+b.Where
	})
	stats := map[string]any{}
	for name, value := range res.Stats {
		if name != "db" && !slices.Contains(without, name) {
			stats[name] = value
		}
	}
	data, err := json.MarshalIndent(struct {
		Status, Reason any
		Checks         any
		Findings       []finding
		Notes          any
		Stats          map[string]any
	}{res.Status, res.Reason, res.Checks, findings, res.Notes, stats}, "", " ")
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// differing lists the lines only one of two texts has.
func differing(got, want string) string {
	count := map[string]int{}
	for _, line := range strings.Split(want, "\n") {
		count[line]++
	}
	var out []string
	for _, line := range strings.Split(got, "\n") {
		if count[line] > 0 {
			count[line]--
		} else {
			out = append(out, "+ "+line)
		}
	}
	for _, line := range strings.Split(want, "\n") {
		if count[line] > 0 {
			count[line]--
			out = append(out, "- "+line)
		}
	}
	return strings.Join(out, "\n")
}

// A pom.xml and a conda environment file name places outside the tree. Nothing of those places is in the
// result, the files are reported as not examined, and the result is the same whether the places exist or not.
func TestFilesOutsideTheTreeStayOut(t *testing.T) {
	ptest.Integration(t)
	with := ptest.Run(t, New(), leavingTree(t, t.TempDir(), true), "")
	without := ptest.Run(t, New(), leavingTree(t, t.TempDir(), false), "")
	for name, res := range map[string]*core.Result{"with the folder outside": with, "without it": without} {
		ptest.MustBeOK(t, res)
		text := comparable(t, res)
		for _, word := range outsideWords {
			if strings.Contains(text, word) {
				t.Errorf("%s: the result says %q", name, word)
			}
		}
		for id, where := range map[string][]string{
			gapMaven: {"pom.xml", "service/pom.xml"}, gapConda: {"environment.yml"}, canaryAdvisory: {"app/package-lock.json"},
		} {
			for _, rel := range where {
				if found := ptest.Find(res, id, rel); len(found) == 0 {
					t.Errorf("%s: no %s at %s\n  %s", name, id, rel, strings.Join(ptest.Listing(res), "\n  "))
				}
			}
		}
		if got := len(ptest.Find(res, gapMaven, "")); got != 2 {
			t.Errorf("%s: %d findings %s", name, got, gapMaven)
		}
		if got := len(ptest.Find(res, gapLockUnread, "")); got != 0 {
			t.Errorf("%s: %d findings %s", name, got, gapLockUnread)
		}
	}
	if a, b := comparable(t, with), comparable(t, without); a != b {
		t.Errorf("the result tells whether the folder outside exists (+ with it, - without):\n%s", differing(a, b))
	}
}

// A project in a folder whose path is made of what options and patterns give a meaning to: a comma parts the
// values of a list, brackets and braces belong to patterns. It is examined like any other — what is to be
// skipped is skipped, what is to be read is read.
func TestUnusualPathOfTheTree(t *testing.T) {
	ptest.Integration(t)
	token, err := decoy.GitHubToken()
	if err != nil {
		t.Fatal(err)
	}
	build := func(base string) string {
		root := leavingTree(t, base, true)
		// A tool folder, which is left out by its name: what is in it is not the project's.
		ptest.WriteFile(t, root, "node_modules/planted/package-lock.json", npmLock(canaryPackage, canaryVersion, false))
		ptest.WriteFile(t, root, "node_modules/planted/pom.xml", leavingPOM)
		ptest.WriteFile(t, root, "config/settings.env", "# settings\nTOKEN="+token+"\n")
		ptest.WriteFile(t, root, "Dockerfile", "FROM alpine:3.19\nCMD [\"sh\"]\n")
		ptest.WriteFile(t, root, "bom.cdx.json", canarySBOM)
		return root
	}
	plain := ptest.Run(t, New(), build(t.TempDir()), "")
	ptest.MustBeOK(t, plain)
	for id, rel := range map[string]string{
		canaryAdvisory: "app/package-lock.json", canaryRule: "config/settings.env", canaryDockerCheck: "Dockerfile",
		gapMaven: "pom.xml", gapConda: "environment.yml", gapSBOM: "bom.cdx.json",
	} {
		ptest.MustFind(t, plain, id, rel)
	}
	if text := comparable(t, plain); strings.Contains(text, "node_modules/planted") {
		t.Errorf("the tool folder was examined:\n%s", text)
	}
	// The size of the tree is left out: one of its files holds the path of the folder beside it.
	want := comparable(t, plain, "bytes")
	for _, word := range append([]string{token}, outsideWords...) {
		if strings.Contains(want, word) {
			t.Errorf("the result says %q", word)
		}
	}

	for _, name := range []string{"a,b", "[ab]", "{a,b}", "a b, c", "x[!a]*y", "comma,[brackets]{braces} 'quote' $dollar %percent ^ & ; = + ~ # @ !"} {
		base := filepath.Join(t.TempDir(), name)
		if err := os.MkdirAll(base, 0o700); err != nil {
			t.Logf("this system does not let a folder be called %q: %v", name, err)
			continue
		}
		res := ptest.Run(t, New(), build(base), "")
		if got := comparable(t, res, "bytes"); got != want {
			t.Errorf("below a folder called %q the result is another (+ there, - in a plain folder):\n%s", name, differing(got, want))
		}
	}
}
