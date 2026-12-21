package trivy

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"os"
	"path"
	"regexp"
	"strings"
	"testing"
	"testing/iotest"

	"go.yaml.in/yaml/v3"

	"github.com/seraphicness/secgate/internal/trivyx"
)

// TestLooksBinary holds the test against the rule of the pinned Trivy, written the other way round: which
// bytes it lets pass.
func TestLooksBinary(t *testing.T) {
	passes := map[byte]bool{7: true, 8: true, 9: true, 10: true, 12: true, 13: true, 27: true}
	for b := 0; b < 256; b++ {
		text := passes[byte(b)] || (b >= 0x20 && b != 0x7f)
		if got := looksBinary([]byte{'a', byte(b), 'c'}); got == text {
			t.Errorf("byte %#02x: binary = %v", b, got)
		}
	}
	if looksBinary(nil) || looksBinary([]byte("plain text\r\n\ttabbed")) {
		t.Error("text was taken for binary data")
	}
}

func TestIsSubRoot(t *testing.T) {
	for rel, want := range map[string]bool{
		"dev": true, "proc": true, "sys": true, "dev/proc": true, "sys/dev/dev": true,
		"Dev": false, "dev2": false, "a/dev": false, "dev/a": false, "dev/a/proc": false, "device": false,
	} {
		if isSubRoot(rel) != want {
			t.Errorf("isSubRoot(%q) = %v", rel, !want)
		}
	}
}

// TestConfigInput: every file one of Trivy's configuration analyzers asks for has to be in the private copy.
// The names are those the "Required" functions of the pinned version accept.
func TestConfigInput(t *testing.T) {
	inputs := []string{
		"Dockerfile", "a/dockerfile", "Dockerfile.prod", "prod.Dockerfile", "Dockerfile-prod", "Containerfile", "my.DOCKERFILE",
		"Dockerfile.prod.arm64", "main.tf", "main.tf.json", "vars.tfvars", "terraform.tfvars.json", "main.tofu", "main.tofu.json",
		"x.TF", ".terraform/modules/modules.json", "Dockerfile.tfplan", "plan.tfplan.json",
		"deploy.yaml", "deploy.yml", "template.JSON", "templates/_helpers.tpl", "Chart.yaml", ".helmignore",
		"chart-1.0.0.tgz", "chart.tar.gz", "chart.tar",
	}
	for _, rel := range inputs {
		if !configInput(rel) {
			t.Errorf("%s is not taken for a file the configuration scan reads", rel)
		}
	}
	// Among them what only the scanner for Ansible would read, which is off, and saved Terraform plans, which
	// are handed to Trivy one by one.
	for _, rel := range []string{
		"plan.tfplan", "tfplan", "a/TFPLAN", "prod.TfPlan",
		"main.go", "README.md", "notes.txt", "logo.png", "app.jar", "script.sh", "values.conf",
		"ansible.cfg", "hosts", "inventory.ini", "playbooks/site", "README", "Makefile", "LICENSE",
	} {
		if configInput(rel) {
			t.Errorf("%s is taken for a file the configuration scan reads", rel)
		}
	}
}

// TestIsDockerfile holds secgate's rule for container build files against the two it stands for: the rule of
// the pinned Trivy and the pattern this provider adds to it.
func TestIsDockerfile(t *testing.T) {
	expression, ok := strings.CutPrefix(dockerfilePattern, typeDockerfile+":")
	if !ok {
		t.Fatalf("the pattern %q is not one for the type %q", dockerfilePattern, typeDockerfile)
	}
	added := regexp.MustCompile(expression)
	// pkg/fanal/analyzer/config/dockerfile.Required of the pinned version.
	trivys := func(base string) bool {
		ext := path.Ext(base)
		for _, file := range []string{"Dockerfile", "Containerfile"} {
			if strings.EqualFold(base, file+ext) || strings.EqualFold(ext, "."+file) {
				return true
			}
		}
		return false
	}
	names := map[string]bool{
		"Dockerfile": true, "dockerfile": true, "DOCKERFILE": true, "Containerfile": true,
		"Dockerfile.prod": true, "Dockerfile.prod.arm64": true, "dockerfile.A.B": true, "Containerfile.x.y": true,
		"Dockerfile-prod": true, "dockerfile_dev": true, "Dockerfile-": true, "Dockerfile.": true,
		"app.Dockerfile": true, "app.prod.dockerfile": true, "x.containerfile": true, ".dockerfile": true,
		"Dockerfile.dockerignore": true, "dockerfile_test.go": true,
		"Dockerfilex": false, "my-dockerfile": false, "xDockerfile": false, "Dockerfiles": false,
		"docker": false, "Dockerfile~": false, "app.dockerfile.j2": false, "": false,
	}
	for name, want := range names {
		if got := isDockerfile(name); got != want {
			t.Errorf("isDockerfile(%q) = %v", name, got)
		}
		for _, dir := range []string{"", "a/b/"} {
			if reads := trivys(name) || added.MatchString(dir+name); name != "" && reads != want {
				t.Errorf("%q: Trivy reads it = %v, and secgate lists it = %v", dir+name, reads, want)
			}
		}
		// Whatever is a build file is in the private copy.
		if want && !configInput(name) {
			t.Errorf("%q is a build file and not an input of the configuration scan", name)
		}
	}
}

func TestOutermostCharts(t *testing.T) {
	charts, archives := outermostCharts(
		[]string{"b/Chart.yaml", "a/charts/sub/Chart.yaml", "a/Chart.yaml", "a-b/Chart.yaml", "a/charts/sub/charts/deep/Chart.yaml"},
		[]string{"a/charts/dep-1.0.0.tgz", "loose/x-1.0.0.tgz", "b/x.tgz", "ab/x.tgz"},
	)
	mustEqual(t, charts, []string{"a-b/Chart.yaml", "a/Chart.yaml", "b/Chart.yaml"})
	mustEqual(t, archives, []string{"ab/x.tgz", "loose/x-1.0.0.tgz"})

	// A chart at the top of the tree takes everything.
	charts, archives = outermostCharts([]string{"sub/Chart.yaml", "Chart.yaml"}, []string{"charts/x.tgz"})
	mustEqual(t, charts, []string{"Chart.yaml"})
	if len(archives) != 0 {
		t.Errorf("archives: %v", archives)
	}
}

// tgz packs files into a gzip-compressed tar archive.
func tgz(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(zw)
	for name, content := range files {
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o600, Size: int64(len(content)), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte(content)); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestHoldsChart(t *testing.T) {
	chart := tgz(t, map[string]string{"app/Chart.yaml": "name: app\n"})
	squeezed := func(text string) []byte {
		var buf bytes.Buffer
		zw := gzip.NewWriter(&buf)
		if _, err := zw.Write([]byte(text)); err != nil {
			t.Fatal(err)
		}
		if err := zw.Close(); err != nil {
			t.Fatal(err)
		}
		return buf.Bytes()
	}
	cases := []struct {
		name string
		data []byte
		want bool
	}{
		{"a chart", chart, true},
		{"an archive of something else", tgz(t, map[string]string{"pkg/readme.txt": "hello\n"}), false},
		{"not an archive", []byte("this is not gzip at all\n"), false},
		{"empty", nil, false},
		{"compressed text that is no archive", squeezed("plain text, compressed"), false},
		{"cut short before anything can be read", chart[:12], false},
	}
	for _, c := range cases {
		if got := holdsChart(bytes.NewReader(c.data)); got != c.want {
			t.Errorf("%s: holdsChart = %v", c.name, got)
		}
	}
}

func TestMarkersAcrossPieces(t *testing.T) {
	for _, text := range []string{"#trivy:ignore:*\n", "# tfsec:ignore:AVD-GCP-0001\n"} {
		for pad := 0; pad < 40; pad++ {
			content := strings.Repeat("x", pad) + "\n" + text + strings.Repeat("y", 50)
			// The buffer is so small, and one of the readers so slow, that the rule is cut at every possible place.
			for _, size := range []int{8, 9, 13, 64} {
				may, err := mayHoldMarker(iotest.OneByteReader(strings.NewReader(content)), make([]byte, size))
				if err != nil || !may {
					t.Fatalf("pad %d, buffer %d, byte by byte: missed %q (%v)", pad, size, text, err)
				}
				may, err = mayHoldMarker(strings.NewReader(content), make([]byte, size))
				if err != nil || !may {
					t.Fatalf("pad %d, buffer %d: missed %q (%v)", pad, size, text, err)
				}
			}
		}
	}
	may, err := mayHoldMarker(strings.NewReader(strings.Repeat("trivy ignore tfsec; trivy;ignore ", 200)), make([]byte, 16))
	if err != nil || may {
		t.Fatalf("found a rule where there is none (%v)", err)
	}
	if _, err := mayHoldMarker(iotest.ErrReader(os.ErrPermission), make([]byte, 16)); err == nil {
		t.Fatal("a read error was swallowed")
	}

	rules, tooBig, err := countMarkers(strings.NewReader("a\n#trivy:ignore:x\nb #tfsec:ignore:y\n trivy:nothing\n"), 60, make([]byte, 16))
	if err != nil || tooBig || rules != 2 {
		t.Fatalf("countMarkers = %d, %v, %v", rules, tooBig, err)
	}
	rules, tooBig, err = countMarkers(strings.NewReader("#trivy:ignore:x\n"), maxMarkerFile+1, make([]byte, 16))
	if err != nil || !tooBig || rules != 0 {
		t.Fatalf("a file over the limit: %d, %v, %v", rules, tooBig, err)
	}
	rules, tooBig, err = countMarkers(strings.NewReader("nothing here\n"), maxMarkerFile+1, make([]byte, 16))
	if err != nil || tooBig || rules != 0 {
		t.Fatalf("a large file without the word: %d, %v, %v", rules, tooBig, err)
	}
}

func TestSecretRules(t *testing.T) {
	var cfg struct {
		Disabled []string `yaml:"disable-allow-rules"`
		Allow    []struct {
			ID    string `yaml:"id"`
			Regex string `yaml:"regex"`
			Path  string `yaml:"path"`
		} `yaml:"allow-rules"`
		Skip yaml.Node `yaml:"skip-patterns"`
	}
	if err := yaml.Unmarshal([]byte(secretRules()), &cfg); err != nil {
		t.Fatal(err)
	}
	// One entry for each built-in rule of the pinned version, and a token planted for each by the canary.
	if len(cfg.Disabled) != 13 || len(canaryAllowed) != len(cfg.Disabled) {
		t.Errorf("%d rules switched off, %d canary paths; the pinned Trivy has 13 built-in allow rules", len(cfg.Disabled), len(canaryAllowed))
	}
	if len(canarySkipped) != 22 {
		t.Errorf("%d canary paths for the patterns Trivy skips by default; it has 23, of which \".git\" is never scanned", len(canarySkipped))
	}
	// An empty list — not a missing key, which would bring the defaults back.
	if cfg.Skip.Kind != yaml.SequenceNode || len(cfg.Skip.Content) != 0 {
		t.Errorf("skip-patterns is not an empty list")
	}
	if len(cfg.Allow) != 1 || cfg.Allow[0].Path != "" {
		t.Fatalf("allow rules: %+v", cfg.Allow)
	}
	// The one thing let through is the key pair of AWS's documentation, and nothing merely shaped like it.
	allow, err := regexp.Compile(cfg.Allow[0].Regex)
	if err != nil {
		t.Fatal(err)
	}
	documented := "AKIA" + "IOSFODNN7" + "EXAMPLE"
	if !allow.MatchString(documented) || allow.MatchString("AKIA"+"IOSFODNN7"+"EXAMPLF") || allow.MatchString("example") {
		t.Errorf("the allow rule %q does not match exactly what it should", cfg.Allow[0].Regex)
	}
	seen := make(map[string]bool)
	for _, rel := range secretCanaryPaths() {
		if seen[rel] {
			t.Errorf("canary path %s is planted twice", rel)
		}
		seen[rel] = true
		// No path may be one Trivy cannot scan at all.
		if first, _, _ := strings.Cut(rel, "/"); isSubRoot(first) || strings.Contains("/"+rel, "/.git/") {
			t.Errorf("canary path %s is in a folder Trivy never enters", rel)
		}
	}
	source, err := os.ReadFile("secret.go")
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(source, []byte(documented)) {
		t.Error("secret.go holds text shaped like a credential")
	}
}

func TestCanaryVerdicts(t *testing.T) {
	advisory := []trivyx.Vulnerability{{VulnerabilityID: canaryAdvisory, PkgName: canaryPackage}}
	pkg := []trivyx.Package{{Name: "x", Version: "1.0.0"}}
	planted := func(dev bool) []trivyx.Package {
		return []trivyx.Package{{Name: canaryPackage, Version: canaryVersion, Dev: dev}}
	}
	full := func() *trivyx.Report {
		return &trivyx.Report{Results: []trivyx.Result{
			{Target: "hit/package-lock.json", Packages: planted(false), Vulnerabilities: advisory},
			{Target: "tooling/package-lock.json", Packages: planted(true), Vulnerabilities: advisory},
			{Target: "quiet/package-lock.json", Packages: pkg},
			{Target: "pins/dev-requirements.txt", Packages: pkg},
			{Target: "floor/requirements.txt", Packages: pkg},
		}}
	}
	if missing := vulnCanaryMissing(full()); len(missing) != 0 {
		t.Errorf("a complete report: %v", missing)
	}
	// Every single thing the canary looks for, taken away in turn. Of the two lock files with the planted
	// package two things are looked for: the advisory, and the mark on the package.
	for i := range full().Results {
		report := full()
		target := report.Results[i].Target
		report.Results = append(report.Results[:i], report.Results[i+1:]...)
		want := 1
		if i < 2 {
			want = 2
		}
		if missing := vulnCanaryMissing(report); len(missing) != want {
			t.Errorf("without %s: %v", target, missing)
		}
	}
	report := full()
	report.Results[0].Vulnerabilities = []trivyx.Vulnerability{{VulnerabilityID: "CVE-0000-0000", PkgName: canaryPackage}}
	if missing := vulnCanaryMissing(report); len(missing) != 1 {
		t.Errorf("another advisory in its place: %v", missing)
	}
	report = full()
	report.Results[2].Packages = nil
	if missing := vulnCanaryMissing(report); len(missing) != 1 {
		t.Errorf("a lock file listed without packages: %v", missing)
	}
	// Development dependencies: they are examined, and marked; the others are not marked.
	report = full()
	report.Results[1].Vulnerabilities = nil
	if missing := vulnCanaryMissing(report); len(missing) != 1 || !strings.Contains(missing[0], "검사하지 않음") {
		t.Errorf("development dependencies not examined: %v", missing)
	}
	report = full()
	report.Results[1].Packages = planted(false)
	if missing := vulnCanaryMissing(report); len(missing) != 1 || !strings.Contains(missing[0], "표시가 없음") {
		t.Errorf("a development dependency without the mark: %v", missing)
	}
	report = full()
	report.Results[1].Packages = pkg
	if missing := vulnCanaryMissing(report); len(missing) != 1 || !strings.Contains(missing[0], "표시가 없음") {
		t.Errorf("the planted development dependency is not listed: %v", missing)
	}
	report = full()
	report.Results[0].Packages = planted(true)
	if missing := vulnCanaryMissing(report); len(missing) != 1 || !strings.Contains(missing[0], "표시가 있음") {
		t.Errorf("a dependency of the program with the mark: %v", missing)
	}

	paths := secretCanaryPaths()
	secrets := &trivyx.Report{}
	for _, rel := range paths {
		secrets.Results = append(secrets.Results, trivyx.Result{Target: rel, Secrets: []trivyx.Secret{{RuleID: canaryRule, StartLine: 3}}})
	}
	if missing := secretCanaryMissing(secrets, paths); len(missing) != 0 {
		t.Errorf("a complete report: %v", missing)
	}
	for i := range paths {
		kept := secrets.Results[i]
		secrets.Results[i] = trivyx.Result{Target: kept.Target}
		if missing := secretCanaryMissing(secrets, paths); len(missing) != 1 || !strings.Contains(missing[0], paths[i]) {
			t.Errorf("without the token at %s: %v", paths[i], missing)
		}
		secrets.Results[i] = kept
	}
	secrets.Results[0].Secrets = []trivyx.Secret{{RuleID: canaryRule, StartLine: 1}}
	if missing := secretCanaryMissing(secrets, paths); len(missing) != 1 {
		t.Errorf("a token reported on the wrong line: %v", missing)
	}
	secrets.Results[0].Secrets = []trivyx.Secret{{RuleID: "aws-access-key-id", StartLine: 3}}
	if missing := secretCanaryMissing(secrets, paths); len(missing) != 1 {
		t.Errorf("a token recognised by another rule: %v", missing)
	}
	// Long lists are cut to what can be read.
	if missing := secretCanaryMissing(&trivyx.Report{}, paths); len(missing) != 7 {
		t.Errorf("an empty report lists %d lines", len(missing))
	}

	fail := func(id string) []trivyx.Misconfiguration {
		return []trivyx.Misconfiguration{{ID: id, Status: trivyx.StatusFail}}
	}
	complete := func() *trivyOutput {
		return &trivyOutput{
			report: &trivyx.Report{Results: []trivyx.Result{
				{Target: "docker/Dockerfile", Misconfigurations: fail(canaryDockerCheck)},
				{Target: "named/Dockerfile-canary", Misconfigurations: fail(canaryDockerCheck)},
				{Target: "dotted/Dockerfile.canary.one", Misconfigurations: fail(canaryDockerCheck)},
				{Target: "plain/main.tf", Misconfigurations: fail(canaryCloudCheck)},
				{Target: "kube/pod.yaml", Misconfigurations: fail(canaryKubeCheck)},
				{Target: "open/template.yaml", Misconfigurations: fail(canaryStackCheck)},
				{Target: "chart/templates/pod.yaml", Misconfigurations: fail(canaryKubeCheck)},
				{Target: "armed/main.tf", Misconfigurations: fail("GCP-0002")},
			}},
			ignored: []ignoredResult{{where: "armed/main.tf:6-10"}, {where: "stack/template.yaml:4-7"}},
		}
	}
	if missing := misconfigCanaryMissing(complete()); len(missing) != 0 {
		t.Errorf("a complete run: %v", missing)
	}
	for i := 0; i < 7; i++ {
		out := complete()
		out.report.Results[i].Misconfigurations[0].Status = "PASS"
		if missing := misconfigCanaryMissing(out); len(missing) != 1 {
			t.Errorf("without the failure at %s: %v", out.report.Results[i].Target, missing)
		}
	}
	for i := 0; i < 2; i++ {
		out := complete()
		out.ignored = append(out.ignored[:i], out.ignored[i+1:]...)
		if missing := misconfigCanaryMissing(out); len(missing) != 1 {
			t.Errorf("without log line %d: %v", i, missing)
		}
	}
	out := complete()
	out.report.Results[7].Misconfigurations = fail(canaryCloudCheck)
	if missing := misconfigCanaryMissing(out); len(missing) != 1 {
		t.Errorf("an ignored result that is reported after all: %v", missing)
	}
}
