package trivy

import (
	"archive/zip"
	"bytes"
	"context"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/seraphicness/secgate/internal/core"
	"github.com/seraphicness/secgate/internal/providers/ptest"
	"github.com/seraphicness/secgate/internal/trivyx"
)

// This file is about what Trivy cannot do with a file, and about what this provider does not examine: inputs
// in a form Trivy does not expect, and every gap the package documentation names — each pinned next to the
// same thing where it is caught, so that the day a gap is closed its test fails and the documentation is
// brought up to date.

// wide stores a text of plain characters the way an editor does that writes UTF-16 or UTF-32: the byte order
// mark, then every character in units of two or four bytes.
func wide(text string, size int, bigEndian bool) string {
	var out []byte
	for _, r := range "\uFEFF" + text {
		unit := make([]byte, size)
		for i := 0; i < size; i++ {
			at := i
			if bigEndian {
				at = size - 1 - i
			}
			unit[at] = byte(r >> (8 * i))
		}
		out = append(out, unit...)
	}
	return string(out)
}

// Inputs in a form Trivy does not expect.
func TestOddInputs(t *testing.T) {
	ptest.Integration(t)
	token := decoyToken(t)
	settings := "# settings\nTOKEN=" + token + "\n"
	extraNames := []string{"Dockerfile-prod", "dockerfile_dev", "Dockerfile.prod.arm64", "Containerfile"}
	broken := map[string]string{
		"broken/npm/package-lock.json": "{\"lockfileVersion\": 3, \"packages\": {\n",
		"broken/cargo/Cargo.lock":      "[[package]\nname = \n",
		"broken/go/go.mod":             "module example.test/broken\n\nrequire (\n",
		"broken/pipenv/Pipfile.lock":   "{\"default\": [",
	}
	files := map[string]string{
		"wide/utf16.env":          wide(settings, 2, false),
		"wide/utf16-reversed.env": wide(settings, 2, true),
		"wide/utf32.env":          wide(settings, 4, false),
		"wide/utf32-reversed.env": wide(settings, 4, true),
		"empty/package-lock.json": "{\"lockfileVersion\": 3, \"packages\": {}}\n",
	}
	for _, name := range extraNames {
		files["build/"+name] = plainImage
	}
	for rel, content := range broken {
		files[rel] = content
	}
	res := ptest.Run(t, New(), tree(t, files), "")
	show(t, res)
	ptest.MustBeOK(t, res)

	// Text in units of two or four bytes is binary data to Trivy. It is examined in a copy.
	t.Run("text stored as UTF-16 or UTF-32", func(t *testing.T) {
		mustBeBelow(t, res, "wide",
			tokenAt("wide/utf16.env", 2), tokenAt("wide/utf16-reversed.env", 2), tokenAt("wide/utf32.env", 2), tokenAt("wide/utf32-reversed.env", 2))
		mustCount(t, res, "wideTextFiles", 4, "secrets", 4, "binaryFiles", nil)
		mustNote(t, res, "UTF-16·UTF-32 로 저장된 텍스트 파일 4개는 Trivy 가 그대로는 읽지 못해서, UTF-8 로 바꾼 사본으로 검사했어요.")
		mustNotSay(t, res, token)
	})

	// Names Trivy does not take for a container build file by itself.
	t.Run("build files under other names", func(t *testing.T) {
		var want []string
		for _, name := range extraNames {
			want = append(want, imageFindings("build/"+name)...)
		}
		mustBeBelow(t, res, "build", want...)
		mustCount(t, res, "dockerfiles", len(extraNames))
	})

	// A lock file Trivy cannot parse is missing from its report without a word. One that lists no package is
	// missing as well, and rightly.
	t.Run("lock files that cannot be read, or hold nothing", func(t *testing.T) {
		var want []string
		for rel := range broken {
			want = append(want, "sca.vuln gap.lockfile-unread @ "+rel)
		}
		mustBeBelow(t, res, "broken", want...)
		mustBeBelow(t, res, "empty")
		mustCount(t, res, "lockFiles", len(broken)+1, "emptyLockFiles", 1, "packages", 0,
			"gaps", fmt.Sprintf("map[gap.lockfile-unread:%d]", len(broken)))
	})

	if got, want := len(listing(res)), 4+2*len(extraNames)+len(broken); got != want {
		t.Errorf("%d findings, want %d:\n  %s", got, want, strings.Join(listing(res), "\n  "))
	}

	// The files of an operating system in the tree — a root file system that was checked in. Its packages are
	// examined like dependencies. They belong to no file: the place is the folder, and the system is named.
	t.Run("packages of an operating system", func(t *testing.T) {
		res := ptest.Run(t, New(), tree(t, map[string]string{
			"etc/os-release":       "NAME=\"Alpine Linux\"\nID=alpine\nVERSION_ID=3.19.0\nPRETTY_NAME=\"Alpine Linux v3.19\"\n",
			"lib/apk/db/installed": "P:openssl\nV:3.1.4-r0\nA:x86_64\nL:Apache-2.0\no:openssl\n\n",
		}), "")
		show(t, res)
		// This release of the system gets no updates any more, which is reported as well: what became
		// known since is in no list.
		mustList(t, res, "sca.vuln * @ openssl@3.1.4-r0", "sca.vuln gap.os-unmatched @ ")
		advisories := 0
		for _, f := range res.Findings {
			if f.Kind != core.KindVuln {
				continue
			}
			advisories++
			if f.Location.Path != "" || f.Location.Package != "openssl" || f.Location.Version != "3.1.4-r0" || f.Location.Resource != "운영체제 패키지 (alpine 3.19.0)" {
				t.Errorf("%s is reported at %+v", f.ID, f.Location)
			}
		}
		mustCount(t, res, "packages", 1, "vulnerabilities", advisories, "lockFiles", 0, "gaps", "map[gap.os-unmatched:1]")
	})
}

// podTemplate is a template of a Helm chart for a pod with one container. metadata is put below the name of
// the pod, before in front of the container, and privileged is what the template says about running it
// privileged.
func podTemplate(name, metadata, before, privileged string) string {
	return "apiVersion: v1\nkind: Pod\nmetadata:\n  name: " + name + "\n" + metadata + "spec:\n  containers:\n" + before +
		"    - name: main\n      image: registry.example.test/main:1.0.0\n      securityContext:\n        privileged: " + privileged + "\n"
}

// chartIn adds the files of a Helm chart to a tree.
func chartIn(files map[string]string, dir, values, template string) {
	files[dir+"/Chart.yaml"] = "apiVersion: v2\nname: chart\nversion: 0.1.0\n"
	files[dir+"/values.yaml"] = values
	files[dir+"/templates/pod.yaml"] = template
}

// savedPlan is a plan as "terraform plan -out" saves it: an archive that holds the plan and the configuration
// it was made from — the code of the root module and of every module, and a list that says in which folder,
// seen from the root module, each module was. Here the root module has a bucket open to everybody and uses one
// module, which has another.
func savedPlan(t *testing.T, moduleDir string) string {
	t.Helper()
	source := moduleDir
	if !strings.HasPrefix(source, ".") {
		source = "./" + source
	}
	files := map[string]string{
		// A plan without a single value for a variable.
		"tfplan":                 "",
		"tfconfig/modules.json":  fmt.Sprintf(`[{"Key":"","Source":"","Dir":"."},{"Key":"net","Source":%q,"Dir":%q}]`, source, moduleDir),
		"tfconfig/m-/main.tf":    fmt.Sprintf("module \"net\" {\n  source = %q\n}\n\n", source) + openBucket("planned"),
		"tfconfig/m-net/main.tf": openBucket("planned_in_module"),
	}
	names := make([]string, 0, len(files))
	for name := range files {
		names = append(names, name)
	}
	sort.Strings(names)
	var buf bytes.Buffer
	w := zip.NewWriter(&buf)
	for _, name := range names {
		f, err := w.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := io.WriteString(f, files[name]); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.String()
}

// mustNotBeIn fails the test when a path lies in a folder, or is that folder.
func mustNotBeIn(t *testing.T, what, path, folder string) {
	t.Helper()
	rel, err := filepath.Rel(folder, path)
	if err == nil && (rel == "." || (!strings.HasPrefix(rel, "..") && !filepath.IsAbs(rel))) {
		t.Errorf("%s lies in %s", what, folder)
	}
}

// What is left open, and what is not examined: every point of the two lists in the package documentation
// (trivy.go), in their order. Where the documentation says a gap is reported, the finding is asserted; where it
// says something passes unnoticed, that nothing is reported. Each stands next to the same thing where it is
// caught.
func TestKnownGaps(t *testing.T) {
	ptest.Integration(t)
	token := decoyToken(t)

	// --- What is left open ---

	// Trivy has read the folder of a module outside the tree before secgate can know of it: the report of
	// that run holds what the folder says. Nothing of it reaches the result.
	t.Run("left open: a folder outside is read before that is known", func(t *testing.T) {
		base := t.TempDir()
		root := leavingModuleTree(t, base, true)
		s := liveScan(t, root)
		_, report, err := s.execute(context.Background(), everyKind(t, s, root)[2])
		if err != nil {
			t.Fatal(err)
		}
		raw, err := trivyx.ReadReport(report)
		if err != nil {
			t.Fatal(err)
		}
		outside, decided := false, false
		for _, result := range raw.Results {
			for _, m := range result.Misconfigurations {
				if m.Status != trivyx.StatusFail || m.ID != canaryPublic {
					continue
				}
				for _, step := range m.CauseMetadata.Occurrences {
					if step.Resource == "aws_s3_bucket.outside_only" {
						outside = true
					}
				}
				// The bucket of the tree whose access is whatever the module outside passes back.
				if result.Target == "infra/main.tf" && m.CauseMetadata.Resource == "aws_s3_bucket.fed" {
					decided = true
				}
			}
		}
		if !outside {
			t.Error("the report of the run does not hold the bucket of the folder outside: Trivy reads such a folder no longer, or says so in another way")
		}
		if !decided {
			t.Error("what the folder outside passes back does not decide about the tree's own code any more")
		}
		// (That the result holds nothing of it is TestModuleOutsideTheTree.)
		res := ptest.Run(t, New(), root, "")
		mustBeOutside(t, res, "", "module.net")
		mustNotSay(t, res, outsideModuleWords...)
	})

	// A module whose source reads like that of a registry on this machine: Trivy opens a connection to the
	// port, and the handshake fails because no certificate is trusted. Nothing is asked, nothing is answered.
	// An address written as such ("https://…") is given up on before that.
	t.Run("left open: a registry on this machine is connected to", func(t *testing.T) {
		var connections, requests atomic.Int32
		var complaints bytes.Buffer
		server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			requests.Add(1)
			w.Header().Set("X-Terraform-Get", "./served-by-the-listener")
			w.WriteHeader(http.StatusNoContent)
		}))
		server.Config.ConnState = func(_ net.Conn, state http.ConnState) {
			if state == http.StateNew {
				connections.Add(1)
			}
		}
		server.Config.ErrorLog = log.New(&complaints, "", 0)
		server.StartTLS()
		defer server.Close()
		addr := server.Listener.Addr().String()

		asAddress := ptest.Run(t, New(), tree(t, map[string]string{"infra/main.tf": "module \"fetched\" {\n  source = \"https://" + addr + "/mod.zip\"\n}\n"}), "")
		mustList(t, asAddress, "iac.misconfig gap.terraform-module @ infra/main.tf:1")
		if got := connections.Load(); got != 0 {
			t.Fatalf("%d connections for a module that is named by its address, want none", got)
		}

		asRegistry := ptest.Run(t, New(), tree(t, map[string]string{"infra/main.tf": "module \"registry\" {\n  source = \"" + addr + "/a/b/c\"\n}\n"}), "")
		show(t, asRegistry)
		mustList(t, asRegistry, "iac.misconfig gap.terraform-module @ infra/main.tf:1")
		mustNotSay(t, asRegistry, "served-by-the-listener")
		server.Close()
		if connections.Load() == 0 {
			t.Error("no connection was made: this point of the documentation is closed")
		}
		if got := requests.Load(); got != 0 {
			t.Errorf("%d requests reached the listener, want none", got)
		}
		if !strings.Contains(complaints.String(), "bad certificate") {
			t.Errorf("the listener does not say that its certificate was refused: %q", strings.ReplaceAll(complaints.String(), addr, "(the listener)"))
		}
	})

	// Taken for modules outside the tree although nothing leaves it. The folder is examined without
	// Terraform, and reported so.
	t.Run("left open: taken for outside", func(t *testing.T) {
		files := map[string]string{
			// The modules a saved plan holds above its own root: a plan made in "envs/prod" that uses
			// "../../modules/net". They are in the archive, and are taken from there.
			"plans/prod.tfplan": savedPlan(t, "../../modules/net"),
			// A module that a folder scanned by itself takes from beside it, two levels down.
			"dev/proc/main.tf":   "module \"plain\" {\n  source = \"../../mods/plain\"\n}\n",
			"mods/plain/main.tf": openBucket("in_module"),
		}
		want := []string{"iac.misconfig gap.terraform-outside @ ", "iac.misconfig gap.terraform-outside @ dev/proc"}
		if runtime.GOOS == "windows" {
			// A module named with a backslash. (Only where a backslash parts the folders of a path: what
			// such a source means elsewhere is not pinned.)
			files["sys/main.tf"] = "module \"plain\" {\n  source = \"..\\\\mods\\\\plain\"\n}\n"
			want = append(want, "iac.misconfig gap.terraform-outside @ sys")
		}
		res := ptest.Run(t, New(), tree(t, files), "")
		show(t, res)
		mustList(t, res, want...)
		mustCount(t, res, "terraformLeftOut", len(want))

		// Next to it, the same where nothing is taken for outside: the plan holds its module below its
		// root, and the folder scanned by itself lies one level down.
		controlRoot := tree(t, map[string]string{
			"plans/prod.tfplan":  savedPlan(t, "modules/net"),
			"dev/main.tf":        "module \"plain\" {\n  source = \"../mods/plain\"\n}\n",
			"mods/plain/main.tf": openBucket("in_module"),
		})
		control := ptest.Run(t, New(), controlRoot, "")
		show(t, control)
		ptest.MustBeOK(t, control)
		for _, f := range control.Findings {
			if f.Kind == core.KindGap {
				t.Errorf("the control: something was not examined: %s @ %s", f.ID, f.Location.String())
			}
		}
		for _, bucket := range []string{"aws_s3_bucket.planned", "aws_s3_bucket.planned_in_module", "aws_s3_bucket.in_module"} {
			if len(ptest.Find(control, canaryPublic, "("+bucket+")")) == 0 {
				t.Errorf("the control: %s is not reported as open:\n  %s", bucket, strings.Join(listing(control), "\n  "))
			}
		}

		// What fails today, in the control: the failures of the plan are reported at "main.tf" and
		// "modules/net/main.tf" — the names its files have inside the archive, read as paths of the tree.
		// The tree has no such files; if it had, a finding would point at a file that has nothing to do
		// with it, and "exclude" and the question whether a file is the project's would be answered for
		// the wrong path. Trivy names only the file inside the plan (the Target of a result of the type
		// "terraformplan-snapshot"), and locate takes every Target for a path of the tree.
		t.Run("the findings of a saved plan are reported at the plan", func(t *testing.T) {
			knownDefect(t, "the findings of a saved plan (terraformplan-snapshot) are reported at the paths its files have inside the archive, as if those were files of the tree, and not at the plan file")
			for _, bucket := range []string{"aws_s3_bucket.planned", "aws_s3_bucket.planned_in_module"} {
				for _, f := range ptest.Find(control, canaryPublic, "("+bucket+")") {
					if f.Location.Path != "plans/prod.tfplan" {
						t.Errorf("the open bucket %s of the plan is reported at %q, want the plan file", bucket, f.Location.Path)
					}
				}
			}
			for _, f := range control.Findings {
				if info, err := os.Stat(filepath.Join(controlRoot, filepath.FromSlash(f.Location.Path))); err != nil || !info.Mode().IsRegular() {
					t.Errorf("%s is reported at %q, which is no file of the tree", f.ID, f.Location.Path)
				}
			}
		})
	})

	// Terraform code can work out the directory Trivy runs in and the home directory it is given, and such a
	// value can end up in a finding: here in the name of a resource. Both are folders secgate made for the
	// run — not the tree, not the home directory of whoever runs it, not the directory secgate runs in.
	t.Run("left open: folders of the scratch directory in a finding", func(t *testing.T) {
		root := tree(t, map[string]string{"infra/main.tf": "" +
			"resource \"aws_s3_bucket\" \"runs_in\" {\n  for_each = toset([path.cwd])\n  bucket   = \"runs-in\"\n  acl      = \"public-read\"\n}\n\n" +
			"resource \"aws_s3_bucket\" \"home\" {\n  for_each = toset([pathexpand(\"~\")])\n  bucket   = \"home\"\n  acl      = \"public-read\"\n}\n"})
		res := ptest.Run(t, New(), root, "")
		show(t, res)
		ptest.MustBeOK(t, res)
		home, err := os.UserHomeDir()
		if err != nil {
			t.Fatal(err)
		}
		here, err := os.Getwd()
		if err != nil {
			t.Fatal(err)
		}
		for _, name := range []string{"runs_in", "home"} {
			found := ptest.Find(res, canaryPublic, "(aws_s3_bucket."+name+"[")
			if len(found) != 1 {
				t.Fatalf("%d findings about the bucket %q, want one:\n  %s", len(found), name, strings.Join(listing(res), "\n  "))
			}
			// The name of the resource holds the value as Terraform writes a text: backslashes doubled.
			_, key, _ := strings.Cut(found[0].Location.Resource, "[\"")
			folder := strings.ReplaceAll(strings.TrimSuffix(key, "\"]"), `\\`, `\`)
			if !filepath.IsAbs(folder) {
				t.Errorf("%s: no folder of this machine in the finding (%q): this point of the documentation is closed", name, found[0].Location.Resource)
				continue
			}
			mustNotBeIn(t, name+": the folder in the finding", folder, root)
			mustNotBeIn(t, name+": the tree", root, folder)
			mustNotBeIn(t, name+": the home directory of the user", home, folder)
			mustNotBeIn(t, name+": the directory the test runs in", here, folder)
			// secgate makes its scratch folders in the temporary directory.
			temps := []string{os.TempDir()}
			if real, err := filepath.EvalSymlinks(os.TempDir()); err == nil {
				temps = append(temps, real)
			}
			scratch := false
			for _, temp := range temps {
				if rel, err := filepath.Rel(temp, folder); err == nil && rel != "." && !strings.HasPrefix(rel, "..") && !filepath.IsAbs(rel) {
					scratch = true
				}
			}
			if !scratch {
				t.Errorf("%s: the folder in the finding is not one of the temporary directory", name)
			}
		}
	})

	// All of the above keeps a program that co-operates from reaching out. What stops Trivy before it
	// connects is a file in its way and Trivy giving up over it; nothing refuses the connection. Take the
	// file away, and the same Trivy with the same variables connects.
	t.Run("left open: nothing but Trivy itself keeps Trivy in", func(t *testing.T) {
		addr, accepted := listening(t)
		root := tree(t, map[string]string{"infra/main.tf": "module \"fetched\" {\n  source = \"https://" + addr + "/mod.zip\"\n}\n"})
		mustList(t, ptest.Run(t, New(), root, ""), "iac.misconfig gap.terraform-module @ infra/main.tf:1")
		if got := accepted.Load(); got != 0 {
			t.Fatalf("%d connections while the tree was examined, want none", got)
		}
		withoutTheBlock(t, root)
		if accepted.Load() == 0 {
			t.Error("no connection is made although nothing of secgate's is in the way: something else refuses it now, and this point of the documentation is closed")
		}
	})

	// --- What is not examined ---
	//
	// One tree with a folder for every case and for what it is held against.
	base := t.TempDir()
	root := filepath.Join(base, "tree")
	registryPin := "# THIS IS AN AUTOGENERATED FILE. DO NOT EDIT THIS FILE DIRECTLY.\n# yarn lockfile v1\n\n\n"
	fromGit := "\"lodash@git+https://git.example.test/lodash/lodash.git#4.17.15\":\n  version \"4.17.15\"\n" +
		"  resolved \"git+https://git.example.test/lodash/lodash.git#ddfd9b11a0126db2302cb70ec9973b66baec0975\"\n"
	storeCall := "module \"store\" {\n  source  = \"registry.example.test/acme/store/aws\"\n  version = \"1.0.0\"\n}\n"
	files := map[string]string{
		// Credentials.
		"binary/blob.dat":      "\x00\x01\x02 not a text\nTOKEN=" + token + "\n",
		"text/settings.env":    "TOKEN=" + token + "\n",
		"unknown/settings.env": "SERVICE_PASSWORD=" + strings.TrimPrefix(token, "ghp_") + "\n",
		// Dependencies Trivy is kept from, or does not read.
		"maven/pom.xml":          outsidePOM,
		"gradle/gradle.lockfile": "# This is a Gradle generated file for dependency locking.\norg.apache.logging.log4j:log4j-core:2.14.1=runtimeClasspath\nempty=\n",
		"conda/environment.yml":  "name: app\ndependencies:\n  - pyyaml=5.3\n",
		"pip/requirements.txt":   vulnerablePins,
		"jars/app.jar":           "PK\x03\x04 the start of an archive",
		"jars/app.war":           "PK\x03\x04 the start of an archive",
		"jars/app.ear":           "PK\x03\x04 the start of an archive",
		"sbom/bom.cdx.json":      canarySBOM,
		"lock/package-lock.json": npmLock(canaryPackage, canaryVersion, false),
		// Dependencies that are declared and not locked.
		"nolock/package.json":     "{\"name\": \"app\", \"version\": \"1.0.0\", \"dependencies\": {\"lodash\": \"4.17.15\"}}\n",
		"nolock/Cargo.toml":       "[package]\nname = \"app\"\nversion = \"0.1.0\"\n\n[dependencies]\nsmallvec = \"=0.6.9\"\n",
		"loose/requirements.txt":  "pyyaml\npyyaml<5.4\n-r other.txt\ngit+https://git.example.test/x/y.git#egg=y\n",
		"mixed/requirements.txt":  "six==1.16.0\npyyaml\npyyaml<5.4\n-r other.txt\ngit+https://git.example.test/x/y.git#egg=y\n",
		"mixed/other.txt":         vulnerablePins,
		"floor/requirements.txt":  "pyyaml>=5.3\n",
		"yarn/git/yarn.lock":      registryPin + fromGit,
		"yarn/mixed/yarn.lock":    registryPin + fromGit + "\nminimist@1.2.0:\n  version \"1.2.0\"\n  resolved \"https://registry.yarnpkg.com/minimist/-/minimist-1.2.0.tgz#a35008b20f41383eec1fb914f4cd5df79a264284\"\n  integrity sha1-o1AIsg9BOD7sH7kU9M1d95omQoQ=\n",
		"yarn/registry/yarn.lock": registryPin + "lodash@4.17.15:\n  version \"4.17.15\"\n  resolved \"https://registry.yarnpkg.com/lodash/-/lodash-4.17.15.tgz#b447f6670a0455bbfeedd11392eff330ea097548\"\n  integrity sha512-8xOcRHvCjnocdS5cpwXQXVzmmh5e5+saE2QGoeQmbKmRS6J3VQppPOIt0MnmE+4xlZoumy0GPG0D0MVIQbNA1A==\n",
		// Terraform.
		"registry/main.tf":                            storeCall,
		"downloaded/main.tf":                          storeCall,
		"downloaded/.terraform/modules/modules.json":  downloadedTo(".terraform/modules/store"),
		"downloaded/.terraform/modules/store/main.tf": openBucket("downloaded"),
		"dev/main.tf":                                 "module \"net\" {\n  source = \"../../outside/mod\"\n}\n\n" + openBucket("beside_the_module"),
		"novalue/main.tf":                             "variable \"acl\" {}\n\nresource \"aws_s3_bucket\" \"v\" {\n  bucket = \"v\"\n  acl    = var.acl\n}\n",
		"value/main.tf":                               "variable \"acl\" {\n  default = \"public-read\"\n}\n\nresource \"aws_s3_bucket\" \"v\" {\n  bucket = \"v\"\n  acl    = var.acl\n}\n",
		"fromfile/main.tf":                            "resource \"aws_s3_bucket\" \"f\" {\n  bucket = \"f\"\n  acl    = file(\"acl.txt\")\n}\n",
		"fromfile/acl.txt":                            "public-read",
		"fromvalues/main.tf":                          "resource \"aws_s3_bucket\" \"f\" {\n  bucket = \"f\"\n  acl    = file(\"acl.tfvars\")\n}\n",
		"fromvalues/acl.tfvars":                       "public-read",
		// Ansible.
		"ansible/playbook.yml": "- name: storage\n  hosts: localhost\n  tasks:\n    - name: a bucket anyone can read\n      amazon.aws.s3_bucket:\n        name: open-bucket\n        state: present\n        acl: public-read\n",
		// Helm: an archive of a chart with an \"ignore\" comment in it.
		"charts/packed/chart.tgz": string(tgz(t, map[string]string{
			"chart/Chart.yaml":         "apiVersion: v2\nname: chart\nversion: 0.1.0\n",
			"chart/values.yaml":        "privileged: true\n",
			"chart/templates/pod.yaml": podTemplate("packed", "", "    "+ignoreAll+"\n", "{{ .Values.privileged }}"),
		})),
	}
	chartIn(files, "charts/plain", "privileged: true\n", podTemplate("plain", "", "", "{{ .Values.privileged }}"))
	chartIn(files, "charts/switched", "debug: false\nprivileged: true\n", "{{- if .Values.debug }}\n"+podTemplate("switched", "", "", "{{ .Values.privileged }}")+"{{- end }}\n")
	chartIn(files, "charts/hook", "privileged: true\n", podTemplate("hook", "  annotations:\n    \"helm.sh/hook\": pre-install\n", "", "{{ .Values.privileged }}"))
	chartIn(files, "charts/rendered", "privileged: true\nfirst: trivy\nsecond: \"ignore:*\"\n", podTemplate("rendered", "", "    # {{ .Values.first }}:{{ .Values.second }}\n", "{{ .Values.privileged }}"))
	chartIn(files, "charts/literal", "privileged: true\n", podTemplate("literal", "", "    "+ignoreAll+"\n", "{{ .Values.privileged }}"))
	for rel, content := range files {
		ptest.WriteFile(t, root, rel, content)
	}
	ptest.WriteFile(t, base, "outside/mod/main.tf", openBucket("outside_only"))

	res := ptest.Run(t, New(), root, "")
	show(t, res)
	ptest.MustBeOK(t, res)
	mustNotSay(t, res, token)
	mustNotSay(t, res, outsideModuleWords...)
	// privileged reports whether the privileged container of a chart is reported, and the chart as examined
	// in part.
	chart := func(t *testing.T, dir, at string, privileged bool) {
		t.Helper()
		lines := below(res, dir)
		partial := "iac.misconfig gap.helm-partial @ " + at
		if !strings.Contains(strings.Join(lines, "\n")+"\n", partial+"\n") {
			t.Errorf("%s is not reported as examined in part:\n  %s", dir, strings.Join(lines, "\n  "))
		}
		if found := ptest.Find(res, canaryKubeCheck, dir+"/"); (len(found) > 0) != privileged {
			t.Errorf("%s: the privileged container is reported %d times; reported at all should be %v:\n  %s", dir, len(found), privileged, strings.Join(lines, "\n  "))
		}
	}
	declared := func(file string, line int, resource string) []string {
		return bucketFindings(file, line, resource)[:len(bucketChecks)]
	}

	// Files the secret scan takes for binary data are not read; credentials no rule describes are not found.
	t.Run("not examined: binary data, and credentials no rule describes", func(t *testing.T) {
		mustBeBelow(t, res, "binary")
		mustBeBelow(t, res, "unknown")
		mustBeBelow(t, res, "text", tokenAt("text/settings.env", 1))
		// The file with the token, the three archives and the chart archive.
		mustCount(t, res, "binaryFiles", 5, "secrets", 1)
		mustNote(t, res, "바이너리로 보이는 파일 5개(앞 300바이트 안에 제어 문자가 있는 파일)는 Trivy 의 비밀 값 검사가 읽지 않았어요.")
		// (Text stored as UTF-16 or UTF-32 is examined: TestOddInputs.)
	})

	// Of a Helm chart: what the default values do not bring about, hooks, and what a comment hides that only
	// comes into being when the chart is rendered. Every chart is reported as examined in part.
	t.Run("not examined: of a Helm chart", func(t *testing.T) {
		chart(t, "charts/plain", "charts/plain/Chart.yaml", true)
		chart(t, "charts/switched", "charts/switched/Chart.yaml", false)
		chart(t, "charts/hook", "charts/hook/Chart.yaml", false)
		chart(t, "charts/rendered", "charts/rendered/Chart.yaml", false)
		// The same comment written out in the template has lost its effect.
		chart(t, "charts/literal", "charts/literal/Chart.yaml", true)
		mustBeBelow(t, res, "charts/switched", "iac.misconfig gap.helm-partial @ charts/switched/Chart.yaml")
		mustBeBelow(t, res, "charts/hook", "iac.misconfig gap.helm-partial @ charts/hook/Chart.yaml")
		mustCount(t, res, "ignoreCommentsDisarmed", 1)

		// The documentation says that charts inside archives keep their "ignore" comments — that a finding
		// behind one stays hidden. With the pinned Trivy it does not: the comment in the archive has no
		// effect, honoured or not, because Trivy names the file of a result inside an archive
		// "archive:file" and the file of the comment "archive/file", and so never matches the two
		// (pkg/iac/types/range.go, pkg/iac/ignore). The finding is reported.
		t.Run("a comment inside an archive", func(t *testing.T) {
			chart(t, "charts/packed", "charts/packed/chart.tgz", true)
			if f := ptest.MustFind(t, res, canaryKubeCheck, "charts/packed/chart.tgz"); f.Evidence != "압축 파일 안의 templates/pod.yaml" {
				t.Errorf("the finding in the archive says %q about where it was found", f.Evidence)
			}
			honoured := ptest.Run(t, New(), tree(t, map[string]string{"charts/packed/chart.tgz": files["charts/packed/chart.tgz"]}), honoring)
			ptest.MustFind(t, honoured, canaryKubeCheck, "charts/packed/chart.tgz")
			mustCount(t, honoured, "ignoreComments", nil)
		})
	})

	// What Trivy is kept from because it would leave the tree over it, and what it does not read when it
	// scans a folder: each is reported, and none of the packages in them is.
	t.Run("not examined: pom.xml, conda, archives of Java, lists of packages", func(t *testing.T) {
		mustBeBelow(t, res, "maven", "sca.vuln gap.maven-unexamined @ maven/pom.xml")
		mustBeBelow(t, res, "conda", "sca.vuln gap.conda-unexamined @ conda/environment.yml")
		mustBeBelow(t, res, "jars", "sca.vuln gap.jar-unexamined @ jars")
		mustBeBelow(t, res, "sbom", "sca.vuln gap.sbom-unexamined @ sbom/bom.cdx.json")
		// The same packages where they are examined.
		mustBeBelow(t, res, "gradle", "sca.vuln * @ org.apache.logging.log4j:log4j-core@2.14.1 — gradle/gradle.lockfile")
		mustBeBelow(t, res, "pip", "sca.vuln * @ pyyaml@5.3 — pip/requirements.txt")
		mustBeBelow(t, res, "lock", lodashAt("lock/package-lock.json"))
		ptest.MustFind(t, res, "CVE-2021-44228", "gradle/gradle.lockfile")
	})

	// Dependencies without a lock file, and in a requirements file the lines that give no lowest version.
	t.Run("not examined: dependencies that are not locked", func(t *testing.T) {
		mustBeBelow(t, res, "nolock")
		mustBeBelow(t, res, "loose", "sca.vuln gap.lockfile-unread @ loose/requirements.txt")
		// Among lines that are read, they pass unnoticed — and so does the file one of them pulls in.
		for _, line := range below(res, "mixed") {
			if !strings.HasPrefix(line, "sca.vuln * @ six@1.16.0 ") {
				t.Errorf("reported in the file that has other lines as well: %s", line)
			}
		}
		// A line that gives a lowest version is examined at that version.
		mustBeBelow(t, res, "floor", "sca.vuln * @ pyyaml@5.3 — floor/requirements.txt")
	})

	// Dependencies fetched from somewhere else than the registry.
	t.Run("not examined: a dependency from a Git address", func(t *testing.T) {
		mustBeBelow(t, res, "yarn/mixed", "sca.vuln * @ minimist@1.2.0 — yarn/mixed/yarn.lock")
		// A lock file with nothing else is reported as not read.
		mustBeBelow(t, res, "yarn/git", "sca.vuln gap.lockfile-unread @ yarn/git/yarn.lock")
		mustBeBelow(t, res, "yarn/registry", "sca.vuln * @ lodash@4.17.15 — yarn/registry/yarn.lock")
	})

	t.Run("not examined: of Terraform", func(t *testing.T) {
		// A module that is not in the tree and was not downloaded beforehand; and the same one downloaded.
		mustBeBelow(t, res, "registry", "iac.misconfig gap.terraform-module @ registry/main.tf:1")
		var inModule []string
		for _, id := range append(bucketChecks, canaryPublic) {
			inModule = append(inModule, "iac.misconfig "+id+" @ downloaded/main.tf:1 (module.store)")
		}
		mustBeBelow(t, res, "downloaded", inModule...)
		// All the Terraform code of a folder one of whose modules lies outside the tree. The folder is the
		// one that is scanned: here "dev", and the code of the other folders is examined.
		mustBeBelow(t, res, "dev", "iac.misconfig gap.terraform-outside @ dev")
		// What depends on a variable that has no value in the tree: the check is not made, and a note says
		// that values were missing. With a value it is.
		mustBeBelow(t, res, "novalue", declared("novalue/main.tf", 3, "aws_s3_bucket.v")...)
		mustBeBelow(t, res, "value", bucketFindings("value/main.tf", 5, "aws_s3_bucket.v")...)
		noted := false
		for _, note := range res.Notes {
			if strings.HasPrefix(note, "Trivy 가 남긴 경고 가운데 검사 범위를 줄이지는 않지만 알아 둘 것: «Variable values were not found in the environment or variable files.") {
				noted = true
			}
		}
		if !noted {
			t.Errorf("no note about variables without a value:\n  %s", strings.Join(res.Notes, "\n  "))
		}
	})

	// NOT IN THE DOCUMENTATION. What Terraform code reads from a file that is not Terraform's own — an access
	// policy in a JSON file, a script, any text — is unknown to Trivy, and so is everything "templatefile"
	// returns: the functions see only the files Terraform reads as code or as values (.tf, .tfvars, …). What
	// depends on such a value is not examined, and nothing says so. The list of what this provider does not
	// examine has no point for it.
	t.Run("not examined: what Terraform code reads from other files", func(t *testing.T) {
		mustBeBelow(t, res, "fromfile", declared("fromfile/main.tf", 1, "aws_s3_bucket.f")...)
		mustBeBelow(t, res, "fromvalues", bucketFindings("fromvalues/main.tf", 1, "aws_s3_bucket.f")...)
	})

	// Ansible: nothing says by its name that a file is a playbook, and Trivy's scanner for them is off.
	t.Run("not examined: Ansible", func(t *testing.T) {
		mustBeBelow(t, res, "ansible")
		// (A bucket open to everybody is reported where it is written for Terraform: "value" above.)
	})

	mustCount(t, res, "terraformLeftOut", 1, "gaps",
		"map[gap.conda-unexamined:1 gap.helm-partial:6 gap.jar-unexamined:1 gap.lockfile-unread:2 gap.maven-unexamined:1 gap.sbom-unexamined:1 gap.terraform-module:1 gap.terraform-outside:1]")

	// What a link in the tree points to: not followed, and not reported — whether it leads out of the tree or
	// to another place in it.
	t.Run("not examined: what a link points to", func(t *testing.T) {
		base := t.TempDir()
		root := filepath.Join(base, "tree")
		for _, dir := range []string{filepath.Join(root, "real"), filepath.Join(base, "outside", "held")} {
			ptest.WriteFile(t, dir, "package-lock.json", npmLock(canaryPackage, canaryVersion, false))
			ptest.WriteFile(t, dir, "Dockerfile", plainImage)
			ptest.WriteFile(t, dir, "settings.env", "TOKEN="+token+"\n")
		}
		link(t, filepath.Join(base, "outside", "held"), filepath.Join(root, "leading-out"))
		link(t, filepath.Join(root, "real"), filepath.Join(root, "leading-back"))
		// A link to a file, where the system lets an ordinary user make one.
		if err := os.Symlink(filepath.Join(base, "outside", "held", "settings.env"), filepath.Join(root, "real", "linked.env")); err != nil {
			t.Logf("no link to a file could be made (only links to folders are examined here): %v", err)
		}
		res := ptest.Run(t, New(), root, "")
		show(t, res)
		mustList(t, res, joined([]string{lodashAt("real/package-lock.json"), tokenAt("real/settings.env", 1)}, imageFindings("real/Dockerfile"))...)
		mustCount(t, res, "files", 3, "lockFiles", 1, "dockerfiles", 1, "secrets", 1, "gaps", nil, "droppedForeign", nil)
		for _, note := range res.Notes {
			if strings.Contains(note, "링크") || strings.Contains(note, "leading-") {
				t.Errorf("a note about the links: %s", note)
			}
		}
	})

	// The history: only the files as they are now.
	t.Run("not examined: the history", func(t *testing.T) {
		root := t.TempDir()
		ptest.Git(t, root, "init", "-q", "-b", "main")
		ptest.WriteFile(t, root, "README.md", "# project\n")
		ptest.WriteFile(t, root, "config/settings.env", "TOKEN="+token+"\n")
		ptest.WriteFile(t, root, "app/package-lock.json", npmLock(canaryPackage, canaryVersion, false))
		ptest.Commit(t, root, "everything")
		mustList(t, ptest.Run(t, New(), root, ""), tokenAt("config/settings.env", 1), lodashAt("app/package-lock.json"))

		ptest.Git(t, root, "rm", "-q", "config/settings.env", "app/package-lock.json")
		ptest.Commit(t, root, "taken out again")
		gone := ptest.Run(t, New(), root, "")
		ptest.MustBeClean(t, gone)
		if len(gone.Notes) != 0 {
			t.Errorf("notes about a tree with nothing to note: %q", gone.Notes)
		}
	})
}
