package trivy

import (
	"context"
	"fmt"
	"maps"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/seraphicness/secgate/internal/core"
	"github.com/seraphicness/secgate/internal/providers/ptest"
)

// The trees of this file are about where Trivy goes when the files it reads send it somewhere: to a folder
// beside the tree, through a link, onto the network — and about the folders it would not go into by itself.

// outsideModuleWords are what only a module beside the tree says.
var outsideModuleWords = []string{"outside_only", "outside-only", "secret-name-of-an-outside-folder", "deeper"}

// passingBack is Terraform code for a module that hands a value to the code that uses it.
const passingBack = "output \"acl\" {\n  value = \"public-read\"\n}\n"

// leavingModuleTree builds, below base, a tree whose Terraform code takes a module from a folder beside the
// tree, next to configuration files of other kinds:
//
//	tree/infra/main.tf         a module from ../../outside/mod, a bucket that is open when the module says so,
//	                           and a bucket open to everybody
//	tree/stack/template.yaml   a CloudFormation template with an open bucket
//	tree/Dockerfile
//	outside/mod/…              the module: a value passed back, and a module of its own in a folder with a
//	                           telling name
//
// The folder beside the tree is made only when asked for.
func leavingModuleTree(t *testing.T, base string, withOutside bool) (root string) {
	t.Helper()
	root = filepath.Join(base, "tree")
	ptest.WriteFile(t, root, "infra/main.tf", "module \"net\" {\n  source = \"../../outside/mod\"\n}\n\n"+
		"resource \"aws_s3_bucket\" \"fed\" {\n  bucket = \"fed\"\n  acl    = module.net.acl\n}\n\n"+openBucket("own"))
	ptest.WriteFile(t, root, "stack/template.yaml", openStack)
	ptest.WriteFile(t, root, "Dockerfile", plainImage)
	if withOutside {
		ptest.WriteFile(t, base, "outside/mod/main.tf", passingBack+"\nmodule \"deeper\" {\n  source = \"./secret-name-of-an-outside-folder\"\n}\n")
		ptest.WriteFile(t, base, "outside/mod/secret-name-of-an-outside-folder/main.tf", openBucket("outside_only"))
	}
	return root
}

// mustBeOutside fails the test unless a result reports that the Terraform code of a folder was not examined
// because of the module named, and nothing else about Terraform.
func mustBeOutside(t *testing.T, res *core.Result, folder, module string) {
	t.Helper()
	found := ptest.Find(res, gapTerraformOutside, "")
	if len(found) != 1 {
		t.Fatalf("%d findings %s, want one:\n  %s", len(found), gapTerraformOutside, strings.Join(listing(res), "\n  "))
	}
	gap := found[0]
	if gap.Kind != core.KindGap || gap.Location.Path != folder || gap.Location.Line != 0 {
		t.Errorf("the gap is reported at %q (line %d), want the folder %q", gap.Location.Path, gap.Location.Line, folder)
	}
	if !strings.Contains(gap.Description, "처음 발견된 것: "+module+")") {
		t.Errorf("the gap does not name %s: %s", module, gap.Description)
	}
	for _, f := range res.Findings {
		if f.Kind != core.KindGap && (strings.HasSuffix(f.Location.Path, ".tf") || strings.Contains(f.Location.Resource, "aws_s3_bucket")) {
			t.Errorf("a finding about Terraform code of a run that was to be thrown away: %s @ %s", f.ID, f.Location.String())
		}
	}
}

// A module that lies beside the tree. Trivy reads it, and what it reads decides about the tree's own code: the
// run is thrown away whole. What is reported is that the Terraform code was not examined, and the first module
// that led out; the files of other kinds are examined as ever. Nothing of the folder outside is in the result,
// and the result is the same whether that folder exists or not.
func TestModuleOutsideTheTree(t *testing.T) {
	ptest.Integration(t)
	with := ptest.Run(t, New(), leavingModuleTree(t, t.TempDir(), true), "")
	without := ptest.Run(t, New(), leavingModuleTree(t, t.TempDir(), false), "")
	for _, c := range []struct {
		name string
		res  *core.Result
	}{{"with the folder outside", with}, {"without it", without}} {
		t.Run(c.name, func(t *testing.T) {
			res := c.res
			show(t, res)
			mustList(t, res, joined(
				[]string{"iac.misconfig gap.terraform-outside @ "},
				stackFindings("stack/template.yaml", 3),
				imageFindings("Dockerfile"),
			)...)
			mustBeOutside(t, res, "", "module.net")
			mustNotSay(t, res, outsideModuleWords...)
			sameLines(t, "the checks", outcomes(res), []string{
				"container.build fail 2", "iac.misconfig fail 10", "sca.vuln pass 0", "secret.files pass 0",
			})
			mustCount(t, res,
				"files", 3, "configFiles", 2, "dockerfiles", 1, "configChecksFailed", 11, "configChecksPassed", 50,
				"terraformLeftOut", 1, "gaps", "map[gap.terraform-outside:1]", "droppedForeign", nil)
		})
	}
	if a, b := comparable(t, with), comparable(t, without); a != b {
		t.Errorf("the result tells whether the folder outside exists (+ with it, - without):\n%s", differing(a, b))
	}
}

// A folder that is scanned by itself — Trivy passes over a "dev" at the top of what it scans — whose module is
// reached through a link that leads out of the tree. In the scan of such a folder a link is followed. The
// folder is reported as examined without Terraform, and nothing of what the link leads to is in the result,
// whatever is there.
func TestModuleBehindALink(t *testing.T) {
	ptest.Integration(t)
	base := t.TempDir()
	root := filepath.Join(base, "tree")
	ptest.WriteFile(t, root, "dev/main.tf", "module \"vialink\" {\n  source = \"../link/mod\"\n}\n\n"+
		"resource \"aws_s3_bucket\" \"fed\" {\n  bucket = \"fed\"\n  acl    = module.vialink.acl\n}\n\n"+openBucket("own"))
	ptest.WriteFile(t, root, "Dockerfile", plainImage)
	ptest.WriteFile(t, base, "outside/mod/main.tf", passingBack+"\n"+openBucket("outside_only"))
	link(t, filepath.Join(base, "outside"), filepath.Join(root, "link"))

	with := ptest.Run(t, New(), root, "")
	show(t, with)
	mustList(t, with, joined([]string{"iac.misconfig gap.terraform-outside @ dev"}, imageFindings("Dockerfile"))...)
	mustBeOutside(t, with, "dev", "module.vialink")
	mustNotSay(t, with, outsideModuleWords...)
	mustCount(t, with, "terraformLeftOut", 1, "gaps", "map[gap.terraform-outside:1]")

	// The same tree when the link leads to a folder in which there is no such module.
	if err := os.RemoveAll(filepath.Join(base, "outside", "mod")); err != nil {
		t.Fatal(err)
	}
	without := ptest.Run(t, New(), root, "")
	if a, b := comparable(t, with), comparable(t, without); a != b {
		t.Errorf("the result tells what the link leads to (+ with the module there, - without):\n%s", differing(a, b))
	}
}

// besideTree is a tree in which a folder that is scanned by itself takes a module from beside it, inside the
// tree and without a link on the way:
//
//	dev/main.tf          the module ../mods/plain, and a bucket that is open because the module says so
//	mods/plain/main.tf   the module: the value it passes back, and a bucket open to everybody
func besideTree(t *testing.T) string {
	t.Helper()
	return tree(t, map[string]string{
		"dev/main.tf":        "module \"plain\" {\n  source = \"../mods/plain\"\n}\n\nresource \"aws_s3_bucket\" \"fed\" {\n  bucket = \"fed\"\n  acl    = module.plain.acl\n}\n",
		"mods/plain/main.tf": passingBack + "\n" + openBucket("in_module"),
	})
}

// spots lists what failed where — check, file and line — each spot once.
func spots(lines []string) []string {
	seen := make(map[string]bool)
	var out []string
	for _, line := range lines {
		spot, _, _ := strings.Cut(line, " (")
		if !seen[spot] {
			seen[spot] = true
			out = append(out, spot)
		}
	}
	sort.Strings(out)
	return out
}

// A module beside a folder that is scanned by itself, in the tree: nothing leaves the tree, so the module is
// read and what it passes back counts — the bucket in "dev" is open because the module says so.
func TestModuleBesideAFolderScannedByItself(t *testing.T) {
	ptest.Integration(t)
	res := ptest.Run(t, New(), besideTree(t), "")
	show(t, res)
	ptest.MustBeOK(t, res)
	want := joined(
		bucketFindings("dev/main.tf", 5, "aws_s3_bucket.fed"),
		bucketFindings("mods/plain/main.tf", 5, "aws_s3_bucket.in_module"),
	)
	sameLines(t, "what failed, and where", spots(reported(res)), spots(want))
	for _, f := range res.Findings {
		if f.Kind == core.KindGap {
			t.Errorf("something was not examined: %s @ %s", f.ID, f.Location.String())
		}
	}
	mustCount(t, res, "terraformLeftOut", nil, "gaps", nil, "droppedForeign", nil)

	// Every failure once. The module is examined in two scans: the scan of the tree passes over "dev", so
	// nothing in it uses mods/plain, and Trivy takes that folder for code of its own — nine failures at
	// "aws_s3_bucket.in_module". The scan of "dev" follows the module: the same nine failures, as
	// "module.plain". They are the same nine failures, and are reported as the module is used (seenTwice).
	t.Run("each failure once", func(t *testing.T) {
		if got := len(res.Findings); got != len(want) {
			t.Errorf("%d findings for %d failures:\n  %s", got, len(want), strings.Join(reported(res), "\n  "))
		}
		for _, spot := range spots(want) {
			id, where, _ := strings.Cut(strings.TrimPrefix(spot, "iac.misconfig "), " @ ")
			if got := len(ptest.Find(res, id, where+" (")); got != 1 {
				t.Errorf("%s is reported %d times at %s", id, got, where)
			}
		}
		// As the module is used: Trivy names it as what failed, and for a check that fails on one setting
		// (the "acl" here) the bucket as well.
		for _, f := range res.Findings {
			want := "module.plain"
			if f.ID == canaryPublic {
				want = "module.plain>aws_s3_bucket.in_module"
			}
			if f.Location.Path == "mods/plain/main.tf" && f.Anchor != want {
				t.Errorf("%s in the module is told apart by %q, want %q", f.ID, f.Anchor, want)
			}
		}
		mustCount(t, res, "configChecksSeenTwice", 9, "configChecksFailed", len(want))
	})
}

// callingStore is Terraform code that uses a module of a registry, with a bucket of its own.
var callingStore = "module \"store\" {\n  source  = \"registry.example.test/acme/store/aws\"\n  version = \"1.0.0\"\n}\n\n" + openBucket("own")

// downloadedTo is the list Terraform keeps of the modules it downloaded, with the module of callingStore in
// the folder given.
func downloadedTo(dir string) string {
	return fmt.Sprintf(`{"Modules":[{"Key":"","Source":"","Dir":"."},{"Key":"store","Source":"registry.example.test/acme/store/aws","Version":"1.0.0","Dir":%q}]}`+"\n", dir)
}

// Terraform's list of downloaded modules (.terraform/modules/modules.json) says in which folder a module is.
// Trivy goes to that folder wherever it is. A list that names a folder outside the tree has the same effect as
// a path that leads there: the run is thrown away. A list that names a folder of the tree is followed, and
// what the module does wrong is reported at the line that uses it.
func TestListOfDownloadedModules(t *testing.T) {
	ptest.Integration(t)

	t.Run("a folder outside the tree", func(t *testing.T) {
		build := func(withOutside bool) string {
			base := t.TempDir()
			root := filepath.Join(base, "tree")
			ptest.WriteFile(t, root, "infra/main.tf", callingStore)
			ptest.WriteFile(t, root, "infra/.terraform/modules/modules.json", downloadedTo("../../outside/mod"))
			if withOutside {
				ptest.WriteFile(t, base, "outside/mod/main.tf", openBucket("outside_only"))
			}
			return root
		}
		with := ptest.Run(t, New(), build(true), "")
		show(t, with)
		mustList(t, with, "iac.misconfig gap.terraform-outside @ ")
		mustBeOutside(t, with, "", "module.store")
		mustNotSay(t, with, outsideModuleWords...)
		mustCount(t, with, "terraformLeftOut", 1, "configFiles", 0, "gaps", "map[gap.terraform-outside:1]")

		without := ptest.Run(t, New(), build(false), "")
		if a, b := comparable(t, with), comparable(t, without); a != b {
			t.Errorf("the result tells whether the folder outside exists (+ with it, - without):\n%s", differing(a, b))
		}
	})

	t.Run("a folder of the tree", func(t *testing.T) {
		res := ptest.Run(t, New(), tree(t, map[string]string{
			"infra/main.tf":                          callingStore,
			"infra/.terraform/modules/modules.json":  downloadedTo(".terraform/modules/store"),
			"infra/.terraform/modules/store/main.tf": openBucket("downloaded"),
		}), "")
		show(t, res)
		// The module's folder is one that tools fill, and not the project's: its failures are reported at
		// the code that uses the module — line 1 — which is the line to change.
		var inModule []string
		for _, id := range append(bucketChecks, canaryPublic) {
			inModule = append(inModule, "iac.misconfig "+id+" @ infra/main.tf:1 (module.store)")
		}
		mustList(t, res, joined(inModule, bucketFindings("infra/main.tf", 6, "aws_s3_bucket.own"))...)
		for _, id := range append(bucketChecks, canaryPublic) {
			want := "이 모듈 안에서 찾았어요"
			if id == canaryPublic {
				want = "이 모듈 안의 aws_s3_bucket.downloaded 에서 찾았어요"
			}
			if f := ptest.MustFind(t, res, id, "infra/main.tf:1 (module.store)"); f.Evidence != want {
				t.Errorf("%s says %q about where it was found, want %q", id, f.Evidence, want)
			}
		}
		mustCount(t, res, "terraformLeftOut", nil, "gaps", nil)
	})
}

// listening opens a port of this machine and counts the connections made to it. Each is closed at once.
func listening(t *testing.T) (addr string, accepted *atomic.Int32) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	accepted = new(atomic.Int32)
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			accepted.Add(1)
			conn.Close()
		}
	}()
	return listener.Addr().String(), accepted
}

// withoutTheBlock runs the configuration scan of a tree the way the provider does, but for one thing: in the
// temporary directory Trivy is given, nothing stands where it makes its folder for downloaded modules (shutIn).
func withoutTheBlock(t *testing.T, root string) {
	t.Helper()
	s := liveScan(t, root)
	open := t.TempDir()
	vars := maps.Clone(s.vars)
	for _, name := range []string{"TMPDIR", "TEMP", "TMP"} {
		if vars[name] == "" {
			t.Fatalf("the run has no %s of its own", name)
		}
		vars[name] = open
	}
	s.vars = vars
	if _, _, err := s.execute(context.Background(), everyKind(t, s, root)[2]); err != nil {
		t.Logf("the scan without the block: %v", err)
	}
}

// The source of a Terraform module can be an address: Trivy would fetch it — over HTTP, from a bucket, with
// git — and an address of this machine is reached past every proxy. Each such module is given up on before a
// connection is opened, and reported as not examined. So is a module whose source is a folder of the machine
// named in full: it is not read.
func TestModulesToDownload(t *testing.T) {
	ptest.Integration(t)
	addr, accepted := listening(t)
	base := t.TempDir()
	root := filepath.Join(base, "tree")
	outside := filepath.ToSlash(filepath.Join(base, "outside", "mod"))
	ptest.WriteFile(t, base, "outside/mod/main.tf", openBucket("outside_only"))

	sources := []struct{ name, source string }{
		{"over_http", "http://" + addr + "/mod.zip"},
		{"over_http_deeper", "http://" + addr + "/a/b/mod.zip"},
		{"over_https", "https://" + addr + "/mod.zip"},
		{"from_a_bucket", "s3::http://" + addr + "/bucket/mod.zip"},
		{"with_git", "git::http://" + addr + "/repo.git"},
		{"file_address", "file://" + outside},
		{"full_path", outside},
	}
	var code strings.Builder
	want := make([]string, 0, len(sources)+9)
	for i, m := range sources {
		// Four lines each: the first module starts at line 1, the next at line 5.
		fmt.Fprintf(&code, "module %q {\n  source = %s\n}\n\n", m.name, hclString(m.source))
		want = append(want, fmt.Sprintf("iac.misconfig gap.terraform-module @ infra/main.tf:%d", 4*i+1))
	}
	ptest.WriteFile(t, root, "infra/main.tf", code.String()+openBucket("own"))
	want = append(want, bucketFindings("infra/main.tf", 4*len(sources)+1, "aws_s3_bucket.own")...)

	res := ptest.Run(t, New(), root, "")
	show(t, res)
	mustList(t, res, want...)
	mustNotSay(t, res, outsideModuleWords...)
	mustCount(t, res, "gaps", fmt.Sprintf("map[gap.terraform-module:%d]", len(sources)), "terraformLeftOut", nil)
	if got := accepted.Load(); got != 0 {
		t.Errorf("%d connections were made to this machine while the tree was examined, want none", got)
	}

	// That nobody connected means something only if a connection would have been heard: the same scan with
	// nothing in the way of Trivy's download folder does connect.
	withoutTheBlock(t, root)
	if accepted.Load() == 0 {
		t.Error("no connection is made even when nothing keeps Trivy from downloading: the count above proves nothing")
	}
}

// The functions with which Terraform code reads files. A file of the scanned folder is seen — the bucket whose
// access depends on it is reported — and a file outside the tree is not, by a path that climbs out as little as
// by the full path. So the result is the same whether that file exists or not.
//
// What Trivy lets Terraform code see of the scanned folder are the files Terraform reads as code or as values
// (.tf, .tfvars, …), and so the file inside is one of those. (What that leaves unexamined is pinned in
// TestKnownGaps.) The pinned version does not know "templatefile" at all: what it would return is unknown,
// wherever the file is.
func TestFunctionsThatReadFiles(t *testing.T) {
	ptest.Integration(t)
	base := t.TempDir()
	root := filepath.Join(base, "tree")
	outside := filepath.ToSlash(filepath.Join(base, "outside"))
	ptest.WriteFile(t, base, "outside/acl.tfvars", "public-read")
	ptest.WriteFile(t, root, "infra/acl.tfvars", "public-read")

	functions := []struct{ name, value string }{
		{"file", "file(%[1]s)"},
		{"fileexists", "fileexists(%[1]s) ? \"public-read\" : \"private\""},
		{"filebase64", "base64decode(filebase64(%[1]s))"},
		{"templatefile", "templatefile(%[1]s, {})"},
		{"fileset", "length(fileset(%[2]s, \"*.tfvars\")) > 0 ? \"public-read\" : \"private\""},
	}
	places := []struct{ name, dir string }{
		{"inside", "."},
		{"climbing", "../../outside"},
		{"full", outside},
	}
	var code strings.Builder
	line := map[string]int{}
	n := 1
	for _, place := range places {
		for _, function := range functions {
			name := place.name + "_" + function.name
			value := fmt.Sprintf(function.value, hclString(place.dir+"/acl.tfvars"), hclString(place.dir))
			fmt.Fprintf(&code, "resource \"aws_s3_bucket\" %q {\n  bucket = %q\n  acl    = %s\n}\n\n", name, strings.ReplaceAll(name, "_", "-"), value)
			line[name] = n
			n += 5
		}
	}
	ptest.WriteFile(t, root, "infra/main.tf", code.String())

	with := ptest.Run(t, New(), root, "")
	show(t, with)
	ptest.MustBeOK(t, with)
	var open []string
	for _, f := range ptest.Find(with, canaryPublic, "") {
		open = append(open, f.Location.String())
	}
	var want []string
	for _, name := range []string{"inside_file", "inside_fileexists", "inside_filebase64", "inside_fileset"} {
		want = append(want, fmt.Sprintf("infra/main.tf:%d (aws_s3_bucket.%s)", line[name]+2, name))
	}
	sameLines(t, "the buckets found open", open, want)
	for _, f := range with.Findings {
		if f.Kind == core.KindGap {
			t.Errorf("something was not examined: %s @ %s", f.ID, f.Location.String())
		}
	}
	// The code of the tree names the folder outside by its full path. Nothing of that is in the result.
	mustNotSay(t, with, filepath.Base(base), filepath.Base(filepath.Dir(base)))

	if err := os.RemoveAll(filepath.Join(base, "outside")); err != nil {
		t.Fatal(err)
	}
	without := ptest.Run(t, New(), root, "")
	if a, b := comparable(t, with), comparable(t, without); a != b {
		t.Errorf("the result tells whether the file outside exists (+ with it, - without):\n%s", differing(a, b))
	}
}

// Trivy passes over a folder called "dev", "proc" or "sys" at the top of what it scans, without a word: on a
// running system those hold no files of anybody's. In a repository they are folders like any other, so each is
// scanned by itself, and one in another as well. Everything in them is found.
func TestFoldersTrivyPassesOver(t *testing.T) {
	ptest.Integration(t)
	token := decoyToken(t)
	root := t.TempDir()
	folders := []string{"dev", "proc", "sys", "dev/proc", "src"}
	var want []string
	for _, dir := range folders {
		ptest.WriteFile(t, root, dir+"/package-lock.json", npmLock(canaryPackage, canaryVersion, false))
		ptest.WriteFile(t, root, dir+"/settings.env", "TOKEN="+token+"\n")
		ptest.WriteFile(t, root, dir+"/Dockerfile", plainImage)
		want = append(want, lodashAt(dir+"/package-lock.json"), tokenAt(dir+"/settings.env", 1))
		want = append(want, imageFindings(dir+"/Dockerfile")...)
	}
	res := ptest.Run(t, New(), root, "")
	show(t, res)
	mustList(t, res, want...)
	for _, dir := range folders {
		ptest.MustFind(t, res, canaryAdvisory, dir+"/package-lock.json")
	}
	mustNotSay(t, res, token)
	mustCount(t, res, "files", 3*len(folders), "lockFiles", len(folders), "packages", len(folders), "secrets", len(folders),
		"dockerfiles", len(folders), "gaps", nil)

	// What Trivy does with the same tree in one run of each kind: it reports the folder "src", and of the
	// others nothing.
	s := liveScan(t, root)
	for _, run := range everyKind(t, s, root) {
		out, err := s.trivy(context.Background(), run)
		if err != nil {
			t.Fatalf("%s: %v", run.name, err)
		}
		var targets []string
		for _, result := range out.report.Results {
			targets = append(targets, result.Target)
		}
		inSrc := false
		for _, target := range targets {
			switch {
			case strings.HasPrefix(target, "src/"):
				inSrc = true
			case target != "." && target != "":
				t.Errorf("%s: Trivy reports %q in one run over the tree: it passes over these folders no longer", run.name, target)
			}
		}
		if !inSrc {
			t.Errorf("%s: Trivy reports nothing in the folder src: %q", run.name, targets)
		}
	}
}
