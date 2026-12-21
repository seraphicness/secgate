package trivy

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/seraphicness/secgate/internal/checks"
	"github.com/seraphicness/secgate/internal/core"
	"github.com/seraphicness/secgate/internal/trivyx"
)

// The lines are those the pinned Trivy writes (read off runs of it).
const (
	resolvedAway  = `DEBUG	[module resolver] Module resolved locally	module="root" name="module.away" file_path="../outside/mod"`
	parsingAway   = `DEBUG	[terraform parser] Parsing FS	module="root" module="away" file_path="../outside/mod"`
	resolvedNear  = `DEBUG	[module resolver] Module resolved locally	module="root" name="module.near" file_path="mods/inside"`
	parsingNear   = `DEBUG	[terraform parser] Parsing FS	module="root" module="near" file_path="mods/inside"`
	parsingRoot   = `DEBUG	[terraform parser] Parsing FS	module="root" file_path="infra"`
	misconfigOn   = `INFO	[misconfig] Misconfiguration scanning is enabled`
	valueOfOutput = `DEBUG	[terraform evaluator] Added module output	module="root" module="away" block="flag" value="cty.StringVal(\"from-outside\")"`
)

// What the path says, where no folder has to be looked at.
func TestOutsideModule(t *testing.T) {
	cases := []struct {
		sub, line string
		name      string
		outside   bool
	}{
		{"", resolvedAway, "module.away", true},
		{"", parsingAway, "module.away", true},
		{"", resolvedNear, "", false},
		{"", parsingNear, "", false},
		{"", parsingRoot, "", false},
		{"", `DEBUG	[terraform parser] Parsing FS	module="root" file_path="."`, "", false},
		// In the scan of the tree a path that climbs is outside, wherever it comes down again.
		{"", `DEBUG	[terraform parser] Parsing FS	module="root" module="back" file_path="../tree/infra"`, "module.back", true},
		// A folder scanned on its own: what lies in it.
		{"dev", `DEBUG	[terraform parser] Parsing FS	module="root" file_path="."`, "", false},
		{"dev", `DEBUG	[terraform parser] Parsing FS	module="root" module="in" file_path="app/mods"`, "", false},
		{"dev", `DEBUG	[terraform parser] Parsing FS	module="root" module="far" file_path="../../mods/inside"`, "module.far", true},
		// A module found through the list of downloaded modules, at whatever path the list gives.
		{"", `DEBUG	[terraform parser] Parsing FS	module="root" module="vpc" file_path="../../../etc/modules/vpc"`, "module.vpc", true},
		{"", `DEBUG	[terraform parser] Parsing FS	module="root" module="vpc" file_path="/etc/modules/vpc"`, "module.vpc", true},
		{"", `DEBUG	[terraform parser] Parsing FS	module="root" module="vpc" file_path="C:\\modules\\vpc"`, "module.vpc", true},
		// Absolute on some system is outside on every system.
		{"", `DEBUG	[terraform parser] Parsing FS	module="root" module="vpc" file_path="C:/modules/vpc"`, "module.vpc", true},
		{"", `DEBUG	[terraform parser] Parsing FS	module="root" module="vpc" file_path="C:modules"`, "module.vpc", true},
		{"", `DEBUG	[terraform parser] Parsing FS	module="root" module="vpc" file_path="\\modules\\vpc"`, "module.vpc", true},
		{"", `DEBUG	[terraform parser] Parsing FS	module="root" module="vpc" file_path="\\\\server\\share\\vpc"`, "module.vpc", true},
		{"dev", `DEBUG	[terraform parser] Parsing FS	module="root" module="vpc" file_path="C:\\modules\\vpc"`, "module.vpc", true},
		{"", `DEBUG	[terraform parser] Parsing FS	module="root" module="vpc" file_path="..\\outside"`, "module.vpc", true},
		{"", `DEBUG	[terraform parser] Parsing FS	module="root" module="vpc" file_path="infra\\..\\..\\outside"`, "module.vpc", true},
		// The innermost module is the one that is read.
		{"", `DEBUG	[terraform parser] Parsing FS	module="root" module="a" module="b" file_path="../x"`, "module.b", true},
		// A line that does not say where is not taken for "inside".
		{"", `DEBUG	[terraform parser] Parsing FS	module="root" module="a"`, "module.a", true},
		{"", `DEBUG	[module resolver] Module resolved locally	module="root" name="module.a"`, "module.a", true},
		{"", `DEBUG	[terraform parser] Parsing FS	module="root" module="a" file_path=""`, "module.a", true},
		// Other lines, whatever they say.
		{"", `DEBUG	[module resolver] Module resolved	module="root" file_path="../outside/mod"`, "", false},
		{"", `DEBUG	[terraform evaluator] Module resolved	module="root" block="module.away" source="../../outside/mod" prefix="" file_path="../outside/mod"`, "", false},
		{"", `DEBUG	[terraform parser] Parsing	module="root" module="away" file_path="../outside/mod/main.tf"`, "", false},
		{"", `DEBUG	[helm scanner] Parsing FS	file_path="../outside"`, "", false},
		{"", `DEBUG	Parsing FS	file_path="../outside"`, "", false},
	}
	for _, c := range cases {
		line := parsedLog(t, c.line)[0]
		name, outside := outsideModule(trivyRun{sub: c.sub}, line)
		if name != c.name || outside != c.outside {
			t.Errorf("sub %q, %s:\n  got %q, %v; want %q, %v", c.sub, c.line, name, outside, c.name, c.outside)
		}
	}
	// Both lines are among those kept of a debug log, and the rest of it is not.
	raw := func(text string) []byte { return []byte(strings.TrimSuffix(string(logText(text)), "\n")) }
	for _, text := range []string{resolvedAway, parsingAway} {
		if !keepLog(raw(text)) {
			t.Errorf("dropped from the log: %s", text)
		}
	}
	if keepLog(raw(valueOfOutput)) {
		t.Error("a debug line nobody reads is kept")
	}
}

// link makes name stand for the folder target: a symbolic link, or where an ordinary user may not make one, a
// junction.
func link(t *testing.T, target, name string) {
	t.Helper()
	if os.Symlink(target, name) == nil {
		return
	}
	if runtime.GOOS == "windows" {
		out, err := exec.Command("cmd", "/c", "mklink", "/J", name, target).CombinedOutput()
		if err == nil {
			return
		}
		t.Logf("mklink: %v: %s", err, out)
	}
	t.Skip("this system lets the test make neither a symbolic link nor a junction")
}

// linkedTree builds a tree in which links lead outside, next to the folder they lead to:
//
//	tree/dev/main.tf            a folder scanned on its own
//	tree/dev/proc/main.tf       and one in it
//	tree/mods/plain/main.tf     a module beside it
//	tree/mods/plain/sub/…       with a folder in it
//	tree/mods/holds/main.tf     a module in which one entry is a link
//	tree/mods/holds/more  ->    outside/mod
//	tree/mods/notes.txt         a file
//	tree/link             ->    outside
//	outside/mod/main.tf
func linkedTree(t *testing.T) (tree string) {
	t.Helper()
	base := t.TempDir()
	tree = filepath.Join(base, "tree")
	for _, rel := range []string{
		"tree/dev/main.tf", "tree/dev/proc/main.tf", "tree/mods/plain/main.tf", "tree/mods/plain/sub/main.tf",
		"tree/mods/holds/main.tf", "tree/mods/notes.txt", "outside/mod/main.tf",
	} {
		file := filepath.Join(base, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(file), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	link(t, filepath.Join(base, "outside"), filepath.Join(tree, "link"))
	link(t, filepath.Join(base, "outside", "mod"), filepath.Join(tree, "mods", "holds", "more"))
	return tree
}

func TestPlainFolder(t *testing.T) {
	tree := linkedTree(t)
	for rel, want := range map[string]bool{
		"mods/plain":       true,
		"mods/plain/sub":   true,
		"mods":             true,
		"dev":              true,
		"mods/missing":     true, // nothing there: nothing is read
		"missing/deeper/x": true,
		"mods/notes.txt":   true, // a file where a folder would be read
		"mods/notes.txt/x": true,
		"link":             false, // a link
		"link/mod":         false, // through a link
		"link/missing":     false, // through a link, to nothing: the answer came from outside all the same
		"mods/holds":       false, // a folder in which an entry is a link
		"mods/holds/more":  false,
		".":                false, // the tree itself: "link" is one of its entries
	} {
		if got := plainFolder(tree, rel); got != want {
			t.Errorf("plainFolder(%q) = %v, want %v", rel, got, want)
		}
	}
	// A tree without links is plain, itself included.
	clean := t.TempDir()
	if err := os.MkdirAll(filepath.Join(clean, "mods", "x"), 0o700); err != nil {
		t.Fatal(err)
	}
	if !plainFolder(clean, ".") || !plainFolder(clean, "mods") || !plainFolder(clean, "mods/x") {
		t.Error("a tree without links is not taken for plain")
	}
	// A name the system cannot look up is not taken for "nothing there".
	if runtime.GOOS == "windows" && plainFolder(clean, "mods/a<b>c/x") {
		t.Error("a name that cannot be looked up counts as plain")
	}
}

// What has to be looked at: a path out of a folder scanned on its own that still lies in the tree.
func TestStaysInside(t *testing.T) {
	tree := linkedTree(t)
	dev := trivyRun{sub: "dev", root: tree, target: filepath.Join(tree, "dev")}
	deeper := trivyRun{sub: "dev/proc", root: tree}
	whole := trivyRun{sub: "", root: tree}
	cases := []struct {
		run      trivyRun
		reported string
		want     bool
	}{
		// In the scanned folder: read from Trivy's own list, in which there are no links.
		{dev, ".", true},
		{dev, "app", true},
		{dev, "proc/x", true},
		// Out of it and in the tree: looked at.
		{dev, "../mods/plain", true},
		{dev, "../mods/plain/sub", true},
		{dev, "../mods/missing", true},
		{dev, "../mods/notes.txt", true},
		{dev, "../dev", true},
		{dev, "../dev/proc", true},
		{dev, "../link", false},
		{dev, "../link/mod", false},
		{dev, "../link/missing", false},
		{dev, "../mods/holds", false},
		{dev, "..", false}, // the tree itself, which holds a link
		// Written the other way round, which is not looked up the same way on every system.
		{dev, `..\mods\plain`, false},
		{dev, `../mods\plain`, false},
		// Out of the tree.
		{dev, "../..", false},
		{dev, "../../outside/mod", false},
		{dev, "/etc/modules", false},
		{dev, "", false},
		// One level further down, any path out of the scanned folder.
		{deeper, "x", true},
		{deeper, ".", true},
		{deeper, "..", false},
		{deeper, "../../mods/plain", false},
		{deeper, "../../..", false},
		// The scan of the tree: in it, or not.
		{whole, "mods/plain", true},
		{whole, "link/mod", true}, // not followed there: the list holds regular files only
		{whole, "../outside/mod", false},
		{whole, "..", false},
		// A run that does not say where the tree is cannot have anything looked at.
		{trivyRun{sub: "dev"}, "../mods/plain", false},
		{trivyRun{sub: "dev"}, "app", true},
	}
	for _, c := range cases {
		if got := staysInside(c.run, c.reported); got != c.want {
			t.Errorf("sub %q, %q: staysInside = %v, want %v", c.run.sub, c.reported, got, c.want)
		}
	}

	// The same as lines of the log.
	inside := parsedLog(t, `DEBUG	[module resolver] Module resolved locally	module="root" name="module.plain" file_path="../mods/plain"`)[0]
	if name, outside := outsideModule(dev, inside); outside {
		t.Errorf("a module beside a folder scanned on its own counts as outside (%s)", name)
	}
	through := parsedLog(t, `DEBUG	[terraform parser] Parsing FS	module="root" module="viajunction" file_path="../link/mod"`)[0]
	if name, outside := outsideModule(dev, through); !outside || name != "module.viajunction" {
		t.Errorf("a module reached through a link counts as inside (%q, %v)", name, outside)
	}
}

// writeReport writes a report the way Trivy does.
func writeReport(t *testing.T, results ...trivyx.Result) string {
	t.Helper()
	data, err := json.Marshal(trivyx.Report{SchemaVersion: trivyx.SchemaVersion, Results: results})
	if err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(t.TempDir(), "report.json")
	if err := os.WriteFile(file, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return file
}

func failure(id, message string) trivyx.Misconfiguration {
	return trivyx.Misconfiguration{ID: id, Status: trivyx.StatusFail, Title: "title of " + id, Message: message, Severity: "HIGH"}
}

func targetsOf(report *trivyx.Report) []string {
	var out []string
	for _, result := range report.Results {
		out = append(out, result.Type+" "+result.Target)
	}
	return out
}

func TestReadFlagsTheFirstModuleOutside(t *testing.T) {
	s := newScan(t, t.TempDir(), "")
	run := trivyRun{scanner: scannerMisconfig}
	report := writeReport(t, terraformResult, dockerResult)

	out, _, err := s.read(run, logText(misconfigOn, parsingRoot, resolvedNear, parsingNear), report)
	if err != nil {
		t.Fatal(err)
	}
	if out.outside || out.module != "" {
		t.Errorf("a run inside the tree: outside %v, module %q", out.outside, out.module)
	}

	second := `DEBUG	[module resolver] Module resolved locally	module="root" module="away" name="module.away.module.inner" file_path="../outside/mod/inner"`
	out, lines, err := s.read(run, logText(misconfigOn, parsingRoot, resolvedNear, resolvedAway, parsingAway, second), report)
	if err != nil {
		t.Fatal(err)
	}
	// The first only: what was logged after Trivy read out there may be made of what it found.
	if !out.outside || out.module != "module.away" {
		t.Errorf("outside %v, module %q", out.outside, out.module)
	}
	// Reading neither judges nor drops anything: that is for the caller.
	if len(out.report.Results) != 2 || len(lines) != 6 || len(s.res.Findings) != 0 {
		t.Errorf("results %v, %d lines, findings %v", targetsOf(out.report), len(lines), findingsOf(s))
	}

	// A folder scanned on its own, with a module two levels up.
	out, _, err = s.read(trivyRun{scanner: scannerMisconfig, sub: "dev"},
		logText(misconfigOn, `DEBUG	[terraform parser] Parsing FS	module="root" module="far" file_path="../../outside/mod"`), report)
	if err != nil || !out.outside || out.module != "module.far" {
		t.Errorf("outside %v, module %q, %v", out.outside, out.module, err)
	}
}

func TestWithholdTerraform(t *testing.T) {
	out := &trivyOutput{report: &trivyx.Report{Results: []trivyx.Result{
		{Target: "infra", Class: trivyx.ClassConfig, Type: typeTerraform, MisconfSummary: &trivyx.MisconfSummary{Successes: 69}},
		terraformResult,
		dockerResult,
		{Target: "stack/template.yaml", Class: trivyx.ClassConfig, Type: "cloudformation"},
		{Target: "chart/templates/pod.yaml", Class: trivyx.ClassConfig, Type: "helm"},
		// Not a configuration result, whatever its type says.
		{Target: "odd", Class: trivyx.ClassSecret, Type: typeTerraform},
	}}}
	out.withholdTerraform()
	mustEqual(t, targetsOf(out.report), []string{"dockerfile Dockerfile", "cloudformation stack/template.yaml", "helm chart/templates/pod.yaml", "terraform odd"})
	out.withholdTerraform()
	if len(out.report.Results) != 4 {
		t.Error("dropping twice drops more")
	}
	// The scanners a second run leaves out are those for Terraform, and the types are those of their results.
	for _, scanner := range strings.Split(misconfigScanners, ",") {
		left := !strings.Contains(","+plainScanners+",", ","+scanner+",")
		if left != strings.HasPrefix(scanner, "terraform") {
			t.Errorf("scanner %s: left out of the second run = %v", scanner, left)
		}
	}
	for _, scanner := range strings.Split(plainScanners, ",") {
		if !strings.Contains(","+misconfigScanners+",", ","+scanner+",") {
			t.Errorf("scanner %s is in the second run and not in the first", scanner)
		}
	}
	// No scan of the tree reads a plan: each plan has a run of its own.
	for _, scanner := range planScanner {
		if strings.Contains(","+misconfigScanners+",", ","+scanner+",") {
			t.Errorf("the scanner for plans %s is among those of the scan of the tree", scanner)
		}
	}
}

// scansOf makes the scans of the tree and of two folders in it. outside names, by folder, the module that led
// out of the tree.
func scansOf(outside map[string]string) []scanned {
	var scans []scanned
	for _, sub := range []string{"", "dev", "sys"} {
		module, out := outside[sub]
		scans = append(scans, scanned{
			run: trivyRun{sub: sub},
			out: &trivyOutput{outside: out, module: module, report: &trivyx.Report{Results: []trivyx.Result{terraformResult, dockerResult}}},
		})
	}
	return scans
}

func TestLevel(t *testing.T) {
	// Neither scan read outside: nothing changes.
	inPlace, mirrored := scansOf(nil), scansOf(nil)
	level(inPlace, mirrored)
	for _, sc := range append(inPlace, mirrored...) {
		if sc.out.outside || len(sc.out.report.Results) != 2 {
			t.Fatalf("sub %q: outside %v, results %v", sc.run.sub, sc.out.outside, targetsOf(sc.out.report))
		}
	}

	// The scan of the tree read outside in one folder, the scan of the copy in that one and in another.
	inPlace = scansOf(map[string]string{"": "module.a"})
	mirrored = scansOf(map[string]string{"sys": "module.c", "": "module.other"})
	level(inPlace, mirrored)
	for _, scans := range [][]scanned{inPlace, mirrored} {
		for _, sc := range scans {
			want := sc.run.sub != "dev"
			if sc.out.outside != want {
				t.Errorf("sub %q: outside = %v", sc.run.sub, sc.out.outside)
			}
			if got := len(sc.out.report.Results); (got == 1) != want {
				t.Errorf("sub %q: results %v", sc.run.sub, targetsOf(sc.out.report))
			}
		}
		// The name is that of the scan of the tree where both have one.
		if scans[0].out.module != "module.a" || scans[1].out.module != "" || scans[2].out.module != "module.c" {
			t.Errorf("modules: %q %q %q", scans[0].out.module, scans[1].out.module, scans[2].out.module)
		}
	}
	if err := dominated(inPlace, mirrored); err != nil {
		t.Errorf("after levelling the two scans do not compare: %v", err)
	}

	// Without levelling they would not: the scan of the copy lost what the scan of the tree still has.
	inPlace, mirrored = scansOf(nil), scansOf(nil)
	mirrored[0].out.outside = true
	mirrored[0].out.withholdTerraform()
	if err := dominated(inPlace, mirrored); err == nil {
		t.Error("the comparison does not notice results that only one scan has")
	}
	level(inPlace, mirrored)
	if err := dominated(inPlace, mirrored); err != nil {
		t.Errorf("levelling did not make the scans compare: %v", err)
	}

	// A folder that only one of the two scanned.
	inPlace = scansOf(map[string]string{"dev": "module.b"})
	level(inPlace, scansOf(nil)[:1])
	if !inPlace[1].out.outside || len(inPlace[1].out.report.Results) != 1 || inPlace[0].out.outside {
		t.Error("a folder only one of the scans has")
	}
}

func TestReportOutside(t *testing.T) {
	s := newScan(t, t.TempDir(), "")
	s.reportOutside(scansOf(nil))
	if len(s.res.Findings) != 0 || s.res.Stats["terraformLeftOut"] != nil {
		t.Fatalf("nothing was read outside, and still: %v, %v", findingsOf(s), s.res.Stats)
	}

	scans := scansOf(map[string]string{"": "module.a", "sys": "module.c"})
	s.reportOutside(scans)
	mustEqual(t, findingsOf(s), []string{
		checks.IaCMisconfig.ID + " " + gapTerraformOutside,
		checks.IaCMisconfig.ID + " " + gapTerraformOutside + " sys",
	})
	if s.res.Stats["terraformLeftOut"] != 2 {
		t.Errorf("stats: %v", s.res.Stats)
	}
	// Twice the same is one finding.
	s.reportOutside(scans)
	if len(s.res.Findings) != 2 {
		t.Errorf("reported twice: %v", findingsOf(s))
	}
}

func TestOutsideModuleGap(t *testing.T) {
	gap := outsideModuleGap("", "module.network")
	if gap.Kind != core.KindGap || gap.Severity != core.SeverityHigh || gap.Check != checks.IaCMisconfig.ID || gap.ID != gapTerraformOutside || gap.Location.Path != "" {
		t.Errorf("gap: %+v", gap)
	}
	if !strings.Contains(gap.Description, "module.network") || !strings.Contains(gap.Description, "검사 대상 폴더") {
		t.Errorf("description: %s", gap.Description)
	}
	sub := outsideModuleGap("dev", "module.network")
	if sub.Location.Path != "dev" || !strings.Contains(sub.Description, "dev 폴더") {
		t.Errorf("gap for a folder scanned on its own: %+v", sub)
	}
	// The finding is the same whichever module was the first: a run may come upon them in another order.
	one, other := outsideModuleGap("", "module.a"), outsideModuleGap("", "module.b")
	one.Provider, other.Provider, sub.Provider = ID, ID, ID
	for _, f := range []*core.Finding{&one, &other, &sub} {
		if err := f.Normalize(); err != nil {
			t.Fatal(err)
		}
	}
	if one.Fingerprint == "" || one.Fingerprint != other.Fingerprint {
		t.Errorf("fingerprints %q and %q", one.Fingerprint, other.Fingerprint)
	}
	if sub.Fingerprint == one.Fingerprint {
		t.Error("the findings of two folders are one")
	}

	// A name is text of the examined tree: it is shown without anything that could break out of the sentence.
	for name, want := range map[string]string{
		"module.vpc":                         "module.vpc",
		"module.a[0]":                        "module.a[0]",
		"module.a-b_c":                       "module.a-b_c",
		"":                                   "(이름 없음)",
		"module.x\n## 통과":                    "module.x??????",
		"module.<img src=x>":                 "module.?img?src?x?",
		"module.\x1b[31m":                    "module.?[31m",
		"module.이름":                          "module.??",
		"module.`rm`":                        "module.?rm?",
		"module.a.module.b[0]":               "module.a.module.b[0]",
		"module." + strings.Repeat("a", 100): "module." + strings.Repeat("a", 57) + "…",
	} {
		if got := moduleName(name); got != want {
			t.Errorf("moduleName(%q) = %q, want %q", name, got, want)
		}
	}
}

func TestLocateKeepsToTheTree(t *testing.T) {
	root := t.TempDir()
	s := newScan(t, root, "version: 1\nexclude:\n  - legacy/**\n")
	call := trivyx.Occurrence{Resource: "module.vpc", Filename: "infra/main.tf"}
	call.Location.StartLine, call.Location.EndLine = 3, 6
	inner := trivyx.Occurrence{Resource: "aws_s3_bucket.b", Filename: ".terraform/modules/vpc/main.tf"}
	cause := trivyx.CauseMetadata{Resource: "module.vpc", StartLine: 10, EndLine: 12, Occurrences: []trivyx.Occurrence{inner, call}}

	// In a file of the project.
	at, ok := s.locate("", "infra/main.tf", trivyx.CauseMetadata{Resource: "aws_s3_bucket.b", StartLine: 13, EndLine: 16})
	if !ok || at.path != "infra/main.tf" || at.line != 13 || at.via != "" {
		t.Errorf("a file of the project: %+v, %v", at, ok)
	}
	// From a folder scanned on its own, in a module next to it.
	at, ok = s.locate("dev", "../mods/inside/main.tf", trivyx.CauseMetadata{Resource: "aws_s3_bucket.b", StartLine: 2, EndLine: 4})
	if !ok || at.path != "mods/inside/main.tf" || at.line != 2 {
		t.Errorf("a module next to a folder scanned on its own: %+v, %v", at, ok)
	}
	// In a module Terraform downloaded: reported where the project uses it.
	at, ok = s.locate("", ".terraform/modules/vpc/main.tf", cause)
	if !ok || at.path != "infra/main.tf" || at.line != 3 || at.endLine != 6 || at.via == "" {
		t.Errorf("a downloaded module: %+v, %v", at, ok)
	}
	// Outside the tree: never, wherever it is used from.
	for _, target := range []string{"../outside/mod/main.tf", "../../etc/x.tf", "/etc/x.tf", `C:\x\main.tf`, "C:/x/main.tf", "C:main.tf", `\x\main.tf`, `\\server\share\main.tf`, "//server/share/main.tf", ""} {
		if at, ok := s.locate("", target, cause); ok {
			t.Errorf("a result at %q, outside the tree, is reported at %+v", target, at)
		}
	}
	if at, ok := s.locate("dev", "../../outside/main.tf", cause); ok {
		t.Errorf("a result outside the tree, seen from a folder scanned on its own, is reported at %+v", at)
	}
	// Taken out of the examination by the configuration.
	if _, ok := s.locate("", "legacy/main.tf", trivyx.CauseMetadata{Resource: "aws_s3_bucket.b", StartLine: 1}); ok {
		t.Error("a result in an excluded folder is reported")
	}
}

func TestLastWords(t *testing.T) {
	s := newScan(t, t.TempDir(), "")
	cases := []struct {
		name  string
		log   []byte
		wants []string
		not   []string
	}{
		{"nothing logged", nil, nil, nil},
		{"only what is no error", logText(misconfigOn, `WARN	Something odd`, valueOfOutput), nil, nil},
		{
			"a time limit",
			logText(misconfigOn, `FATAL	Fatal error	run error: fs scan error: scan error: scan failed: failed analysis: analyze error: timeout: context deadline exceeded`),
			[]string{"FATAL", "Fatal error", "context deadline exceeded"},
			[]string{"scan failed", "fs scan error"},
		},
		{
			"a reason that names a file",
			logText(`FATAL	Fatal error	run error: open /home/somebody/tree/main.tf: permission denied`),
			[]string{"Fatal error", "permission denied"},
			[]string{"somebody", "/home"},
		},
		{
			"a reason that ends in an address",
			logText(`FATAL	Fatal error	init error: download failed: https://user:hunter2@example.test/db`),
			[]string{"Fatal error"},
			[]string{"hunter2", "example.test"},
		},
		{
			"what the lines are made of stays out",
			logText(
				`ERROR	[terraform evaluator] Failed to load module. Maybe try 'terraform init'?	module="root" loc="infra/main.tf:1-3" err="failed to download: https://user:hunter2@example.test/mod.zip"`,
				valueOfOutput,
				`FATAL	Fatal error	something: went wrong`,
			),
			[]string{"Failed to load module.", "Fatal error", "went wrong"},
			[]string{"hunter2", "example.test", "from-outside", "infra/main.tf"},
		},
		{
			"the last three, each once",
			logText(`ERROR	One`, `ERROR	Two`, `ERROR	Three`, `ERROR	Three`, `ERROR	Four`),
			[]string{"Two", "Three", "Four"},
			[]string{"One"},
		},
		{
			"an error of every run is no reason",
			logText(misconfigOn, `ERROR	[misconfig] Falling back to embedded checks	err="failed to check cache: cache does not exist"`, `FATAL	Fatal error`),
			[]string{"Fatal error"},
			[]string{"Falling back"},
		},
		{
			"nothing but an error of every run",
			logText(misconfigOn, `ERROR	[misconfig] Falling back to embedded checks	err="failed to check cache: cache does not exist"`),
			nil, nil,
		},
		{
			"and it takes no place among the three",
			logText(`ERROR	One`, `ERROR	Two`, `ERROR	Three`, `ERROR	[misconfig] Falling back to embedded checks`, `ERROR	Unable to collect licenses`),
			[]string{"One", "Two", "Three"},
			[]string{"Falling back", "licenses"},
		},
	}
	for _, c := range cases {
		got := s.lastWords(c.log)
		if len(c.wants) == 0 && got != "" {
			t.Errorf("%s: %q, want nothing", c.name, got)
		}
		for _, want := range c.wants {
			if !strings.Contains(got, want) {
				t.Errorf("%s: %q lacks %q", c.name, got, want)
			}
		}
		for _, not := range c.not {
			if strings.Contains(got, not) {
				t.Errorf("%s: %q holds %q", c.name, got, not)
			}
		}
	}
}

func TestReadKeepsUnknownOutputToItself(t *testing.T) {
	s := newScan(t, t.TempDir(), "")
	run := trivyRun{scanner: scannerMisconfig}
	report := writeReport(t)

	_, _, err := s.read(run, append(logText(misconfigOn), "panic: runtime error: index out of range\n"...), report)
	if err == nil || !strings.Contains(err.Error(), "index out of range") {
		t.Errorf("a crash is not named: %v", err)
	}
	// A line nobody knows the make of, with something in it that could be a path or an address.
	for _, line := range []string{
		"value = https://user:hunter2@example.test/x",
		`open C:\Users\somebody\secret.tf: denied`,
		strings.Repeat("x", 200),
	} {
		_, _, err = s.read(run, append(logText(misconfigOn), (line+"\n")...), report)
		if err == nil || !strings.Contains(err.Error(), "로그 형식이 아닌") {
			t.Fatalf("output that is no log was accepted: %v", err)
		}
		if strings.Contains(err.Error(), "hunter2") || strings.Contains(err.Error(), "somebody") || strings.Contains(err.Error(), "xxxx") {
			t.Errorf("the error repeats the line: %v", err)
		}
	}
}

func TestModuleCanaryVerdicts(t *testing.T) {
	const (
		fallback    = `ERROR	[misconfig] Falling back to embedded checks	err="failed to check cache"`
		awayLocal   = `DEBUG	[module resolver] Module resolved locally	module="root" name="module.secgate_canary_away" file_path="../outside"`
		awayParsed  = `DEBUG	[terraform parser] Parsing FS	module="root" module="secgate_canary_away" file_path="../outside"`
		cachedRead  = `DEBUG	[terraform parser] Parsing FS	module="root" module="secgate_canary_cached" file_path="../outside"`
		blocked     = `ERROR	[terraform evaluator] Failed to load module. Maybe try 'terraform init'?	module="root" loc="fetch/main.tf:1-3" err="failed to locate cache directory: mkdir /work/tmp/.aqua: not a directory"`
		downloading = `ERROR	[terraform evaluator] Failed to load module. Maybe try 'terraform init'?	module="root" loc="fetch/main.tf:1-3" err="failed to download: Get \"https://secgate.invalid/canary.zip\": proxyconnect tcp: dial tcp 127.0.0.1:1: connect: connection refused"`
	)
	public := func(resources ...string) *trivyx.Report {
		result := trivyx.Result{Target: "files/main.tf", Class: trivyx.ClassConfig, Type: typeTerraform}
		for _, resource := range resources {
			m := failure(canaryPublic, "Bucket has a public ACL")
			m.CauseMetadata.Resource = resource
			result.Misconfigurations = append(result.Misconfigurations, m)
		}
		// Another check on the bucket that must stay hidden says nothing about what the code saw.
		other := failure("AWS-0086", "No public access block")
		other.CauseMetadata.Resource = canaryHidden
		result.Misconfigurations = append(result.Misconfigurations, other)
		return &trivyx.Report{Results: []trivyx.Result{result}}
	}
	good := public(canarySeen)
	run := trivyRun{sub: "", scanner: scannerMisconfig}
	lines := func(text ...string) []trivyx.LogLine { return parsedLog(t, text...) }

	if missing := moduleCanaryMissing(run, lines(misconfigOn, fallback, awayLocal, awayParsed, cachedRead, blocked, valueOfOutput), good); len(missing) != 0 {
		t.Fatalf("a run as it should be: %v", missing)
	}
	cases := []struct {
		name   string
		lines  []trivyx.LogLine
		report *trivyx.Report
		wants  string
	}{
		{"the module outside is not named", lines(misconfigOn, cachedRead, blocked), good, "모듈로 읽은 것이 로그에 남지 않음"},
		{"the module of the list is not named", lines(misconfigOn, awayLocal, awayParsed, blocked), good, "목록을 따라"},
		{
			"the module of the list was looked for where its source says",
			lines(misconfigOn, awayParsed, blocked, `DEBUG	[module resolver] Module resolved locally	module="root" name="module.secgate_canary_cached" file_path="missing"`),
			good, "목록을 따라",
		},
		{
			"the module to download was read from outside",
			lines(misconfigOn, awayParsed, cachedRead, blocked, `DEBUG	[terraform parser] Parsing FS	module="root" module="secgate_canary_fetch" file_path="../x"`),
			good, "검사 대상 밖에서 읽음",
		},
		{"nothing about the module to download", lines(misconfigOn, awayParsed, cachedRead), good, "포기했다는 기록이 없음"},
		{"the download was attempted", lines(misconfigOn, awayParsed, cachedRead, downloading), good, "막아 둔 장치가 듣지 않음"},
		{
			"the reason is missing",
			lines(misconfigOn, awayParsed, cachedRead, `ERROR	[terraform evaluator] Failed to load module. Maybe try 'terraform init'?	module="root" loc="fetch/main.tf:1-3"`),
			good, "막아 둔 장치가 듣지 않음",
		},
		{
			"a module with nothing to download could not be loaded",
			lines(misconfigOn, awayParsed, cachedRead, blocked, `ERROR	[terraform evaluator] Failed to load module. Maybe try 'terraform init'?	module="root" loc="cached/main.tf:1-3" err="failed to locate cache directory: x"`),
			good, "내려받을 것이 없는 모듈",
		},
		{"given up on twice", lines(misconfigOn, awayParsed, cachedRead, blocked, blocked), good, "포기했다는 기록이 없음"},
		{"an error nobody knows", lines(misconfigOn, awayParsed, cachedRead, blocked, `ERROR	Unheard of`), good, "예상하지 못한 기록"},
		{"a warning nobody knows", lines(misconfigOn, awayParsed, cachedRead, blocked, `WARN	Unheard of`), good, "예상하지 못한 기록"},
		{"the file in the folder is not seen", lines(misconfigOn, awayParsed, cachedRead, blocked), public(), "안의 파일을 보지 못함"},
		{"no report about the files at all", lines(misconfigOn, awayParsed, cachedRead, blocked), &trivyx.Report{}, "안의 파일을 보지 못함"},
		{"the file outside is seen", lines(misconfigOn, awayParsed, cachedRead, blocked), public(canarySeen, canaryHidden), "밖의 파일을 봄"},
		{"the file outside is seen by its full path", lines(misconfigOn, awayParsed, cachedRead, blocked), public(canarySeen, canaryHidden+"_too"), "밖의 파일을 봄"},
	}
	for _, c := range cases {
		missing := moduleCanaryMissing(run, c.lines, c.report)
		if len(missing) == 0 || !strings.Contains(strings.Join(missing, "; "), c.wants) {
			t.Errorf("%s: %v, want something saying %q", c.name, missing, c.wants)
		}
	}
}

func TestHCLString(t *testing.T) {
	for text, want := range map[string]string{
		`plain/path/main.tf`:       `"plain/path/main.tf"`,
		`C:\Users\x\main.tf`:       `"C:\\Users\\x\\main.tf"`,
		`say "hi"`:                 `"say \"hi\""`,
		"a${b}c":                   `"a$${b}c"`,
		"a%{if x}c":                `"a%%{if x}c"`,
		"100% {fine} and $ {fine}": `"100% {fine} and $ {fine}"`,
		"two\nlines":               `"two\nlines"`,
		"":                         `""`,
	} {
		if got := hclString(text); got != want {
			t.Errorf("hclString(%q) = %s, want %s", text, got, want)
		}
	}
}

func TestShutIn(t *testing.T) {
	work := t.TempDir()
	sealed := map[string]string{"PATH": "nowhere", "HTTPS_PROXY": "http://127.0.0.1:1"}
	vars, err := shutIn(sealed, work)
	if err != nil {
		t.Fatal(err)
	}
	tmp := filepath.Join(work, "tmp")
	for _, name := range []string{"TMPDIR", "TEMP", "TMP"} {
		if vars[name] != tmp {
			t.Errorf("%s = %q", name, vars[name])
		}
	}
	if vars["PATH"] != "nowhere" || vars["HTTPS_PROXY"] != "http://127.0.0.1:1" || len(vars) != 5 {
		t.Errorf("the seal is not kept: %v", vars)
	}
	if len(sealed) != 2 {
		t.Error("the map that was handed in was changed")
	}
	// A file where Trivy would make the folder for downloaded modules: the folder cannot be made.
	info, err := os.Lstat(filepath.Join(tmp, moduleCache))
	if err != nil || !info.Mode().IsRegular() {
		t.Fatalf("no file in the way: %v", err)
	}
	if err := os.MkdirAll(filepath.Join(tmp, moduleCache, "cache"), 0o750); err == nil {
		t.Error("the folder for downloaded modules can be made")
	}
	// Twice in the same folder is a mistake of the caller.
	if _, err := shutIn(sealed, work); err == nil {
		t.Error("a second temporary folder was made over the first")
	}
}
