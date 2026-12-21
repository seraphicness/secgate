package trivy

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/seraphicness/secgate/internal/pins"
)

// TestHowTrivyReadsPlans holds what planfile.go and plans.go take for granted about the pinned Trivy against
// its source, line by line: which files it looks into for a plan, by which test it takes a file for one, which
// parts of a saved plan it unpacks, and that the code it makes of a plan lies in a file system in memory that
// has no way to the disk. The run over a planted plan proves the last of these for saved plans on every run
// (planCanary); for plans written as JSON this is the proof.
//
// A line that is gone says nothing about what took its place: with a new version of Trivy every entry that
// fails has to be read again at its source, and the code that relies on it with it.
func TestHowTrivyReadsPlans(t *testing.T) {
	src := os.Getenv(trivySource)
	if src == "" {
		t.Skipf("%s is not set: this test reads the source of the pinned Trivy", trivySource)
	}
	set, err := pins.Default()
	if err != nil {
		t.Fatal(err)
	}
	if got, want := sourceVersion(t, src), set.Binaries["trivy"].Version; got != want {
		t.Fatalf("the source tree is of Trivy %s, and the pinned version is %s", got, want)
	}
	for _, c := range []struct {
		file string
		// what relies on it.
		what string
		has  []string
		// count says how often a text has to be there, when not once.
		count  map[string]int
		hasNot []string
	}{
		{
			file: "pkg/fanal/analyzer/config/terraformplan/snapshot/snapshot.go",
			what: "the names of the files Trivy looks into for a saved plan (namedLikeSnapshot, planName)",
			has:  []string{`return filepath.Ext(filePath) == ".tfplan" || filepath.Base(filePath) == "tfplan"`},
		},
		{
			file: "pkg/fanal/analyzer/config/terraformplan/json/json.go",
			what: "the names of the files Trivy looks into for a plan written as JSON (namedLikeJSON, planName)",
			has: []string{
				"var requiredExts = []string{\n\t\".json\",\n}",
				"return slices.Contains(requiredExts, filepath.Ext(filePath))",
			},
		},
		{
			file: "pkg/iac/detection/detect.go",
			what: "the test by which a file is a plan (looksLikePlan and trivyTakesForPlan, sniffSnapshot)",
			has: []string{
				"func detectTerraformPlanJSON(name string, r io.ReadSeeker) bool {\n\tif IsType(name, r, FileTypeJSON) {",
				"\t\tcontents := make(map[string]any)\n\t\terr := json.NewDecoder(r).Decode(&contents)\n\t\tif err != nil {\n\t\t\treturn false\n\t\t}",
				"\t\tfor _, k := range []string{\"terraform_version\", \"format_version\"} {\n\t\t\tif _, ok := contents[k]; !ok {\n\t\t\t\treturn false\n\t\t\t}\n\t\t}",
				"\tb, err := io.ReadAll(r)\n\treturn err == nil && json.Valid(b)",
				"func detectTerraformPlanSnapshot(_ string, r io.ReadSeeker) bool {\n\treturn snapshot.IsPlanSnapshot(r)\n}",
			},
		},
		{
			file: "pkg/iac/scanners/terraformplan/snapshot/snapshot.go",
			what: "the parts of a saved plan Trivy unpacks (sniffSnapshot), and where it puts the code (planCanary)",
			has: []string{
				"\tconfigSnapshotPrefix       = \"tfconfig/\"\n\tconfigSnapshotManifestFile = configSnapshotPrefix + \"modules.json\"\n\tconfigSnapshotModulePrefix = configSnapshotPrefix + \"m-\"",
				"\ttfplanFilename = \"tfplan\"",
				"\tzr, err := zip.NewReader(rsa, size)",
				"\t\treturn f.Name == tfplanFilename",
				// Nothing else of the archive is opened: these three are the cases of the one loop over it.
				"\t\tcase file.Name == configSnapshotManifestFile:",
				"\t\tcase strings.HasPrefix(file.Name, configSnapshotModulePrefix):",
				"\t\tcase file.Name == tfplanFilename:",
				"func (s *snapshot) toFS() (fs.FS, error) {\n\tfsys := mapfs.New()\n",
			},
			count:  map[string]int{"file.Open()": 2, "f.Open()": 1, "mapfs.New(": 1, "case ": 3},
			hasNot: []string{"WithUnderlyingRoot", "os.Open", "os.ReadFile", "os.DirFS"},
		},
		{
			file: "pkg/iac/scanners/terraformplan/snapshot/scanner.go",
			what: "the file system a saved plan is examined in, and that no module is downloaded for it",
			has: []string{
				"\t\ttfparser.OptionWithDownloads(false),",
				"\treturn s.inner.ScanFS(ctx, fsys, \".\")",
			},
			hasNot: []string{"WithUnderlyingRoot", "os.Open", "os.ReadFile", "os.DirFS"},
		},
		{
			file: "pkg/iac/scanners/terraformplan/tfjson/parser/parser.go",
			what: "the file system the code made of a plan written as JSON lies in",
			has: []string{
				"\tcontent := sb.String()\n\tfsys := mapfs.New()\n\tif err := fsys.WriteVirtualFile(TerraformMainFile, []byte(content), os.ModePerm); err != nil {",
			},
			count:  map[string]int{"mapfs.New(": 1},
			hasNot: []string{"WithUnderlyingRoot", "os.Open", "os.ReadFile", "os.DirFS"},
		},
		{
			file: "pkg/iac/scanners/terraformplan/tfjson/scanner.go",
			what: "the file system a plan written as JSON is examined in",
			has: []string{
				"\tplanFS, err := planFile.ToFS()",
				"\treturn s.inner.ScanFS(ctx, planFS, \".\")",
			},
			hasNot: []string{"WithUnderlyingRoot", "os.Open", "os.ReadFile", "os.DirFS"},
		},
		{
			file: "pkg/mapfs/fs.go",
			what: "a file system in memory reaches the disk only when it was given a folder to reach",
			has: []string{
				"func (m *FS) isPathAboveRoot(name string) bool {\n\treturn (name == \"..\" || strings.HasPrefix(name, \"../\")) && m.underlyingRoot != \"\"\n}",
			},
		},
	} {
		data, err := os.ReadFile(filepath.Join(src, filepath.FromSlash(c.file)))
		if err != nil {
			t.Errorf("%s: %v\n  relies on it: %s", c.file, err, c.what)
			continue
		}
		text := strings.ReplaceAll(string(data), "\r\n", "\n")
		for _, want := range c.has {
			if n := strings.Count(text, want); n != 1 {
				t.Errorf("%s holds this %d times, not once:\n%s\n  relies on it: %s", c.file, n, want, c.what)
			}
		}
		for want, times := range c.count {
			if n := strings.Count(text, want); n != times {
				t.Errorf("%s holds %q %d times, not %d\n  relies on it: %s", c.file, want, n, times, c.what)
			}
		}
		for _, not := range c.hasNot {
			if strings.Contains(text, not) {
				t.Errorf("%s holds %q\n  relies on it: %s", c.file, not, c.what)
			}
		}
	}
}
