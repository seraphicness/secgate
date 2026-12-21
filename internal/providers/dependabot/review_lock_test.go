package dependabot

import (
	"testing"
)

// Lock files beyond maxManifests are dropped without a gap.
func TestLockFilesOverTheLimit(t *testing.T) {
	old := maxManifests
	maxManifests = 2
	t.Cleanup(func() { maxManifests = old })
	files := map[string]string{configFile: entries("package-ecosystem: npm\ndirectory: /")}
	for _, d := range []string{"a", "b", "c", "d"} {
		files[d+"/yarn.lock"] = "# yarn lockfile v1\n"
	}
	res := run(t, files)
	n := 0
	for _, f := range res.Findings {
		t.Logf("%s @ %s : %s", f.ID, f.Location.Path, f.Title)
		if f.ID == "gap.manifest-unmapped" {
			n++
		}
	}
	limit := false
	for _, f := range res.Findings {
		if f.ID == "gap.manifest-limit" {
			limit = true
		}
	}
	if n != 4 && !limit {
		t.Fatalf("4 orphan lock files, %d reported as unmapped, and no gap.manifest-limit: %d lock files vanished silently", n, 4-n)
	}
}
