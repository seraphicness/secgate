package lockfiles_test

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/seraphicness/secgate/internal/lockfiles"
	"github.com/seraphicness/secgate/internal/providers/ptest"
	"github.com/seraphicness/secgate/internal/toolchain"
)

// The tests in this file hold the package against the pinned Trivy itself. They run with
// SECGATE_INTEGRATION=1 and need the vulnerability database to be in the cache already: Trivy refuses a
// vulnerability scan without one, and these tests never fetch anything (the Trivy provider's own tests do).

// corpusVariable names a directory of further lock files for TestTrivyAndTheCorpus.
const corpusVariable = "SECGATE_LOCKFILES_CORPUS"

// reported is what Trivy's report says about one file.
type reported struct {
	kind     string
	packages int
}

// trivyScan runs the pinned Trivy over tree the way the Trivy provider runs its vulnerability scan — the same
// options, no network, an empty working directory — and returns the files of its report that have at least
// one package, by their path relative to tree. A file without packages has no entry in the report.
func trivyScan(t *testing.T, tree string) map[string]reported {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	tools := ptest.Tools(t)
	tool, err := tools.Binary(ctx, "trivy")
	if err != nil {
		t.Fatal(err)
	}
	cache, err := tools.DataDir("trivy")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(cache, "db", "trivy.db")); err != nil {
		t.Fatalf("Trivy's vulnerability database is not in the cache (%v). This test does not download it; "+
			"run the integration tests of the Trivy provider first.", err)
	}
	sealed, err := tools.Sealed()
	if err != nil {
		t.Fatal(err)
	}
	report := filepath.Join(t.TempDir(), "report.json")
	args := []string{
		"fs",
		"--config", "", "--ignorefile", "",
		"--format", "json", "--output", report,
		"--exit-code", "0",
		"--skip-version-check", "--disable-telemetry", "--no-progress",
		"--timeout", "9m",
		"--cache-dir", cache,
		"--scanners", "vuln",
		"--skip-db-update", "--skip-java-db-update", "--offline-scan",
		"--detection-priority", "comprehensive",
		"--include-dev-deps",
	}
	for _, pattern := range lockfiles.TrivyFilePatterns() {
		args = append(args, "--file-patterns", pattern)
	}
	args = append(args, tree)
	out, err := tools.Run(ctx, tool, toolchain.Cmd{Args: args, Dir: t.TempDir(), Env: sealed})
	if err != nil {
		t.Fatal(err)
	}
	if out.ExitCode != 0 {
		t.Fatalf("trivy ended with %d:\n%s", out.ExitCode, tools.Tail(out.Stderr, 40))
	}
	data, err := os.ReadFile(report)
	if err != nil {
		t.Fatal(err)
	}
	var parsed struct {
		Results []struct {
			Target   string
			Type     string
			Packages []json.RawMessage
		}
	}
	if err := json.Unmarshal(data, &parsed); err != nil {
		t.Fatalf("Trivy's report: %v", err)
	}
	files := make(map[string]reported)
	for _, result := range parsed.Results {
		target := result.Target
		if runtime.GOOS == "windows" {
			target = strings.ReplaceAll(target, `\`, "/")
		}
		if _, twice := files[target]; twice {
			t.Fatalf("Trivy reports %s twice", target)
		}
		if len(result.Packages) > 0 {
			files[target] = reported{kind: result.Type, packages: len(result.Packages)}
		}
	}
	return files
}

// TestTrivyReadsWhatRecogniseRecognises builds a tree with a lock file that lists packages at every path of
// the recognition table, and compares what Trivy reports with what Recognise says, path by path.
func TestTrivyReadsWhatRecogniseRecognises(t *testing.T) {
	ptest.Integration(t)
	listing := make(map[lockfiles.Format]fixture)
	for _, f := range fixtures(t, "listed") {
		if f.name == "one" {
			listing[f.format] = f
		}
	}
	tree := t.TempDir()
	all := recognitions()
	folded := make(map[string]string)
	for _, c := range all {
		// The tree has to be the same on a file system that ignores case.
		if other, ok := folded[strings.ToLower(c.path)]; ok {
			t.Fatalf("%q and %q are one file where case is ignored", c.path, other)
		}
		folded[strings.ToLower(c.path)] = c.path
		f, ok := listing[c.holds]
		if !ok {
			t.Fatalf("testdata/listed/%s/one is missing", c.holds)
		}
		writeFile(t, filepath.Join(tree, filepath.FromSlash(c.path)), f.content())
		// What the lock file needs next to it to be listed (Julia's Project.toml) goes next to every file
		// that holds it, also where the name is not one Trivy reads: it is the name that has to decide.
		for name, content := range f.files {
			if name != f.lock {
				writeFile(t, filepath.Join(tree, filepath.FromSlash(path.Dir(c.path)), name), content)
			}
		}
	}
	report := trivyScan(t, tree)

	read, skipped := 0, 0
	for _, c := range all {
		format, recognised := lockfiles.Recognise(c.path)
		got, isListed := report[c.path]
		delete(report, c.path)
		if notWalked(c.path) {
			// The exception Recognise documents: a lock file where Trivy's walk does not go.
			skipped++
			if isListed {
				t.Errorf("%s: Trivy reports a file its walk is said not to reach", c.path)
			}
			continue
		}
		switch {
		case recognised != isListed:
			t.Errorf("%s: Recognise says %v (%q), and Trivy lists the file: %v (%+v)", c.path, recognised, format, isListed, got)
		case isListed && got.kind != format.TrivyType():
			t.Errorf("%s: Trivy reports the type %q, TrivyType says %q", c.path, got.kind, format.TrivyType())
		case isListed:
			read++
		}
	}
	// Nothing else is in the tree but the neighbours of Julia's lock files, which are no lock files.
	for target, got := range report {
		t.Errorf("Trivy reports %s (%+v), which is not in the table", target, got)
	}
	t.Logf("%d paths; Trivy reads %d of them, its walk does not reach %d", len(all), read, skipped)
	if read < 500 || skipped < 2*len(lockfiles.Formats()) {
		t.Errorf("the table is expected to hold far more paths Trivy reads (%d) and paths its walk skips (%d)", read, skipped)
	}
}

// TestTrivyAndTheProofs gives Trivy every content the tests ask ProvablyEmpty about. Whatever Trivy lists a
// package of must not be proven empty; and each content must be listed, or missing from the report, as the
// tests say it is.
func TestTrivyAndTheProofs(t *testing.T) {
	ptest.Integration(t)
	tree := t.TempDir()
	type placed struct {
		sample
		rel   string
		trivy int
	}
	var all []placed
	for _, group := range []string{"listed", "empty"} {
		for _, f := range fixtures(t, group) {
			f.write(t, filepath.Join(tree, filepath.FromSlash(f.id())))
			want := listed
			if group == "empty" {
				want = unlisted
			}
			all = append(all, placed{sample{"testdata/" + f.id(), f.format, f.content(), group == "empty"}, path.Join(f.id(), f.lock), want})
		}
	}
	for i, c := range proofCases {
		rel := fmt.Sprintf("cases/%s/%03d/%s", c.format, i, canonicalName[c.format])
		writeFile(t, filepath.Join(tree, filepath.FromSlash(rel)), []byte(c.content))
		all = append(all, placed{sample{string(c.format) + ": " + c.name, c.format, []byte(c.content), c.empty}, rel, c.trivy})
	}
	report := trivyScan(t, tree)

	counts := map[string]int{}
	for _, p := range all {
		got, isListed := report[p.rel]
		delete(report, p.rel)
		proven := lockfiles.ProvablyEmpty(p.format, p.content)
		switch {
		case isListed && proven:
			t.Errorf("%s: Trivy lists %d packages, and the file is proven empty", p.id, got.packages)
		case proven != p.empty:
			t.Errorf("%s: ProvablyEmpty = %v, want %v", p.id, proven, p.empty)
		case isListed && got.kind != p.format.TrivyType():
			t.Errorf("%s: Trivy reports the type %q, TrivyType says %q", p.id, got.kind, p.format.TrivyType())
		case isListed && p.trivy == unlisted:
			t.Errorf("%s: Trivy lists %d packages of a file the tests take to be missing from its report", p.id, got.packages)
		case !isListed && p.trivy == listed:
			t.Errorf("%s: Trivy does not list a file the tests take to be in its report", p.id)
		}
		switch {
		case isListed:
			counts["listed by Trivy"]++
		case proven:
			counts["not listed, proven empty"]++
		default:
			counts["not listed, not proven empty"]++
		}
	}
	for target, got := range report {
		t.Errorf("Trivy reports %s (%+v), which the test did not put there as a lock file", target, got)
	}
	t.Logf("%d files: %v", len(all), counts)
}

// TestTrivyAndTheCorpus does the same for a directory of lock files from elsewhere — the samples of Trivy's
// own parsers, files written by real package managers — when the variable named by corpusVariable points at
// one. In it, <format>/<any name> is the content of a lock file of that format; <format>/<any name>/ is a
// directory with the lock file under its real name and the files it needs next to it.
func TestTrivyAndTheCorpus(t *testing.T) {
	ptest.Integration(t)
	corpus := os.Getenv(corpusVariable)
	if corpus == "" {
		t.Skipf("no corpus: %s is not set", corpusVariable)
	}
	tree := t.TempDir()
	type placed struct {
		id, rel string
		format  lockfiles.Format
	}
	var all []placed
	for _, format := range lockfiles.Formats() {
		entries, err := os.ReadDir(filepath.Join(corpus, string(format)))
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		for i, e := range entries {
			id := path.Join(string(format), e.Name())
			dir := fmt.Sprintf("%s/%05d", format, i)
			source := filepath.Join(corpus, string(format), e.Name())
			if !e.IsDir() {
				writeFile(t, filepath.Join(tree, filepath.FromSlash(dir), canonicalName[format]), readFile(t, source))
				all = append(all, placed{id, path.Join(dir, canonicalName[format]), format})
				continue
			}
			files, err := os.ReadDir(source)
			if err != nil {
				t.Fatal(err)
			}
			lock := ""
			for _, f := range files {
				writeFile(t, filepath.Join(tree, filepath.FromSlash(dir), f.Name()), readFile(t, filepath.Join(source, f.Name())))
				if got, ok := lockfiles.Recognise(path.Join(dir, f.Name())); ok {
					if got != format || lock != "" {
						t.Fatalf("%s: %s is recognised as %q; the directory wants one lock file of format %q", id, f.Name(), got, format)
					}
					lock = f.Name()
				}
			}
			if lock == "" {
				t.Fatalf("%s holds no lock file", id)
			}
			all = append(all, placed{id, path.Join(dir, lock), format})
		}
	}
	if len(all) == 0 {
		t.Fatalf("%s holds no lock file", corpus)
	}
	report := trivyScan(t, tree)

	type count struct{ files, listed, proven int }
	counts := map[lockfiles.Format]*count{}
	total := count{}
	for _, p := range all {
		got, isListed := report[p.rel]
		proven := lockfiles.ProvablyEmpty(p.format, readFile(t, filepath.Join(tree, filepath.FromSlash(p.rel))))
		if counts[p.format] == nil {
			counts[p.format] = &count{}
		}
		for _, c := range []*count{counts[p.format], &total} {
			c.files++
			if isListed {
				c.listed++
			}
			if proven {
				c.proven++
			}
		}
		switch {
		case isListed && proven:
			t.Errorf("%s: Trivy lists %d packages, and the file is proven empty", p.id, got.packages)
		case isListed && got.kind != p.format.TrivyType():
			t.Errorf("%s: Trivy reports the type %q, TrivyType says %q", p.id, got.kind, p.format.TrivyType())
		case proven:
			t.Logf("%s: not listed by Trivy, and proven empty", p.id)
		}
	}
	formats := make([]string, 0, len(counts))
	for format := range counts {
		formats = append(formats, string(format))
	}
	sort.Strings(formats)
	for _, format := range formats {
		c := counts[lockfiles.Format(format)]
		t.Logf("%-15s %4d files, %4d listed by Trivy, %3d proven empty, %4d neither", format, c.files, c.listed, c.proven, c.files-c.listed-c.proven)
	}
	t.Logf("%-15s %4d files, %4d listed by Trivy, %3d proven empty, %4d neither", "all", total.files, total.listed, total.proven, total.files-total.listed-total.proven)
}

// readFile reads a file of a test.
func readFile(t testing.TB, file string) []byte {
	t.Helper()
	data, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	return data
}
