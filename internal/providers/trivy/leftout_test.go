package trivy

import (
	"bytes"
	"context"
	"encoding/csv"
	"encoding/json"
	"encoding/xml"
	"os"
	"path"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/seraphicness/secgate/internal/lockfiles"
	"github.com/seraphicness/secgate/internal/providers/ptest"
	"github.com/seraphicness/secgate/internal/trivyx"
)

// optionValues returns what a command line gives to an option, in order.
func optionValues(args []string, option string) []string {
	var values []string
	for i := 0; i+1 < len(args); i++ {
		if args[i] == option {
			values = append(values, args[i+1])
			i++
		}
	}
	return values
}

// asTrivyReads reads the values given to an option that takes a list the way the pinned Trivy does: each as a
// line of CSV (the StringSlice of pflag), and then all of them, written as one line in brackets, once more
// (viper, which hands Trivy what it reads there).
func asTrivyReads(t *testing.T, given []string) []string {
	t.Helper()
	var first []string
	for _, value := range given {
		if value == "" {
			continue // pflag: no value
		}
		fields, err := csv.NewReader(strings.NewReader(value)).Read()
		if err != nil {
			t.Fatalf("pflag would refuse %q: %v", value, err)
		}
		first = append(first, fields...)
	}
	var b bytes.Buffer
	w := csv.NewWriter(&b)
	if err := w.Write(first); err != nil {
		t.Fatal(err)
	}
	w.Flush()
	line := "[" + strings.TrimSuffix(b.String(), "\n") + "]"
	line = strings.TrimSuffix(strings.TrimPrefix(line, "["), "]")
	if line == "" {
		return nil
	}
	second, err := csv.NewReader(strings.NewReader(line)).Read()
	if err != nil {
		t.Fatalf("viper would lose %q: %v", line, err)
	}
	return second
}

func TestListValue(t *testing.T) {
	plain := []string{
		"C:/work/repo/**/pom.xml",
		"/srv/build/repo/**/*.cdx.json",
		"/srv/[x]/{a}/**/pom.xml",
		`C:\work\repo`,
		"/srv/한글 폴더/**/pom.xml",
		"[", "]", "[]",
	}
	for _, value := range plain {
		got, err := listValue(value)
		if err != nil || got != value {
			t.Errorf("listValue(%q) = %q, %v: a value nothing is special about is given as it is", value, got, err)
		}
	}
	special := []string{
		"C:/work/a,b/repo/**/pom.xml",
		`/srv/a"b/**/pom.xml`,
		`/srv/a,"b",c/**/*.cdx.json`,
		`"/srv/quoted"`,
		" /srv/leading",
		"/srv/trailing ",
		"\t/srv/tab",
		"/srv/tab\there/**/x",
		"/srv/한글,폴더/**/pom.xml",
		`C:\work\a,b`,
		"/srv/new\nline/**/pom.xml",
		"/srv/cr\rhere/**/pom.xml",
		"/srv/ends-in-cr\r",
		",", ",,", `"`, `""`, `\.`,
	}
	var written []string
	for _, value := range append(slices.Clone(plain), special...) {
		got, err := listValue(value)
		if err != nil {
			t.Errorf("listValue(%q): %v", value, err)
			continue
		}
		if back := asTrivyReads(t, []string{got}); len(back) != 1 || back[0] != value {
			t.Errorf("listValue(%q) = %q, which Trivy reads as %q", value, got, back)
		}
		written = append(written, got)
	}
	// All of them in one command line: what viper makes of the lot.
	if back := asTrivyReads(t, written); !slices.Equal(back, append(slices.Clone(plain), special...)) {
		t.Errorf("together they are read as %q", back)
	}
	// What cannot be carried is refused, not passed on changed.
	for _, value := range []string{"", "/srv/windows\r\nline/**/pom.xml", "a\r\n"} {
		if got, err := listValue(value); err == nil {
			t.Errorf("listValue(%q) = %q, want an error", value, got)
		}
	}
	// Why: given as it is, a pattern below a folder with a comma in its name is two patterns.
	if back := asTrivyReads(t, []string{"C:/work/a,b/repo/**/pom.xml"}); len(back) != 2 {
		t.Errorf("the plain form is read as %q", back)
	}
}

// The command line of every kind of run: what keeps Trivy from the files that send it out of the tree, and
// that nothing a run adds takes it back.
func TestArguments(t *testing.T) {
	base := t.TempDir()
	s := newScan(t, base, "")
	s.ignoreFile = filepath.Join(base, "ignore-file")
	s.inv.kept = map[string]bool{}
	config := filepath.Join(base, "secret.yaml")

	kinds := []struct {
		name, scanner string
		flags         []string
		patterns      []string // the values of --file-patterns
	}{
		{"vuln", scannerVuln, s.vulnFlags(), lockfiles.TrivyFilePatterns()},
		{"secret", scannerSecret, []string{"--secret-config", config}, nil},
		{"misconfig", scannerMisconfig, misconfigFlags(misconfigScanners), []string{dockerfilePattern}},
		{"misconfig-plain", scannerMisconfig, misconfigFlags(plainScanners), []string{dockerfilePattern}},
	}
	// Folders the way they may be called. Not every one of these names can exist on every system; the command
	// line is built from the name alone.
	targets := []string{
		filepath.Join(base, "repo"),
		filepath.Join(base, "a,b", "repo"),
		filepath.Join(base, `quo"te`, "repo"),
		filepath.Join(base, "[glob]*", "{x}", "repo"),
		filepath.Join(base, " spaced , both ", "repo"),
		filepath.Join(base, "line\nfeed", "repo"),
	}
	fixed := []string{
		"--config", "--ignorefile", "--format", "--output", "--list-all-pkgs", "--exit-code", "--timeout", "--cache-dir",
		"--scanners", "--skip-dirs", "--skip-files", "--pkg-types", "--skip-version-check", "--disable-telemetry",
	}
	for _, kind := range kinds {
		// Nothing a kind of run adds repeats, and so changes, what every run is given.
		for _, flag := range kind.flags {
			if slices.Contains(fixed, flag) {
				t.Errorf("%s: its own options hold %s", kind.name, flag)
			}
		}
		for _, target := range targets {
			for _, planted := range []bool{false, true} {
				run := trivyRun{
					name: kind.name, scanner: kind.scanner, target: target, cache: filepath.Join(base, "cache"),
					flags: kind.flags, skip: []string{"node_modules", ".venv"}, planted: planted,
				}
				report := filepath.Join(base, "report.json")
				args, err := s.arguments(run, report, 90*time.Second)
				if err != nil {
					t.Errorf("%s over %q: %v", kind.name, target, err)
					continue
				}
				where := kind.name + " over " + target
				if args[0] != "fs" || args[len(args)-1] != target {
					t.Errorf("%s: starts with %q and ends with %q", where, args[0], args[len(args)-1])
				}
				ignoreFile := s.ignoreFile
				if planted {
					ignoreFile = ""
				}
				for option, want := range map[string]string{
					"--config": "", "--ignorefile": ignoreFile, "--format": "json", "--output": report, "--exit-code": "0",
					"--timeout": "90s", "--cache-dir": run.cache, "--scanners": kind.scanner,
				} {
					if got := optionValues(args, option); len(got) != 1 || got[0] != want {
						t.Errorf("%s: %s = %q, want %q once", where, option, got, want)
					}
				}
				if !slices.Contains(args, "--list-all-pkgs") {
					t.Errorf("%s: the report would not list what was read", where)
				}
				anywhere := filepath.ToSlash(target) + "/**/"
				if got, want := asTrivyReads(t, optionValues(args, "--skip-dirs")), []string{anywhere + "node_modules", anywhere + ".venv"}; !slices.Equal(got, want) {
					t.Errorf("%s: --skip-dirs is read as %q, want %q", where, got, want)
				}
				// The files that send Trivy out of the tree: skipped where dependencies are read, and the
				// readers for dependencies off everywhere else.
				skipped, types := asTrivyReads(t, optionValues(args, "--skip-files")), optionValues(args, "--pkg-types")
				if kind.scanner == scannerVuln {
					var want []string
					for _, pattern := range leftOut {
						want = append(want, anywhere+pattern)
					}
					if !slices.Equal(skipped, want) || len(types) != 0 {
						t.Errorf("%s: --skip-files is read as %q (want %q), --pkg-types %q (want none)", where, skipped, want, types)
					}
				} else if len(skipped) != 0 || !slices.Equal(types, []string{"os"}) {
					// A file skipped here would not be searched for credentials either.
					t.Errorf("%s: --skip-files %q (want none), --pkg-types %q (want os, once)", where, skipped, types)
				}
				// No name is added for a reader that is kept from files: only for these two.
				patterns := optionValues(args, "--file-patterns")
				if !slices.Equal(asTrivyReads(t, patterns), kind.patterns) {
					t.Errorf("%s: --file-patterns is read as %q, want %q", where, asTrivyReads(t, patterns), kind.patterns)
				}
				for _, pattern := range patterns {
					reader, _, _ := strings.Cut(pattern, ":")
					if reader != "pip" && reader != "dockerfile" {
						t.Errorf("%s: a file pattern for the reader %q", where, reader)
					}
				}
			}
		}
	}

	// A path that cannot be handed over as it is fails the run. It is not handed over changed.
	run := trivyRun{name: "vuln", scanner: scannerVuln, target: filepath.Join(base, "win\r\ndows"), cache: base}
	if args, err := s.arguments(run, "report.json", time.Minute); err == nil {
		t.Errorf("a path with a line end in it: %q", args)
	}
	if _, _, err := s.execute(context.Background(), run); err == nil || !strings.Contains(err.Error(), "경로") {
		t.Errorf("execute over such a path: %v", err)
	}
}

func TestLeftOut(t *testing.T) {
	// The patterns are what the readers of the pinned Trivy ask for: a name, or the end of one.
	mustEqual(t, leftOut, []string{"pom.xml", "environment.yml", "environment.yaml", "*.cdx", "*.cdx.json", "*.spdx", "*.spdx.json"})
	for _, pattern := range leftOut {
		if strings.ContainsAny(pattern, "/\\,\"") || strings.Count(pattern, "*") > 1 {
			t.Errorf("pattern %q", pattern)
		}
	}
	// What a pattern keeps from Trivy, secgate's own list of the tree knows as what it is.
	for name, want := range map[string]lockfiles.Format{
		"pom.xml": lockfiles.Pom, "environment.yml": lockfiles.Conda, "environment.yaml": lockfiles.Conda,
	} {
		for _, rel := range []string{name, "a/" + name, "a/b c/" + name} {
			if format, ok := lockfiles.Recognise(rel); !ok || format != want {
				t.Errorf("Recognise(%q) = %q, %v; want %q", rel, format, ok, want)
			}
		}
		if !leftOutTypes[want.TrivyType()] {
			t.Errorf("results of type %q, which Trivy makes of %s, would not be noticed", want.TrivyType(), name)
		}
	}
	if len(leftOutTypes) != 2 {
		t.Errorf("leftOutTypes = %v", leftOutTypes)
	}
	for rel, want := range map[string]bool{
		"bom.cdx": true, "bom.cdx.json": true, "bom.spdx": true, "bom.spdx.json": true,
		"a/b/x.cdx.json": true, ".cdx": true, "a/.spdx.json": true,
		"lib/x-1.0.dist-info/sboms/x.cdx.json": true,
		"bom.json":                             false, "bom.cdx.xml": false, "bom.CDX": false, "cdx": false, "spdx.json": false, "bom.spdx.yaml": false,
		"x.cdx/readme.txt": false,
	} {
		if got := isSBOM(rel); got != want {
			t.Errorf("isSBOM(%q) = %v", rel, got)
		}
		// The rule and the patterns say the same of every name.
		matched := false
		for _, pattern := range leftOut[3:] {
			ok, err := path.Match(pattern, path.Base(rel))
			if err != nil {
				t.Fatal(err)
			}
			matched = matched || ok
		}
		if matched != want {
			t.Errorf("%q: the patterns say %v, isSBOM %v", rel, matched, want)
		}
	}
}

func TestReadLeftOut(t *testing.T) {
	packages := []trivyx.Package{{Name: "from-outside", Version: "9.9.9"}}
	result := func(class, kind string) trivyx.Result {
		return trivyx.Result{Target: "somewhere/in-the-tree", Class: class, Type: kind, Packages: packages}
	}
	for _, c := range []struct {
		scanner string
		result  trivyx.Result
		want    string
	}{
		// Where dependencies are read: only the two kinds no file may be read as.
		{scannerVuln, result(trivyx.ClassLangPkgs, "pom"), "pom"},
		{scannerVuln, result(trivyx.ClassLangPkgs, "conda-environment"), "conda-environment"},
		{scannerVuln, result(trivyx.ClassLangPkgs, "npm"), ""},
		{scannerVuln, result(trivyx.ClassLangPkgs, "gradle"), ""},
		{scannerVuln, result(trivyx.ClassOSPkgs, "alpine"), ""},
		// A class is what counts, not a word in a type.
		{scannerVuln, result(trivyx.ClassOSPkgs, "pom"), ""},
		// Everywhere else: any dependency at all.
		{scannerSecret, result(trivyx.ClassLangPkgs, "npm"), "의존성 목록"},
		{scannerSecret, result(trivyx.ClassLangPkgs, "pom"), "의존성 목록"},
		{scannerMisconfig, result(trivyx.ClassLangPkgs, "pip"), "의존성 목록"},
		{scannerMisconfig, result(trivyx.ClassLangPkgs, "text-of-the-tree"), "의존성 목록"},
		{scannerSecret, result(trivyx.ClassSecret, ""), ""},
		{scannerSecret, result(trivyx.ClassOSPkgs, "alpine"), ""},
		{scannerMisconfig, result(trivyx.ClassConfig, typeTerraform), ""},
	} {
		// Among other results, first or last.
		for _, results := range [][]trivyx.Result{
			{c.result}, {dockerResult, c.result}, {c.result, dockerResult, result(trivyx.ClassOSPkgs, "debian")},
		} {
			if got := readLeftOut(c.scanner, &trivyx.Report{Results: results}); got != c.want {
				t.Errorf("%s scan with a %s result of type %q: %q, want %q", c.scanner, c.result.Class, c.result.Type, got, c.want)
			}
		}
	}
	if got := readLeftOut(scannerVuln, &trivyx.Report{}); got != "" {
		t.Errorf("an empty report: %q", got)
	}

	// read refuses such a report, and says nothing of what is in it.
	s := newScan(t, t.TempDir(), "")
	for _, c := range []struct {
		scanner string
		result  trivyx.Result
		refused bool
	}{
		{scannerVuln, result(trivyx.ClassLangPkgs, "pom"), true},
		{scannerVuln, result(trivyx.ClassLangPkgs, "conda-environment"), true},
		{scannerVuln, result(trivyx.ClassLangPkgs, "npm"), false},
		{scannerSecret, result(trivyx.ClassLangPkgs, "text-of-the-tree"), true},
		{scannerMisconfig, result(trivyx.ClassLangPkgs, "text-of-the-tree"), true},
		{scannerSecret, result(trivyx.ClassSecret, ""), false},
	} {
		out, _, err := s.read(trivyRun{scanner: c.scanner}, logText("INFO\t"+switchedOn[c.scanner]), writeReport(t, c.result))
		switch {
		case !c.refused:
			if err != nil || out == nil {
				t.Errorf("%s scan with a result of type %q: %v", c.scanner, c.result.Type, err)
			}
		case err == nil || out != nil:
			t.Errorf("%s scan with a result of type %q was read", c.scanner, c.result.Type)
		default:
			text := err.Error()
			if !strings.Contains(text, "읽지 않게 해 둔") {
				t.Errorf("the error does not say what happened: %s", text)
			}
			for _, secret := range []string{"from-outside", "9.9.9", "somewhere", "text-of-the-tree"} {
				if strings.Contains(text, secret) {
					t.Errorf("the error repeats %q of the report: %s", secret, text)
				}
			}
		}
	}
}

// A scan that reports what it was kept from fails. It is not judged, and not repeated in another way.
func TestTrivyRefusesARunThatReadWhatWasLeftOut(t *testing.T) {
	root := t.TempDir()
	read := trivyx.Result{Target: "package-lock.json", Class: trivyx.ClassLangPkgs, Type: "npm", Packages: []trivyx.Package{{Name: "from-outside", Version: "9.9.9"}}}
	s, dir := fakeScan(t, root, map[string]string{
		"full.json":  reportJSON(t, dockerResult, read),
		"full.log":   string(logText(misconfigOn, parsingRoot)),
		"plain.json": reportJSON(t, dockerResult),
		"plain.log":  string(logText(misconfigOn)),
	})
	out, err := s.trivy(context.Background(), misconfigRun(root))
	if err == nil || out != nil || !strings.Contains(err.Error(), "읽지 않게 해 둔") || strings.Contains(err.Error(), "from-outside") {
		t.Fatalf("got %v, %v", out, err)
	}
	if calls := callsOf(t, dir); len(calls) != 1 {
		t.Errorf("Trivy was called %d times", len(calls))
	}
	if len(s.res.Findings) != 0 {
		t.Errorf("findings of a refused run: %q", findingsOf(s))
	}
	// The stand-in is given what arguments builds: the options are on the command line it sees.
	calls := callsOf(t, dir)
	if !strings.Contains(calls[0], " --pkg-types os ") || strings.Contains(calls[0], "--skip-files") || !strings.Contains(calls[0], " --list-all-pkgs ") {
		t.Errorf("called with: %s", calls[0])
	}
}

// Whatever is kept from Trivy is reported as not examined: file by file, whatever Trivy's report says.
func TestWhatIsLeftOutIsReported(t *testing.T) {
	root := t.TempDir()
	lock := `{"lockfileVersion": 3, "packages": {"node_modules/a": {"version": "1.0.0"}}}` + "\n"
	want := map[string]string{}
	for i, pattern := range leftOut {
		for _, dir := range []string{"", "deep/er/"} {
			rel := dir + strings.ReplaceAll(pattern, "*", "list-"+string(rune('a'+i)))
			if dir == "" {
				rel = "top" + string(rune('a'+i)) + "/" + rel
			}
			ptest.WriteFile(t, root, rel, "x\n")
			want[rel] = ""
		}
	}
	// At the top of the tree too.
	for _, rel := range []string{"pom.xml", "environment.yml", "sbom.cdx.json"} {
		ptest.WriteFile(t, root, rel, "x\n")
		want[rel] = ""
	}
	ptest.WriteFile(t, root, "read/package-lock.json", lock)
	ptest.WriteFile(t, root, "unread/package-lock.json", lock)
	// Not what they look like: no pattern is for these, and none is reported.
	for _, rel := range []string{"other/POM.xml", "other/pom.xml.bak", "other/environment.yml.txt", "other/bom.cdx.xml", "other/Environment.yaml"} {
		ptest.WriteFile(t, root, rel, "x\n")
	}

	for rel := range want {
		id := gapSBOM
		switch path.Base(rel) {
		case "pom.xml":
			id = gapMaven
		case "environment.yml", "environment.yaml":
			id = gapConda
		}
		want[rel] = id
	}
	if len(want) != 2*len(leftOut)+3 {
		t.Fatalf("the test made %d files to report", len(want))
	}
	// Whether Trivy's report names every one of them as read or none of them: it makes no difference.
	for _, named := range []bool{true, false} {
		s := newScan(t, root, "")
		inv, err := takeInventory(context.Background(), s.env)
		if err != nil {
			t.Fatal(err)
		}
		s.inv = inv
		listed := map[string]bool{"read/package-lock.json": true}
		for rel := range want {
			listed[rel] = named
		}
		s.unexamined(listed)

		got := map[string]string{}
		for _, f := range s.res.Findings {
			if _, twice := got[f.Location.Path]; twice {
				t.Errorf("%s is reported twice", f.Location.Path)
			}
			got[f.Location.Path] = f.ID
			f.Provider = ID
			if err := f.Normalize(); err != nil {
				t.Errorf("%s %s: %v", f.ID, f.Location.Path, err)
			}
			if f.Check != "sca.vuln" || !strings.Contains(f.Title, f.Location.Path) || f.Description == "" || f.Remediation == "" {
				t.Errorf("finding %+v", f)
			}
		}
		gotLines, wantLines := []string{}, []string{gapLockUnread + " unread/package-lock.json"}
		for rel, id := range got {
			gotLines = append(gotLines, id+" "+rel)
		}
		for rel, id := range want {
			wantLines = append(wantLines, id+" "+rel)
		}
		sort.Strings(gotLines)
		sort.Strings(wantLines)
		mustEqual(t, gotLines, wantLines)
		s.closeBooks()
		gaps, _ := s.res.Stats["gaps"].(map[string]int)
		if gaps[gapMaven] != 3 || gaps[gapConda] != 5 || gaps[gapSBOM] != 9 || gaps[gapLockUnread] != 1 || len(gaps) != 4 {
			t.Errorf("the gaps are counted as %v", gaps)
		}
	}
}

// Every canary plants the files Trivy is kept from, as they are.
func TestCanariesPlantWhatIsLeftOut(t *testing.T) {
	// The stand-in has no answer to give: every canary fails, after it planted its files.
	s, _ := fakeScan(t, t.TempDir(), nil)
	ctx := context.Background()
	cache := filepath.Join(s.env.WorkDir, "cache")
	canaries := []struct {
		kind string
		run  func() error
	}{
		{"vuln", func() error { return s.vulnCanary(ctx, cache) }},
		{"secret", func() error { return s.secretCanary(ctx, filepath.Join(s.env.WorkDir, "rules.yaml"), cache) }},
		{"misconfig", func() error { return s.misconfigCanary(ctx, cache) }},
	}
	for _, canary := range canaries {
		if err := canary.run(); err == nil {
			t.Errorf("%s: the canary passed without an answer from Trivy", canary.kind)
		}
		for rel, content := range leftOutFiles() {
			data, err := os.ReadFile(filepath.Join(s.env.WorkDir, "canary", canary.kind, filepath.FromSlash(rel)))
			if err != nil || string(data) != content {
				t.Errorf("%s: %s is not planted as it is: %v", canary.kind, rel, err)
			}
		}
	}
}

// The vulnerability canary with a report that has everything it looks for — and packages from a file that was
// to be skipped.
func TestVulnCanaryFailsOnWhatWasLeftOut(t *testing.T) {
	advisory := []trivyx.Vulnerability{{VulnerabilityID: canaryAdvisory, PkgName: canaryPackage, InstalledVersion: canaryVersion}}
	pkg := []trivyx.Package{{Name: canaryPackage, Version: canaryVersion}}
	expected := []trivyx.Result{
		{Target: "hit/package-lock.json", Class: trivyx.ClassLangPkgs, Type: "npm", Packages: pkg, Vulnerabilities: advisory},
		{
			Target: "tooling/package-lock.json", Class: trivyx.ClassLangPkgs, Type: "npm",
			Packages: []trivyx.Package{{Name: canaryPackage, Version: canaryVersion, Dev: true}}, Vulnerabilities: advisory,
		},
		{Target: "quiet/package-lock.json", Class: trivyx.ClassLangPkgs, Type: "npm", Packages: pkg},
		{Target: "pins/dev-requirements.txt", Class: trivyx.ClassLangPkgs, Type: "pip", Packages: pkg},
		{Target: "floor/requirements.txt", Class: trivyx.ClassLangPkgs, Type: "pip", Packages: pkg},
	}
	on := string(logText("INFO\t" + switchedOn[scannerVuln]))
	for name, c := range map[string]struct {
		more trivyx.Result
		want string
	}{
		"nothing else":      {want: ""},
		"a pom.xml":         {trivyx.Result{Target: "maven/pom.xml", Class: trivyx.ClassLangPkgs, Type: "pom", Packages: pkg}, "읽지 않게 해 둔 의존성 파일(pom)"},
		"a conda file":      {trivyx.Result{Target: "conda/environment.yml", Class: trivyx.ClassLangPkgs, Type: "conda-environment", Packages: pkg}, "읽지 않게 해 둔 의존성 파일(conda-environment)"},
		"an SBOM":           {trivyx.Result{Target: "listed/bom.cdx.json", Class: trivyx.ClassLangPkgs, Type: "npm", Packages: pkg, Vulnerabilities: advisory}, "읽지 않게 해 둔 파일을 읽음"},
		"an SBOM's own say": {trivyx.Result{Target: "Node.js", Class: trivyx.ClassLangPkgs, Type: "node-pkg", Packages: pkg}, "읽지 않게 해 둔 파일을 읽음"},
	} {
		results := slices.Clone(expected)
		if c.more.Target != "" {
			results = append(results, c.more)
		}
		s, _ := fakeScan(t, t.TempDir(), map[string]string{"full.json": reportJSON(t, results...), "full.log": on})
		err := s.vulnCanary(context.Background(), filepath.Join(s.env.WorkDir, "cache"))
		switch {
		case c.want == "" && err != nil:
			t.Errorf("%s: %v", name, err)
		case c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want)):
			t.Errorf("%s: %v, want an error that says %q", name, err, c.want)
		}
	}
}

// What the canaries plant for the files Trivy is kept from: one for every pattern, each of a kind Trivy would
// read if it were let at it.
func TestLeftOutFiles(t *testing.T) {
	files := leftOutFiles()
	for _, pattern := range leftOut {
		planted := 0
		for rel := range files {
			if ok, _ := path.Match(pattern, path.Base(rel)); ok {
				planted++
			}
		}
		if planted != 1 {
			t.Errorf("%d planted files for the pattern %q", planted, pattern)
		}
	}
	if len(files) != len(leftOut) {
		t.Errorf("%d planted files for %d patterns", len(files), len(leftOut))
	}
	for rel, content := range files {
		if vulnCanaryLocks[rel] {
			t.Errorf("%s is one of the lock files the canary wants read", rel)
		}
		for _, dir := range strings.Split(path.Dir(rel), "/") {
			if dir == "dev" || dir == "proc" || dir == "sys" {
				t.Errorf("%s: Trivy passes over a folder of that name", rel)
			}
		}
		format, isLock := lockfiles.Recognise(rel)
		switch {
		case isLock && format == lockfiles.Pom:
			var pom struct {
				GroupID      string `xml:"groupId"`
				Dependencies []struct {
					ArtifactID string `xml:"artifactId"`
					Version    string `xml:"version"`
				} `xml:"dependencies>dependency"`
			}
			if err := xml.Unmarshal([]byte(content), &pom); err != nil || len(pom.Dependencies) != 1 || pom.Dependencies[0].Version == "" {
				t.Errorf("%s: %v, %+v", rel, err, pom)
			}
			// A name no repository can hold: nothing is looked up under it by mistake.
			if !strings.HasPrefix(pom.GroupID, "invalid.") {
				t.Errorf("%s: group %q", rel, pom.GroupID)
			}
		case isLock && format == lockfiles.Conda:
			var env struct {
				Dependencies []string `yaml:"dependencies"`
				Prefix       string   `yaml:"prefix"`
			}
			if err := yaml.Unmarshal([]byte(content), &env); err != nil || len(env.Dependencies) != 1 || env.Prefix != "" {
				t.Errorf("%s: %v, %+v", rel, err, env)
			}
		case isSBOM(rel):
			var bom struct {
				BOMFormat  string `json:"bomFormat"`
				Components []struct {
					Name, Version, PURL string
				} `json:"components"`
			}
			if err := json.Unmarshal([]byte(content), &bom); err != nil || bom.BOMFormat != "CycloneDX" || len(bom.Components) != 1 {
				t.Fatalf("%s: %v, %+v", rel, err, bom)
			}
			if c := bom.Components[0]; c.Name != canaryPackage || c.Version != canaryVersion || c.PURL != "pkg:npm/"+canaryPackage+"@"+canaryVersion {
				t.Errorf("%s lists %+v", rel, c)
			}
		default:
			t.Errorf("%s is planted and is none of the files Trivy is kept from", rel)
		}
	}
}

// The vulnerability canary fails on a result nobody planted a lock file for: that is how a file Trivy read
// against its orders shows.
func TestVulnCanaryRefusesOtherResults(t *testing.T) {
	advisory := []trivyx.Vulnerability{{VulnerabilityID: canaryAdvisory, PkgName: canaryPackage}}
	pkg := []trivyx.Package{{Name: "x", Version: "1.0.0"}}
	planted := func(dev bool) []trivyx.Package {
		return []trivyx.Package{{Name: canaryPackage, Version: canaryVersion, Dev: dev}}
	}
	full := func(more ...trivyx.Result) *trivyx.Report {
		return &trivyx.Report{Results: append([]trivyx.Result{
			{Target: "hit/package-lock.json", Packages: planted(false), Vulnerabilities: advisory},
			{Target: "tooling/package-lock.json", Packages: planted(true), Vulnerabilities: advisory},
			{Target: "quiet/package-lock.json", Packages: pkg},
			{Target: "pins/dev-requirements.txt", Packages: pkg},
			{Target: "floor/requirements.txt", Packages: pkg},
		}, more...)}
	}
	if missing := vulnCanaryMissing(full()); len(missing) != 0 {
		t.Fatalf("a complete report: %v", missing)
	}
	for rel := range vulnCanaryLocks {
		if resultAt(full(), rel) == nil {
			t.Errorf("%s is no lock file of the canary", rel)
		}
	}
	if len(vulnCanaryLocks) != len(full().Results) {
		t.Errorf("vulnCanaryLocks = %v", vulnCanaryLocks)
	}
	others := []trivyx.Result{
		{Target: "", Packages: pkg},
		{Target: "somewhere/else", Packages: pkg},
		{Target: "hit/package-lock.json/x", Packages: pkg},
		{Target: "listed/bom.cdx.json", Class: trivyx.ClassLangPkgs, Type: "npm", Packages: pkg, Vulnerabilities: advisory},
		{Target: "Node.js", Class: trivyx.ClassLangPkgs, Type: "node-pkg"},
	}
	for rel := range leftOutFiles() {
		others = append(others, trivyx.Result{Target: rel, Packages: pkg})
	}
	for _, other := range others {
		missing := vulnCanaryMissing(full(other))
		if len(missing) != 1 || !strings.Contains(missing[0], "읽지 않게 해 둔") {
			t.Errorf("with a result at %q: %v", other.Target, missing)
		}
		// Where the result claims to be from is not repeated: an SBOM says what it likes.
		if other.Target != "" && len(missing) == 1 && strings.Contains(missing[0], other.Target) {
			t.Errorf("the verdict repeats %q", other.Target)
		}
	}
	if missing := vulnCanaryMissing(full(others...)); len(missing) != 1 {
		t.Errorf("with several such results: %v", missing)
	}
}
