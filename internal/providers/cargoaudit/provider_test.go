package cargoaudit

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/seraphicness/secgate/internal/checks"
	"github.com/seraphicness/secgate/internal/core"
	"github.com/seraphicness/secgate/internal/providers/ptest"
)

// The tests in this file run the provider through the engine with a stand-in for cargo-audit (see TestMain in
// support_test.go): what the provider gives cargo-audit, and what it makes of every answer cargo-audit can
// give. They need neither the network nor the real tool. The same properties are tested against the real,
// pinned cargo-audit in integration_test.go.

// argAfter returns the argument that follows flag.
func argAfter(c fakeCall, flag string) string {
	for i, arg := range c.Args {
		if arg == flag && i+1 < len(c.Args) {
			return c.Args[i+1]
		}
	}
	return ""
}

// envOf looks an environment variable up the way the platform does.
func envOf(c fakeCall, name string) (string, bool) {
	for k, v := range c.Env {
		if k == name || (runtime.GOOS == "windows" && strings.EqualFold(k, name)) {
			return v, true
		}
	}
	return "", false
}

// inside reports whether path lies in dir (or is dir).
func inside(t *testing.T, path, dir string) bool {
	t.Helper()
	resolve := func(p string) string {
		if r, err := filepath.EvalSymlinks(p); err == nil {
			p = r
		}
		abs, err := filepath.Abs(p)
		if err != nil {
			t.Fatal(err)
		}
		if runtime.GOOS == "windows" {
			abs = strings.ToLower(abs)
		}
		return abs
	}
	rel, err := filepath.Rel(resolve(dir), resolve(path))
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) && !filepath.IsAbs(rel)
}

const plainLock = "left"

// plainTree is a tree with one lock file: the project and one package from crates.io.
func plainTree(t *testing.T) string {
	return tree(t, map[string]string{"Cargo.lock": lockOf("app 0.1.0 -", "left 1.0.0")})
}

// vulnerableAnswer is what cargo-audit says about a lock file with n packages, one of them with a vulnerability.
func vulnerableAnswer(lock, id, pkg string, advisories, n int) fakeRule {
	return fakeRule{Lock: lock, Exit: 1, Stdout: fakeReport{advisories: advisories, dependencies: n,
		vulnerabilities: []map[string]any{vulnJSON(id, pkg, "1.0.0", nil, ">= 1.0.1")}}.String()}
}

// What cargo-audit is started with: its arguments, its directory, its environment — and nothing of the tree but
// the bytes of the lock file.
func TestInvocation(t *testing.T) {
	w := fakeWorld(t)
	// A byte order mark and Windows line ends: cargo-audit must be given these very bytes.
	rootLock := "\xef\xbb\xbf" + strings.ReplaceAll(lockOf("app 0.1.0 -", "left 1.0.0"), "\n", "\r\n")
	svcLock := lockOf("svc 0.1.0 -", "right 1.0.0")
	root := tree(t, map[string]string{
		"Cargo.toml":            "[package]\nname = \"app\"\nversion = \"0.1.0\"\n",
		"Cargo.lock":            rootLock,
		".cargo/audit.toml":     "[advisories]\nignore = [\"RUSTSEC-2017-0004\"]\n",
		".cargo/config.toml":    "[net]\noffline = false\n",
		"svc/Cargo.lock":        svcLock,
		"svc/.cargo/audit.toml": "[database]\npath = \"db\"\nurl = \"https://example.invalid/db.git\"\nfetch = true\nstale = true\n\n[yanked]\nenabled = true\n",
	})
	w.answer(canaryAnswer(2), cleanAnswer("left", 2, 2), cleanAnswer("right", 2, 2))
	res := w.run(root, "")
	ptest.MustBeClean(t, res)

	calls := w.calls()
	if len(calls) != 3 {
		t.Fatalf("cargo-audit was started %d times, want 3: for the canary and for each of the two lock files", len(calls))
	}
	work := filepath.Dir(calls[0].Dir) // the directory of the run
	if inside(t, work, root) || inside(t, work, w.cache) {
		t.Fatalf("the run's directory %s lies in the tree or in the cache", work)
	}
	for i, c := range calls {
		db, lock := argAfter(c, "--db"), argAfter(c, "--file")
		want := []string{"audit", "--db", db, "--no-fetch", "--no-yanked", "--json", "--color", "never", "--file", lock}
		if !slices.Equal(c.Args, want) {
			t.Errorf("call %d: arguments %q, want %q", i, c.Args, want)
		}
		home, _ := envOf(c, "CARGO_HOME")
		for what, path := range map[string]string{"working directory": c.Dir, "database": db, "lock file": lock, "CARGO_HOME": home} {
			if path == "" || !filepath.IsAbs(path) || !inside(t, path, work) {
				t.Errorf("call %d: the %s (%q) is not in the run's own directory", i, what, path)
			}
		}
		// Nothing lies where cargo-audit looks for configuration: its working directory and CARGO_HOME.
		if len(c.DirEntries) != 0 || len(c.HomeEntries) != 0 || c.Config != "" {
			t.Errorf("call %d: working directory holds %v, CARGO_HOME holds %v, configuration %q; all must be empty", i, c.DirEntries, c.HomeEntries, c.Config)
		}
		if filepath.Base(lock) != "Cargo.lock" {
			t.Errorf("call %d: the lock file is named %s", i, filepath.Base(lock))
		}
		if c.Advisories != 2 {
			t.Errorf("call %d: the database holds %d advisory files, want the 2 that were served", i, c.Advisories)
		}
		// Sealed: no program can be started, and a connection through a proxy ends at a closed port.
		if len(c.PathEntries) != 0 {
			t.Errorf("call %d: PATH offers %v", i, c.PathEntries)
		}
		if path, _ := envOf(c, "PATH"); path == "" || len(filepath.SplitList(path)) != 1 {
			t.Errorf("call %d: PATH is %q, want one empty directory", i, path)
		}
		for _, name := range []string{"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"} {
			if proxy, _ := envOf(c, name); proxy != "http://127.0.0.1:1" {
				t.Errorf("call %d: %s is %q, want the dead end", i, name, proxy)
			}
		}
		if ca, ok := envOf(c, "SSL_CERT_FILE"); !ok || ca == "" {
			t.Errorf("call %d: SSL_CERT_FILE is not set", i)
		}
	}
	if calls[0].Lock != canaryLock {
		t.Errorf("the first run is not the canary:\n%s", calls[0].Lock)
	}
	if calls[1].Lock != rootLock || calls[2].Lock != svcLock {
		t.Errorf("cargo-audit was not given the lock files byte for byte:\n%q\n%q", calls[1].Lock, calls[2].Lock)
	}
	// Each lock file has a directory of its own; the database is the same for all.
	if filepath.Dir(argAfter(calls[1], "--file")) == filepath.Dir(argAfter(calls[2], "--file")) {
		t.Error("two lock files share a directory")
	}
	if argAfter(calls[0], "--db") != argAfter(calls[1], "--db") || argAfter(calls[1], "--db") != argAfter(calls[2], "--db") {
		t.Error("the canary and the scans do not use the same database")
	}
	// The tree was only read.
	if got, err := os.ReadFile(filepath.Join(root, "Cargo.lock")); err != nil || string(got) != rootLock {
		t.Errorf("the lock file in the tree changed: %v", err)
	}
	for _, name := range listTree(root) {
		switch name {
		case ".cargo", ".cargo/audit.toml", ".cargo/config.toml", "Cargo.lock", "Cargo.toml", "svc", "svc/.cargo", "svc/.cargo/audit.toml", "svc/Cargo.lock":
		default:
			t.Errorf("the run left %s in the tree", name)
		}
	}
	// The run's directory is gone.
	if _, err := os.Stat(work); !os.IsNotExist(err) {
		t.Errorf("the run's directory still exists (%v)", err)
	}
}

const ignoring = "[advisories]\nignore = [\"RUSTSEC-2099-0001\"]\n"

// configRules make the stand-in behave like cargo-audit with the configuration above: with it, the advisory
// is left out and the settings say so.
func configRules() []fakeRule {
	filtered := defaultSettings()
	filtered["ignore"] = []string{"RUSTSEC-2099-0001"}
	return []fakeRule{
		canaryAnswer(2),
		{Lock: "left", Config: "present", Stdout: fakeReport{advisories: 2, dependencies: 2, settings: filtered}.String()},
		vulnerableAnswer("left", "RUSTSEC-2099-0001", "left", 2, 2),
		cleanAnswer("right", 2, 2),
	}
}

// By default the tree cannot switch its own examination off: its configuration for cargo-audit is not read.
func TestTreeConfigurationIsNotRead(t *testing.T) {
	w := fakeWorld(t)
	root := tree(t, map[string]string{
		"Cargo.lock":              lockOf("app 0.1.0 -", "left 1.0.0"),
		".cargo/audit.toml":       ignoring,
		"audit.toml":              ignoring,
		"sub/Cargo.lock":          lockOf("sub 0.1.0 -", "left 1.0.0"),
		"sub/.cargo/audit.toml":   ignoring,
		"sub/.cargo/config.toml":  "[env]\nCARGO_HOME = \".\"\n",
		"other/Cargo.lock":        lockOf("other 0.1.0 -", "right 1.0.0"),
		"other/.cargo/audit.toml": "this is not TOML [[[\n",
	})
	w.answer(configRules()...)
	res := w.run(root, "")
	ptest.MustBeOK(t, res)
	ptest.MustFind(t, res, "RUSTSEC-2099-0001", "left@1.0.0 — Cargo.lock")
	ptest.MustFind(t, res, "RUSTSEC-2099-0001", "sub/Cargo.lock")
	if len(res.Findings) != 2 || len(res.Notes) != 0 {
		t.Errorf("findings %v, notes %q", ptest.Listing(res), res.Notes)
	}
	for i, c := range w.calls() {
		if c.Config != "" || len(c.DirEntries) != 0 {
			t.Errorf("call %d: cargo-audit could read a configuration (%q, %v)", i, c.Config, c.DirEntries)
		}
	}
}

// With policy.suppressions: honor, the configuration beside a lock file takes effect for that lock file, and
// the result says what it filtered.
func TestTreeConfigurationHonoured(t *testing.T) {
	w := fakeWorld(t)
	root := tree(t, map[string]string{
		"Cargo.lock":             lockOf("app 0.1.0 -", "left 1.0.0"),
		".cargo/audit.toml":      ignoring,
		".cargo/config.toml":     "[net]\noffline = false\n",
		"sub/deeper/Cargo.lock":  lockOf("deeper 0.1.0 -", "left 1.0.0"),
		"other/Cargo.lock":       lockOf("other 0.1.0 -", "right 1.0.0"),
		"other/.cargo/audit.txt": ignoring,
	})
	w.answer(configRules()...)
	res := w.run(root, honorConfig)
	ptest.MustBeOK(t, res)
	// cargo-audit reads the configuration of the directory it runs in and of no directory above: the file at
	// the top applies to the lock file at the top only.
	ptest.MustFind(t, res, "RUSTSEC-2099-0001", "sub/deeper/Cargo.lock")
	if len(res.Findings) != 1 {
		t.Errorf("findings: %v", ptest.Listing(res))
	}
	if n := notes(res); len(res.Notes) != 1 || !strings.Contains(n, ".cargo/audit.toml 를 인정했어요") || !strings.Contains(n, "ignore = RUSTSEC-2099-0001") {
		t.Errorf("notes %q do not say what was honoured and what it filtered", res.Notes)
	}

	calls := w.calls()
	if len(calls) != 4 {
		t.Fatalf("%d calls, want 4", len(calls))
	}
	work := filepath.Dir(calls[0].Dir)
	// calls: the canary, then Cargo.lock, other/Cargo.lock, sub/deeper/Cargo.lock
	if calls[0].Config != "" || calls[2].Config != "" || calls[3].Config != "" {
		t.Error("a configuration was in place where none lies beside the lock file")
	}
	top := calls[1]
	if top.Config != ignoring {
		t.Errorf("cargo-audit read %q, want the tree's file", top.Config)
	}
	// Only the one file is copied — into a directory of the run, never the tree itself.
	if !slices.Equal(top.DirEntries, []string{".cargo", ".cargo/audit.toml"}) || !inside(t, top.Dir, work) || inside(t, top.Dir, root) {
		t.Errorf("honoured run: directory %s holds %v", top.Dir, top.DirEntries)
	}
	// What must hold whatever the configuration says still holds.
	for i, c := range calls {
		if !slices.Contains(c.Args, "--no-fetch") || !slices.Contains(c.Args, "--no-yanked") || argAfter(c, "--db") != argAfter(calls[0], "--db") || len(c.PathEntries) != 0 || len(c.HomeEntries) != 0 {
			t.Errorf("call %d: %q", i, c.Args)
		}
	}
}

// A configuration cargo-audit refuses must not stop the examination: the tree could otherwise switch the check
// off by breaking its own configuration file.
func TestHonouredConfigurationRefused(t *testing.T) {
	w := fakeWorld(t)
	root := tree(t, map[string]string{
		"Cargo.lock":        lockOf("app 0.1.0 -", "left 1.0.0"),
		".cargo/audit.toml": "[advisories]\nnonsense = 1\n",
	})
	w.answer(canaryAnswer(2),
		fakeRule{Lock: "left", Config: "present", Exit: 1, Stderr: testdata(t, "config-rejected.stderr")},
		vulnerableAnswer("left", "RUSTSEC-2099-0001", "left", 2, 2))
	res := w.run(root, honorConfig)
	ptest.MustBeOK(t, res)
	ptest.MustFind(t, res, "RUSTSEC-2099-0001", "Cargo.lock")
	if n := notes(res); len(res.Notes) != 1 || !strings.Contains(n, ".cargo/audit.toml") || !strings.Contains(n, "설정 없이 검사했어요") || !strings.Contains(n, "unknown field") {
		t.Errorf("notes %q do not say that the configuration was left out, and why", res.Notes)
	}
	if calls := w.calls(); len(calls) != 3 || calls[1].Config == "" || calls[2].Config != "" || len(calls[2].DirEntries) != 0 {
		t.Errorf("want the canary, a run with the configuration and one without; got %d calls", len(calls))
	}

	// When the run without the configuration fails too, that is the failure of the examination.
	w.answer(canaryAnswer(2), fakeRule{Lock: "left", Exit: 1, Stderr: "error: error loading advisory database: broken\n"})
	ptest.MustFail(t, w.run(root, honorConfig), "보고서 없이 끝났어요")
}

// A configuration file secgate cannot read is left out, and the result says so.
func TestHonouredConfigurationUnreadable(t *testing.T) {
	w := fakeWorld(t)
	root := tree(t, map[string]string{
		"Cargo.lock":        lockOf("app 0.1.0 -", "left 1.0.0"),
		".cargo/audit.toml": "# " + strings.Repeat("x", 8<<20) + "\n" + ignoring,
	})
	w.answer(configRules()...)
	res := w.run(root, honorConfig)
	ptest.MustBeOK(t, res)
	ptest.MustFind(t, res, "RUSTSEC-2099-0001", "Cargo.lock")
	if n := notes(res); len(res.Notes) != 1 || !strings.Contains(n, "읽지 못해서") {
		t.Errorf("notes: %q", res.Notes)
	}
	if calls := w.calls(); len(calls) != 2 || calls[1].Config != "" {
		t.Errorf("cargo-audit was given a configuration secgate could not read")
	}
}

// A honoured configuration may tell cargo-audit to fail on warnings. The warnings are findings either way.
func TestHonouredConfigurationDeniesWarnings(t *testing.T) {
	w := fakeWorld(t)
	root := tree(t, map[string]string{
		"Cargo.lock":        lockOf("app 0.1.0 -", "left 1.0.0"),
		".cargo/audit.toml": "[output]\ndeny = [\"unsound\"]\nquiet = false\n",
	})
	denied := warnJSON("unsound", "RUSTSEC-2099-0002", "left", "1.0.0")
	denied["denied"] = true
	w.answer(canaryAnswer(2), fakeRule{Lock: "left", Config: "present", Exit: 1,
		Stdout: fakeReport{advisories: 2, dependencies: 2, warnings: map[string][]map[string]any{"unsound": {denied}}}.String()})
	res := w.run(root, honorConfig)
	ptest.MustBeOK(t, res)
	if f := ptest.MustFind(t, res, "RUSTSEC-2099-0002", "Cargo.lock"); f.Check != checks.SCAHealth.ID {
		t.Errorf("check %s", f.Check)
	}
	if len(res.Notes) != 0 {
		t.Errorf("nothing was filtered, yet: %q", res.Notes)
	}
}

// The canary: before any lock file of the tree is examined, a lock file made by secgate must come back with
// the advisories that are known to be in the database. Whatever else happens, the run does not count — and the
// database is not kept for later runs.
func TestCanary(t *testing.T) {
	w := fakeWorld(t)
	root := plainTree(t)
	vuln := vulnJSON(canaryVulnID, canaryVulnPackage, canaryVulnVersion, nil, ">= 0.5.2")
	warn := warnJSON("unmaintained", canaryWarnID, canaryWarnPackage, canaryWarnVersion)
	both := func(r fakeReport) fakeReport {
		r.vulnerabilities = []map[string]any{vuln}
		r.warnings = map[string][]map[string]any{"unmaintained": {warn}}
		return r
	}
	ignored := defaultSettings()
	ignored["ignore"] = []string{canaryVulnID}
	cases := []struct {
		name string
		rule fakeRule
		want string
	}{
		{"nothing found", fakeRule{Stdout: fakeReport{advisories: 2, dependencies: 2}.String()}, canaryVulnID + " 를 보고하지 않았어요"},
		{"only the warning", fakeRule{Stdout: fakeReport{advisories: 2, dependencies: 2, warnings: map[string][]map[string]any{"unmaintained": {warn}}}.String()},
			canaryVulnID + " 를 보고하지 않았어요"},
		{"only the vulnerability", fakeRule{Exit: 1, Stdout: fakeReport{advisories: 2, dependencies: 2, vulnerabilities: []map[string]any{vuln}}.String()},
			canaryWarnID + " 를 보고하지 않았어요"},
		{"the vulnerability for another version", fakeRule{Exit: 1, Stdout: fakeReport{advisories: 2, dependencies: 2,
			vulnerabilities: []map[string]any{vulnJSON(canaryVulnID, canaryVulnPackage, "0.5.0", nil)}, warnings: map[string][]map[string]any{"unmaintained": {warn}}}.String()},
			canaryVulnID + " 를 보고하지 않았어요"},
		{"the warning as another kind", fakeRule{Exit: 1, Stdout: fakeReport{advisories: 2, dependencies: 2,
			vulnerabilities: []map[string]any{vuln}, warnings: map[string][]map[string]any{"notice": {warnJSON("notice", canaryWarnID, canaryWarnPackage, canaryWarnVersion)}}}.String()},
			canaryWarnID + " 를 보고하지 않았어요"},
		{"one package instead of two", fakeRule{Exit: 1, Stdout: both(fakeReport{advisories: 2, dependencies: 1}).String()}, "패키지 2개를 1개로"},
		{"fewer advisories than files", fakeRule{Exit: 1, Stdout: both(fakeReport{advisories: 1, dependencies: 2}).String()}, "읽은 권고는 1개인데 권고 DB에는 2개"},
		{"more advisories than files", fakeRule{Exit: 1, Stdout: both(fakeReport{advisories: 3, dependencies: 2}).String()}, "읽은 권고는 3개인데 권고 DB에는 2개"},
		{"found, but exit 0", fakeRule{Exit: 0, Stdout: both(fakeReport{advisories: 2, dependencies: 2}).String()}, "성공(종료 코드 0)"},
		{"settings in force", fakeRule{Exit: 1, Stdout: both(fakeReport{advisories: 2, dependencies: 2, settings: ignored}).String()}, "설정이 적용됐다고"},
		{"database read through Git", fakeRule{Exit: 1, Stdout: both(fakeReport{advisories: 2, dependencies: 2, lastCommit: testCommit}).String()}, "Git 저장소로"},
		{"the lock file could not be loaded", fakeRule{Unloadable: "parse error"}, "확인용 잠금 파일을 읽지 못했어요"},
		{"the database could not be loaded", fakeRule{Exit: 1, Stderr: testdata(t, "database-broken.stderr")}, "보고서 없이 끝났어요"},
		{"no output", fakeRule{}, "보고서 없이 끝났어요"},
		{"crash", fakeRule{Exit: 101, Stderr: "thread 'main' panicked\n"}, "종료 코드 101"},
		{"not a report", fakeRule{Exit: 1, Stdout: "Scanning Cargo.lock for vulnerabilities (2 crate dependencies)\n"}, "보고서를 읽지 못했어요"},
		{"a complaint beside the report", fakeRule{Exit: 1, Stdout: both(fakeReport{advisories: 2, dependencies: 2}).String(), Stderr: "warning: something is off\n"}, "문제를 알렸어요"},
	}
	cache, err := w.toolchainFor().DataDir(ID)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range cases {
		c.rule.Lock = "Written by secgate"
		// The lock file of the tree would be called clean: only the canary stands between this and "passed".
		w.answer(c.rule, cleanAnswer(plainLock, 2, 2))
		res := w.run(root, "")
		if res.Status != core.StatusError || !strings.Contains(res.Reason, c.want) || !strings.Contains(res.Reason, "권고 DB를 준비하지 못했어요") {
			t.Errorf("%s: status %s (%s); want an error mentioning %q", c.name, res.Status, res.Reason, c.want)
		}
		for _, check := range res.Checks {
			if check.Status != core.CheckError {
				t.Errorf("%s: check %s is %s", c.name, check.ID, check.Status)
			}
		}
		if calls := w.calls(); len(calls) != 1 {
			t.Errorf("%s: cargo-audit was started %d times; after a failed canary nothing of the tree is examined", c.name, len(calls))
		}
		if kept := listTree(cache); len(kept) != 0 {
			t.Errorf("%s: a database that failed the canary was kept: %v", c.name, kept)
		}
	}

	// The control: with the canary reported, the same tree passes.
	w.answer(canaryAnswer(2), cleanAnswer(plainLock, 2, 2))
	ptest.MustBeClean(t, w.run(root, ""))
}

// Whatever cargo-audit does with a lock file of the tree, an examination that may not have happened is never
// taken for a clean one.
func TestFailClosed(t *testing.T) {
	w := fakeWorld(t)
	root := plainTree(t)
	clean := fakeReport{advisories: 2, dependencies: 2}.String()
	vulnerable := vulnerableAnswer(plainLock, "RUSTSEC-2099-0001", "left", 2, 2).Stdout
	settings := func(key string, value any) string {
		s := defaultSettings()
		s[key] = value
		return fakeReport{advisories: 2, dependencies: 2, settings: s}.String()
	}
	denied := warnJSON("unsound", "RUSTSEC-2099-0002", "left", "1.0.0")
	denied["denied"] = true
	cases := []struct {
		name string
		rule fakeRule
		want string
		// findings is how many findings are reported although the run failed.
		findings int
	}{
		{"no output, exit 0", fakeRule{}, "보고서 없이 끝났어요 (종료 코드 0)", 0},
		{"no output, exit 1", fakeRule{Exit: 1, Stderr: testdata(t, "database-broken.stderr")}, "보고서 없이 끝났어요 (종료 코드 1)", 0},
		{"wrong arguments", fakeRule{Exit: 2, Stderr: testdata(t, "usage.stderr")}, "cargo-audit 가 실패했어요 (종료 코드 2)", 0},
		{"another file could not be loaded", fakeRule{Exit: 2, Stderr: "error: not found: Couldn't load /somewhere/else/Cargo.lock\n"}, "cargo-audit 가 실패했어요 (종료 코드 2)", 0},
		{"crash", fakeRule{Exit: 101, Stderr: "thread 'main' panicked\n"}, "종료 코드 101", 0},
		{"crash after the report", fakeRule{Exit: 101, Stdout: clean}, "종료 코드 101", 0},
		{"exit 3 with a report", fakeRule{Exit: 3, Stdout: clean}, "종료 코드 3", 0},
		{"vulnerability, but exit 0", fakeRule{Stdout: vulnerable}, "성공(종료 코드 0)", 1},
		{"exit 1 without a reason", fakeRule{Exit: 1, Stdout: clean}, "실패(종료 코드 1)", 0},
		{"report cut short", fakeRule{Stdout: clean[:len(clean)/2]}, "보고서를 읽지 못했어요", 0},
		{"not a report", fakeRule{Stdout: "Scanning Cargo.lock for vulnerabilities (2 crate dependencies)\n"}, "보고서를 읽지 못했어요", 0},
		{"an empty document", fakeRule{Stdout: "{}\n"}, "database.advisory-count", 0},
		{"a report that contradicts itself", fakeRule{Stdout: strings.Replace(clean, `"count":0`, `"count":2`, 1)}, "앞뒤가 맞지 않아요", 0},
		{"something after the report", fakeRule{Stdout: clean + "error: something went wrong\n"}, "보고서 뒤에", 0},
		{"a complaint beside the report", fakeRule{Stdout: clean, Stderr: "warning: couldn't check if the package is yanked\n"}, "문제를 알렸어요", 0},
		{"fewer advisories than the canary saw", fakeRule{Stdout: fakeReport{advisories: 1, dependencies: 2}.String()}, "권고를 1개 읽었어요", 0},
		{"no advisories at all", fakeRule{Stdout: fakeReport{advisories: 0, dependencies: 2}.String()}, "권고를 0개 읽었어요", 0},
		{"more advisories than the canary saw", fakeRule{Stdout: fakeReport{advisories: 3, dependencies: 2}.String()}, "권고를 3개 읽었어요", 0},
		{"database read through Git", fakeRule{Stdout: fakeReport{advisories: 2, dependencies: 2, lastCommit: testCommit}.String()}, "Git 저장소로", 0},
		{"an ignore list nobody configured", fakeRule{Stdout: settings("ignore", []string{"RUSTSEC-2099-0001"})}, "설정이 적용됐다고", 0},
		{"a severity threshold nobody configured", fakeRule{Stdout: settings("severity", "high")}, "설정이 적용됐다고", 0},
		{"a target nobody configured", fakeRule{Stdout: settings("target_os", []string{"linux"})}, "설정이 적용됐다고", 0},
		{"kinds of advisory switched off", fakeRule{Stdout: settings("informational_warnings", []string{"unsound"})}, "설정이 적용됐다고", 0},
		{"a warning made a failure", fakeRule{Exit: 1, Stdout: fakeReport{advisories: 2, dependencies: 2, warnings: map[string][]map[string]any{"unsound": {denied}}}.String()}, "경고를 실패로", 1},
		// Paths of the run's own directory are not repeated in the reason: the lock file is named as the reader
		// knows it, the rest is shortened.
		{"a file beside the lock file could not be loaded", fakeRule{Exit: 2, Stderr: "error: not found: Couldn't load {{LOCK}}.orig\n"}, "Couldn't load Cargo.lock.orig", 0},
		{"the database could not be read", fakeRule{Exit: 1, Stderr: "error: error loading advisory database: parse error: error parsing {{DB}}/crates/x/y.md\n"}, "error parsing (작업 폴더)", 0},
	}
	for _, c := range cases {
		c.rule.Lock = plainLock
		w.answer(canaryAnswer(2), c.rule)
		res := w.run(root, "")
		if res.Status != core.StatusError || !strings.Contains(res.Reason, c.want) || !strings.Contains(res.Reason, "Cargo.lock: ") {
			t.Errorf("%s: status %s (%s); want an error about Cargo.lock mentioning %q", c.name, res.Status, res.Reason, c.want)
		}
		for _, check := range res.Checks {
			if check.Status != core.CheckError {
				t.Errorf("%s: check %s is %s", c.name, check.ID, check.Status)
			}
		}
		// What was found before the run turned out to be untrustworthy is not thrown away.
		if len(res.Findings) != c.findings {
			t.Errorf("%s: %d findings, want %d: %v", c.name, len(res.Findings), c.findings, ptest.Listing(res))
		}
		calls := w.calls()
		if len(calls) != 2 {
			t.Fatalf("%s: cargo-audit was started %d times, want 2", c.name, len(calls))
		}
		if work := filepath.Dir(calls[0].Dir); strings.Contains(res.Reason, work) || strings.Contains(res.Reason, filepath.ToSlash(work)) {
			t.Errorf("%s: the reason names the run's own directory: %s", c.name, res.Reason)
		}
	}

	// The control: the same tree, with an answer that holds together.
	w.answer(canaryAnswer(2), cleanAnswer(plainLock, 2, 2))
	ptest.MustBeClean(t, w.run(root, ""))
}

// Every lock file is examined, and what happens to one does not decide for the others.
func TestEveryLockFileIsExamined(t *testing.T) {
	w := fakeWorld(t)
	root := tree(t, map[string]string{
		"a/Cargo.lock":         lockOf("a 0.1.0 -", "left 1.0.0"),
		"b/Cargo.lock":         "this is not a lock file [[[\n",
		"c/Cargo.lock":         lockOf("c 0.1.0 -", "right 1.0.0"),
		"d/nested/Cargo.lock":  lockOf("d 0.1.0 -", "middle 1.0.0"),
		"d/Cargo.lock.orig":    "not a lock file by name\n",
		"d/NotCargo.lock":      "not a lock file by name\n",
		"e/Cargo.lock/README":  "a folder of that name is not a lock file\n",
		"f/cargo.lock":         lockOf("f 0.1.0 -", "upper 1.0.0"), // Cargo reads it where letter case does not count
		"vendor/x/Cargo.lock":  lockOf("x 0.1.0 -", "left 1.0.0"),
		"target/x/Cargo.lock":  lockOf("y 0.1.0 -", "left 1.0.0"),
		"docs/Cargo.lock.md":   "nothing\n",
		"docs/cargo.lock.json": "{}\n",
	})
	rules := []fakeRule{
		canaryAnswer(2),
		vulnerableAnswer("left", "RUSTSEC-2099-0001", "left", 2, 2),
		{Lock: "not a lock file", Unloadable: "parse error: TOML parse error at line 1, column 6"},
		cleanAnswer("right", 2, 2),
		vulnerableAnswer("middle", "RUSTSEC-2099-0002", "middle", 2, 2),
		vulnerableAnswer("upper", "RUSTSEC-2099-0003", "upper", 2, 2),
	}
	w.answer(rules...)
	res := w.run(root, "version: 1\nexclude:\n  - vendor/**\n")
	ptest.MustBeOK(t, res)
	ptest.MustFind(t, res, "RUSTSEC-2099-0001", "a/Cargo.lock")
	ptest.MustFind(t, res, "RUSTSEC-2099-0002", "d/nested/Cargo.lock")
	ptest.MustFind(t, res, "RUSTSEC-2099-0003", "f/cargo.lock")
	g := ptest.MustFind(t, res, gapLockUnread, "b/Cargo.lock")
	if g.Kind != core.KindGap || g.Severity != core.SeverityHigh || g.Check != checks.SCAVuln.ID || !strings.Contains(g.Description, "TOML parse error at line 1") {
		t.Errorf("gap: %+v", g)
	}
	if len(res.Findings) != 4 {
		t.Errorf("findings: %v", ptest.Listing(res))
	}
	if ptest.CheckStatus(res, checks.SCAVuln.ID) != core.CheckFail || ptest.CheckStatus(res, checks.SCAHealth.ID) != core.CheckPass {
		t.Errorf("checks: %+v", res.Checks)
	}
	// sca.health has no finding and passes, although one lock file was not examined at all. The gap is filed
	// under sca.vuln; the result says what the pass of the other check is worth.
	unexamined := func(n int) string {
		return fmt.Sprintf("확인하지 못한 잠금 파일·패키지가 %d건 있어요", n)
	}
	if n := notes(res); len(res.Notes) != 1 || !strings.Contains(n, unexamined(1)) || !strings.Contains(n, checks.SCAHealth.ID+" 가 통과로 나와도") {
		t.Errorf("notes: %q", res.Notes)
	}
	if res.Stats["lockFiles"] != 5 || res.Stats["packages"] != 8 {
		t.Errorf("stats: %v", res.Stats)
	}
	// One run for the canary and one for each of the five: neither the excluded folder nor the build folder
	// (not tracked by Git here) is in scope, and a folder called Cargo.lock is not a file.
	calls := w.calls()
	if len(calls) != 6 {
		t.Fatalf("cargo-audit was started %d times, want 6", len(calls))
	}
	// Whatever the file is called in the tree, cargo-audit is given a file called Cargo.lock.
	for i, c := range calls {
		if name := filepath.Base(argAfter(c, "--file")); name != "Cargo.lock" {
			t.Errorf("call %d: the lock file is named %s", i, name)
		}
	}

	// A lock file whose examination failed makes the run fail — after the others were examined, and with what
	// they hold.
	rules[1] = fakeRule{Lock: "left"} // a/Cargo.lock: no output
	w.answer(rules...)
	res = w.run(root, "version: 1\nexclude:\n  - vendor/**\n")
	ptest.MustFail(t, res, "a/Cargo.lock: cargo-audit 가 보고서 없이 끝났어요")
	ptest.MustFind(t, res, "RUSTSEC-2099-0002", "d/nested/Cargo.lock")
	ptest.MustFind(t, res, gapLockUnread, "b/Cargo.lock")
	if calls := w.calls(); len(calls) != 6 {
		t.Errorf("after a failure cargo-audit was started %d times, want 6: the other lock files are still examined", len(calls))
	}
	if n := notes(res); len(res.Notes) != 1 || !strings.Contains(n, unexamined(1)) {
		t.Errorf("a run that failed still says what its gaps mean: %q", res.Notes)
	}

	// Two failures: the reason says how many, and names the first.
	rules[3] = fakeRule{Lock: "right", Exit: 101}
	w.answer(rules...)
	res = w.run(root, "version: 1\nexclude:\n  - vendor/**\n")
	ptest.MustFail(t, res, "잠금 파일 2개의 검사 결과를 믿을 수 없어요")
	ptest.MustFail(t, res, "a/Cargo.lock")
	ptest.MustFind(t, res, "RUSTSEC-2099-0002", "d/nested/Cargo.lock")
}

// What the provider itself reports as not examined.
func TestLockFileGaps(t *testing.T) {
	w := fakeWorld(t)
	w.serve(with(map[string]string{
		"crates/left/RUSTSEC-2099-0007.md":  advisoryText("RUSTSEC-2099-0007", "left", "", `informational = "something-new"`),
		"crates/right/RUSTSEC-2099-0008.md": advisoryText("RUSTSEC-2099-0008", "right", "", `withdrawn = "2021-01-01"`),
	}))
	// The address of the fork carries a user and a password.
	const (
		account = "some-account-name"
		secret  = "not-a-real-credential"
		fork    = "git+https://" + account + ":" + secret + "@example.invalid/fork/base64?rev=1#fedcba9876543210fedcba9876543210fedcba98"
	)
	root := tree(t, map[string]string{
		// secgate cannot read it: larger than what is read from a tree.
		"big/Cargo.lock": lockOf("big 0.1.0 -") + "# " + strings.Repeat("x", 8<<20) + "\n",
		// cargo-audit finds no package in it.
		"empty/Cargo.lock": "",
		// cargo-audit reads it, secgate's own reader does not: a key Cargo does not write.
		"edited/Cargo.lock": lockOf("edited 0.1.0 -", "middle 1.0.0") + "extra = \"x\"\n",
		// The two do not agree on how many packages there are.
		"miscounted/Cargo.lock": lockOf("miscounted 0.1.0 -", "up 1.0.0"),
		// A package cargo-audit passes over, for whose name there is an advisory.
		"forked/Cargo.lock": lockOf("forked 0.1.0 -", "base64 0.5.1 "+fork, "rust-crypto 0.2.36 -", "right 1.0.0 -"),
		// A package with an advisory of a kind the pinned cargo-audit does not report.
		"kinds/Cargo.lock": lockOf("kinds 0.1.0 -", "left 1.0.0"),
		// And one where nothing is left open.
		"plain/Cargo.lock": lockOf("plain 0.1.0 -", "down 1.0.0", "right 1.0.0"),
	})
	w.answer(canaryAnswer(4),
		fakeRule{Lock: "edited", Stdout: fakeReport{advisories: 4, dependencies: 2}.String()},
		fakeRule{Lock: "miscounted", Stdout: fakeReport{advisories: 4, dependencies: 5}.String()},
		fakeRule{Lock: "forked", Stdout: fakeReport{advisories: 4, dependencies: 4}.String()},
		fakeRule{Lock: "kinds", Stdout: fakeReport{advisories: 4, dependencies: 2}.String()},
		fakeRule{Lock: "plain", Stdout: fakeReport{advisories: 4, dependencies: 3}.String()},
		fakeRule{Stdout: fakeReport{advisories: 4, dependencies: 0}.String()}, // the empty file
	)
	res := w.run(root, "")
	ptest.MustBeOK(t, res)

	want := []string{
		gapLockUnread + " @ big/Cargo.lock",
		gapLockUnverified + " @ edited/Cargo.lock",
		gapLockEmpty + " @ empty/Cargo.lock",
		gapPackageSkipped + " @ base64@0.5.1 — forked/Cargo.lock",
		gapPackageSkipped + " @ rust-crypto@0.2.36 — forked/Cargo.lock",
		gapAdvisoryKind + " @ left@1.0.0 — kinds/Cargo.lock",
		gapLockUnverified + " @ miscounted/Cargo.lock",
	}
	got := gapIDs(res)
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) || len(res.Findings) != len(want) {
		t.Fatalf("gaps:\n  %s\nwant:\n  %s\nall findings:\n  %s", strings.Join(got, "\n  "), strings.Join(want, "\n  "), strings.Join(ptest.Listing(res), "\n  "))
	}
	for _, f := range res.Findings {
		if f.Kind != core.KindGap || f.Severity != core.SeverityHigh {
			t.Errorf("%s: kind %s, severity %s", f.ID, f.Kind, f.Severity)
		}
	}
	if f := ptest.MustFind(t, res, gapLockUnread, "big/Cargo.lock"); !strings.Contains(f.Description, "secgate 가 이 파일을 읽지 못했어요") || !strings.Contains(f.Description, "너무 커요") {
		t.Errorf("unreadable: %q", f.Description)
	}
	if f := ptest.MustFind(t, res, gapLockUnverified, "edited/Cargo.lock"); !strings.Contains(f.Description, "Cargo 가 쓰는 형식과 달라서") {
		t.Errorf("unverified: %q", f.Description)
	}
	if f := ptest.MustFind(t, res, gapLockUnverified, "miscounted/Cargo.lock"); !strings.Contains(f.Description, "secgate 가 센 패키지 수(2개)와 cargo-audit 가 센 수(5개)") {
		t.Errorf("miscounted: %q", f.Description)
	}
	if f := ptest.MustFind(t, res, gapPackageSkipped, "base64"); !strings.Contains(f.Description, canaryVulnID) ||
		!strings.Contains(f.Description, "출처 git+https://example.invalid/fork/base64"+sourceCut+" 들어") {
		t.Errorf("skipped: %q", f.Description)
	}
	// Where the fork lies is said; what its address carries besides is in no part of the result.
	if all := resultText(t, res); strings.Contains(all, secret) || strings.Contains(all, account) || strings.Contains(all, "fedcba9876543210") {
		t.Errorf("the result repeats what the address of a source carries: %s", all)
	}
	if f := ptest.MustFind(t, res, gapAdvisoryKind, "left"); f.Check != checks.SCAHealth.ID || !strings.Contains(f.Description, "RUSTSEC-2099-0007") {
		t.Errorf("kind: %+v", f)
	}
	// Six of the seven gaps are filed under sca.vuln: the result says that sca.health is no answer for them. The
	// seventh is a finding of sca.health itself and needs no such word.
	if n := notes(res); len(res.Notes) != 1 || !strings.Contains(n, "확인하지 못한 잠금 파일·패키지가 6건 있어요") || !strings.Contains(n, checks.SCAVuln.ID+" 아래의 gap 항목") {
		t.Errorf("notes: %q", res.Notes)
	}
	// The file secgate could not read was not given to cargo-audit; all others were.
	if calls := w.calls(); len(calls) != 7 {
		t.Errorf("cargo-audit was started %d times, want 7 (the canary and six lock files)", len(calls))
	}
	if ptest.CheckStatus(res, checks.SCAVuln.ID) != core.CheckFail || ptest.CheckStatus(res, checks.SCAHealth.ID) != core.CheckFail {
		t.Errorf("checks: %+v", res.Checks)
	}
}

// When the database holds an advisory about the pinned cargo-audit itself, cargo-audit says so on every run.
// That is noted; the examination counts.
func TestAdvisoryAboutCargoAuditItself(t *testing.T) {
	w := fakeWorld(t)
	root := plainTree(t)
	block := "Title:     Title of RUSTSEC-2099-0001\nDate:      2020-01-02\nID:        RUSTSEC-2099-0001\nURL:       https://rustsec.org/advisories/RUSTSEC-2099-0001\nSeverity:  9.8 (critical)\n\n"
	message := testdata(t, "self-advisory.stderr")
	canary := canaryAnswer(2)
	canary.Stdout += block
	canary.Stderr = message
	plain := cleanAnswer(plainLock, 2, 2)
	plain.Stdout += block
	plain.Stderr = message
	w.answer(canary, plain)
	res := w.run(root, "")
	ptest.MustBeClean(t, res)
	if n := notes(res); len(res.Notes) != 1 || !strings.Contains(n, "RUSTSEC-2099-0001") || !strings.Contains(n, "cargo-audit 0.0.0-fake 자신에 대한 권고") {
		t.Errorf("notes: %q", res.Notes)
	}
}

// A run that is cut short is an error for every lock file it did not get to, never a clean result.
func TestCutShort(t *testing.T) {
	w := fakeWorld(t)
	root := tree(t, map[string]string{
		"a/Cargo.lock": lockOf("a 0.1.0 -", "left 1.0.0"),
		"b/Cargo.lock": lockOf("b 0.1.0 -", "slow 1.0.0"),
		"c/Cargo.lock": lockOf("c 0.1.0 -", "right 1.0.0"),
	})
	hanging := cleanAnswer("slow", 2, 2)
	hanging.Hang = 600
	// The time limit must fall while cargo-audit sits on the second lock file. How long the steps before take
	// depends on the machine, so the limit grows until they fit.
	for limit := 3; ; limit *= 2 {
		w.answer(canaryAnswer(2), vulnerableAnswer("left", "RUSTSEC-2099-0001", "left", 2, 2), hanging, cleanAnswer("right", 2, 2))
		res := w.run(root, fmt.Sprintf("version: 1\nproviders:\n  cargo-audit:\n    timeout: %ds\n", limit))
		calls := w.calls()
		if len(calls) < 3 && limit < 96 {
			continue // the limit fell before the second lock file was reached
		}
		if res.Status != core.StatusError {
			t.Fatalf("status %s (%s), want an error", res.Status, res.Reason)
		}
		for _, check := range res.Checks {
			if check.Status == core.CheckPass || check.Status == core.CheckFail {
				t.Errorf("check %s is %s although the run was cut short", check.ID, check.Status)
			}
		}
		// What was found before is kept; the lock file after the one that hung was not examined.
		ptest.MustFind(t, res, "RUSTSEC-2099-0001", "a/Cargo.lock")
		if len(calls) != 3 {
			t.Errorf("cargo-audit was started %d times, want 3: the canary, a and b", len(calls))
		}
		return
	}
}

// Without a Cargo.lock there is nothing for this provider to examine — and it then does nothing at all.
func TestNotApplicable(t *testing.T) {
	w := fakeWorld(t)
	w.answer(canaryAnswer(2))
	for name, files := range map[string]map[string]string{
		"no Rust at all":                   {"README.md": "hello\n", "package-lock.json": "{}\n"},
		"a manifest without a lock file":   {"Cargo.toml": "[package]\nname = \"app\"\nversion = \"0.1.0\"\n\n[dependencies]\nsmallvec = \"0.6.9\"\n"},
		"a lock file under another name":   {"Cargo.lock.bak": lockOf("app 0.1.0 -"), "cargo.lock.txt": "x\n"},
		"a lock file in an excluded place": {"vendor/x/Cargo.lock": lockOf("x 0.1.0 -", "left 1.0.0")},
		"a lock file in a build folder":    {"target/package/x/Cargo.lock": lockOf("x 0.1.0 -", "left 1.0.0")},
	} {
		res := w.run(tree(t, files), "version: 1\nexclude:\n  - vendor/**\n")
		if !notApplicable(res) || !strings.Contains(res.Reason, "Cargo.lock 파일이 없어서") {
			t.Errorf("%s: status %s/%s (%s), want not applicable", name, res.Status, res.Skip, res.Reason)
		}
		if len(res.Findings) != 0 {
			t.Errorf("%s: findings %v", name, ptest.Listing(res))
		}
	}
	if calls := w.calls(); len(calls) != 0 || w.fetches != 0 {
		t.Errorf("cargo-audit was started %d times and the database fetched %d times for trees without a lock file", len(calls), w.fetches)
	}
}

// The provider's settings are read strictly.
func TestSettings(t *testing.T) {
	w := fakeWorld(t)
	root := plainTree(t)
	w.answer(canaryAnswer(2), cleanAnswer(plainLock, 2, 2))
	ptest.MustBeClean(t, w.run(root, "version: 1\nproviders:\n  cargo-audit:\n    maxDbAge: 24h\n"))
	for name, cfg := range map[string]string{
		"an unknown key":     "version: 1\nproviders:\n  cargo-audit:\n    ignore: [RUSTSEC-2017-0004]\n",
		"a database address": "version: 1\nproviders:\n  cargo-audit:\n    db: https://example.invalid/db\n",
		"not a duration":     "version: 1\nproviders:\n  cargo-audit:\n    maxDbAge: soon\n",
		"a negative age":     "version: 1\nproviders:\n  cargo-audit:\n    maxDbAge: -1h\n",
	} {
		res := w.run(root, cfg)
		if res.Status != core.StatusError {
			t.Errorf("%s: status %s (%s), want an error", name, res.Status, res.Reason)
		}
	}
}

// What a result records about the tool and the database it was made with.
func TestResultRecords(t *testing.T) {
	w := fakeWorld(t)
	root := tree(t, map[string]string{
		"Cargo.lock":     lockOf("app 0.1.0 -", "left 1.0.0"),
		"svc/Cargo.lock": lockOf("svc 0.1.0 -", "left 1.0.0", "right 1.0.0"),
	})
	unsound := warnJSON("unsound", "RUSTSEC-2099-0002", "right", "1.0.0")
	w.answer(canaryAnswer(2),
		fakeRule{Lock: "svc", Stdout: fakeReport{advisories: 2, dependencies: 3, warnings: map[string][]map[string]any{"unsound": {unsound}}}.String()},
		cleanAnswer("left", 2, 2))
	res := w.run(root, "")
	ptest.MustBeOK(t, res)
	tool, err := w.toolchainFor().Binary(t.Context(), toolName)
	if err != nil {
		t.Fatal(err)
	}
	if res.Tool == nil || res.Tool.Name != "cargo-audit" || res.Tool.Version != "0.0.0-fake" || res.Tool.Digest != "sha256:"+tool.SHA256 {
		t.Errorf("tool: %+v", res.Tool)
	}
	db, _ := res.Stats["db"].(map[string]any)
	if db["advisories"] != 2 || db["commit"] != testCommit || db["committedAt"] != "2026-06-01T11:00:00Z" || db["refreshedAt"] != "2026-06-01T12:00:00Z" {
		t.Errorf("database: %v", db)
	}
	if digest, _ := db["digest"].(string); !strings.HasPrefix(digest, "sha256:") || len(digest) != len("sha256:")+64 {
		t.Errorf("database digest: %v", db["digest"])
	}
	if res.Stats["lockFiles"] != 2 || res.Stats["packages"] != 5 {
		t.Errorf("stats: %v", res.Stats)
	}
	// A warning alone: the vulnerability check passes, the other fails.
	if ptest.CheckStatus(res, checks.SCAVuln.ID) != core.CheckPass || ptest.CheckStatus(res, checks.SCAHealth.ID) != core.CheckFail {
		t.Errorf("checks: %+v", res.Checks)
	}
	if len(res.Notes) != 0 {
		t.Errorf("notes: %q", res.Notes)
	}
}
