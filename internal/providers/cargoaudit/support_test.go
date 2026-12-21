package cargoaudit

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/seraphicness/secgate/internal/config"
	"github.com/seraphicness/secgate/internal/core"
	"github.com/seraphicness/secgate/internal/engine"
	"github.com/seraphicness/secgate/internal/pins"
	"github.com/seraphicness/secgate/internal/providers/ptest"
	"github.com/seraphicness/secgate/internal/redact"
	"github.com/seraphicness/secgate/internal/toolchain"
)

// TestMain lets this test binary stand in for cargo-audit. Installed as the pinned "cargo-audit" of a
// toolchain made for a test, with a "fake-cargo-audit.json" beside it, it answers the way that file says and
// writes down how it was started — so the tests can make cargo-audit fail in every way the provider must
// survive, and can see exactly what the provider gives it.
func TestMain(m *testing.M) {
	if code, fake := fakeCargoAudit(); fake {
		os.Exit(code)
	}
	os.Exit(m.Run())
}

// fakeSetup tells the stand-in how to behave.
type fakeSetup struct {
	// Log receives one JSON line per start.
	Log string `json:"log"`
	// Rules are tried in order. The first that applies decides the answer.
	Rules []fakeRule `json:"rules"`
}

// fakeRule is one answer of the stand-in.
type fakeRule struct {
	// Lock applies the rule to a lock file whose text contains it ("" for any).
	Lock string `json:"lock"`
	// DB applies the rule to a database whose path contains it ("" for any).
	DB string `json:"db"`
	// Config, when set, applies the rule only with ("present") or without ("absent") a .cargo/audit.toml in the
	// working directory.
	Config string `json:"config"`
	// Stdout and Stderr are printed as they are, but for {{LOCK}} and {{DB}}, which stand for the paths given
	// with --file and --db.
	Stdout string `json:"stdout"`
	Stderr string `json:"stderr"`
	Exit   int    `json:"exit"`
	// Unloadable answers the way cargo-audit does for a lock file it cannot load, with this cause.
	Unloadable string `json:"unloadable"`
	// Hang makes the stand-in wait this many seconds before it answers.
	Hang int `json:"hang"`
}

// fakeCall is what the stand-in saw when it was started.
type fakeCall struct {
	Args []string          `json:"args"`
	Dir  string            `json:"dir"`
	Env  map[string]string `json:"env"`
	// DirEntries, HomeEntries and PathEntries list what lies in the working directory, in CARGO_HOME and in
	// the directories of PATH.
	DirEntries  []string `json:"dirEntries"`
	HomeEntries []string `json:"homeEntries"`
	PathEntries []string `json:"pathEntries"`
	// Lock is the text of the file named with --file; Config, of .cargo/audit.toml in the working directory.
	Lock   string `json:"lock"`
	Config string `json:"config"`
	// Advisories counts the files below the directory named with --db.
	Advisories int `json:"advisories"`
}

const fakeSetupName = "fake-cargo-audit.json"

func fakeCargoAudit() (code int, fake bool) {
	exe, err := os.Executable()
	if err != nil {
		return 0, false
	}
	data, err := os.ReadFile(filepath.Join(filepath.Dir(exe), fakeSetupName))
	if err != nil {
		return 0, false
	}
	var setup fakeSetup
	if err := json.Unmarshal(data, &setup); err != nil {
		fmt.Fprintln(os.Stderr, "fake cargo-audit: bad setup:", err)
		return 97, true
	}
	call := fakeCall{Args: os.Args[1:], Env: make(map[string]string)}
	call.Dir, _ = os.Getwd()
	for _, kv := range os.Environ() {
		k, v, _ := strings.Cut(kv, "=")
		call.Env[k] = v
	}
	call.DirEntries = listTree(call.Dir)
	if home := os.Getenv("CARGO_HOME"); home != "" {
		call.HomeEntries = listTree(home)
	}
	for _, dir := range filepath.SplitList(os.Getenv("PATH")) {
		if dir != "" {
			call.PathEntries = append(call.PathEntries, firstEntries(dir, 5)...)
		}
	}
	lockPath, dbPath := "", ""
	for i, arg := range call.Args {
		if i+1 >= len(call.Args) {
			break
		}
		switch arg {
		case "--file":
			lockPath = call.Args[i+1]
			lock, _ := os.ReadFile(lockPath)
			call.Lock = string(lock)
		case "--db":
			dbPath = call.Args[i+1]
			for _, name := range listTree(dbPath) {
				if strings.HasSuffix(name, ".md") {
					call.Advisories++
				}
			}
		}
	}
	configText, err := os.ReadFile(filepath.Join(call.Dir, ".cargo", "audit.toml"))
	hasConfig := err == nil
	call.Config = string(configText)
	if setup.Log != "" {
		line, _ := json.Marshal(call)
		f, err := os.OpenFile(setup.Log, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
		if err != nil {
			fmt.Fprintln(os.Stderr, "fake cargo-audit: cannot log:", err)
			return 97, true
		}
		f.Write(append(line, '\n'))
		f.Close()
	}
	for _, rule := range setup.Rules {
		if !strings.Contains(call.Lock, rule.Lock) || !strings.Contains(dbPath, rule.DB) {
			continue
		}
		if (rule.Config == "present" && !hasConfig) || (rule.Config == "absent" && hasConfig) {
			continue
		}
		time.Sleep(time.Duration(rule.Hang) * time.Second)
		if rule.Unloadable != "" {
			fmt.Fprintf(os.Stderr, "error: not found: Couldn't load %s\nCaused by:\n  -> I/O operation failed: %s\n  |\n1 | excerpt of the file\n  | ^\n", lockPath, rule.Unloadable)
			return 2, true
		}
		paths := strings.NewReplacer("{{LOCK}}", lockPath, "{{DB}}", dbPath)
		os.Stdout.WriteString(paths.Replace(rule.Stdout))
		os.Stderr.WriteString(paths.Replace(rule.Stderr))
		return rule.Exit, true
	}
	fmt.Fprintln(os.Stderr, "fake cargo-audit: no rule for this call")
	return 98, true
}

// firstEntries names a few of the entries of dir: enough to show that it is not empty, without walking through
// whatever a PATH that should not be there leads to.
func firstEntries(dir string, max int) []string {
	entries, _ := os.ReadDir(dir)
	var out []string
	for _, e := range entries {
		if len(out) == max {
			break
		}
		out = append(out, e.Name())
	}
	return out
}

// listTree lists the files and folders below dir, relative to it, with forward slashes.
func listTree(dir string) []string {
	var out []string
	filepath.WalkDir(dir, func(path string, _ os.DirEntry, err error) error {
		if err != nil || path == dir {
			return nil
		}
		if rel, err := filepath.Rel(dir, path); err == nil {
			out = append(out, filepath.ToSlash(rel))
		}
		return nil
	})
	sort.Strings(out)
	return out
}

// --- the advisory database as GitHub serves it ---------------------------------------------------------------

// advisoryText writes an advisory in RustSec's format. extra lines go into its [advisory] table.
func advisoryText(id, pkg, patched string, extra ...string) string {
	lines := []string{"```toml", "[advisory]", `id = "` + id + `"`, `package = "` + pkg + `"`, `date = "2020-01-02"`}
	lines = append(lines, extra...)
	versions := "patched = []"
	if patched != "" {
		versions = `patched = ["` + patched + `"]`
	}
	lines = append(lines, "", "[versions]", versions, "```", "", "# Title of "+id, "", "Description of "+id+".", "")
	return strings.Join(lines, "\n")
}

// The two advisories the canary depends on, written for the tests (the real ones say the same about versions).
const cvssCritical = `cvss = "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"`

func canaryAdvisories() map[string]string {
	return map[string]string{
		"crates/base64/RUSTSEC-2017-0004.md":      advisoryText("RUSTSEC-2017-0004", "base64", ">= 0.5.2", cvssCritical, `aliases = ["CVE-2017-1000430"]`),
		"crates/rust-crypto/RUSTSEC-2016-0005.md": advisoryText("RUSTSEC-2016-0005", "rust-crypto", "", `informational = "unmaintained"`),
	}
}

// with returns the canary's advisories plus more.
func with(more map[string]string) map[string]string {
	files := canaryAdvisories()
	for name, text := range more {
		files[name] = text
	}
	return files
}

const testCommit = "0123456789abcdef0123456789abcdef01234567"

// archiveOf packs files (path below the top folder → content) the way GitHub packs a repository: a pax header
// naming the commit, one top folder, every entry stamped with the time of the commit.
func archiveOf(t testing.TB, files map[string]string, committed time.Time) []byte {
	t.Helper()
	return buildArchive(t, files, committed, archiveOptions{})
}

// archiveOptions change how buildArchive departs from what GitHub serves.
type archiveOptions struct {
	// noComment leaves out the pax header that names the commit; top replaces the name of the top folder.
	noComment bool
	top       string
	// more adds entries of other kinds after the files.
	more func(tw *tar.Writer, top string)
	// padding adds that many zero bytes after the end of the tar data, the way "git archive" fills its output
	// up to a full record. GitHub's archives end like that.
	padding int
}

func buildArchive(t testing.TB, files map[string]string, committed time.Time, opts archiveOptions) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	if !opts.noComment {
		must(tw.WriteHeader(&tar.Header{Typeflag: tar.TypeXGlobalHeader, Name: "pax_global_header", PAXRecords: map[string]string{"comment": testCommit}}))
	}
	top := "advisory-db-" + testCommit
	if opts.top != "" {
		top = opts.top
	}
	dirs := map[string]bool{}
	var names []string
	for name := range files {
		names = append(names, name)
		for dir := filepath.ToSlash(filepath.Dir(name)); dir != "."; dir = filepath.ToSlash(filepath.Dir(dir)) {
			dirs[dir] = true
		}
	}
	for dir := range dirs {
		names = append(names, dir+"/")
	}
	sort.Strings(names)
	must(tw.WriteHeader(&tar.Header{Typeflag: tar.TypeDir, Name: top + "/", Mode: 0o755, ModTime: committed}))
	must(tw.WriteHeader(&tar.Header{Typeflag: tar.TypeReg, Name: top + "/README.md", Mode: 0o644, Size: 7, ModTime: committed}))
	_, err := tw.Write([]byte("readme\n"))
	must(err)
	for _, name := range names {
		if strings.HasSuffix(name, "/") {
			must(tw.WriteHeader(&tar.Header{Typeflag: tar.TypeDir, Name: top + "/" + name, Mode: 0o755, ModTime: committed}))
			continue
		}
		content := files[name]
		must(tw.WriteHeader(&tar.Header{Typeflag: tar.TypeReg, Name: top + "/" + name, Mode: 0o644, Size: int64(len(content)), ModTime: committed}))
		_, err := tw.Write([]byte(content))
		must(err)
	}
	if opts.more != nil {
		opts.more(tw, top)
	}
	must(tw.Close())
	if opts.padding > 0 {
		_, err := gz.Write(make([]byte, opts.padding))
		must(err)
	}
	must(gz.Close())
	return buf.Bytes()
}

// --- a world of its own for one test: cache, network, clock -------------------------------------------------

// world is everything a run of the provider touches outside the examined tree, under the test's control.
type world struct {
	t     *testing.T
	cache string
	// now is the time the provider sees.
	now time.Time
	// served answers requests for the advisory database: the archive, or an error.
	served func() ([]byte, error)
	// fetches counts the requests for the advisory database.
	fetches int
	offline bool

	mu       sync.Mutex
	exe      []byte // served as the pinned cargo-audit
	version  string
	tools    *toolchain.Toolchain
	setupDir string // where the stand-in looks for its setup; "" when the real cargo-audit is used
	log      string
}

// RoundTrip is the whole network of a world: the release file of the pinned tool and the advisory database.
func (w *world) RoundTrip(req *http.Request) (*http.Response, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	answer := func(status int, body []byte) (*http.Response, error) {
		return &http.Response{StatusCode: status, Status: http.StatusText(status), Body: io.NopCloser(bytes.NewReader(body)), Header: make(http.Header), Request: req}, nil
	}
	switch url := req.URL.String(); {
	case url == advisoryDBURL:
		w.fetches++
		if w.served == nil {
			return nil, errors.New("test: no advisory database is served")
		}
		body, err := w.served()
		if err != nil {
			return nil, err
		}
		return answer(http.StatusOK, body)
	case strings.HasPrefix(url, "https://github.com/secgate-test/cargo-audit/releases/download/"):
		return answer(http.StatusOK, w.exe)
	default:
		w.t.Errorf("unexpected request to %s", url)
		return answer(http.StatusNotFound, nil)
	}
}

// toolchainFor builds the toolchain of a world: its only pinned tool is exe, under the name cargo-audit.
func (w *world) toolchainFor() *toolchain.Toolchain {
	w.t.Helper()
	if w.tools != nil {
		return w.tools
	}
	sum := sha256.Sum256(w.exe)
	set := &pins.Set{Binaries: map[string]pins.Binary{toolName: {
		Repo: "secgate-test/cargo-audit", Tag: "test", Version: w.version, Bin: "cargo-audit", Raw: true,
		Assets: map[string]pins.Asset{pins.Platform(): {File: "cargo-audit.bin", SHA256: hex.EncodeToString(sum[:])}},
	}}}
	tools, err := toolchain.New(toolchain.Options{Pins: set, CacheDir: w.cache, Transport: w, Offline: w.offline, Logf: func(string, ...any) {}})
	if err != nil {
		w.t.Fatal(err)
	}
	w.t.Cleanup(func() { tools.Close() })
	w.tools = tools
	return tools
}

// restart gives the world a new toolchain on the same cache, as a later run of secgate would have.
func (w *world) restart(offline bool) {
	w.t.Helper()
	w.offline, w.tools = offline, nil
	if w.setupDir != "" {
		w.installFake()
	}
}

var testNow = time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)

// fakeWorld is a world whose cargo-audit is the stand-in. It serves the canary's advisories.
func fakeWorld(t *testing.T) *world {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(exe)
	if err != nil {
		t.Fatal(err)
	}
	w := &world{t: t, cache: t.TempDir(), now: testNow, exe: data, version: "0.0.0-fake", log: filepath.Join(t.TempDir(), "calls.jsonl")}
	w.serve(canaryAdvisories())
	w.installFake()
	return w
}

// installFake unpacks the stand-in through the toolchain and remembers where its setup goes.
func (w *world) installFake() {
	w.t.Helper()
	tool, err := w.toolchainFor().Binary(context.Background(), toolName)
	if err != nil {
		w.t.Fatal(err)
	}
	w.setupDir = filepath.Dir(tool.Path)
}

// realWorld is a world whose cargo-audit is the real, pinned one, while the network and the clock are the
// test's. It needs the integration tests to be enabled, because the real tool has to be downloaded once.
func realWorld(t *testing.T) *world {
	t.Helper()
	ptest.Integration(t)
	tool, err := ptest.Tools(t).Binary(context.Background(), toolName)
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(tool.Path)
	if err != nil {
		t.Fatal(err)
	}
	w := &world{t: t, cache: t.TempDir(), now: testNow, exe: data, version: tool.Version}
	w.serve(canaryAdvisories())
	return w
}

// serve makes the world's network answer with an archive of these advisory files, committed an hour ago.
func (w *world) serve(files map[string]string) {
	w.t.Helper()
	body := archiveOf(w.t, files, w.now.Add(-time.Hour))
	w.serveBytes(body)
}

func (w *world) serveBytes(body []byte) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.served = func() ([]byte, error) { return body, nil }
}

// outage makes every request for the advisory database fail.
func (w *world) outage() {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.served = func() ([]byte, error) { return nil, errors.New("test: network is down") }
}

// answer sets how the stand-in behaves from now on.
func (w *world) answer(rules ...fakeRule) {
	w.t.Helper()
	if w.setupDir == "" {
		w.t.Fatal("this world runs the real cargo-audit")
	}
	data, err := json.Marshal(fakeSetup{Log: w.log, Rules: rules})
	if err != nil {
		w.t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(w.setupDir, fakeSetupName), data, 0o600); err != nil {
		w.t.Fatal(err)
	}
}

// calls returns how the stand-in was started so far, and forgets it.
func (w *world) calls() []fakeCall {
	w.t.Helper()
	data, err := os.ReadFile(w.log)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		w.t.Fatal(err)
	}
	os.Remove(w.log)
	var out []fakeCall
	for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		var call fakeCall
		if err := json.Unmarshal([]byte(line), &call); err != nil {
			w.t.Fatal(err)
		}
		out = append(out, call)
	}
	return out
}

// run executes the provider on root through the real engine, in this world.
func (w *world) run(root, cfg string) *core.Result {
	w.t.Helper()
	if cfg == "" {
		cfg = "version: 1\n"
	}
	parsed, err := config.Parse([]byte(cfg))
	if err != nil {
		w.t.Fatal(err)
	}
	reg := engine.NewRegistry()
	reg.Register(New())
	red := redact.New()
	var logs bytes.Buffer
	runner := &engine.Runner{
		Registry: reg, Config: parsed, Root: root, OutDir: w.t.TempDir(),
		Tools: w.toolchainFor(), Redactor: red, Resolver: config.NewResolver(red), Log: engine.NewLogger(&logs, red, true),
		Now: func() time.Time { return w.now },
	}
	results, err := runner.Run(context.Background(), engine.Selection{Stage: core.StageSource})
	if err != nil {
		w.t.Fatalf("engine: %v\n%s", err, logs.String())
	}
	if len(results) != 1 {
		w.t.Fatalf("expected one result, got %d", len(results))
	}
	w.t.Cleanup(func() {
		if w.t.Failed() {
			w.t.Logf("provider log:\n%s", logs.String())
		}
	})
	return results[0]
}

// notApplicable reports whether the provider found nothing to examine.
func notApplicable(res *core.Result) bool {
	return res.Status == core.StatusSkipped && res.Skip == core.SkipNotApplicable
}

const honorConfig = "version: 1\npolicy:\n  suppressions: honor\n"

// --- reports, as cargo-audit writes them -----------------------------------------------------------------------

// fakeReport builds the JSON line cargo-audit prints.
type fakeReport struct {
	advisories, dependencies int
	vulnerabilities          []map[string]any
	warnings                 map[string][]map[string]any
	settings                 map[string]any
	// lastCommit is what cargo-audit names when it read the database through its Git repository.
	lastCommit string
}

func defaultSettings() map[string]any {
	return map[string]any{
		"target_arch": []string{}, "target_os": []string{}, "severity": nil, "ignore": []string{},
		"informational_warnings": []string{"unmaintained", "unsound", "notice"},
	}
}

func (r fakeReport) String() string {
	if r.settings == nil {
		r.settings = defaultSettings()
	}
	if r.vulnerabilities == nil {
		r.vulnerabilities = []map[string]any{}
	}
	if r.warnings == nil {
		r.warnings = map[string][]map[string]any{}
	}
	var lastCommit, lastUpdated any
	if r.lastCommit != "" {
		lastCommit, lastUpdated = r.lastCommit, "2026-05-30T08:00:00Z"
	}
	data, err := json.Marshal(map[string]any{
		"database": map[string]any{"advisory-count": r.advisories, "last-commit": lastCommit, "last-updated": lastUpdated},
		"lockfile": map[string]any{"dependency-count": r.dependencies},
		"settings": r.settings,
		"vulnerabilities": map[string]any{
			"found": len(r.vulnerabilities) > 0, "count": len(r.vulnerabilities), "list": r.vulnerabilities,
		},
		"warnings": r.warnings,
	})
	if err != nil {
		panic(err)
	}
	return string(data) + "\n"
}

// advisoryJSON is the "advisory" object of a report entry.
func advisoryJSON(id, pkg string, cvss any) map[string]any {
	return map[string]any{
		"id": id, "package": pkg, "title": "Title of " + id, "description": "Description of " + id + ".",
		"date": "2020-01-02", "aliases": []string{}, "related": []string{}, "collection": "crates",
		"categories": []string{}, "keywords": []string{}, "cvss": cvss, "informational": nil,
		"references": []string{}, "source": nil, "url": nil, "withdrawn": nil, "license": "CC0-1.0",
	}
}

func vulnJSON(id, pkg, version string, cvss any, patched ...string) map[string]any {
	if patched == nil {
		patched = []string{}
	}
	return map[string]any{
		"advisory": advisoryJSON(id, pkg, cvss),
		"versions": map[string]any{"patched": patched, "unaffected": []string{}},
		"affected": nil,
		"package":  map[string]any{"name": pkg, "version": version, "source": cratesIO, "checksum": nil, "dependencies": []any{}, "replace": nil},
	}
}

func warnJSON(kind, id, pkg, version string) map[string]any {
	return map[string]any{
		"kind":     kind,
		"package":  map[string]any{"name": pkg, "version": version, "source": cratesIO, "checksum": nil, "dependencies": []any{}, "replace": nil},
		"advisory": advisoryJSON(id, pkg, nil),
		"affected": nil,
		"versions": map[string]any{"patched": []string{}, "unaffected": []string{}},
	}
}

// canaryAnswer is what a working cargo-audit says about the canary, with a database of n advisories.
func canaryAnswer(n int) fakeRule {
	return fakeRule{
		Lock: "Written by secgate",
		Stdout: fakeReport{advisories: n, dependencies: 2,
			vulnerabilities: []map[string]any{vulnJSON(canaryVulnID, canaryVulnPackage, canaryVulnVersion, "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", ">= 0.5.2")},
			warnings:        map[string][]map[string]any{"unmaintained": {warnJSON("unmaintained", canaryWarnID, canaryWarnPackage, canaryWarnVersion)}},
		}.String(),
		Exit: 1,
	}
}

// cleanAnswer is what cargo-audit says about a lock file with n packages and nothing to report.
func cleanAnswer(lock string, advisories, n int) fakeRule {
	return fakeRule{Lock: lock, Stdout: fakeReport{advisories: advisories, dependencies: n}.String()}
}

// --- trees -----------------------------------------------------------------------------------------------------

// lockOf writes a Cargo.lock the way Cargo does, from "name version" or "name version source" entries.
func lockOf(packages ...string) string {
	var b strings.Builder
	b.WriteString("# This file is automatically @generated by Cargo.\n# It is not intended for manual editing.\nversion = 3\n")
	for _, p := range packages {
		fields := strings.Fields(p)
		b.WriteString("\n[[package]]\nname = \"" + fields[0] + "\"\nversion = \"" + fields[1] + "\"\n")
		switch {
		case len(fields) == 2:
			b.WriteString("source = \"" + cratesIO + "\"\n")
		case fields[2] != "-":
			b.WriteString("source = \"" + fields[2] + "\"\n")
		}
	}
	return b.String()
}

// tree creates a directory with the given files.
func tree(t *testing.T, files map[string]string) string {
	t.Helper()
	root := t.TempDir()
	for rel, content := range files {
		ptest.WriteFile(t, root, rel, content)
	}
	return root
}

func notes(res *core.Result) string { return strings.Join(res.Notes, "\n") }

// resultText is a whole result the way it is stored: every field of every finding, the notes, the reason.
func resultText(t *testing.T, res *core.Result) string {
	t.Helper()
	data, err := json.Marshal(res)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func gapIDs(res *core.Result) []string {
	var out []string
	for _, f := range res.Findings {
		if f.Kind == core.KindGap {
			out = append(out, f.ID+" @ "+f.Location.String())
		}
	}
	return out
}
