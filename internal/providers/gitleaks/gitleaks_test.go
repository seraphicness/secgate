package gitleaks

import (
	"archive/zip"
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
	"time"
	"unicode/utf16"

	"github.com/seraphicness/secgate/internal/checks"
	"github.com/seraphicness/secgate/internal/core"
	"github.com/seraphicness/secgate/internal/decoy"
	"github.com/seraphicness/secgate/internal/gitx"
	"github.com/seraphicness/secgate/internal/providers/ptest"
)

func TestParseRealReport(t *testing.T) {
	data, err := os.ReadFile("testdata/report.json")
	if err != nil {
		t.Fatal(err)
	}
	leaks, err := parseReport(data)
	if err != nil {
		t.Fatal(err)
	}
	found, outside := findings(leaks, "")
	if len(found) != 2 || outside != 0 {
		t.Fatalf("got %d findings (%d outside), want 2", len(found), outside)
	}
	byID := map[string]core.Finding{}
	for _, f := range found {
		f.Provider = ID
		if err := f.Normalize(); err != nil {
			t.Fatalf("finding does not satisfy the core contract: %v", err)
		}
		byID[f.ID] = f
	}
	pat := byID["github-pat"]
	if pat.Kind != core.KindSecret || pat.Severity != core.SeverityCritical || pat.Check != checks.SecretHistory.ID {
		t.Errorf("github-pat = %+v", pat)
	}
	if pat.Location.Path != "config/settings.env" || pat.Location.Line != 2 {
		t.Errorf("location = %+v", pat.Location)
	}
	if !strings.Contains(pat.Evidence, "커밋 dae7d56") || !strings.Contains(pat.Evidence, "2026-12-20") {
		t.Errorf("evidence = %q", pat.Evidence)
	}
	key := byID["private-key"]
	if key.Location.Path != "config/deploy_key.pem" || key.Location.EndLine != 27 {
		t.Errorf("private-key location = %+v", key.Location)
	}
	if pat.Fingerprint == key.Fingerprint {
		t.Error("two different leaks share a fingerprint")
	}
	// Nothing that identifies a person, and no secret text, may be carried over from the report.
	all, _ := json.Marshal(found)
	for _, forbidden := range []string{"fixture@example.invalid", "\"Author\"", "\"Email\"", "\"Message\"", "REDACTED"} {
		if strings.Contains(string(all), forbidden) {
			t.Errorf("findings carry %q from the report", forbidden)
		}
	}
}

func TestParseVariants(t *testing.T) {
	if l, err := parseReport([]byte(`[]`)); err != nil || len(l) != 0 {
		t.Errorf("an empty report: %v %v", l, err)
	}
	if l, err := parseReport([]byte(`null`)); err != nil || len(l) != 0 {
		t.Errorf("a null report: %v %v", l, err)
	}
	leaks, err := parseReport([]byte(`[{"RuleID":"generic-api-key","Description":"d","StartLine":3,"File":"a.txt","Commit":"abc","Date":""}]`))
	if err != nil {
		t.Fatal(err)
	}
	generic, _ := findings(leaks, "")
	if generic[0].Severity != core.SeverityHigh || generic[0].Confidence != "medium" || generic[0].Anchor != "abc:a.txt:generic-api-key:3" {
		t.Errorf("generic rule = %+v", generic)
	}
	for name, bad := range map[string]string{
		"not json":      `{"oops"`,
		"wrong shape":   `{"findings": []}`,
		"missing rule":  `[{"File":"a.txt"}]`,
		"missing file":  `[{"RuleID":"x"}]`,
		"truncated":     `[{"RuleID":"x","File":"a"}`,
		"empty content": ``,
	} {
		if _, err := parseReport([]byte(bad)); err == nil {
			t.Errorf("%s: accepted — a report that cannot be read must never count as 'no secrets'", name)
		}
	}
}

func TestCheckSentinel(t *testing.T) {
	s, err := newSentinel()
	if err != nil {
		t.Fatal(err)
	}
	const tip = "1111111111111111111111111111111111111111"
	real := leak{RuleID: "aws-access-token", File: "app/config.yml", Commit: "2222222", StartLine: 4}
	marker := leak{RuleID: sentinelRule, File: s.file.Path, Commit: tip, StartLine: 3}
	token := leak{RuleID: builtinRule, File: s.file.Path, Commit: tip, StartLine: 4}

	cases := []struct {
		name    string
		leaks   []leak
		builtin bool
		ok      bool
	}{
		{"complete scan", []leak{real, marker, token}, true, true},
		{"complete scan, nothing else found", []leak{marker, token}, true, true},
		{"empty report — the tool read nothing", nil, true, false},
		{"real findings but the end of the history was not reached", []leak{real}, true, false},
		{"marker seen, built-in rules inactive", []leak{real, marker}, true, false},
		{"marker seen, built-in rules not required", []leak{real, marker}, false, true},
		{"token without the marker", []leak{real, token}, true, false},
		{"marker reported for another commit", []leak{{RuleID: sentinelRule, File: s.file.Path, Commit: "3333333"}, token}, true, false},
		{"marker rule firing on some other file", []leak{{RuleID: sentinelRule, File: "docs/notes.md", Commit: tip}, token}, true, false},
	}
	for _, c := range cases {
		rest, err := checkSentinel(c.leaks, s, tip, c.builtin)
		if (err == nil) != c.ok {
			t.Errorf("%s: err = %v, want ok = %v", c.name, err, c.ok)
		}
		for _, l := range rest {
			if l.File == s.file.Path {
				t.Errorf("%s: a planted finding was left in the results", c.name)
			}
		}
	}
	// What was planted is never reported; everything else always is, complete or not.
	rest, _ := checkSentinel([]leak{real, marker, token}, s, tip, true)
	if len(rest) != 1 || rest[0].File != real.File || rest[0].RuleID != real.RuleID {
		t.Errorf("rest = %+v", rest)
	}
	rest, err = checkSentinel([]leak{real}, s, tip, true)
	if err == nil || len(rest) != 1 {
		t.Errorf("findings of an incomplete scan must still be handed back: %v, %v", rest, err)
	}
}

func TestSentinelIsFreshAndWellFormed(t *testing.T) {
	a, err := newSentinel()
	if err != nil {
		t.Fatal(err)
	}
	b, _ := newSentinel()
	if a.marker == b.marker || a.token == b.token || a.file.Path == b.file.Path {
		t.Error("sentinels must differ from run to run")
	}
	if !regexp.MustCompile(`^ghp_[0-9A-Za-z]{36}$`).MatchString(a.token) {
		t.Errorf("token = %q", a.token)
	}
	if !regexp.MustCompile(`^secgate-sentinel-[0-9a-f]{40}$`).MatchString(a.marker) {
		t.Errorf("marker = %q", a.marker)
	}
	content := string(a.file.Content)
	if !strings.Contains(content, a.marker) || !strings.Contains(content, a.token) {
		t.Error("the sentinel file must carry the marker and the token")
	}
	cfg := configText("title = \"x\"", a)
	if !strings.HasPrefix(cfg, "title = \"x\"\n\n[[rules]]\n") || !strings.Contains(cfg, "regex = '''"+a.marker+"'''") || !strings.Contains(cfg, `id = "`+sentinelRule+`"`) {
		t.Errorf("config = %s", cfg)
	}
}

func TestFindingsBelowAPrefix(t *testing.T) {
	leaks := []leak{
		{RuleID: "github-pat", File: "services/api/.env", Commit: "aaaaaaa1", StartLine: 1},
		{RuleID: "github-pat", File: "services/apiv2/.env", Commit: "aaaaaaa2", StartLine: 1}, // a sibling, not below the prefix
		{RuleID: "github-pat", File: "README.md", Commit: "aaaaaaa3", StartLine: 9},
	}
	found, outside := findings(leaks, "services/api")
	if len(found) != 1 || outside != 2 || found[0].Location.Path != ".env" {
		t.Fatalf("found = %+v, outside = %d", found, outside)
	}
	// The identity of a leak does not depend on where the scan was started.
	whole, _ := findings(leaks, "")
	if found[0].Anchor != whole[0].Anchor {
		t.Error("the anchor changed with the examined directory")
	}
}

func TestArguments(t *testing.T) {
	snap := &gitx.Snapshot{Dir: "/w/history.git"}
	deny := arguments(snap, "/w/report.json", "/w/gitleaks.toml", "/w/empty", false)
	joined := strings.Join(deny, " ")
	for _, want := range []string{"--redact=100", "--exit-code 0", "--log-level error", "--platform none", "--report-format json", "--report-path /w/report.json",
		"--config /w/gitleaks.toml", "--gitleaks-ignore-path /w/empty", "--ignore-gitleaks-allow"} {
		if !strings.Contains(joined, want) {
			t.Errorf("missing %q in: %s", want, joined)
		}
	}
	if deny[0] != "git" || deny[len(deny)-1] != "/w/history.git" {
		t.Errorf("the command and the snapshot must be the first and last arguments: %v", deny)
	}
	// What to read of the history is decided by the snapshot, and handed over as one argument that gitleaks
	// splits at spaces.
	for _, opt := range snap.LogArgs() {
		if strings.ContainsAny(opt, " \t\"'") {
			t.Errorf("log option %q cannot be passed through --log-opts", opt)
		}
	}
	if !contains(deny, "--log-opts="+strings.Join(snap.LogArgs(), " ")) || !strings.Contains(joined, "--diff-merges=first-parent") {
		t.Errorf("log options: %v", deny)
	}
	if !strings.Contains(joined, "--max-decode-depth 5") {
		t.Errorf("encoded text must be decoded: %s", joined)
	}
	honor := strings.Join(arguments(snap, "/w/report.json", "/w/gitleaks.toml", "/repo", true), " ")
	if strings.Contains(honor, "--ignore-gitleaks-allow") || !strings.Contains(honor, "--gitleaks-ignore-path /repo") {
		t.Errorf("honor mode must apply the repository's ignore file and inline comments: %s", honor)
	}
	if !strings.Contains(honor, "--redact=100") || !strings.Contains(honor, "--log-level error") {
		t.Error("redaction and the error-only log apply in every mode")
	}
}

func TestMerge(t *testing.T) {
	digest := func(s string) [sha256.Size]byte { return sha256.Sum256([]byte(s)) }
	mk := func(rule, file, commit string, line, col int) leak {
		return leak{RuleID: rule, File: file, Commit: commit, StartLine: line, EndLine: line, StartColumn: col, EndColumn: col + 40}
	}
	leaks := []leak{
		0: mk("github-pat", "app/.env", "cccc333", 12, 7),       // a merge that carried the line along
		1: mk("github-pat", "app/.env", "aaaa111", 10, 7),       // the commit that wrote it
		2: mk("github-pat", "app/.env", "bbbb222", 10, 7),       // a cherry-pick
		3: mk("github-pat", "app/.env", "aaaa111", 30, 7),       // the same line a second time in the first commit
		4: mk("github-pat", "app/.env", "dddd444", 10, 60),      // another token on a line that reads the same
		5: mk("github-pat", "other/.env", "eeee555", 10, 7),     // the same text in another file
		6: mk("aws-access-token", "app/.env", "ffff666", 10, 7), // another rule
		7: mk("github-pat", "app/.env", "9999000", 10, 7),       // different text
		8: mk("github-pat", "app/.env", "8888000", 10, 7),       // text that could not be read
		9: mk("github-pat", "app/.env", "0000aaa", 10, 7),       // a merge that claims to be the oldest of all
	}
	info := map[string]gitx.CommitInfo{
		"aaaa111": {Parents: 1, Time: 1000}, "bbbb222": {Parents: 1, Time: 2000}, "cccc333": {Parents: 2, Time: 3000},
		"0000aaa": {Parents: 3, Time: 500}, "dddd444": {Parents: 1, Time: 100}, "eeee555": {Parents: 0, Time: 100},
	}
	text := map[int][sha256.Size]byte{}
	for _, i := range []int{0, 1, 2, 3, 4, 5, 6, 9} {
		text[i] = digest("TOKEN=one")
	}
	text[7] = digest("TOKEN=two")

	got := map[string]leak{}
	for _, l := range merge(leaks, text, info) {
		got[fmt.Sprintf("%s %s %s:%d:%d", l.RuleID, l.File, l.Commit, l.StartLine, l.StartColumn)] = l
	}
	want := []string{
		"github-pat app/.env aaaa111:10:7", "github-pat app/.env aaaa111:30:7", // both lines of the commit that stands for the rest
		"github-pat app/.env dddd444:10:60", "github-pat other/.env eeee555:10:7", "aws-access-token app/.env ffff666:10:7",
		"github-pat app/.env 9999000:10:7", "github-pat app/.env 8888000:10:7",
	}
	if len(got) != len(want) {
		t.Errorf("got %d leaks, want %d: %v", len(got), len(want), got)
	}
	for _, k := range want {
		if _, ok := got[k]; !ok {
			t.Errorf("missing %s", k)
		}
	}
	// The others are named, each once: commits that are no merges first, then earlier before later. A merge never
	// stands for the commit it repeats, whatever its clock says.
	for _, k := range want[:2] {
		if also := strings.Join(got[k].also, " "); also != "bbbb222 0000aaa cccc333" {
			t.Errorf("%s: also = %q", k, also)
		}
	}
	for _, k := range want[2:] {
		if len(got[k].also) != 0 {
			t.Errorf("%s stands alone but names %v", k, got[k].also)
		}
	}
	// With nothing else to go by the commit id decides, so that every run picks the same one.
	tie := []leak{mk("r", "f", "bbb", 1, 1), mk("r", "f", "aaa", 1, 1)}
	same := map[int][sha256.Size]byte{0: digest("x"), 1: digest("x")}
	if out := merge(tie, same, map[string]gitx.CommitInfo{"aaa": {Parents: 1, Time: 7}, "bbb": {Parents: 1, Time: 7}}); len(out) != 1 || out[0].Commit != "aaa" {
		t.Errorf("tie: %+v", out)
	}
	if out := merge(tie, same, nil); len(out) != 1 || out[0].Commit != "aaa" {
		t.Errorf("nothing known about the commits: %+v", out)
	}
	if out := merge(nil, nil, nil); len(out) != 0 {
		t.Errorf("nothing in, something out: %v", out)
	}
}

func TestLineSpan(t *testing.T) {
	span := func(content string, first, last int) (string, bool) {
		b, ok := lineSpan([]byte(content), lineStarts([]byte(content)), first, last)
		return string(b), ok
	}
	for _, c := range []struct {
		content     string
		first, last int
		want        string
		ok          bool
	}{
		{"a\nb\nc\n", 1, 1, "a", true},
		{"a\nb\nc\n", 2, 3, "b\nc", true},
		{"a\nb\nc", 3, 3, "c", true},            // no line break at the end
		{"a\r\nb\r\nc\r\n", 2, 3, "b\nc", true}, // line endings do not matter
		{"a\nb\n", 3, 3, "", false},             // past the end
		{"a\nb\n", 0, 1, "", false},
		{"a\nb\n", 2, 1, "", false},
		{"", 1, 1, "", true},
	} {
		if got, ok := span(c.content, c.first, c.last); got != c.want || ok != c.ok {
			t.Errorf("lines %d-%d of %q = %q, %v; want %q, %v", c.first, c.last, c.content, got, ok, c.want, c.ok)
		}
	}
}

func TestEvidence(t *testing.T) {
	many := leak{RuleID: "github-pat", File: "a.env", Commit: "aaaaaaa1111", Date: "2026-01-02T03:04:05Z", StartLine: 3,
		Tags: []string{"decoded:base64", "decode-depth:1"}}
	for i := 0; i < 9; i++ {
		many.also = append(many.also, fmt.Sprintf("%07dffff", i))
	}
	found, _ := findings([]leak{many}, "")
	ev := found[0].Evidence
	for _, want := range []string{"커밋 aaaaaaa", "2026-01-02", "인코딩(base64)", "다른 커밋 9개", "0000000, 0000001", " …"} {
		if !strings.Contains(ev, want) {
			t.Errorf("evidence %q lacks %q", ev, want)
		}
	}
	if strings.Contains(ev, "0000006") || strings.Contains(ev, "aaaaaaa1") {
		t.Errorf("evidence names too much: %q", ev)
	}
	f := found[0]
	f.Provider = ID
	if err := f.Normalize(); err != nil {
		t.Fatal(err)
	}
}

func contains(list []string, want string) bool {
	for _, v := range list {
		if v == want {
			return true
		}
	}
	return false
}

// --- integration: the real gitleaks against the fixture repositories ---------------------------------------

// TestMain lets this test binary stand in for Git. Copied to a file named "git" beside a "fake-git.json", it
// passes every command on to the real Git, but hands "git log" back cut short while claiming success — what a
// scanner sees when Git dies in the middle of a history.
func TestMain(m *testing.M) {
	if code, fake := fakeGit(); fake {
		os.Exit(code)
	}
	os.Exit(m.Run())
}

type fakeGitSetup struct {
	Real string `json:"real"` // the real Git
	// Cut says what to do to "git log": "last-commit" drops the last commit of the output, "half" drops the
	// second half, "complain" leaves the output whole but adds an error message.
	Cut string `json:"cut"`
}

func fakeGit() (code int, fake bool) {
	exe, err := os.Executable()
	if err != nil {
		return 0, false
	}
	data, err := os.ReadFile(filepath.Join(filepath.Dir(exe), "fake-git.json"))
	if err != nil {
		return 0, false
	}
	var setup fakeGitSetup
	if err := json.Unmarshal(data, &setup); err != nil || setup.Real == "" {
		return 2, true
	}
	args := os.Args[1:]
	cmd := exec.Command(setup.Real, args...)
	cmd.Stdin, cmd.Stderr = os.Stdin, os.Stderr
	if !contains(args, "log") {
		cmd.Stdout = os.Stdout
		if err := cmd.Run(); err != nil {
			if exit, ok := err.(*exec.ExitError); ok {
				return exit.ExitCode(), true
			}
			return 127, true
		}
		return 0, true
	}
	out, _ := cmd.Output()
	switch setup.Cut {
	case "last-commit":
		if i := bytes.LastIndex(out, []byte("\ncommit ")); i >= 0 {
			out = out[:i+1]
		}
	case "half":
		out = out[:len(out)/2]
	case "complain":
		fmt.Fprintln(os.Stderr, "error: something went wrong on the way")
	}
	os.Stdout.Write(out)
	return 0, true
}

// installFakeGit puts the stand-in first on PATH for the rest of the test.
func installFakeGit(t *testing.T, cut string) {
	t.Helper()
	real, err := exec.LookPath("git")
	if err != nil {
		t.Skip("git is not installed")
	}
	real, err = filepath.Abs(real)
	if err != nil {
		t.Fatal(err)
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	self, err := os.ReadFile(exe)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	name := "git"
	if runtime.GOOS == "windows" {
		name = "git.exe"
	}
	if err := os.WriteFile(filepath.Join(dir, name), self, 0o755); err != nil {
		t.Fatal(err)
	}
	setup, _ := json.Marshal(fakeGitSetup{Real: real, Cut: cut})
	if err := os.WriteFile(filepath.Join(dir, "fake-git.json"), setup, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	if found, err := exec.LookPath("git"); err != nil || filepath.Dir(found) != dir {
		t.Fatalf("the stand-in is not the Git that would be run: %s, %v", found, err)
	}
}

// newToken returns random text shaped like a credential, for planting in test repositories.
func newToken(t *testing.T) string {
	t.Helper()
	token, err := decoy.GitHubToken()
	if err != nil {
		t.Fatal(err)
	}
	return token
}

func writeBytes(t *testing.T, dir, rel string, data []byte) {
	t.Helper()
	p := filepath.Join(dir, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, data, 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestCatchesSecretsInHistory(t *testing.T) {
	ptest.Integration(t)
	repo := ptest.Vulnerable(t)
	res := ptest.Run(t, New(), repo, "")
	ptest.MustBeOK(t, res)
	pat := ptest.MustFind(t, res, "github-pat", "config/settings.env")
	if pat.Kind != core.KindSecret || pat.Severity != core.SeverityCritical {
		t.Errorf("github-pat = %+v", pat)
	}
	// The key file was deleted by the second commit. It is still exposed, and must still be found.
	if _, err := os.Stat(filepath.Join(repo, "config", "deploy_key.pem")); err == nil {
		t.Fatal("fixture is wrong: the key file should not exist in the work tree")
	}
	ptest.MustFind(t, res, "private-key", "config/deploy_key.pem")
	if len(res.Findings) != 2 {
		t.Errorf("want exactly the two planted leaks, got:\n  %s", strings.Join(ptest.Listing(res), "\n  "))
	}
	if ptest.CheckStatus(res, checks.SecretHistory.ID) != core.CheckFail {
		t.Errorf("check = %s, want fail", ptest.CheckStatus(res, checks.SecretHistory.ID))
	}
	if res.Tool == nil || res.Tool.Version == "" || !strings.HasPrefix(res.Tool.Digest, "sha256:") || res.Tool.Unpinned {
		t.Errorf("the result must record the exact tool that ran: %+v", res.Tool)
	}
	if fmt.Sprint(res.Stats["commits"]) != "2" || fmt.Sprint(res.Stats["git"]) == "" {
		t.Errorf("stats = %v", res.Stats)
	}
	// Neither the secrets nor anything secgate planted for its own check may be in the result.
	raw, _ := json.Marshal(res)
	for _, forbidden := range []string{readToken(t, repo), "PRIVATE KEY", "secgate-sentinel", sentinelRule} {
		if strings.Contains(string(raw), forbidden) {
			t.Fatalf("the result contains %q", forbidden)
		}
	}
	// The examined repository is left as it was.
	if status := ptest.Git(t, repo, "status", "--porcelain"); status != "" {
		t.Errorf("the scan changed the work tree:\n%s", status)
	}
}

func TestPassesOnHarmlessRepository(t *testing.T) {
	ptest.Integration(t)
	res := ptest.Run(t, New(), ptest.Clean(t), "")
	ptest.MustBeClean(t, res)
	if ptest.CheckStatus(res, checks.SecretHistory.ID) != core.CheckPass {
		t.Errorf("check = %s, want pass", ptest.CheckStatus(res, checks.SecretHistory.ID))
	}
}

const honor = "version: 1\npolicy:\n  suppressions: honor\n"

// The repository under examination must not be able to hide its own leaks. Each way gitleaks can be told to
// look away is committed to the repository and must change nothing — while the same files do hide the leaks once
// suppressions are explicitly honoured, which shows that the test exercises a mechanism that works.
func TestRepositoryCannotSuppressItsOwnLeaks(t *testing.T) {
	ptest.Integration(t)
	cases := []struct {
		name string
		// hide commits the suppression and returns how many leaks exist afterwards and how many stay visible
		// once the suppression is honoured.
		hide func(t *testing.T, repo string, baseline *core.Result) (total, visible int)
	}{
		{"ignore file", func(t *testing.T, repo string, baseline *core.Result) (int, int) {
			var list strings.Builder
			for _, f := range baseline.Findings {
				list.WriteString(f.Anchor + "\n") // the anchor is gitleaks' own fingerprint: the format of .gitleaksignore
			}
			ptest.WriteFile(t, repo, ".gitleaksignore", list.String())
			ptest.Commit(t, repo, "hide leaks")
			return 2, 0
		}},
		{"configuration with an allowlist", func(t *testing.T, repo string, _ *core.Result) (int, int) {
			ptest.WriteFile(t, repo, ".gitleaks.toml", "title = \"quiet\"\n\n[extend]\nuseDefault = true\n\n[allowlist]\ndescription = \"hide\"\npaths = ['''^config/''']\n")
			ptest.Commit(t, repo, "hide leaks")
			return 2, 0
		}},
		{"inline comment", func(t *testing.T, repo string, _ *core.Result) (int, int) {
			ptest.WriteFile(t, repo, "deploy/extra.env", "GITHUB_TOKEN="+readToken(t, repo)+" # gitleaks:allow\n")
			ptest.Commit(t, repo, "one more token, marked as allowed")
			return 3, 2
		}},
		// Not a gitleaks setting but one of Git: files marked this way are not shown by "git log", in the
		// repository itself (the gitx tests demonstrate that). It is never honoured, whatever the policy says.
		{"attributes that hide file contents", func(t *testing.T, repo string, _ *core.Result) (int, int) {
			ptest.WriteFile(t, repo, ".gitattributes", "config/** binary\n*.env -diff\n*.pem -diff\n")
			ptest.WriteFile(t, repo, ".git/info/attributes", "* -diff\n")
			ptest.Commit(t, repo, "mark as binary")
			return 2, 2
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			repo := ptest.Vulnerable(t)
			baseline := ptest.Run(t, New(), repo, "")
			ptest.MustBeOK(t, baseline)
			if len(baseline.Findings) != 2 {
				t.Fatalf("expected two leaks before suppression, got %d", len(baseline.Findings))
			}
			total, visible := c.hide(t, repo, baseline)

			denied := ptest.Run(t, New(), repo, "")
			ptest.MustBeOK(t, denied)
			if len(denied.Findings) != total {
				t.Fatalf("a suppression inside the repository changed the result: want %d leaks, got %d:\n  %s", total, len(denied.Findings), strings.Join(ptest.Listing(denied), "\n  "))
			}
			honoured := ptest.Run(t, New(), repo, honor)
			ptest.MustBeOK(t, honoured)
			if len(honoured.Findings) != visible {
				t.Fatalf("control failed: with suppressions honoured %d leaks should remain, got %d:\n  %s", visible, len(honoured.Findings), strings.Join(ptest.Listing(honoured), "\n  "))
			}
		})
	}
}

// A configuration that makes the scanner skip everything also hides what secgate planted. That is reported as a
// failed check, not as a repository without secrets.
func TestScanThatSeesNothingIsNotAPass(t *testing.T) {
	ptest.Integration(t)
	repo := ptest.Vulnerable(t)
	ptest.WriteFile(t, repo, ".gitleaks.toml", "title = \"blind\"\n\n[extend]\nuseDefault = true\n\n[allowlist]\ndescription = \"everything\"\npaths = ['''.*''']\n")
	ptest.Commit(t, repo, "allow everything")
	ptest.MustFail(t, ptest.Run(t, New(), repo, honor), "표식")
	// Without honouring the repository's configuration the same repository is scanned normally.
	denied := ptest.Run(t, New(), repo, "")
	ptest.MustBeOK(t, denied)
	if len(denied.Findings) != 2 {
		t.Errorf("want two leaks, got %d", len(denied.Findings))
	}
}

func TestShallowCheckoutIsNotAPass(t *testing.T) {
	ptest.Integration(t)
	src := ptest.Vulnerable(t)
	clone := filepath.Join(t.TempDir(), "shallow")
	ptest.Git(t, filepath.Dir(clone), "clone", "-q", "--depth", "1", "file://"+filepath.ToSlash(src), clone)
	res := ptest.Run(t, New(), clone, "")
	ptest.MustFail(t, res, "fetch-depth: 0")
	// What the one commit holds is still reported: the token is in the current files.
	ptest.MustFind(t, res, "github-pat", "config/settings.env")
	// The key lives only in the part of the history that was not fetched — exactly why this is not a pass.
	if len(ptest.Find(res, "private-key", "")) != 0 {
		t.Error("fixture is wrong: the deleted key should not be reachable in a depth-1 clone")
	}
}

// gitleaks itself exits successfully with an empty report when Git cannot read the history.
func TestUnreadableHistoryIsNotAPass(t *testing.T) {
	ptest.Integration(t)
	repo := ptest.Vulnerable(t)
	blob := ptest.Git(t, repo, "rev-parse", "HEAD:app/server.js")
	object := filepath.Join(repo, ".git", "objects", blob[:2], blob[2:])
	if err := os.Remove(object); err != nil {
		t.Fatalf("fixture: cannot remove the object file: %v", err)
	}
	res := ptest.Run(t, New(), repo, "")
	ptest.MustFail(t, res, "통과로 볼 수 없어요")
}

// Secrets on branches that are not checked out, and in a history with more tips than one join commit takes.
func TestFindsSecretsOnEveryRef(t *testing.T) {
	ptest.Integration(t)
	repo := ptest.Vulnerable(t)
	token := readToken(t, repo)
	const branches = 20
	for i := 0; i < branches; i++ {
		ptest.Git(t, repo, "checkout", "-q", "-b", fmt.Sprintf("extra-%02d", i), "main")
		ptest.WriteFile(t, repo, fmt.Sprintf("extra/%02d.txt", i), "nothing to see\n")
		if i == 13 {
			ptest.WriteFile(t, repo, "extra/hidden.env", "GITHUB_TOKEN="+token+"\n")
		}
		ptest.Commit(t, repo, fmt.Sprintf("extra %d", i))
	}
	ptest.Git(t, repo, "checkout", "-q", "main")
	// One more leak that no branch points at: only a tag keeps it.
	ptest.Git(t, repo, "checkout", "-q", "--detach")
	ptest.WriteFile(t, repo, "release/notes.env", "GITHUB_TOKEN="+token+"\n")
	ptest.Commit(t, repo, "tagged only")
	ptest.Git(t, repo, "tag", "v0.0.1")
	ptest.Git(t, repo, "checkout", "-q", "main")

	res := ptest.Run(t, New(), repo, "")
	ptest.MustBeOK(t, res)
	ptest.MustFind(t, res, "github-pat", "extra/hidden.env")
	ptest.MustFind(t, res, "github-pat", "release/notes.env")
	ptest.MustFind(t, res, "github-pat", "config/settings.env")
	ptest.MustFind(t, res, "private-key", "config/deploy_key.pem")
	if len(res.Findings) != 4 {
		t.Errorf("want four leaks, got:\n  %s", strings.Join(ptest.Listing(res), "\n  "))
	}
	if fmt.Sprint(res.Stats["commits"]) != fmt.Sprint(2+branches+1) {
		t.Errorf("commits = %v, want %d", res.Stats["commits"], 2+branches+1)
	}
}

func TestExaminingASubdirectory(t *testing.T) {
	ptest.Integration(t)
	repo := ptest.Vulnerable(t)
	ptest.WriteFile(t, repo, "elsewhere/other.env", "GITHUB_TOKEN="+readToken(t, repo)+"\n")
	ptest.Commit(t, repo, "a leak outside the examined directory")

	res := ptest.Run(t, New(), filepath.Join(repo, "config"), "")
	ptest.MustBeOK(t, res)
	if len(res.Findings) != 2 {
		t.Fatalf("want the two leaks below config/, got:\n  %s", strings.Join(ptest.Listing(res), "\n  "))
	}
	for _, f := range res.Findings {
		if strings.Contains(f.Location.Path, "/") {
			t.Errorf("path %q is not relative to the examined directory", f.Location.Path)
		}
	}
	ptest.MustFind(t, res, "github-pat", "settings.env")
	ptest.MustFind(t, res, "private-key", "deploy_key.pem")
	if len(res.Notes) == 0 || !strings.Contains(strings.Join(res.Notes, "\n"), "1개") {
		t.Errorf("the result must say that a leak outside the directory was left out: %v", res.Notes)
	}
}

// Settings in the repository's own Git configuration change how "git log" prints, and can make it run programs.
// None of that reaches the scan.
func TestLocalGitConfigHasNoEffect(t *testing.T) {
	ptest.Integration(t)
	repo := ptest.Vulnerable(t)
	executed := filepath.Join(t.TempDir(), "executed")
	hook := filepath.Join(t.TempDir(), "hook.sh")
	if err := os.WriteFile(hook, []byte("#!/bin/sh\necho ran > '"+filepath.ToSlash(executed)+"'\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	for key, value := range map[string]string{
		"color.ui": "always", "color.diff": "always", "diff.noprefix": "true", "diff.mnemonicPrefix": "true",
		"log.showSignature": "true", "log.decorate": "full", "core.quotePath": "false", "diff.renames": "copies",
		"log.date": "relative", "format.pretty": "oneline", "diff.external": filepath.ToSlash(hook),
		"core.fsmonitor": filepath.ToSlash(hook), "core.pager": filepath.ToSlash(hook), "diff.context": "9",
	} {
		ptest.Git(t, repo, "config", key, value)
	}
	res := ptest.Run(t, New(), repo, "")
	ptest.MustBeOK(t, res)
	ptest.MustFind(t, res, "github-pat", "config/settings.env")
	ptest.MustFind(t, res, "private-key", "config/deploy_key.pem")
	if len(res.Findings) != 2 {
		t.Errorf("want two leaks, got:\n  %s", strings.Join(ptest.Listing(res), "\n  "))
	}
	if _, err := os.Stat(executed); err == nil {
		t.Fatal("a program named in the repository's Git configuration was executed during the scan")
	}
}

func TestRepositoryWithoutCommits(t *testing.T) {
	ptest.Integration(t)
	dir := t.TempDir()
	ptest.Git(t, dir, "init", "-q", "-b", "main")
	ptest.WriteFile(t, dir, "a.txt", "not committed yet\n")
	res := ptest.Run(t, New(), dir, "")
	ptest.MustBeClean(t, res)
	if fmt.Sprint(res.Stats["commits"]) != "0" {
		t.Errorf("commits = %v", res.Stats["commits"])
	}
}

func TestNotApplicableOutsideGit(t *testing.T) {
	ptest.Integration(t)
	dir := t.TempDir()
	ptest.WriteFile(t, dir, "a.txt", "hello\n")
	res := ptest.Run(t, New(), dir, "")
	if res.Status != core.StatusSkipped || res.Skip != core.SkipNotApplicable {
		t.Fatalf("outside a Git repository the history check does not apply: %s %s %s", res.Status, res.Skip, res.Reason)
	}
}

// The stream of commits ends early, cleanly, and Git reports success: nothing in gitleaks' own output shows it.
// Only the planted commit, which is the last one, can tell.
func TestHistoryCutShortIsNotAPass(t *testing.T) {
	ptest.Integration(t)
	for cut, want := range map[string]string{
		"last-commit": "표식",          // exactly the case the sentinel exists for
		"half":        "통과로 볼 수 없어요", // cut in the middle of a commit: noticed one way or the other
		// Everything arrived, the sentinel included, but Git said something was wrong. What exactly cannot be
		// known from here, so the scan does not count.
		"complain": "오류를 알렸어요",
	} {
		t.Run(cut, func(t *testing.T) {
			repo := ptest.Vulnerable(t)
			installFakeGit(t, cut)
			res := ptest.Run(t, New(), repo, "")
			ptest.MustFail(t, res, want)
		})
	}
}

// A merge commit can hold text that neither of its parents has. Read with Git's default options, a merge shows no
// content at all.
func TestFindsWhatAMergeAdded(t *testing.T) {
	ptest.Integration(t)
	repo := ptest.Clean(t)
	ptest.Git(t, repo, "checkout", "-q", "-b", "side")
	ptest.WriteFile(t, repo, "notes.txt", "side\n")
	ptest.Commit(t, repo, "side")
	ptest.Git(t, repo, "checkout", "-q", "main")
	ptest.WriteFile(t, repo, "notes.txt", "main\n")
	ptest.Commit(t, repo, "main")
	ptest.Git(t, repo, "merge", "-q", "--no-commit", "-s", "ours", "side")
	ptest.WriteFile(t, repo, "notes.txt", "resolved\nGITHUB_TOKEN="+newToken(t)+"\n")
	ptest.WriteFile(t, repo, "added-while-merging.env", "GITHUB_TOKEN="+newToken(t)+"\n")
	ptest.Commit(t, repo, "merge")
	merge := ptest.Git(t, repo, "rev-parse", "HEAD")
	if parents := strings.Fields(ptest.Git(t, repo, "rev-list", "--parents", "-n", "1", "HEAD")); len(parents) != 3 {
		t.Fatalf("fixture is wrong: HEAD is not a merge (%v)", parents)
	}

	res := ptest.Run(t, New(), repo, "")
	ptest.MustBeOK(t, res)
	for _, where := range []string{"notes.txt", "added-while-merging.env"} {
		f := ptest.MustFind(t, res, "github-pat", where)
		if !strings.Contains(f.Evidence, "커밋 "+merge[:7]) {
			t.Errorf("%s: evidence %q does not name the merge commit", where, f.Evidence)
		}
	}
	if len(res.Findings) != 2 {
		t.Errorf("want two leaks, got:\n  %s", strings.Join(ptest.Listing(res), "\n  "))
	}
}

// A merge is read as what it changed on the branch it went into, so everything the merged branch added shows up
// a second time. That must not turn one leak into two.
func TestMergedBranchIsOneLeak(t *testing.T) {
	ptest.Integration(t)
	repo := ptest.Clean(t)
	token := newToken(t)
	day := func(n int) time.Time { return time.Date(2026, 3, n, 12, 0, 0, 0, time.UTC) }
	ptest.Git(t, repo, "checkout", "-q", "-b", "feature")
	ptest.WriteFile(t, repo, "feature.env", "# settings\nGITHUB_TOKEN="+token+"\n")
	ptest.Git(t, repo, "add", "-A")
	ptest.GitAt(t, repo, day(2), "commit", "-q", "-m", "feature")
	wrote := ptest.Git(t, repo, "rev-parse", "HEAD")
	ptest.WriteFile(t, repo, "feature.env", "# settings\n# of the feature\nGITHUB_TOKEN="+token+"\n")
	ptest.Git(t, repo, "add", "-A")
	ptest.GitAt(t, repo, day(3), "commit", "-q", "-m", "a line above, so the file is not the same any more")
	ptest.Git(t, repo, "checkout", "-q", "main")
	ptest.WriteFile(t, repo, "main.txt", "meanwhile\n")
	ptest.Git(t, repo, "add", "-A")
	ptest.GitAt(t, repo, day(4), "commit", "-q", "-m", "main moves on")
	// The merge claims to be older than everything else: a merge still never stands for the commit it repeats.
	ptest.GitAt(t, repo, day(1), "merge", "-q", "--no-ff", "-m", "merge feature", "feature")
	merge := ptest.Git(t, repo, "rev-parse", "HEAD")
	// And a second line of history that got the same change as a cherry-pick.
	ptest.Git(t, repo, "checkout", "-q", "-b", "release", "main~1")
	ptest.GitAt(t, repo, day(5), "cherry-pick", "-x", wrote)
	picked := ptest.Git(t, repo, "rev-parse", "HEAD")
	ptest.Git(t, repo, "checkout", "-q", "main")

	res := ptest.Run(t, New(), repo, "")
	ptest.MustBeOK(t, res)
	if len(res.Findings) != 1 {
		t.Fatalf("one token was committed, so one leak is expected; got:\n  %s", strings.Join(ptest.Listing(res), "\n  "))
	}
	f := res.Findings[0]
	if f.Location.Path != "feature.env" || f.Location.Line != 2 || !strings.Contains(f.Evidence, "커밋 "+wrote[:7]) {
		t.Errorf("the leak should be reported where it was written (%s, line 2): %s — %s", wrote[:7], f.Location, f.Evidence)
	}
	for _, other := range []string{merge[:7], picked[:7]} {
		if !strings.Contains(f.Evidence, other) {
			t.Errorf("evidence %q does not name commit %s, which added the same line again", f.Evidence, other)
		}
	}
}

func TestFindsWhatDefaultOptionsSkip(t *testing.T) {
	ptest.Integration(t)
	repo := ptest.Clean(t)
	// A path that was a symbolic link becomes a regular file.
	link := ptest.Git(t, repo, "hash-object", "-w", "--", "README.md")
	ptest.Git(t, repo, "update-index", "--add", "--cacheinfo", "120000,"+link+",settings.env")
	ptest.Git(t, repo, "commit", "-q", "-m", "a link")
	ptest.Git(t, repo, "rm", "-q", "--cached", "settings.env")
	ptest.WriteFile(t, repo, "settings.env", "GITHUB_TOKEN="+newToken(t)+"\n")
	ptest.Commit(t, repo, "now a file")
	// A file first committed where the built-in rules do not look, then moved, unchanged, to where they do.
	ptest.WriteFile(t, repo, "node_modules/pkg/moved.env", "GITHUB_TOKEN="+newToken(t)+"\n")
	ptest.Git(t, repo, "add", "-f", "node_modules")
	ptest.Git(t, repo, "commit", "-q", "-m", "under node_modules")
	ptest.Git(t, repo, "mv", "node_modules/pkg/moved.env", "moved.env")
	ptest.Git(t, repo, "commit", "-q", "-m", "moved")
	// Work kept only as a stash.
	ptest.WriteFile(t, repo, "README.md", "GITHUB_TOKEN="+newToken(t)+"\n")
	ptest.Git(t, repo, "stash", "-q")

	res := ptest.Run(t, New(), repo, "")
	ptest.MustBeOK(t, res)
	ptest.MustFind(t, res, "github-pat", "settings.env")
	ptest.MustFind(t, res, "github-pat", "moved.env")
	ptest.MustFind(t, res, "github-pat", "README.md")
	if len(res.Findings) != 3 {
		t.Errorf("want three leaks, got:\n  %s", strings.Join(ptest.Listing(res), "\n  "))
	}
}

func TestEncodedValuesAndUnusualFiles(t *testing.T) {
	ptest.Integration(t)
	repo := ptest.Clean(t)
	encoded := base64.StdEncoding.EncodeToString([]byte("GITHUB_TOKEN=" + newToken(t)))
	ptest.WriteFile(t, repo, "k8s/secret.yaml", "apiVersion: v1\nkind: Secret\nmetadata:\n  name: app\ndata:\n  token: "+encoded+"\n")
	ptest.WriteFile(t, repo, "설정 파일/운영 환경.env", "GITHUB_TOKEN="+newToken(t)+"\n")
	ptest.WriteFile(t, repo, "windows.env", "A=1\r\nGITHUB_TOKEN="+newToken(t)+"\r\nB=2\r\n")
	ptest.WriteFile(t, repo, "no-newline.env", "A=1\nGITHUB_TOKEN="+newToken(t))
	// Bulk next to them: a large binary file and one very long line must not make the scanner lose its place.
	noise := make([]byte, 3<<20)
	if _, err := rand.Read(noise); err != nil {
		t.Fatal(err)
	}
	writeBytes(t, repo, "bulk/noise.bin", noise)
	ptest.WriteFile(t, repo, "bulk/long-line.txt", base64.StdEncoding.EncodeToString(noise)+"\n")
	ptest.WriteFile(t, repo, "zz-after-the-bulk.env", "GITHUB_TOKEN="+newToken(t)+"\n")
	ptest.Commit(t, repo, "files")

	res := ptest.Run(t, New(), repo, "")
	ptest.MustBeOK(t, res)
	decoded := ptest.MustFind(t, res, "github-pat", "k8s/secret.yaml")
	if decoded.Location.Line != 6 || !strings.Contains(decoded.Evidence, "인코딩(base64)") {
		t.Errorf("the encoded token: %s — %s", decoded.Location, decoded.Evidence)
	}
	if f := ptest.MustFind(t, res, "github-pat", "설정 파일/운영 환경.env"); f.Location.Path != "설정 파일/운영 환경.env" || f.Location.Line != 1 {
		t.Errorf("a name with spaces and Korean letters: %+v", f.Location)
	}
	if f := ptest.MustFind(t, res, "github-pat", "windows.env"); f.Location.Line != 2 {
		t.Errorf("CRLF line endings: %+v", f.Location)
	}
	if f := ptest.MustFind(t, res, "github-pat", "no-newline.env"); f.Location.Line != 2 {
		t.Errorf("no line break at the end: %+v", f.Location)
	}
	ptest.MustFind(t, res, "github-pat", "zz-after-the-bulk.env")
	for _, f := range res.Findings {
		if strings.HasPrefix(f.Location.Path, "bulk/") {
			t.Errorf("random data was reported as a secret: %s %s", f.ID, f.Location)
		}
	}
}

// TestKnownGaps pins down what this check does not see (the list in the package documentation). Each of these is
// a real leak that passes this check unnoticed; closing them is the job of secgate's own scan of every stored
// object. When one of them starts being reported here, move it to the tests above and shorten that list.
func TestKnownGaps(t *testing.T) {
	ptest.Integration(t)
	repo := ptest.Clean(t)
	line := func() string { return "GITHUB_TOKEN=" + newToken(t) + "\n" }

	// UTF-16, as Windows tools write it: Git sees NUL bytes and shows no content.
	units := utf16.Encode([]rune(line()))
	wide := []byte{0xFF, 0xFE}
	for _, u := range units {
		wide = binary.LittleEndian.AppendUint16(wide, u)
	}
	writeBytes(t, repo, "gaps/utf16.env", wide)
	// Plain text with one NUL byte: binary to Git.
	writeBytes(t, repo, "gaps/with-nul.env", []byte(line()+"\x00\n"))
	// An archive.
	var archive bytes.Buffer
	zw := zip.NewWriter(&archive)
	w, err := zw.Create("app.env")
	if err != nil {
		t.Fatal(err)
	}
	w.Write([]byte(line()))
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	writeBytes(t, repo, "gaps/backup.zip", archive.Bytes())
	// Paths the built-in rules skip.
	ptest.WriteFile(t, repo, "node_modules/pkg/config.env", line())
	ptest.WriteFile(t, repo, "gaps/logo.svg", "<svg><!-- "+strings.TrimSpace(line())+" --></svg>\n")
	ptest.WriteFile(t, repo, "package-lock.json", "{\"token\": \""+strings.TrimSpace(line())+"\"}\n")
	ptest.Git(t, repo, "add", "-f", ".")
	ptest.Git(t, repo, "commit", "-q", "-m", "gaps")
	// A private key written in two commits, half each: no commit adds a whole key.
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	keyLines := strings.SplitAfter(string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})), "\n")
	half := len(keyLines) / 2
	ptest.WriteFile(t, repo, "gaps/split.pem", strings.Join(keyLines[:half], ""))
	ptest.Commit(t, repo, "half a key")
	ptest.WriteFile(t, repo, "gaps/split.pem", strings.Join(keyLines, ""))
	ptest.Commit(t, repo, "the other half")
	// A tag put directly on a file.
	writeBytes(t, repo, "outside.env", []byte(line()))
	ptest.Git(t, repo, "tag", "on-a-file", ptest.Git(t, repo, "hash-object", "-w", "--", "outside.env"))
	if err := os.Remove(filepath.Join(repo, "outside.env")); err != nil {
		t.Fatal(err)
	}

	res := ptest.Run(t, New(), repo, "")
	ptest.MustBeOK(t, res)
	if len(res.Findings) != 0 {
		t.Errorf("a known gap is no longer one — update the documentation and the must-catch tests:\n  %s", strings.Join(ptest.Listing(res), "\n  "))
	}
	// The one gap that can be recognised from the outside is said out loud.
	if notes := strings.Join(res.Notes, "\n"); !strings.Contains(notes, "태그") || !strings.Contains(notes, "1개") {
		t.Errorf("the tag that points at a file is not mentioned: %v", res.Notes)
	}

	// The same kind of line in an ordinary file is found: the cases above are gaps, not undetectable text.
	ptest.WriteFile(t, repo, "gaps/ordinary.env", line())
	ptest.Commit(t, repo, "control")
	control := ptest.Run(t, New(), repo, "")
	ptest.MustBeOK(t, control)
	ptest.MustFind(t, control, "github-pat", "gaps/ordinary.env")
	if len(control.Findings) != 1 {
		t.Errorf("control: want exactly one leak, got:\n  %s", strings.Join(ptest.Listing(control), "\n  "))
	}
}

func readToken(t *testing.T, repo string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(repo, "config", "settings.env"))
	if err != nil {
		t.Fatal(err)
	}
	_, token, ok := strings.Cut(strings.TrimSpace(string(data)), "GITHUB_TOKEN=")
	if !ok || len(token) < 30 {
		t.Fatal("fixture token not found")
	}
	return token
}
