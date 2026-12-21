package suppressions

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/seraphicness/secgate/internal/core"
	"github.com/seraphicness/secgate/internal/decoy"
	"github.com/seraphicness/secgate/internal/providers/ptest"
	"github.com/seraphicness/secgate/internal/toolchain"
)

// The tests in this file are the proof the catalogue rests on for the tools secgate runs. Each runs the pinned
// tool itself — directly, not through secgate's provider, which would take the markers out of effect — on two
// small trees that differ in one suppression, and holds this package against what the tool does:
//
//   - a form the tool honours (it reports a finding without the marker and none with it) must be reported
//     here, at the marker's place;
//   - a form one step away that the tool does not honour (it reports the finding all the same) must not be
//     reported — or, where the package documentation says such a form is reported regardless, must be
//     reported with the severity that says it has no effect on secgate.
//
// They need the pinned tools (SECGATE_INTEGRATION=1). TestExperimentsCoverTheCatalogue, which runs always,
// checks that every catalogue entry claiming an experiment has a case here.

const honorConfig = "version: 1\npolicy:\n  suppressions: honor\n"

// expectation says what this package must do with the suppression of a case.
type expectation int

const (
	// reported: at the place named, and — suppressions being honoured in these runs — as taking effect.
	reported expectation = iota
	// reportedWithoutEffect: at the place named, with the severity of a marker that does not reach secgate.
	reportedWithoutEffect
	// notReported: the tool's rule does not accept the form, and neither does the rule here.
	notReported
)

// differential is one case: a tree without and with a suppression.
type differential struct {
	name          string
	without, with map[string]string
	// honoured says whether the tool stops reporting when the suppression is there.
	honoured bool
	// id and where name the finding this package makes of the suppression (where: "path:line").
	id, where string
	expect    expectation
	// args are further arguments for the tool in this case.
	args []string
}

// tree writes files into a new folder.
func tree(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for rel, content := range files {
		ptest.WriteFile(t, dir, rel, content)
	}
	return dir
}

// plus returns base with more files; an entry of more replaces one of base.
func plus(base map[string]string, more map[string]string) map[string]string {
	out := make(map[string]string, len(base)+len(more))
	for k, v := range base {
		out[k] = v
	}
	for k, v := range more {
		out[k] = v
	}
	return out
}

// check runs one case. finds runs the tool on a tree and says whether it reports the finding the case is about.
func (c differential) check(t *testing.T, finds func(t *testing.T, dir string, args []string) bool) {
	t.Helper()
	if !finds(t, tree(t, c.without), c.args) {
		t.Fatalf("%s: the tool reports nothing without the suppression, so the case shows nothing", c.name)
	}
	with := tree(t, c.with)
	switch still := finds(t, with, c.args); {
	case c.honoured && still:
		t.Fatalf("%s: the tool reports the finding all the same: it does not honour this form", c.name)
	case !c.honoured && !still:
		t.Fatalf("%s: the tool stops reporting: it honours this form after all", c.name)
	}
	res := ptest.Run(t, New(), with, honorConfig)
	ptest.MustBeOK(t, res)
	found := ptest.Find(res, c.id, c.where)
	switch c.expect {
	case notReported:
		if len(found) != 0 {
			t.Fatalf("%s: the tool does not honour this form, but %s is reported at %s", c.name, c.id, found[0].Location.String())
		}
	case reported:
		f := ptest.MustFind(t, res, c.id, c.where)
		if f.Severity != core.SeverityMedium {
			t.Fatalf("%s: %s is reported as %s; it takes effect when suppressions are honoured, which is medium", c.name, c.id, f.Severity)
		}
		// By default secgate's provider takes it out of effect.
		if f := ptest.MustFind(t, ptest.Run(t, New(), with, ""), c.id, c.where); f.Severity != core.SeverityLow {
			t.Fatalf("%s: %s is reported as %s by default; secgate neutralises it, which is low", c.name, c.id, f.Severity)
		}
	case reportedWithoutEffect:
		if f := ptest.MustFind(t, res, c.id, c.where); f.Severity != core.SeverityLow {
			t.Fatalf("%s: %s is reported as %s; it does not reach secgate's run, which is low", c.name, c.id, f.Severity)
		}
	}
}

// rawTool is one of the pinned tools, run directly.
type rawTool struct {
	tools *toolchain.Toolchain
	tool  *toolchain.Tool
	env   map[string]string
}

func pinnedTool(t *testing.T, name string) *rawTool {
	t.Helper()
	ptest.Integration(t)
	tools := ptest.Tools(t)
	tool, err := tools.Binary(context.Background(), name)
	if err != nil {
		t.Fatal(err)
	}
	env, err := tools.Sealed()
	if err != nil {
		t.Fatal(err)
	}
	return &rawTool{tools: tools, tool: tool, env: env}
}

func (r *rawTool) run(t *testing.T, dir string, more map[string]string, args ...string) *toolchain.Output {
	t.Helper()
	env := make(map[string]string, len(r.env)+len(more))
	for k, v := range r.env {
		env[k] = v
	}
	for k, v := range more {
		env[k] = v
	}
	out, err := r.tools.Run(context.Background(), r.tool, toolchain.Cmd{Args: args, Dir: dir, Env: env})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// report reads a tool's JSON report from a file.
func report(t *testing.T, file string, out *toolchain.Output, into any) {
	t.Helper()
	data, err := os.ReadFile(file)
	if err != nil {
		t.Fatalf("the tool wrote no report (exit code %d): %v", out.ExitCode, err)
	}
	if err := json.Unmarshal(data, into); err != nil {
		t.Fatalf("the tool's report is not the JSON expected: %v", err)
	}
}

func fakeToken(t *testing.T) string {
	t.Helper()
	token, err := decoy.GitHubToken()
	if err != nil {
		t.Fatal(err)
	}
	return token
}

// ------------------------------------------------------------------ gitleaks

func gitleaksCases(token string) []differential {
	plain := map[string]string{"plain.txt": "token = \"" + token + "\"\n"}
	sub := map[string]string{"sub/x.txt": "token = \"" + token + "\"\n"}
	line := func(text string) map[string]string { return map[string]string{"plain.txt": text + "\n"} }
	return []differential{
		{name: "allow in a comment", without: plain, with: line(`token = "` + token + `" # gitleaks:allow`), honoured: true,
			id: "suppression.gitleaks.inline-allow", where: "plain.txt:1"},
		{name: "allow without a comment sign", without: plain, with: line(`gitleaks:allow token = "` + token + `"`), honoured: true,
			id: "suppression.gitleaks.inline-allow", where: "plain.txt:1"},
		{name: "allow glued to other text", without: plain, with: line(`token = "` + token + `" #xgitleaks:allowx`), honoured: true,
			id: "suppression.gitleaks.inline-allow", where: "plain.txt:1"},
		{name: "ignore file at the top", without: plain, with: plus(plain, map[string]string{".gitleaksignore": "# c\n\nplain.txt:github-pat:1\n"}), honoured: true,
			id: "suppression.gitleaks.ignore-file", where: ".gitleaksignore:3"},
		{name: "allowlist of paths", without: plain,
			with:     plus(plain, map[string]string{".gitleaks.toml": "title = \"t\"\n[extend]\nuseDefault = true\n[[allowlists]]\ndescription = \"x\"\npaths = ['''plain\\.txt''']\n"}),
			honoured: true, id: "suppression.gitleaks.config-allowlist", where: ".gitleaks.toml:4"},
		{name: "default rule switched off", without: plain,
			with:     plus(plain, map[string]string{".gitleaks.toml": "[extend]\nuseDefault = true\ndisabledRules = [\"github-pat\"]\n"}),
			honoured: true, id: "suppression.gitleaks.config-disabled-rules", where: ".gitleaks.toml:3"},
		{name: "configuration that does not extend the default rules", without: plain,
			with:     plus(plain, map[string]string{".gitleaks.toml": "title = \"t\"\n\n[[rules]]\nid = \"never\"\nregex = '''no-such-text-anywhere'''\n"}),
			honoured: true, id: "suppression.gitleaks.config-default-rules-off", where: ".gitleaks.toml:1"},

		{name: "allow in upper case", without: plain, with: line(`token = "` + token + `" # GITLEAKS:ALLOW`),
			id: "suppression.gitleaks.inline-allow", expect: notReported},
		{name: "allow with a space", without: plain, with: line(`token = "` + token + `" # gitleaks: allow`),
			id: "suppression.gitleaks.inline-allow", expect: notReported},
		{name: "ignore file in a folder below", without: sub,
			with: plus(sub, map[string]string{"sub/.gitleaksignore": "sub/x.txt:github-pat:1\nx.txt:github-pat:1\n"}),
			id:   "suppression.gitleaks.ignore-file", where: "sub/.gitleaksignore:1", expect: reportedWithoutEffect},
	}
}

func TestGitleaksHonoursWhatIsReported(t *testing.T) {
	raw := pinnedTool(t, "gitleaks")
	finds := func(t *testing.T, dir string, _ []string) bool {
		file := filepath.Join(t.TempDir(), "report.json")
		// gitleaks is only ever run with what it finds redacted.
		out := raw.run(t, dir, nil, "dir", "--redact=100", "--no-banner", "--log-level=error", "--report-format=json", "--report-path="+file, "--exit-code=0", ".")
		var found []struct {
			RuleID string
		}
		report(t, file, out, &found)
		for _, f := range found {
			if f.RuleID == "github-pat" {
				return true
			}
		}
		return false
	}
	for _, c := range gitleaksCases(fakeToken(t)) {
		t.Run(c.name, func(t *testing.T) { c.check(t, finds) })
	}
}

// ------------------------------------------------------------------ Trivy

const rootUser = "DS-0002" // "USER root" as the last user of a Dockerfile

func trivyCases(token string) (config, secret []differential) {
	dockerfile := func(comment string) map[string]string {
		return map[string]string{"Dockerfile": "FROM alpine:3.20\nHEALTHCHECK CMD true\n" + comment + "USER root\n"}
	}
	plain := dockerfile("")
	below := map[string]string{"a/Dockerfile": plain["Dockerfile"]}
	inline := "suppression.trivy.inline-ignore"
	config = []differential{
		{name: "trivy:ignore", without: plain, with: dockerfile("#trivy:ignore:AVD-DS-0002\n"), honoured: true, id: inline, where: "Dockerfile:3"},
		{name: "tfsec:ignore", without: plain, with: dockerfile("# tfsec:ignore:AVD-DS-0002\n"), honoured: true, id: "suppression.trivy.tfsec-ignore", where: "Dockerfile:3"},
		{name: "trivy:ignore of everything", without: plain, with: dockerfile("# trivy:ignore:*\n"), honoured: true, id: inline, where: "Dockerfile:3"},
		{name: "trivy:ignore with an expiry", without: plain, with: dockerfile("# trivy:exp:2099-01-01:ignore:AVD-DS-0002\n"), honoured: true, id: inline, where: "Dockerfile:3"},
		{name: "ignore file at the top", without: plain, with: plus(plain, map[string]string{".trivyignore": "# comment\nAVD-DS-0002\n"}), honoured: true,
			id: "suppression.trivy.ignore-file", where: ".trivyignore:2"},
		// Trivy reads the YAML form only when it is told the file, and stops when the file it is told is not
		// there: the tree without the suppression has the file too, with an entry about something else.
		{name: "ignore file in YAML, named to Trivy", args: []string{"--ignorefile", ".trivyignore.yaml"},
			without:  plus(plain, map[string]string{".trivyignore.yaml": "vulnerabilities:\n  - id: CVE-2099-0001\n"}),
			with:     plus(plain, map[string]string{".trivyignore.yaml": "misconfigurations:\n  - id: AVD-DS-0002\n"}),
			honoured: true, id: "suppression.trivy.ignore-yaml", where: ".trivyignore.yaml:2"},
		// Trivy, run in the tree, takes the file. secgate's provider never passes it on, in either mode.
		{name: "trivy.yaml that filters by severity", without: plain, with: plus(plain, map[string]string{"trivy.yaml": "severity:\n  - CRITICAL\n"}), honoured: true,
			id: "suppression.trivy.config-filter", where: "trivy.yaml:1", expect: reportedWithoutEffect},

		{name: "trivy:ignore in upper case", without: plain, with: dockerfile("# TRIVY:IGNORE:AVD-DS-0002\n"), id: inline, expect: notReported},
		{name: "trivy:ignore with a space", without: plain, with: dockerfile("# trivy: ignore:AVD-DS-0002\n"), id: inline, expect: notReported},
		{name: "trivy:ignore after a tab", without: plain, with: dockerfile("# see\ttrivy:ignore:AVD-DS-0002\n"), id: inline, expect: notReported},
		{name: "ignore file in a folder below", without: below, with: plus(below, map[string]string{"a/.trivyignore": "AVD-DS-0002\n"}),
			id: "suppression.trivy.ignore-file", where: "a/.trivyignore:1", expect: reportedWithoutEffect},
	}

	env := map[string]string{"a.env": "TOKEN=" + token + "\n"}
	deep := map[string]string{"sub/b.env": "TOKEN=" + token + "\n"}
	secret = []differential{
		{name: "rule switched off", without: env, with: plus(env, map[string]string{"trivy-secret.yaml": "disable-rules:\n  - github-pat\n"}), honoured: true,
			id: "suppression.trivy.secret-config", where: "trivy-secret.yaml:2"},
		{name: "allow rule for a path", without: deep, with: plus(deep, map[string]string{"trivy-secret.yaml": "allow-rules:\n  - id: mine\n    path: sub/.*\n"}), honoured: true,
			id: "suppression.trivy.secret-config", where: "trivy-secret.yaml:2"},
		{name: "ignore file naming a secret rule", without: env, with: plus(env, map[string]string{".trivyignore": "github-pat\n"}), honoured: true,
			id: "suppression.trivy.ignore-file", where: ".trivyignore:1"},
		// The secret scanner does not read "ignore" comments. The comment is reported all the same: what Trivy
		// takes a file for cannot be told from here (package documentation, "Where a marker counts").
		{name: "trivy:ignore beside a secret", without: env, with: map[string]string{"a.env": "TOKEN=" + token + " # trivy:ignore:github-pat\n"},
			id: inline, where: "a.env:1", expect: reported},
	}
	return config, secret
}

type trivyReport struct {
	Results []struct {
		Target            string
		Misconfigurations []struct {
			ID     string
			Status string
		}
		Secrets []struct {
			RuleID string
		}
	}
}

func TestTrivyHonoursWhatIsReported(t *testing.T) {
	raw := pinnedTool(t, "trivy")
	cache := t.TempDir()
	scan := func(t *testing.T, dir string, args ...string) trivyReport {
		file := filepath.Join(t.TempDir(), "report.json")
		args = append(args, "--quiet", "--format", "json", "--cache-dir", cache, "--output", file, ".")
		out := raw.run(t, dir, nil, args...)
		var r trivyReport
		report(t, file, out, &r)
		return r
	}
	config, secret := trivyCases(fakeToken(t))
	for _, c := range config {
		t.Run("config/"+c.name, func(t *testing.T) {
			c.check(t, func(t *testing.T, dir string, args []string) bool {
				for _, r := range scan(t, dir, append([]string{"config", "--skip-check-update"}, args...)...).Results {
					for _, m := range r.Misconfigurations {
						if m.Status == "FAIL" && strings.HasSuffix(m.ID, rootUser) {
							return true
						}
					}
				}
				return false
			})
		})
	}
	for _, c := range secret {
		t.Run("secret/"+c.name, func(t *testing.T) {
			c.check(t, func(t *testing.T, dir string, args []string) bool {
				for _, r := range scan(t, dir, append([]string{"fs", "--scanners", "secret"}, args...)...).Results {
					for _, s := range r.Secrets {
						if s.RuleID == "github-pat" {
							return true
						}
					}
				}
				return false
			})
		})
	}
}

// ------------------------------------------------------------------ zizmor

func zizmorCases() []differential {
	const file = ".github/workflows/a.yml"
	workflow := func(comment string) map[string]string {
		return map[string]string{
			file: "name: a\non: pull_request\npermissions: {}\njobs:\n  j:\n    runs-on: ubuntu-latest\n    steps:\n" +
				"      - run: echo \"${{ github.event.pull_request.title }}\"" + comment + "\n",
		}
	}
	plain := workflow("")
	inline := "suppression.zizmor.inline-ignore"
	return []differential{
		{name: "ignore comment", without: plain, with: workflow(" # zizmor: ignore[template-injection]"), honoured: true, id: inline, where: file + ":8"},
		{name: "ignore comment with a list and a reason", without: plain, with: workflow(" # x # zizmor: ignore[other, template-injection] because"), honoured: true,
			id: inline, where: file + ":8"},
		{name: "audit switched off", without: plain, with: plus(plain, map[string]string{".github/zizmor.yml": "rules:\n  template-injection:\n    disable: true\n"}), honoured: true,
			id: "suppression.zizmor.config-disable", where: ".github/zizmor.yml:3"},
		{name: "workflow ignored for an audit", without: plain, with: plus(plain, map[string]string{"zizmor.yml": "rules:\n  template-injection:\n    ignore:\n      - a.yml\n"}), honoured: true,
			id: "suppression.zizmor.config-ignore", where: "zizmor.yml:4"},

		{name: "text right after the bracket", without: plain, with: workflow(" # zizmor: ignore[template-injection]trailing"), id: inline, expect: notReported},
		{name: "no space after the comment sign", without: plain, with: workflow(" #zizmor: ignore[template-injection]"), id: inline, expect: notReported},
		{name: "upper case", without: plain, with: workflow(" # ZIZMOR: IGNORE[template-injection]"), id: inline, expect: notReported},
	}
}

func TestZizmorHonoursWhatIsReported(t *testing.T) {
	raw := pinnedTool(t, "zizmor")
	finds := func(t *testing.T, dir string, _ []string) bool {
		// zizmor looks for its configuration in the folders above its input, up to one that holds ".git".
		// The folder is there for zizmor's run only: the tree this package examines is the same without it.
		git := filepath.Join(dir, ".git")
		if err := os.Mkdir(git, 0o700); err != nil {
			t.Fatal(err)
		}
		defer os.Remove(git)
		out := raw.run(t, dir, nil, "--format=json-v1", "--offline", "--no-progress", "--color=never", "--no-exit-codes", ".")
		var found []struct {
			Ident   string `json:"ident"`
			Ignored bool   `json:"ignored"`
		}
		if err := json.Unmarshal(out.Stdout, &found); err != nil {
			t.Fatalf("zizmor's report is not the JSON expected (exit code %d): %v", out.ExitCode, err)
		}
		for _, f := range found {
			if f.Ident == "template-injection" && !f.Ignored {
				return true
			}
		}
		return false
	}
	for _, c := range zizmorCases() {
		t.Run(c.name, func(t *testing.T) { c.check(t, finds) })
	}
}

// ------------------------------------------------------------------ cargo-audit

const (
	fakeAdvisory = "RUSTSEC-2099-0001"
	// advisoryText is an advisory nobody published, about a crate nobody published, of low severity.
	advisoryText = "```toml\n[advisory]\nid = \"" + fakeAdvisory + "\"\npackage = \"demo-crate\"\ndate = \"2020-01-02\"\n" +
		"cvss = \"CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N\"\n[versions]\npatched = [\">= 2.0.0\"]\n```\n# Title of " + fakeAdvisory + "\nDescription.\n"
	lockText = "version = 3\n\n[[package]]\nname = \"demo-crate\"\nversion = \"1.0.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n"
)

func cargoAuditCases() []differential {
	plain := map[string]string{"Cargo.lock": lockText}
	return []differential{
		{name: "advisory ignored", without: plain, with: plus(plain, map[string]string{".cargo/audit.toml": "[advisories]\nignore = [\"" + fakeAdvisory + "\"]\n"}), honoured: true,
			id: "suppression.cargo-audit.config-ignore", where: ".cargo/audit.toml:2"},
		{name: "severity threshold", without: plain, with: plus(plain, map[string]string{".cargo/audit.toml": "[advisories]\nseverity_threshold = \"critical\"\n"}), honoured: true,
			id: "suppression.cargo-audit.config-filter", where: ".cargo/audit.toml:2"},
		// The name cargo-audit reads in CARGO_HOME, lying beside the lock file: not read there.
		{name: "audit.toml outside .cargo", without: plain, with: plus(plain, map[string]string{"audit.toml": "[advisories]\nignore = [\"" + fakeAdvisory + "\"]\n"}),
			id: "suppression.cargo-audit.config-ignore", where: "audit.toml:2", expect: reportedWithoutEffect},
	}
}

func TestCargoAuditHonoursWhatIsReported(t *testing.T) {
	raw := pinnedTool(t, "cargo-audit")
	db := tree(t, map[string]string{"crates/demo-crate/" + fakeAdvisory + ".md": advisoryText})
	home := map[string]string{"CARGO_HOME": t.TempDir()}
	finds := func(t *testing.T, dir string, _ []string) bool {
		out := raw.run(t, dir, home, "audit", "--db", db, "--no-fetch", "--no-yanked", "--json", "--color", "never")
		var r struct {
			Vulnerabilities struct {
				List []struct {
					Advisory struct {
						ID string `json:"id"`
					} `json:"advisory"`
				} `json:"list"`
			} `json:"vulnerabilities"`
		}
		if err := json.Unmarshal(out.Stdout, &r); err != nil {
			t.Fatalf("cargo-audit's report is not the JSON expected (exit code %d): %v", out.ExitCode, err)
		}
		for _, v := range r.Vulnerabilities.List {
			if v.Advisory.ID == fakeAdvisory {
				return true
			}
		}
		return false
	}
	for _, c := range cargoAuditCases() {
		t.Run(c.name, func(t *testing.T) { c.check(t, finds) })
	}
}

// TestExperimentsCoverTheCatalogue: an entry that names one of the tests above as its evidence has a case
// there in which the tool honours the mechanism.
func TestExperimentsCoverTheCatalogue(t *testing.T) {
	config, secret := trivyCases("token")
	cases := map[string][]differential{
		"TestGitleaksHonoursWhatIsReported":   gitleaksCases("token"),
		"TestTrivyHonoursWhatIsReported":      append(config, secret...),
		"TestZizmorHonoursWhatIsReported":     zizmorCases(),
		"TestCargoAuditHonoursWhatIsReported": cargoAuditCases(),
	}
	honoured := map[string]bool{}
	for test, list := range cases {
		for _, c := range list {
			if c.honoured {
				honoured[test+" "+c.id] = true
			}
			if c.expect != notReported && c.where == "" {
				t.Errorf("%s/%s: a case that expects a finding must say where", test, c.name)
			}
		}
	}
	claims := 0
	for _, m := range theCatalogue.all {
		for _, p := range m.proofs {
			if p.kind != byExperiment {
				continue
			}
			claims++
			test, _, _ := strings.Cut(p.ref, " ")
			if !honoured[test+" "+m.findingID()] {
				t.Errorf("%s names %s as its experiment, which has no case where the tool honours it", m.findingID(), test)
			}
		}
	}
	if claims == 0 {
		t.Fatal("no entry claims an experiment: the test checks nothing")
	}
}
