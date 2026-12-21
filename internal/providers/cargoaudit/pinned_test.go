package cargoaudit

import (
	"bytes"
	"context"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/seraphicness/secgate/internal/core"
	"github.com/seraphicness/secgate/internal/providers/ptest"
	"github.com/seraphicness/secgate/internal/toolchain"
)

// TestPinnedBehaviour runs the real, pinned cargo-audit on its own — sealed, with the arguments the provider
// gives it — and pins down, point by point, what the package documentation says about it. Nothing here goes
// through the provider: when the pin is raised and one of these tests fails, an assumption of the provider no
// longer holds and needs a new look.
//
// It needs SECGATE_INTEGRATION=1 (the tool is downloaded on first use). The network is not used: the databases
// are made up by the test.

// pinnedTool runs the real cargo-audit.
type pinnedTool struct {
	t     *testing.T
	tools *toolchain.Toolchain
	tool  *toolchain.Tool
	env   map[string]string
	// empty is a directory with nothing in it, to run in.
	empty string
}

func pinned(t *testing.T) *pinnedTool {
	t.Helper()
	ptest.Integration(t)
	tools := ptest.Tools(t)
	tool, err := tools.Binary(context.Background(), toolName)
	if err != nil {
		t.Fatal(err)
	}
	env, err := tools.Sealed()
	if err != nil {
		t.Fatal(err)
	}
	env["CARGO_HOME"] = t.TempDir()
	return &pinnedTool{t: t, tools: tools, tool: tool, env: env, empty: t.TempDir()}
}

// run starts cargo-audit in dir ("" for an empty directory) with more environment variables.
func (p *pinnedTool) run(dir string, more map[string]string, args ...string) *toolchain.Output {
	p.t.Helper()
	if dir == "" {
		dir = p.empty
	}
	env := make(map[string]string, len(p.env)+len(more))
	for k, v := range p.env {
		env[k] = v
	}
	for k, v := range more {
		env[k] = v
	}
	out, err := p.tools.Run(context.Background(), p.tool, toolchain.Cmd{Args: args, Dir: dir, Env: env, MaxStdout: maxReportBytes})
	if err != nil {
		p.t.Fatal(err)
	}
	return out
}

// audit runs cargo-audit on a lock file the way the provider does.
func (p *pinnedTool) audit(db, lock, dir string) *toolchain.Output {
	p.t.Helper()
	return p.run(dir, nil, arguments(db, lock)...)
}

// report runs cargo-audit and returns its report, which must be there and agree with the exit code.
func (p *pinnedTool) report(db, lock, dir string, configured bool) (*report, int) {
	p.t.Helper()
	out := p.audit(db, lock, dir)
	oc, err := classify(out, lock, rawTail)
	if err != nil {
		p.t.Fatalf("exit %d: %v\n%s", out.ExitCode, err, out.Stderr)
	}
	if oc.report == nil {
		p.t.Fatalf("exit %d: the lock file could not be loaded: %s", out.ExitCode, oc.unloadable)
	}
	if err := oc.agree(out.ExitCode, configured); err != nil {
		p.t.Fatal(err)
	}
	return oc.report, out.ExitCode
}

// databaseDir writes advisory files (path → content) into a new directory, in the layout cargo-audit reads.
func databaseDir(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for rel, content := range files {
		ptest.WriteFile(t, dir, rel, content)
	}
	return dir
}

// lockFile writes a Cargo.lock into a new directory and returns its path.
func lockFile(t *testing.T, content string) string {
	t.Helper()
	dir := t.TempDir()
	ptest.WriteFile(t, dir, "Cargo.lock", content)
	return filepath.Join(dir, "Cargo.lock")
}

// dirWith is a new directory with one file.
func dirWith(t *testing.T, rel, content string) string {
	t.Helper()
	dir := t.TempDir()
	ptest.WriteFile(t, dir, rel, content)
	return dir
}

func TestPinnedBehaviour(t *testing.T) {
	p := pinned(t)
	if p.tool.Version != "0.23.0" {
		t.Logf("the pin is now %s: the package documentation says 0.23.0", p.tool.Version)
	}
	db := databaseDir(t, with(map[string]string{
		"crates/left/RUSTSEC-2099-0001.md": advisoryText("RUSTSEC-2099-0001", "left", ">= 1.0.1"),
	}))
	emptyDB := t.TempDir()
	if err := os.Mkdir(filepath.Join(emptyDB, "crates"), 0o755); err != nil {
		t.Fatal(err)
	}
	canary := lockFile(t, canaryLock)
	harmless := lockFile(t, lockOf("app 0.1.0 -", "harmless 1.0.0"))
	ignoreCanary := "[advisories]\nignore = [\"" + canaryVulnID + "\"]\n"

	// The report: one line of JSON on standard output, nothing on the error output. Everything the provider
	// reads from it is there.
	t.Run("report", func(t *testing.T) {
		out := p.audit(db, canary, "")
		if out.ExitCode != 1 || len(out.Stderr) != 0 {
			t.Fatalf("exit %d, error output %q", out.ExitCode, out.Stderr)
		}
		if !bytes.HasSuffix(out.Stdout, []byte("\n")) || bytes.Count(out.Stdout, []byte("\n")) != 1 {
			t.Fatalf("standard output is not one line:\n%s", out.Stdout)
		}
		rep, _ := p.report(db, canary, "", false)
		if rep.advisories() != 3 || rep.dependencies() != 2 {
			t.Errorf("%d advisories, %d dependencies; want 3 and 2", rep.advisories(), rep.dependencies())
		}
		if rep.Database.LastCommit != nil {
			t.Errorf("last-commit is %q; with --no-fetch no Git repository is read", *rep.Database.LastCommit)
		}
		if len(rep.Settings.filtered()) != 0 || !slices.Equal(rep.Settings.InformationalWarnings, []string{"unmaintained", "unsound", "notice"}) {
			t.Errorf("settings without a configuration: %+v", rep.Settings)
		}
		if !rep.hasVulnerability(canaryVulnID, canaryVulnPackage, canaryVulnVersion) || !rep.hasWarning(kindUnmaintained, canaryWarnID, canaryWarnPackage, canaryWarnVersion) {
			t.Errorf("the canary's advisories are not in the report:\n%s", out.Stdout)
		}
		list := findings("Cargo.lock", rep)
		f := byID(t, list, canaryVulnID)
		if f.Severity != core.SeverityCritical || f.Location.Fixed != ">=0.5.2" || !slices.Contains(f.Aliases, "CVE-2017-1000430") || f.FixAvailable == nil || !*f.FixAvailable {
			t.Errorf("vulnerability: %+v", f)
		}
		if w := byID(t, list, canaryWarnID); w.Severity != core.SeverityLow || w.Location.Package != canaryWarnPackage {
			t.Errorf("warning: %+v", w)
		}
	})

	// Exit codes: 1 is "vulnerability" and "no database"; 2 is "this lock file" and "these arguments".
	t.Run("exit codes", func(t *testing.T) {
		broken := databaseDir(t, with(map[string]string{"crates/left/RUSTSEC-2099-0001.md": "not an advisory\n"}))
		noCrates := t.TempDir()
		cases := []struct {
			name, db, lock string
			exit           int
			// report: a report is printed. unloadable: cargo-audit says it could not load this lock file.
			report, unloadable bool
		}{
			{"nothing to report", db, harmless, 0, true, false},
			{"a warning alone", db, lockFile(t, lockOf(canaryWarnPackage+" "+canaryWarnVersion)), 0, true, false},
			{"a vulnerability", db, canary, 1, true, false},
			{"a database with a damaged file", broken, canary, 1, false, false},
			{"a database without the crates folder", noCrates, canary, 1, false, false},
			{"a lock file that is not TOML", db, lockFile(t, "this is not a lock file [[[\n"), 2, false, true},
			{"a lock file that does not exist", db, filepath.Join(t.TempDir(), "Cargo.lock"), 2, false, true},
			{"a lock file that is a folder", db, t.TempDir(), 2, false, true},
		}
		for _, c := range cases {
			out := p.audit(c.db, c.lock, "")
			if out.ExitCode != c.exit {
				t.Errorf("%s: exit %d, want %d\n%s", c.name, out.ExitCode, c.exit, out.Stderr)
				continue
			}
			oc, err := classify(out, c.lock, rawTail)
			switch {
			case c.report:
				if err != nil || oc.report == nil || oc.agree(out.ExitCode, false) != nil {
					t.Errorf("%s: no usable report (%v)", c.name, err)
				}
			case c.unloadable:
				first, _, _ := strings.Cut(string(out.Stderr), "\n")
				if err != nil || oc.report != nil || oc.unloadable == "" || len(out.Stdout) != 0 || strings.TrimSpace(first) != "error: not found: Couldn't load "+c.lock {
					t.Errorf("%s: want \"Couldn't load\" for this file and no report; got %v\n%s", c.name, err, out.Stderr)
				}
			default:
				if err == nil || len(out.Stdout) != 0 || !strings.HasPrefix(string(out.Stderr), "error: ") {
					t.Errorf("%s: want an error and no report; got %+v\n%s", c.name, oc, out.Stderr)
				}
			}
		}
		// Arguments it does not know.
		out := p.run("", nil, "audit", "--no-such-flag")
		if _, err := classify(out, canary, rawTail); out.ExitCode != 2 || err == nil || len(out.Stdout) != 0 {
			t.Errorf("wrong arguments: exit %d, %v", out.ExitCode, err)
		}
	})

	// The reason for the canary: a database without advisories is a valid database, and everything is clean.
	t.Run("an empty database is a clean result", func(t *testing.T) {
		rep, exit := p.report(emptyDB, canary, "", false)
		if exit != 0 || rep.advisories() != 0 || len(*rep.Vulnerabilities.List) != 0 || len(rep.Warnings) != 0 {
			t.Errorf("exit %d, %d advisories: cargo-audit no longer calls this clean — the documentation needs a new look", exit, rep.advisories())
		}
	})

	// Lock files: what it loads, how many packages it counts, and that secgate's own reader counts the same.
	t.Run("lock files", func(t *testing.T) {
		entry := "[[package]]\nname = \"a\"\nversion = \"1.0.0\"\nsource = \"" + cratesIO + "\"\n"
		cases := []struct {
			name, text string
			// loaded: cargo-audit reads the file, and counts deps packages. reader: secgate's reader accepts it.
			loaded bool
			deps   int
			reader bool
		}{
			{"format 3", lockOf("app 0.1.0 -", "a 1.0.0"), true, 2, true},
			{"format 4", "version = 4\n\n" + entry, true, 1, true},
			{"no version line", entry, true, 1, true},
			{"format 1, with a root and metadata", "[root]\nname = \"app\"\nversion = \"0.1.0\"\ndependencies = [\n \"a 1.0.0 (" + cratesIO + ")\",\n]\n\n" + entry +
				"\n[metadata]\n\"checksum a 1.0.0 (" + cratesIO + ")\" = \"" + strings.Repeat("0", 64) + "\"\n", true, 1, true},
			{"a patch that is not used", "version = 3\n\n" + entry + "\n[[patch.unused]]\nname = \"b\"\nversion = \"2.0.0\"\nsource = \"git+https://example.invalid/b#0123456789abcdef0123456789abcdef01234567\"\n", true, 1, true},
			{"the same entry twice", lockOf("a 1.0.0", "a 1.0.0"), true, 2, true},
			{"dependencies and a checksum", "version = 3\n\n[[package]]\nname = \"app\"\nversion = \"0.1.0\"\ndependencies = [\n \"a\",\n]\n\n" + entry + "checksum = \"" + strings.Repeat("0", 64) + "\"\n", true, 2, true},
			{"Windows line ends", strings.ReplaceAll(lockOf("app 0.1.0 -", "a 1.0.0"), "\n", "\r\n"), true, 2, true},
			{"a byte order mark", "\xef\xbb\xbf" + lockOf("a 1.0.0"), true, 1, true},
			{"an empty file", "", true, 0, true},
			{"only the header", "# This file is automatically @generated by Cargo.\nversion = 3\n", true, 0, true},
			{"a key Cargo does not write", lockOf("a 1.0.0") + "extra = \"x\"\n", true, 1, false},
			{"format 5", "version = 5\n\n" + entry, false, 0, true},
			{"not TOML", "this is not a lock file [[[\n", false, 0, false},
			{"a NUL byte", lockOf("a 1.0.0") + "\x00", false, 0, false},
			{"not UTF-8", lockOf("a 1.0.0") + "# \xff\xfe\n", false, 0, false},
			{"an entry without a name", "version = 3\n\n[[package]]\nversion = \"1.0.0\"\n", false, 0, false},
			{"a version that is none", "version = 3\n\n[[package]]\nname = \"a\"\nversion = \"one\"\n", false, 0, true},
			{"a source of an unknown kind", lockOf("a 1.0.0 weird+https://example.invalid/x"), false, 0, true},
		}
		for _, c := range cases {
			lock := lockFile(t, c.text)
			out := p.audit(db, lock, "")
			oc, err := classify(out, lock, rawTail)
			if err != nil {
				t.Errorf("%s: %v", c.name, err)
				continue
			}
			packages, ok := readLock([]byte(c.text))
			if ok != c.reader {
				t.Errorf("%s: secgate's reader accepts = %v, want %v", c.name, ok, c.reader)
			}
			if !c.loaded {
				if oc.report != nil || out.ExitCode != 2 {
					t.Errorf("%s: cargo-audit loaded it (exit %d)", c.name, out.ExitCode)
				}
				continue
			}
			if oc.report == nil {
				t.Errorf("%s: cargo-audit could not load it: %s", c.name, oc.unloadable)
				continue
			}
			if got := oc.report.dependencies(); got != c.deps {
				t.Errorf("%s: cargo-audit counts %d packages, want %d", c.name, got, c.deps)
			}
			// Where the reader accepts a file, it must count what cargo-audit counts.
			if ok && len(packages) != oc.report.dependencies() {
				t.Errorf("%s: secgate's reader counts %d packages, cargo-audit %d", c.name, len(packages), oc.report.dependencies())
			}
		}
	})

	// Sources: only packages from crates.io are compared. The spelling of the address decides.
	t.Run("sources", func(t *testing.T) {
		for source, found := range map[string]bool{
			cratesIO:                                true,
			"":                                      false,
			"sparse+https://index.crates.io/":       false,
			"sparse+https://example.invalid/index/": false,
			"git+https://example.invalid/fork/base64?tag=v0.5.1#0123456789abcdef0123456789abcdef01234567": false,
			"path+file:///somewhere/base64":                  false,
			"registry+https://example.invalid/private-index": false,
			// The same address in other words: some spellings are taken for crates.io …
			"registry+https://GITHUB.com/rust-lang/crates.io-index":      true,
			"registry+HTTPS://github.com/rust-lang/crates.io-index":      true,
			"registry+https://github.com:443/rust-lang/crates.io-index":  true,
			"registry+https://github.com/rust-lang/./crates.io-index":    true,
			"registry+https://github.com/rust-lang/x/../crates.io-index": true,
			"registry+https://github.com/rust-lang/crates.io-index ":     true,
			"registry+ https://github.com/rust-lang/crates.io-index":     true,
			// … and others are not.
			"registry+https://github.com/rust-lang/crates.io-index/":     false,
			"registry+https://github.com/rust-lang/crates.io-index.git":  false,
			"registry+https://github.com/rust-lang/crates.io-index?x=1":  false,
			"registry+https://github.com/rust-lang/crates.io-index#abc":  false,
			"registry+http://github.com/rust-lang/crates.io-index":       false,
			"registry+https://github.com/rust-lang/crates%2Eio-index":    false,
			"registry+https://user@github.com/rust-lang/crates.io-index": false,
			"registry+https://github.com/Rust-Lang/crates.io-index":      false,
			"registry+https://github.com./rust-lang/crates.io-index":     false,
		} {
			entry := canaryVulnPackage + " " + canaryVulnVersion + " -"
			text := lockOf(entry)
			if source != "" {
				text = strings.TrimSuffix(text, "\n") + "\nsource = \"" + source + "\"\n"
			}
			rep, _ := p.report(db, lockFile(t, text), "", false)
			got := rep.hasVulnerability(canaryVulnID, canaryVulnPackage, canaryVulnVersion)
			if got != found {
				t.Errorf("source %q: compared = %v, want %v", source, got, found)
			}
			// What secgate says about the source must not contradict what cargo-audit did.
			switch how := sourceTreatment(source); {
			case how == examined && !got:
				t.Errorf("source %q: secgate takes it for examined, cargo-audit passed it over", source)
			case how == passedOver && got:
				t.Errorf("source %q: secgate takes it for passed over, cargo-audit examined it", source)
			}
		}
	})

	// Names are compared as they are written.
	t.Run("names", func(t *testing.T) {
		rep, exit := p.report(db, lockFile(t, lockOf("Base64 0.5.1", "base_64 0.5.1", "BASE64 0.5.1")), "", false)
		if exit != 0 || len(*rep.Vulnerabilities.List) != 0 {
			t.Errorf("a package under another spelling of the name was matched (exit %d)", exit)
		}
	})

	// Configuration: read from the working directory, else from CARGO_HOME — and from nowhere else.
	t.Run("configuration", func(t *testing.T) {
		ignored := func(rep *report) bool {
			return slices.Equal(rep.Settings.Ignore, []string{canaryVulnID}) && !rep.hasVulnerability(canaryVulnID, canaryVulnPackage, canaryVulnVersion)
		}
		untouched := func(rep *report) bool {
			return len(rep.Settings.filtered()) == 0 && rep.hasVulnerability(canaryVulnID, canaryVulnPackage, canaryVulnVersion)
		}

		// In the working directory: in force.
		if rep, exit := p.report(db, canary, dirWith(t, ".cargo/audit.toml", ignoreCanary), true); exit != 0 || !ignored(rep) {
			t.Errorf(".cargo/audit.toml in the working directory was not read (exit %d)", exit)
		}
		// Beside the lock file, with another working directory: not read.
		beside := dirWith(t, ".cargo/audit.toml", ignoreCanary)
		ptest.WriteFile(t, beside, "Cargo.lock", canaryLock)
		if rep, _ := p.report(db, filepath.Join(beside, "Cargo.lock"), "", false); !untouched(rep) {
			t.Error("a configuration beside the lock file was read")
		}
		// Above the working directory: not read.
		above := dirWith(t, ".cargo/audit.toml", ignoreCanary)
		below := filepath.Join(above, "below")
		if err := os.Mkdir(below, 0o755); err != nil {
			t.Fatal(err)
		}
		if rep, _ := p.report(db, canary, below, false); !untouched(rep) {
			t.Error("a configuration above the working directory was read")
		}
		// Under other names in the working directory: not read.
		other := dirWith(t, "audit.toml", ignoreCanary)
		ptest.WriteFile(t, other, ".cargo/audit.yaml", ignoreCanary)
		ptest.WriteFile(t, other, ".cargo/config.toml", ignoreCanary)
		ptest.WriteFile(t, other, ".cargo-audit.toml", ignoreCanary)
		if rep, _ := p.report(db, canary, other, false); !untouched(rep) {
			t.Error("a file that is not .cargo/audit.toml was read as configuration")
		}
		// In CARGO_HOME: in force when the working directory has none. Hence the empty CARGO_HOME.
		out := p.run("", map[string]string{"CARGO_HOME": dirWith(t, "audit.toml", ignoreCanary)}, arguments(db, canary)...)
		if oc, err := classify(out, canary, rawTail); err != nil || oc.report == nil || !ignored(oc.report) {
			t.Errorf("audit.toml in CARGO_HOME was not read (%v)", err)
		}

		// What it can filter is repeated in the report's settings.
		filters := "[advisories]\nignore = [\"" + canaryVulnID + "\"]\ninformational_warnings = [\"unsound\"]\nseverity_threshold = \"high\"\n\n[target]\narch = [\"x86_64\"]\nos = [\"linux\"]\n"
		rep, exit := p.report(db, canary, dirWith(t, ".cargo/audit.toml", filters), true)
		said := strings.Join(rep.Settings.filtered(), "; ")
		for _, want := range []string{"ignore = " + canaryVulnID, "severity_threshold = high", "target.arch = x86_64", "target.os = linux", "unmaintained, notice"} {
			if !strings.Contains(said, want) {
				t.Errorf("settings %q lack %q", said, want)
			}
		}
		if exit != 0 || len(rep.Warnings) != 0 {
			t.Errorf("exit %d, warnings %v: the configuration hides the canary's two advisories", exit, rep.Warnings)
		}

		// The flags win over the file: another database, fetching, the look-up of withdrawn versions and
		// another output format are all asked for here, and none of it happens.
		contrary := "[database]\npath = '" + emptyDB + "'\nurl = \"https://example.invalid/advisory-db.git\"\nfetch = true\nstale = true\n\n" +
			"[yanked]\nenabled = true\nupdate_index = true\n\n[output]\nformat = \"terminal\"\nquiet = true\nshow_tree = true\n"
		out = p.audit(db, canary, dirWith(t, ".cargo/audit.toml", contrary))
		if len(out.Stderr) != 0 {
			t.Errorf("error output with a contrary configuration: %s", out.Stderr)
		}
		rep, _ = p.report(db, canary, dirWith(t, ".cargo/audit.toml", contrary), true)
		if rep.advisories() != 3 || !untouched(rep) || rep.Database.LastCommit != nil || len(rep.Warnings[kindYanked]) != 0 {
			t.Errorf("a configuration file overrode the command line: %d advisories", rep.advisories())
		}

		// Told to fail on warnings, it marks them and exits 1 without any vulnerability. (This version refuses an
		// [output] table without "quiet".)
		warnOnly := lockFile(t, lockOf(canaryWarnPackage+" "+canaryWarnVersion))
		rep, exit = p.report(db, warnOnly, dirWith(t, ".cargo/audit.toml", "[output]\ndeny = [\"warnings\"]\nquiet = false\n"), true)
		if exit != 1 || !rep.denied() || len(*rep.Vulnerabilities.List) != 0 {
			t.Errorf("deny = warnings: exit %d, denied %v", exit, rep.denied())
		}

		// A file it cannot read stops it: exit 1, no report.
		out = p.audit(db, canary, dirWith(t, ".cargo/audit.toml", "[advisories]\nnonsense = 1\n"))
		if _, err := classify(out, canary, rawTail); out.ExitCode != 1 || len(out.Stdout) != 0 || err == nil || !strings.Contains(string(out.Stderr), "cargo-audit fatal error") {
			t.Errorf("a broken configuration: exit %d, %v\n%s", out.ExitCode, err, out.Stderr)
		}
	})

	// Kinds of advisory: three are reported as warnings; any other kind is dropped without a word, and so is a
	// withdrawn advisory. A version that has the fix is not reported.
	t.Run("kinds of advisory", func(t *testing.T) {
		kinds := databaseDir(t, with(map[string]string{
			"crates/a/RUSTSEC-2099-0011.md": advisoryText("RUSTSEC-2099-0011", "a", "", `informational = "unsound"`),
			"crates/b/RUSTSEC-2099-0012.md": advisoryText("RUSTSEC-2099-0012", "b", "", `informational = "notice"`),
			"crates/c/RUSTSEC-2099-0013.md": advisoryText("RUSTSEC-2099-0013", "c", "", `informational = "unmaintained"`),
			"crates/d/RUSTSEC-2099-0014.md": advisoryText("RUSTSEC-2099-0014", "d", "", `informational = "something-new"`),
			"crates/e/RUSTSEC-2099-0015.md": advisoryText("RUSTSEC-2099-0015", "e", "", `withdrawn = "2021-01-01"`),
			"crates/f/RUSTSEC-2099-0016.md": advisoryText("RUSTSEC-2099-0016", "f", ">= 2.0.0"),
		}))
		lock := lockFile(t, lockOf("a 1.0.0", "b 1.0.0", "c 1.0.0", "d 1.0.0", "e 1.0.0", "f 2.0.0"))
		out := p.audit(kinds, lock, "")
		rep, exit := p.report(kinds, lock, "", false)
		if exit != 0 || len(out.Stderr) != 0 || rep.advisories() != 8 {
			t.Fatalf("exit %d, %d advisories, error output %q", exit, rep.advisories(), out.Stderr)
		}
		if !rep.hasWarning(kindUnsound, "RUSTSEC-2099-0011", "a", "1.0.0") || !rep.hasWarning(kindNotice, "RUSTSEC-2099-0012", "b", "1.0.0") || !rep.hasWarning(kindUnmaintained, "RUSTSEC-2099-0013", "c", "1.0.0") {
			t.Errorf("the three known kinds are not all reported:\n%s", out.Stdout)
		}
		if len(rep.Warnings) != 3 || strings.Contains(string(out.Stdout), "RUSTSEC-2099-0014") {
			t.Errorf("an advisory of an unknown kind is reported now: gap.advisory-kind may no longer be needed\n%s", out.Stdout)
		}
		if strings.Contains(string(out.Stdout), "RUSTSEC-2099-0015") || strings.Contains(string(out.Stdout), "RUSTSEC-2099-0016") {
			t.Errorf("a withdrawn advisory or one for a fixed version is reported:\n%s", out.Stdout)
		}
		// secgate's own reading of the files agrees on which advisory is left out.
		for name, wantLeftOut := range map[string]bool{"crates/a/RUSTSEC-2099-0011.md": false, "crates/d/RUSTSEC-2099-0014.md": true, "crates/e/RUSTSEC-2099-0015.md": false} {
			data, err := os.ReadFile(filepath.Join(kinds, filepath.FromSlash(name)))
			if err != nil {
				t.Fatal(err)
			}
			if got := readAdvisoryMeta(data).unreported(); got != wantLeftOut {
				t.Errorf("%s: unreported() = %v, want %v", name, got, wantLeftOut)
			}
		}
	})

	// What it counts and what it skips in a database.
	t.Run("database files", func(t *testing.T) {
		extra := databaseDir(t, with(map[string]string{
			"crates/draft/RUSTSEC-0000-0000.md":   advisoryText("RUSTSEC-0000-0000", "draft", ""),
			"crates/base64/.hidden.md":            "skipped: the name starts with a dot\n",
			"crates/README.md":                    "skipped: a file directly in the collection\n",
			"rust/std/CVE-2099-0001.md":           advisoryText("CVE-2099-0001", "std", ""),
			"crates/literal/RUSTSEC-2099-0021.md": strings.Replace(advisoryText("RUSTSEC-2099-0021", "literal", ""), `id = "RUSTSEC-2099-0021"`, `id = 'RUSTSEC-2099-0021'`, 1),
			"README.md":                           "not part of the database\n",
		}))
		// Two for the canary, the toolchain's one, and the one whose id is written in single quotes; the draft
		// is read and not counted.
		lock := lockFile(t, lockOf("std 1.0.0", "draft 1.0.0", "literal 1.0.0"))
		rep, exit := p.report(extra, lock, "", false)
		if rep.advisories() != 4 {
			t.Errorf("%d advisories, want 4", rep.advisories())
		}
		// The advisories of the "rust" collection are never compared with a lock file, and a draft is not
		// reported.
		if exit != 1 || !rep.hasVulnerability("RUSTSEC-2099-0021", "literal", "1.0.0") || len(*rep.Vulnerabilities.List) != 1 {
			t.Errorf("exit %d, vulnerabilities %+v", exit, *rep.Vulnerabilities.List)
		}
		// The same advisory in the "crates" collection is compared: the control.
		moved := databaseDir(t, with(map[string]string{"crates/std/RUSTSEC-2099-0022.md": advisoryText("RUSTSEC-2099-0022", "std", "")}))
		if rep, _ := p.report(moved, lock, "", false); !rep.hasVulnerability("RUSTSEC-2099-0022", "std", "1.0.0") {
			t.Error("the control failed: an advisory for std in the crates collection is not reported")
		}

		// One file it cannot take makes the whole database fail.
		for name, files := range map[string]map[string]string{
			"a file that is no advisory":     {"crates/left/notes.md": "notes\n"},
			"a file with another extension":  {"crates/left/RUSTSEC-2099-0001.txt": advisoryText("RUSTSEC-2099-0001", "left", "")},
			"an advisory in another folder":  {"crates/right/RUSTSEC-2099-0001.md": advisoryText("RUSTSEC-2099-0001", "left", "")},
			"a file named after another id":  {"crates/left/RUSTSEC-2099-0002.md": advisoryText("RUSTSEC-2099-0001", "left", "")},
			"the same id twice":              {"crates/left/RUSTSEC-2017-0004.md": advisoryText("RUSTSEC-2017-0004", "left", "")},
			"a folder in a package's folder": {"crates/left/more/RUSTSEC-2099-0001.md": advisoryText("RUSTSEC-2099-0001", "left", "")},
		} {
			out := p.audit(databaseDir(t, with(files)), canary, "")
			if _, err := classify(out, canary, rawTail); out.ExitCode != 1 || len(out.Stdout) != 0 || err == nil {
				t.Errorf("%s: exit %d, standard output %q; want the database refused", name, out.ExitCode, out.Stdout)
			}
		}
	})

	// An advisory about this very version of cargo-audit: printed after the report and announced on the error
	// output; the exit code does not change.
	t.Run("advisories about cargo-audit itself", func(t *testing.T) {
		self := databaseDir(t, with(map[string]string{
			"crates/cargo-audit/RUSTSEC-2099-0031.md": advisoryText("RUSTSEC-2099-0031", "cargo-audit", ">= 99.0.0", cvssCritical),
		}))
		for lock, want := range map[string]int{harmless: 0, canary: 1} {
			out := p.audit(self, lock, "")
			oc, err := classify(out, lock, rawTail)
			if err != nil || out.ExitCode != want || !slices.Equal(oc.self, []string{"RUSTSEC-2099-0031"}) {
				t.Fatalf("exit %d (want %d), %v, self %v\n%s\n%s", out.ExitCode, want, err, oc, out.Stdout, out.Stderr)
			}
			if err := oc.agree(out.ExitCode, false); err != nil {
				t.Error(err)
			}
			if !strings.Contains(string(out.Stderr), selfAdvisoryMessage) || bytes.Count(out.Stdout, []byte("\n")) < 5 {
				t.Errorf("the announcement changed:\n%s\n%s", out.Stdout, out.Stderr)
			}
		}
	})

	// Without --file it looks for a lock file itself and, finding only a manifest, runs cargo to make one.
	// Sealed, it cannot — and the provider always gives --file.
	t.Run("no lock file named", func(t *testing.T) {
		dir := dirWith(t, "Cargo.toml", "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n")
		ptest.WriteFile(t, dir, "src/main.rs", "fn main() {}\n")
		out := p.run(dir, nil, "audit", "--db", db, "--no-fetch", "--no-yanked", "--json", "--color", "never")
		if out.ExitCode == 0 || len(bytes.TrimSpace(out.Stdout)) != 0 || !strings.Contains(string(out.Stderr), "couldn't run `cargo update --workspace`") {
			t.Errorf("exit %d, standard output %q, error output %q", out.ExitCode, out.Stdout, out.Stderr)
		}
		if _, err := os.Stat(filepath.Join(dir, "Cargo.lock")); err == nil {
			t.Error("a lock file was generated: a program was started although PATH is empty")
		}
	})

	// The network: with --no-fetch and --no-yanked it opens no connection. A local listener stands in for the
	// proxy and counts; the control shows that the listener would have noticed.
	t.Run("network", func(t *testing.T) {
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer listener.Close()
		var connections atomic.Int32
		go func() {
			for {
				conn, err := listener.Accept()
				if err != nil {
					return
				}
				connections.Add(1)
				conn.Close()
			}
		}()
		proxy := map[string]string{}
		for _, name := range []string{"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"} {
			proxy[name] = "http://" + listener.Addr().String()
		}

		out := p.run("", proxy, arguments(db, canary)...)
		if n := connections.Load(); n != 0 || out.ExitCode != 1 {
			t.Errorf("as the provider runs it: %d connections, exit %d", n, out.ExitCode)
		}
		// With --no-fetch the look-up of withdrawn versions does not go online either: it reads the index cache
		// in CARGO_HOME, finds nothing there and says nothing — not even about a version that was withdrawn
		// (smallvec 0.6.9: testdata/fetched-with-yanked.json shows cargo-audit saying so when it may go online).
		withdrawn := lockFile(t, lockOf("smallvec 0.6.9"))
		withoutNoYanked := slices.DeleteFunc(arguments(db, withdrawn), func(a string) bool { return a == "--no-yanked" })
		out = p.run("", proxy, withoutNoYanked...)
		oc, err := classify(out, withdrawn, rawTail)
		if connections.Load() != 0 || err != nil || oc.report == nil || out.ExitCode != 0 || len(oc.report.Warnings) != 0 || len(out.Stderr) != 0 {
			t.Errorf("without --no-yanked: %d connections, exit %d, %v\n%s\n%s", connections.Load(), out.ExitCode, err, out.Stdout, out.Stderr)
		}
		// The control: allowed to fetch, it goes for the database at once — through the proxy.
		fetching := []string{"audit", "--db", filepath.Join(t.TempDir(), "db"), "--no-yanked", "--json", "--color", "never", "--file", canary}
		out = p.run("", proxy, fetching...)
		if n := connections.Load(); n == 0 || out.ExitCode != 1 || len(out.Stdout) != 0 {
			t.Errorf("the control: %d connections, exit %d; the listener does not see what cargo-audit does", n, out.ExitCode)
		}
		// And a configuration file can send that fetch anywhere, when --no-fetch is not given. (This version
		// refuses a [database] table without "stale".)
		before := connections.Load()
		elsewhere := dirWith(t, ".cargo/audit.toml", "[database]\nurl = \"https://example.invalid/advisory-db.git\"\nstale = false\n")
		out = p.run(elsewhere, proxy, "audit", "--db", filepath.Join(t.TempDir(), "db"), "--no-yanked", "--json", "--color", "never", "--file", canary)
		if connections.Load() == before || !strings.Contains(string(out.Stderr), "example.invalid") {
			t.Errorf("a configured address was not used for fetching: exit %d, %d connections before, %d after\n%s\n%s", out.ExitCode, before, connections.Load(), out.Stdout, out.Stderr)
		}
	})
}
