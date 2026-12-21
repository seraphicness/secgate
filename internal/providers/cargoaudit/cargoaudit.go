// Package cargoaudit compares the Rust packages pinned in Cargo.lock files with the RustSec advisory database,
// using cargo-audit: packages with a published vulnerability, and packages that are unsound, no longer
// maintained or the subject of a security notice.
//
// What about cargo-audit shapes this provider. Every point was verified against the pinned version (0.23.0) —
// by reading its source (named in brackets) and by running it, unless one of the two is named alone — and
// TestPinnedBehaviour repeats the runs, so that a new version that behaves differently is noticed:
//
//   - It takes orders from the directory it runs in. ".cargo/audit.toml" there — and otherwise "audit.toml" in
//     CARGO_HOME — can ignore advisories by id, hide whole kinds of advisory, set a severity threshold, restrict
//     the scan to a target platform, name another database and turn warnings into failures [cargo-audit:
//     config.rs, commands.rs]. Only the working directory counts: a file beside the lock file named with --file
//     is not read, and no parent directory is searched. So cargo-audit never runs in the tree. It runs in an
//     empty directory of secgate's own, with an empty CARGO_HOME, on a private copy of each lock file. The
//     report repeats the settings that were in force; a run without configuration whose report shows anything
//     but the defaults is an error.
//   - It starts programs and uses the network of its own accord. Without --file it runs "cargo update" when it
//     finds a Cargo.toml and no lock file [lockfile.rs]; without --no-fetch it clones the database from GitHub,
//     or from the address a configuration file names [auditor.rs]. Here --file and --no-fetch are always
//     given — they win over a configuration file — and the process is sealed (toolchain.Sealed). Run that way
//     it opens no connection (a local listener stood in for its proxy) and needs neither git nor cargo.
//   - It also checks whether a pinned version was withdrawn by its author ("yanked"), unless told not to. It
//     asks the crates.io index for that when it may fetch; with --no-fetch it reads only the index cache in
//     CARGO_HOME [auditor.rs] — which is empty here, so the check would find nothing and say nothing (run: a
//     withdrawn version is not reported, and no word about the check having had nothing to go on). It is
//     switched off with --no-yanked, so that what is not examined is at least said plainly (see below).
//   - With --no-fetch it reads the database as plain files, <db>/crates/<package>/<id>.md and <db>/rust/…
//     [rustsec: database.rs, database/entries.rs]: no Git repository is needed, and nothing is checked about
//     its age. One damaged file makes the whole database fail (exit code 1) — but an empty "crates" folder is a
//     valid database without advisories, and every lock file is then clean. secgate fetches the database itself
//     (database.go) and proves it with a canary: a generated lock file naming two packages whose advisories have
//     stood for years must come back with exactly those, cargo-audit must report having loaded as many
//     advisories as there are files, and every later run must report the same number.
//   - Its exit code alone says little: 0 is "no vulnerability"; 1 is "vulnerability found", but also "a warning
//     that a configuration file declared fatal" and "the database or the configuration could not be loaded";
//     2 is "the lock file could not be loaded", but also "wrong arguments" [commands/audit.rs, auditor.rs].
//     What counts is the report — one line of JSON on standard output — and that it agrees with the exit code
//     (report.go). A lock file cargo-audit cannot load becomes a gap for that file; the other lock files are
//     still examined.
//   - A lock file without any package — an empty file — is clean to it (run only). Reported as a gap.
//   - It compares only packages from crates.io and passes over all others without a word: a package without a
//     source (a crate of the project, a path dependency, a vendored copy), one from a Git repository or from
//     another registry, and even one written with the sparse address of crates.io itself [rustsec: database.rs
//     query_vulnerabilities, database/query.rs; cargo-lock: package/source.rs]. Its report gives only the
//     number of packages in the file. So secgate lists the packages itself (lockfile.go) and reports a gap for
//     each one passed over for whose name the database holds an advisory. The address is compared after
//     normalisation as a URL: some other spellings of the crates.io address count as crates.io and some do not
//     (run only). secgate does not copy those rules; where the address is not written the way Cargo writes it,
//     the gap says that secgate cannot tell whether the package was compared. Names are compared as written.
//   - Besides vulnerabilities it knows three kinds of advisory — unmaintained, unsound, notice — and drops an
//     advisory of any other kind without a word, as it drops advisories that were withdrawn [rustsec:
//     report.rs find_warnings, database/query.rs]. secgate reads the kind from the advisory files (extract.go)
//     and reports a gap for a package that has an advisory of a kind cargo-audit does not report.
//   - When the database holds an advisory about this very version of cargo-audit, it prints that after the
//     report and on the error output, and otherwise carries on [presenter.rs]. That is noted in the result.
//
// The database is not fetched by cargo-audit. Its own update is a Git clone (some 50 MB) made by a process
// that must be allowed onto the network, and it reads the Git configuration of the machine, the part only an
// installed git knows included [rustsec: repository/git/repository.rs; source only]. secgate downloads GitHub's
// archive of the same repository instead (well under 1 MB) with the toolchain's own fetch, takes the advisory
// files out of it into a directory of the run, and keeps the archive that last worked in the cache
// (database.go, extract.go). cargo-audit then only ever reads files. What its own update refuses — a database
// unchanged for more than 90 days [rustsec: repository/git/commit.rs] — is refused here too.
//
// Severity. RustSec gives a CVSS vector for about half of its vulnerabilities (counted in December 2026: a
// version 3 vector for 43 in 100, only a version 4.0 vector for 10, none for 47). A vector of version 3.0, 3.1
// or 4.0 is scored: the base score, by the rules of its version (core.CVSSBaseScore). A vulnerability without
// a usable score is "high": nobody rated it, which is not the same as harmless. The other kinds, when they carry no score: "unsound" is medium (a real defect — safe code can
// cause undefined behaviour — whose reach depends on how the package is used); "notice" is medium (a security
// statement of unknown weight); "unmaintained" is low (no defect is claimed; the risk is that the next one
// will not be fixed).
//
// With policy.suppressions: honor, the ".cargo/audit.toml" that lies beside a lock file takes effect for that
// lock file — the file cargo-audit would read if it were run there. It is copied into an otherwise empty
// directory; the flags above still hold, so it can filter what is reported but cannot change the database,
// reach the network or start a program. What it filtered is noted in the result. A file cargo-audit refuses
// (0.23.0 refuses, for one, an [output] table without "quiet") cannot stop the examination: the lock file is
// then examined without it, and the result says so.
//
// What a result repeats of a lock file. A lock file is the tree's own text, and the address of a Git repository
// or of a registry in it can carry a credential — a user and a password before the host, a token in the query
// (run: the pinned cargo-audit loads a lock file with such an address without a word). A gap therefore names a
// package and where it comes from — the kind of source, the scheme, the host and the path — and nothing else
// of its address (shownSource). Of cargo-audit's reason for not loading a file one short line is kept, without
// the excerpt of the file that it prints beside it (loadFailure).
//
// The two checks and a gap. A lock file or a package that was not examined is filed once, under sca.vuln. It
// was not examined for sca.health either, whose outcome is worked out from the findings filed under it alone;
// a result with such a gap says so in a note.
//
// What this provider does not examine. Where it can tell for a given file it reports a gap; the rest is pinned
// down by TestKnownGaps:
//
//   - versions withdrawn by their author ("yanked"): to know, cargo-audit must ask crates.io about the packages
//     of the lock file — a look-up over the network, steered by the examined tree, which a sealed scan does not
//     make. Switched off with --no-yanked;
//   - a copy of a vulnerable package under another name, in the tree or in a Git repository: a passed-over
//     package is only reported when the database knows its name;
//   - the Rust toolchain itself: the advisories of the "rust" collection (std, cargo, rustdoc) are never
//     compared with anything;
//   - dependencies declared without a lock file — a Cargo.toml on its own (the "lockfile" check);
//   - a Cargo.lock that is a symbolic link: links are not followed when the tree is walked;
//   - lock files outside the examined scope: excluded in the configuration, or lying in a folder that tools
//     fill and Git does not track (target/package, for one).
//
// A lock file is taken at its word: that the code which gets built is the code the lock file names is not
// this provider's question.
package cargoaudit

import (
	"context"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/seraphicness/secgate/internal/checks"
	"github.com/seraphicness/secgate/internal/config"
	"github.com/seraphicness/secgate/internal/core"
	"github.com/seraphicness/secgate/internal/engine"
	"github.com/seraphicness/secgate/internal/toolchain"
)

// ID is the provider's name in configuration and results.
const ID = "cargo-audit"

// toolName is the name of cargo-audit in the pin list.
const toolName = "cargo-audit"

// lockName is the name of Cargo's lock file.
const lockName = "Cargo.lock"

// treeConfig is where cargo-audit, run beside a lock file, reads its configuration from.
const treeConfig = ".cargo/audit.toml"

// maxReportBytes bounds the report kept in memory. A report cut short is an error, not a short report.
const maxReportBytes = 64 << 20

type provider struct{}

// New returns the provider.
func New() engine.Provider { return provider{} }

func (provider) Info() engine.ProviderInfo {
	return engine.ProviderInfo{
		ID:      ID,
		Title:   "cargo-audit — Rust 의존성의 알려진 취약점과 관리 상태 (RustSec)",
		Stage:   core.StageSource,
		Checks:  []engine.CheckSpec{checks.SCAVuln, checks.SCAHealth},
		Timeout: 20 * time.Minute,
	}
}

// settings are the keys under providers.cargo-audit besides the common ones. Anything else written there is an
// error.
type settings struct {
	// MaxDBAge is how long the advisory database of an earlier run may be used when a new one cannot be
	// fetched (default: DefaultMaxDBAge).
	MaxDBAge config.Duration `yaml:"maxDbAge"`
}

// lockFiles lists the lock files in scope: every file of the tree that is called Cargo.lock, wherever it lies.
// The letter case is not held against a file: on a file system that does not tell cases apart (Windows, macOS)
// Cargo reads a "cargo.lock" as its lock file all the same.
func lockFiles(env *engine.Env) ([]string, error) {
	var out []string
	err := env.Walk(func(rel string, _ fs.DirEntry) error {
		if strings.EqualFold(path.Base(rel), lockName) {
			out = append(out, rel)
		}
		return nil
	})
	return out, err
}

func (provider) Applicable(_ context.Context, env *engine.Env) (bool, string, error) {
	locks, err := lockFiles(env)
	if err != nil {
		return false, "", err
	}
	if len(locks) == 0 {
		return false, "Cargo.lock 파일이 없어서 확인할 Rust 의존성 목록이 없어요", nil
	}
	return true, "", nil
}

func (provider) Run(ctx context.Context, env *engine.Env) (*core.Result, error) {
	res := core.NewResult(ID, core.StageSource)
	var cfg settings
	if err := env.Decode(&cfg); err != nil {
		return res, err
	}
	locks, err := lockFiles(env)
	if err != nil {
		return res, err
	}
	tool, err := env.Tools.Binary(ctx, toolName)
	if err != nil {
		return res, err
	}
	res.Tool = &core.ToolInfo{Name: toolName, Version: tool.Version, Digest: "sha256:" + tool.SHA256}

	s := &scan{env: env, res: res, tool: tool, honor: env.HonorSuppressions()}
	if err := s.setUp(); err != nil {
		return res, err
	}
	if err := s.prepare(ctx, cfg.MaxDBAge.Std()); err != nil {
		return res, err
	}
	res.Stats = map[string]any{"db": s.db.stats(), "lockFiles": len(locks)}
	if s.db.stale != "" {
		res.Note("권고 DB를 새로 받지 못해서 캐시에 있던 것(%s 에 받은 DB)으로 검사했어요. 받지 못한 이유: %s",
			s.db.refreshedAt.UTC().Format("2006-01-02 15:04 UTC"), s.db.stale)
	}
	if s.db.unsaved != "" {
		res.Note("받은 권고 DB를 캐시에 저장하지 못했어요 (%s). 이번 검사에는 영향이 없지만, 다음에 새로 받지 못하면 대신 쓸 DB가 없어요.", s.db.unsaved)
	}
	if len(s.self) > 0 {
		res.Note("권고 DB에 secgate 가 쓰는 cargo-audit %s 자신에 대한 권고가 있어요: %s. 이번 검사 결과는 그대로 유효하지만, secgate 가 고정해 둔 cargo-audit 버전을 올려야 해요.",
			tool.Version, strings.Join(s.self, ", "))
	}

	// Every lock file is examined, also after one of them failed: what the others hold is reported either way.
	var failed []error
	for n, rel := range locks {
		if err := s.examine(ctx, n, rel); err != nil {
			if ctx.Err() != nil {
				return res, err
			}
			failed = append(failed, fmt.Errorf("%s: %w", rel, err))
		}
	}
	res.Stats["packages"] = s.packages
	s.noteUnexamined()
	switch len(failed) {
	case 0:
		return res, nil
	case 1:
		return res, failed[0]
	default:
		return res, fmt.Errorf("잠금 파일 %d개의 검사 결과를 믿을 수 없어요. 그 가운데 첫 번째 — %w", len(failed), failed[0])
	}
}

// scan is one run of the provider.
type scan struct {
	env  *engine.Env
	res  *core.Result
	tool *toolchain.Tool
	// honor says whether the configuration the tree keeps for cargo-audit may take effect.
	honor bool
	// sealed is the environment of every run of cargo-audit; neutral, the empty directory it runs in.
	sealed  map[string]string
	neutral string
	db      *database
	// self lists the advisories the database holds about the pinned cargo-audit itself.
	self []string
	// packages counts the packages of the lock files that were examined.
	packages int
}

// noteUnexamined says what the gaps of this result mean for the check they are not filed under. A lock file or
// a package that was not examined is reported once, under sca.vuln. It was not examined for advisories about
// the state of a package either, and the outcome of sca.health — which is worked out from the findings filed
// under it — must not be read as an answer for it.
func (s *scan) noteUnexamined() {
	n := 0
	for i := range s.res.Findings {
		if f := &s.res.Findings[i]; f.Kind == core.KindGap && f.Check == checks.SCAVuln.ID {
			n++
		}
	}
	if n > 0 {
		s.res.Note("확인하지 못한 잠금 파일·패키지가 %d건 있어요 (%s 아래의 gap 항목). 거기 적힌 파일과 패키지는 관리 상태에 대한 권고(%s)도 확인되지 않았어요. %s 가 통과로 나와도 그 부분까지 확인됐다는 뜻은 아니에요.",
			n, checks.SCAVuln.ID, checks.SCAHealth.ID, checks.SCAHealth.ID)
	}
}

// setUp creates what every run of cargo-audit shares: an empty directory to run in and an environment that
// leads nowhere.
func (s *scan) setUp() error {
	sealed, err := s.env.Tools.Sealed()
	if err != nil {
		return err
	}
	s.neutral = filepath.Join(s.env.WorkDir, "empty")
	home := filepath.Join(s.env.WorkDir, "cargo-home")
	for _, dir := range []string{s.neutral, home} {
		if err := os.Mkdir(dir, 0o700); err != nil {
			return err
		}
	}
	// cargo-audit falls back on "audit.toml" in CARGO_HOME. The toolchain already gives it a throw-away home;
	// this one is, in addition, known to be empty for this run.
	sealed["CARGO_HOME"] = home
	s.sealed = sealed
	return nil
}

// arguments builds the cargo-audit command line. Each flag wins over what a configuration file says about the
// same thing.
func arguments(db, lock string) []string {
	return []string{
		"audit",
		"--db", db, // the database prepared for this run, and no other
		"--no-fetch",  // no network: the database is read as it lies there
		"--no-yanked", // no look-up of the lock file's packages in the crates.io index
		"--json",      // the whole report on standard output
		"--color", "never",
		"--file", lock, // this lock file; without it cargo-audit may start cargo to make one
	}
}

// audit runs cargo-audit on one lock file, in dir.
func (s *scan) audit(ctx context.Context, db, lock, dir string) (*toolchain.Output, error) {
	return s.env.Tools.Run(ctx, s.tool, toolchain.Cmd{
		Args:      arguments(db, lock),
		Dir:       dir,
		Env:       s.sealed,
		MaxStdout: maxReportBytes,
	})
}

// tail shortens cargo-audit's error output for a message, naming the lock file the way the reader knows it
// instead of by the path of its private copy. Other paths below the directory of this run are shortened too:
// the directory is gone when the message is read, and where it lay says nothing about the problem.
func (s *scan) tail(lock, name string) func([]byte) string {
	return func(output []byte) string {
		text := strings.ReplaceAll(s.env.Tools.Tail(output, 12), lock, name)
		return strings.ReplaceAll(text, s.env.WorkDir, "(작업 폴더)")
	}
}

// The canary: two package versions whose advisories have been in the database for years — a vulnerability
// (base64, filed in 2017) and a package declared unmaintained (rust-crypto, filed in 2016).
const (
	canaryVulnID, canaryVulnPackage, canaryVulnVersion = "RUSTSEC-2017-0004", "base64", "0.5.1"
	canaryWarnID, canaryWarnPackage, canaryWarnVersion = "RUSTSEC-2016-0005", "rust-crypto", "0.2.36"
)

const canaryLock = `# Written by secgate; not part of the examined tree. The two packages below have advisories that have been in
# the RustSec database for years. A scan that does not report them did not work.
version = 3

[[package]]
name = "` + canaryVulnPackage + `"
version = "` + canaryVulnVersion + `"
source = "` + cratesIO + `"

[[package]]
name = "` + canaryWarnPackage + `"
version = "` + canaryWarnVersion + `"
source = "` + cratesIO + `"
`

// canary proves that cargo-audit, run exactly as for a lock file of the tree, reads the database and finds
// what is known to be in it. It returns the number of advisories cargo-audit loaded.
func (s *scan) canary(ctx context.Context, db *database) (int, error) {
	dir := db.dir + "-canary"
	if err := os.Mkdir(dir, 0o700); err != nil {
		return 0, err
	}
	lock := filepath.Join(dir, lockName)
	if err := os.WriteFile(lock, []byte(canaryLock), 0o600); err != nil {
		return 0, err
	}
	out, err := s.audit(ctx, db.dir, lock, s.neutral)
	if err != nil {
		return 0, err
	}
	oc, err := classify(out, lock, s.tail(lock, "확인용 잠금 파일"))
	if err != nil {
		return 0, fmt.Errorf("권고 DB를 확인하는 검사가 실패했어요: %w", err)
	}
	if oc.report == nil {
		return 0, fmt.Errorf("cargo-audit 가 secgate 가 만든 확인용 잠금 파일을 읽지 못했어요 (%s). 검사가 동작하지 않는다는 뜻이에요", oc.unloadable)
	}
	if err := oc.agree(out.ExitCode, false); err != nil {
		return 0, fmt.Errorf("권고 DB를 확인하는 검사가 실패했어요: %w", err)
	}
	rep := oc.report
	lo, hi := db.index.countRange()
	switch {
	case rep.dependencies() != 2:
		return 0, fmt.Errorf("cargo-audit 가 확인용 잠금 파일의 패키지 2개를 %d개로 읽었어요. 검사가 동작하지 않는다는 뜻이에요", rep.dependencies())
	case !rep.hasVulnerability(canaryVulnID, canaryVulnPackage, canaryVulnVersion):
		return 0, fmt.Errorf("cargo-audit 가 확인용으로 넣어 둔 패키지(%s %s)의 알려진 취약점 %s 를 보고하지 않았어요. 권고 DB를 제대로 읽지 못했다는 뜻이라 결과를 통과로 볼 수 없어요",
			canaryVulnPackage, canaryVulnVersion, canaryVulnID)
	case !rep.hasWarning(kindUnmaintained, canaryWarnID, canaryWarnPackage, canaryWarnVersion):
		return 0, fmt.Errorf("cargo-audit 가 확인용으로 넣어 둔 패키지(%s %s)의 권고 %s 를 보고하지 않았어요. 취약점이 아닌 권고가 검사되지 않는다는 뜻이라 결과를 통과로 볼 수 없어요",
			canaryWarnPackage, canaryWarnVersion, canaryWarnID)
	case rep.advisories() < lo || rep.advisories() > hi:
		return 0, fmt.Errorf("cargo-audit 가 읽은 권고는 %d개인데 권고 DB에는 %d개가 있어요. DB를 온전히 읽지 못했다는 뜻이라 결과를 통과로 볼 수 없어요", rep.advisories(), hi)
	}
	s.self = oc.self
	return rep.advisories(), nil
}

// examine scans one lock file of the tree and records what cargo-audit found and what it left open. An error
// means the answer for this file cannot be trusted.
func (s *scan) examine(ctx context.Context, n int, rel string) error {
	// The file is read through the confined root of the tree and handed to cargo-audit from a directory of
	// its own: cargo-audit sees the bytes of this file and nothing else of the tree.
	data, err := s.env.ReadFile(rel)
	if err != nil {
		s.res.Add(unreadableGap(rel, err))
		return nil
	}
	dir := filepath.Join(s.env.WorkDir, "lock-"+strconv.Itoa(n))
	if err := os.Mkdir(dir, 0o700); err != nil {
		return err
	}
	lock := filepath.Join(dir, lockName)
	if err := os.WriteFile(lock, data, 0o600); err != nil {
		return err
	}
	tail := s.tail(lock, rel)

	cwd, configured := s.neutral, ""
	if s.honor {
		if cwd, configured, err = s.honoured(n, rel); err != nil {
			return err
		}
	}
	out, err := s.audit(ctx, s.db.dir, lock, cwd)
	if err != nil {
		return err
	}
	oc, err := classify(out, lock, tail)
	if err != nil && configured != "" {
		// cargo-audit does not run at all with a configuration file it cannot read. The tree must not be able
		// to stop its own examination that way: the lock file is examined without the configuration.
		refused := err
		if out, err = s.audit(ctx, s.db.dir, lock, s.neutral); err != nil {
			return err
		}
		if oc, err = classify(out, lock, tail); err == nil {
			s.res.Note("%s 를 인정하려 했지만(policy.suppressions: honor) cargo-audit 가 그 설정으로는 실행되지 않아서, 설정 없이 검사했어요: %v", configured, refused)
			configured = ""
		}
	}
	if err != nil {
		return err
	}
	if oc.report == nil {
		s.res.Add(unloadableGap(rel, oc.unloadable))
		return nil
	}
	// What cargo-audit found is reported in any case; whether the examination counts is decided after.
	rep := oc.report
	s.res.Add(findings(rel, rep)...)
	if err := oc.agree(out.ExitCode, configured != ""); err != nil {
		return err
	}
	if rep.advisories() != s.db.advisories {
		return fmt.Errorf("cargo-audit 가 이번에는 권고를 %d개 읽었어요 (권고 DB를 확인할 때는 %d개). DB를 온전히 읽지 못했을 수 있어 결과를 통과로 볼 수 없어요", rep.advisories(), s.db.advisories)
	}
	if configured != "" {
		if left := rep.Settings.filtered(); len(left) > 0 {
			s.res.Note("%s 를 인정했어요 (policy.suppressions: honor). 이 설정에 걸리는 권고는 결과에 나오지 않아요: %s", configured, strings.Join(left, "; "))
		}
	}
	s.packages += rep.dependencies()

	// What the report does not say: which packages cargo-audit passed over.
	if rep.dependencies() == 0 {
		s.res.Add(emptyGap(rel))
		return nil
	}
	packages, ok := readLock(data)
	switch {
	case !ok:
		s.res.Add(unverifiedGap(rel, "Cargo 가 쓰는 형식과 달라서"))
	case len(packages) != rep.dependencies():
		s.res.Add(unverifiedGap(rel, fmt.Sprintf("secgate 가 센 패키지 수(%d개)와 cargo-audit 가 센 수(%d개)가 달라서", len(packages), rep.dependencies())))
	default:
		s.res.Add(packageGaps(rel, packages, s.db.index)...)
	}
	return nil
}

// honoured prepares the directory cargo-audit runs in when the tree's own configuration is to be honoured: an
// otherwise empty directory holding a copy of the ".cargo/audit.toml" that lies beside the lock file. Without
// such a file it is the neutral directory. configured names the file that is in effect.
func (s *scan) honoured(n int, rel string) (dir, configured string, err error) {
	name := path.Join(path.Dir(rel), treeConfig)
	if !s.env.Exists(name) {
		return s.neutral, "", nil
	}
	data, err := s.env.ReadFile(name)
	if err != nil {
		s.res.Note("%s 를 인정하려 했지만(policy.suppressions: honor) 읽지 못해서, 설정 없이 검사했어요: %v", name, err)
		return s.neutral, "", nil
	}
	dir = filepath.Join(s.env.WorkDir, "honour-"+strconv.Itoa(n))
	if err := os.MkdirAll(filepath.Join(dir, ".cargo"), 0o700); err != nil {
		return "", "", err
	}
	if err := os.WriteFile(filepath.Join(dir, filepath.FromSlash(treeConfig)), data, 0o600); err != nil {
		return "", "", err
	}
	return dir, name, nil
}
