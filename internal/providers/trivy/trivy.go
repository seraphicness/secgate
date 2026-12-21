// Package trivy examines the files of the tree as they are now, with Trivy: dependencies with published
// vulnerabilities, credentials, and infrastructure and container build files that set up something insecure.
//
// What about Trivy shapes this provider — every point verified against the pinned version, by experiment and by
// reading its source:
//
//   - It takes orders from the tree it examines. ".trivyignore", "trivy.yaml" and "trivy-secret.yaml" in the
//     directory it runs in switch findings off, and so do comments ("#trivy:ignore:…") inside Terraform,
//     CloudFormation, Dockerfile and Helm files. The comments cannot be switched off, and what they hide is
//     reported neither as failed nor as passed. So Trivy runs in an empty directory, every file that could
//     configure it is named on the command line, and — unless suppressions are honoured — the configuration
//     files are examined a second time in a private copy in which every such comment has lost its effect
//     (mirror.go).
//   - It leaves things out without saying so: a lock file it cannot parse, a file it may not open, a folder
//     called "dev", "proc" or "sys" at the top of what it scans, a file with a control character among its first
//     300 bytes (the secret scan), a Helm chart it cannot render, a package whose version it cannot compare.
//     None of these is an error and the report does not mention them. Every scan is therefore held against
//     secgate's own list of what is in the tree (inventory.go), and what Trivy did not examine becomes a finding
//     of the kind "gap".
//   - It goes where the files it reads send it: out of the tree, and onto the network. No option of Trivy
//     switches that off, so each way is closed here, and what closing it costs is reported.
//     The source of a Terraform module is fetched — over HTTP, from a bucket, with git. Every scan of the tree
//     is cut off from the network and from other programs (toolchain.Sealed), but a program written in Go
//     uses no proxy for an address of the machine it runs on. So a file stands where Trivy would make the
//     folder it downloads into, and it gives up on the module before it opens a connection (shutIn,
//     "gap.terraform-module").
//     A Terraform module named by a relative path is read wherever the path leads, also above the scanned
//     folder, and so is one that Terraform's own list of downloaded modules places there; below a folder that
//     is scanned by itself (the "dev" of the point above) a link is followed out of the tree as well. Only
//     Trivy's debug log names the folders it read modules from. A run that read one outside the tree is
//     thrown away whole, report and log, and the folder is scanned again without Terraform: what is kept is
//     that it happened, and the name of the module ("gap.terraform-outside").
//     The readers for dependencies run in every scan of a folder, whatever the scan is for, and two of them
//     leave the tree. A pom.xml is followed to the modules and the parent it names and into a local Maven
//     repository, and what is found there is reported as the pom.xml's own. A conda environment file names a
//     folder that is then opened — any folder of the machine or, on Windows, of another machine, which is
//     handed the user's login on the way. No scan reads these files as lists of dependencies (leftOut in
//     scan.go); each is reported as not examined ("gap.maven-unexamined", "gap.conda-unexamined").
//     The scanner for Ansible reads whatever a playbook names, at any path of the machine. It is off
//     (misconfigScanners).
//   - It reads the values of an option that takes a list as a line of CSV. A comma in the path of the scanned
//     folder parts a pattern for files to skip in two, and Trivy reads those files without a word
//     (listValue).
//   - A scan that did not work looks like a scan that found nothing: a --secret-config that does not exist is
//     replaced by the built-in rules without a word, a database without entries matches nothing. Before each
//     kind of scan, a small planted tree must yield exactly what was planted in it (canary.go).
//   - Its warnings are the only trace of much that it leaves out. Every warning and error the pinned version
//     can log during these scans has a meaning assigned (scan.go); one that has none fails the run or becomes
//     a gap, never "all examined".
//   - It is careful by default where a gate must be thorough: a requirement such as "requests>=2.19" is not
//     examined at all, and neither is the Go toolchain a go.mod asks for. The vulnerability scan therefore runs
//     with --detection-priority comprehensive, which examines both at the lowest version they allow. That
//     version may not be the one installed; a build that could install it is what is reported.
//   - Its reader for Terraform plans written as JSON is not fit for a gate: of repeated blocks it keeps the
//     first, a value that ends the text it is written into goes on as code (a comment that hides results, a
//     module from beside, a function that reads a file), a reference without a dot crashes it, and a null in
//     a list breaks the whole plan. So secgate writes the code of such a plan itself (planread.go,
//     plancode.go) — every block, every value as a value, a reference only where it is one — and Trivy
//     examines that code with its ordinary Terraform scanner. A run counts only when Trivy logs that it
//     parsed the code to its end and left nothing out; otherwise the plan as a whole is reported as not
//     examined. A saved plan (snapshot) goes to Trivy's own reader, whose code lies in memory. A planted plan
//     of each form proves on every run that examines one what that run relies on (planCanary,
//     writtenPlanCanary).
//
// What is left open, and known:
//
//   - Trivy has opened the folder of a module outside the tree, or a file behind a link, before secgate can
//     know of it. Nothing of what it read reaches a result; that it was read cannot be undone.
//   - A module whose source is written like that of a registry on the machine itself ("127.0.0.1:8443/a/b/c")
//     makes Trivy open a TLS connection to that port. No request follows: no certificate is trusted.
//   - Taken for modules outside the tree although nothing leaves it: a module named with a backslash, and a
//     module that a folder scanned by itself takes
//     from beside it when that folder lies two levels down or more (a "proc" in a "dev"). The folder is then
//     examined without Terraform, and reported so.
//   - Terraform code can compute the path of the directory Trivy runs in and of the home directory it is given
//     (path.cwd, pathexpand); such a value can end up in the text of a finding. Both are folders of secgate's
//     own scratch directory.
//   - All of the above keeps a program that co-operates from reaching out. Keeping any program from it — the
//     operating system refusing the file and the connection — is the work of the tool runner, and not done
//     yet (docs/STATUS.md).
//
// What this provider does not examine. Where it can tell for a given file, it reports a gap for that file; the
// rest is pinned down by TestKnownGaps, to be closed by the checks named:
//
//   - files the secret scan takes for binary data (a control character among the first 300 bytes) — except text
//     stored as UTF-16 or UTF-32, which is examined in a UTF-8 copy; and credentials no built-in rule describes
//     (the "objects" check);
//   - of a Helm chart: hooks, everything that depends on values other than the defaults, and findings hidden by
//     an "ignore" comment that only comes into being when the chart is rendered; charts inside archives keep
//     their "ignore" comments (gap "gap.helm-partial"; the "helm" check);
//   - the dependencies of a pom.xml ("gap.maven-unexamined"), the packages of a conda environment file
//     ("gap.conda-unexamined"), JAR, WAR and EAR archives ("gap.jar-unexamined"), and the packages listed in an
//     SBOM file, which Trivy does not read when it scans a folder ("gap.sbom-unexamined");
//   - dependencies that are declared without a lock file — a package.json or Cargo.toml on its own — and, in
//     a requirements file, the lines that give no lowest version (a bare name, "<2", an address, another file
//     pulled in with -r). A requirements file with nothing but such lines is reported as not read
//     ("gap.lockfile-unread"); in a file that has other lines they pass unnoticed (the "lockfile" check);
//   - dependencies fetched from somewhere else than the registry (a Git address in yarn.lock): Trivy passes
//     them over (the "lockfile" check);
//   - Terraform modules that are not in the tree and were not downloaded beforehand ("gap.terraform-module"),
//     all the Terraform code of a folder one of whose modules lies outside the tree ("gap.terraform-outside"),
//     and whatever depends on variables that have no value in the tree;
//   - of a Terraform plan written as JSON: which settings are blocks is taken from the plan's description of
//     the code, not from the provider's schema, so a block of a resource the description does not cover is
//     examined as a value; blocks of a set have no order, and a reference to the n-th of them may point to
//     another; the instances of a count or for_each share one name in the code (findings tell them apart by
//     their address); numbers are read as floating point; a value not known before apply is absent, and a
//     reference is written only for a setting that has no value; resources that are only in the prior state
//     (a targeted plan) are not examined. The plan's values, secrets among them, lie in the written file in
//     secgate's private work folder for the length of the run;
//   - Ansible playbooks and roles, of which nothing says by its name that it is one: they are not examined
//     and not reported (the "checkov" provider);
//   - what a link in the tree points to: links are not followed, and not reported;
//   - the history: only the files as they are now (the "gitleaks" provider reads the history).
package trivy

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/seraphicness/secgate/internal/checks"
	"github.com/seraphicness/secgate/internal/config"
	"github.com/seraphicness/secgate/internal/core"
	"github.com/seraphicness/secgate/internal/engine"
	"github.com/seraphicness/secgate/internal/fsx"
	"github.com/seraphicness/secgate/internal/toolchain"
	"github.com/seraphicness/secgate/internal/trivyx"
)

// ID is the provider's name in configuration and results.
const ID = "trivy"

type provider struct{}

// New returns the provider.
func New() engine.Provider { return provider{} }

func (provider) Info() engine.ProviderInfo {
	return engine.ProviderInfo{
		ID:    ID,
		Title: "Trivy — 의존성 취약점 · 현재 파일의 비밀 값 · IaC/Dockerfile 설정",
		Stage: core.StageSource,
		Checks: []engine.CheckSpec{
			checks.SCAVuln, checks.SecretFiles, checks.IaCMisconfig, checks.ContainerBuild,
		},
		Timeout: 45 * time.Minute,
	}
}

// settings are the keys under providers.trivy besides the common ones. Anything else written there is an error.
type settings struct {
	// DevDependencies says whether dependencies used only for development and tests are examined too. They are
	// by default: they run on developers' machines and in the pipeline, with the credentials found there.
	DevDependencies *bool `yaml:"devDependencies"`
	// MaxDBAge is how old the vulnerability database may be (default: trivyx.DefaultMaxDBAge).
	MaxDBAge config.Duration `yaml:"maxDbAge"`
}

// Applicable is always true: every tree has files, and any file can hold a credential.
func (provider) Applicable(context.Context, *engine.Env) (bool, string, error) {
	return true, "", nil
}

// scan is the state of one run.
type scan struct {
	env  *engine.Env
	res  *core.Result
	cfg  settings
	tool *toolchain.Tool
	// vars are the variables Trivy runs with whenever it reads files of the tree (shutIn).
	vars  map[string]string
	honor bool
	inv   *inventory
	// cwd is the empty directory Trivy runs in.
	cwd string
	// ignoreFile is given as --ignorefile: "" (none) unless suppressions are honoured and the tree has one.
	ignoreFile string
	// reports counts the report files written so far.
	reports int
	// gapSeen and gapCount keep the gaps from being reported twice or without end (addGap).
	gapSeen  map[string]bool
	gapCount map[string]int
	// warned counts the warnings of Trivy that are passed on as a note, by their text.
	warned map[string]int
	// dropped counts results that are not reported because they lie in what is not the project's.
	dropped int
	// spoken holds the configuration files Trivy's log says it could not parse.
	spoken map[string]bool
	// lines reads the text of a line of a file of the tree, for anchors.
	lines lineReader
}

// part is one kind of scan. Its checks stand or fall together.
type part struct {
	name   string
	checks []string
	run    func(context.Context) error
}

func (provider) Run(ctx context.Context, env *engine.Env) (*core.Result, error) {
	res := core.NewResult(ID, core.StageSource)
	s, err := begin(ctx, env, res)
	if err != nil {
		return res, err
	}
	if err := s.honorIgnoreFile(); err != nil {
		return res, err
	}
	if s.inv, err = takeInventory(ctx, env); err != nil {
		return res, err
	}
	s.reportInventory()

	// The three kinds of scan do not depend on one another: when one cannot be carried out, the others still
	// count, and what they found is reported.
	parts := []part{
		{"의존성 취약점", []string{checks.SCAVuln.ID}, s.vulnerabilities},
		{"비밀 값", []string{checks.SecretFiles.ID}, s.secrets},
		{"설정 파일", []string{checks.IaCMisconfig.ID, checks.ContainerBuild.ID}, s.misconfigurations},
	}
	var failed []error
	var done []string
	for _, p := range parts {
		err := ctx.Err()
		if err == nil {
			err = p.run(ctx)
		}
		if err == nil {
			done = append(done, p.checks...)
			continue
		}
		failed = append(failed, fmt.Errorf("%s 검사: %w", p.name, err))
		for _, id := range p.checks {
			res.SetCheck(id, core.CheckError, err.Error())
		}
	}
	s.closeBooks()
	if len(failed) == 0 {
		return res, nil
	}
	// The run as a whole failed, so the engine marks every check without an outcome of its own as failed too.
	// The parts that were carried out say so here; a check with findings is still recorded as failed.
	for _, id := range done {
		res.SetCheck(id, core.CheckPass, "")
	}
	return res, errors.Join(failed...)
}

// begin makes the state of a run: the pinned Trivy, the closed-off surroundings it is run in (shutIn), and the
// empty folder it is run from.
func begin(ctx context.Context, env *engine.Env, res *core.Result) (*scan, error) {
	var cfg settings
	if err := env.Decode(&cfg); err != nil {
		return nil, err
	}
	if err := outsideTree(env.Root, env.WorkDir); err != nil {
		return nil, err
	}
	tool, info, err := trivyx.Binary(ctx, env.Tools)
	if err != nil {
		return nil, err
	}
	res.Tool = info
	sealed, err := env.Tools.Sealed()
	if err != nil {
		return nil, err
	}
	vars, err := shutIn(sealed, env.WorkDir)
	if err != nil {
		return nil, err
	}
	s := &scan{
		env: env, res: res, cfg: cfg, tool: tool, vars: vars,
		honor: env.HonorSuppressions(), cwd: filepath.Join(env.WorkDir, "cwd"),
		gapSeen: make(map[string]bool), gapCount: make(map[string]int), warned: make(map[string]int),
		spoken: make(map[string]bool),
	}
	s.lines.env = env
	if err := os.Mkdir(s.cwd, 0o700); err != nil {
		return nil, err
	}
	res.Stats = map[string]any{}
	return s, nil
}

// outsideTree refuses a scratch directory inside the examined tree: Trivy reads the tree where it lies, and
// would find there what secgate plants to test it.
func outsideTree(root, work string) error {
	// fsx.Within resolves junctions too, which filepath.EvalSymlinks leaves as they are, and errs on the side
	// of inside. A folder whose place cannot be established is refused as well.
	in, err := fsx.Within(root, work)
	if err != nil {
		return fmt.Errorf("임시 작업 폴더가 검사 대상 밖에 있는지 확인하지 못했어요: %w", err)
	}
	if in {
		return fmt.Errorf("임시 작업 폴더(%s)가 검사 대상 안에 있어요. secgate 가 시험용으로 만드는 파일까지 검사하게 되니, 검사 대상을 더 좁은 폴더로 지정하거나 임시 폴더(TMP, TMPDIR)를 검사 대상 밖으로 옮겨 주세요", work)
	}
	return nil
}

// moduleCache is the name of the folder, in the temporary directory, below which the pinned Trivy keeps the
// Terraform modules it downloads (pkg/iac/scanners/terraform/parser/resolvers: ".aqua", and "cache" in it).
const moduleCache = ".aqua"

// shutIn builds the variables Trivy runs with whenever it reads files of the tree: cut off from the network and
// from other programs (toolchain.Sealed), and with a temporary directory of its own, in which a file stands
// where Trivy would make its folder for downloaded Terraform modules.
//
// The file is there because the seal has a hole where Terraform is concerned. The address of a module is text
// of the examined tree, Trivy fetches from it — there is no option against that — and a program written in Go
// does not use a proxy for an address of the machine it runs on. A module "s3::http://127.0.0.1:8500/…" made
// the sealed Trivy send a request to whatever listened on that port. Before it fetches anything, though, Trivy
// makes the folder to fetch into, and gives up on the module when it cannot. With the file in the way no
// connection is opened: not over HTTP, not to a bucket, not with git. moduleCanary proves that on every run,
// and the package comment says what is left open.
func shutIn(sealed map[string]string, work string) (map[string]string, error) {
	tmp := filepath.Join(work, "tmp")
	if err := os.Mkdir(tmp, 0o700); err != nil {
		return nil, err
	}
	if err := os.WriteFile(filepath.Join(tmp, moduleCache), nil, 0o600); err != nil {
		return nil, err
	}
	vars := make(map[string]string, len(sealed)+3)
	for name, value := range sealed {
		vars[name] = value
	}
	for _, name := range []string{"TMPDIR", "TEMP", "TMP"} {
		vars[name] = tmp
	}
	return vars, nil
}

// now is the time of the run.
func (s *scan) now() time.Time {
	if s.env.Now != nil {
		return s.env.Now()
	}
	return time.Now()
}

// maxDBAge is the oldest database a scan may use.
func (s *scan) maxDBAge() time.Duration {
	if age := s.cfg.MaxDBAge.Std(); age > 0 {
		return age
	}
	return trivyx.DefaultMaxDBAge
}

// devDependencies reports whether development dependencies are examined.
func (s *scan) devDependencies() bool {
	return s.cfg.DevDependencies == nil || *s.cfg.DevDependencies
}

// honorIgnoreFile makes a private copy of the tree's ignore file when suppressions are honoured. Trivy is given
// the copy: it never runs in the tree, where it would pick up more than the one file meant here.
func (s *scan) honorIgnoreFile() error {
	if !s.honor {
		return nil
	}
	// ".trivyignore" is what Trivy reads by default. The YAML form is only read when it is named, which a
	// project that has one does.
	for _, name := range []string{".trivyignore", ".trivyignore.yaml", ".trivyignore.yml"} {
		if !s.env.Exists(name) {
			continue
		}
		data, err := s.env.ReadFile(name)
		if err != nil {
			return fmt.Errorf("저장소의 %s 를 읽지 못했어요: %w", name, err)
		}
		dir := filepath.Join(s.env.WorkDir, "ignore")
		if err := os.Mkdir(dir, 0o700); err != nil {
			return err
		}
		// The name is kept: Trivy tells the two formats apart by the extension.
		s.ignoreFile = filepath.Join(dir, name)
		if err := os.WriteFile(s.ignoreFile, data, 0o600); err != nil {
			return err
		}
		s.res.Stats["ignoreFile"] = name
		s.res.Note("저장소의 %s 를 인정했어요 (policy.suppressions: honor). 거기 적힌 항목은 결과에 나오지 않아요.", name)
		return nil
	}
	return nil
}
