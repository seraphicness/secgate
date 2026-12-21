package trivy

import (
	"context"
	"encoding/csv"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/seraphicness/secgate/internal/checks"
	"github.com/seraphicness/secgate/internal/core"
	"github.com/seraphicness/secgate/internal/engine"
	"github.com/seraphicness/secgate/internal/fsx"
	"github.com/seraphicness/secgate/internal/glob"
	"github.com/seraphicness/secgate/internal/toolchain"
	"github.com/seraphicness/secgate/internal/trivyx"
)

// The scanners of Trivy this provider uses, one in each run.
const (
	scannerVuln      = "vuln"
	scannerSecret    = "secret"
	scannerMisconfig = "misconfig"
)

// switchedOn is what Trivy logs when a scanner starts. A run without that line did not do what it was asked to.
var switchedOn = map[string]string{
	scannerVuln:      "Vulnerability scanning is enabled",
	scannerSecret:    "Secret scanning is enabled",
	scannerMisconfig: "Misconfiguration scanning is enabled",
}

// primaryCheck is the check that carries what a scanner did not examine when nothing more exact is known.
var primaryCheck = map[string]string{
	scannerVuln:      checks.SCAVuln.ID,
	scannerSecret:    checks.SecretFiles.ID,
	scannerMisconfig: checks.IaCMisconfig.ID,
}

// leftOut names the files that are kept from the part of Trivy that reads dependencies, in every scan, as
// patterns for the name of a file. Reading one of them makes the pinned version open files that are not in the
// tree — wherever on the machine the file says — and report what it finds there as part of the tree:
//
//   - pom.xml: the modules and the parent it names by a relative path, as far up as the path climbs, and for
//     every dependency a file of the local Maven repository at a path built from the dependency's name and
//     version, which climbs just as well (pkg/dependency/parser/java/pom). Their dependencies are reported as
//     those of the pom.xml in the tree.
//   - environment.yml of conda: the folder named under "prefix" — any folder of the machine or, on Windows, of
//     a server on the network, which is then handed the user's login (pkg/fanal/analyzer/language/conda).
//   - SBOM files. The pinned version does not read them when it scans a folder. A version that did would take
//     what they say at its word — the packages, and the file each is said to come from — and a lock file it
//     could not read would count as read because an SBOM names it (addVulnerabilities). The patterns keep it
//     as it is, and the canary of the vulnerability scan would notice.
//
// The readers for dependencies run in every scan of a folder, whatever the scan is for. So the vulnerability
// scan skips these files (--skip-files) and each is reported as not examined (vulnerabilities), and the other
// scans switch those readers off altogether (--pkg-types os). read holds every report against both.
var leftOut = []string{"pom.xml", "environment.yml", "environment.yaml", "*.cdx", "*.cdx.json", "*.spdx", "*.spdx.json"}

// leftOutTypes are the types of the results Trivy makes of a pom.xml and of a conda environment file.
var leftOutTypes = map[string]bool{"pom": true, "conda-environment": true}

// trivyRun describes one execution of Trivy over a folder.
type trivyRun struct {
	// name goes into messages and into the name of the report file.
	name    string
	scanner string
	// target is the folder Trivy scans (absolute), and sub the folder of the tree it stands for ("" is the tree
	// itself): the paths Trivy reports are relative to target, and sub turns them into paths of the tree. root
	// is the folder that stands for the tree in this run — the tree, or a copy of it: target without sub.
	target string
	sub    string
	root   string
	// cache is Trivy's cache directory for this run.
	cache string
	// flags are the options of the scanner.
	flags []string
	// plain holds the options of the same scan without the scanners that read Terraform code: what the scan is
	// repeated with when Trivy read a module from outside the tree (withoutTerraform). A scan in which that
	// must not happen at all has none.
	plain []string
	// skip names the tool folders Trivy leaves out, wherever they lie below target.
	skip []string
	// secretConfig is the --secret-config of a secret scan. Trivy has to say that it loaded it: a file it cannot
	// find is replaced by the built-in rules without a word.
	secretConfig string
	// planted marks a scan of files secgate made itself, to test Trivy. The tree's ignore file is not given, and
	// nothing may go unexamined.
	planted bool
	// plan is set in the run over one Terraform plan (plans.go), and says which form the plan has. planPath is
	// then the plan's path in the tree: whatever the run names stands for that file.
	plan     planKind
	planPath string
	// code is, in the run over a plan written as JSON, the code secgate wrote of it: which lines stand for
	// which resource of the plan.
	code *writtenCode
}

// trivyOutput is what a run left behind.
type trivyOutput struct {
	report *trivyx.Report
	// ignored lists the results Trivy says it dropped because a comment in the examined files told it to.
	ignored []ignoredResult
	// outside is set when Trivy read a Terraform module from outside the tree in the scan of this folder, and
	// module is the first module it did that for, as the log names it. What is here then comes from a second
	// run without Terraform (withoutTerraform).
	outside bool
	module  string
	// added holds the files Trivy's Terraform parser says it parsed to their end (logAddedFile), by their path
	// relative to the scanned folder.
	added map[string]bool
}

// withholdTerraform drops everything a report says about Terraform code.
func (o *trivyOutput) withholdTerraform() {
	kept := o.report.Results[:0]
	for _, result := range o.report.Results {
		if result.Class != trivyx.ClassConfig || result.Type != typeTerraform {
			kept = append(kept, result)
		}
	}
	o.report.Results = kept
}

// ignoredResult is one "Ignore finding" line of the log.
type ignoredResult struct {
	rule  string
	where string
}

const (
	// maxLog bounds the log kept of one run — of a debug log, the lines that are read (keepLog). A log that
	// does not fit cannot be judged, and the run fails.
	maxLog = 64 << 20
	// fallbackLimit is how long a run may take when the caller set no deadline.
	fallbackLimit = 30 * time.Minute
)

// The lines of Trivy's debug log that are read: the two that say which folder a Terraform module is read from
// (outsideModule). Everything else of that log is dropped as it is written (keepLog).
const (
	logResolvedLocally = "Module resolved locally"
	logParsingFolder   = "Parsing FS"
	// logAddedFile is the debug line of Trivy's Terraform parser for a file it parsed without an error and took
	// into the module (parser.go, after ParseHCL). For the code secgate writes of a plan, it is the proof that
	// Trivy read that code to its end.
	logAddedFile = "Added file"
)

var keepLog = trivyx.LogFilter(logResolvedLocally, logParsingFolder, logAddedFile)

// trivy runs one scan and reads its report. Every way in which the run may not have been what was asked for is
// an error; what the log says was left out of the scan is recorded as findings (judge).
func (s *scan) trivy(ctx context.Context, r trivyRun) (*trivyOutput, error) {
	out, lines, err := s.probe(ctx, r)
	if err != nil {
		return nil, err
	}
	if out.outside {
		if out, lines, err = s.withoutTerraform(ctx, r, out.module); err != nil {
			return nil, err
		}
	}
	if err := s.judge(r, lines, out.report); err != nil {
		return nil, fmt.Errorf("Trivy 실행(%s): %w", r.name, err)
	}
	return out, nil
}

// withoutTerraform repeats a scan in which Trivy read a Terraform module from a folder outside the tree, this
// time without the scanners that read Terraform.
//
// A tree must not get files of the machine it is examined on read out to it, and that is what such a module
// does: a value it passes back shows in the message of a finding, decides whether there is a finding at all,
// and through a condition even which other modules are loaded. Trivy cannot be told to stay in the tree. So of
// the first run nothing is used: not its results, not a line of its log, not a count. From the moment Trivy
// read out there, any of it may be made of what it found.
//
// Two things are kept, and both are made of the tree alone. That it happened: every path a module is looked
// for at is logged, whether there is anything at it or not, so the same tree is found out on every machine
// (staysInside). And the name of the first module it happened for, which Trivy logged before it read.
func (s *scan) withoutTerraform(ctx context.Context, r trivyRun, module string) (*trivyOutput, []trivyx.LogLine, error) {
	if r.plan != 0 {
		// Only the run over a plan written as JSON gets here (read). The code secgate writes of such a plan is
		// made of resources and holds no module.
		return nil, nil, fmt.Errorf("Trivy 실행(%s): secgate 가 이 plan 을 옮겨 적은 코드에는 모듈이 없는데, Trivy 가 Terraform 모듈을 plan 밖의 폴더에서 찾았어요. 예상과 다르게 동작했으니 이 plan 의 결과는 쓰지 않아요", r.name)
	}
	if len(r.plain) == 0 {
		return nil, nil, fmt.Errorf("Trivy 실행(%s): Trivy 가 검사 대상 밖의 폴더를 Terraform 모듈로 읽었어요. 이 검사에서는 있을 수 없는 일이라 결과를 쓸 수 없어요", r.name)
	}
	again := r
	again.name, again.flags, again.plain = r.name+"-plain", r.plain, nil
	out, lines, err := s.probe(ctx, again)
	if err != nil {
		return nil, nil, err
	}
	if out.outside {
		return nil, nil, fmt.Errorf("Trivy 실행(%s): Terraform 을 읽는 검사를 끄고도 Trivy 가 검사 대상 밖의 폴더를 모듈로 읽었어요", again.name)
	}
	out.outside, out.module = true, module
	return out, lines, nil
}

// probe runs one scan and hands back its report and its log as they are. Nothing is judged and nothing
// recorded: that is for the caller, who knows what both have to look like (trivy, moduleCanary).
func (s *scan) probe(ctx context.Context, r trivyRun) (*trivyOutput, []trivyx.LogLine, error) {
	log, report, err := s.execute(ctx, r)
	if err != nil {
		return nil, nil, fmt.Errorf("Trivy 실행(%s): %w", r.name, err)
	}
	out, lines, err := s.read(r, log, report)
	if err != nil {
		return nil, nil, fmt.Errorf("Trivy 실행(%s): %w", r.name, err)
	}
	return out, lines, nil
}

// execute runs Trivy and returns its log and the path of the report it wrote.
func (s *scan) execute(ctx context.Context, r trivyRun) (log []byte, report string, err error) {
	if err := ctx.Err(); err != nil {
		return nil, "", err
	}
	dir := filepath.Join(s.env.WorkDir, "reports")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, "", err
	}
	s.reports++
	report = filepath.Join(dir, fmt.Sprintf("%03d-%s.json", s.reports, r.name))

	limit := fallbackLimit
	if deadline, ok := ctx.Deadline(); ok {
		limit = time.Until(deadline)
	}
	// Trivy is told to give up a little before it would be stopped, so that it can say why.
	own := max(limit-20*time.Second, 30*time.Second)

	args, err := s.arguments(r, report, own)
	if err != nil {
		return nil, "", err
	}
	if log, err = s.launch(ctx, args, limit); err != nil {
		return nil, "", err
	}
	return log, report, nil
}

// launch runs Trivy with a command line, in the closed-off surroundings of the run, and returns its log.
func (s *scan) launch(ctx context.Context, args []string, limit time.Duration) ([]byte, error) {
	out, err := s.env.Tools.Run(ctx, s.tool, toolchain.Cmd{
		Args: args, Dir: s.cwd, Env: s.vars, Timeout: limit, MaxStderr: maxLog, KeepStderr: keepLog,
	})
	if err != nil {
		return nil, err
	}
	if out.ExitCode != 0 {
		return nil, fmt.Errorf("%s 가 실패했어요 (종료 코드 %d)%s", trivyx.ToolName, out.ExitCode, s.lastWords(out.Stderr))
	}
	if out.StderrTruncated {
		return nil, fmt.Errorf("Trivy 의 로그가 %d MiB 를 넘어서 무엇을 건너뛰었는지 다 확인할 수 없어요", maxLog>>20)
	}
	return out.Stderr, nil
}

// arguments builds the command line of a run. Whatever Trivy is told, it is told here.
func (s *scan) arguments(r trivyRun, report string, timeout time.Duration) ([]string, error) {
	ignoreFile := s.ignoreFile
	if r.planted {
		ignoreFile = ""
	}
	args := []string{
		"fs",
		// Nothing is taken from files Trivy would look for by itself: each is named here, or named as absent.
		"--config", "",
		"--ignorefile", ignoreFile,
		"--format", "json", "--output", report,
		// With every package it read, vulnerable or not: the report then shows what was read (read).
		"--list-all-pkgs",
		// Findings are judged by the gate, not by Trivy's exit code: anything but 0 means the run failed.
		"--exit-code", "0",
		"--skip-version-check", "--disable-telemetry", "--no-progress",
		"--timeout", strconv.Itoa(int(timeout/time.Second)) + "s",
		"--cache-dir", r.cache,
		"--scanners", r.scanner,
	}
	args = append(args, r.flags...)
	// The absolute form of a pattern: Trivy drops a relative one, with no more than a warning, when the
	// directory it runs in is on another volume than the target.
	anywhere := filepath.ToSlash(r.target) + "/**/"
	skip := func(option string, names []string) error {
		for _, name := range names {
			value, err := listValue(anywhere + name)
			if err != nil {
				return err
			}
			args = append(args, option, value)
		}
		return nil
	}
	if err := skip("--skip-dirs", r.skip); err != nil {
		return nil, err
	}
	if r.scanner == scannerVuln {
		if err := skip("--skip-files", leftOut); err != nil {
			return nil, err
		}
	} else {
		args = append(args, "--pkg-types", "os")
	}
	return append(args, r.target), nil
}

// listValue writes one value of an option that takes a list. Trivy reads such an option as a line of CSV
// (the StringSlice of pflag; viper then writes all the values as one line and reads that). Given as it is, a
// value with a comma in it — and the path of the scanned folder is part of every pattern — becomes two values
// that mean nothing, without a word from Trivy: a file that was to be skipped is read. A value that would not
// come back from being read as it was written (one with a Windows line end in it) is refused.
func listValue(value string) (string, error) {
	var b strings.Builder
	w := csv.NewWriter(&b)
	if err := w.Write([]string{value}); err != nil {
		return "", err
	}
	w.Flush()
	if err := w.Error(); err != nil {
		return "", err
	}
	written := strings.TrimSuffix(b.String(), "\n")
	if back, err := csv.NewReader(strings.NewReader(written)).Read(); err != nil || len(back) != 1 || back[0] != value {
		return "", errors.New("검사할 폴더의 경로에 Trivy 에게 그대로 전할 수 없는 문자(줄바꿈)가 있어요. 경로를 바꿔서 다시 실행해 주세요")
	}
	return written, nil
}

// lastWords says what a run that failed logged about it. Only the fixed text of its last errors is passed on,
// and of the reason of a fatal error the innermost part when that holds no path or address. The rest of a log
// line is made of what the examined files hold — an address with a password in it, and in a debug log the
// values the code computes. An error that a run logs when everything is in order (logFine) is no word about
// this one's failure, and is left out.
func (s *scan) lastWords(log []byte) string {
	lines, _ := trivyx.ParseLog(log)
	var words []string
	for i := len(lines) - 1; i >= 0 && len(words) < 3; i-- {
		line := lines[i]
		if line.Level != trivyx.LevelError && line.Level != trivyx.LevelFatal {
			continue
		}
		if rule, known := ruleFor(line); known && rule.verdict == logFine {
			continue
		}
		word := line.Level + " " + quoted(line.Text)
		if line.Level == trivyx.LevelFatal {
			reason := line.Rest
			if cut := strings.LastIndex(reason, ": "); cut >= 0 {
				reason = reason[cut+2:]
			}
			if detail := safeDetail(reason); detail != "" {
				word += " (" + detail + ")"
			}
		}
		if !contains(words, word) {
			words = append(words, word)
		}
	}
	if len(words) == 0 {
		return ""
	}
	return ": " + s.env.Tools.Tail([]byte(strings.Join(words, ", ")), 1)
}

// read parses the log and the report of a run that ended without an error code, and refuses both when the run
// was not the one asked for.
func (s *scan) read(r trivyRun, log []byte, report string) (*trivyOutput, []trivyx.LogLine, error) {
	lines, other := trivyx.ParseLog(log)
	if len(other) > 0 {
		// The line is shown only when it cannot hold a path or an address: nobody knows what it is made of.
		detail := ""
		if text := safeDetail(other[0]); text != "" {
			detail = ": " + s.env.Tools.Tail([]byte(text), 1)
		}
		return nil, nil, fmt.Errorf("Trivy 가 로그 형식이 아닌 내용을 %d줄 출력했어요. 정상적으로 끝난 실행인지 알 수 없어요%s", len(other), detail)
	}
	result := &trivyOutput{}
	var on, loaded bool
	for _, line := range lines {
		switch {
		case line.Level == trivyx.LevelFatal:
			return nil, nil, fmt.Errorf("Trivy 가 치명적 오류를 남겼어요: %s", s.env.Tools.Tail([]byte(line.Text), 1))
		case line.Level == trivyx.LevelDebug:
			if line.Source == "terraform parser" && line.Text == logAddedFile {
				if result.added == nil {
					result.added = make(map[string]bool)
				}
				result.added[line.Attrs["file_path"]] = true
			}
			// The code of a saved plan lies in memory, at the paths the plan gives for it: a module of a plan
			// made in a folder below the top of its project is "outside" by its path, and nothing of the
			// machine is read for it (planCanary). A plan written as JSON has no modules: there the line
			// still counts, and the run over such a plan is refused.
			if r.plan == planSnapshot {
				continue
			}
			if name, outside := outsideModule(r, line); outside && !result.outside {
				result.outside, result.module = true, name
			}
		case line.Level != trivyx.LevelInfo:
		case line.Text == switchedOn[r.scanner]:
			on = true
		case line.Text == "Loading the config file for secret scanning...":
			loaded = loaded || samePath(line.Attrs["config_path"], r.secretConfig)
		case line.Text == "Ignore finding":
			result.ignored = append(result.ignored, ignoredResult{rule: line.Attrs["rule"], where: line.Attrs["range"]})
		}
	}
	if !on {
		return nil, nil, fmt.Errorf("Trivy 가 %s 검사를 시작했다는 기록을 남기지 않았어요", r.scanner)
	}
	if r.secretConfig != "" && !loaded {
		return nil, nil, errors.New("Trivy 가 secgate 의 비밀 값 규칙 파일을 읽었다는 기록을 남기지 않았어요. 기본 규칙으로 검사했다면 건너뛴 파일이 있어요")
	}
	var err error
	if result.report, err = trivyx.ReadReport(report); err != nil {
		return nil, nil, err
	}
	if kind := readLeftOut(r.scanner, result.report); kind != "" {
		return nil, nil, fmt.Errorf("Trivy 가 읽지 않게 해 둔 의존성 파일(%s)을 읽었어요. 그런 파일은 검사 대상 밖의 파일을 끌어와 결과에 섞을 수 있어서, 이 실행의 결과는 쓸 수 없어요", kind)
	}
	if what := misplaced(r, result.report); what != "" {
		return nil, nil, errors.New(what)
	}
	return result, lines, nil
}

// readLeftOut reports whether a report shows that Trivy read dependencies it was kept from (leftOut), and says
// which: any at all in a scan that is not for vulnerabilities, a pom.xml or a conda environment file in one
// that is. (An SBOM does not show as one in a report; the canary of the vulnerability scan plants one.) What
// it returns is one of a few fixed words — the type in a report may be text of the tree.
func readLeftOut(scanner string, report *trivyx.Report) string {
	for _, result := range report.Results {
		switch {
		case result.Class != trivyx.ClassLangPkgs:
		case scanner != scannerVuln:
			return "의존성 목록"
		case leftOutTypes[result.Type]:
			return result.Type
		}
	}
	return ""
}

// outsideModule reports whether a line of Trivy's debug log says that a folder outside the tree was read as a
// Terraform module, and names the module. Two lines say so (pkg/iac/scanners/terraform/parser of the pinned
// version): the resolver's "Module resolved locally", for a module given by a relative path, and the parser's
// "Parsing FS", which it writes before it reads any folder as a module — however the folder was found: by a
// relative path, in the list Terraform keeps of the modules it downloaded (.terraform/modules/modules.json),
// or because it is the folder that is scanned. A line that does not say which folder counts as outside.
func outsideModule(r trivyRun, line trivyx.LogLine) (name string, outside bool) {
	switch {
	case line.Source == "module resolver" && line.Text == logResolvedLocally:
		name = line.Attrs["name"]
	case line.Source == "terraform parser" && line.Text == logParsingFolder:
		// The line names every module on the way down ("module" several times); the last is the one read.
		name = "module." + line.Attrs["module"]
	default:
		return "", false
	}
	if dir, said := line.Attrs["file_path"]; said && staysInside(r, dir) {
		return "", false
	}
	return name, true
}

// staysInside reports whether Trivy, reading the folder at a path it logged — relative to the folder it scans
// — read the tree and nothing else.
//
// What lies in the scanned folder Trivy reads from a list it made when it walked the folder, and in that list
// are regular files only: a link is not followed there. A path that leads out of the scanned folder it hands
// to the operating system instead (pkg/mapfs of the pinned version), and from then on links are followed. In
// the scan of the tree every such path is outside the tree, and that is all there is to it. In the scan of a
// folder on its own (isSubRoot) the path may still lie in the tree — a module the folder takes from the one
// next to it — and then it is looked at: every folder on the way must be a folder and not a link to one, and
// the folder itself must hold folders and regular files only (plainFolder).
//
// Looking suffices one level down. Before Trivy logs the path, it asks the operating system whether a first
// candidate exists, and takes another when it does not; when the first led through a link, the answer came
// from outside the tree. One level down both candidates are caught: they are the same path, or the second
// lies outside the tree. Deeper down they need not be, so there any path out of the scanned folder counts as
// outside. So does one with a backslash, which is a separator on one system and part of a name on another.
func staysInside(r trivyRun, reported string) bool {
	rel, inside := resolve(r.sub, reported)
	if !inside {
		return false
	}
	if _, below := resolve("", reported); below {
		return true
	}
	if r.root == "" || strings.Contains(r.sub, "/") || strings.Contains(reported, `\`) {
		return false
	}
	return plainFolder(r.root, rel)
}

// plainFolder reports whether the folder rel of the tree at root ("." is the tree itself) can be read without
// leaving the tree: every folder on the way to it is a folder, not a link to one, and it holds nothing but
// folders and regular files. A path at which there is no folder is as good as that: nothing is read there.
func plainFolder(root, rel string) bool {
	dir := root
	if rel != "." {
		for _, part := range strings.Split(rel, "/") {
			dir = filepath.Join(dir, part)
			info, err := os.Lstat(dir)
			switch {
			case errors.Is(err, os.ErrNotExist):
				return true
			case err != nil:
				return false
			case info.Mode().IsRegular():
				return true
			case !info.IsDir():
				return false
			}
		}
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return false
	}
	for _, entry := range entries {
		if kind := entry.Type(); !kind.IsDir() && !kind.IsRegular() {
			return false
		}
	}
	return true
}

// samePath compares a path Trivy printed with the one it was given.
func samePath(printed, given string) bool {
	return printed != "" && given != "" && filepath.Clean(printed) == filepath.Clean(given)
}

// verdict is what a line of Trivy's log means for the scan it belongs to.
type verdict int

const (
	// logFine: expected in a run that examined everything.
	logFine verdict = iota
	// logNoted: nothing was left out, and the reader should still know.
	logNoted
	// logFileGap: the file the line names was not examined.
	logFileGap
	// logTreeGap: something was not examined, and the line does not say in which file.
	logTreeGap
	// logModuleGap: a Terraform module was not loaded.
	logModuleGap
	// logOSGap: the packages of an operating system found in the tree were not examined in full. Without such
	// packages there is nothing the line could be about.
	logOSGap
	// logFailed: the run cannot count.
	logFailed
)

// logRule says what one message of Trivy's means. The table holds every warning and error the pinned version
// can log while it scans a folder with the options this provider gives (read off its source). An error that is
// not in the table fails the run; a warning that is not becomes a gap: either way, what secgate does not
// understand is not taken for "all examined".
type logRule struct {
	level string
	// text is the message, or with prefix set, how it starts.
	text    string
	prefix  bool
	verdict verdict
	// gap is the id of the finding (logFileGap, logTreeGap, logOSGap), and what a sentence for its description.
	gap  string
	what string
}

var logRules = []logRule{
	// --- errors ---
	// The checks are not downloaded (--skip-check-update), so Trivy uses the ones built into it. Wanted.
	{level: trivyx.LevelError, text: "Falling back to embedded checks"},
	// Licences and package URLs are not what is examined here.
	{level: trivyx.LevelError, text: "Unable to collect licenses"},
	{level: trivyx.LevelError, text: "Could not parse -ldflags found in build info"},
	{level: trivyx.LevelError, text: "Failed to create PackageURL"},
	// Each of these comes with the line that says what was left out: the file that could not be parsed, the
	// module that could not be loaded (a module of a private registry, for which Trivy looks for a token first).
	{level: trivyx.LevelError, text: "Failed to get the causes of the parsing error"},
	{level: trivyx.LevelError, text: "Failed to find a token for the registry"},
	{level: trivyx.LevelError, text: "Error parsing file", verdict: logFileGap, gap: gapIaCUnparsed},
	{level: trivyx.LevelError, text: "Failed to parse file", verdict: logFileGap, gap: gapIaCUnparsed},
	{level: trivyx.LevelError, text: "Encountered HCL parse error", verdict: logFileGap, gap: gapIaCUnparsed},
	{level: trivyx.LevelError, text: "Failed to parse input", verdict: logFileGap, gap: gapIaCUnparsed},
	{level: trivyx.LevelError, text: "Failed to read dir", verdict: logFileGap, gap: gapIaCUnparsed},
	{level: trivyx.LevelError, text: "Failed to read content during streaming", verdict: logFileGap, gap: gapSecretUnread},
	{level: trivyx.LevelError, text: "Failed to load module.", prefix: true, verdict: logModuleGap},
	{level: trivyx.LevelError, text: "Failed to load submodule", verdict: logTreeGap, gap: gapTerraformModule,
		what: "Terraform 모듈 안에서 부르는 하위 모듈을 불러오지 못했어요. 그 하위 모듈이 만드는 자원은 검사되지 않았어요."},
	{level: trivyx.LevelError, text: "Error loading module metadata", verdict: logTreeGap, gap: gapTerraformModule,
		what: "Terraform 이 받아 둔 모듈의 목록(.terraform/modules/modules.json)을 읽지 못했어요. 받아 둔 모듈을 찾지 못해 그 안의 자원은 검사되지 않았어요."},
	// One check broke on what one file holds. The other checks, and this check on other files, still count.
	{level: trivyx.LevelError, text: "Error occurred while applying rule from check", verdict: logTreeGap, gap: gapCheckError,
		what: "Trivy 의 검사 규칙 하나가 어떤 설정 파일을 보다가 오류를 냈어요. 그 규칙은 그 파일에 적용되지 않았고, 어떤 파일인지는 로그에 남지 않아요."},

	// --- warnings: nothing left out ---
	{level: trivyx.LevelWarn, text: "Unable to find python `site-packages` directory.", prefix: true},
	{level: trivyx.LevelWarn, text: "Using severities from other vendors for some vulnerabilities.", prefix: true},
	{level: trivyx.LevelWarn, text: "Unable to collect additional info"},
	{level: trivyx.LevelWarn, text: "Unable to get licenses and dependencies"},
	{level: trivyx.LevelWarn, text: "Unable to get checksum"},
	{level: trivyx.LevelWarn, text: "Unable to parse cache dir"},
	{level: trivyx.LevelWarn, text: "Unable to parse METADATA file"},
	// These only decide which dependencies count as direct, or for development.
	{level: trivyx.LevelWarn, text: "Unable to parse composer.json to identify direct dependencies"},
	{level: trivyx.LevelWarn, text: "Unable to parse pyproject.toml to identify direct dependencies"},
	{level: trivyx.LevelWarn, text: "Unable to parse Cargo.toml to identify direct dependencies"},
	{level: trivyx.LevelWarn, text: "Unable to parse Cargo.toml"},
	{level: trivyx.LevelWarn, text: "Unable to match Cargo version"},
	{level: trivyx.LevelWarn, text: "Invalid glob pattern in Cargo.toml member paths"},
	{level: trivyx.LevelWarn, text: "Unable to find matching Cargo.toml files"},
	{level: trivyx.LevelWarn, text: "unable to hash package"},
	{level: trivyx.LevelWarn, text: "Unable to parse package.json to remove dev dependencies"},
	{level: trivyx.LevelWarn, text: "Unable to parse file to analyze dependencies"},
	{level: trivyx.LevelWarn, text: "Unable to resolve the version"},
	{level: trivyx.LevelWarn, text: "Package path doesn't have `node_modules` prefix"},
	{level: trivyx.LevelWarn, text: "Failed to calculate the package hash"},
	{level: trivyx.LevelWarn, text: "Failed to calculate hash"},
	{level: trivyx.LevelWarn, text: "Failed to calculate the cryptographic asset hash"},
	// The vulnerability is reported all the same, without a rating — which is then taken for high.
	{level: trivyx.LevelWarn, text: "No severity found in specified sources"},
	{level: trivyx.LevelWarn, text: "Unable to get vulnerability details (CVE may be rejected)"},
	{level: trivyx.LevelWarn, text: "Failed to clean the artifact"},
	// The file is examined all the same.
	{level: trivyx.LevelWarn, text: "The size of the scanned file is too large.", prefix: true},
	// About how a line is shown, not about what is searched.
	{level: trivyx.LevelWarn, text: "Invalid UTF-8 sequences detected in file content, replacing with empty string"},
	// A pattern for --skip-dirs was dropped: Trivy then scans more, not less.
	{level: trivyx.LevelWarn, text: "Failed to get a relative path"},
	{level: trivyx.LevelWarn, text: "Failed to get an absolute path"},
	// The tree has a file that names an operating system and no list of installed packages: nothing to examine.
	{level: trivyx.LevelWarn, text: "No OS package is detected.", prefix: true},
	{level: trivyx.LevelWarn, text: "e.g. files under ", prefix: true},
	// The second line of the warning about a system that gets no updates any more (see below).
	{level: trivyx.LevelWarn, text: "The vulnerability detection may be insufficient because security updates are not provided"},
	// About rules a repository wrote itself (honoured suppressions): slower, or rated "unknown" — which is then
	// taken for high. The same goes for a check with a rating Trivy does not know.
	{level: trivyx.LevelWarn, text: "The rule has an empty keyword,", prefix: true},
	{level: trivyx.LevelWarn, text: "The keyword has a non-ASCII letter,", prefix: true},
	{level: trivyx.LevelWarn, text: "Incorrect severity"},
	{level: trivyx.LevelWarn, text: "Unsupported severity"},

	// --- warnings: the reader should know ---
	// What depends on a value nobody gave cannot be judged. Values given at deployment are not in the tree.
	{level: trivyx.LevelWarn, text: "Missing parameter values", verdict: logNoted},
	{level: trivyx.LevelWarn, text: "Variable values were not found in the environment or variable files.", prefix: true, verdict: logNoted},
	// (What the readers for pom.xml and for conda's environment.yml warn about is not here: no scan lets them
	// read anything — leftOut. One of their warnings in a log would be a warning nobody expected.)
	// The lock file is then missing from the report, which the comparison with the inventory reports.
	{level: trivyx.LevelWarn, text: "Failed to parse uv lockfile", verdict: logNoted},
	// The packages are then listed without a version, which is reported (gap.package-unversioned).
	{level: trivyx.LevelWarn, text: "Unable to get sdk version from constraint", verdict: logNoted},
	// Kinds of packages without vulnerability data are reported from the report itself (gap.ecosystem-unmatched).
	{level: trivyx.LevelWarn, text: "The library type is not supported for vulnerability scanning", verdict: logNoted},
	{level: trivyx.LevelWarn, text: "Error while parsing expiration date in .trivyignore file", verdict: logNoted},

	// --- warnings: something was not examined ---
	{level: trivyx.LevelWarn, text: "Skipping chart", verdict: logFileGap, gap: gapHelmUnrendered},
	{level: trivyx.LevelWarn, text: "Unable to parse go.sum", verdict: logFileGap, gap: gapLockUnread},
	{level: trivyx.LevelWarn, text: "Version matching error", verdict: logTreeGap, gap: gapVersionUnmatched,
		what: "Trivy 가 어떤 패키지의 버전을 취약점 목록의 버전 범위와 비교하지 못했어요. Trivy 는 그런 패키지를 취약하지 않은 것으로 넘겨요."},
	{level: trivyx.LevelWarn, text: "`package-lock.json` contains broken link with empty `resolved` field.", prefix: true, verdict: logTreeGap, gap: gapPackageSkipped,
		what: "package-lock.json 의 어떤 항목이 깨져 있어서(resolved 가 빈 링크) Trivy 가 그 패키지를 건너뛰었어요."},
	{level: trivyx.LevelWarn, text: "Invalid package-lock.json file.", prefix: true, verdict: logTreeGap, gap: gapPackageSkipped,
		what: "package-lock.json 의 어떤 항목은 경로에서 패키지 이름을 알 수 없어서 Trivy 가 건너뛰었어요."},
	{level: trivyx.LevelWarn, text: "Protocol error", verdict: logTreeGap, gap: gapPackageSkipped,
		what: "yarn.lock 의 어떤 항목은 Trivy 가 모르는 방식(프로토콜)으로 받는 패키지라서 건너뛰었어요."},
	{level: trivyx.LevelWarn, text: "Unable to resolve. Both the version and branch fields are empty.", verdict: logTreeGap, gap: gapPackageSkipped,
		what: "Package.resolved 의 어떤 항목에는 버전도 브랜치도 없어서 Trivy 가 건너뛰었어요."},
	{level: trivyx.LevelWarn, text: "Cannot parse .NET library version", verdict: logTreeGap, gap: gapPackageSkipped,
		what: ".deps.json 의 어떤 라이브러리는 이름과 버전을 나눌 수 없어서 Trivy 가 건너뛰었어요."},
	{level: trivyx.LevelWarn, text: "Cannot parse dependency", verdict: logTreeGap, gap: gapPackageSkipped,
		what: "mix.lock 의 어떤 줄은 Trivy 가 해석하지 못해서 건너뛰었어요."},
	// The packages of an operating system, when the tree holds the files of one (a root file system that was
	// checked in). These count only when there are such packages (logOSGap).
	{level: trivyx.LevelWarn, text: "This OS version is no longer supported by the distribution", verdict: logOSGap, gap: gapOSUnmatched,
		what: "저장소 안에 운영체제의 패키지 목록이 있는데, 그 운영체제 버전은 지원이 끝났어요. 지원이 끝난 뒤에 알려진 취약점은 목록에 없어서 Trivy 가 찾지 못해요."},
	{level: trivyx.LevelWarn, text: "This OS version is not on the EOL list", verdict: logOSGap, gap: gapOSUnmatched,
		what: "저장소 안에 운영체제의 패키지 목록이 있는데, Trivy 가 그 운영체제 버전을 몰라요. 고정해 둔 Trivy 보다 새 버전이거나 잘못 적힌 버전이면 취약점 대조가 빠졌을 수 있어요."},
	{level: trivyx.LevelWarn, text: "Unsupported os", verdict: logOSGap, gap: gapOSUnmatched,
		what: "저장소 안에 운영체제의 패키지 목록이 있는데, Trivy 는 그 운영체제의 취약점 정보를 갖고 있지 않아서 아무것도 대조하지 않았어요."},
	{level: trivyx.LevelWarn, text: "Mixing Alpine versions is unsupported", verdict: logOSGap, gap: gapOSUnmatched,
		what: "저장소 안의 Alpine 패키지 목록이 운영체제 버전과 다른 버전의 저장소에서 온 것이에요. Trivy 는 이런 조합을 정확히 대조하지 못해요."},
	{level: trivyx.LevelWarn, text: "Invalid version found", verdict: logTreeGap, gap: gapPackageSkipped,
		what: "운영체제 패키지 목록(apk)의 어떤 패키지는 버전이 잘못 적혀 있어서 Trivy 가 대조하지 못했어요."},
	{level: trivyx.LevelWarn, text: "Parse error", verdict: logTreeGap, gap: gapPackageSkipped,
		what: "운영체제 패키지 목록(dpkg)의 일부를 Trivy 가 해석하지 못해서 그 부분의 패키지는 건너뛰었어요."},
	{level: trivyx.LevelWarn, text: "Invalid version", verdict: logTreeGap, gap: gapPackageSkipped,
		what: "운영체제 패키지 목록(dpkg)의 어떤 패키지는 버전이 잘못 적혀 있어서 Trivy 가 건너뛰었어요."},
	{level: trivyx.LevelWarn, text: "Invalid source version", verdict: logTreeGap, gap: gapPackageSkipped,
		what: "운영체제 패키지 목록(dpkg)의 어떤 패키지는 원본 패키지의 버전이 잘못 적혀 있어서 Trivy 가 건너뛰었어요."},
	{level: trivyx.LevelWarn, text: "Some OS packages were skipped due to mismatched PURL namespace", verdict: logTreeGap, gap: gapPackageSkipped,
		what: "운영체제 패키지 목록의 일부 패키지는 그 운영체제의 것이 아니라고 보아 Trivy 가 건너뛰었어요."},
	// A check that is left out — because it wants another version of Trivy, or because Trivy cannot read what
	// the check says about itself: the pin and the checks do not fit.
	{level: trivyx.LevelWarn, text: "Module will be skipped as current version of Trivy is older", prefix: true, verdict: logFailed},
	{level: trivyx.LevelWarn, text: "Failed to parse minimum trivy version", prefix: true, verdict: logFailed},
	{level: trivyx.LevelWarn, text: "Failed to retrieve metadata", verdict: logFailed},
	{level: trivyx.LevelWarn, text: "Check ID is empty", verdict: logFailed},
}

// ruleFor finds what a line means. ok is false for a line no rule covers.
func ruleFor(line trivyx.LogLine) (rule logRule, ok bool) {
	for _, candidate := range logRules {
		if candidate.level != line.Level {
			continue
		}
		if candidate.text == line.Text || (candidate.prefix && strings.HasPrefix(line.Text, candidate.text)) {
			return candidate, true
		}
	}
	return logRule{}, false
}

// judge reads the warnings and errors of a run, whose report is given. What Trivy left out becomes a finding;
// what makes the run worthless is returned as an error.
func (s *scan) judge(r trivyRun, lines []trivyx.LogLine, report *trivyx.Report) error {
	osPackages := 0
	if report != nil {
		for _, result := range report.Results {
			if result.Class == trivyx.ClassOSPkgs {
				osPackages += len(result.Packages)
			}
		}
	}
	var failed []string
	fail := func(line trivyx.LogLine) {
		if text := line.Level + " " + quoted(line.Text); len(failed) < 5 && !contains(failed, text) {
			failed = append(failed, text)
		}
	}
	// What the run over a plan could not examine is reported once the run is known to count: of a run that
	// fails, the plan as a whole is reported as not examined (plans).
	var ofPlan []core.Finding
	for _, line := range lines {
		if line.Level != trivyx.LevelWarn && line.Level != trivyx.LevelError {
			continue
		}
		rule, known := ruleFor(line)
		switch {
		case !known && line.Level == trivyx.LevelError:
			fail(line)
			continue
		case !known:
			rule = logRule{verdict: logTreeGap, gap: gapScannerWarning,
				what: "Trivy 가 경고를 남겼는데 secgate 는 이 경고가 무엇을 건너뛰었다는 뜻인지 몰라요. 모르는 경고를 \"전부 검사했다\"로 볼 수는 없어요."}
		}
		if r.plan == planSnapshot && !r.planted && (rule.verdict == logFileGap || rule.verdict == logTreeGap || rule.verdict == logModuleGap) {
			// The paths in such a line are those of the code Trivy made of the plan, and name nothing of the
			// tree. Whatever they are, the part that was not examined is a part of the plan.
			ofPlan = append(ofPlan, planPartGap(r.planPath, rule))
			continue
		}
		if rule.verdict == logFileGap && rule.gap == gapIaCUnparsed && !r.planted && r.plan == 0 {
			// Trivy said something about the file: it is accounted for, whatever comes of it (see unreported).
			if rel, ok := treePath(r.sub, line.Attrs["file_path"]); ok {
				s.spoken[rel] = true
			}
		}
		if rule.verdict == logFileGap && harmlessParseFailure(line) {
			continue
		}
		if rule.verdict == logOSGap {
			if osPackages == 0 {
				continue
			}
			rule.verdict = logTreeGap
		}
		if (r.planted || r.plan == planJSON) && rule.verdict != logFine && rule.verdict != logNoted {
			// The planted files are known to be sound: a gap there means Trivy does not work as expected. So is
			// the code secgate writes of a plan: a part of it left out leaves the plan as a whole not examined.
			fail(line)
			continue
		}
		switch rule.verdict {
		case logFine:
		case logNoted:
			s.warned[line.Text]++
		case logFailed:
			fail(line)
		case logModuleGap:
			s.moduleGap(r, line)
		case logFileGap:
			reported := line.Attrs["file_path"]
			rel, ok := treePath(r.sub, reported)
			if reported == "." {
				// The scanned folder itself: a chart at its top.
				rel, ok = r.sub, true
			}
			if !ok {
				s.addGap(treeGap(primaryCheck[r.scanner], rule.gap, "검사하지 못한 파일이 있어요: Trivy "+quoted(line.Text), fileGapWhat(rule.gap)))
				continue
			}
			if rule.gap == gapHelmUnrendered {
				rel = chartFile(rel)
			}
			if !s.reportable(r.scanner, rel) {
				s.dropped++
				continue
			}
			s.addGap(fileGap(rule.gap, rel))
		case logTreeGap:
			title := "검사하지 못한 부분이 있어요: Trivy " + quoted(line.Text)
			what := rule.what
			if detail := safeDetail(line.Attrs["err"]); detail != "" && rule.gap == gapVersionUnmatched {
				title += " (" + detail + ")"
			}
			s.addGap(treeGap(primaryCheck[r.scanner], rule.gap, title, what))
		}
	}
	if len(failed) > 0 {
		return fmt.Errorf("Trivy 의 로그에 이 검사를 믿을 수 없게 하는 내용이 있어요: %s", strings.Join(failed, ", "))
	}
	for _, f := range ofPlan {
		s.addGap(f)
	}
	return nil
}

func contains(list []string, s string) bool {
	for _, item := range list {
		if item == s {
			return true
		}
	}
	return false
}

// harmlessParseFailure reports whether a parse error is about a file that sets nothing up: Trivy takes a
// ".dockerignore" for a container build file by its name, and reports a build file without any instruction as
// broken.
func harmlessParseFailure(line trivyx.LogLine) bool {
	if line.Text != "Failed to parse file" || line.Source != "dockerfile scanner" {
		return false
	}
	return strings.HasSuffix(strings.ToLower(line.Attrs["file_path"]), ".dockerignore") ||
		strings.HasSuffix(line.Attrs["err"], "file with no instructions")
}

// chartFile names the file a finding about a Helm chart is reported at: the chart's Chart.yaml, or the archive.
func chartFile(chart string) string {
	if isArchiveName(path.Base(chart)) {
		return chart
	}
	return path.Join(chart, "Chart.yaml")
}

// fileGap builds the finding for a file a scanner named as not examined.
func fileGap(id, rel string) core.Finding {
	switch id {
	case gapSecretUnread:
		return secretUnreadGap(rel, "Trivy 가 이 파일을 읽는 도중 오류가 나서 뒷부분은 검사하지 못했어요.")
	case gapHelmUnrendered:
		return helmUnrenderedGap(rel)
	case gapLockUnread:
		return lockUnreadGap(rel, "go.sum")
	}
	check := checks.IaCMisconfig.ID
	if isDockerfile(path.Base(rel)) {
		check = checks.ContainerBuild.ID
	}
	return iacUnparsedGap(check, rel)
}

func fileGapWhat(id string) string {
	switch id {
	case gapSecretUnread:
		return "Trivy 가 어떤 파일을 읽는 도중 오류가 나서 끝까지 검사하지 못했어요. 어떤 파일인지는 로그에 남지 않았어요."
	case gapHelmUnrendered:
		return "Trivy 가 Helm 차트 하나를 매니페스트로 만들지 못해 검사하지 못했어요. 어떤 차트인지는 로그에서 알 수 없었어요."
	case gapLockUnread:
		return "Trivy 가 go.sum 을 읽지 못했어요. Go 1.17 이전 모듈이라면 간접 의존성이 검사에서 빠졌어요."
	}
	return "Trivy 가 설정 파일 하나를 해석하지 못해 검사하지 못했어요. 어떤 파일인지는 로그에서 알 수 없었어요(저장소 밖을 가리키는 경로)."
}

// moduleGap records a Terraform module Trivy did not load. The line says where the module is called:
//
//	module="root" loc="infra/main.tf:13-16" err="…"
//
// The reason Trivy gives is not copied: it holds the address the module was to be fetched from, and such an
// address can carry a password.
func (s *scan) moduleGap(r trivyRun, line trivyx.LogLine) {
	file, start, end := splitRange(line.Attrs["loc"])
	rel, ok := treePath(r.sub, file)
	if !ok || file == "" {
		s.addGap(treeGap(checks.IaCMisconfig.ID, gapTerraformModule, "불러오지 못한 Terraform 모듈이 있어요",
			"Terraform 모듈 하나를 불러오지 못해 그 모듈이 만드는 자원은 검사되지 않았어요. 모듈을 부르는 위치는 로그에서 알 수 없었어요."))
		return
	}
	if !s.reportable(r.scanner, rel) {
		s.dropped++
		return
	}
	// The line the module block starts with identifies the call, wherever edits above move it to.
	anchor := ""
	if text, ok := s.lines.text(rel, start); ok {
		anchor = core.AnchorOf(text)
	}
	s.addGap(moduleGap(rel, start, end, anchor))
}

// splitRange splits "path:start-end" as Trivy writes a range of lines.
func splitRange(loc string) (file string, start, end int) {
	colon := strings.LastIndexByte(loc, ':')
	if colon < 0 {
		return loc, 0, 0
	}
	first, last, _ := strings.Cut(loc[colon+1:], "-")
	start, err := strconv.Atoi(first)
	if err != nil || start < 0 {
		return loc, 0, 0
	}
	if end, err = strconv.Atoi(last); err != nil || end < start {
		end = start
	}
	return loc[:colon], start, end
}

// safeDetail returns the reason of a warning when it can be shown: short, and nothing that looks like a path
// or an address.
func safeDetail(text string) string {
	text = strings.TrimSpace(text)
	if text == "" || len(text) > 120 || strings.ContainsAny(text, `/\`) {
		return ""
	}
	return text
}

// resolve turns a path Trivy reports — relative to the folder it scanned, sub — into a path of the tree, "."
// being the tree itself. A path may lead out of the scanned folder and still lie in the tree: a module that a
// folder scanned on its own (isSubRoot) takes from a folder next to it. inside is false for a path that leaves
// the tree, and for an absolute one.
func resolve(sub, reported string) (rel string, inside bool) {
	// A path that is absolute on any system — a drive letter, UNC, a leading "/" or "\" — is outside on every
	// system: Trivy may report a path written on another one (a list of downloaded modules, say), and taking
	// it for a path of the tree would place a result in the tree that came from elsewhere.
	if reported == "" || fsx.AbsAnywhere(reported) {
		return "", false
	}
	rel = path.Join(sub, strings.ReplaceAll(reported, `\`, "/"))
	if rel == ".." || strings.HasPrefix(rel, "../") {
		return "", false
	}
	return rel, true
}

// treePath turns a path Trivy reports into the path of a file or folder of the tree. ok is false for a path
// outside the tree and for the tree itself.
func treePath(sub, reported string) (rel string, ok bool) {
	rel, inside := resolve(sub, reported)
	if !inside || rel == "." {
		return "", false
	}
	return rel, true
}

// leavesTree reports whether a path Trivy reports lies outside the tree.
func leavesTree(sub, reported string) bool {
	_, inside := resolve(sub, reported)
	return !inside
}

// reportable reports whether something a scanner could not examine at a path of the tree is the project's to
// answer for. A file the project does not own is not — except what Terraform downloaded for it: a module in
// ".terraform" is foreign code, and what it sets up is the project's infrastructure. The exclude list of the
// configuration applies, but not to credentials: those are a leak in any folder.
func (s *scan) reportable(scanner, rel string) bool {
	if scanner == scannerSecret {
		return !s.env.Foreign(rel)
	}
	if s.excluded(rel) {
		return false
	}
	return !s.env.Foreign(rel) || inTerraformData(rel)
}

// excluded reports whether the configuration takes a path out of the examination.
func (s *scan) excluded(rel string) bool {
	return glob.Any(s.env.Config.Exclude, glob.Clean(rel))
}

// lineReader gives the text of a line of a file of the tree. It keeps the file it read last: what is asked
// about comes file by file.
type lineReader struct {
	env   *engine.Env
	file  string
	lines []string
}

// text returns line number (counted from 1) of the file at rel. ok is false when there is no such line or the
// file cannot be read as a whole.
func (l *lineReader) text(rel string, number int) (string, bool) {
	if number <= 0 {
		return "", false
	}
	if l.file != rel || l.lines == nil {
		data, err := l.env.ReadFile(rel)
		if err != nil {
			return "", false
		}
		l.file, l.lines = rel, strings.Split(string(data), "\n")
	}
	if number > len(l.lines) {
		return "", false
	}
	return l.lines[number-1], true
}

func inTerraformData(rel string) bool {
	for _, segment := range strings.Split(rel, "/") {
		if segment == terraformData {
			return true
		}
	}
	return false
}

// addGap records something that was not examined, once, and only the first of each kind one by one.
func (s *scan) addGap(f core.Finding) {
	key := strings.Join([]string{f.Check, f.ID, f.Location.Path, f.Anchor, strconv.Itoa(f.Location.Line)}, "|")
	if s.gapSeen[key] {
		return
	}
	s.gapSeen[key] = true
	group := f.Check + "|" + f.ID
	s.gapCount[group]++
	if s.gapCount[group] <= maxListed {
		s.res.Add(f)
	}
}

// closeBooks writes down what the run as a whole has to say: the gaps that were not listed one by one, the
// warnings that were noted, and what was left out because it is not the project's.
func (s *scan) closeBooks() {
	groups := make([]string, 0, len(s.gapCount))
	gaps := map[string]int{}
	for group, n := range s.gapCount {
		groups = append(groups, group)
		_, id, _ := strings.Cut(group, "|")
		gaps[id] += n
	}
	sort.Strings(groups)
	for _, group := range groups {
		if n := s.gapCount[group]; n > maxListed {
			check, id, _ := strings.Cut(group, "|")
			s.res.Add(gapOverflow(check, id, n-maxListed))
		}
	}
	if len(gaps) > 0 {
		s.res.Stats["gaps"] = gaps
	}
	if len(s.warned) > 0 {
		texts := make([]string, 0, len(s.warned))
		for text := range s.warned {
			texts = append(texts, text)
		}
		sort.Strings(texts)
		parts := make([]string, 0, len(texts))
		for _, text := range texts {
			parts = append(parts, fmt.Sprintf("%s %d번", quoted(text), s.warned[text]))
		}
		s.res.Note("Trivy 가 남긴 경고 가운데 검사 범위를 줄이지는 않지만 알아 둘 것: %s", strings.Join(parts, ", "))
	}
	if s.dropped > 0 {
		s.res.Stats["droppedForeign"] = s.dropped
		s.res.Note("프로젝트의 파일이 아니거나 exclude 로 범위에서 뺀 위치의 결과 %d건은 보고하지 않았어요.", s.dropped)
	}
}

// scanned is one finished run.
type scanned struct {
	run trivyRun
	out *trivyOutput
}

// scanTree runs a scan over a folder that has the layout of the tree, and once more over each folder in it that
// Trivy leaves out of the scan of the folder above (isSubRoot). root is the tree itself or something built to
// take its place — a copy, in which a folder that holds nothing to examine does not exist (derived).
func (s *scan) scanTree(ctx context.Context, base trivyRun, root string, derived bool) ([]scanned, error) {
	var all []scanned
	for _, sub := range append([]string{""}, s.inv.subRoots...) {
		r := base
		r.sub, r.root = sub, root
		r.target = filepath.Join(root, filepath.FromSlash(sub))
		if sub != "" {
			r.name += "-" + strings.ReplaceAll(sub, "/", "_")
			if _, err := os.Stat(r.target); derived && errors.Is(err, os.ErrNotExist) {
				continue
			}
		}
		out, err := s.trivy(ctx, r)
		if err != nil {
			return all, err
		}
		all = append(all, scanned{run: r, out: out})
	}
	return all, nil
}
