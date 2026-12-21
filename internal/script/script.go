// Package script runs rules that the users of secgate write themselves, in Starlark (go.starlark.net), over
// the files of the examined tree: a project's own conventions ("every Dockerfile pins its base image by
// digest", "no configuration file sets debug: true") without rebuilding the engine.
//
// # How a script runs
//
// A script is a file "<name>.star" in the script folder that the configuration names. It defines a function
// check() without parameters; the host runs the module and then calls check(). Inside, the script sees the
// files of the tree through the functions listed in api.go (files, exists, read, lines, grep, re_search,
// re_findall, decode, read_json, read_yaml, read_toml, safe_text) and reports with report(...). Its findings belong to the
// check script.custom and get the id "<name>.<id>" ("gap.<name>.<id>" for kind gap), so a script can neither
// take the id of another provider's finding nor see, change or remove one: it only adds findings to its own
// result, and the gate judges them like any other.
//
// The dialect has every option of the library off: no recursion (a recursive call is an error at once), no
// while loops, no if or for at the top level, no reassigned globals, no sets. load() reads modules only from
// the script folder ("lib.star", "sub/lib.star"; no "..", no absolute path) and never from the examined tree.
//
// What the host refuses a script, each on the strict side:
//
//   - The file system, the network, processes, the environment, the clock and randomness: the interpreter's
//     universe has none of them, and the host offers none. The libraries lib/time, lib/json and lib/math are
//     not predeclared. print() is kept, bounded, for the log at debug level only.
//   - A file outside its view: the files a script sees are those the engine's walk visits (Env.Walk): regular
//     files, no symbolic links, nothing excluded by the configuration, nothing that is not the project's own
//     (§12 of the design). Asking for any other path ends the script with an error. A file whose name holds
//     a control character, a character that reorders or hides text, or bytes that are not UTF-8 is not shown
//     at all and is reported as gap.script-file-name.
//   - Unbounded work: a step budget (maxSteps, default 50,000,000), a wall-clock bound per script
//     (scriptTimeout, default 60s), a bound per script or module file (64 KiB) and on modules (16), a read
//     bound per file (maxReadBytes, default 1 MiB) and in total per script (256 MiB), a bound on every list the
//     host returns (100,000 items) and on every string it accepts (1 MiB), 256 distinct patterns per script,
//     findings per script (maxFindings, default 1000), 16 KiB of print() output.
//   - A finding that breaks the rules of report.go: missing or malformed id, severity or title; text with a
//     control or hidden character or over its length (title 300, description 2000, remediation 1200,
//     evidence 800 characters; line feeds only in description and remediation); an anchor over 1000 bytes
//     (the anchor is only hashed into the fingerprint, never shown); a line without a path, a line below 0 or
//     above 10,000,000, an end line before the line; a path the script cannot see; a kind other than sast, iac, ci, config, secret,
//     supply-chain or gap. Such a finding is not repaired: the script stops.
//
// Text of a finding is masked like evidence (internal/redact, every pattern), the title and the remediation
// included: the engine masks those two only lightly, as text secgate wrote, and a script may put text of the
// tree there.
//
// Every way a script can end without finishing is a high gap finding that names the script, never a pass:
// gap.script-error (syntax or run-time error, fail(), no check(), a module that cannot be loaded, a host
// function that panicked), gap.script-limit (a bound reached, the run cancelled), gap.script-finding (a
// finding refused) and gap.script-unreadable (the script file cannot be read). The findings reported before
// the end are kept. A file a script asked for and did not get is a medium gap that names the file and the
// script: gap.script-file-too-large, gap.script-file-unreadable, gap.script-file-undecodable; the script gets
// None for it and goes on.
//
// The decoders (decode.go, docparse.go, doctoml.go) are strict: not UTF-8, a byte order mark in JSON, a key
// written twice, a second YAML document, a YAML merge key or tag of its own, trailing data, nesting beyond 64
// levels, more than 100,000 values (YAML aliases counted each time they are followed), more than 10,000
// entries in one mapping, a number spelled with more than 100 characters, an integer beyond 64 bits — each is
// an error.
//
// Results are deterministic for one tree, one configuration and one library version: the file list is
// sorted, Starlark's dictionaries keep insertion order, and nothing that varies between runs is offered.
//
// # Settings (providers.script)
//
//	dir            folder of the scripts, relative to the policy folder (the folder of the configuration, or
//	               its copy from the base branch when a pull request is examined). Required with scripts.
//	scripts        the script files to run, in that order ("dockerfile_digest.star"). The script's name is
//	               the file name without ".star", "_" written as "-"; it must be lowercase letters, digits and
//	               dashes. Without scripts the provider is not applicable.
//	treeScripts    false (default): a script folder that lies inside the examined tree is refused, because
//	               the tree must not supply the rules it is judged by. true allows it, for a repository that
//	               keeps its own rules and is examined without a separate policy folder.
//	maxSteps       step budget of one script, 1 to 1,000,000,000 (default 50,000,000).
//	scriptTimeout  wall-clock bound of one script, up to 10m (default 60s).
//	maxReadBytes   bound on one file handed to a script, up to engine.MaxFileBytes (default 1 MiB).
//	maxFindings    findings one script may report, up to 10,000 (default 1000).
//
// # What this package does not examine or bound
//
// TestKnownGaps pins each point with a control.
//
//   - Memory. The library has no allocation accounting and a script runs in the engine's process: a single
//     operation such as "a" * 500000000 allocates hundreds of megabytes within a handful of steps. The design
//     (§4) asks for a separate worker process with a memory limit; this package does not provide it yet.
//   - Time inside one built-in operation of the interpreter (multiplying or printing huge integers, sorting
//     a huge list): the cancellation is noticed only between two calls, so the time bound can be overrun by
//     the duration of one operation. The host's own functions watch the bound themselves.
//   - Go fatal errors (a stack overflow in the compiler on very long chains of operators, out of memory) end
//     the process, not just the script. The source bound of 64 KiB keeps the known compiler cases far below
//     the sizes at which they were observed.
//   - Hash flooding inside a script: Starlark's dictionaries hash short strings without a seed, so a script
//     that builds a dictionary from many keys taken from the tree can be slowed down by colliding keys. The
//     step and time bounds still end it.
//   - JSON strings with an unpaired surrogate escape ("\ud800") are decoded to U+FFFD, as encoding/json does,
//     instead of being refused.
//   - The files' content is handed over as it is: bytes that are not UTF-8 reach the script unchanged, and a
//     file in UTF-16 is not transcoded.
//   - A script is not proven by examples: the design (§4) asks every script to bring must-catch and
//     must-not-catch examples, and the host does not check that they exist or pass.
package script

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/seraphicness/secgate/internal/config"
	"github.com/seraphicness/secgate/internal/core"
	"github.com/seraphicness/secgate/internal/engine"
	"github.com/seraphicness/secgate/internal/fsx"
)

// ID is the provider id.
const ID = "script"

// CheckCustom is the check every script's findings belong to. It names no requirement of a standard: what a
// script verifies is the project's own business, and a script is not proven by the engine.
var CheckCustom = engine.CheckSpec{
	ID:    "script.custom",
	Title: "사용자 스크립트 규칙",
	Kind:  core.KindSAST,
	Mode:  core.ModePassive,
}

// Bounds on the settings.
const (
	maxStepsSetting    = 1_000_000_000
	maxTimeoutSetting  = 10 * time.Minute
	maxFindingsSetting = 10_000
	maxScripts         = 100
)

type settings struct {
	Dir           string          `yaml:"dir"`
	Scripts       []string        `yaml:"scripts"`
	TreeScripts   bool            `yaml:"treeScripts"`
	MaxSteps      uint64          `yaml:"maxSteps"`
	ScriptTimeout config.Duration `yaml:"scriptTimeout"`
	MaxReadBytes  int             `yaml:"maxReadBytes"`
	MaxFindings   int             `yaml:"maxFindings"`
}

type provider struct{}

// New returns the script provider.
func New() engine.Provider { return provider{} }

func (provider) Info() engine.ProviderInfo {
	return engine.ProviderInfo{
		ID:      ID,
		Title:   "사용자 스크립트 (Starlark)",
		Stage:   core.StageSource,
		Checks:  []engine.CheckSpec{CheckCustom},
		Timeout: 30 * time.Minute,
	}
}

func (provider) Applicable(_ context.Context, env *engine.Env) (bool, string, error) {
	s, _, err := readSettings(env)
	if err != nil {
		return false, "", err
	}
	if len(s.Scripts) == 0 {
		return false, "설정 providers.script.scripts 에 스크립트가 없어요", nil
	}
	return true, "", nil
}

// readSettings reads and checks the settings, and returns the limits they give.
func readSettings(env *engine.Env) (settings, Limits, error) {
	var s settings
	if err := env.Decode(&s); err != nil {
		return s, Limits{}, fmt.Errorf("providers.script 설정을 읽지 못했어요: %w", err)
	}
	lim := DefaultLimits()
	if len(s.Scripts) == 0 {
		return s, lim, nil
	}
	if len(s.Scripts) > maxScripts {
		return s, lim, fmt.Errorf("providers.script.scripts 는 %d개까지예요", maxScripts)
	}
	if s.Dir == "" {
		return s, lim, errors.New("providers.script.dir 에 스크립트 폴더를 적어 주세요")
	}
	if !localPath(s.Dir) {
		return s, lim, fmt.Errorf("providers.script.dir %q 는 정책 폴더 안의 상대 경로여야 해요", s.Dir)
	}
	switch {
	case s.MaxSteps > maxStepsSetting:
		return s, lim, fmt.Errorf("providers.script.maxSteps 는 %d 이하여야 해요", maxStepsSetting)
	case s.ScriptTimeout < 0 || s.ScriptTimeout.Std() > maxTimeoutSetting:
		return s, lim, fmt.Errorf("providers.script.scriptTimeout 은 %s 이하여야 해요", maxTimeoutSetting)
	case s.MaxReadBytes < 0 || s.MaxReadBytes > engine.MaxFileBytes:
		return s, lim, fmt.Errorf("providers.script.maxReadBytes 는 %d 이하여야 해요", engine.MaxFileBytes)
	case s.MaxFindings < 0 || s.MaxFindings > maxFindingsSetting:
		return s, lim, fmt.Errorf("providers.script.maxFindings 는 %d 이하여야 해요", maxFindingsSetting)
	}
	if s.MaxSteps > 0 {
		lim.MaxSteps = s.MaxSteps
	}
	if s.ScriptTimeout > 0 {
		lim.Timeout = s.ScriptTimeout.Std()
	}
	if s.MaxReadBytes > 0 {
		lim.MaxReadBytes = s.MaxReadBytes
	}
	if s.MaxFindings > 0 {
		lim.MaxFindings = s.MaxFindings
	}
	seen := make(map[string]bool, len(s.Scripts))
	for _, file := range s.Scripts {
		name, err := nameOf(file)
		if err != nil {
			return s, lim, err
		}
		if seen[name] {
			return s, lim, fmt.Errorf("providers.script.scripts 에 스크립트 %s 가 두 번 있어요", name)
		}
		seen[name] = true
	}
	return s, lim, nil
}

// nameOf derives a script's name from its file name.
func nameOf(file string) (string, error) {
	if len(file) > maxModuleName || !moduleName.MatchString(file) || strings.Contains(file, "..") {
		return "", fmt.Errorf("providers.script.scripts 의 %q 는 스크립트 폴더 안의 .star 파일 이름이어야 해요", file)
	}
	base := strings.TrimSuffix(file[strings.LastIndexByte(file, '/')+1:], ".star")
	name := strings.ReplaceAll(base, "_", "-")
	if !scriptName.MatchString(name) {
		return "", fmt.Errorf("providers.script.scripts 의 %q: 파일 이름은 영어 소문자·숫자와 '-' '_' 로 지어 주세요", file)
	}
	return name, nil
}

// localPath reports whether p is a relative, clean, forward-slash path that stays below its base.
func localPath(p string) bool {
	return p != "" && !strings.Contains(p, `\`) && filepath.IsLocal(filepath.FromSlash(p)) && !strings.HasPrefix(p, "/")
}

// inside reports whether path is part of root: by name, after every link and junction is resolved, and by
// identity (fsx.Within, which errs on the side of inside).
func inside(root, path string) (bool, error) { return fsx.Within(root, path) }

func (provider) Run(ctx context.Context, env *engine.Env) (*core.Result, error) {
	res := core.NewResult(ID, core.StageSource)
	s, lim, err := readSettings(env)
	if err != nil {
		return res, err
	}
	if env.PolicyDir == "" {
		// filepath.Join would make the folder relative to the working directory.
		return res, fmt.Errorf("스크립트 폴더 %s 를 찾을 정책 폴더가 정해지지 않았어요", s.Dir)
	}
	dir := filepath.Join(env.PolicyDir, filepath.FromSlash(s.Dir))
	info, err := os.Stat(dir)
	if err != nil || !info.IsDir() {
		return res, fmt.Errorf("스크립트 폴더 %s 가 없어요", s.Dir)
	}
	in, err := inside(env.Root, dir)
	if err != nil {
		return res, fmt.Errorf("스크립트 폴더 %s 의 위치를 확인하지 못했어요: %w", s.Dir, err)
	}
	if in && !s.TreeScripts {
		return res, fmt.Errorf("스크립트 폴더 %s 가 검사하는 폴더 안에 있어요: 검사받는 쪽이 자기 규칙을 고칠 수 있어서 실행하지 않아요 "+
			"(그래도 쓰려면 설정에 treeScripts: true)", s.Dir)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return res, fmt.Errorf("스크립트 폴더 %s 를 열지 못했어요: %w", s.Dir, err)
	}
	defer root.Close()
	read := func(name string) ([]byte, error) { return readSource(root, name, lim.MaxSourceBytes) }

	tree := &envTree{env: env}
	var steps uint64
	for _, file := range s.Scripts {
		name, _ := nameOf(file)
		src, err := read(file)
		if err != nil {
			res.Add(unreadableGap(name, file, err.Error()))
			continue
		}
		out := Exec(ctx, name, src, read, tree, lim)
		steps += out.Steps
		if env.Redactor != nil {
			// The engine masks a title and a remediation only lightly, as text secgate wrote; a script may have
			// put text of the tree there, so they are masked like evidence.
			for i := range out.Findings {
				out.Findings[i].Title = env.Redactor.String(out.Findings[i].Title)
				out.Findings[i].Remediation = env.Redactor.String(out.Findings[i].Remediation)
			}
		}
		res.Add(out.Findings...)
		res.Add(out.Gaps...)
		if out.Failure != nil {
			res.Add(failureGap(name, file, out.Failure))
		}
		if env.Log != nil {
			for _, line := range out.Output {
				env.Log.Debugf("%s: %s", name, line)
			}
		}
		if ctx.Err() != nil {
			return res, ctx.Err()
		}
	}
	res.Stats = map[string]any{"scripts": len(s.Scripts), "steps": steps}
	return res, nil
}

// readSource reads a script or module file of the script folder, refusing one above max bytes. os.Root keeps
// the read inside the folder, symbolic links included.
func readSource(root *os.Root, name string, max int) ([]byte, error) {
	if len(name) > maxModuleName || !moduleName.MatchString(name) || strings.Contains(name, "..") {
		return nil, fmt.Errorf("이름 %q 를 쓸 수 없어요", shown(name, 80))
	}
	f, err := root.Open(filepath.FromSlash(name))
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, fmt.Errorf("%s 파일이 없어요", name)
		}
		return nil, fmt.Errorf("%s 를 열지 못했어요", name)
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%s 는 일반 파일이 아니에요", name)
	}
	if info.Size() > int64(max) {
		return nil, fmt.Errorf("%s 가 %d 바이트를 넘어요", name, max)
	}
	data, err := io.ReadAll(io.LimitReader(f, int64(max)+1))
	if err != nil {
		return nil, fmt.Errorf("%s 를 읽지 못했어요", name)
	}
	if len(data) > max {
		return nil, fmt.Errorf("%s 가 %d 바이트를 넘어요", name, max)
	}
	return data, nil
}

// envTree shows a script the examined tree through the engine's environment. The list of files is made once
// per provider run and shared by the scripts.
type envTree struct {
	env    *engine.Env
	files  []string
	err    error
	listed bool
}

func (t *envTree) Files() ([]string, error) {
	if !t.listed {
		t.listed = true
		t.err = t.env.Walk(func(rel string, _ fs.DirEntry) error {
			t.files = append(t.files, rel)
			return nil
		})
	}
	return t.files, t.err
}

func (t *envTree) ReadFile(rel string, max int) ([]byte, error) {
	f, err := t.env.Open(rel)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if info.Size() > int64(max) {
		return nil, errTooLarge
	}
	data, err := io.ReadAll(io.LimitReader(f, int64(max)+1))
	if err != nil {
		return nil, err
	}
	if len(data) > max {
		return nil, errTooLarge
	}
	return data, nil
}
