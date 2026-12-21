package semgrep

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/seraphicness/secgate/internal/checks"
	"github.com/seraphicness/secgate/internal/core"
	"github.com/seraphicness/secgate/internal/engine"
	"github.com/seraphicness/secgate/internal/toolchain"
)

// ID is the provider's name in configuration and results.
const ID = "semgrep"

// imageName is Semgrep's entry in the pin list.
const imageName = "semgrep"

// Where the stage and the rules appear inside the container.
const (
	mountPoint = "/src"
	rulesMount = "/rules"
)

// Bounds on one run of Semgrep.
const (
	defaultRuleTimeout = 30 // seconds per rule and file
	maxRuleTimeout     = 600
	maxStdout          = maxReportBytes
)

type provider struct{}

// New returns the provider.
func New() engine.Provider { return provider{} }

func (provider) Info() engine.ProviderInfo {
	return engine.ProviderInfo{
		ID:      ID,
		Title:   "Semgrep — 소스 코드 정적 분석",
		Stage:   core.StageSource,
		Checks:  []engine.CheckSpec{checks.SASTCode},
		Timeout: 30 * time.Minute,
	}
}

// settings are the keys under providers.semgrep besides the common ones. Anything else written there is an
// error.
type settings struct {
	// Rules are rule files, or folders whose .yml/.yaml files are rule files, relative to the policy folder.
	Rules []string `yaml:"rules"`
	// Builtin runs the rules secgate ships (default true).
	Builtin *bool `yaml:"builtin"`
	// RuleTimeout is how many seconds one rule may take on one file (default 30, at most 600).
	RuleTimeout int `yaml:"ruleTimeout"`
	// AllowUncovered lists extensions (".sh") whose files may go unexamined by every rule: they are counted in
	// a note instead of being reported as gaps.
	AllowUncovered []string `yaml:"allowUncovered"`
}

func (s settings) builtin() bool { return s.Builtin == nil || *s.Builtin }

func (s settings) validate() (map[string]bool, error) {
	if s.RuleTimeout < 0 || s.RuleTimeout > maxRuleTimeout {
		return nil, fmt.Errorf("providers.semgrep.ruleTimeout 은 1 에서 %d 사이의 초여야 해요", maxRuleTimeout)
	}
	allowed := make(map[string]bool, len(s.AllowUncovered))
	for _, ext := range s.AllowUncovered {
		e := strings.ToLower(strings.TrimSpace(ext))
		if !strings.HasPrefix(e, ".") || len(e) < 2 || len(e) > 16 || strings.ContainsAny(e[1:], "./\\* ") {
			return nil, fmt.Errorf("providers.semgrep.allowUncovered 의 %q 는 \".sh\" 같은 확장자여야 해요", clean(ext, 40))
		}
		allowed[e] = true
	}
	return allowed, nil
}

func (s settings) timeout() int {
	if s.RuleTimeout == 0 {
		return defaultRuleTimeout
	}
	return s.RuleTimeout
}

func (provider) Applicable(_ context.Context, env *engine.Env) (bool, string, error) {
	var cfg settings
	if err := env.Decode(&cfg); err != nil {
		return false, "", err
	}
	found := false
	stop := errors.New("found")
	err := env.Walk(func(rel string, _ fs.DirEntry) error {
		if isSource(rel) || len(cfg.Rules) > 0 {
			found = true
			return stop
		}
		return nil
	})
	if err != nil && !errors.Is(err, stop) {
		return false, "", err
	}
	if !found {
		return false, "정적 분석할 소스 코드 파일이 없어요", nil
	}
	return true, "", nil
}

// runContainer runs Semgrep. Tests replace it with a stand-in that answers with recorded output.
var runContainer = func(ctx context.Context, tools *toolchain.Toolchain, c toolchain.Container) (*toolchain.Output, error) {
	return tools.RunContainer(ctx, c)
}

func (provider) Run(ctx context.Context, env *engine.Env) (*core.Result, error) {
	res := core.NewResult(ID, core.StageSource)
	var cfg settings
	if err := env.Decode(&cfg); err != nil {
		return res, err
	}
	allowed, err := cfg.validate()
	if err != nil {
		return res, err
	}
	img, err := env.Tools.Image(imageName)
	if err != nil {
		return res, err
	}
	res.Tool = &core.ToolInfo{Name: "semgrep", Version: img.Tag, Digest: img.Digest}
	honor := env.HonorSuppressions()

	rules, err := loadRules(env.PolicyDir, cfg)
	if err != nil {
		return res, err
	}
	st, err := newStage(env.WorkDir)
	if err != nil {
		return res, err
	}
	gaps, err := st.fill(env, honor)
	res.Add(gaps...)
	if err != nil {
		return res, err
	}
	ruleDir := filepath.Join(env.WorkDir, "rules")
	if err := rules.write(ruleDir); err != nil {
		return res, err
	}
	plant := plantCanary(st.token, honor)
	if err := plant.write(filepath.Join(st.dir, st.canary), ruleDir); err != nil {
		return res, err
	}

	out, err := runContainer(ctx, env.Tools, container(st.dir, ruleDir, honor, cfg.timeout()))
	if err != nil {
		return res, fmt.Errorf("Semgrep 을 실행하지 못했어요: %w", err)
	}
	if out.StdoutTruncated {
		return res, fmt.Errorf("Semgrep 의 보고서가 %d 바이트를 넘어 잘렸어요", maxStdout)
	}
	if out.ExitCode != 0 {
		return res, fmt.Errorf("Semgrep 이 종료 코드 %d 로 끝났어요: %s", out.ExitCode, clean(tail(string(out.Stderr), 600), 600))
	}
	report, err := parseOutput(out.Stdout)
	if err != nil {
		return res, err
	}
	if report.Version != img.Tag {
		return res, fmt.Errorf("Semgrep 이 버전 %q 라고 알려요 (고정한 버전은 %s)", clean(report.Version, 40), img.Tag)
	}
	reading, err := interpret(report, st, rules, plant, honor)
	if reading != nil {
		res.Add(reading.gaps...)
	}
	if err != nil {
		return res, err
	}
	res.Add(reading.findings...)
	uncovered, allowedCount, other := reading.uncovered(allowed)
	res.Add(uncovered...)

	res.Stats = map[string]any{
		"rules": rules.count(), "filesStaged": len(st.files), "filesScanned": len(reading.scanned),
	}
	if honor {
		res.Note("정책이 검사 대상 안의 예외를 인정해요(policy.suppressions: honor): nosemgrep 주석과 .semgrepignore 파일 %d개가 효력을 가졌어요.", len(st.ignores))
	} else {
		if len(st.ignores) > 0 {
			res.Note("검사 대상 안의 .semgrepignore 파일 %d개는 쓰지 않았어요 (정책이 검사 대상 안의 예외를 인정하지 않아요).", len(st.ignores))
		}
		if reading.ignored > 0 {
			res.Note("nosemgrep 주석이 붙은 문제 %d개도 보고했어요.", reading.ignored)
		}
	}
	if n := len(st.transcoded) + len(st.bomless); n > 0 {
		res.Note("UTF-16·UTF-32 로 저장됐거나 BOM 으로 시작하는 파일 %d개는 UTF-8 사본으로 검사했어요 (줄 번호는 원본과 같아요).", n)
	}
	if allowedCount > 0 {
		res.Note("설정(allowUncovered)에 따라 어떤 규칙도 보지 않은 소스 파일 %d개를 문제로 적지 않았어요.", allowedCount)
	}
	if other+st.skippedNon > 0 {
		res.Note("소스 코드로 치지 않는 파일 %d개는 이번 규칙의 대상이 아니라서 검사되지 않았어요.", other+st.skippedNon)
	}
	res.Note("Semgrep 오픈 소스 엔진으로 파일 하나씩 분석했어요. 여러 파일에 걸친 데이터 흐름은 보지 않았어요.")
	return res, nil
}

// container describes the one run of Semgrep. The toolchain's defaults stay as they are: no network, a
// read-only root file system, all capabilities dropped. Semgrep writes its settings and logs below HOME,
// which is pointed at the in-memory /tmp.
func container(stageDir, ruleDir string, honor bool, ruleTimeout int) toolchain.Container {
	return toolchain.Container{
		Image:      imageName,
		Entrypoint: "semgrep",
		Args:       arguments(honor, ruleTimeout),
		Mounts: []toolchain.Mount{
			{Source: stageDir, Target: mountPoint, ReadOnly: true},
			{Source: ruleDir, Target: rulesMount, ReadOnly: true},
		},
		Env: map[string]string{
			"HOME":                         "/tmp",
			"SEMGREP_ENABLE_VERSION_CHECK": "0",
			"SEMGREP_SEND_METRICS":         "off",
		},
		WorkDir:   mountPoint,
		MaxStdout: maxStdout,
	}
}

// arguments is Semgrep's command line; each flag is explained in the package documentation.
func arguments(honor bool, ruleTimeout int) []string {
	args := []string{
		"scan", "--json", "--verbose",
		"--metrics", "off", "--disable-version-check", "--oss-only",
		"--no-rewrite-rule-ids", "--no-git-ignore",
		"--max-target-bytes", "0",
		"--timeout", strconv.Itoa(ruleTimeout), "--timeout-threshold", "0",
	}
	if !honor {
		args = append(args, "--disable-nosem")
	}
	return append(args, "--config", rulesMount, mountPoint)
}

func tail(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[len(s)-n:]
}
