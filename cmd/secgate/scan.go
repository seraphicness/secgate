package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/seraphicness/secgate/internal/config"
	"github.com/seraphicness/secgate/internal/core"
	"github.com/seraphicness/secgate/internal/coverage"
	"github.com/seraphicness/secgate/internal/engine"
	"github.com/seraphicness/secgate/internal/policy"
	"github.com/seraphicness/secgate/internal/redact"
	"github.com/seraphicness/secgate/internal/report"
	"github.com/seraphicness/secgate/internal/toolchain"
)

const scanHelp = `사용법: secgate scan --out 폴더 [옵션] 트리

트리에 게이트를 돌려요: 단계의 제공자를 모두 실행하고, 커버리지를 판정하고, 트리 밖의 설정에 있는 정책으로
판정한 뒤 결과 파일과 보고서를 --out 에 써요. 종료 코드는 판정에서 나와요 (0 통과, 1 차단, 2 오류·미완료).
옵션은 트리 앞에 써요.

필수:
  --out 폴더              결과를 쓸 폴더. 없는 폴더나 빈 폴더여야 해요. 파일을 덮어쓰지 않아요.

설정과 정책 (검사받는 트리는 자기 판정 기준을 고를 수 없어요):
  --config 파일           설정 파일 (secgate.yml). 트리 안의 파일은 거부해요.
  --defaults              설정 파일 없이 기본 설정으로 검사해요 (트리 안의 설정 파일은 무시하고 그 사실을 알려요).
  --policy-dir 폴더       설정이 가리키는 파일(기준선·확인 기록)을 읽을 폴더 (기본: 설정 파일의 폴더).
                          트리와 겹치면 거부해요.
  --trust-tree-config     트리 안의 설정 파일·정책 폴더를 믿고 써요. --config 가 없으면 트리의 설정을 찾아 써요.
                          검사받는 변경이 자기 검사를 끌 수 있게 되니 기준 브랜치를 검사할 때만 쓰세요.
  --allow-out-in-tree     결과 폴더를 트리 안에 두는 것을 허용해요.

무엇을 돌릴지:
  --stage 단계            source (기본) · artifact · runtime · cloud
  --only 이름,...         이 제공자만 돌려요 (판정은 돌린 제공자만 기대해요)
  --skip 이름,...         이 제공자는 돌리지 않아요 (건너뜀으로 기록돼요)
  --experimental          아직 검증이 끝나지 않은 제공자·검사도 돌려요
  --parallel N            동시에 돌릴 제공자 수 (기본: 4 와 CPU 수 가운데 작은 쪽)
  --ci                    CI 에서 돌아요 (개발용 편의 기능을 꺼요)

도구:
  --cache-dir 폴더        도구 캐시 (기본: SECGATE_CACHE_DIR, 없으면 사용자 캐시 폴더/secgate)
  --offline               내려받지 않아요 (캐시에 있는 것만, 해시는 그대로 확인해요)
  --allow-unpinned        해시로 고정되지 않은 개발용 대체 실행을 허용해요 (CI 에서는 쓰지 마세요)

보고서:
  --format 형식,...       summary (summary.md, 기본) · comment (comment.md) · sarif (sarif/, 기본) · none
  --annotations N         GitHub Actions 주석을 표준 출력에 N개까지 써요 (기본 0: 쓰지 않아요)
  --marker 키             comment.md 첫 줄의 숨은 표식 키 (기본 gate)
  --sarif-anchor 경로     파일이 없는 문제(이미지·주소)를 붙일 저장소 안의 파일 (없으면 SARIF 에서 빠지고 알려요)
  --ref 이름              보고서에 적을 브랜치·PR
  --commit 해시           보고서에 적을 커밋
  --verbose               자세한 진행 기록을 써요
`

// scanOptions are the parsed options of scan.
type scanOptions struct {
	tree, out, config, policyDir                 string
	defaults, trustTree, outInTree               bool
	stage                                        core.Stage
	only, skip                                   []string
	experimental, ci, offline, unpinned, verbose bool
	parallel                                     int
	cacheDir                                     string
	formats                                      []string
	annotations                                  int
	marker, anchor, ref, commit                  string
}

var knownFormats = []string{"summary", "comment", "sarif", "none"}

func parseScan(args []string) (*scanOptions, error) {
	fs := newFlagSet("scan")
	var out, cfg, policyDir, stage, cacheDir, marker, anchor, ref, commit onceString
	var only, skip, formats listFlag
	parallel := onceInt{min: 1, max: 64}
	annotations := onceInt{min: 0, max: 1000}
	fs.Var(&out, "out", "")
	fs.Var(&cfg, "config", "")
	fs.Var(&policyDir, "policy-dir", "")
	fs.Var(&stage, "stage", "")
	fs.Var(&cacheDir, "cache-dir", "")
	fs.Var(&marker, "marker", "")
	fs.Var(&anchor, "sarif-anchor", "")
	fs.Var(&ref, "ref", "")
	fs.Var(&commit, "commit", "")
	fs.Var(&only, "only", "")
	fs.Var(&skip, "skip", "")
	fs.Var(&formats, "format", "")
	fs.Var(&parallel, "parallel", "")
	fs.Var(&annotations, "annotations", "")
	defaults := fs.Bool("defaults", false, "")
	trust := fs.Bool("trust-tree-config", false, "")
	outInTree := fs.Bool("allow-out-in-tree", false, "")
	experimental := fs.Bool("experimental", false, "")
	ci := fs.Bool("ci", false, "")
	offline := fs.Bool("offline", false, "")
	unpinned := fs.Bool("allow-unpinned", false, "")
	verbose := fs.Bool("verbose", false, "")
	rest, err := parse(fs, args, 1)
	if err != nil {
		return nil, err
	}
	if len(rest) == 0 {
		return nil, usagef("검사할 트리를 주세요 (예: secgate scan --out ../secgate-out .)")
	}
	if !out.set {
		return nil, usagef("--out 이 없어요. 결과를 쓸 폴더를 트리 밖에 정해 주세요")
	}
	o := &scanOptions{
		tree: rest[0], out: out.value, config: cfg.value, policyDir: policyDir.value,
		defaults: *defaults, trustTree: *trust, outInTree: *outInTree,
		stage: core.StageSource, only: only.values, skip: skip.values,
		experimental: *experimental, ci: *ci, offline: *offline, unpinned: *unpinned, verbose: *verbose,
		parallel: parallel.value, cacheDir: cacheDir.value, formats: []string{"summary", "sarif"},
		annotations: annotations.value, marker: "gate", anchor: anchor.value, ref: ref.value, commit: commit.value,
	}
	if o.defaults && o.config != "" {
		return nil, usagef("--config 와 --defaults 는 함께 쓸 수 없어요")
	}
	if stage.set {
		o.stage = core.Stage(stage.value)
		if !o.stage.Valid() || o.stage == core.StageMeta {
			return nil, usagef("모르는 단계예요: %s (source · artifact · runtime · cloud)", stage.value)
		}
	}
	if marker.set {
		if _, err := report.Marker(marker.value); err != nil {
			return nil, usagef("--marker: %v", err)
		}
		o.marker = marker.value
	}
	if formats.set {
		for _, f := range formats.values {
			if !slices.Contains(knownFormats, f) {
				return nil, usagef("모르는 보고서 형식이에요: %s (%s)", f, strings.Join(knownFormats, " · "))
			}
		}
		if slices.Contains(formats.values, "none") {
			if len(formats.values) > 1 {
				return nil, usagef("--format none 은 다른 형식과 함께 쓸 수 없어요")
			}
			o.formats = nil
		} else {
			o.formats = formats.values
		}
	}
	for _, id := range append(slices.Clone(o.only), o.skip...) {
		if id == coverage.ProviderID {
			return nil, usagef("coverage 는 --only·--skip 으로 고를 수 없어요. 커버리지 판정은 언제나 돌아요")
		}
	}
	for _, id := range o.only {
		if slices.Contains(o.skip, id) {
			return nil, usagef("%s 를 --only 와 --skip 에 함께 줬어요", id)
		}
	}
	return o, nil
}

// runRecord is run.json: what was run, and whether it finished.
type runRecord struct {
	Schema      string     `json:"schema"`
	Version     string     `json:"version"`
	Stage       core.Stage `json:"stage"`
	Ref         string     `json:"ref,omitempty"`
	Commit      string     `json:"commit,omitempty"`
	StartedAt   time.Time  `json:"startedAt"`
	FinishedAt  time.Time  `json:"finishedAt"`
	Complete    bool       `json:"complete"`
	Interrupted bool       `json:"interrupted"`
	// Problems are what made the run incomplete, masked: the engine failed, a file could not be written.
	Problems  []string     `json:"problems"`
	Config    configRecord `json:"config"`
	Expected  []string     `json:"expected"`
	Only      []string     `json:"only,omitempty"`
	Skip      []string     `json:"skip,omitempty"`
	Verdict   string       `json:"verdict"`
	ExitCode  int          `json:"exitCode"`
	Files     []string     `json:"files"`
	Unwritten []string     `json:"unwritten,omitempty"`
}

type configRecord struct {
	Source string `json:"source"` // "file" or "default"
	SHA256 string `json:"sha256,omitempty"`
	InTree bool   `json:"inTree"`
	// Ignored is a configuration file of the tree that was not used (--defaults), relative to the tree.
	Ignored string `json:"ignored,omitempty"`
}

const runSchema = "secgate.run/v1"

func runScan(ctx context.Context, a *app, args []string, stdout, stderr io.Writer) (int, error) {
	o, err := parseScan(args)
	if err != nil {
		return exitUsage, err
	}
	started := a.now().UTC()

	// Where things come from and go to — all of it settled before anything is created.
	tree, err := resolvePath(o.tree)
	if err != nil {
		return exitError, fmt.Errorf("트리 경로를 확인하지 못했어요: %w", err)
	}
	if info, err := os.Stat(tree); err != nil || !info.IsDir() {
		return exitError, fmt.Errorf("검사할 트리 %s 가 없거나 폴더가 아니에요", o.tree)
	}
	out, err := resolvePath(o.out)
	if err != nil {
		return exitError, fmt.Errorf("결과 폴더 경로를 확인하지 못했어요: %w", err)
	}
	if within(out, tree) && !o.outInTree {
		return exitError, fmt.Errorf("결과 폴더 %s 가 검사할 트리 안에 있어요. 결과가 다음 검사의 대상이 되거나 트리의 파일을 덮지 않도록 트리 밖에 두세요 (허용하려면 --allow-out-in-tree)", o.out)
	}
	place := placement{tree: tree, configFlag: o.config, policyFlag: o.policyDir, defaults: o.defaults, trustTree: o.trustTree}
	choice, err := chooseConfig(place)
	if err != nil {
		return exitError, err
	}
	policyDir, temporary, err := choosePolicyDir(place, choice)
	if err != nil {
		return exitError, err
	}
	if temporary {
		defer os.RemoveAll(policyDir)
	}
	baseline, err := loadBaseline(choice.cfg, policyDir)
	if err != nil {
		return exitError, err
	}

	reg, err := newRegistry(a)
	if err != nil {
		return exitError, err
	}
	expected, err := selectProviders(reg, choice.cfg, o)
	if err != nil {
		return exitError, err
	}

	red := redact.New()
	resolver := config.NewResolver(red)
	images, err := imageSubjects(choice.cfg, resolver, o.stage)
	if err != nil {
		return exitError, err
	}

	log := newSafeWriter(stderr)
	defer log.Flush()
	logger := engine.NewLogger(log, red, o.verbose)
	tc, err := toolchain.New(toolchainOptions(a, o.cacheDir, o.offline, o.unpinned, red, logger.With("toolchain").Infof))
	if err != nil {
		return exitError, err
	}
	defer tc.Close()

	if err := prepareOutDir(out); err != nil {
		return exitError, err
	}
	switch {
	case choice.ignored != "":
		logger.Warnf("트리 안의 설정 파일 %s 는 쓰지 않았어요 (--defaults). 기본 설정으로 검사해요", choice.ignored)
	case choice.source == "default":
		logger.Infof("설정 파일 없이 기본 설정으로 검사해요")
	case choice.inTree:
		logger.Warnf("트리 안의 설정 파일을 믿고 써요 (--trust-tree-config)")
	}

	runner := &engine.Runner{
		Registry: reg, Config: choice.cfg, Root: tree, PolicyDir: policyDir, OutDir: out,
		Tools: tc, Redactor: red, Resolver: resolver, Log: logger, Parallel: o.parallel,
		Experimental: o.experimental, CI: o.ci, Now: a.now, Images: images,
	}
	results, engineErr := runner.Run(ctx, engine.Selection{Stage: o.stage, Only: o.only, Skip: o.skip})

	rec := &runRecord{
		Schema: runSchema, Version: version, Stage: o.stage, Ref: o.ref, Commit: o.commit, StartedAt: started,
		Problems: []string{}, Expected: expected, Only: o.only, Skip: o.skip, Files: []string{},
		Config: configRecord{Source: choice.source, SHA256: choice.sha256, InTree: choice.inTree, Ignored: choice.ignored},
	}
	interrupted := ctx.Err() != nil
	if engineErr != nil {
		rec.Problems = append(rec.Problems, red.String("엔진이 실패했어요: "+engineErr.Error()))
	}

	// The coverage judgement runs on what the providers handed back, also after a failure: a missing result is
	// then a missing check for it.
	now := a.now()
	providerInfos := infosOf(reg, expected)
	covResult, matrix := coverage.Run(coverage.RunInput{
		Config: choice.cfg, PolicyDir: policyDir, Providers: providerInfos, Results: results, Now: now, Redactor: red,
	})
	all := append(slices.Clone(results), covResult)
	var writeErrs []error
	if err := covResult.WriteFile(filepath.Join(out, "results", engine.ResultFileName(covResult))); err != nil {
		writeErrs = append(writeErrs, fmt.Errorf("커버리지 결과: %w", err))
	}

	decision := policy.Judge(policy.Input{
		Config: choice.cfg, Results: all, Expected: append(slices.Clone(expected), coverage.ProviderID),
		Baseline: baseline, Now: now,
	})
	if interrupted {
		rec.Interrupted = true
		decision.Errors = append(decision.Errors, "실행이 중간에 취소됐어요. 끝까지 돌지 않은 게이트는 통과가 아니에요.")
		decision.Verdict = policy.VerdictError
	}
	if engineErr != nil {
		decision.Errors = append(decision.Errors, red.String("엔진이 실패해서 결과가 온전하지 않아요: "+engineErr.Error()))
		decision.Verdict = policy.VerdictError
	}

	files := map[string][]byte{}
	if data, err := json.MarshalIndent(decision, "", "  "); err != nil {
		writeErrs = append(writeErrs, fmt.Errorf("판정: %w", err))
	} else {
		files["decision.json"] = append(data, '\n')
	}
	if matrix != nil {
		if data, err := matrix.JSON(); err != nil {
			writeErrs = append(writeErrs, fmt.Errorf("커버리지 매트릭스: %w", err))
		} else {
			files["coverage-matrix.json"] = data
		}
	}
	in := report.Input{Decision: decision, Results: all, Meta: report.Meta{Stage: string(o.stage), Ref: o.ref, Commit: o.commit, Version: version}}
	rendered, renderErrs := renderReports(in, o.formats, o.marker, o.anchor, logger)
	writeErrs = append(writeErrs, renderErrs...)
	for name, data := range rendered {
		files[name] = data
	}
	for _, name := range sortedKeys(files) {
		if err := writeNew(filepath.Join(out, filepath.FromSlash(name)), files[name]); err != nil {
			writeErrs = append(writeErrs, fmt.Errorf("%s: %w", name, unwrapPath(err)))
			rec.Unwritten = append(rec.Unwritten, name)
			continue
		}
		rec.Files = append(rec.Files, name)
	}
	for _, err := range writeErrs {
		rec.Problems = append(rec.Problems, red.String("파일을 쓰지 못했어요: "+err.Error()))
	}

	code := decision.ExitCode()
	if interrupted || engineErr != nil || len(writeErrs) > 0 {
		code = exitError
	}
	if o.annotations > 0 {
		if _, err := report.Annotations(stdout, in, o.annotations); err != nil {
			rec.Problems = append(rec.Problems, red.String("주석을 쓰지 못했어요: "+err.Error()))
			code = exitError
		}
	}
	rec.Complete = !interrupted && len(rec.Problems) == 0
	rec.Verdict, rec.ExitCode, rec.FinishedAt = string(decision.Verdict), code, a.now().UTC()
	if data, err := json.MarshalIndent(rec, "", "  "); err != nil {
		code = exitError
		logger.Warnf("run.json 을 만들지 못했어요: %v", err)
	} else if err := writeNew(filepath.Join(out, "run.json"), append(data, '\n')); err != nil {
		code = exitError
		logger.Warnf("run.json 을 쓰지 못했어요: %v", unwrapPath(err))
	}

	printVerdict(stdout, log, decision, rec, o.out, code)
	return code, nil
}

// selectProviders checks the names of --only, --skip and of the providers section before anything runs, and
// returns the providers the decision expects: those of the stage, narrowed by --only. A provider left out by
// --skip still leaves a result (skipped: disabled) and stays expected.
func selectProviders(reg *engine.Registry, cfg *config.Config, o *scanOptions) ([]string, error) {
	var unknown []string
	for _, id := range append(slices.Clone(o.only), o.skip...) {
		if _, ok := reg.Get(id); !ok {
			unknown = append(unknown, id)
		}
	}
	for _, id := range sortedKeys(cfg.Providers) {
		if _, ok := reg.Get(id); !ok {
			unknown = append(unknown, "providers."+id)
		}
	}
	if len(unknown) > 0 {
		return nil, fmt.Errorf("모르는 제공자 이름이에요: %s (쓸 수 있는 이름: %s)", strings.Join(unknown, ", "), strings.Join(reg.IDs(), ", "))
	}
	var expected []string
	for _, p := range reg.ByStage(o.stage) {
		id := p.Info().ID
		if len(o.only) > 0 && !slices.Contains(o.only, id) {
			continue
		}
		expected = append(expected, id)
	}
	for _, id := range o.only {
		if !slices.Contains(expected, id) {
			p, _ := reg.Get(id)
			return nil, fmt.Errorf("제공자 %s 는 %s 단계가 아니라 %s 단계예요", id, o.stage, p.Info().Stage)
		}
	}
	if len(expected) == 0 {
		return nil, fmt.Errorf("%s 단계에 돌릴 제공자가 이 빌드에 없어요", o.stage)
	}
	slices.Sort(expected)
	return expected, nil
}

func infosOf(reg *engine.Registry, ids []string) []engine.ProviderInfo {
	var out []engine.ProviderInfo
	for _, id := range ids {
		if p, ok := reg.Get(id); ok {
			out = append(out, p.Info())
		}
	}
	return out
}

// imageSubjects resolves the images of the configuration for the artifact stage.
func imageSubjects(cfg *config.Config, resolver *config.Resolver, stage core.Stage) ([]engine.ImageSubject, error) {
	if stage != core.StageArtifact {
		return nil, nil
	}
	var out []engine.ImageSubject
	for _, img := range cfg.Images {
		ref, err := resolver.Text(img.Ref)
		if err != nil {
			return nil, fmt.Errorf("images.%s.ref: %w", img.Name, err)
		}
		out = append(out, engine.ImageSubject{Name: img.Name, Ref: ref})
	}
	return out, nil
}

// renderReports renders the reports asked for. A report that cannot be rendered is an error of the run; the
// others are still written.
func renderReports(in report.Input, formats []string, marker, anchor string, logger *engine.Logger) (map[string][]byte, []error) {
	files := map[string][]byte{}
	var errs []error
	for _, f := range formats {
		switch f {
		case "summary":
			data, rep, err := report.JobSummary(in, report.Static("결과 폴더의 decision.json 과 results/"))
			if err != nil {
				errs = append(errs, fmt.Errorf("summary.md: %w", err))
				continue
			}
			noteOmissions(logger, "summary.md", rep)
			files["summary.md"] = data
		case "comment":
			data, rep, err := report.Comment(in, marker, report.Static("결과 폴더의 summary.md 와 decision.json"))
			if err != nil {
				errs = append(errs, fmt.Errorf("comment.md: %w", err))
				continue
			}
			noteOmissions(logger, "comment.md", rep)
			files["comment.md"] = data
		case "sarif":
			sarif, rep, err := report.SARIF(in, report.SARIFOptions{AnchorPath: anchor})
			if err != nil {
				errs = append(errs, fmt.Errorf("SARIF: %w", err))
				continue
			}
			for _, line := range rep.Lines() {
				logger.Warnf("SARIF: %s", line)
			}
			for _, file := range sarif {
				files["sarif/"+file.Name] = file.Data
			}
		}
	}
	return files, errs
}

func noteOmissions(logger *engine.Logger, name string, rep report.SummaryReport) {
	for _, o := range rep.Omitted {
		logger.Warnf("%s: 길이 제한 때문에 %s 의 %d건 가운데 %d건만 실었어요", name, o.Section, o.Total, o.Shown)
	}
}

var verdictWords = map[policy.Verdict]string{
	policy.VerdictPass:    "통과 — 배포해도 돼요",
	policy.VerdictBlocked: "차단 — 배포를 막아요",
	policy.VerdictError:   "오류 — 판정하지 못했어요 (통과가 아니에요)",
}

// printVerdict writes the verdict and the counts on the standard output, and what kept the gate from judging
// on the log. Only numbers and secgate's own words go to the standard output.
func printVerdict(stdout io.Writer, log io.Writer, d *policy.Decision, rec *runRecord, out string, code int) {
	word, ok := verdictWords[d.Verdict]
	if !ok {
		word = verdictWords[policy.VerdictError]
	}
	if code == exitError && d.Verdict != policy.VerdictError {
		word += " / 하지만 실행이 온전하지 않아서 오류로 끝내요"
	}
	n := func(o policy.Outcome) int { return d.Counts.Outcomes[o].Total }
	blocking := 0
	for _, p := range d.ProviderProblems {
		if p.Outcome != policy.OutcomeWarn {
			blocking++
		}
	}
	fmt.Fprintf(stdout, "판정: %s\n", word)
	fmt.Fprintf(stdout, "  막는 문제 %d건 · 경고 %d건 · 기록 %d건 · 예외 %d건 · 기준선 %d건\n",
		n(policy.OutcomeBlock), n(policy.OutcomeWarn), n(policy.OutcomeRecord), n(policy.OutcomeIgnored), n(policy.OutcomeBaselined))
	fmt.Fprintf(stdout, "  제대로 돌지 않은 검사 %d건 (그 가운데 막는 것 %d건) · 판정하지 못한 이유 %d건\n", len(d.ProviderProblems), blocking, len(d.Errors))
	fmt.Fprintf(stdout, "  종료 코드 %d · 결과 폴더 %s\n", code, neutralise(out))
	const shown = 10
	for i, e := range d.Errors {
		if i == shown {
			fmt.Fprintf(log, "판정하지 못한 이유 %d건 더 — decision.json 을 보세요\n", len(d.Errors)-shown)
			break
		}
		fmt.Fprintf(log, "판정하지 못한 이유: %s\n", e)
	}
	for _, p := range rec.Problems {
		fmt.Fprintf(log, "실행 문제: %s\n", p)
	}
}
