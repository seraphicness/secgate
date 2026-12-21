package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"runtime/debug"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/seraphicness/secgate/internal/config"
	"github.com/seraphicness/secgate/internal/core"
	"github.com/seraphicness/secgate/internal/redact"
	"github.com/seraphicness/secgate/internal/toolchain"
)

// Runner executes providers and writes one result file per run.
type Runner struct {
	Registry *Registry
	Config   *config.Config
	// Root is the tree to examine.
	Root string
	// PolicyDir holds the files the configuration refers to (normally the configuration's own directory, set
	// by the caller). Left empty, providers get no policy folder at all; it never falls back to Root.
	PolicyDir string
	// OutDir receives results/<provider>.json.
	OutDir   string
	Tools    *toolchain.Toolchain
	Redactor *redact.Redactor
	Resolver *config.Resolver
	Log      *Logger
	// Parallel is how many providers run at once (default: up to 4).
	Parallel int
	// Experimental also runs providers and checks that are not proven yet.
	Experimental bool
	CI           bool
	Now          func() time.Time
	// Images are the subjects of artifact-stage providers: each provider runs once per image.
	Images []ImageSubject
}

// Selection says which providers to run.
type Selection struct {
	Stage core.Stage
	Only  []string // when set, only these providers
	Skip  []string // never these providers (recorded as skipped: disabled)
}

const defaultProviderTimeout = 20 * time.Minute

// abandonGrace is how long a provider that ignores cancellation is waited for before the run is recorded as
// failed without it. A variable only so that tests can shorten it.
var abandonGrace = 20 * time.Second

// Run executes the selected providers. The returned error is for failures of the engine itself (a mistyped
// provider name, an unwritable output directory). A provider that fails, crashes or times out is not an engine
// error: it yields a result with status "error", which the gate treats as a failed check.
func (r *Runner) Run(ctx context.Context, sel Selection) ([]*core.Result, error) {
	if !sel.Stage.Valid() {
		return nil, fmt.Errorf("알 수 없는 단계예요: %q", sel.Stage)
	}
	root, err := filepath.Abs(r.Root)
	if err != nil {
		return nil, err
	}
	if info, err := os.Stat(root); err != nil || !info.IsDir() {
		return nil, fmt.Errorf("검사할 폴더가 없어요: %s", root)
	}
	if err := r.checkNames(sel); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Join(r.OutDir, "results"), 0o755); err != nil {
		return nil, err
	}

	only := toSet(sel.Only)
	skip := toSet(sel.Skip)
	type job struct {
		provider Provider
		image    *ImageSubject
		skipped  bool
	}
	var jobs []job
	for _, p := range r.Registry.ByStage(sel.Stage) {
		id := p.Info().ID
		if len(only) > 0 && !only[id] {
			continue
		}
		if sel.Stage == core.StageArtifact && len(r.Images) > 0 {
			for i := range r.Images {
				jobs = append(jobs, job{provider: p, image: &r.Images[i], skipped: skip[id]})
			}
			continue
		}
		jobs = append(jobs, job{provider: p, skipped: skip[id]})
	}
	if len(jobs) == 0 {
		return nil, fmt.Errorf("%s 단계에 실행할 검사가 없어요", sel.Stage)
	}

	// What Git tracks is asked once and shared: every provider must have the same answer to "whose file is this?".
	sc := newScope(ctx, r.Tools, root)
	defer sc.close()

	parallel := r.Parallel
	if parallel <= 0 {
		parallel = min(4, runtime.NumCPU())
	}
	results := make([]*core.Result, len(jobs))
	writeErrs := make([]error, len(jobs))
	sem := make(chan struct{}, parallel)
	var wg sync.WaitGroup
	for i, j := range jobs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			res := r.runOne(ctx, root, sc, j.provider, j.image, j.skipped)
			results[i] = res
			writeErrs[i] = res.WriteFile(filepath.Join(r.OutDir, "results", ResultFileName(res)))
		}()
	}
	wg.Wait()
	if err := errors.Join(writeErrs...); err != nil {
		return results, fmt.Errorf("결과 파일을 쓰지 못했어요: %w", err)
	}
	sort.SliceStable(results, func(i, j int) bool {
		if results[i].Provider != results[j].Provider {
			return results[i].Provider < results[j].Provider
		}
		return results[i].Target < results[j].Target
	})
	return results, nil
}

// checkNames refuses provider names that do not exist: a typo in --skip must not silently skip nothing, and a
// settings section for a provider that does not exist would silently configure nothing.
func (r *Runner) checkNames(sel Selection) error {
	var unknown []string
	for _, id := range append(append([]string{}, sel.Only...), sel.Skip...) {
		if _, ok := r.Registry.Get(id); !ok {
			unknown = append(unknown, id)
		}
	}
	for id := range r.Config.Providers {
		if _, ok := r.Registry.Get(id); !ok {
			unknown = append(unknown, "providers."+id)
		}
	}
	if len(unknown) > 0 {
		sort.Strings(unknown)
		return fmt.Errorf("모르는 제공자 이름이에요: %s (쓸 수 있는 이름: %s)", strings.Join(unknown, ", "), strings.Join(r.Registry.IDs(), ", "))
	}
	return nil
}

var unsafeFileChars = regexp.MustCompile(`[^a-z0-9._-]+`)

// ResultFileName is the file a result is stored in: "<provider>.json", or "<provider>--<subject>.json" when the
// run was about one image or target.
func ResultFileName(res *core.Result) string {
	name := res.Provider
	if res.Target != "" {
		name += "--" + strings.Trim(unsafeFileChars.ReplaceAllString(strings.ToLower(res.Target), "-"), "-")
	}
	return name + ".json"
}

func (r *Runner) now() time.Time {
	if r.Now != nil {
		return r.Now()
	}
	return time.Now()
}

// runOne executes one provider and always returns a finished, valid result.
func (r *Runner) runOne(ctx context.Context, root string, sc *scope, p Provider, image *ImageSubject, skipByFlag bool) *core.Result {
	info := p.Info()
	started := r.now().UTC()
	log := r.Log.With(info.ID)
	subject := ""
	if image != nil {
		subject = image.Name
	}

	skipped := func(why core.SkipReason, reason string) *core.Result {
		res := core.NewResult(info.ID, info.Stage)
		res.Status, res.Skip, res.Reason, res.Target = core.StatusSkipped, why, reason, subject
		status := core.CheckSkipped
		if why == core.SkipNotApplicable {
			status = core.CheckNotApplicable
		}
		for _, id := range info.CheckIDs() {
			res.SetCheck(id, status, reason)
		}
		return r.settle(info, res, nil, started)
	}
	failed := func(err error) *core.Result {
		res := core.NewResult(info.ID, info.Stage)
		res.Target = subject
		return r.settle(info, res, err, started)
	}

	common, settings, err := r.Config.ProviderSection(info.ID)
	if err != nil {
		return failed(err)
	}
	switch {
	case skipByFlag:
		return skipped(core.SkipDisabled, "실행할 때 --skip 으로 제외했어요")
	case common.Enabled == config.ToggleOff:
		return skipped(core.SkipDisabled, "설정에서 꺼 두었어요 (enabled: false)")
	case info.Experimental && !r.Experimental && common.Enabled != config.ToggleOn:
		return skipped(core.SkipExperimental, "아직 검증이 끝나지 않은 검사라 기본으로 꺼져 있어요")
	}

	work, err := os.MkdirTemp("", "secgate-"+info.ID+"-*")
	if err != nil {
		return failed(err)
	}
	defer os.RemoveAll(work)
	// An empty PolicyDir stays empty: it is never taken for the examined tree, whose contents must not choose
	// the rules they are judged by. A provider that needs a policy file and finds no folder says so.
	env := &Env{
		Root: root, PolicyDir: r.PolicyDir, Config: r.Config, Common: common, settings: settings, WorkDir: work,
		Tools: r.Tools, Redactor: r.Redactor, Resolver: r.Resolver, Log: log, Now: r.now,
		CI: r.CI, Experimental: r.Experimental, Image: image, scope: sc,
	}
	defer env.Close()

	timeout := common.Timeout.Std()
	if timeout <= 0 {
		timeout = info.Timeout
	}
	if timeout <= 0 {
		timeout = defaultProviderTimeout
	}
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	type outcome struct {
		res *core.Result
		err error
	}
	done := make(chan outcome, 1)
	go func() {
		defer func() {
			if rec := recover(); rec != nil {
				log.Debugf("%s", debug.Stack())
				done <- outcome{err: fmt.Errorf("제공자가 비정상 종료했어요 (panic): %v", rec)}
			}
		}()
		ok, reason, err := p.Applicable(runCtx, env)
		if err != nil {
			done <- outcome{err: fmt.Errorf("검사 대상이 있는지 확인하지 못했어요: %w", err)}
			return
		}
		if !ok {
			if common.Enabled == config.ToggleOn {
				done <- outcome{err: fmt.Errorf("설정에서 켜 두었는데(enabled: true) 검사할 대상이 없어요: %s", reason)}
				return
			}
			res := core.NewResult(info.ID, info.Stage)
			res.Status, res.Skip, res.Reason = core.StatusSkipped, core.SkipNotApplicable, reason
			done <- outcome{res: res}
			return
		}
		log.Infof("시작")
		res, err := p.Run(runCtx, env)
		done <- outcome{res: res, err: err}
	}()

	var out outcome
	select {
	case out = <-done:
	case <-runCtx.Done():
		// Give the provider a moment to notice the cancellation and hand back what it has.
		select {
		case out = <-done:
		case <-time.After(abandonGrace):
		}
		if out.err == nil {
			if errors.Is(runCtx.Err(), context.DeadlineExceeded) {
				out.err = fmt.Errorf("시간 제한(%s)을 넘었어요", timeout)
			} else {
				out.err = runCtx.Err()
			}
		}
	}

	// A provider that asked which files are the project's, when Git could not say, examined a tree nobody could
	// delimit. Nothing was left out of it meanwhile; the run still does not count.
	if out.err == nil && env.scopeAsked.Load() {
		if err := sc.failure(); err != nil {
			out.err = fmt.Errorf("Git 이 추적하는 파일을 알아내지 못해서 어떤 파일이 프로젝트의 것인지 정할 수 없었어요: %w", err)
		}
	}
	if out.res != nil && out.res.Status == core.StatusSkipped && out.err == nil {
		return skipped(out.res.Skip, out.res.Reason)
	}
	if out.res == nil {
		out.res = core.NewResult(info.ID, info.Stage)
	}
	out.res.Target = subject
	res := r.settle(info, out.res, out.err, started)
	switch res.Status {
	case core.StatusError:
		log.Warnf("실패: %s", res.Reason)
	default:
		log.Infof("끝 (문제 %d개, %s)", len(res.Findings), time.Duration(res.DurationMs)*time.Millisecond)
	}
	return res
}

// settle turns what a provider handed back into a complete result: identity and timing stamped, text masked,
// findings validated, and a recorded outcome for every check the provider declares.
func (r *Runner) settle(info ProviderInfo, res *core.Result, runErr error, started time.Time) *core.Result {
	res.Schema = core.ResultSchema
	res.Provider, res.Stage = info.ID, info.Stage
	res.StartedAt = started
	res.DurationMs = r.now().UTC().Sub(started).Milliseconds()
	if res.DurationMs < 0 {
		res.DurationMs = 0
	}
	if runErr != nil {
		res.Status = core.StatusError
		res.Skip = ""
		res.Reason = r.Redactor.String(runErr.Error())
	} else if res.Status == "" {
		res.Status = core.StatusOK
	}
	res.Reason = clipText(res.Reason, 2000)
	for i := range res.Notes {
		res.Notes[i] = r.Redactor.String(res.Notes[i])
	}
	for k, v := range res.Stats {
		res.Stats[k] = maskValue(r.Redactor, v)
	}

	// Findings: stamp, attribute, mask. Malformed ones are a provider bug: they are dropped from the file and
	// the run is marked failed, so the bug blocks instead of hiding findings.
	valid := res.Findings[:0]
	var bugs []string
	declared := toSet(info.CheckIDs())
	for _, f := range res.Findings {
		f.Provider = info.ID
		if spec, ok := info.Check(f.Check); ok {
			if len(f.Controls) == 0 {
				for _, c := range spec.Controls {
					f.Controls = append(f.Controls, strings.TrimSuffix(c, "~"))
				}
			}
			if f.Kind == "" {
				f.Kind = spec.Kind
			}
		}
		if f.Component == "" && f.Location.Path != "" {
			f.Component = r.Config.ComponentOf(f.Location.Path)
		}
		maskFinding(r.Redactor, &f)
		if !declared[f.Check] {
			bugs = append(bugs, fmt.Sprintf("문제 %s 가 선언되지 않은 검사 %q 를 가리켜요", f.ID, f.Check))
			continue
		}
		if err := f.Normalize(); err != nil {
			bugs = append(bugs, err.Error())
			continue
		}
		// Normalize folds whitespace in the title and trims the rest, which can join what the first pass saw
		// apart. The fingerprint is already taken and is a hash: masking again cannot change what it reveals.
		maskFinding(r.Redactor, &f)
		valid = append(valid, f)
	}
	res.Findings = valid
	if len(bugs) > 0 {
		res.Status = core.StatusError
		res.Skip = ""
		msg := "제공자가 잘못된 결과를 냈어요: " + strings.Join(bugs, "; ")
		if res.Reason != "" {
			msg = res.Reason + " / " + msg
		}
		res.Reason = clipText(r.Redactor.String(msg), 2000)
	}

	// Check runs. Explicit outcomes recorded by the provider are kept when they name a declared check.
	kept := res.Checks[:0]
	explicit := make(map[string]bool)
	for _, c := range res.Checks {
		if declared[c.ID] {
			c.Detail = clipText(r.Redactor.String(c.Detail), 500)
			kept = append(kept, c)
			explicit[c.ID] = true
		}
	}
	res.Checks = kept
	var executed []string
	for _, spec := range info.Checks {
		if explicit[spec.ID] {
			continue
		}
		switch {
		case res.Status == core.StatusError:
			// The run failed: a check without an explicit outcome did not verifiably happen.
			res.SetCheck(spec.ID, core.CheckError, "제공자 실행이 실패했어요")
		case spec.Experimental && !r.Experimental:
			res.SetCheck(spec.ID, core.CheckSkipped, "아직 검증이 끝나지 않은 검사예요")
		default:
			executed = append(executed, spec.ID)
		}
	}
	if err := res.Finalize(executed); err != nil {
		// Cannot happen after the validation above; if it does, fail closed with an empty, valid result.
		res.Findings, res.Status, res.Skip = nil, core.StatusError, ""
		res.Reason = clipText(r.Redactor.String("결과를 마무리하지 못했어요: "+err.Error()), 2000)
		res.Checks = nil
		for _, id := range info.CheckIDs() {
			res.SetCheck(id, core.CheckError, "결과를 마무리하지 못했어요")
		}
		_ = res.Finalize(nil)
	}
	return res
}

func clipText(s string, max int) string {
	r := []rune(s)
	if len(r) <= max {
		return s
	}
	return string(r[:max-1]) + "…"
}

func toSet(list []string) map[string]bool {
	set := make(map[string]bool, len(list))
	for _, v := range list {
		set[v] = true
	}
	return set
}

// maskFinding masks every text field of a finding. Whatever a field is called, a provider may have copied it
// from tool output, a scanned file or a response, so free text — title, description, remediation, evidence —
// and the URL, which carries credentials in its query, are masked fully (Redactor.String). That can mask a
// harmless word after "password:" or "session:" in a title; a masked word is the cheaper mistake. Identifiers
// are masked for registered values and credential shapes only (Redactor.Known), which leaves ordinary names,
// and with them the fingerprint, alone. Check is left as it is: it has to name a declared check, and is
// validated against them.
func maskFinding(red *redact.Redactor, f *core.Finding) {
	f.Title = red.String(f.Title)
	f.Description = red.String(f.Description)
	f.Remediation = red.String(f.Remediation)
	f.Evidence = red.String(f.Evidence)
	f.Location.URL = red.String(f.Location.URL)
	f.ID = red.Known(f.ID)
	f.Anchor = red.Known(f.Anchor)
	f.Confidence = red.Known(f.Confidence)
	f.Component = red.Known(f.Component)
	l := &f.Location
	for _, p := range []*string{&l.Path, &l.Resource, &l.Package, &l.Version, &l.Fixed, &l.Image, &l.Method, &l.Param} {
		*p = red.Known(*p)
	}
	for _, list := range [][]string{f.Aliases, f.Refs, f.CWE, f.Controls} {
		for i := range list {
			list[i] = red.Known(list[i])
		}
	}
}

// maskValue masks every string in a value of a result's statistics, keys of maps included, fully: providers
// fill them with whatever they count or note. Numbers and plain string collections keep their types.
func maskValue(red *redact.Redactor, v any) any {
	switch x := v.(type) {
	case string:
		return red.String(x)
	case []string:
		out := make([]string, len(x))
		for i, s := range x {
			out[i] = red.String(s)
		}
		return out
	case []any:
		out := make([]any, len(x))
		for i, e := range x {
			out[i] = maskValue(red, e)
		}
		return out
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, e := range x {
			out[red.String(k)] = maskValue(red, e)
		}
		return out
	case map[string]string:
		out := make(map[string]string, len(x))
		for k, e := range x {
			out[red.String(k)] = red.String(e)
		}
		return out
	case map[string]int:
		out := make(map[string]int, len(x))
		for k, e := range x {
			out[red.String(k)] = e
		}
		return out
	case nil, bool, int, int8, int16, int32, int64, uint, uint8, uint16, uint32, uint64, float32, float64:
		return v
	}
	// Any other type (a struct, a map of counts) is taken in the form it is written in, which is where a
	// string in it would end up. A value that cannot be written would fail the result file anyway.
	data, err := json.Marshal(v)
	if err != nil {
		return redact.Mask
	}
	var generic any
	if err := json.Unmarshal(data, &generic); err != nil {
		return redact.Mask
	}
	return maskValue(red, generic)
}
