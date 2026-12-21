package checkov

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"path"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/seraphicness/secgate/internal/checks"
	"github.com/seraphicness/secgate/internal/core"
	"github.com/seraphicness/secgate/internal/engine"
	"github.com/seraphicness/secgate/internal/toolchain"
)

// scan is the state of one run.
type scan struct {
	env    *engine.Env
	res    *core.Result
	honor  bool
	inv    *inventory
	canary string
	// canaryName gives the canary folder its name.
	canaryName func() (string, error)
	// gapSeen and gapCount keep gaps from being reported twice or without end.
	gapSeen  map[string]bool
	gapCount map[string]int
}

// containerSpec is the run of Checkov: the scan directory read-only at scanRoot, everything else locked down.
func containerSpec(scanDir string, frameworks []string) toolchain.Container {
	args := []string{
		// With "=": Checkov looks for a configuration file in the folder of a "-d"/"--directory" argument only
		// when the folder is the next argument (config_utils.py get_default_config_paths). There is none in the
		// scan directory either way.
		"--directory=" + scanRoot,
		"--output", "json",
		// Without the code of each resource in the report: it is not used, and it is the tree's own text.
		"--compact",
		// No request for the platform's check metadata.
		"--skip-download",
		"--framework",
	}
	args = append(args, frameworks...)
	return toolchain.Container{
		Image:      imageName,
		Entrypoint: "checkov",
		Args:       args,
		Mounts:     []toolchain.Mount{{Source: scanDir, Target: scanRoot, ReadOnly: true}},
		Env: map[string]string{
			// An empty, writable home (the tmpfs): no configuration file there, and Helm keeps its cache in it.
			"HOME":                          "/tmp",
			"LOG_LEVEL":                     "WARNING",
			"CKV_IGNORE_HIDDEN_DIRECTORIES": "false",
			// A list of folder names to leave out; "/" is in no file name.
			"CKV_IGNORED_DIRECTORIES": "/",
		},
		WorkDir:   "/tmp",
		Timeout:   toolTimeout,
		MaxStdout: maxOutput,
	}
}

func (s *scan) do(ctx context.Context, run containerRunner) error {
	s.gapSeen, s.gapCount = make(map[string]bool), make(map[string]int)
	scanDir := filepath.Join(s.env.WorkDir, "scan")
	inv, err := buildCopy(s.env, filepath.Join(scanDir, treeDir), s.honor)
	if err != nil {
		return err
	}
	s.inv = inv
	s.reportInventory()
	if s.canary, err = s.canaryName(); err != nil {
		return err
	}
	if err := writeCanary(filepath.Join(scanDir, s.canary)); err != nil {
		return err
	}

	out, err := run(ctx, containerSpec(scanDir, canaryFrameworks()))
	if err != nil {
		return fmt.Errorf("Checkov 를 실행하지 못했어요: %w", err)
	}
	if out.StdoutTruncated {
		return fmt.Errorf("Checkov 의 보고서가 한도(%dMiB)를 넘었어요. secgate.yml 의 exclude 로 범위를 나눠 주세요", maxOutput>>20)
	}
	if out.StderrTruncated {
		return errors.New("Checkov 의 기록(표준 오류)이 한도를 넘어 잘렸어요. 잘린 기록으로는 무엇을 검사하지 못했는지 알 수 없어요")
	}
	if out.ExitCode != 1 {
		// 0 would mean no check failed, which the canary rules out; anything else is a crash or a usage error.
		return fmt.Errorf("Checkov 가 예상하지 못한 종료 코드 %d 로 끝났어요: %s", out.ExitCode, tail(out.Stderr))
	}
	reports, err := parseReport(out.Stdout, version)
	if errors.Is(err, errNoResults) {
		return missingCanary(nil)
	}
	if err != nil {
		return err
	}
	if err := s.readReports(reports); err != nil {
		return err
	}
	s.readLog(out.Stderr)
	return nil
}

// reportInventory turns what the copy left out into gaps and notes.
func (s *scan) reportInventory() {
	inv := s.inv
	for _, rel := range inv.tooLarge {
		s.addGap(tooLargeGap(rel))
	}
	for _, rel := range inv.unreadable {
		s.addGap(unreadableGap(rel))
	}
	for _, rel := range inv.misnamed {
		s.addGap(misnamedGap(rel))
	}
	for _, m := range inv.modules {
		switch {
		case m.outside:
			s.addGap(outsideModuleGap(m))
		case !m.local:
			s.addGap(moduleGap(m))
		}
	}
	for _, chart := range inv.charts {
		s.addGap(helmPartialGap(chart))
	}
	if len(inv.configs) > 0 {
		s.res.Note("저장소 안의 Checkov 설정 파일 %d개(%s 등)는 쓰지 않았어요. 검사 대상이 스스로 검사를 끄거나 바꿀 수 없게 하려는 것이에요.", len(inv.configs), clip(inv.configs[0], 200))
	}
	disarmed := 0
	for _, n := range inv.disarmed {
		disarmed += n
	}
	if disarmed > 0 {
		s.res.Stats["suppressionsDisarmed"] = disarmed
		s.res.Note("파일 %d개 안에 Checkov 검사를 건너뛰게 하는 표시(checkov:skip 주석, checkov.io/skip annotation, Metadata)가 %d개 있어요. 이 표시들이 효과를 내지 못하게 고친 사본을 검사했어요.", len(inv.disarmed), disarmed)
	}
	s.res.Stats["filesExamined"] = len(inv.files)
}

// addGap records a gap once, and at most maxListed of one kind.
func (s *scan) addGap(f core.Finding) {
	key := f.ID + "\x00" + f.Location.Path + "\x00" + f.Anchor
	if s.gapSeen[key] {
		return
	}
	s.gapSeen[key] = true
	if s.gapCount[f.ID]++; s.gapCount[f.ID] > maxListed {
		return
	}
	s.res.Add(f)
}

// flushOverflow reports, for each kind of gap with more than maxListed, how many more there are.
func (s *scan) flushOverflow() {
	ids := make([]string, 0, len(s.gapCount))
	for id := range s.gapCount {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		if more := s.gapCount[id] - maxListed; more > 0 {
			check := checks.IaCMisconfig.ID
			for _, f := range s.res.Findings {
				if f.ID == id {
					check = f.Check
					break
				}
			}
			s.res.Add(overflowGap(check, id, more))
		}
	}
}

// Where a path Checkov reports lies.
type origin int

const (
	inNothing origin = iota
	inTree
	inCanary
)

// locate splits a path of the report into where it lies and its path there. Checkov writes paths relative to
// the scanned folder with a leading slash ("/tree/x.tf"), or absolute in the container ("/scan/tree/x.tf").
func (s *scan) locate(p string) (origin, string) {
	if rest, ok := strings.CutPrefix(p, scanRoot+"/"); ok {
		p = "/" + rest
	}
	for _, o := range []struct {
		where  origin
		prefix string
	}{{inTree, "/" + treeDir + "/"}, {inCanary, "/" + s.canary + "/"}} {
		rel, ok := strings.CutPrefix(p, o.prefix)
		if !ok {
			continue
		}
		if rel == "" || path.Clean(rel) != rel || rel == ".." || strings.HasPrefix(rel, "../") {
			return inNothing, ""
		}
		return o.where, rel
	}
	return inNothing, ""
}

// spot is where a result belongs in the tree.
type spot struct {
	rel           string
	line, endLine int
	// how says how the place relates to what Checkov reported, when it is not the same spot.
	how string
}

// place finds where a result of the tree belongs. ok is false when it belongs to no file of the tree.
func (s *scan) place(framework string, rec *record) (spot, bool) {
	where, rel := s.locate(rec.FilePath)
	if where == inTree {
		switch framework {
		case "helm":
			return s.placeHelm(rel)
		case "kustomize":
			if s.inv.files[rel] {
				return spot{rel: rel, how: "Kustomize 로 만든 매니페스트에서 찾았어요. 줄 번호는 만든 매니페스트의 것이라 적지 않았어요."}, true
			}
		default:
			if s.inv.files[rel] {
				return spot{rel: rel, line: rec.FileLineRange[0], endLine: rec.FileLineRange[1]}, true
			}
		}
	}
	// A module outside the tree, or a file Checkov made up: the call in the tree is what can be changed.
	if rec.CallerPath != nil {
		if where, rel := s.locate(*rec.CallerPath); where == inTree && s.inv.files[rel] {
			sp := spot{rel: rel, how: "이 줄에서 부른 모듈 안에서 찾았어요."}
			if len(rec.CallerLines) == 2 {
				sp.line, sp.endLine = rec.CallerLines[0], rec.CallerLines[1]
			}
			return sp, true
		}
	}
	return spot{}, false
}

// placeHelm maps "chart/<name>/templates/x.yaml" back to "chart/templates/x.yaml". The innermost chart whose
// folder the path lies in is taken; when the file is not found there, the finding goes to the chart's
// Chart.yaml.
func (s *scan) placeHelm(rel string) (spot, bool) {
	best, found := "", false
	for _, chart := range s.inv.charts {
		prefix := chart + "/"
		if chart == "" {
			prefix = ""
		}
		if strings.HasPrefix(rel, prefix) && (!found || len(chart) > len(best)) {
			best, found = chart, true
		}
	}
	if !found {
		return spot{}, false
	}
	rest := rel
	if best != "" {
		rest = rel[len(best)+1:]
	}
	how := "Helm 차트를 기본값으로 렌더링한 매니페스트에서 찾았어요. 줄 번호는 렌더링된 매니페스트의 것이라 적지 않았어요."
	if _, inner, ok := strings.Cut(rest, "/"); ok {
		if template := joinRel(best, inner); s.inv.files[template] {
			return spot{rel: template, how: how}, true
		}
	}
	return spot{rel: joinRel(best, "Chart.yaml"), how: how + " 렌더링된 파일(" + clip(oneLine(rest), 200) + ")에 해당하는 템플릿을 찾지 못해 차트에 적었어요."}, true
}

// checkForFramework is the check under which a framework's results are filed.
func checkForFramework(framework, rel string) string {
	switch framework {
	case "dockerfile":
		return checks.ContainerBuild.ID
	case "github_actions", "gitlab_ci", "bitbucket_pipelines", "circleci_pipelines", "azure_pipelines":
		return checks.CIWorkflow.ID
	case "":
		return checkForFile(rel)
	default:
		return checks.IaCMisconfig.ID
	}
}

// readReports turns Checkov's report into findings and gaps, and verifies the canary.
func (s *scan) readReports(reports []frameworkReport) error {
	known := make(map[string]bool)
	for _, fw := range canaryFrameworks() {
		known[fw] = true
	}
	want := canaryExpected()
	seen := make(map[string]bool)
	// reported holds the files of the tree that some framework said something about.
	reported := make(map[string]bool)
	unparsed := make(map[string][]string)
	var unplaced []string
	outside := make(map[string]int)
	repeats := make(map[string]int)
	passed, failed, skipped := 0, 0, 0

	for i := range reports {
		r := &reports[i]
		fw := r.CheckType
		if !known[fw] {
			return fmt.Errorf("Checkov 가 실행하지 않은 프레임워크(%q)의 결과를 냈어요", clip(fw, 64))
		}
		for _, p := range r.Results.ParsingErrors {
			switch where, rel := s.locate(p); where {
			case inCanary:
				return fmt.Errorf("Checkov 가 미리 심어 둔 시험 파일(%s)을 해석하지 못했어요 (%s)", clip(rel, 200), fw)
			case inTree:
				unparsed[rel] = append(unparsed[rel], fw)
				reported[rel] = true
			default:
				unplaced = append(unplaced, p)
			}
		}
		for j := range r.Results.PassedChecks {
			if where, rel := s.locate(r.Results.PassedChecks[j].FilePath); where == inTree {
				passed++
				reported[rel] = true
			}
		}
		for j := range r.Results.SkippedChecks {
			rec := &r.Results.SkippedChecks[j]
			where, rel := s.locate(rec.FilePath)
			if where == inCanary {
				return fmt.Errorf("미리 심어 둔 시험 파일(%s)의 검사 %s 를 Checkov 가 건너뛰었어요. 억제 표시를 무력화하는 처리가 듣지 않았다는 뜻이에요", clip(rel, 200), clip(rec.CheckID, 100))
			}
			if where == inTree {
				reported[rel] = true
			}
			skipped++
			if s.honor {
				continue
			}
			sp, ok := s.place(fw, rec)
			if !ok {
				outside[fw]++
				continue
			}
			s.addGap(suppressedGap(sp.rel, rec.CheckID, shownResource(rec.Resource), fw, fw+"|"+rec.CheckID+"|"+shownResource(rec.Resource)))
		}
		for j := range r.Results.FailedChecks {
			rec := &r.Results.FailedChecks[j]
			where, rel := s.locate(rec.FilePath)
			if where == inCanary {
				seen[canaryKey(fw, rel, rec.CheckID)] = true
				continue
			}
			if where == inTree {
				reported[rel] = true
			}
			sp, ok := s.place(fw, rec)
			if !ok {
				outside[fw]++
				continue
			}
			failed++
			s.res.Add(s.finding(fw, rec, sp, repeats))
		}
	}
	for key := range want {
		if !seen[key] {
			return missingCanary(seen)
		}
	}

	rels := make([]string, 0, len(unparsed))
	for rel := range unparsed {
		rels = append(rels, rel)
	}
	sort.Strings(rels)
	for _, rel := range rels {
		s.addGap(unparsedGap(rel, unparsed[rel]))
	}
	for _, p := range unplaced {
		s.addGap(warningGap("구문 오류가 난 파일의 경로를 알아볼 수 없어요: " + p))
	}
	fws := make([]string, 0, len(outside))
	for fw := range outside {
		fws = append(fws, fw)
	}
	sort.Strings(fws)
	for _, fw := range fws {
		s.addGap(resultOutsideGap(fw, outside[fw]))
	}
	for _, rel := range s.inv.dockerfiles {
		if !reported[rel] {
			s.addGap(unreportedGap(rel, "컨테이너 빌드 파일(Dockerfile)"))
		}
	}
	for _, rel := range s.inv.workflows {
		if !reported[rel] {
			s.addGap(unreportedGap(rel, "GitHub Actions 워크플로"))
		}
	}
	s.res.Stats["checksPassed"] = passed
	s.res.Stats["checksFailed"] = failed
	if skipped > 0 {
		s.res.Stats["checksSkipped"] = skipped
		if s.honor {
			s.res.Note("저장소 안의 억제 표시로 건너뛴 Checkov 검사 %d건을 인정했어요 (policy.suppressions: honor). 그 검사의 결과는 나오지 않아요.", skipped)
		}
	}
	return nil
}

// finding builds the finding for a failed check.
func (s *scan) finding(fw string, rec *record, sp spot, repeats map[string]int) core.Finding {
	resource := shownResource(rec.Resource)
	anchor := fw + "|" + resource
	if resource == "" {
		if text, ok := s.lineText(sp.rel, sp.line); ok {
			anchor = fw + "|line:" + core.AnchorOf(text)
		} else {
			anchor = fw + "|" + sp.rel
		}
	}
	key := sp.rel + "\x00" + rec.CheckID + "\x00" + anchor
	if repeats[key]++; repeats[key] > 1 {
		anchor += "#" + strconv.Itoa(repeats[key])
	}
	sev, rated := core.SeverityHigh, false
	if rec.Severity != nil {
		if v, ok := core.ParseSeverity(*rec.Severity); ok {
			sev, rated = v, true
		}
	}
	desc := fmt.Sprintf("Checkov 의 %s 검사기가 이 설정에서 검사 %s 를 실패로 판정했어요.", fw, clip(rec.CheckID, 100))
	if resource != "" {
		desc += " 자원: " + resource + "."
	}
	if !rated {
		desc += " Checkov 가 이 검사의 심각도를 주지 않아서(오픈소스판은 심각도를 주지 않아요) high 로 두었어요."
	}
	f := core.Finding{
		Check:       checkForFramework(fw, sp.rel),
		ID:          rec.CheckID,
		Kind:        core.KindIaC,
		Severity:    sev,
		Title:       clip(oneLine(rec.CheckName), 250),
		Location:    core.Location{Path: sp.rel, Line: sp.line, EndLine: sp.endLine, Resource: resource},
		Description: desc,
		Remediation: "Checkov 문서에서 검사 " + clip(rec.CheckID, 100) + " 의 설명을 보고 설정을 고쳐 주세요.",
		Evidence:    sp.how,
		Confidence:  "high",
		Anchor:      anchor,
	}
	if f.Title == "" {
		f.Title = "Checkov 검사 " + f.ID + " 실패"
	}
	if f.Check == checks.CIWorkflow.ID {
		f.Kind = checks.CIWorkflow.Kind
	}
	if rec.Guideline != nil && strings.HasPrefix(*rec.Guideline, "https://") {
		g := clip(oneLine(*rec.Guideline), 300)
		f.Refs = []string{g}
		f.Remediation = "안내 문서(" + g + ")를 보고 설정을 고쳐 주세요."
	}
	if rec.BCCheckID != nil && *rec.BCCheckID != "" && *rec.BCCheckID != rec.CheckID {
		f.Aliases = []string{clip(oneLine(*rec.BCCheckID), 100)}
	}
	return f
}

// shownResource is the resource as a finding names it. Checkov names a Dockerfile's instructions after the
// file's path in the scan directory ("/tree/Dockerfile.USER"): that part is dropped.
func shownResource(r string) string {
	for _, prefix := range []string{scanTree + "/", "/" + treeDir + "/"} {
		if rest, ok := strings.CutPrefix(r, prefix); ok {
			r = rest
			break
		}
	}
	return clip(oneLine(r), 200)
}

// lineText reads one line of a copied file, for an anchor.
func (s *scan) lineText(rel string, line int) (string, bool) {
	if line <= 0 || !s.inv.files[rel] {
		return "", false
	}
	data, err := s.env.ReadFile(rel)
	if err != nil {
		return "", false
	}
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 0, 64<<10), engine.MaxFileBytes)
	for n := 1; sc.Scan(); n++ {
		if n == line {
			text := strings.TrimSpace(sc.Text())
			return text, text != ""
		}
	}
	return "", false
}

// readLog gives every record of Checkov's log its meaning.
func (s *scan) readLog(stderr []byte) {
	records, overflow := parseLog(stderr)
	localWarned := make(map[int]bool)
	for _, r := range records {
		meaning, named := classify(r)
		switch meaning {
		case logQuiet:
		case logModuleDownload, logModuleLoad:
			matched := false
			for i, m := range s.inv.modules {
				if m.matches(named) {
					matched = true
					if m.local && !m.outside && !localWarned[i] {
						localWarned[i] = true
						s.addGap(localModuleGap(m))
					}
				}
			}
			if !matched {
				s.addGap(unmatchedModuleGap(named))
			}
		default:
			s.addGap(warningGap(r.text))
		}
	}
	if overflow > 0 {
		s.addGap(warningGap(fmt.Sprintf("Checkov 의 기록이 너무 많아 %d건은 읽지 않았어요", overflow)))
	}
	s.flushOverflow()
}

// tail is the last lines of the error output, for an error message.
func tail(stderr []byte) string {
	lines := strings.Split(strings.TrimSpace(string(stderr)), "\n")
	if len(lines) > 8 {
		lines = lines[len(lines)-8:]
	}
	for i := range lines {
		lines[i] = clip(oneLine(lines[i]), 300)
	}
	return strings.Join(lines, " / ")
}
