package routes

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/seraphicness/secgate/internal/core"
	"github.com/seraphicness/secgate/internal/engine"
	"github.com/seraphicness/secgate/internal/textenc"
)

// ID is the provider's name in configuration and results.
const ID = "routes"

// Check is the one check of this provider.
var Check = engine.CheckSpec{
	ID:       "access.routes",
	Title:    "모든 API 경로에 접근 규칙이 있고, 규칙이 요구하는 가드가 경로에 붙어 있어요",
	Kind:     core.KindConfig,
	Controls: []string{"asvs-5.0:8.1.1~", "asvs-5.0:8.2.1~", "api-top10-2023:API5:2023~", "api-top10-2023:API9:2023~"},
}

type provider struct{}

// New returns the provider.
func New() engine.Provider { return provider{} }

func (provider) Info() engine.ProviderInfo {
	return engine.ProviderInfo{
		ID:      ID,
		Title:   "API 경로 전수 추출과 접근 규칙",
		Stage:   core.StageSource,
		Checks:  []engine.CheckSpec{Check},
		Timeout: 10 * time.Minute,
	}
}

// extractor reads the source files of one language and describes the routers they build.
type extractor struct {
	id string
	// wants reports whether a file belongs to this extractor (by its path).
	wants func(rel string) bool
	// relevant reports whether a file's content may take part in building routes; the others are not kept in
	// memory. It must be wide: a file it drops cannot be resolved as a module either.
	relevant func(data []byte) bool
	run      func(ctx context.Context, files []source, p *project) error
}

var extractors []extractor

func registerExtractor(x extractor) { extractors = append(extractors, x) }

// source is one file handed to an extractor.
type source struct {
	rel  string
	data []byte
}

// Bounds of a run.
const (
	maxKeptBytes   = 768 << 20 // source kept in memory for the extractors, all languages together
	maxListedStats = 5000      // routes written to the result's stats
)

// testFile reports whether a path is test code by the conventions of its language. Routes that only tests
// build are not served; they are counted, not listed.
func testFile(rel string) bool {
	name := path.Base(rel)
	for _, dir := range strings.Split(path.Dir(rel), "/") {
		switch dir {
		case "__tests__", "test", "tests", "testdata", "spec", "__mocks__", "e2e":
			return true
		}
	}
	switch {
	case strings.HasSuffix(name, "_test.go"):
		return true
	case strings.HasPrefix(name, "test_") && strings.HasSuffix(name, ".py"), strings.HasSuffix(name, "_test.py"), name == "conftest.py":
		return true
	}
	for _, mark := range []string{".test.", ".spec."} {
		if strings.Contains(name, mark) {
			return true
		}
	}
	return false
}

// Applicable: there is something to examine when a manifest declares a web framework, when a source file
// one of the extractors reads exists, or when rules are configured (they are then judged against what is
// found, which may be nothing).
func (provider) Applicable(ctx context.Context, env *engine.Env) (bool, string, error) {
	var cfg settings
	if err := env.Decode(&cfg); err != nil {
		return false, "", err
	}
	if len(cfg.Rules) > 0 {
		return true, "", nil
	}
	found := false
	errFound := errors.New("found")
	err := env.Walk(func(rel string, _ fs.DirEntry) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if manifestEcosystem(rel) != "" {
			found = true
			return errFound
		}
		for _, x := range extractors {
			if x.wants(rel) && !testFile(rel) {
				found = true
				return errFound
			}
		}
		return nil
	})
	if err != nil && !errors.Is(err, errFound) {
		return false, "", err
	}
	if !found {
		return false, "웹 프레임워크 매니페스트도, 경로를 찾을 소스 파일도 없어요", nil
	}
	return true, "", nil
}

func (provider) Run(ctx context.Context, env *engine.Env) (*core.Result, error) {
	var cfg settings
	if err := env.Decode(&cfg); err != nil {
		return nil, err
	}
	rules, guards, err := cfg.compile()
	if err != nil {
		return nil, err
	}
	res := core.NewResult(ID, core.StageSource)
	p := &project{}
	sc := &scan{env: env, p: p, byExtractor: map[string][]source{}}
	if err := sc.walk(ctx); err != nil {
		return res, err
	}
	sc.declaredGaps()
	for _, x := range extractors {
		if err := ctx.Err(); err != nil {
			return res, err
		}
		if err := x.run(ctx, sc.byExtractor[x.id], p); err != nil {
			return res, err
		}
	}
	list := p.flatten()
	for i := range list {
		list[i].Path = clean(list[i].Path, 500)
		list[i].Handler = clean(list[i].Handler, 120)
	}
	sort.SliceStable(list, func(i, j int) bool {
		a, b := list[i], list[j]
		if a.Path != b.Path {
			return a.Path < b.Path
		}
		if a.Method != b.Method {
			return a.Method < b.Method
		}
		if a.File != b.File {
			return a.File < b.File
		}
		return a.Line < b.Line
	})
	sc.noneFound(list)

	res.Add(judge(rules, guards, list)...)
	for _, g := range p.gaps {
		res.Add(gapFinding(g))
	}

	unproven := 0
	for _, r := range rules {
		if r.access != "public" && r.guard == "" {
			unproven++
		}
	}
	if unproven > 0 {
		res.Note("public 이 아닌 규칙 %d개에 guard 가 없어서, 그 규칙이 정한 경로에 가드가 실제로 붙어 있는지는 확인하지 않았어요.", unproven)
	}
	if sc.tests > 0 {
		res.Note("테스트 코드로 보이는 파일 %d개는 경로를 찾지 않았어요 (테스트가 만드는 라우터는 서비스되지 않아요).", sc.tests)
	}
	if !env.Tracking() {
		res.Note("Git 저장소가 아니어서 어떤 파일이 저장소의 것인지 알 수 없어요. 도구가 채우는 폴더만 이름으로 빼고, 나머지 파일을 전부 살폈어요.")
	}
	listed := list
	if len(listed) > maxListedStats {
		listed = listed[:maxListedStats]
		res.Note("경로 %d개 중 앞의 %d개만 결과의 stats.routes 에 적었어요.", len(list), maxListedStats)
	}
	res.Stats = map[string]any{
		"routes":     listed,
		"routeCount": len(list),
		"files":      sc.files,
		"frameworks": sc.frameworkNames(),
		"rules":      len(rules),
		"gaps":       len(p.gaps),
	}
	if err := writeInventory(env.WorkDir, list); err != nil {
		return res, err
	}
	return res, nil
}

// writeInventory stores the full inventory as routes.json in the run's work folder, for whatever runs later in
// the same process.
func writeInventory(dir string, list []Route) error {
	if dir == "" {
		return nil
	}
	if list == nil {
		list = []Route{}
	}
	data, err := json.MarshalIndent(map[string]any{"schema": "secgate.routes/v1", "routes": list}, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, "routes.json"), data, 0o600)
}

// scan is one pass over the tree.
type scan struct {
	env         *engine.Env
	p           *project
	byExtractor map[string][]source
	kept        int64
	files       int
	tests       int
	declared    []declared
}

func (s *scan) walk(ctx context.Context) error {
	return s.env.Walk(func(rel string, _ fs.DirEntry) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if eco := manifestEcosystem(rel); eco != "" {
			s.manifest(rel, eco)
		}
		for _, x := range extractors {
			if !x.wants(rel) {
				continue
			}
			if testFile(rel) {
				s.tests++
				break
			}
			s.files++
			data, ok := s.read(rel)
			if !ok || !x.relevant(data) {
				break
			}
			if s.kept+int64(len(data)) > maxKeptBytes {
				s.p.gap(gapLimit, rel, 0, "소스 전체가 한도보다 커서 이 파일부터는 경로를 찾지 못했어요",
					fmt.Sprintf("경로를 찾을 소스가 모두 %d MiB 를 넘었어요. 이 파일과 그 뒤의 파일은 살피지 않았어요.", maxKeptBytes>>20))
				return nil
			}
			s.kept += int64(len(data))
			s.byExtractor[x.id] = append(s.byExtractor[x.id], source{rel: rel, data: data})
			break
		}
		return nil
	})
}

// read reads a source file as UTF-8 text. A file in UTF-16 or UTF-32 is transcoded. A file that cannot be
// read, is too large, or is not valid UTF-8 is a gap; an invalid file is still examined as it is.
func (s *scan) read(rel string) ([]byte, bool) {
	data, err := s.env.ReadFile(rel)
	if err != nil {
		title := "소스 파일을 읽지 못해 그 안의 경로를 찾지 못했어요: " + rel
		if errors.Is(err, engine.ErrTooLarge) {
			title = "소스 파일이 너무 커서 그 안의 경로를 찾지 못했어요: " + rel
		}
		s.p.gap(gapFileUnread, rel, 0, title, fmt.Sprintf("이 파일은 살피지 않았어요 (%v).", err))
		return nil, false
	}
	if enc, ok := textenc.Detect(data[:min(len(data), textenc.HeadSize)]); ok {
		var b bytes.Buffer
		if _, err := textenc.Transcode(&b, bytes.NewReader(data), enc); err != nil {
			s.p.gap(gapFileUnread, rel, 0, "소스 파일의 인코딩을 풀지 못해 그 안의 경로를 찾지 못했어요: "+rel, fmt.Sprintf("이 파일은 살피지 않았어요 (%v).", err))
			return nil, false
		}
		data = b.Bytes()
	}
	if !utf8.Valid(data) {
		s.p.gap(gapFileUnread, rel, 0, "UTF-8 이 아닌 바이트가 있는 소스 파일이에요: "+rel,
			"이 파일에는 UTF-8 로 읽을 수 없는 바이트가 있어요. 읽을 수 있는 부분만 살폈어요.")
	}
	return data, true
}

func (s *scan) manifest(rel, eco string) {
	data, err := s.env.ReadFile(rel)
	if err != nil {
		s.p.gap(gapFileUnread, rel, 0, "의존성 목록 파일을 읽지 못했어요: "+rel, fmt.Sprintf("어떤 웹 프레임워크를 쓰는지 이 파일로는 확인하지 못했어요 (%v).", err))
		return
	}
	names, ok := dependencyNames(eco, data)
	if !ok {
		s.p.gap(gapFileUnread, rel, 0, "의존성 목록 파일의 형식이 맞지 않아요: "+rel, "어떤 웹 프레임워크를 쓰는지 이 파일로는 확인하지 못했어요.")
		return
	}
	for _, f := range frameworks {
		if f.ecosystem == eco && declares(f, names) {
			s.declared = append(s.declared, declared{fw: f, manifest: rel})
		}
	}
}

// declaredGaps reports every declared framework no extractor reads.
func (s *scan) declaredGaps() {
	for _, d := range s.declared {
		if d.fw.extractor {
			continue
		}
		s.p.gap(gapUnsupported, d.manifest, 0, "경로를 뽑지 못하는 웹 프레임워크를 써요: "+d.fw.id,
			fmt.Sprintf("%s 가 %s 를 의존성으로 적어요. secgate 에는 이 프레임워크의 경로를 뽑는 추출기가 없어서, 이 프레임워크로 만든 경로는 목록에도 규칙 검사에도 없어요.", d.manifest, d.fw.id))
	}
}

// noneFound reports a declared framework with an extractor of which no route was found.
func (s *scan) noneFound(list []Route) {
	have := map[string]bool{}
	for _, r := range list {
		have[r.Framework] = true
	}
	for _, d := range s.declared {
		if d.fw.extractor && !have[d.fw.id] {
			s.p.gap(gapNoneFound, d.manifest, 0, d.fw.id+" 를 의존성으로 적었는데 경로를 하나도 찾지 못했어요",
				fmt.Sprintf("%s 가 %s 를 의존성으로 적어요. 그런데 이 프레임워크로 만든 경로를 하나도 찾지 못했어요. 경로를 만드는 코드가 secgate 가 따라가지 못하는 모양일 수 있어요.", d.manifest, d.fw.id))
		}
	}
}

func (s *scan) frameworkNames() []string {
	seen := map[string]bool{}
	var out []string
	for _, d := range s.declared {
		if !seen[d.fw.id] {
			seen[d.fw.id] = true
			out = append(out, d.fw.id)
		}
	}
	sort.Strings(out)
	return out
}

func sortStrings(list []string) { sort.Strings(list) }

// lexFile lexes a file with a lexer and pairs its brackets; a failure is a gap for the file.
func lexFile(p *project, f source, lex func([]byte) ([]tok, error)) (*toks, bool) {
	list, err := lex(f.data)
	if err == nil {
		var x *toks
		x, err = newToks(list)
		if err == nil {
			return x, true
		}
	}
	p.gap(gapFileUnread, f.rel, 0, "소스 파일을 끝까지 읽지 못해 그 안의 경로를 찾지 못했어요: "+f.rel,
		fmt.Sprintf("이 파일은 살피지 않았어요 (%v).", err))
	return nil, false
}
