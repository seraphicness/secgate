package redteam

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"go.starlark.net/starlark"
	"go.starlark.net/starlarkstruct"

	"github.com/seraphicness/secgate/internal/core"
	"github.com/seraphicness/secgate/internal/engine"
	"github.com/seraphicness/secgate/internal/script"
	"github.com/seraphicness/secgate/internal/testenv"
)

// CheckLogic: a business rule of the application is broken by requests a user could send.
var CheckLogic = engine.CheckSpec{ID: "rt.logic", Title: "비즈니스 규칙을 요청으로 깰 수 있는지 (결제·한도·재사용·경쟁 조건)", Kind: core.KindRedTeam, Mode: core.ModeDestructive,
	Controls: []string{"asvs-5.0:2.3.1~", "api-top10-2023:API6:2023~"}}

const (
	// maxScenarioText bounds the text of an answer a scenario gets.
	maxScenarioText = 64 << 10
	// maxScenarioJSON bounds an answer that is read as JSON.
	maxScenarioJSON = 1 << 20
	maxJSONDepth    = 64
	maxHeaders      = 64
	// scenarioTimeout bounds one scenario.
	scenarioTimeout = 10 * time.Minute
	// maxScenarioFindings bounds what one scenario may report.
	maxScenarioFindings = 100
)

// scenarioPath is how a scenario is named in the settings: a .star file below the policy folder.
var scenarioPath = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_-]*(?:/[A-Za-z0-9_][A-Za-z0-9_-]*)*\.star$`)

// findingKey is what a scenario's own finding ids may be.
var findingKey = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)

// scenarios runs the scenario scripts of the target.
func (a *attacker) scenarios(ctx context.Context, files []string, treeScenarios bool) error {
	if len(files) == 0 {
		return nil
	}
	dir := a.env.PolicyDir
	if dir == "" {
		return errors.New("정책 폴더가 없어 시나리오를 읽을 수 없어요")
	}
	if !treeScenarios {
		inside, err := within(a.env.Root, dir)
		if err != nil {
			return err
		}
		if inside {
			return errors.New("정책 폴더가 검사하는 트리 안에 있어요. 트리 안의 시나리오는 검사 대상 코드가 바꿀 수 있어서 쓰지 않아요 (쓰려면 treeScenarios: true)")
		}
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer root.Close()
	for _, f := range files {
		if err := a.lock.Err(); err != nil {
			return err
		}
		src, err := readBounded(root, f)
		if err != nil {
			a.gap(CheckLogic, "gap.redteam-scenario", "scenario:"+f, f, "시나리오를 읽지 못했어요",
				fmt.Sprintf("시나리오 %s 를 읽지 못해 실행하지 않았어요: %v", f, err), "정책 폴더의 파일을 확인해 주세요.")
			continue
		}
		a.runScenario(ctx, root, f, src)
	}
	return a.lock.Err()
}

func readBounded(root *os.Root, name string) ([]byte, error) {
	f, err := root.Open(filepath.FromSlash(name))
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if info, err := f.Stat(); err != nil || !info.Mode().IsRegular() {
		return nil, errors.New("보통 파일이 아니에요")
	}
	b, err := io.ReadAll(io.LimitReader(f, 64<<10+1))
	if err != nil {
		return nil, err
	}
	if len(b) > 64<<10 {
		return nil, errors.New("64KiB 보다 커요")
	}
	return b, nil
}

// within reports whether dir lies inside root (after resolving links).
func within(root, dir string) (bool, error) {
	r, err := filepath.EvalSymlinks(root)
	if err != nil {
		return false, err
	}
	d, err := filepath.EvalSymlinks(dir)
	if err != nil {
		return false, err
	}
	rel, err := filepath.Rel(r, d)
	if err != nil {
		return false, nil
	}
	return rel == "." || (rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))), nil
}

type emptyTree struct{}

func (emptyTree) Files() ([]string, error)             { return nil, nil }
func (emptyTree) ReadFile(string, int) ([]byte, error) { return nil, fs.ErrNotExist }

// scenarioRun is the state of one scenario.
type scenarioRun struct {
	a        *attacker
	file     string
	name     string
	mu       sync.Mutex
	findings int
	keys     map[string]bool
}

func (a *attacker) runScenario(ctx context.Context, root *os.Root, file string, src []byte) {
	name := strings.TrimSuffix(path.Base(file), ".star")
	sr := &scenarioRun{a: a, file: file, name: name, keys: map[string]bool{}}
	modules := func(m string) ([]byte, error) {
		return readBounded(root, path.Join(path.Dir(file), m))
	}
	lim := script.DefaultLimits()
	lim.Timeout = scenarioTimeout
	out := script.ExecWith(ctx, "scenario-"+strings.ReplaceAll(name, "_", "-"), src, modules, emptyTree{}, lim, script.Extension{
		"request":      sr.request,
		"race":         sr.race,
		"identity":     sr.identity,
		"finding":      sr.finding,
		"inconclusive": sr.inconclusive,
	})
	if len(out.Findings) > 0 {
		a.res.Note("시나리오 %s 가 report() 로 남긴 %d건은 쓰지 않았어요. 시나리오는 finding() 으로 보고해요", file, len(out.Findings))
	}
	if out.Failure != nil {
		a.gap(CheckLogic, "gap.redteam-scenario", "scenario:"+file, file+"|failed",
			"시나리오가 끝까지 실행되지 않았어요",
			a.env.Redactor.String(fmt.Sprintf("시나리오 %s 가 끝나지 못했어요(%s): %s. 이 시나리오가 확인하려던 규칙은 판정하지 않았어요.", file, out.Failure.Kind, out.Failure.Msg)),
			"시나리오를 고치거나, 대상의 상태(테스트 데이터·계정)를 확인해 주세요.")
	}
}

// args reads the arguments of a scenario function into a map, refusing unknown names.
func args(fn string, positional []string, allowed map[string]bool, a starlark.Tuple, kw []starlark.Tuple) (map[string]starlark.Value, error) {
	out := map[string]starlark.Value{}
	if len(a) > len(positional) {
		return nil, fmt.Errorf("%s(): 인자가 너무 많아요", fn)
	}
	for i, v := range a {
		out[positional[i]] = v
	}
	for _, p := range kw {
		k := string(p[0].(starlark.String))
		if !allowed[k] {
			return nil, fmt.Errorf("%s(): 모르는 인자 %s", fn, k)
		}
		if _, dup := out[k]; dup {
			return nil, fmt.Errorf("%s(): 인자 %s 가 두 번 있어요", fn, k)
		}
		out[k] = p[1]
	}
	return out, nil
}

func str(fn, name string, v starlark.Value, required bool) (string, error) {
	if v == nil || v == starlark.None {
		if required {
			return "", fmt.Errorf("%s(): %s 가 없어요", fn, name)
		}
		return "", nil
	}
	s, ok := v.(starlark.String)
	if !ok {
		return "", fmt.Errorf("%s(): %s 는 문자열이어야 해요", fn, name)
	}
	if len(s) > 1<<20 {
		return "", fmt.Errorf("%s(): %s 가 너무 길어요", fn, name)
	}
	return string(s), nil
}

var requestArgs = map[string]bool{"method": true, "path": true, "as_": true, "json": true, "form": true, "headers": true, "query": true}

// build makes the request a scenario asks for.
func (sr *scenarioRun) build(ctx context.Context, fn string, a map[string]starlark.Value) (*http.Request, error) {
	method, err := str(fn, "method", a["method"], true)
	if err != nil {
		return nil, err
	}
	method = strings.ToUpper(method)
	switch method {
	case "GET", "HEAD":
	case "POST", "PUT", "PATCH", "DELETE":
		if !sr.a.destructive {
			return nil, fmt.Errorf("%s(): %s 는 데이터를 바꾸는 요청이라 destructive: true 인 대상에만 보내요", fn, method)
		}
	default:
		return nil, fmt.Errorf("%s(): 메서드 %q 는 쓸 수 없어요", fn, method)
	}
	p, err := str(fn, "path", a["path"], true)
	if err != nil {
		return nil, err
	}
	if !strings.HasPrefix(p, "/") || strings.Contains(p, "//") || strings.ContainsAny(p, "?#\\") {
		return nil, fmt.Errorf("%s(): 경로 %q 는 / 로 시작하는 경로여야 해요 (?, #, \\ 없이; 쿼리는 query= 로)", fn, p)
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == "." || seg == ".." {
			return nil, fmt.Errorf("%s(): 경로에 . 이나 .. 을 쓸 수 없어요", fn)
		}
	}
	u := *sr.a.base
	u.Path = sr.a.base.Path + p
	if q, ok := a["query"]; ok && q != starlark.None {
		d, ok := q.(*starlark.Dict)
		if !ok {
			return nil, fmt.Errorf("%s(): query 는 dict 여야 해요", fn)
		}
		vals := url.Values{}
		for _, item := range d.Items() {
			k, ok1 := item[0].(starlark.String)
			v, ok2 := item[1].(starlark.String)
			if !ok1 || !ok2 {
				return nil, fmt.Errorf("%s(): query 의 키와 값은 문자열이어야 해요", fn)
			}
			vals.Set(string(k), string(v))
		}
		u.RawQuery = vals.Encode()
	}
	var body io.Reader
	contentType := ""
	if j, ok := a["json"]; ok && j != starlark.None {
		v, err := toGo(j, 0)
		if err != nil {
			return nil, fmt.Errorf("%s(): json: %w", fn, err)
		}
		b, err := json.Marshal(v)
		if err != nil {
			return nil, fmt.Errorf("%s(): json: %w", fn, err)
		}
		body, contentType = strings.NewReader(string(b)), "application/json"
	}
	if f, ok := a["form"]; ok && f != starlark.None {
		if body != nil {
			return nil, fmt.Errorf("%s(): json 과 form 은 함께 쓸 수 없어요", fn)
		}
		d, ok := f.(*starlark.Dict)
		if !ok {
			return nil, fmt.Errorf("%s(): form 은 dict 여야 해요", fn)
		}
		vals := url.Values{}
		for _, item := range d.Items() {
			k, ok1 := item[0].(starlark.String)
			v, ok2 := item[1].(starlark.String)
			if !ok1 || !ok2 {
				return nil, fmt.Errorf("%s(): form 의 키와 값은 문자열이어야 해요", fn)
			}
			vals.Set(string(k), string(v))
		}
		body, contentType = strings.NewReader(vals.Encode()), "application/x-www-form-urlencoded"
	}
	req, err := http.NewRequestWithContext(ctx, method, u.String(), body)
	if err != nil {
		return nil, err
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	if h, ok := a["headers"]; ok && h != starlark.None {
		d, ok := h.(*starlark.Dict)
		if !ok {
			return nil, fmt.Errorf("%s(): headers 는 dict 여야 해요", fn)
		}
		for _, item := range d.Items() {
			k, ok1 := item[0].(starlark.String)
			v, ok2 := item[1].(starlark.String)
			if !ok1 || !ok2 || strings.ContainsAny(string(k)+string(v), "\r\n") {
				return nil, fmt.Errorf("%s(): headers 의 키와 값은 줄바꿈 없는 문자열이어야 해요", fn)
			}
			switch strings.ToLower(string(k)) {
			case "host", "authorization", "cookie", "proxy-authorization", "content-length", "transfer-encoding", "connection", "upgrade":
				return nil, fmt.Errorf("%s(): 헤더 %s 는 시나리오가 정할 수 없어요 (자격 증명은 as_ 로)", fn, k)
			}
			req.Header.Set(string(k), string(v))
		}
	}
	who := anonymous
	if v, ok := a["as_"]; ok {
		if who, err = str(fn, "as_", v, true); err != nil {
			return nil, err
		}
	}
	c := sr.a.caller(who)
	if c == nil {
		return nil, fmt.Errorf("%s(): 테스트 계정 %q 가 없어요", fn, who)
	}
	if c.attach != nil {
		c.attach(req)
	}
	return req, nil
}

func (a *attacker) caller(name string) *caller {
	for _, c := range a.callers {
		if c.name == name {
			return c
		}
	}
	return nil
}

// do sends a request and turns the answer into a value for the scenario.
func (sr *scenarioRun) do(req *http.Request) (starlark.Value, error) {
	resp, err := sr.a.lock.Client().Do(req)
	if err != nil {
		if errors.Is(err, testenv.ErrStopped) || sr.a.lock.Err() != nil {
			return nil, sr.a.lock.Err()
		}
		return responseValue(0, nil, "", nil, err.Error()), nil
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxScenarioJSON+1))
	if err != nil {
		return responseValue(resp.StatusCode, resp.Header, "", nil, err.Error()), nil
	}
	var doc starlark.Value = starlark.None
	if len(raw) <= maxScenarioJSON && strings.Contains(strings.ToLower(resp.Header.Get("Content-Type")), "json") {
		dec := json.NewDecoder(strings.NewReader(string(raw)))
		dec.UseNumber()
		var v any
		if dec.Decode(&v) == nil {
			if sv, err := toStarlark(v, 0); err == nil {
				doc = sv
			}
		}
	}
	text := raw
	if len(text) > maxScenarioText {
		text = text[:maxScenarioText]
	}
	return responseValue(resp.StatusCode, resp.Header, string(text), doc, ""), nil
}

func responseValue(status int, h http.Header, text string, doc starlark.Value, failure string) starlark.Value {
	headers := starlark.NewDict(len(h))
	names := make([]string, 0, len(h))
	for k := range h {
		names = append(names, k)
	}
	sort.Strings(names)
	for i, k := range names {
		if i >= maxHeaders {
			break
		}
		headers.SetKey(starlark.String(strings.ToLower(k)), starlark.String(h.Get(k)))
	}
	headers.Freeze()
	if doc == nil {
		doc = starlark.None
	}
	return starlarkstruct.FromStringDict(starlark.String("response"), starlark.StringDict{
		"status":  starlark.MakeInt(status),
		"ok":      starlark.Bool(status/100 == 2),
		"text":    starlark.String(text),
		"json":    doc,
		"headers": headers,
		"error":   starlark.String(failure),
	})
}

// request(method, path, as_=None, json=None, form=None, headers=None, query=None) sends one request.
func (sr *scenarioRun) request(ctx context.Context, _ *starlark.Thread, a starlark.Tuple, kw []starlark.Tuple) (starlark.Value, error) {
	m, err := args("request", []string{"method", "path"}, requestArgs, a, kw)
	if err != nil {
		return nil, err
	}
	req, err := sr.build(ctx, "request", m)
	if err != nil {
		return nil, err
	}
	return sr.do(req)
}

// race(n, method, path, ...) sends n copies of a request at the same moment and returns the n answers.
func (sr *scenarioRun) race(ctx context.Context, _ *starlark.Thread, a starlark.Tuple, kw []starlark.Tuple) (starlark.Value, error) {
	allowed := map[string]bool{"n": true}
	for k := range requestArgs {
		allowed[k] = true
	}
	m, err := args("race", []string{"n", "method", "path"}, allowed, a, kw)
	if err != nil {
		return nil, err
	}
	n, err := starlark.AsInt32(m["n"])
	if err != nil || n < 2 || n > testenv.MaxBurst {
		return nil, fmt.Errorf("race(): n 은 2~%d 이어야 해요", testenv.MaxBurst)
	}
	bctx, err := sr.a.lock.Burst(ctx, n)
	if err != nil {
		return nil, err
	}
	reqs := make([]*http.Request, n)
	for i := range reqs {
		if reqs[i], err = sr.build(bctx, "race", m); err != nil {
			return nil, err
		}
	}
	out := make([]starlark.Value, n)
	errs := make([]error, n)
	var wg sync.WaitGroup
	for i := range reqs {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			out[i], errs[i] = sr.do(reqs[i])
		}(i)
	}
	wg.Wait()
	for _, e := range errs {
		if e != nil {
			return nil, e
		}
	}
	return starlark.NewList(out), nil
}

// identity(name) returns what a scenario may know of a test account: its name, role and variables, never its
// credential.
func (sr *scenarioRun) identity(_ context.Context, _ *starlark.Thread, a starlark.Tuple, kw []starlark.Tuple) (starlark.Value, error) {
	m, err := args("identity", []string{"name"}, map[string]bool{"name": true}, a, kw)
	if err != nil {
		return nil, err
	}
	name, err := str("identity", "name", m["name"], true)
	if err != nil {
		return nil, err
	}
	c := sr.a.caller(name)
	if c == nil {
		return nil, fmt.Errorf("identity(): 테스트 계정 %q 가 없어요", name)
	}
	vars := starlark.NewDict(len(c.vars))
	for _, k := range sortedKeys(c.vars) {
		vars.SetKey(starlark.String(k), starlark.String(c.vars[k]))
	}
	vars.Freeze()
	return starlarkstruct.FromStringDict(starlark.String("identity"), starlark.StringDict{
		"name": starlark.String(c.name), "role": starlark.String(c.role), "vars": vars,
	}), nil
}

var severities = map[string]core.Severity{"critical": core.SeverityCritical, "high": core.SeverityHigh, "medium": core.SeverityMedium, "low": core.SeverityLow}

// finding(id, severity, title, description, evidence="") records a broken rule.
func (sr *scenarioRun) finding(_ context.Context, _ *starlark.Thread, a starlark.Tuple, kw []starlark.Tuple) (starlark.Value, error) {
	m, err := args("finding", []string{"id", "severity", "title", "description"}, map[string]bool{"id": true, "severity": true, "title": true, "description": true, "evidence": true}, a, kw)
	if err != nil {
		return nil, err
	}
	key, err := sr.key("finding", m["id"])
	if err != nil {
		return nil, err
	}
	sevName, err := str("finding", "severity", m["severity"], true)
	if err != nil {
		return nil, err
	}
	sev, ok := severities[sevName]
	if !ok {
		return nil, fmt.Errorf("finding(): severity 는 critical · high · medium · low 중 하나여야 해요")
	}
	title, err := sr.text("finding", "title", m["title"], 200, true)
	if err != nil {
		return nil, err
	}
	desc, err := sr.text("finding", "description", m["description"], 1500, true)
	if err != nil {
		return nil, err
	}
	ev, err := sr.text("finding", "evidence", m["evidence"], 600, false)
	if err != nil {
		return nil, err
	}
	sr.a.res.Add(core.Finding{
		Check: CheckLogic.ID, ID: "rt.logic." + sr.name + "." + key, Kind: core.KindRedTeam, Severity: sev,
		Title:       sr.a.env.Redactor.String(title),
		Location:    core.Location{Resource: "target:" + sr.a.target, Param: "scenario:" + sr.file},
		Description: sr.a.env.Redactor.String(desc),
		Evidence:    sr.a.env.Redactor.String(ev),
		Confidence:  "high",
		Anchor:      sr.a.target + "|" + sr.file + "|" + key,
	})
	return starlark.None, nil
}

// inconclusive(id, title, description) records that a rule could not be judged.
func (sr *scenarioRun) inconclusive(_ context.Context, _ *starlark.Thread, a starlark.Tuple, kw []starlark.Tuple) (starlark.Value, error) {
	m, err := args("inconclusive", []string{"id", "title", "description"}, map[string]bool{"id": true, "title": true, "description": true}, a, kw)
	if err != nil {
		return nil, err
	}
	key, err := sr.key("inconclusive", m["id"])
	if err != nil {
		return nil, err
	}
	title, err := sr.text("inconclusive", "title", m["title"], 200, true)
	if err != nil {
		return nil, err
	}
	desc, err := sr.text("inconclusive", "description", m["description"], 1500, true)
	if err != nil {
		return nil, err
	}
	sr.a.gap(CheckLogic, "gap.redteam-scenario."+sr.name+"."+key, "scenario:"+sr.file, sr.file+"|"+key, title, desc, "시나리오가 판정할 수 있게 테스트 환경이나 시나리오를 고쳐 주세요.")
	return starlark.None, nil
}

func (sr *scenarioRun) key(fn string, v starlark.Value) (string, error) {
	k, err := str(fn, "id", v, true)
	if err != nil {
		return "", err
	}
	if !findingKey.MatchString(k) {
		return "", fmt.Errorf("%s(): id %q 는 영어 소문자·숫자·- 로 쓴 64글자 이하여야 해요", fn, k)
	}
	sr.mu.Lock()
	defer sr.mu.Unlock()
	if sr.keys[k] {
		return "", fmt.Errorf("%s(): id %q 를 두 번 썼어요", fn, k)
	}
	if sr.findings >= maxScenarioFindings {
		return "", fmt.Errorf("%s(): 한 시나리오는 %d건까지 보고해요", fn, maxScenarioFindings)
	}
	sr.keys[k] = true
	sr.findings++
	return k, nil
}

// text reads a text a scenario writes into a finding: one that would mislead a reader (control or direction
// characters) is refused, and it is bounded.
func (sr *scenarioRun) text(fn, name string, v starlark.Value, max int, required bool) (string, error) {
	s, err := str(fn, name, v, required)
	if err != nil {
		return "", err
	}
	if required && strings.TrimSpace(s) == "" {
		return "", fmt.Errorf("%s(): %s 가 비어 있어요", fn, name)
	}
	if len([]rune(s)) > max {
		return "", fmt.Errorf("%s(): %s 는 %d글자까지예요", fn, name, max)
	}
	for _, r := range s {
		if (r < 0x20 && r != '\n') || r == 0x7f || (r >= 0x80 && r < 0xa0) || (r >= 0x200b && r <= 0x200f) || (r >= 0x202a && r <= 0x202e) || (r >= 0x2066 && r <= 0x2069) || r == 0xfeff {
			return "", fmt.Errorf("%s(): %s 에 보이지 않는 글자가 있어요", fn, name)
		}
	}
	return s, nil
}

// toGo converts a Starlark value to what encoding/json writes.
func toGo(v starlark.Value, depth int) (any, error) {
	if depth > maxJSONDepth {
		return nil, errors.New("너무 깊어요")
	}
	switch t := v.(type) {
	case starlark.NoneType:
		return nil, nil
	case starlark.Bool:
		return bool(t), nil
	case starlark.Int:
		if i, ok := t.Int64(); ok {
			return i, nil
		}
		return json.Number(t.String()), nil
	case starlark.Float:
		f := float64(t)
		if math.IsInf(f, 0) || math.IsNaN(f) {
			return nil, errors.New("무한대나 NaN 은 JSON 으로 쓸 수 없어요")
		}
		return f, nil
	case starlark.String:
		return string(t), nil
	case *starlark.List:
		out := make([]any, 0, t.Len())
		for i := 0; i < t.Len(); i++ {
			e, err := toGo(t.Index(i), depth+1)
			if err != nil {
				return nil, err
			}
			out = append(out, e)
		}
		return out, nil
	case starlark.Tuple:
		out := make([]any, 0, len(t))
		for _, x := range t {
			e, err := toGo(x, depth+1)
			if err != nil {
				return nil, err
			}
			out = append(out, e)
		}
		return out, nil
	case *starlark.Dict:
		out := map[string]any{}
		for _, item := range t.Items() {
			k, ok := item[0].(starlark.String)
			if !ok {
				return nil, errors.New("dict 의 키는 문자열이어야 해요")
			}
			e, err := toGo(item[1], depth+1)
			if err != nil {
				return nil, err
			}
			out[string(k)] = e
		}
		return out, nil
	}
	return nil, fmt.Errorf("%s 는 JSON 으로 쓸 수 없어요", v.Type())
}

// toStarlark converts a decoded JSON value (numbers as json.Number) to a frozen Starlark value.
func toStarlark(v any, depth int) (starlark.Value, error) {
	if depth > maxJSONDepth {
		return nil, errors.New("너무 깊어요")
	}
	switch t := v.(type) {
	case nil:
		return starlark.None, nil
	case bool:
		return starlark.Bool(t), nil
	case string:
		return starlark.String(t), nil
	case json.Number:
		if i, err := t.Int64(); err == nil {
			return starlark.MakeInt64(i), nil
		}
		f, err := t.Float64()
		if err != nil {
			return nil, err
		}
		return starlark.Float(f), nil
	case []any:
		out := make([]starlark.Value, 0, len(t))
		for _, e := range t {
			x, err := toStarlark(e, depth+1)
			if err != nil {
				return nil, err
			}
			out = append(out, x)
		}
		l := starlark.NewList(out)
		l.Freeze()
		return l, nil
	case map[string]any:
		d := starlark.NewDict(len(t))
		keys := make([]string, 0, len(t))
		for k := range t {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			x, err := toStarlark(t[k], depth+1)
			if err != nil {
				return nil, err
			}
			d.SetKey(starlark.String(k), x)
		}
		d.Freeze()
		return d, nil
	}
	return nil, fmt.Errorf("%T", v)
}
