package zap

import (
	"encoding/json"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"go.yaml.in/yaml/v3"
)

func planTarget(active bool) target {
	return target{
		Name: "a", Environment: "staging", Active: active,
		StartURLs: []string{"http://app.example.test:8443/app/"},
		Scope:     []endpoint{{"http", "app.example.test", 8443}}, Prefixes: []string{"/app/"},
		Headers: map[string]string{"X-Test-Auth": fakeToken},
		RPS:     10, Concurrency: 3, MaxRequests: 100, ReqTimeout: 30 * time.Second, Budget: 10 * time.Minute,
	}
}

func decodePlan(t *testing.T, tg target) afPlan {
	t.Helper()
	data, err := buildPlan(tg)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), fakeToken) {
		t.Fatal("the target's credential is in ZAP's plan")
	}
	var p afPlan
	if err := yaml.Unmarshal(data, &p); err != nil {
		t.Fatal(err)
	}
	return p
}

func jobsOf(p afPlan, typ string) []afJob {
	var out []afJob
	for _, j := range p.Jobs {
		if j.Type == typ {
			out = append(out, j)
		}
	}
	return out
}

func TestPlanPassiveHasNoAttack(t *testing.T) {
	p := decodePlan(t, planTarget(false))
	if len(jobsOf(p, "activeScan")) != 0 {
		t.Fatal("a passive plan contains an active scan")
	}
	for _, typ := range []string{"spiderAjax", "openapi", "graphql", "soap", "script", "requestor"} {
		if len(jobsOf(p, typ)) != 0 {
			t.Fatalf("plan contains a %s job", typ)
		}
	}
	sp := jobsOf(p, "spider")
	if len(sp) != 1 || sp[0].Parameters["postForm"] != false || sp[0].Parameters["threadCount"] != 3 {
		t.Fatalf("spider %+v", sp)
	}
	if len(jobsOf(p, "report")) != 1 || jobsOf(p, "report")[0].Parameters["template"] != "traditional-json" {
		t.Fatal("report job")
	}
	pc := jobsOf(p, "passiveScan-config")
	if len(pc) != 1 || len(pc[0].Rules) != len(passiveOff) || pc[0].Parameters["scanOnlyInScope"] != true {
		t.Fatalf("passive configuration %+v", pc)
	}
	for _, r := range pc[0].Rules {
		if _, ok := passiveOff[r.ID]; !ok || r.Threshold != "off" {
			t.Errorf("passive rule %+v", r)
		}
	}
	if !p.Env.Parameters.FailOnError {
		t.Fatal("failOnError off")
	}
}

func TestPlanActivePolicyIsAllowlist(t *testing.T) {
	p := decodePlan(t, planTarget(true))
	as := jobsOf(p, "activeScan")
	if len(as) != 1 || as[0].PolicyDefinition == nil {
		t.Fatal("no active scan with a policy")
	}
	pol := as[0].PolicyDefinition
	if pol.DefaultThreshold != "off" {
		t.Fatalf("default threshold %q: rules not named would run", pol.DefaultThreshold)
	}
	on := map[int]bool{}
	for _, r := range pol.Rules {
		if r.Threshold != "off" {
			on[r.ID] = true
		}
	}
	for id := range activeExcluded {
		if on[id] {
			t.Errorf("excluded rule %d is switched on", id)
		}
	}
	for id := range activeAllowed {
		if !on[id] {
			t.Errorf("allowed rule %d is not switched on", id)
		}
	}
	off := 0
	for _, r := range pol.Rules {
		if _, ex := activeExcluded[r.ID]; ex && r.Threshold == "off" {
			off++
		}
	}
	if off != len(activeExcluded) {
		t.Errorf("%d excluded rules are named off, want all %d", off, len(activeExcluded))
	}
	if as[0].Parameters["threadPerHost"] != 3 {
		t.Fatal("threads")
	}
}

func TestSplitBudget(t *testing.T) {
	for _, mins := range []int{2, 3, 5, 15, 120} {
		for _, active := range []bool{false, true} {
			tg := planTarget(active)
			tg.Budget = time.Duration(mins) * time.Minute
			tm := splitBudget(tg)
			sum := tm.Spider + tm.Wait + tm.Active
			if tm.Spider < 1 || tm.Wait < 1 || (active && tm.Active < 1) || (!active && tm.Active != 0) {
				t.Errorf("%d min active=%v: %+v", mins, active, tm)
			}
			if sum > max(mins, 3) {
				t.Errorf("%d min active=%v: jobs take %d min", mins, active, sum)
			}
		}
	}
}

// ZAP's context and the gate must agree on the scope: the include pattern matches exactly the URLs whose path
// underPrefix accepts (Go's regexp and Java's agree on QuoteMeta'd literals and these constructs).
func TestIncludePatternAgreesWithGate(t *testing.T) {
	e := endpoint{"http", "app.example.test", 8443}
	for _, prefix := range []string{"/", "/app/", "/app", "/a.b/"} {
		re := regexp.MustCompile("^(?:" + includePattern(e, prefix) + ")$")
		for _, p := range []string{"/", "/app", "/app/", "/app/x?y=1", "/application", "/apps/x", "/a.b/c", "/axb/c", "/admin/", "/app?x=1"} {
			u := zapOrigin(e) + p
			path := p
			if i := strings.IndexByte(path, '?'); i >= 0 {
				path = path[:i]
			}
			if got, want := re.MatchString(u), underPrefix([]string{prefix}, path); got != want {
				t.Errorf("prefix %q url %q: pattern %v, gate %v", prefix, u, got, want)
			}
		}
		if re.MatchString("http://app.example.test:8444"+prefix) || re.MatchString("https://app.example.test:8443"+prefix) {
			t.Errorf("prefix %q: pattern matches another endpoint", prefix)
		}
	}
	if zapOrigin(endpoint{"https", "h", 443}) != "https://h" || zapOrigin(endpoint{"http", "h", 80}) != "http://h" {
		t.Fatal("default ports")
	}
}

func TestProxyConfigFile(t *testing.T) {
	data := string(proxyConfig("host.docker.internal", 4567, "pw-123456", 35))
	for _, want := range []string{"httpProxy.enabled=true", "httpProxy.port=4567", "httpProxy.authEnabled=true", "httpProxy.password=pw-123456", "socksProxy.enabled=false"} {
		if !strings.Contains(data, want) {
			t.Errorf("missing %q", want)
		}
	}
	args := strings.Join(zapArgs(), " ")
	if strings.Contains(args, "pw-") || !strings.Contains(args, "-silent") || !strings.Contains(args, "-configfile") {
		t.Fatalf("args %q", args)
	}
}

func TestContainerSpec(t *testing.T) {
	p := &plan{ProxyHost: defaultProxyHost}
	c := containerSpec(t.TempDir(), p, planTarget(false))
	if c.Network != "bridge" || c.Image != imageName || c.WritableRoot || c.KeepImageUser {
		t.Fatalf("container %+v", c)
	}
	if len(c.AddHosts) != 1 || c.AddHosts[0] != "host.docker.internal:host-gateway" {
		t.Fatalf("add-hosts %v", c.AddHosts)
	}
	if len(c.Env) != 0 {
		t.Fatal("the container gets environment variables")
	}
	p.ProxyHost = "172.17.0.1"
	if c := containerSpec(t.TempDir(), p, planTarget(false)); len(c.AddHosts) != 0 {
		t.Fatal("an IP address is mapped as a host name")
	}
}

type scanner struct {
	ID      string `json:"id"`
	Quality string `json:"quality"`
}

func loadCatalogue(t *testing.T, name string) []scanner {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", "catalogue", name))
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Scanners []scanner `json:"scanners"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	return doc.Scanners
}

// Every active rule of the pinned image is decided — allowed or excluded with a reason — and only release
// rules are allowed. A new image with new rules fails here until someone decides about them.
func TestCatalogueComplete(t *testing.T) {
	ascan := loadCatalogue(t, "ascan-scanners.json")
	if len(ascan) == 0 {
		t.Fatal("empty catalogue")
	}
	seen := map[int]bool{}
	for _, s := range ascan {
		id, _ := strconv.Atoi(s.ID)
		seen[id] = true
		_, ok := activeAllowed[id]
		_, ex := activeExcluded[id]
		if ok == ex {
			t.Errorf("active rule %d: allowed %v, excluded %v", id, ok, ex)
		}
		if ok && s.Quality != "release" {
			t.Errorf("allowed rule %d is %s", id, s.Quality)
		}
	}
	for id := range activeAllowed {
		if !seen[id] {
			t.Errorf("allowed rule %d is not in the image", id)
		}
	}
	for id := range activeExcluded {
		if !seen[id] {
			t.Errorf("excluded rule %d is not in the image", id)
		}
	}
	pscan := loadCatalogue(t, "pscan-scanners.json")
	if len(pscan) != len(passiveCatalogue) {
		t.Errorf("passive catalogue %d rules, recorded %d", len(passiveCatalogue), len(pscan))
	}
	for _, s := range pscan {
		id, _ := strconv.Atoi(s.ID)
		if !passiveCatalogue[id] || isActiveRule(id) {
			t.Errorf("passive rule %d misfiled", id)
		}
	}
	for id := range passiveOff {
		if !passiveCatalogue[id] {
			t.Errorf("switched-off passive rule %d unknown", id)
		}
	}
}

// The provider takes nothing from the examined tree: no source file of the package touches the tree through
// the environment (Root, ReadFile, Open, Walk, Find, Exists, PolicyDir). Targets and settings come from the
// configuration only, so a tree cannot add, widen or re-aim a target.
func TestTreeCannotSteer(t *testing.T) {
	files, _ := filepath.Glob("*.go")
	forbidden := regexp.MustCompile(`\benv\.(Root|ReadFile|Open|Walk|Find|Exists|PolicyDir|Rel|Excluded|Foreign)\b`)
	n := 0
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		n++
		src, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := parser.ParseFile(token.NewFileSet(), f, src, 0); err != nil {
			t.Fatal(err)
		}
		if m := forbidden.FindString(string(src)); m != "" {
			t.Errorf("%s uses %s", f, m)
		}
	}
	if n < 5 {
		t.Fatalf("only %d source files checked", n)
	}
}
