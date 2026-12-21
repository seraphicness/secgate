package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/seraphicness/secgate/internal/config"
	"github.com/seraphicness/secgate/internal/core"
	"github.com/seraphicness/secgate/internal/engine"
	"github.com/seraphicness/secgate/internal/providers/ptest"
	"github.com/seraphicness/secgate/internal/redact"
)

// runProvider runs the provider through the real engine on root (which is also the policy folder), with a
// private environment for ${…} values and, when asked, experimental checks on.
func runProvider(t *testing.T, root, cfg string, vars map[string]string, experimental bool) *core.Result {
	t.Helper()
	return runProviderIn(t, root, root, cfg, vars, experimental)
}

// runProviderIn is runProvider with the policy folder given ("" for none: the engine does not fall back to
// the tree).
func runProviderIn(t *testing.T, root, policyDir, cfg string, vars map[string]string, experimental bool) *core.Result {
	t.Helper()
	parsed, err := config.Parse([]byte(cfg))
	if err != nil {
		t.Fatal(err)
	}
	reg := engine.NewRegistry()
	reg.Register(New())
	red := redact.New()
	var logs bytes.Buffer
	runner := &engine.Runner{
		Registry: reg, Config: parsed, Root: root, PolicyDir: policyDir, OutDir: t.TempDir(), Tools: ptest.Tools(t), Redactor: red,
		Resolver:     &config.Resolver{Lookup: func(k string) (string, bool) { v, ok := vars[k]; return v, ok }, Redactor: red},
		Log:          engine.NewLogger(&logs, red, true),
		Experimental: experimental,
	}
	results, err := runner.Run(context.Background(), engine.Selection{Stage: core.StageCloud})
	if err != nil {
		t.Fatalf("engine: %v\n%s", err, logs.String())
	}
	if len(results) != 1 {
		t.Fatalf("%d results", len(results))
	}
	return results[0]
}

func config1(extra string) string {
	return "version: 1\nproviders:\n  gcp:\n    scope: {projects: [\"projects/1001\"]}\n" + extra
}

const inv1 = "    inventory:\n      - {path: res.ndjson, format: export}\n      - {path: iam.ndjson, format: export}\n"

// fullExport is an estate with one instance of every type the rules read, all of it clean.
func fullExport(t *testing.T, root string) {
	t.Helper()
	var res, iam []string
	clean := map[string]map[string]any{
		typeBucket:         {"iamConfiguration": map[string]any{"uniformBucketLevelAccess": map[string]any{"enabled": true}}},
		typeSAKey:          {"keyType": "SYSTEM_MANAGED"},
		typeInstance:       {"networkInterfaces": []any{map[string]any{"networkIP": "10.0.0.2"}}},
		typeFirewall:       fwData([]any{"10.0.0.0/8"}, tcp("22")),
		typeBackend:        {"loadBalancingScheme": "INTERNAL_MANAGED", "protocol": "HTTP"},
		typeRegionBackend:  {"loadBalancingScheme": "INTERNAL_MANAGED", "protocol": "HTTP"},
		typeSQL:            {"settings": map[string]any{"ipConfiguration": map[string]any{"ipv4Enabled": false}}},
		typeRun:            runData(map[string]any{"name": "LOG_LEVEL", "value": "info"}),
		typeFunction:       {"serviceConfig": map[string]any{"environmentVariables": map[string]any{"REGION": "a"}}},
		typeSecret:         {"rotation": map[string]any{"nextRotationTime": "2026-07-01T00:00:00Z"}},
		typeCryptoKey:      {"purpose": "ENCRYPT_DECRYPT", "rotationPeriod": "2592000s"},
		typeBinAuthzPolicy: {"defaultAdmissionRule": map[string]any{"evaluationMode": "REQUIRE_ATTESTATION", "enforcementMode": "ENFORCED_BLOCK_AND_AUDIT_LOG"}},
		typeProject:        {"projectNumber": "1001"},
	}
	for typ, data := range clean {
		name := "//" + strings.Replace(typ, "/", "/projects/1001/x/", 1)
		if typ == typeProject {
			name = projName
		}
		res = append(res, resLine(t, typ, name, data))
	}
	iam = append(iam, mustJSON(t, map[string]any{"name": projName, "assetType": typeProject, "ancestors": []string{proj, org},
		"iamPolicy": map[string]any{"bindings": []any{map[string]any{"role": "roles/viewer", "members": []any{"group:team@example.com"}}},
			"auditConfigs": []any{allServices("ADMIN_READ", "DATA_READ", "DATA_WRITE")}}}))
	ptest.WriteFile(t, root, "res.ndjson", strings.Join(res, "\n")+"\n")
	ptest.WriteFile(t, root, "iam.ndjson", strings.Join(iam, "\n")+"\n")
}

func TestProviderClean(t *testing.T) {
	root := t.TempDir()
	fullExport(t, root)
	res := runProvider(t, root, config1(inv1), nil, false)
	ptest.MustBeClean(t, res)
	for _, c := range New().Info().Checks {
		if got := ptest.CheckStatus(res, c.ID); got != core.CheckPass {
			t.Errorf("%s: %s", c.ID, got)
		}
	}
}

// TestProviderNeedsPolicyFolder: a relative inventory path is taken in the policy folder only. Without one the
// run fails; it does not read the same name from the examined tree.
func TestProviderNeedsPolicyFolder(t *testing.T) {
	root := t.TempDir()
	fullExport(t, root)
	ptest.MustFail(t, runProviderIn(t, root, "", config1(inv1), nil, false), "정책 폴더가 정해지지 않았어요")
	// Control: the same files in a policy folder apart from the tree are read.
	ptest.MustBeClean(t, runProviderIn(t, t.TempDir(), root, config1(inv1), nil, false))
}

func TestProviderFindings(t *testing.T) {
	root := t.TempDir()
	fullExport(t, root)
	f, _ := os.OpenFile(filepath.Join(root, "iam.ndjson"), os.O_APPEND|os.O_WRONLY, 0)
	fmt.Fprintln(f, polLine(t, typeBucket, bucket, grant{"roles/storage.objectViewer", []string{"allUsers"}}))
	fmt.Fprintln(f, resLine(t, typeRun, runSvc, runData(map[string]any{"name": "DB_PASSWORD", "value": "fake-db-pass-123"})))
	f.Close()
	res := runProvider(t, root, config1(inv1), nil, false)
	ptest.MustBeOK(t, res)
	ptest.MustFind(t, res, "gcp.storage.public-bucket", bucket)
	fd := ptest.MustFind(t, res, "gcp.run.plain-secret-env", runSvc)
	if fd.Kind != core.KindPosture || fd.Check != CheckSecrets.ID {
		t.Errorf("%s %s", fd.Kind, fd.Check)
	}
	out, _ := json.Marshal(res)
	if bytes.Contains(out, []byte("fake-db-pass-123")) {
		t.Fatal("the value of a secret is in the result")
	}
	if ptest.CheckStatus(res, CheckExposure.ID) != core.CheckFail || ptest.CheckStatus(res, CheckLogging.ID) != core.CheckPass {
		t.Fatalf("checks: %v", res.Checks)
	}
}

func TestProviderIncompleteInput(t *testing.T) {
	root := t.TempDir()
	fullExport(t, root)
	f, _ := os.OpenFile(filepath.Join(root, "res.ndjson"), os.O_APPEND|os.O_WRONLY, 0)
	fmt.Fprint(f, `{"name":"//storage.googleapis.com/cut","assetType":"storage.goo`)
	f.Close()
	res := runProvider(t, root, config1(inv1), nil, false)
	ptest.MustBeOK(t, res)
	ptest.MustFind(t, res, gapLine, "res.ndjson")
	for _, c := range ruleChecks {
		if got := ptest.CheckStatus(res, c.ID); got != core.CheckError {
			t.Errorf("%s is %s although the input was cut", c.ID, got)
		}
	}
}

func TestProviderSettings(t *testing.T) {
	root := t.TempDir()
	fullExport(t, root)
	outside := t.TempDir()
	ptest.WriteFile(t, outside, "abs.ndjson", "")
	cases := []struct{ name, cfg, want string }{
		{"unknown key", config1(inv1 + "    colour: blue\n"), "colour"},
		{"no scope", "version: 1\nproviders:\n  gcp:\n" + inv1, "scope"},
		{"project id instead of number", "version: 1\nproviders:\n  gcp:\n    scope: {projects: [\"my-project\"]}\n" + inv1, "번호"},
		{"unknown format", config1("    inventory: [{path: res.ndjson, format: search-all-resources}]\n"), "search-all-resources"},
		{"path outside the policy folder", config1("    inventory: [{path: ../x.ndjson, format: export}]\n"), "정책 폴더 밖"},
		{"missing file", config1("    inventory: [{path: none.ndjson, format: export}]\n"), "열지 못했어요"},
		{"missing variable", config1("    inventory: [{path: \"${NOPE}\", format: export}]\n"), "NOPE"},
		{"literal token", config1(inv1 + "    live: {token: abc}\n"), "환경 변수"},
		{"http endpoint", config1(inv1 + "    live: {token: \"${T}\", endpoint: \"http://example.com\"}\n"), "http"},
		{"expect_none of an unruled type", config1(inv1 + "    expect_none: [pubsub.googleapis.com/Topic]\n"), "검사하는 유형이 아니에요"},
		{"not_owned wildcard", config1(inv1 + "    not_owned: [\"//storage.googleapis.com/*\"]\n"), "not_owned"},
		{"live without experimental", config1(inv1 + "    live: {token: \"${T}\"}\n"), "실험"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res := runProvider(t, root, tc.cfg, map[string]string{"T": "x"}, false)
			ptest.MustFail(t, res, tc.want)
		})
	}
	t.Run("absolute path through a variable", func(t *testing.T) {
		res := runProvider(t, root, config1("    inventory: [{path: \"${CAI}\", format: export}]\n"), map[string]string{"CAI": filepath.Join(outside, "abs.ndjson")}, false)
		ptest.MustBeOK(t, res)
		ptest.MustFind(t, res, gapEmpty, "${CAI}")
		if strings.Contains(fmt.Sprint(res), outside) {
			t.Error("the local path is in the result")
		}
	})
	t.Run("not configured", func(t *testing.T) {
		res := runProvider(t, root, "version: 1\n", nil, false)
		if res.Status != core.StatusSkipped || res.Skip != core.SkipNotApplicable {
			t.Fatalf("%s %s", res.Status, res.Skip)
		}
	})
	t.Run("a link is not followed", func(t *testing.T) {
		if err := os.Symlink(filepath.Join(root, "res.ndjson"), filepath.Join(root, "link.ndjson")); err != nil {
			t.Skipf("this machine does not let the test create a symbolic link: %v", err)
		}
		ptest.MustFail(t, runProvider(t, root, config1("    inventory: [{path: link.ndjson, format: export}]\n"), nil, false), "링크")
	})
}

func TestProviderExclusionsAreSaid(t *testing.T) {
	root := t.TempDir()
	fullExport(t, root)
	f, _ := os.OpenFile(filepath.Join(root, "iam.ndjson"), os.O_APPEND|os.O_WRONLY, 0)
	fmt.Fprintln(f, polLine(t, typeBucket, "//storage.googleapis.com/neighbour", grant{"roles/storage.objectViewer", []string{"allUsers"}}))
	fmt.Fprintln(f, strings.Replace(polLine(t, typeBucket, "//storage.googleapis.com/elsewhere", grant{"roles/x", []string{"allUsers"}}), proj, otherPrj, 1))
	f.Close()
	res := runProvider(t, root, config1(inv1+"    not_owned: [\"//storage.googleapis.com/neighbour\"]\n"), nil, false)
	ptest.MustBeClean(t, res)
	notes := strings.Join(res.Notes, "\n")
	if !strings.Contains(notes, "neighbour") || !strings.Contains(notes, "범위(scope) 밖의 자산 1개") {
		t.Fatalf("notes: %s", notes)
	}
	if res.Stats["excluded"] != float64(1) && res.Stats["excluded"] != 1 {
		t.Fatalf("stats: %v", res.Stats)
	}
}

// fakeCAI serves assets.list for one parent from two pages per content type.
type fakeCAI struct {
	mu       sync.Mutex
	requests []*http.Request
	assets   map[string][]string // content type → asset JSON
	status   int
}

func (f *fakeCAI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	f.requests = append(f.requests, r)
	f.mu.Unlock()
	if f.status != 0 {
		w.WriteHeader(f.status)
		return
	}
	if r.Method != http.MethodGet || r.URL.Path != "/v1/projects/1001/assets" || r.Header.Get("Authorization") != "Bearer fake-access-token" {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	list := f.assets[r.URL.Query().Get("contentType")]
	half := len(list) / 2
	page, next := list[:half], "p2"
	if r.URL.Query().Get("pageToken") == "p2" {
		page, next = list[half:], ""
	}
	fmt.Fprintf(w, `{"readTime":"2026-06-01T00:00:00Z","assets":[%s],"nextPageToken":%q}`, strings.Join(page, ","), next)
}

func TestLiveMode(t *testing.T) {
	fake := &fakeCAI{assets: map[string][]string{
		"RESOURCE":   {resLine(t, typeBucket, bucket, map[string]any{}), resLine(t, typeBucket, bucket+"2", map[string]any{})},
		"IAM_POLICY": {polLine(t, typeBucket, bucket, grant{"roles/storage.objectViewer", []string{"allUsers"}}), polLine(t, typeProject, projName)},
	}}
	srv := httptest.NewServer(fake)
	defer srv.Close()
	cfg := config1("    live: {endpoint: \"" + srv.URL + "\", token: \"${TOKEN}\", page_size: 1}\n")
	vars := map[string]string{"TOKEN": "fake-access-token"}
	res := runProvider(t, t.TempDir(), cfg, vars, true)
	ptest.MustBeOK(t, res)
	ptest.MustFind(t, res, "gcp.storage.public-bucket", bucket)
	ptest.MustFind(t, res, "gcp.storage.uniform-access-off", bucket+"2")
	if len(fake.requests) != 4 {
		t.Fatalf("%d requests", len(fake.requests))
	}
	for _, r := range fake.requests {
		if r.Method != http.MethodGet {
			t.Fatalf("method %s", r.Method)
		}
	}
	out, _ := json.Marshal(res)
	if bytes.Contains(out, []byte("fake-access-token")) {
		t.Fatal("the token is in the result")
	}
	t.Run("refusal is an error", func(t *testing.T) {
		fake.status = http.StatusForbidden
		defer func() { fake.status = 0 }()
		ptest.MustFail(t, runProvider(t, t.TempDir(), cfg, vars, true), "403")
	})
	t.Run("a redirect is not followed", func(t *testing.T) {
		fake.status = http.StatusFound
		defer func() { fake.status = 0 }()
		ptest.MustFail(t, runProvider(t, t.TempDir(), cfg, vars, true), "302")
	})
	t.Run("a redirect to elsewhere is not followed", func(t *testing.T) {
		var leaked sync.Mutex
		hits := 0
		elsewhere := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			leaked.Lock()
			hits++
			leaked.Unlock()
			fmt.Fprint(w, `{"assets":[]}`)
		}))
		defer elsewhere.Close()
		redirector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, elsewhere.URL+r.URL.Path, http.StatusFound)
		}))
		defer redirector.Close()
		res := runProvider(t, t.TempDir(), config1("    live: {endpoint: \""+redirector.URL+"\", token: \"${TOKEN}\"}\n"), vars, true)
		ptest.MustFail(t, res, "302")
		leaked.Lock()
		defer leaked.Unlock()
		if hits != 0 {
			t.Fatal("the redirect was followed, with the token")
		}
	})
	t.Run("page bound", func(t *testing.T) {
		before := len(fake.requests)
		res := runProvider(t, t.TempDir(), config1("    live: {endpoint: \""+srv.URL+"\", token: \"${TOKEN}\", max_pages: 1}\n"), vars, true)
		ptest.MustFind(t, res, gapTruncated, "")
		if ptest.CheckStatus(res, CheckExposure.ID) != core.CheckError || len(fake.requests)-before != 2 {
			t.Fatalf("checks %v, requests %d", res.Checks, len(fake.requests)-before)
		}
	})
}
