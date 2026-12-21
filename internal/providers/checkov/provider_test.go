package checkov

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/seraphicness/secgate/internal/checks"
	"github.com/seraphicness/secgate/internal/core"
	"github.com/seraphicness/secgate/internal/engine"
	"github.com/seraphicness/secgate/internal/providers/ptest"
	"github.com/seraphicness/secgate/internal/toolchain"
)

// These tests change a recorded report (testdata/insecure.*) in one place each and show that the change is
// noticed. They run without Docker.

type jsonReport = []map[string]any

func loadInsecure(t *testing.T) jsonReport {
	t.Helper()
	var r jsonReport
	if err := json.Unmarshal(readGzip(t, "testdata/insecure.stdout.json.gz"), &r); err != nil {
		t.Fatal(err)
	}
	return r
}

func marshal(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// listOf returns a result list of a framework report, and a function that stores it back with the summary
// count updated.
func listOf(r jsonReport, framework, list string) ([]any, func([]any)) {
	summaryKey := map[string]string{"failed_checks": "failed", "passed_checks": "passed", "skipped_checks": "skipped", "parsing_errors": "parsing_errors"}[list]
	for _, fw := range r {
		if fw["check_type"] == framework {
			results := fw["results"].(map[string]any)
			return results[list].([]any), func(v []any) {
				results[list] = v
				fw["summary"].(map[string]any)[summaryKey] = len(v)
			}
		}
	}
	panic("no framework " + framework)
}

func fixed(stdout, stderr []byte, code int) containerRunner {
	return func(context.Context, toolchain.Container) (*toolchain.Output, error) {
		return &toolchain.Output{Stdout: stdout, Stderr: stderr, ExitCode: code}, nil
	}
}

func runWith(t *testing.T, run containerRunner, cfg string) *core.Result {
	t.Helper()
	return ptest.Run(t, provider{run: run, canaryName: fixedCanary}, treeInsecure(t), cfg)
}

func TestRunFailures(t *testing.T) {
	stdout := readGzip(t, "testdata/insecure.stdout.json.gz")
	for _, tc := range []struct {
		name string
		run  containerRunner
		want string
	}{
		{"exit 0", fixed(stdout, nil, 0), "종료 코드 0"},
		{"exit 2", fixed(stdout, []byte("checkov: error: x"), 2), "종료 코드 2"},
		{"empty output", fixed(nil, nil, 1), "표준 출력이 비어"},
		{"bare summary", fixed([]byte(`{"passed": 0, "failed": 0, "skipped": 0, "parsing_errors": 0, "resource_count": 0, "checkov_version": "3.4.15"}`), nil, 1), "시험 파일"},
		{"runner error", func(context.Context, toolchain.Container) (*toolchain.Output, error) {
			return nil, errors.New("docker 데몬에 연결할 수 없어요")
		}, "docker 데몬"},
		{"stdout truncated", func(context.Context, toolchain.Container) (*toolchain.Output, error) {
			return &toolchain.Output{Stdout: stdout, ExitCode: 1, StdoutTruncated: true}, nil
		}, "한도"},
		{"stderr truncated", func(context.Context, toolchain.Container) (*toolchain.Output, error) {
			return &toolchain.Output{Stdout: stdout, ExitCode: 1, StderrTruncated: true}, nil
		}, "잘렸어요"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ptest.MustFail(t, runWith(t, tc.run, ""), tc.want)
		})
	}
}

func TestRunCanaryMissing(t *testing.T) {
	r := loadInsecure(t)
	failed, set := listOf(r, "bicep", "failed_checks")
	var keep []any
	for _, rec := range failed {
		if rec.(map[string]any)["check_id"] != "CKV_AZURE_3" {
			keep = append(keep, rec)
		}
	}
	set(keep)
	ptest.MustFail(t, runWith(t, fixed(marshal(t, r), nil, 1), ""), "bicep: CKV_AZURE_3")
}

func TestRunCanaryWrongPath(t *testing.T) {
	r := loadInsecure(t)
	failed, set := listOf(r, "dockerfile", "failed_checks")
	for _, rec := range failed {
		m := rec.(map[string]any)
		if strings.Contains(m["file_path"].(string), recordedCanary) {
			m["file_path"] = "/" + recordedCanary + "/elsewhere/Dockerfile"
		}
	}
	set(failed)
	ptest.MustFail(t, runWith(t, fixed(marshal(t, r), nil, 1), ""), "dockerfile: CKV_DOCKER_8")
}

func TestRunCanarySkipped(t *testing.T) {
	r := loadInsecure(t)
	failed, setFailed := listOf(r, "terraform", "failed_checks")
	var keep []any
	var moved map[string]any
	for _, rec := range failed {
		m := rec.(map[string]any)
		if m["check_id"] == "CKV_AWS_24" && strings.Contains(m["file_path"].(string), recordedCanary) {
			moved = m
			continue
		}
		keep = append(keep, rec)
	}
	setFailed(keep)
	moved["check_result"] = map[string]any{"result": "SKIPPED", "suppress_comment": "x"}
	skipped, setSkipped := listOf(r, "terraform", "skipped_checks")
	setSkipped(append(skipped, moved))
	ptest.MustFail(t, runWith(t, fixed(marshal(t, r), nil, 1), ""), "건너뛰었어요")
}

func TestRunCanaryUnparsed(t *testing.T) {
	r := loadInsecure(t)
	_, set := listOf(r, "terraform_plan", "parsing_errors")
	set([]any{"/scan/" + recordedCanary + "/terraform_plan/plan.json"})
	ptest.MustFail(t, runWith(t, fixed(marshal(t, r), nil, 1), ""), "해석하지 못했어요")
}

func TestRunUnexpectedFramework(t *testing.T) {
	r := loadInsecure(t)
	r[0]["check_type"] = "secrets"
	ptest.MustFail(t, runWith(t, fixed(marshal(t, r), nil, 1), ""), "실행하지 않은 프레임워크")
}

func TestRunLogMeaning(t *testing.T) {
	stdout := readGzip(t, "testdata/insecure.stdout.json.gz")
	res := runWith(t, fixed(stdout, []byte(logGuides+"\n"+logDownload+"\n"), 1), "")
	ptest.MustBeOK(t, res)
	w := ptest.MustFind(t, res, gapWarning, "")
	if !strings.Contains(w.Description, "guidelines") || w.Severity != core.SeverityHigh || w.Check != checks.IaCMisconfig.ID {
		t.Errorf("warning gap %+v", w)
	}
	// The download warning names a module no file of this tree calls.
	m := ptest.MustFind(t, res, gapModule, "")
	if m.Location.Path != "" || !strings.Contains(m.Description, "terraform-aws-modules/s3-bucket/aws") {
		t.Errorf("module gap %+v", m)
	}
	// Quiet records and a clean log leave no gap.
	res = runWith(t, fixed(stdout, []byte("2026-12-21 00:40:45,211 [MainThread  ] [INFO]  fine\n"), 1), "")
	for _, f := range res.Findings {
		if f.Kind == core.KindGap {
			t.Errorf("unexpected gap %s", f.ID)
		}
	}
}

func TestRunResultOutsideTree(t *testing.T) {
	r := loadInsecure(t)
	failed, set := listOf(r, "kubernetes", "failed_checks")
	for _, rec := range failed {
		m := rec.(map[string]any)
		if !strings.Contains(m["file_path"].(string), recordedCanary) {
			m["file_path"] = "/usr/lib/x.yaml"
		}
	}
	set(failed)
	res := runWith(t, fixed(marshal(t, r), nil, 1), "")
	ptest.MustBeOK(t, res)
	g := ptest.MustFind(t, res, gapResultOutside, "")
	if !strings.Contains(g.Title, "kubernetes") {
		t.Errorf("gap %+v", g)
	}
	if len(ptest.Find(res, "CKV_K8S_16", "")) != 0 {
		t.Errorf("a result outside the tree was reported as a finding")
	}
}

func TestRunGivenSeverity(t *testing.T) {
	r := loadInsecure(t)
	failed, set := listOf(r, "terraform", "failed_checks")
	for _, rec := range failed {
		m := rec.(map[string]any)
		if m["check_id"] == "CKV_AWS_23" {
			m["severity"] = "LOW"
			m["guideline"] = "https://docs.example.invalid/ckv-aws-23"
			m["bc_check_id"] = "BC_AWS_NETWORKING_31"
		}
		if m["check_id"] == "CKV2_AWS_5" {
			m["severity"] = "UNKNOWN"
		}
	}
	set(failed)
	res := runWith(t, fixed(marshal(t, r), nil, 1), "")
	ptest.MustBeOK(t, res)
	low := ptest.MustFind(t, res, "CKV_AWS_23", "infra/main.tf")
	if low.Severity != core.SeverityLow || strings.Contains(low.Description, "high 로 두었어요") ||
		len(low.Refs) != 1 || len(low.Aliases) != 1 || low.Aliases[0] != "BC_AWS_NETWORKING_31" {
		t.Errorf("finding %+v", low)
	}
	if f := ptest.MustFind(t, res, "CKV2_AWS_5", "infra/main.tf"); f.Severity != core.SeverityHigh {
		t.Errorf("an unknown severity word must fall back to high, got %s", f.Severity)
	}
}

func TestContainerSpec(t *testing.T) {
	c := containerSpec("/work/scan", []string{"terraform", "dockerfile"})
	if c.Image != imageName || c.Entrypoint != "checkov" || c.Network != "" || c.WritableRoot || c.KeepImageUser || len(c.Tmpfs) != 0 {
		t.Errorf("a locked-down default was relaxed: %+v", c)
	}
	if len(c.Mounts) != 1 || !c.Mounts[0].ReadOnly || c.Mounts[0].Target != scanRoot {
		t.Errorf("mounts %+v", c.Mounts)
	}
	for k := range c.Env {
		if strings.Contains(k, "KEY") || strings.Contains(k, "TOKEN") || strings.HasPrefix(k, "BC_") || strings.HasPrefix(k, "PRISMA") {
			t.Errorf("variable %s must not reach Checkov", k)
		}
	}
	if c.Env["CKV_IGNORE_HIDDEN_DIRECTORIES"] != "false" || c.Env["CKV_IGNORED_DIRECTORIES"] != "/" || c.Env["HOME"] != "/tmp" {
		t.Errorf("env %v", c.Env)
	}
	args := strings.Join(c.Args, " ")
	for _, want := range []string{"--directory=/scan", "--skip-download", "--compact", "--output json", "--framework terraform dockerfile"} {
		if !strings.Contains(args, want) {
			t.Errorf("args %q lack %q", args, want)
		}
	}
	for _, never := range []string{"--download-external-modules", "--baseline", "--config-file", "--soft-fail", "--quiet", "--bc-api-key", "--external-checks"} {
		if strings.Contains(args, never) {
			t.Errorf("args %q contain %q", args, never)
		}
	}
}

func TestSettingsAreStrict(t *testing.T) {
	res := runWith(t, fixed(readGzip(t, "testdata/insecure.stdout.json.gz"), nil, 1), "version: 1\nproviders:\n  checkov:\n    frameworks: [terraform]\n")
	if res.Status != core.StatusError {
		t.Fatalf("an unknown setting was accepted: %s %s", res.Status, res.Reason)
	}
}

func TestApplicable(t *testing.T) {
	dir := t.TempDir()
	ptest.WriteFile(t, dir, "README.md", "x")
	res := ptest.Run(t, provider{run: fixed(nil, nil, 1), canaryName: fixedCanary}, dir, "")
	if res.Status != core.StatusSkipped || res.Skip != core.SkipNotApplicable {
		t.Fatalf("a tree without IaC: %s %s", res.Status, res.Reason)
	}
	dir = t.TempDir()
	ptest.WriteFile(t, dir, "Containerfile", "FROM x\n")
	res = ptest.Run(t, provider{run: fixed(readGzip(t, "testdata/insecure.stdout.json.gz"), nil, 1), canaryName: fixedCanary}, dir, "")
	if res.Status == core.StatusSkipped {
		t.Fatalf("a tree with only a misnamed build file was not examined")
	}
	ptest.MustFind(t, res, gapMisnamed, "Containerfile")
}

func TestCanaryCoversEveryFramework(t *testing.T) {
	fws := canaryFrameworks()
	if len(fws) != 18 {
		t.Errorf("%d frameworks: %v", len(fws), fws)
	}
	exp := canaryExpected()
	for _, fw := range fws {
		found := false
		for _, f := range exp {
			if f.framework == fw {
				found = true
			}
		}
		if !found {
			t.Errorf("framework %s is run without an expected canary failure", fw)
		}
	}
	for _, never := range []string{"secrets", "sca_package", "sca_image", "sast", "github_configuration", "openapi", "json", "yaml"} {
		for _, fw := range fws {
			if fw == never {
				t.Errorf("framework %s must not run", never)
			}
		}
	}
}

// The canary holds a suppression for the check it must fail, and is written disarmed: on every run the failing
// canary proves that disarming works.
func TestWriteCanary(t *testing.T) {
	dir := t.TempDir()
	if err := writeCanary(dir); err != nil {
		t.Fatal(err)
	}
	for _, f := range canaryFiles {
		data, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(f.path)))
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(data), "checkov:skip=") {
			t.Errorf("%s: the canary was written armed", f.path)
		}
	}
	if !strings.Contains(canaryFiles[0].content, "checkov:skip=CKV_AWS_24") {
		t.Error("the terraform canary no longer carries a suppression of the check it must fail")
	}
	data, _ := os.ReadFile(filepath.Join(dir, "terraform", "main.tf"))
	if !strings.Contains(string(data), "checkov:SKIP=CKV_AWS_24") {
		t.Errorf("terraform canary: %q", data)
	}
	if name, err := newCanaryName(); err != nil || !strings.HasPrefix(name, "canary-") || len(name) != len("canary-")+24 || name == treeDir {
		t.Errorf("canary name %q %v", name, err)
	}
}

// A result that names a file of the tree folder that was never copied is not placed there.
func TestRunResultInFileNotCopied(t *testing.T) {
	r := loadInsecure(t)
	failed, set := listOf(r, "terraform", "failed_checks")
	for _, rec := range failed {
		m := rec.(map[string]any)
		if m["file_path"] == "/tree/infra/main.tf" {
			m["file_path"] = "/tree/infra/made-up.tf"
		}
	}
	set(failed)
	res := runWith(t, fixed(marshal(t, r), nil, 1), "")
	ptest.MustBeOK(t, res)
	if len(ptest.Find(res, "", "made-up.tf")) != 0 {
		t.Error("a result was placed in a file that was not copied")
	}
	for _, f := range res.Findings {
		if strings.Contains(f.Location.Path, "made-up") {
			t.Errorf("finding in a file that was not copied: %s", f.ID)
		}
	}
	ptest.MustFind(t, res, gapResultOutside, "")
}

// Files that were not copied — too large, named like a build file Checkov does not read — are gaps.
func TestRunInventoryGaps(t *testing.T) {
	dir := treeInsecure(t)
	if err := os.WriteFile(filepath.Join(dir, "huge.json"), make([]byte, engine.MaxFileBytes+1), 0o644); err != nil {
		t.Fatal(err)
	}
	ptest.WriteFile(t, dir, "build/Containerfile", "FROM x\n")
	res := ptest.Run(t, provider{run: fixed(readGzip(t, "testdata/insecure.stdout.json.gz"), nil, 1), canaryName: fixedCanary}, dir, "")
	ptest.MustBeOK(t, res)
	if g := ptest.MustFind(t, res, gapTooLarge, "huge.json"); g.Check != checks.IaCMisconfig.ID || g.Kind != core.KindGap {
		t.Errorf("gap %+v", g)
	}
	if g := ptest.MustFind(t, res, gapMisnamed, "build/Containerfile"); g.Check != checks.ContainerBuild.ID {
		t.Errorf("gap %+v", g)
	}
}

// A result in a module outside the tree is placed at the call in the tree, when Checkov names it.
func TestRunCallerPlacement(t *testing.T) {
	r := loadInsecure(t)
	failed, set := listOf(r, "terraform", "failed_checks")
	for _, rec := range failed {
		m := rec.(map[string]any)
		if m["file_path"] == "/tree/infra/main.tf" && m["check_id"] == "CKV_AWS_24" {
			m["file_path"] = "/scan/elsewhere/mod.tf"
			m["caller_file_path"] = "/tree/infra/main.tf"
			m["caller_file_line_range"] = []any{3, 5}
		}
	}
	set(failed)
	res := runWith(t, fixed(marshal(t, r), nil, 1), "")
	ptest.MustBeOK(t, res)
	f := ptest.MustFind(t, res, "CKV_AWS_24", "infra/main.tf")
	if f.Location.Line != 3 || f.Location.EndLine != 5 || !strings.Contains(f.Evidence, "모듈") {
		t.Errorf("finding %+v", f)
	}
}

// At most maxListed gaps of one kind are listed; the rest are counted in one more.
func TestRunGapOverflow(t *testing.T) {
	dir := treeInsecure(t)
	for i := 0; i < maxListed+2; i++ {
		ptest.WriteFile(t, dir, "b/"+strconv.Itoa(i)+"/Containerfile", "FROM x\n")
	}
	res := ptest.Run(t, provider{run: fixed(readGzip(t, "testdata/insecure.stdout.json.gz"), nil, 1), canaryName: fixedCanary}, dir, "")
	ptest.MustBeOK(t, res)
	if n := len(ptest.Find(res, gapMisnamed, "Containerfile")); n != maxListed {
		t.Errorf("%d listed, want %d", n, maxListed)
	}
	over := ptest.Find(res, gapMisnamed, "")
	found := false
	for _, f := range over {
		if f.Anchor == "overflow" && strings.Contains(f.Title, "2개 더") && f.Check == checks.ContainerBuild.ID {
			found = true
		}
	}
	if !found {
		t.Error("no overflow gap for the 2 not listed")
	}
}
