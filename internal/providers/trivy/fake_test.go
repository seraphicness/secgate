package trivy

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/seraphicness/secgate/internal/toolchain"
	"github.com/seraphicness/secgate/internal/trivyx"
)

// fakeEnv names the folder of prepared answers. With it set, the test binary stands in for Trivy.
const fakeEnv = "SECGATE_FAKE_TRIVY"

func TestMain(m *testing.M) {
	if dir := os.Getenv(fakeEnv); dir != "" {
		os.Exit(fakeTrivy(dir, os.Args[1:]))
	}
	os.Exit(m.Run())
}

// fakeTrivy answers a call the way the files in dir say: "full" for a scan with the scanner for Terraform (or
// with none named), "plain" for one without. The run over one plan is answered by the name of the folder the
// plan or its written code was put in ("plan-001"), and the run over a planted plan by its form
// ("canary-snapshot", "canary-json").
// <answer>.log goes to the error output, <answer>.json becomes the report, <answer>.exit is the exit code, and
// <answer>.sleep says how many milliseconds pass first. Every call is noted in calls.txt.
func fakeTrivy(dir string, args []string) int {
	output, scanners := "", "terraform"
	for i := 0; i+1 < len(args); i++ {
		switch args[i] {
		case "--output":
			output = args[i+1]
		case "--misconfig-scanners":
			scanners = args[i+1]
		}
	}
	answer := "plain"
	target := args[len(args)-1]
	base, parent := filepath.Base(target), filepath.Base(filepath.Dir(target))
	switch form, ofPlan := strings.CutPrefix(scanners, "terraformplan-"); {
	case ofPlan && base == "in":
		answer = "canary-" + form
	case ofPlan:
		answer = "plan-" + base
	case scanners == typeTerraform && parent == "plans":
		// The code secgate wrote of a plan written as JSON.
		answer = "plan-" + base
	case scanners == typeTerraform && base == "in" && parent == "plan-"+planScanner[planJSON]:
		answer = "canary-json"
	case strings.Contains(scanners, "terraform"):
		answer = "full"
	}
	calls, err := os.OpenFile(filepath.Join(dir, "calls.txt"), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return 97
	}
	fmt.Fprintln(calls, answer, strings.Join(args, " "))
	calls.Close()

	if wait, err := os.ReadFile(filepath.Join(dir, answer+".sleep")); err == nil {
		ms, _ := strconv.Atoi(strings.TrimSpace(string(wait)))
		time.Sleep(time.Duration(ms) * time.Millisecond)
	}
	if log, err := os.ReadFile(filepath.Join(dir, answer+".log")); err == nil {
		os.Stderr.Write(log)
	}
	if code, err := os.ReadFile(filepath.Join(dir, answer+".exit")); err == nil {
		n, _ := strconv.Atoi(strings.TrimSpace(string(code)))
		return n
	}
	report, err := os.ReadFile(filepath.Join(dir, answer+".json"))
	if err != nil || output == "" {
		return 98
	}
	if err := os.WriteFile(output, report, 0o600); err != nil {
		return 99
	}
	return 0
}

// fakeScan makes the state of a run over root in which the stand-in is called instead of Trivy, and returns it
// with the folder its answers are taken from. answers maps a file name there to its content.
func fakeScan(t *testing.T, root string, answers map[string]string) (*scan, string) {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(exe)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(data)
	dir := t.TempDir()
	for name, content := range answers {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	s := newScan(t, root, "")
	s.tool = &toolchain.Tool{Name: trivyx.ToolName, Version: "stand-in", Path: exe, SHA256: hex.EncodeToString(sum[:])}
	s.vars = map[string]string{fakeEnv: dir}
	s.cwd = t.TempDir()
	return s, dir
}

// callsOf returns what the stand-in was called with, one line a call, the answer it gave first.
func callsOf(t *testing.T, dir string) []string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(dir, "calls.txt"))
	if err != nil {
		return nil
	}
	return strings.Split(strings.TrimSpace(string(data)), "\n")
}

// reportJSON is a report the way Trivy writes it.
func reportJSON(t *testing.T, results ...trivyx.Result) string {
	t.Helper()
	data, err := os.ReadFile(writeReport(t, results...))
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func misconfigRun(root string) trivyRun {
	return trivyRun{
		name: "misconfig", scanner: scannerMisconfig, target: root, root: root, cache: filepath.Join(root, "no-cache"),
		flags: misconfigFlags(misconfigScanners), plain: misconfigFlags(plainScanners),
	}
}

var (
	terraformResult = trivyx.Result{Target: "infra/main.tf", Class: trivyx.ClassConfig, Type: typeTerraform, Misconfigurations: []trivyx.Misconfiguration{
		failure("AWS-0092", `Bucket has a public ACL: "from-outside"`),
	}}
	dockerResult = trivyx.Result{Target: "Dockerfile", Class: trivyx.ClassConfig, Type: typeDockerfile, Misconfigurations: []trivyx.Misconfiguration{
		failure("DS-0002", "runs as root"),
	}}
)

// A run in which Trivy read a module outside the tree is thrown away whole — its results, and its log, down to
// an error that would otherwise fail the scan — and the folder is scanned again without Terraform.
func TestTrivyRepeatsWithoutTerraform(t *testing.T) {
	root := t.TempDir()
	s, dir := fakeScan(t, root, map[string]string{
		"full.log": string(logText(misconfigOn, parsingRoot, resolvedAway, parsingAway, valueOfOutput,
			`ERROR	[terraform evaluator] Unheard of, and made of what was read outside	err="from-outside"`,
			`ERROR	[dockerfile scanner] Failed to parse file	file_path="only/in/the/first/Dockerfile" err="x"`)),
		"full.json": reportJSON(t, terraformResult, dockerResult),
		"plain.log": string(logText(misconfigOn,
			`ERROR	[dockerfile scanner] Failed to parse file	file_path="build/Dockerfile" err="parse dockerfile instruction: unknown instruction: frm"`)),
		"plain.json": reportJSON(t, dockerResult),
	})
	out, err := s.trivy(context.Background(), misconfigRun(root))
	if err != nil {
		t.Fatal(err)
	}
	if !out.outside || out.module != "module.away" {
		t.Errorf("outside %v, module %q", out.outside, out.module)
	}
	mustEqual(t, targetsOf(out.report), []string{"dockerfile Dockerfile"})
	// What was recorded comes from the second run alone.
	mustEqual(t, findingsOf(s), []string{"container.build " + gapIaCUnparsed + " build/Dockerfile"})

	calls := callsOf(t, dir)
	if len(calls) != 2 || !strings.HasPrefix(calls[0], "full ") || !strings.HasPrefix(calls[1], "plain ") {
		t.Fatalf("calls:\n%s", strings.Join(calls, "\n"))
	}
	if !strings.Contains(calls[0], "--misconfig-scanners "+misconfigScanners+" ") || !strings.Contains(calls[1], "--misconfig-scanners "+plainScanners+" ") {
		t.Errorf("the scanners of the two runs:\n%s", strings.Join(calls, "\n"))
	}
	for _, call := range calls {
		// The same scan otherwise: the debug log that shows where modules are read from, the same folder.
		if !strings.Contains(call, " --debug ") || !strings.HasSuffix(call, " "+root) || !strings.Contains(call, "--file-patterns ") {
			t.Errorf("a run with other options: %s", call)
		}
	}
	if strings.Contains(calls[1], "terraform") {
		t.Errorf("the second run still names a scanner for Terraform: %s", calls[1])
	}
}

func TestTrivyKeepsARunThatStayedInside(t *testing.T) {
	root := t.TempDir()
	s, dir := fakeScan(t, root, map[string]string{
		"full.log":  string(logText(misconfigOn, parsingRoot, resolvedNear, parsingNear)),
		"full.json": reportJSON(t, terraformResult, dockerResult),
	})
	out, err := s.trivy(context.Background(), misconfigRun(root))
	if err != nil {
		t.Fatal(err)
	}
	if out.outside || out.module != "" || len(out.report.Results) != 2 || len(callsOf(t, dir)) != 1 {
		t.Errorf("outside %v, results %v, calls %v", out.outside, targetsOf(out.report), callsOf(t, dir))
	}

	// Such a run is judged: an error nobody knows fails it.
	s, _ = fakeScan(t, root, map[string]string{
		"full.log":  string(logText(misconfigOn, parsingRoot, `ERROR	Unheard of`)),
		"full.json": reportJSON(t, dockerResult),
	})
	if _, err := s.trivy(context.Background(), misconfigRun(root)); err == nil || !strings.Contains(err.Error(), "Unheard of") {
		t.Errorf("an unknown error in a run that stayed inside: %v", err)
	}
}

func TestTrivyRefusesWhatItCannotRepeat(t *testing.T) {
	root := t.TempDir()
	outside := string(logText(misconfigOn, parsingRoot, resolvedAway, parsingAway))

	// A scan that has nothing to do with Terraform: there is no second way to run it.
	s, dir := fakeScan(t, root, map[string]string{"full.log": outside, "full.json": reportJSON(t, dockerResult)})
	run := misconfigRun(root)
	run.plain = nil
	if _, err := s.trivy(context.Background(), run); err == nil || !strings.Contains(err.Error(), "있을 수 없는") {
		t.Errorf("a scan without a second way: %v", err)
	}
	if len(callsOf(t, dir)) != 1 || len(s.res.Findings) != 0 {
		t.Errorf("calls %v, findings %v", callsOf(t, dir), findingsOf(s))
	}

	// Without Terraform, and still a module read outside.
	s, dir = fakeScan(t, root, map[string]string{
		"full.log": outside, "full.json": reportJSON(t, terraformResult),
		"plain.log": outside, "plain.json": reportJSON(t, dockerResult),
	})
	if _, err := s.trivy(context.Background(), misconfigRun(root)); err == nil || !strings.Contains(err.Error(), "끄고도") {
		t.Errorf("a second run that read outside as well: %v", err)
	}
	if len(callsOf(t, dir)) != 2 || len(s.res.Findings) != 0 {
		t.Errorf("calls %v, findings %v", callsOf(t, dir), findingsOf(s))
	}

	// The second run fails by itself.
	s, _ = fakeScan(t, root, map[string]string{
		"full.log": outside, "full.json": reportJSON(t, terraformResult),
		"plain.log": string(logText(`FATAL	Fatal error	run error: scan error: open C:\somebody\x: denied`)), "plain.exit": "1",
	})
	_, err := s.trivy(context.Background(), misconfigRun(root))
	if err == nil || !strings.Contains(err.Error(), "misconfig-plain") || !strings.Contains(err.Error(), "종료 코드 1") {
		t.Errorf("a second run that failed: %v", err)
	}
	if err != nil && strings.Contains(err.Error(), "somebody") {
		t.Errorf("the error repeats a path of the log: %v", err)
	}
}

// Of a debug log only the lines that are read are kept, whatever its size.
func TestExecuteKeepsTheLinesThatAreRead(t *testing.T) {
	root := t.TempDir()
	noise := `DEBUG	[terraform executor] No matching Terraform block found	module="root" file_path="infra/main.tf" value="cty.StringVal(\"secret-looking\")"`
	var lines []string
	for i := 0; i < 5000; i++ {
		lines = append(lines, noise)
	}
	lines = append(lines, misconfigOn, parsingRoot, resolvedNear, `WARN	Something odd`, `DEBUG	[terraform parser] Parsing	module="root" file_path="infra/main.tf"`)
	s, _ := fakeScan(t, root, map[string]string{"full.log": string(logText(lines...)), "full.json": reportJSON(t)})
	log, _, err := s.execute(context.Background(), misconfigRun(root))
	if err != nil {
		t.Fatal(err)
	}
	kept, other := trivyx.ParseLog(log)
	if len(other) != 0 || len(kept) != 4 {
		t.Fatalf("%d lines kept, %d not understood:\n%.600s", len(kept), len(other), log)
	}
	if strings.Contains(string(log), "secret-looking") {
		t.Error("a line nobody reads was kept")
	}
}

func TestExecuteFailures(t *testing.T) {
	root := t.TempDir()
	s, _ := fakeScan(t, root, map[string]string{
		"full.log": string(logText(misconfigOn,
			`ERROR	[terraform evaluator] Failed to load module. Maybe try 'terraform init'?	module="root" loc="infra/main.tf:1-3" err="Get \"https://user:hunter2@example.test/x\""`,
			`FATAL	Fatal error	run error: fs scan error: scan failed: timeout: context deadline exceeded`)),
		"full.exit": "1",
	})
	_, _, err := s.execute(context.Background(), misconfigRun(root))
	if err == nil {
		t.Fatal("a run that ended with an error code was accepted")
	}
	for _, want := range []string{"종료 코드 1", "Fatal error", "context deadline exceeded", "Failed to load module."} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("%q lacks %q", err, want)
		}
	}
	for _, not := range []string{"hunter2", "example.test", "infra/main.tf"} {
		if strings.Contains(err.Error(), not) {
			t.Errorf("%q holds %q", err, not)
		}
	}
}
