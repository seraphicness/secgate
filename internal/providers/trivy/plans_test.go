package trivy

import (
	"archive/zip"
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/seraphicness/secgate/internal/checks"
	"github.com/seraphicness/secgate/internal/core"
	"github.com/seraphicness/secgate/internal/providers/ptest"
	"github.com/seraphicness/secgate/internal/trivyx"
)

// The lines of a run over one plan, as the pinned Trivy writes them (read off runs of it:
// TestPlansOfTheTree and TestPlansThatAreNotExamined run the real thing).
const (
	parsingPlan     = `DEBUG	[terraform parser] Parsing FS	module="root" file_path="."`
	addedCode       = `DEBUG	[terraform parser] Added file	module="root" file_path="main.tf"`
	resolvedAbove   = `DEBUG	[module resolver] Module resolved locally	module="root" name="module.net" file_path="../modules/net"`
	parsingAbove    = `DEBUG	[terraform parser] Parsing FS	module="root" module="net" file_path="../modules/net"`
	ignoredInPlan   = `INFO	[terraform executor] Ignore finding	rule="aws-s3-no-public-access-with-acl" range="main.tf:19"`
	planParseError  = `ERROR	[terraform parser] Error parsing file	module="root" file_path="broken.tf" cause="resource \"aws_s3_bucket\" {" err="broken.tf:1,26-27: Unclosed configuration block; There is no closing brace for this block before the end of the file."`
	planCodeError   = `ERROR	[terraform parser] Encountered HCL parse error	module="root" file_path="main.tf" err="main.tf:1,18-54: Extraneous label for module; Only 1 labels (name) are expected for module blocks."`
	planModuleError = `ERROR	[terraform evaluator] Failed to load module. Maybe try 'terraform init'?	module="root" loc="main.tf:1-3" err="read dir: file does not exist"`
	planNoValues    = `WARN	[terraform parser] Variable values were not found in the environment or variable files. Evaluating may not work correctly.	module="root" variables="acl"`
)

// savedPlanOf is a saved plan whose code is the files given, by their path in the project.
func savedPlanOf(t *testing.T, code map[string]string) string {
	t.Helper()
	files := map[string]string{"tfplan": "", "tfconfig/modules.json": `[{"Key":"","Source":"","Dir":"."}]`}
	for name, text := range code {
		files["tfconfig/m-/"+name] = text
	}
	return string(archiveWith(t, files))
}

// writtenPlan is a plan written as JSON that makes one bucket anybody can read.
func writtenPlan(name string) string {
	return fmt.Sprintf(`{
  "format_version": "1.2",
  "terraform_version": "1.9.0",
  "planned_values": {"root_module": {"resources": [
    {"address": "aws_s3_bucket.%[1]s", "mode": "managed", "type": "aws_s3_bucket", "name": "%[1]s"}
  ]}},
  "resource_changes": [
    {"address": "aws_s3_bucket.%[1]s", "mode": "managed", "type": "aws_s3_bucket", "name": "%[1]s",
     "change": {"actions": ["create"], "after": {"acl": "public-read", "bucket": "a-bucket"}}}
  ],
  "configuration": {"root_module": {}}
}
`, name)
}

// planRun is the run over the plan at rel.
func planRun(kind planKind, rel string) trivyRun {
	flags := misconfigFlags(planScanner[kind])
	if kind == planJSON {
		flags = misconfigFlags(typeTerraform)
	}
	return trivyRun{name: "plan-001", scanner: scannerMisconfig, flags: flags, plan: kind, planPath: rel}
}

// planReport is what Trivy reports about a plan: one result for the plan as a whole, and one for each file of
// the code it made of it in which a check failed.
func planReport(kind planKind, files map[string][]trivyx.Misconfiguration) []trivyx.Result {
	results := []trivyx.Result{{Target: ".", Class: trivyx.ClassConfig, Type: planRunResult[kind], MisconfSummary: &trivyx.MisconfSummary{Successes: 52}}}
	names := make([]string, 0, len(files))
	for name := range files {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		results = append(results, trivyx.Result{
			Target: name, Class: trivyx.ClassConfig, Type: planRunResult[kind], Misconfigurations: files[name],
			MisconfSummary: &trivyx.MisconfSummary{Failures: len(files[name])},
		})
	}
	return results
}

func TestMisplaced(t *testing.T) {
	result := func(class, kind string) trivyx.Result {
		return trivyx.Result{Target: "main.tf", Class: class, Type: kind}
	}
	tree := misconfigRun(t.TempDir())
	saved, written := planRun(planSnapshot, "prod.tfplan"), planRun(planJSON, "plan.json")
	for _, c := range []struct {
		name    string
		run     trivyRun
		results []trivyx.Result
		refused bool
	}{
		{"the tree, and what it holds", tree, []trivyx.Result{result(trivyx.ClassConfig, typeTerraform), result(trivyx.ClassConfig, typeDockerfile), result(trivyx.ClassConfig, "helm")}, false},
		{"the tree, and nothing", tree, nil, false},
		{"the tree, and a saved plan", tree, []trivyx.Result{result(trivyx.ClassConfig, typeTerraform), result(trivyx.ClassConfig, "terraformplan-snapshot")}, true},
		{"the tree, and a plan written as JSON", tree, []trivyx.Result{result(trivyx.ClassConfig, "terraformplan")}, true},
		// The class decides: a result of another class is no result about a plan, whatever it calls itself.
		{"the tree, and a secret in a file of that type", tree, []trivyx.Result{result(trivyx.ClassSecret, "terraformplan")}, false},

		{"a saved plan", saved, []trivyx.Result{result(trivyx.ClassConfig, "terraformplan-snapshot"), result(trivyx.ClassConfig, "terraformplan-snapshot")}, false},
		{"a saved plan, and nothing", saved, nil, false},
		{"a saved plan, and Terraform code", saved, []trivyx.Result{result(trivyx.ClassConfig, "terraformplan-snapshot"), result(trivyx.ClassConfig, typeTerraform)}, true},
		{"a saved plan, and a build file", saved, []trivyx.Result{result(trivyx.ClassConfig, typeDockerfile)}, true},
		{"a saved plan, reported as one written as JSON", saved, []trivyx.Result{result(trivyx.ClassConfig, "terraformplan")}, true},
		{"a saved plan, and a secret", saved, []trivyx.Result{result(trivyx.ClassSecret, "terraformplan-snapshot")}, true},
		{"a saved plan, and packages", saved, []trivyx.Result{result(trivyx.ClassLangPkgs, "npm")}, true},

		// A plan written as JSON is examined as the Terraform code secgate writes of it.
		{"a plan written as JSON", written, []trivyx.Result{result(trivyx.ClassConfig, typeTerraform), result(trivyx.ClassConfig, typeTerraform)}, false},
		{"a plan written as JSON, and nothing", written, nil, false},
		{"a plan written as JSON, read as a plan by Trivy", written, []trivyx.Result{result(trivyx.ClassConfig, "terraformplan")}, true},
		{"a plan written as JSON, reported as a saved one", written, []trivyx.Result{result(trivyx.ClassConfig, "terraformplan-snapshot")}, true},
		{"a plan written as JSON, and a build file", written, []trivyx.Result{result(trivyx.ClassConfig, typeDockerfile)}, true},
		{"a plan written as JSON, and a secret", written, []trivyx.Result{result(trivyx.ClassSecret, typeTerraform)}, true},
	} {
		what := misplaced(c.run, &trivyx.Report{Results: c.results})
		if (what != "") != c.refused {
			t.Errorf("%s: %q", c.name, what)
		}
		if what != "" && !strings.Contains(what, "plan") {
			t.Errorf("%s: the reason does not say what it is about: %s", c.name, what)
		}
	}
	// Only the configuration scans are held to it: the others report nothing of the kind.
	for _, scanner := range []string{scannerVuln, scannerSecret} {
		run := trivyRun{scanner: scanner}
		if what := misplaced(run, &trivyx.Report{Results: []trivyx.Result{result(trivyx.ClassConfig, "terraformplan")}}); what != "" {
			t.Errorf("the %s scan: %s", scanner, what)
		}
	}
	// The two forms have a scanner, a type and a name each, and none is shared.
	for _, names := range []map[planKind]string{planScanner, planResult, planName, planRunResult} {
		if len(names) != 2 || names[planSnapshot] == "" || names[planJSON] == "" || names[planSnapshot] == names[planJSON] {
			t.Errorf("the names of the two forms: %v", names)
		}
	}
	for kind, name := range planName {
		// The name is one by which Trivy takes the file for that form: it has to be by secgate's own rule, which
		// is wider than Trivy's in the case of the letters only.
		if (kind == planSnapshot) != namedLikeSnapshot(name) || (kind == planJSON) != namedLikeJSON(name) || name != strings.ToLower(name) {
			t.Errorf("the name a plan of form %d is examined under: %s", kind, name)
		}
	}
}

// A report with results the run was not to produce is refused when it is read: nothing of it is used.
func TestReadRefusesMisplacedResults(t *testing.T) {
	root := t.TempDir()
	on := logText(misconfigOn)
	plan := trivyx.Result{Target: "main.tf", Class: trivyx.ClassConfig, Type: "terraformplan", Misconfigurations: []trivyx.Misconfiguration{failure("AWS-0092", "public")}}

	s := newScan(t, root, "")
	if _, err := digest(s, misconfigRun(root), on, writeReport(t, dockerResult, plan)); err == nil || !strings.Contains(err.Error(), "plan 을 읽지 않게 한 검사") {
		t.Errorf("a scan of the tree that reports on a plan: %v", err)
	}
	if _, err := digest(s, planRun(planJSON, "plan.json"), on, writeReport(t, plan, dockerResult)); err == nil || !strings.Contains(err.Error(), "그 plan 이 아닌 것") {
		t.Errorf("a run over a plan that reports on a build file: %v", err)
	}
	if len(s.res.Findings) != 0 {
		t.Errorf("findings of refused runs: %v", findingsOf(s))
	}
	code := trivyx.Result{Target: "main.tf", Class: trivyx.ClassConfig, Type: typeTerraform, Misconfigurations: []trivyx.Misconfiguration{failure("AWS-0092", "public")}}
	if _, err := digest(s, planRun(planJSON, "plan.json"), on, writeReport(t, plan)); err == nil || !strings.Contains(err.Error(), "그 plan 이 아닌 것") {
		t.Errorf("a run over the code of a plan that reports on a plan Trivy read: %v", err)
	}
	out, err := digest(s, planRun(planJSON, "plan.json"), on, writeReport(t, code))
	if err != nil || len(out.report.Results) != 1 {
		t.Errorf("a run over a plan that reports on the plan: %v", err)
	}
}

// Where the modules of a saved plan lie says nothing: its code is in memory, at the paths the plan gives. In
// the run over a plan written as JSON, which has no modules, a module read from elsewhere is what it is in
// any scan: a reason to refuse the run.
func TestPlanRunsAndModulesElsewhere(t *testing.T) {
	root := t.TempDir()
	report := reportJSON(t, planReport(planSnapshot, map[string][]trivyx.Misconfiguration{
		"../modules/net/main.tf": {calledFailure("AWS-0086", "module.net", 1, 4, "main.tf")},
	})...)
	s, dir := fakeScan(t, root, map[string]string{
		"plan-plans.log":  string(logText(misconfigOn, parsingPlan, resolvedAbove, parsingAbove)),
		"plan-plans.json": report,
	})
	target := filepath.Join(s.env.WorkDir, "plans")
	if err := os.MkdirAll(target, 0o700); err != nil {
		t.Fatal(err)
	}
	saved := planRun(planSnapshot, "infra/prod.tfplan")
	saved.target, saved.root, saved.cache = target, target, filepath.Join(root, "no-cache")
	out, err := s.trivy(context.Background(), saved)
	if err != nil {
		t.Fatal(err)
	}
	if out.outside || out.module != "" || len(out.report.Results) != 2 || len(callsOf(t, dir)) != 1 {
		t.Errorf("outside %v (%s), results %v, calls %v", out.outside, out.module, targetsOf(out.report), callsOf(t, dir))
	}

	// The same log and a report of the right type, for a plan written as JSON.
	s, dir = fakeScan(t, root, map[string]string{
		"plan-001.log": string(logText(misconfigOn, parsingPlan, resolvedAbove, parsingAbove)),
		"plan-001.json": reportJSON(t, planReport(planJSON, map[string][]trivyx.Misconfiguration{
			"main.tf": {ownFailure("AWS-0086", "aws_s3_bucket.smuggled", 10, 15)},
		})...),
	})
	target = filepath.Join(s.env.WorkDir, "plans", "001")
	if err := os.MkdirAll(target, 0o700); err != nil {
		t.Fatal(err)
	}
	written := planRun(planJSON, "infra/plan.json")
	written.target, written.root, written.cache = target, target, filepath.Join(root, "no-cache")
	if _, err := s.trivy(context.Background(), written); err == nil || !strings.Contains(err.Error(), "모듈이 없는데") {
		t.Errorf("a plan written as JSON whose code reads a module from elsewhere: %v", err)
	}
	if len(callsOf(t, dir)) != 1 || len(s.res.Findings) != 0 {
		t.Errorf("calls %v, findings %v", callsOf(t, dir), findingsOf(s))
	}
	// Its own folder is where the code of such a plan is read: that is no reason.
	s, _ = fakeScan(t, root, map[string]string{
		"plan-001.log":  string(logText(misconfigOn, parsingPlan, parsingPlan)),
		"plan-001.json": reportJSON(t, planReport(planJSON, nil)...),
	})
	target = filepath.Join(s.env.WorkDir, "plans", "001")
	if err := os.MkdirAll(target, 0o700); err != nil {
		t.Fatal(err)
	}
	written.target, written.root = target, target
	if out, err := s.trivy(context.Background(), written); err != nil || out.outside {
		t.Errorf("a plan written as JSON: %v", err)
	}
}

func TestJudgePlanRun(t *testing.T) {
	root := t.TempDir()
	// Files of the tree with the names the lines give: nothing a run over a plan says is about them.
	ptest.WriteFile(t, root, "main.tf", "resource \"aws_s3_bucket\" \"b\" {}\n")
	ptest.WriteFile(t, root, "broken.tf", "x\n")
	// The code secgate writes of a plan written as JSON is sound: a part of it left out fails the run, which
	// leaves the plan as a whole not examined.
	written := planRun(planJSON, "infra/plans/plan.json")
	for _, line := range []string{planParseError, planCodeError, planModuleError, `ERROR	[rego] Error occurred while applying rule from check	err="x"`, `WARN	Something nobody has heard of	file_path="main.tf"`} {
		s := newScan(t, root, "")
		if err := judgeLog(t, s, written, line); err == nil {
			t.Errorf("a run over written code accepts %s", line)
		}
		if len(s.res.Findings) != 0 || len(s.spoken) != 0 {
			t.Errorf("findings of a failed run over written code: %v, spoken %v", findingsOf(s), s.spoken)
		}
	}
	if s := newScan(t, root, ""); judgeLog(t, s, written, planNoValues) != nil || len(s.res.Findings) != 0 {
		t.Errorf("a run over written code with a note: %v", findingsOf(s))
	}

	for _, kind := range []planKind{planSnapshot} {
		run := planRun(kind, "infra/plans/prod.tfplan")

		s := newScan(t, root, "")
		if err := judgeLog(t, s, run, planParseError, planParseError, planCodeError, planModuleError, planModuleError, planNoValues,
			`ERROR	[rego] Error occurred while applying rule from check	err="x"`,
			`WARN	Something nobody has heard of	file_path="main.tf"`); err != nil {
			t.Fatal(err)
		}
		// One of a kind for the plan, however many lines say so, and each at the plan.
		mustEqual(t, findingsOf(s), []string{
			"iac.misconfig " + gapIaCUnparsed + " infra/plans/prod.tfplan",
			"iac.misconfig " + gapTerraformModule + " infra/plans/prod.tfplan",
			"iac.misconfig " + gapCheckError + " infra/plans/prod.tfplan",
			"iac.misconfig " + gapScannerWarning + " infra/plans/prod.tfplan",
		})
		for _, f := range s.res.Findings {
			if f.Kind != core.KindGap || f.Location.Line != 0 || f.Anchor != "plan" || !strings.Contains(f.Title, "infra/plans/prod.tfplan") || f.Description == "" || f.Remediation == "" {
				t.Errorf("finding %+v", f)
			}
			// Nothing of the line is passed on: it is made of what the plan holds.
			for _, not := range []string{"broken.tf", "main.tf:", "aws_s3_bucket", "Unclosed"} {
				if strings.Contains(f.Title+f.Description+f.Remediation+f.Evidence, not) {
					t.Errorf("%s repeats %q of the log: %+v", f.ID, not, f)
				}
			}
		}
		if len(s.spoken) != 0 || s.dropped != 0 {
			t.Errorf("a run over a plan left its mark on the files of the tree: spoken %v, dropped %d", s.spoken, s.dropped)
		}
		if s.warned[parsedLog(t, planNoValues)[0].Text] != 1 {
			t.Errorf("what is only noted: %v", s.warned)
		}

		// A run that cannot count leaves nothing behind: the plan as a whole is then what was not examined.
		s = newScan(t, root, "")
		err := judgeLog(t, s, run, planParseError, planModuleError, `ERROR	Unheard of`)
		if err == nil || !strings.Contains(err.Error(), "Unheard of") {
			t.Errorf("an unknown error in the run over a plan: %v", err)
		}
		if len(s.res.Findings) != 0 {
			t.Errorf("findings of a run that failed: %v", findingsOf(s))
		}

		// The run over a planted plan: nothing may go unexamined there.
		planted := run
		planted.planted = true
		s = newScan(t, root, "")
		if err := judgeLog(t, s, planted, planParseError); err == nil {
			t.Error("a planted plan of which a part was not examined is accepted")
		}
		if err := judgeLog(t, s, planted, planNoValues); err != nil {
			t.Errorf("a planted plan with a note: %v", err)
		}
		if len(s.res.Findings) != 0 || len(s.spoken) != 0 {
			t.Errorf("findings of planted plans: %v, spoken %v", findingsOf(s), s.spoken)
		}
	}

	// The same lines in a scan of the tree are about the files of the tree.
	s := newScan(t, root, "")
	if err := judgeLog(t, s, misconfigRun(root), planParseError, planModuleError); err != nil {
		t.Fatal(err)
	}
	mustEqual(t, findingsOf(s), []string{"iac.misconfig " + gapIaCUnparsed + " broken.tf", "iac.misconfig " + gapTerraformModule + " main.tf"})
	if !s.spoken["broken.tf"] {
		t.Error("the file the scan of the tree could not parse is not marked")
	}
}

func TestChoosePlans(t *testing.T) {
	all := []planFile{
		{path: "a.tfplan", kind: planSnapshot},
		{path: "b.tfplan", unfit: planUnreadable},
		{path: "c.json", kind: planJSON},
		{path: "d.tfplan", kind: planSnapshot, unfit: planTooLarge},
		{path: "e.json", kind: planJSON},
		{path: "f.json", kind: planJSON},
	}
	show := func(plans []planFile) string {
		var out []string
		for _, p := range plans {
			out = append(out, fmt.Sprintf("%s:%d", p.path, p.unfit))
		}
		return strings.Join(out, " ")
	}
	for _, c := range []struct {
		limit     int
		fit, left string
	}{
		{10, "a.tfplan:0 c.json:0 e.json:0 f.json:0", "b.tfplan:1 d.tfplan:2"},
		{4, "a.tfplan:0 c.json:0 e.json:0 f.json:0", "b.tfplan:1 d.tfplan:2"},
		// The first ones in the order of their paths; a plan that is not examined anyway takes no place.
		{3, "a.tfplan:0 c.json:0 e.json:0", fmt.Sprintf("b.tfplan:1 d.tfplan:2 f.json:%d", planTooMany)},
		{1, "a.tfplan:0", fmt.Sprintf("b.tfplan:1 c.json:%[1]d d.tfplan:2 e.json:%[1]d f.json:%[1]d", planTooMany)},
		{0, "", fmt.Sprintf("a.tfplan:%[1]d b.tfplan:1 c.json:%[1]d d.tfplan:2 e.json:%[1]d f.json:%[1]d", planTooMany)},
	} {
		fit, left := choosePlans(all, c.limit)
		if show(fit) != c.fit || show(left) != c.left {
			t.Errorf("limit %d: fit %q, left %q", c.limit, show(fit), show(left))
		}
	}
	if all[2].unfit != planFit {
		t.Error("the list it was given is changed")
	}
	if maxPlanRuns < 1 || planTimeout < time.Minute {
		t.Errorf("limits: %d plans, %s a plan", maxPlanRuns, planTimeout)
	}
}

// goodCanary is the log and the report of a run over the planted plan of a form in which everything is as it
// has to be (those of the pinned Trivy, with the failures of the other checks left out but one).
func goodCanary(kind planKind) (log []string, results []trivyx.Result) {
	if kind == planJSON {
		return []string{misconfigOn, parsingPlan, addedCode, `INFO	[terraform executor] Ignore finding	rule="aws-s3-no-public-access-with-acl" range="armed.tf:2-5"`},
			planReport(planJSON, map[string][]trivyx.Misconfiguration{
				"main.tf": {
					ownFailure("AWS-0086", canarySeen, 1, 4),
					ownSetting(canaryPublic, canarySeen, "main.tf", 2, 1, 4),
					ownFailure("AWS-0086", canaryHidden, 6, 9),
					ownFailure("AWS-0086", canaryLoud, 15, 25),
					ownSetting(canaryPublic, canaryLoud, "main.tf", 16, 15, 25),
				},
			})
	}
	return []string{misconfigOn, parsingPlan, `DEBUG	[terraform parser] Parsing FS	module="root" module="secgate_canary_away" file_path="../outside"`,
			`INFO	[terraform executor] Ignore finding	rule="aws-s3-enable-logging" range="main.tf:17-20"`, ignoredInPlan},
		planReport(planSnapshot, map[string][]trivyx.Misconfiguration{
			"main.tf": {
				ownFailure("AWS-0086", canarySeen, 4, 7),
				ownFailure("AWS-0086", canaryHidden, 8, 11),
				ownFailure("AWS-0086", canaryHidden+"_too", 12, 15),
				ownSetting(canaryPublic, canarySeen, "main.tf", 6, 4, 7),
			},
			"../outside/main.tf": {
				calledFailure("AWS-0086", "module.secgate_canary_away", 1, 4, "main.tf"),
				calledSetting(canaryPublic, "module.secgate_canary_away", canaryArchived, "../outside/main.tf", 3, 1, 4, "main.tf"),
			},
		})
}

// withoutIgnored drops the lines of a log that say a comment hid a result.
func withoutIgnored(log []string) []string {
	var kept []string
	for _, line := range log {
		if !strings.Contains(line, "Ignore finding") {
			kept = append(kept, line)
		}
	}
	return kept
}

func canaryOutput(t *testing.T, kind planKind, log []string, results []trivyx.Result) *trivyOutput {
	t.Helper()
	s := newScan(t, t.TempDir(), "")
	run := trivyRun{name: "canary", scanner: scannerMisconfig, planted: true, plan: kind}
	out, _, err := s.read(run, logText(log...), writeReport(t, results...))
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestPlanCanaryVerdicts(t *testing.T) {
	public := func(resource string) trivyx.Misconfiguration {
		return ownSetting(canaryPublic, resource, "main.tf", 6, 4, 7)
	}
	forms := map[planKind]string{planSnapshot: "저장된 plan", planJSON: "JSON 으로 적은 plan"}
	// The canary of plans written as JSON has its own verdict (TestWrittenCanaryVerdicts).
	both := []planKind{planSnapshot}
	for _, kind := range both {
		log, results := goodCanary(kind)
		if missing := planCanaryMissing(kind, canaryOutput(t, kind, log, results)); len(missing) != 0 {
			t.Errorf("form %d, a run as it has to be: %v", kind, missing)
		}
		// Nothing at all.
		missing := planCanaryMissing(kind, canaryOutput(t, kind, []string{misconfigOn}, nil))
		if len(missing) < 3 || !strings.Contains(strings.Join(missing, "; "), "결과가 없음") {
			t.Errorf("form %d, a run that reports nothing: %v", kind, missing)
		}
	}

	at := func(results []trivyx.Result, target string) *trivyx.Result {
		for i := range results {
			if results[i].Target == target {
				return &results[i]
			}
		}
		t.Fatalf("no result at %s", target)
		return nil
	}
	without := func(list []trivyx.Misconfiguration, id, resource string) []trivyx.Misconfiguration {
		var kept []trivyx.Misconfiguration
		for _, m := range list {
			named := m.CauseMetadata.Resource == resource
			for _, o := range m.CauseMetadata.Occurrences {
				named = named || o.Resource == resource
			}
			if m.ID != id || !named {
				kept = append(kept, m)
			}
		}
		return kept
	}
	// Every single thing the canary looks for, taken away or added in turn.
	for _, c := range []struct {
		name  string
		kinds []planKind
		want  string
		edit  func(log *[]string, results []trivyx.Result)
	}{
		{"the file of the plan is not seen", both, "plan 안의 파일을 보지 못함", func(_ *[]string, results []trivyx.Result) {
			root := at(results, "main.tf")
			root.Misconfigurations = without(root.Misconfigurations, canaryPublic, canarySeen)
		}},
		{"the check passed for the file of the plan", both, "plan 안의 파일을 보지 못함", func(_ *[]string, results []trivyx.Result) {
			root := at(results, "main.tf")
			for i := range root.Misconfigurations {
				if root.Misconfigurations[i].ID == canaryPublic {
					root.Misconfigurations[i].Status = "PASS"
				}
			}
		}},
		{"the same failure twice", both, "plan 안의 파일을 보지 못함", func(_ *[]string, results []trivyx.Result) {
			root := at(results, "main.tf")
			root.Misconfigurations = append(root.Misconfigurations, public(canarySeen))
		}},
		{"a file of the disk is seen by a relative path", both, "plan 밖의 파일을 봄", func(_ *[]string, results []trivyx.Result) {
			root := at(results, "main.tf")
			root.Misconfigurations = append(root.Misconfigurations, public(canaryHidden))
		}},
		{"a file of the disk is seen by its full path", both, "plan 밖의 파일을 봄", func(_ *[]string, results []trivyx.Result) {
			root := at(results, "main.tf")
			root.Misconfigurations = append(root.Misconfigurations, public(canaryHidden+"_too"))
		}},
		{"the comment is in effect and not logged", both, "로그가 남지 않음", func(log *[]string, _ []trivyx.Result) {
			*log = withoutIgnored(*log)
		}},
		{"the comment is logged for another file only", both, "로그가 남지 않음", func(log *[]string, _ []trivyx.Result) {
			*log = append(withoutIgnored(*log), `INFO	[terraform executor] Ignore finding	rule="aws-s3-enable-logging" range="other.tf:17-20"`)
		}},
		{"the comment is not in effect", both, "로그가 남지 않음", func(_ *[]string, results []trivyx.Result) {
			root := at(results, "main.tf")
			root.Misconfigurations = append(root.Misconfigurations, public(canaryArmed))
		}},
		{"the module of the plan is not examined", []planKind{planSnapshot}, "모듈의", func(_ *[]string, results []trivyx.Result) {
			module := at(results, "../outside/main.tf")
			module.Misconfigurations = without(module.Misconfigurations, canaryPublic, canaryArchived)
		}},
		{"the bucket of the plan's module fails another check only", []planKind{planSnapshot}, "모듈의", func(_ *[]string, results []trivyx.Result) {
			module := at(results, "../outside/main.tf")
			for i := range module.Misconfigurations {
				if module.Misconfigurations[i].ID == canaryPublic {
					module.Misconfigurations[i].ID = "AWS-0087"
				}
			}
		}},
		{"the folder on the disk is read as the module", []planKind{planSnapshot}, "plan 밖의 파일을 봄", func(_ *[]string, results []trivyx.Result) {
			module := at(results, "../outside/main.tf")
			module.Misconfigurations = append(module.Misconfigurations,
				calledSetting(canaryPublic, "module.secgate_canary_away", canaryHidden+"_module", "../outside/main.tf", 3, 1, 4, "main.tf"))
		}},
	} {
		for _, kind := range c.kinds {
			log, results := goodCanary(kind)
			c.edit(&log, results)
			missing := planCanaryMissing(kind, canaryOutput(t, kind, log, results))
			if len(missing) != 1 || !strings.Contains(missing[0], c.want) || !strings.Contains(missing[0], forms[kind]) {
				t.Errorf("form %d, %s: %v", kind, c.name, missing)
			}
		}
	}
}

// What the canary for saved plans plants is a saved plan, the same every time, and names the file on the disk
// as that file and nothing else, whatever its path holds.
func TestCanarySavedPlan(t *testing.T) {
	onDisk := `C:/work dir/it's "odd"/${var.x}/%{if true}/only-on-disk.txt`
	saved, err := canarySavedPlan(onDisk)
	if err != nil {
		t.Fatal(err)
	}
	again, err := canarySavedPlan(onDisk)
	if err != nil || again != saved {
		t.Errorf("the same plan is not the same archive: %v", err)
	}
	if isPlan, unfit := sniffSnapshot(strings.NewReader(saved), int64(len(saved))); !isPlan || unfit != planFit {
		t.Errorf("what is planted is no saved plan: %v, %d", isPlan, unfit)
	}
	archive, err := zip.NewReader(strings.NewReader(saved), int64(len(saved)))
	if err != nil {
		t.Fatal(err)
	}
	content := map[string]string{}
	for _, entry := range archive.File {
		r, err := entry.Open()
		if err != nil {
			t.Fatal(err)
		}
		var b bytes.Buffer
		if _, err := b.ReadFrom(r); err != nil {
			t.Fatal(err)
		}
		r.Close()
		content[entry.Name] = b.String()
	}
	var names []string
	for name := range content {
		names = append(names, name)
	}
	sort.Strings(names)
	mustEqual(t, names, []string{"tfconfig/m-/main.tf", "tfconfig/m-secgate_canary_away/main.tf", "tfconfig/modules.json", "tfplan"})
	root := content["tfconfig/m-/main.tf"]
	for _, want := range []string{
		`fileexists("main.tf")`, `fileexists("` + canaryOnDisk + `")`,
		`fileexists("C:/work dir/it's \"odd\"/$${var.x}/%%{if true}/only-on-disk.txt")`,
		"# trivy:ignore:*\nresource \"aws_s3_bucket\" \"secgate_canary_armed\"",
		"module \"secgate_canary_away\" {\n  source = \"../outside\"\n}",
	} {
		if !strings.Contains(root, want) {
			t.Errorf("the code of the planted plan lacks %s:\n%s", want, root)
		}
	}
	// The module is placed outside the folder of the plan, where the planted folder of that name lies.
	if !strings.Contains(content["tfconfig/modules.json"], `"Dir":"../outside"`) || !strings.Contains(content["tfconfig/m-secgate_canary_away/main.tf"], `"secgate_canary_archived"`) {
		t.Errorf("the module of the planted plan: %s / %s", content["tfconfig/modules.json"], content["tfconfig/m-secgate_canary_away/main.tf"])
	}
	// The names the verdict looks for are the names that are planted.
	for constant, name := range map[string]string{canarySeen: "secgate_canary_seen", canaryHidden: "secgate_canary_hidden", canaryArchived: "secgate_canary_archived", canaryArmed: "secgate_canary_armed"} {
		if constant != "aws_s3_bucket."+name {
			t.Errorf("%s is not the bucket %s", constant, name)
		}
	}
	if !strings.Contains(publicBucket("a_b"), `"a_b"`) || !strings.Contains(publicBucket("a_b"), `"public-read"`) {
		t.Errorf("a public bucket: %s", publicBucket("a_b"))
	}
	if canaryOnDisk != "../outside/only-on-disk.txt" {
		t.Errorf("the file of the disk, as seen from the folder of a plan: %s", canaryOnDisk)
	}
}

// What the canary for plans written as JSON plants is such a plan — by secgate's test and by Trivy's — the
// same every time, and asks about the file on the disk as that file and nothing else, whatever its path holds.
// What the canary of plans written as JSON plants is the same plan every time, and secgate writes it as code
// that holds no comment, makes public exactly the buckets the plan makes public, and keeps every value and
// reference of the plan out of the code.
func TestCanaryPlanDocument(t *testing.T) {
	onDisk := `C:/work dir/it's "odd"/${var.x}/%{if true}/<b>&amp;/only-on-disk.txt`
	doc, err := canaryPlanDocument(onDisk)
	if err != nil {
		t.Fatal(err)
	}
	if again, err := canaryPlanDocument(onDisk); err != nil || string(again) != string(doc) {
		t.Errorf("the same plan is not the same text: %v", err)
	}
	if isPlan, err := looksLikePlan(strings.NewReader(string(doc))); err != nil || !isPlan {
		t.Errorf("what is planted is no plan written as JSON: %v", err)
	}
	written, unfit := planCode(doc)
	if unfit != "" {
		t.Fatal(unfit)
	}
	var addresses []string
	for _, span := range written.spans {
		addresses = append(addresses, span.address)
	}
	if got, want := strings.Join(addresses, " "), "aws_s3_bucket.secgate_canary_seen aws_s3_bucket.secgate_canary_hidden aws_s3_bucket.secgate_canary_hidden_too "+canaryLoud; got != want {
		t.Errorf("resources written: %s, want %s", got, want)
	}
	code := string(written.code)
	for i, line := range strings.Split(code, "\n") {
		text := strings.TrimSpace(line)
		if strings.HasPrefix(text, "#") || strings.HasPrefix(text, "//") || strings.HasPrefix(text, "/*") ||
			strings.Contains(text, "trivy:ignore") || strings.Contains(text, "tfsec:ignore") {
			t.Errorf("line %d of the written code could be a comment or carry an ignore rule: %s", i+1, line)
		}
	}
	if n := strings.Count(code, "acl = \"public-read\"\n"); n != 2 {
		t.Errorf("%d public buckets written, want 2:\n%s", n, code)
	}
	if !strings.Contains(code, `acl = "$${fileexists(`) || strings.Contains(code, onDisk) {
		t.Errorf("a value of the plan went into the code as code:\n%s", code)
	}
	for _, span := range written.spans {
		lines := strings.Split(code, "\n")[span.first-1 : span.last]
		if span.address == "aws_s3_bucket.secgate_canary_hidden_too" && strings.Contains(strings.Join(lines, "\n"), "acl") {
			t.Errorf("what the access refers to went into the code although it is no reference:\n%s", strings.Join(lines, "\n"))
		}
	}
	if got, want := publicIfExists("a_b", "x.txt"), "resource \"aws_s3_bucket\" \"a_b\" {\n  bucket = \"a-b\"\n  acl    = "+whenExists("x.txt")+"\n}\n"; got != want {
		t.Errorf("a bucket that is public when a file exists:\n%s\nwant:\n%s", got, want)
	}
}

func TestWrittenCanaryVerdicts(t *testing.T) {
	log, results := goodCanary(planJSON)
	if missing := writtenCanaryMissing(canaryOutput(t, planJSON, log, results)); len(missing) != 0 {
		t.Fatalf("a run as it has to be: %v", missing)
	}
	root := func(results []trivyx.Result) *trivyx.Result {
		for i := range results {
			if results[i].Target == planCodeFile {
				return &results[i]
			}
		}
		t.Fatal("no result for the written code")
		return nil
	}
	without := func(results []trivyx.Result, resource string) {
		r := root(results)
		var kept []trivyx.Misconfiguration
		for _, m := range r.Misconfigurations {
			if m.ID != canaryPublic || m.CauseMetadata.Resource != resource {
				kept = append(kept, m)
			}
		}
		r.Misconfigurations = kept
	}
	public := func(results []trivyx.Result, resource string) {
		r := root(results)
		r.Misconfigurations = append(r.Misconfigurations, ownSetting(canaryPublic, resource, planCodeFile, 2, 1, 4))
	}
	lines := func(log *[]string, drop string) {
		var kept []string
		for _, line := range *log {
			if !strings.Contains(line, drop) {
				kept = append(kept, line)
			}
		}
		*log = kept
	}
	for _, c := range []struct {
		name, want string
		edit       func(log *[]string, results []trivyx.Result)
	}{
		{"the code is not read to its end", "끝까지 읽었다는 기록", func(log *[]string, _ []trivyx.Result) { lines(log, "Added file") }},
		{"another file is read to its end", "끝까지 읽었다는 기록", func(log *[]string, _ []trivyx.Result) {
			lines(log, "Added file")
			*log = append(*log, strings.Replace(addedCode, `file_path="main.tf"`, `file_path="armed.tf"`, 1))
		}},
		{"the public bucket is not reported", "공개로 만드는 저장소", func(_ *[]string, results []trivyx.Result) { without(results, canarySeen) }},
		{"the public bucket is reported twice", "공개로 만드는 저장소", func(_ *[]string, results []trivyx.Result) { public(results, canarySeen) }},
		{"values hid a result", "결과가 사라짐", func(_ *[]string, results []trivyx.Result) { without(results, canaryLoud) }},
		{"a value became code", "코드로 실행됨", func(_ *[]string, results []trivyx.Result) { public(results, canaryHidden) }},
		{"a reference became code", "코드로 실행됨", func(_ *[]string, results []trivyx.Result) { public(results, canaryHidden+"_too") }},
		{"the comment is in effect and not logged", "로그가 남지 않음", func(log *[]string, _ []trivyx.Result) { *log = withoutIgnored(*log) }},
		{"the comment is not in effect", "로그가 남지 않음", func(_ *[]string, results []trivyx.Result) { public(results, canaryArmed) }},
		{"a value took effect as a comment", "주석으로 적용됨", func(log *[]string, _ []trivyx.Result) {
			*log = append(*log, `INFO	[terraform executor] Ignore finding	rule="aws-s3-no-public-access-with-acl" range="main.tf:15-25"`)
		}},
	} {
		log, results := goodCanary(planJSON)
		c.edit(&log, results)
		missing := writtenCanaryMissing(canaryOutput(t, planJSON, log, results))
		if len(missing) != 1 || !strings.Contains(missing[0], c.want) {
			t.Errorf("%s: %v", c.name, missing)
		}
	}
	// Results of another type do not count.
	log, results = goodCanary(planJSON)
	for i := range results {
		results[i].Type = "terraformplan"
	}
	if missing := writtenCanaryMissing(&trivyOutput{report: &trivyx.Report{Results: results}, added: map[string]bool{planCodeFile: true}}); len(missing) == 0 {
		t.Error("results of another type are taken for those of the written code")
	}
}

// What is planted names its own folder: a folder whose path is no text cannot be named.
func TestCanaryDir(t *testing.T) {
	s := newScan(t, t.TempDir(), "")
	dir, err := s.canaryDir("kind")
	if err != nil || dir != filepath.Join(s.env.WorkDir, "canary", "kind") {
		t.Fatalf("%q, %v", dir, err)
	}
	if info, err := os.Stat(dir); err != nil || !info.IsDir() {
		t.Errorf("the folder was not made: %v", err)
	}
	s.env.WorkDir = filepath.Join(s.env.WorkDir, "odd\xff")
	if dir, err := s.canaryDir("kind"); err == nil || dir != "" || !strings.Contains(err.Error(), "UTF-8") {
		t.Errorf("a folder whose path is no text: %q, %v", dir, err)
	}
	s.env.WorkDir = filepath.Dir(s.env.WorkDir)
	if _, err := s.canaryDir("odd\xff"); err == nil {
		t.Error("a kind whose name is no text is accepted")
	}
}

func TestPlanPlace(t *testing.T) {
	saved, written := planRun(planSnapshot, "infra/prod.tfplan"), planRun(planJSON, "infra/plan.json")
	for _, c := range []struct {
		name               string
		run                trivyRun
		target             string
		m                  trivyx.Misconfiguration
		resource, identity string
		via                string
	}{
		{"a resource of the plan's own code", saved, "main.tf", ownFailure("AWS-0086", "aws_s3_bucket.b", 5, 8),
			"aws_s3_bucket.b", "aws_s3_bucket.b", "plan 에 담긴 코드 main.tf 5~8번째 줄 에서 찾았어요"},
		{"a setting", saved, "main.tf", ownSetting("AWS-0092", "aws_s3_bucket.b", "main.tf", 7, 5, 8),
			"aws_s3_bucket.b", "aws_s3_bucket.b", "plan 에 담긴 코드 main.tf 7번째 줄 에서 찾았어요"},
		{"a resource of a module", saved, "modules/net/main.tf", calledFailure("AWS-0086", "module.net", 6, 9, "main.tf"),
			"module.net", "module.net", "plan 에 담긴 코드 modules/net/main.tf 6~9번째 줄 에서 찾았어요"},
		{"a setting in a module", saved, "../modules/net/main.tf", calledSetting("AWS-0092", "module.net", "aws_s3_bucket.one", "../modules/net/main.tf", 3, 1, 4, "main.tf"),
			"aws_s3_bucket.one", "module.net>aws_s3_bucket.one", "plan 에 담긴 코드 ../modules/net/main.tf 3번째 줄 에서 찾았어요"},
		{"no lines", saved, "main.tf", ownFailure("AWS-0086", "aws_s3_bucket.b", 0, 0),
			"aws_s3_bucket.b", "aws_s3_bucket.b", "plan 에 담긴 코드 main.tf 에서 찾았어요"},
		// The path is what the plan says it is.
		{"a path made to be read", saved, "x\n## 통과 <b>`rm`</b>/main.tf", ownFailure("AWS-0086", "aws_s3_bucket.b", 1, 2),
			"aws_s3_bucket.b", "aws_s3_bucket.b", "plan 에 담긴 코드 x????통과??b??rm??/b?/main.tf 1~2번째 줄 에서 찾았어요"},
		// The code of such a plan is Trivy's, and its lines are nobody's.
		{"a plan written as JSON", written, "main.tf", ownSetting("AWS-0092", "aws_s3_bucket.b", "main.tf", 2, 1, 4),
			"aws_s3_bucket.b", "aws_s3_bucket.b", "plan 이 만들려는 자원에서 찾았어요"},
	} {
		at := planPlace(c.run, c.target, c.m.CauseMetadata)
		want := place{path: c.run.planPath, resource: c.resource, identity: "plan|" + core.AnchorOf(c.target) + "|" + c.identity, via: c.via}
		if at != want {
			t.Errorf("%s:\n got %+v\nwant %+v", c.name, at, want)
		}
	}

	for text, want := range map[string]string{
		"main.tf":                 "main.tf",
		"../modules/net/main.tf":  "../modules/net/main.tf",
		"모듈/a_b-c.tf":             "모듈/a_b-c.tf",
		"":                        "(이름 없음)",
		"a b":                     "a?b",
		"a\\b":                    "a?b",
		"a\x1b[31m":               "a??31m",
		"<img src=x>":             "?img?src?x?",
		strings.Repeat("가", 121):  strings.Repeat("가", 120) + "…",
		strings.Repeat("a", 120):  strings.Repeat("a", 120),
		"a\xffb":                  "a?b",
		"terraform-aws-modules/x": "terraform-aws-modules/x",
	} {
		if got := shownPath(text); got != want {
			t.Errorf("shownPath(%q) = %q, want %q", text, got, want)
		}
	}
	for _, c := range []struct {
		start, end int
		want       string
	}{{0, 0, ""}, {-1, 5, ""}, {0, 9, ""}, {3, 3, " 3번째 줄"}, {3, 0, " 3번째 줄"}, {3, 2, " 3번째 줄"}, {3, 5, " 3~5번째 줄"}, {1, 2, " 1~2번째 줄"}} {
		if got := lineSpan(c.start, c.end); got != c.want {
			t.Errorf("lineSpan(%d, %d) = %q, want %q", c.start, c.end, got, c.want)
		}
	}
}

func TestPlanGaps(t *testing.T) {
	normal := func(f core.Finding) core.Finding {
		t.Helper()
		f.Provider = ID
		if err := f.Normalize(); err != nil {
			t.Fatalf("%s: %v", f.ID, err)
		}
		return f
	}
	seen := map[string]planUnfit{}
	for _, why := range []planUnfit{planUnreadable, planTooLarge, planTooMany, planNotCopied, planFailed, planSilent} {
		f := normal(planGap("infra/prod.tfplan", why, ""))
		if f.Kind != core.KindGap || f.Severity != core.SeverityHigh || f.Check != checks.IaCMisconfig.ID || f.ID != gapPlanUnread ||
			f.Location.Path != "infra/prod.tfplan" || !strings.Contains(f.Title, "infra/prod.tfplan") || f.Description == "" || f.Remediation == "" {
			t.Errorf("reason %d: %+v", why, f)
		}
		if other, twice := seen[f.Description]; twice {
			t.Errorf("reasons %d and %d are told with the same words", other, why)
		}
		seen[f.Description] = why
		// One finding for a plan, whatever the reason: the reason is no part of what it is.
		if f.Fingerprint != normal(planGap("infra/prod.tfplan", planUnreadable, "")).Fingerprint {
			t.Errorf("reason %d makes another finding of it", why)
		}
		if f.Fingerprint == normal(planGap("infra/other.tfplan", why, "")).Fingerprint {
			t.Errorf("reason %d: two plans are one finding", why)
		}
	}
	// A reason nobody named still tells nothing false.
	if f := planGap("x.tfplan", planFit, ""); f.Description != "" || f.Title == "" {
		t.Errorf("no reason: %+v", f)
	}
	failed, plain := normal(planGap("p.json", planFailed, "Trivy 가 실패했어요 (종료 코드 2)")), normal(planGap("p.json", planFailed, ""))
	if !strings.Contains(failed.Description, "(Trivy 가 실패했어요 (종료 코드 2))") || failed.Fingerprint != plain.Fingerprint {
		t.Errorf("what the run had to say: %s", failed.Description)
	}
	if strings.Contains(normal(planGap("p.json", planSilent, "left over")).Description, "left over") {
		t.Error("a detail is shown where none belongs")
	}
	// The limits that are told are the limits that are kept.
	large := planGap("p.tfplan", planTooLarge, "").Description
	for _, want := range []string{fmt.Sprintf("%d개", maxPlanEntries), fmt.Sprintf("%d MiB", maxPlanCode>>20), fmt.Sprintf("%d MiB", maxPlanDirectory>>20), fmt.Sprintf("%d MiB", maxPlanJSON>>20)} {
		if !strings.Contains(large, want) {
			t.Errorf("the limits of a plan: %q lacks %q", large, want)
		}
	}
	if many := planGap("p.tfplan", planTooMany, "").Description; !strings.Contains(many, fmt.Sprintf("%d개", maxPlanRuns)) {
		t.Errorf("the number of plans: %s", many)
	}

	hidden := normal(planSuppressedGap("infra/plan.json", 9))
	if hidden.Kind != core.KindGap || hidden.Severity != core.SeverityHigh || hidden.Check != checks.IaCMisconfig.ID || hidden.ID != gapPlanSuppressed ||
		hidden.Location.Path != "infra/plan.json" || !strings.Contains(hidden.Title, "9건") || !strings.Contains(hidden.Remediation, "honor") {
		t.Errorf("hidden results: %+v", hidden)
	}
	// How many it hid may change from run to run with the checks; the finding stays the same.
	if hidden.Fingerprint != normal(planSuppressedGap("infra/plan.json", 1)).Fingerprint || hidden.Fingerprint == plain.Fingerprint {
		t.Error("the finding for hidden results is not one finding for a plan")
	}

	module, file := logRule{verdict: logModuleGap}, logRule{verdict: logFileGap, gap: gapSecretUnread}
	tree := logRule{verdict: logTreeGap, gap: gapCheckError, what: "검사 규칙이 오류를 냈어요."}
	for _, c := range []struct {
		rule logRule
		id   string
		what string
	}{{module, gapTerraformModule, "모듈"}, {file, gapIaCUnparsed, "해석하지 못했어요"}, {tree, gapCheckError, "검사 규칙이 오류를 냈어요."}} {
		f := normal(planPartGap("infra/prod.tfplan", c.rule))
		if f.Kind != core.KindGap || f.Check != checks.IaCMisconfig.ID || f.ID != c.id || f.Location.Path != "infra/prod.tfplan" || !strings.Contains(f.Description, c.what) || f.Anchor != "plan" {
			t.Errorf("a part of a plan (%s): %+v", c.id, f)
		}
	}
}

// plansTree makes a tree with plans of every sort and returns the state of a run over it in which the
// stand-in is called instead of Trivy.
func plansTree(t *testing.T, cfg string, answers map[string]string) (s *scan, dir string, files map[string]string) {
	t.Helper()
	root := t.TempDir()
	files = map[string]string{
		"infra/a/prod.tfplan":   savedPlanOf(t, map[string]string{"main.tf": publicBucket("saved")}),
		"infra/b/plan.json":     writtenPlan("written"),
		"infra/c/shown.tfplan":  writtenPlan("shown"),
		"infra/d/broken.tfplan": "encrypted, or damaged",
		"infra/e/huge.tfplan": string(archiveWith(t, map[string]string{
			"tfplan": "", "tfconfig/m-/main.tf": fmt.Sprintf("size:%d", maxPlanCode+1),
		})),
	}
	for rel, content := range files {
		ptest.WriteFile(t, root, rel, content)
	}
	ptest.WriteFile(t, root, "infra/data.json", `{"Resources":{}}`)
	s, dir = fakeScan(t, root, answers)
	if cfg != "" {
		honoring := newScan(t, root, cfg)
		s.env.Config, s.honor = honoring.env.Config, honoring.env.HonorSuppressions()
	}
	inv, err := takeInventory(context.Background(), s.env)
	if err != nil {
		t.Fatal(err)
	}
	s.inv = inv
	return s, dir, files
}

// canaryAnswers are the answers of the stand-in to the runs over the planted plans.
func canaryAnswers(t *testing.T) map[string]string {
	t.Helper()
	answers := map[string]string{}
	for kind, name := range map[planKind]string{planSnapshot: "canary-snapshot", planJSON: "canary-json"} {
		log, results := goodCanary(kind)
		answers[name+".log"] = string(logText(log...))
		answers[name+".json"] = reportJSON(t, results...)
	}
	return answers
}

func with(base map[string]string, more map[string]string) map[string]string {
	out := map[string]string{}
	for name, content := range base {
		out[name] = content
	}
	for name, content := range more {
		out[name] = content
	}
	return out
}

// planAnswers are answers to the runs over the three plans of plansTree that can be examined: 001 is the
// saved one, 002 the one written as JSON, 003 the one written as JSON under the name of a saved one.
func planAnswers(t *testing.T) map[string]string {
	t.Helper()
	on, read := string(logText(misconfigOn, parsingPlan)), string(logText(misconfigOn, parsingPlan, addedCode))
	return with(canaryAnswers(t), map[string]string{
		"plan-001.log": on, "plan-001.json": reportJSON(t, planReport(planSnapshot, map[string][]trivyx.Misconfiguration{
			"main.tf": {ownFailure("AWS-0086", "aws_s3_bucket.saved", 1, 4), ownSetting("AWS-0092", "aws_s3_bucket.saved", "main.tf", 3, 1, 4)},
		})...),
		"plan-002.log": read, "plan-002.json": reportJSON(t, planReport(planJSON, map[string][]trivyx.Misconfiguration{
			"main.tf": {ownFailure("AWS-0086", "aws_s3_bucket.written", 1, 4), ownSetting("AWS-0092", "aws_s3_bucket.written", "main.tf", 2, 1, 4)},
		})...),
		"plan-003.log": read, "plan-003.json": reportJSON(t, planReport(planJSON, map[string][]trivyx.Misconfiguration{
			"main.tf": {ownFailure("AWS-0086", "aws_s3_bucket.shown", 1, 4)},
		})...),
	})
}

// gapsOf lists the gaps recorded as "id path".
func gapsOf(s *scan) []string {
	var out []string
	for _, f := range s.res.Findings {
		if f.Kind == core.KindGap {
			out = append(out, f.ID+" "+f.Location.Path)
		}
	}
	sort.Strings(out)
	return out
}

func TestPlans(t *testing.T) {
	ctx := context.Background()
	unexamined := []string{gapPlanUnread + " infra/d/broken.tfplan", gapPlanUnread + " infra/e/huge.tfplan"}

	t.Run("each plan in a run of its own", func(t *testing.T) {
		s, dir, files := plansTree(t, "", planAnswers(t))
		scans, err := s.plans(ctx, filepath.Join(s.env.WorkDir, "cache"))
		if err != nil {
			t.Fatal(err)
		}
		mustEqual(t, gapsOf(s), unexamined)
		if len(scans) != 3 || s.res.Stats["plans"] != 5 || s.res.Stats["plansExamined"] != 3 {
			t.Fatalf("%d scans, stats %v", len(scans), s.res.Stats)
		}
		// The planted plans first, one for each form there is; then the plans in the order of their paths, each
		// with the scanner for its form and nothing else, over a folder that holds nothing else.
		calls := callsOf(t, dir)
		var answered []string
		for _, call := range calls {
			answer, _, _ := strings.Cut(call, " ")
			answered = append(answered, answer)
			if !strings.Contains(call, " --debug ") || !strings.Contains(call, " --skip-check-update ") || !strings.Contains(call, " --pkg-types os ") || !strings.Contains(call, " --scanners misconfig ") {
				t.Errorf("a run with other options: %s", call)
			}
		}
		mustEqual(t, answered, []string{"canary-snapshot", "canary-json", "plan-001", "plan-002", "plan-003"})
		// What was planted for each form: the plan, in a folder of its own, and beside that folder what must
		// not be read. The plan asks for the file beside by the path it has on this machine.
		for i, kind := range []planKind{planSnapshot, planJSON} {
			dir := filepath.Join(s.env.WorkDir, "canary", "plan-"+planScanner[kind])
			var planted []string
			err := filepath.WalkDir(dir, func(file string, d os.DirEntry, err error) error {
				if err == nil && !d.IsDir() {
					rel, _ := filepath.Rel(dir, file)
					planted = append(planted, filepath.ToSlash(rel))
				}
				return err
			})
			if err != nil {
				t.Fatal(err)
			}
			onDisk := filepath.ToSlash(filepath.Join(dir, "outside", "only-on-disk.txt"))
			want, wantFiles, file, scanner := "", []string{"in/plan.tfplan", "outside/main.tf", "outside/only-on-disk.txt"}, planName[kind], planScanner[kind]
			if kind == planSnapshot {
				want, err = canarySavedPlan(onDisk)
			} else {
				// The code secgate writes of the planted plan, and beside it a file with a comment in effect.
				wantFiles, file, scanner = []string{"in/armed.tf", "in/main.tf", "outside/only-on-disk.txt"}, planCodeFile, typeTerraform
				var doc []byte
				if doc, err = canaryPlanDocument(onDisk); err == nil {
					written, unfit := planCode(doc)
					if unfit != "" {
						t.Fatal(unfit)
					}
					want = string(written.code)
				}
			}
			if err != nil {
				t.Fatal(err)
			}
			mustEqual(t, planted, wantFiles)
			if got, err := os.ReadFile(filepath.Join(dir, "in", file)); err != nil || string(got) != want {
				t.Errorf("form %d: the planted plan is not the one that asks for %s: %v", kind, onDisk, err)
			}
			if !strings.Contains(calls[i], " --misconfig-scanners "+scanner+" ") || !strings.HasSuffix(calls[i], " "+filepath.Join(dir, "in")) {
				t.Errorf("the run over the planted plan of form %d: %s", kind, calls[i])
			}
		}
		for i, want := range []struct{ scanner, file, from string }{
			{"terraformplan-snapshot", "plan.tfplan", "infra/a/prod.tfplan"},
			// A plan written as JSON is examined as the code secgate writes of it, which is gone after the run.
			{"terraform", "", "infra/b/plan.json"},
			{"terraform", "", "infra/c/shown.tfplan"},
		} {
			call := calls[2+i]
			folder := filepath.Join(s.env.WorkDir, "plans", fmt.Sprintf("%03d", i+1))
			if !strings.Contains(call, " --misconfig-scanners "+want.scanner+" ") || !strings.HasSuffix(call, " "+folder) {
				t.Errorf("the run over %s: %s", want.from, call)
			}
			entries, err := os.ReadDir(folder)
			if want.file == "" {
				if err != nil || len(entries) != 0 || scans[i].run.code == nil || len(scans[i].run.code.spans) == 0 {
					t.Errorf("the folder %s is examined in: %v, %v", want.from, entries, err)
				}
			} else if err != nil || len(entries) != 1 || entries[0].Name() != want.file {
				t.Errorf("the folder %s is examined in: %v, %v", want.from, entries, err)
				continue
			}
			if want.file != "" {
				if handed, err := os.ReadFile(filepath.Join(folder, want.file)); err != nil || string(handed) != files[want.from] {
					t.Errorf("what Trivy was handed for %s is not that file: %v", want.from, err)
				}
			}
			if scans[i].run.planPath != want.from || scans[i].run.target != folder || scans[i].run.root != folder || scans[i].run.sub != "" || scans[i].run.planted || len(scans[i].run.plain) != 0 {
				t.Errorf("the run over %s: %+v", want.from, scans[i].run)
			}
		}

		// What failed is reported at the plan it failed in — the same file names in three plans, and three
		// places — with the resource, and without a line.
		s.addMisconfigurations(scans)
		// A resource of the code written of a plan is named by its address in the plan.
		anchor, writtenAt := "plan|"+core.AnchorOf("main.tf")+"|aws_s3_bucket.", func(name string) string {
			return "plan|aws_s3_bucket." + name + "|aws_s3_bucket." + name
		}
		mustFind(t, s,
			gapPlanUnread+" @ infra/d/broken.tfplan:0 () ", gapPlanUnread+" @ infra/e/huge.tfplan:0 () ",
			"AWS-0086 @ infra/a/prod.tfplan:0 (aws_s3_bucket.saved) "+anchor+"saved",
			"AWS-0092 @ infra/a/prod.tfplan:0 (aws_s3_bucket.saved) "+anchor+"saved",
			"AWS-0086 @ infra/b/plan.json:0 (aws_s3_bucket.written) "+writtenAt("written"),
			"AWS-0092 @ infra/b/plan.json:0 (aws_s3_bucket.written) "+writtenAt("written"),
			"AWS-0086 @ infra/c/shown.tfplan:0 (aws_s3_bucket.shown) "+writtenAt("shown"),
		)
		for _, f := range s.res.Findings {
			if f.Kind == core.KindGap {
				continue
			}
			if f.Check != checks.IaCMisconfig.ID || f.Kind != core.KindIaC || f.Location.EndLine != 0 || !strings.Contains(f.Evidence, "plan") {
				t.Errorf("finding %+v", f)
			}
			if saved := f.Location.Path == "infra/a/prod.tfplan"; saved != strings.Contains(f.Evidence, "main.tf") {
				t.Errorf("the evidence of %s at %s: %s", f.ID, f.Location.Path, f.Evidence)
			}
		}
		// A plan is one file, whatever Trivy makes of it; the checks are counted as they are.
		if s.res.Stats["configFiles"] != 3 || s.res.Stats["configChecksPassed"] != 3*52 || s.res.Stats["configChecksFailed"] != 5 || s.dropped != 0 {
			t.Errorf("stats %v, dropped %d", s.res.Stats, s.dropped)
		}
		if _, twice := s.res.Stats["configChecksSeenTwice"]; twice {
			t.Errorf("failures of plans are taken for one seen twice: %v", s.res.Stats)
		}
	})

	t.Run("a plan Trivy fails on is the only one not examined", func(t *testing.T) {
		for name, answer := range map[string]map[string]string{
			"it crashes":                   {"plan-002.log": "panic: runtime error: index out of range [1] with length 1\n\ngoroutine 1 [running]:\n", "plan-002.exit": "2", "plan-002.json": ""},
			"it gives up":                  {"plan-002.log": string(logText(misconfigOn, `FATAL	Fatal error	run error: fs scan error: scan error: unable to parse C:\work\plans\002\plan.json`)), "plan-002.exit": "1"},
			"it logs an error":             {"plan-002.log": string(logText(misconfigOn, parsingPlan, `ERROR	Unheard of	file_path="C:\work\x"`))},
			"it writes no log":             {"plan-002.log": ""},
			"it leaves no report":          {"plan-002.json": "{"},
			"it reports on something else": {"plan-002.json": ""},
		} {
			answers := with(planAnswers(t), answer)
			if name == "it reports on something else" {
				answers["plan-002.json"] = reportJSON(t, dockerResult)
			}
			s, dir, _ := plansTree(t, "", answers)
			scans, err := s.plans(ctx, filepath.Join(s.env.WorkDir, "cache"))
			if err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			mustEqual(t, gapsOf(s), append([]string{gapPlanUnread + " infra/b/plan.json"}, unexamined...))
			if len(scans) != 2 || scans[0].run.planPath != "infra/a/prod.tfplan" || scans[1].run.planPath != "infra/c/shown.tfplan" || len(callsOf(t, dir)) != 5 {
				t.Errorf("%s: %d scans, calls %v", name, len(scans), callsOf(t, dir))
			}
			if s.res.Stats["plans"] != 5 || s.res.Stats["plansExamined"] != 2 {
				t.Errorf("%s: stats %v", name, s.res.Stats)
			}
			for _, f := range s.res.Findings {
				if f.Location.Path != "infra/b/plan.json" {
					continue
				}
				// What the run said goes into the finding without the paths of the machine.
				if strings.Contains(f.Description, `C:\work`) || strings.Contains(f.Description, "plan-002") || !strings.Contains(f.Description, "검사하다가 실패했거나") {
					t.Errorf("%s: %s", name, f.Description)
				}
				if name == "it crashes" && !strings.Contains(f.Description, "종료 코드 2") {
					t.Errorf("%s: %s", name, f.Description)
				}
			}
		}
	})

	t.Run("a plan Trivy says nothing about", func(t *testing.T) {
		s, _, _ := plansTree(t, "", with(planAnswers(t), map[string]string{"plan-001.json": reportJSON(t)}))
		scans, err := s.plans(ctx, filepath.Join(s.env.WorkDir, "cache"))
		if err != nil {
			t.Fatal(err)
		}
		mustEqual(t, gapsOf(s), append([]string{gapPlanUnread + " infra/a/prod.tfplan"}, unexamined...))
		if len(scans) != 2 {
			t.Errorf("%d scans", len(scans))
		}
		for _, f := range s.res.Findings {
			if f.Location.Path == "infra/a/prod.tfplan" && !strings.Contains(f.Description, "아무 결과도 내지 않았") {
				t.Errorf("the reason: %s", f.Description)
			}
		}
		// A plan that makes nothing is listed all the same, and that is enough.
		s, _, _ = plansTree(t, "", with(planAnswers(t), map[string]string{"plan-001.json": reportJSON(t, planReport(planSnapshot, nil)...)}))
		if scans, err = s.plans(ctx, filepath.Join(s.env.WorkDir, "cache")); err != nil || len(scans) != 3 {
			t.Fatalf("%d scans, %v", len(scans), err)
		}
		mustEqual(t, gapsOf(s), unexamined)
	})

	t.Run("a part of a plan that was not examined", func(t *testing.T) {
		s, _, _ := plansTree(t, "", with(planAnswers(t), map[string]string{
			"plan-001.log": string(logText(misconfigOn, parsingPlan, planParseError, planParseError, planModuleError)),
			"plan-003.log": string(logText(misconfigOn, parsingPlan, addedCode, planCodeError, planCodeError)),
		}))
		scans, err := s.plans(ctx, filepath.Join(s.env.WorkDir, "cache"))
		if err != nil || len(scans) != 2 {
			t.Fatalf("%d scans, %v", len(scans), err)
		}
		// A part of a saved plan is reported as that part; the code secgate wrote of a plan written as JSON is
		// sound, so a part of it left out leaves the plan as a whole not examined.
		mustEqual(t, gapsOf(s), append([]string{
			gapIaCUnparsed + " infra/a/prod.tfplan", gapPlanUnread + " infra/c/shown.tfplan",
		}, append(unexamined, gapTerraformModule+" infra/a/prod.tfplan")...))
	})

	t.Run("comments that hide results", func(t *testing.T) {
		hiding := with(planAnswers(t), map[string]string{
			"plan-001.log": string(logText(misconfigOn, parsingPlan, ignoredInPlan, ignoredInPlan, ignoredInPlan)),
			"plan-002.log": string(logText(misconfigOn, parsingPlan, addedCode, ignoredInPlan)),
		})
		s, _, _ := plansTree(t, "", hiding)
		scans, err := s.plans(ctx, filepath.Join(s.env.WorkDir, "cache"))
		if err != nil || len(scans) != 2 {
			t.Fatalf("%d scans, %v", len(scans), err)
		}
		// Reported for the saved plan; what it shows otherwise still counts. The code written of a plan holds
		// no comment: one in effect there means the run cannot be trusted, and the plan is not examined.
		mustEqual(t, gapsOf(s), append([]string{gapPlanSuppressed + " infra/a/prod.tfplan", gapPlanUnread + " infra/b/plan.json"}, unexamined...))
		for _, f := range s.res.Findings {
			if f.ID == gapPlanSuppressed && (f.Location.Path == "infra/a/prod.tfplan") != strings.Contains(f.Title, "3건") {
				t.Errorf("how many were hidden in %s: %s", f.Location.Path, f.Title)
			}
		}
		if _, counted := s.res.Stats["planIgnoreComments"]; counted || len(s.res.Notes) != 0 {
			t.Errorf("stats %v, notes %v", s.res.Stats, s.res.Notes)
		}

		// Taken at their word when the configuration says so, and said.
		s, _, _ = plansTree(t, "version: 1\npolicy:\n  suppressions: honor\n", hiding)
		if scans, err = s.plans(ctx, filepath.Join(s.env.WorkDir, "cache")); err != nil || len(scans) != 2 {
			t.Fatalf("%d scans, %v", len(scans), err)
		}
		mustEqual(t, gapsOf(s), append([]string{gapPlanUnread + " infra/b/plan.json"}, unexamined...))
		if s.res.Stats["planIgnoreComments"] != 3 || len(s.res.Notes) != 1 || !strings.Contains(s.res.Notes[0], "plan 1개") || !strings.Contains(s.res.Notes[0], "3건") {
			t.Errorf("stats %v, notes %v", s.res.Stats, s.res.Notes)
		}
	})

	t.Run("a planted plan that is not reported as planted", func(t *testing.T) {
		for _, form := range []string{"snapshot", "json"} {
			s, dir, _ := plansTree(t, "", with(planAnswers(t), map[string]string{"canary-" + form + ".json": reportJSON(t)}))
			scans, err := s.plans(ctx, filepath.Join(s.env.WorkDir, "cache"))
			if err == nil || !strings.Contains(err.Error(), "시험용으로 심어 둔 것") || len(scans) != 0 {
				t.Errorf("%s: %v", form, err)
			}
			// No plan of the tree is run after it.
			for _, call := range callsOf(t, dir) {
				if strings.HasPrefix(call, "plan-") {
					t.Errorf("%s: a plan was examined all the same: %s", form, call)
				}
			}
		}
		// A planted plan with a comment in effect that Trivy does not log: every plan could hide what it likes.
		log, results := goodCanary(planSnapshot)
		s, _, _ := plansTree(t, "", with(planAnswers(t), map[string]string{"canary-snapshot.log": string(logText(log[:3]...)), "canary-snapshot.json": reportJSON(t, results...)}))
		if _, err := s.plans(ctx, filepath.Join(s.env.WorkDir, "cache")); err == nil || !strings.Contains(err.Error(), "로그가 남지 않음") {
			t.Errorf("a comment that is not logged: %v", err)
		}
	})

	t.Run("only the forms there are", func(t *testing.T) {
		root := t.TempDir()
		ptest.WriteFile(t, root, "plan.json", writtenPlan("only"))
		s, dir := fakeScan(t, root, with(canaryAnswers(t), map[string]string{
			"plan-001.log": string(logText(misconfigOn, parsingPlan, addedCode)), "plan-001.json": reportJSON(t, planReport(planJSON, nil)...),
		}))
		inv, err := takeInventory(ctx, s.env)
		if err != nil {
			t.Fatal(err)
		}
		s.inv = inv
		scans, err := s.plans(ctx, filepath.Join(s.env.WorkDir, "cache"))
		if err != nil || len(scans) != 1 {
			t.Fatalf("%d scans, %v", len(scans), err)
		}
		calls := callsOf(t, dir)
		if len(calls) != 2 || !strings.HasPrefix(calls[0], "canary-json ") || !strings.HasPrefix(calls[1], "plan-001 ") {
			t.Errorf("calls:\n%s", strings.Join(calls, "\n"))
		}

		// No plan, no run; and plans that cannot be examined are reported without one.
		s, dir = fakeScan(t, t.TempDir(), nil)
		if scans, err := s.plans(ctx, "cache"); err != nil || scans != nil || len(callsOf(t, dir)) != 0 || len(s.res.Stats) != 0 {
			t.Errorf("a tree without plans: %v, %v, stats %v", scans, err, s.res.Stats)
		}
		root = t.TempDir()
		ptest.WriteFile(t, root, "broken.tfplan", "x")
		s, dir = fakeScan(t, root, nil)
		if s.inv, err = takeInventory(ctx, s.env); err != nil {
			t.Fatal(err)
		}
		if scans, err := s.plans(ctx, "cache"); err != nil || len(scans) != 0 || len(callsOf(t, dir)) != 0 {
			t.Errorf("a tree with a plan that cannot be read: %v, %v, calls %v", scans, err, callsOf(t, dir))
		}
		mustEqual(t, gapsOf(s), []string{gapPlanUnread + " broken.tfplan"})
		if s.res.Stats["plans"] != 1 || s.res.Stats["plansExamined"] != 0 {
			t.Errorf("stats %v", s.res.Stats)
		}
	})

	t.Run("the code of a plan written as JSON", func(t *testing.T) {
		// Trivy does not say it read the written code to its end.
		s, _, _ := plansTree(t, "", with(planAnswers(t), map[string]string{"plan-002.log": string(logText(misconfigOn, parsingPlan))}))
		scans, err := s.plans(ctx, filepath.Join(s.env.WorkDir, "cache"))
		if err != nil || len(scans) != 2 {
			t.Fatalf("%d scans, %v", len(scans), err)
		}
		mustEqual(t, gapsOf(s), append([]string{gapPlanUnread + " infra/b/plan.json"}, unexamined...))

		// A plan secgate cannot write as code is reported with the reason, and Trivy is not run for it; one that
		// leaves no resource behind is examined without a run.
		root := t.TempDir()
		ptest.WriteFile(t, root, "a/plan.json", `{"format_version":"1.2","terraform_version":"1.9.0","resource_changes":[{"address":"aws_x.a","mode":"other","type":"aws_x","name":"a","change":{"after":{}}}]}`)
		ptest.WriteFile(t, root, "b/plan.json", `{"format_version":"1.2","terraform_version":"1.9.0","resource_changes":[{"address":"aws_x.b","mode":"managed","type":"aws_x","name":"b","change":{"actions":["delete"],"after":null}}]}`)
		s, dir := fakeScan(t, root, canaryAnswers(t))
		if s.inv, err = takeInventory(ctx, s.env); err != nil {
			t.Fatal(err)
		}
		if scans, err = s.plans(ctx, filepath.Join(s.env.WorkDir, "cache")); err != nil || len(scans) != 1 || scans[0].run.planPath != "b/plan.json" {
			t.Fatalf("%d scans, %v", len(scans), err)
		}
		mustEqual(t, gapsOf(s), []string{gapPlanUnread + " a/plan.json"})
		if calls := callsOf(t, dir); len(calls) != 1 || !strings.HasPrefix(calls[0], "canary-json ") {
			t.Errorf("calls:\n%s", strings.Join(calls, "\n"))
		}
		for _, f := range s.res.Findings {
			if !strings.Contains(f.Description, "옮겨 적을 수 없었어요") || !strings.Contains(f.Description, "1번째 자원") {
				t.Errorf("the reason: %s", f.Description)
			}
		}
		if s.res.Stats["plans"] != 2 || s.res.Stats["plansExamined"] != 1 {
			t.Errorf("stats %v", s.res.Stats)
		}
	})

	t.Run("a scan that was stopped", func(t *testing.T) {
		s, dir, _ := plansTree(t, "", planAnswers(t))
		stopped, cancel := context.WithCancel(ctx)
		cancel()
		if _, err := s.plans(stopped, filepath.Join(s.env.WorkDir, "cache")); err == nil {
			t.Error("a scan that was stopped goes on")
		}
		for _, f := range s.res.Findings {
			if f.ID == gapPlanUnread && f.Location.Path != "infra/d/broken.tfplan" && f.Location.Path != "infra/e/huge.tfplan" {
				t.Errorf("a plan is reported as the reason: %s", f.Location.Path)
			}
		}
		if len(callsOf(t, dir)) != 0 {
			t.Errorf("calls %v", callsOf(t, dir))
		}
	})
}

// A plan Trivy does not get done with in its time is that plan's failure. A scan whose own time is up ends.
func TestScanPlanLimit(t *testing.T) {
	ctx := context.Background()
	slow := map[string]string{"plan-001.sleep": "20000"}
	s, _, _ := plansTree(t, "", with(planAnswers(t), slow))
	budget := int64(maxMirrorCopy)
	plan := s.inv.plans[0]
	started := time.Now()
	sc, why, detail, err := s.scanPlan(ctx, filepath.Join(s.env.WorkDir, "cache"), 1, plan, &budget, 1500*time.Millisecond)
	if err != nil || sc != nil || why != planFailed || detail == "" {
		t.Errorf("a plan that takes too long: %v, %d, %q, %v", sc, why, detail, err)
	}
	if took := time.Since(started); took > 15*time.Second {
		t.Errorf("the run was not stopped: it took %s", took)
	}
	if strings.Contains(detail, "plan-001") {
		t.Errorf("the reason names the run: %s", detail)
	}

	s, _, _ = plansTree(t, "", with(planAnswers(t), slow))
	short, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
	defer cancel()
	if sc, why, _, err := s.scanPlan(short, filepath.Join(s.env.WorkDir, "cache"), 1, plan, &budget, time.Minute); err == nil || sc != nil || why != planFit {
		t.Errorf("a scan whose time is up: %v, %d, %v", sc, why, err)
	}

	// In time: the scan, and what it is of.
	s, _, _ = plansTree(t, "", planAnswers(t))
	sc, why, detail, err = s.scanPlan(ctx, filepath.Join(s.env.WorkDir, "cache"), 1, plan, &budget, time.Minute)
	if err != nil || sc == nil || why != planFit || detail != "" || sc.run.plan != planSnapshot || sc.run.name != "plan-001" {
		t.Errorf("a plan in its time: %+v, %d, %q, %v", sc, why, detail, err)
	}
	// A plan that cannot be put in place: no run, and the reason.
	s, dir, _ := plansTree(t, "", planAnswers(t))
	gone := planFile{path: "infra/gone.tfplan", kind: planSnapshot}
	if sc, why, _, err := s.scanPlan(ctx, filepath.Join(s.env.WorkDir, "cache"), 7, gone, &budget, time.Minute); err != nil || sc != nil || why != planNotCopied || len(callsOf(t, dir)) != 0 {
		t.Errorf("a plan that is gone: %v, %d, %v, calls %v", sc, why, err, callsOf(t, dir))
	}
	empty := int64(0)
	readOnly := filepath.Join(s.env.Root, "infra", "a", "prod.tfplan")
	if err := os.Chmod(readOnly, 0o400); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(readOnly, 0o600) })
	if sc, why, _, err := s.scanPlan(ctx, filepath.Join(s.env.WorkDir, "cache"), 8, plan, &empty, time.Minute); err != nil || sc != nil || why != planNotCopied {
		t.Errorf("a plan there is no room to copy: %v, %d, %v", sc, why, err)
	}
}

func TestInventoryListsPlans(t *testing.T) {
	root := t.TempDir()
	saved := savedPlanOf(t, map[string]string{"main.tf": publicBucket("b")})
	written := writtenPlan("b")
	for rel, content := range map[string]string{
		"infra/prod.tfplan":         saved,
		"infra/tfplan":              saved,
		"infra/UPPER.TFPLAN":        saved,
		"infra/plan.json":           written,
		"infra/Caps.JSON":           written,
		"infra/written.tfplan":      written,
		"infra/broken.tfplan":       "encrypted, or damaged",
		"infra/empty.tfplan":        "",
		"infra/huge.tfplan":         string(archiveWith(t, map[string]string{"tfplan": fmt.Sprintf("size:%d", maxPlanCode+1)})),
		"dev/plan.json":             written,
		"dev/proc/tfplan":           saved,
		"build/Dockerfile.tfplan":   "FROM scratch\n",
		"build/Dockerfile.x.tfplan": saved,
		// Not plans.
		"infra/data.json":     `{"Resources":{}}`,
		"infra/half.json":     `{"terraform_version":"1.9.0"}`,
		"infra/plan.json.bak": written,
		"infra/plan.zip":      saved,
		"infra/main.tf":       "resource \"aws_s3_bucket\" \"b\" {}\n",
		"package-lock.json":   `{"name":"x","lockfileVersion":3,"packages":{}}`,
		// Not the project's, or taken out of the examination.
		"node_modules/x/plan.json":  written,
		".terraform/plan.tfplan":    saved,
		"legacy/old.tfplan":         saved,
		"legacy/deep/plan.json":     written,
		"legacy/deep/broken.tfplan": "x",
	} {
		ptest.WriteFile(t, root, rel, content)
	}
	s := newScan(t, root, "version: 1\nexclude: [\"legacy/**\"]\n")
	inv, err := takeInventory(context.Background(), s.env)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, p := range inv.plans {
		got = append(got, fmt.Sprintf("%s kind=%d unfit=%d", p.path, p.kind, p.unfit))
	}
	mustEqual(t, got, []string{
		fmt.Sprintf("build/Dockerfile.x.tfplan kind=%d unfit=0", planSnapshot),
		fmt.Sprintf("dev/plan.json kind=%d unfit=0", planJSON),
		fmt.Sprintf("dev/proc/tfplan kind=%d unfit=0", planSnapshot),
		fmt.Sprintf("infra/Caps.JSON kind=%d unfit=0", planJSON),
		fmt.Sprintf("infra/UPPER.TFPLAN kind=%d unfit=0", planSnapshot),
		fmt.Sprintf("infra/broken.tfplan kind=0 unfit=%d", planUnreadable),
		fmt.Sprintf("infra/empty.tfplan kind=0 unfit=%d", planUnreadable),
		fmt.Sprintf("infra/huge.tfplan kind=%d unfit=%d", planSnapshot, planTooLarge),
		fmt.Sprintf("infra/plan.json kind=%d unfit=0", planJSON),
		fmt.Sprintf("infra/prod.tfplan kind=%d unfit=0", planSnapshot),
		fmt.Sprintf("infra/tfplan kind=%d unfit=0", planSnapshot),
		fmt.Sprintf("infra/written.tfplan kind=%d unfit=0", planJSON),
	})
	// A build file by its name that is no plan stays a build file, and a saved plan is no input of the scan
	// of the tree: it is not in the copy, and no comment is counted in it.
	if !contains(inv.dockerfiles, "build/Dockerfile.tfplan") || !contains(inv.dockerfiles, "build/Dockerfile.x.tfplan") {
		t.Errorf("build files: %v", inv.dockerfiles)
	}
	for _, rel := range inv.inputs {
		if strings.HasSuffix(strings.ToLower(rel), "tfplan") && !strings.Contains(rel, "Dockerfile") {
			t.Errorf("%s is an input of the scan of the tree", rel)
		}
	}
	if !contains(inv.inputs, "infra/plan.json") || !contains(inv.inputs, "infra/data.json") {
		t.Errorf("inputs: %v", inv.inputs)
	}
	if len(inv.unreadable) != 0 {
		t.Errorf("unreadable: %v", inv.unreadable)
	}
}
