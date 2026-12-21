package trivy

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"github.com/seraphicness/secgate/internal/core"
	"github.com/seraphicness/secgate/internal/providers/ptest"
)

// The trees of this file hold Terraform plans, and are examined by the pinned Trivy through the engine
// (SECGATE_INTEGRATION=1): what is reported for a plan and where, what becomes of a plan Trivy cannot read, and
// that nothing of the machine is read for one.

// made is a bucket a plan written as JSON says will be made: after is what it will be, and refers names, for
// a setting whose value is not known yet, what the plan says it refers to.
type made struct {
	name   string
	after  map[string]any
	refers map[string]string
}

// openMade is a bucket anybody can read.
func openMade(name string) made {
	return made{name: name, after: map[string]any{"acl": "public-read", "bucket": strings.ReplaceAll(name, "_", "-")}}
}

// asked is a bucket whose access the plan says refers to something.
func asked(name, refersTo string) made {
	return made{name: name, after: map[string]any{"bucket": strings.ReplaceAll(name, "_", "-")}, refers: map[string]string{"acl": refersTo}}
}

// writtenPlanOf is a plan written as JSON — what "terraform show -json" writes for a saved plan — that makes
// the buckets given.
func writtenPlanOf(t *testing.T, buckets ...made) string {
	t.Helper()
	var resources, changes, configured []map[string]any
	for _, b := range buckets {
		head := func() map[string]any {
			return map[string]any{"address": "aws_s3_bucket." + b.name, "mode": "managed", "type": "aws_s3_bucket", "name": b.name}
		}
		resources = append(resources, head())
		change := head()
		change["change"] = map[string]any{"actions": []string{"create"}, "after": b.after}
		changes = append(changes, change)
		if len(b.refers) == 0 {
			continue
		}
		expressions := make(map[string]any)
		for setting, to := range b.refers {
			expressions[setting] = map[string]any{"references": []string{to}}
		}
		resource := head()
		resource["expressions"] = expressions
		configured = append(configured, resource)
	}
	data, err := json.MarshalIndent(map[string]any{
		"format_version":    "1.2",
		"terraform_version": "1.9.0",
		"planned_values":    map[string]any{"root_module": map[string]any{"resources": resources}},
		"resource_changes":  changes,
		"configuration":     map[string]any{"root_module": map[string]any{"resources": configured}},
	}, "", " ")
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// planWithChild is a plan written as JSON with a bucket of the root module and one of a module, the way
// Terraform writes the resources of a module into such a plan.
const planWithChild = `{
 "format_version": "1.2", "terraform_version": "1.9.0",
 "planned_values": {"root_module": {
  "resources": [{"address": "aws_s3_bucket.top", "mode": "managed", "type": "aws_s3_bucket", "name": "top"}],
  "child_modules": [{"address": "module.net", "resources": [
   {"address": "module.net.aws_s3_bucket.inner", "mode": "managed", "type": "aws_s3_bucket", "name": "inner"}]}]}},
 "resource_changes": [
  {"address": "aws_s3_bucket.top", "mode": "managed", "type": "aws_s3_bucket", "name": "top",
   "change": {"actions": ["create"], "after": {"acl": "public-read", "bucket": "top"}}},
  {"address": "module.net.aws_s3_bucket.inner", "module_address": "module.net", "mode": "managed", "type": "aws_s3_bucket", "name": "inner",
   "change": {"actions": ["create"], "after": {"acl": "public-read", "bucket": "inner"}}}],
 "configuration": {"root_module": {"module_calls": {"net": {"source": "./modules/net"}}}}
}
`

// rootOnly is the list of modules of a saved plan whose code is the root module alone.
const rootOnly = `[{"Key":"","Source":"","Dir":"."}]`

// madeFindings lists what is reported for an open bucket a plan makes: at the plan, which has no lines.
func madeFindings(plan, resource string) []string {
	out := closedFindings(plan, resource)
	return append(out, fmt.Sprintf("iac.misconfig %s @ %s (%s)", canaryPublic, plan, resource))
}

// closedFindings lists what is reported for a bucket a plan makes that is not open to everybody.
func closedFindings(plan, resource string) []string {
	out := make([]string, 0, len(bucketChecks)+1)
	for _, id := range bucketChecks {
		out = append(out, fmt.Sprintf("iac.misconfig %s @ %s (%s)", id, plan, resource))
	}
	return out
}

// madeInModule lists what is reported for an open bucket in a module of a saved plan. Trivy names the block
// that uses the module for what fails on the bucket as a whole, and the bucket for what fails on its access.
func madeInModule(plan, module, resource string) []string {
	return append(closedFindings(plan, module), fmt.Sprintf("iac.misconfig %s @ %s (%s)", canaryPublic, plan, resource))
}

// planFindings returns the findings of a result at one plan that are not gaps.
func planFindings(res *core.Result, plan string) []core.Finding {
	var out []core.Finding
	for _, f := range res.Findings {
		if f.Location.Path == plan && f.Kind != core.KindGap {
			out = append(out, f)
		}
	}
	return out
}

// Every plan of a tree is examined, each by itself, and what fails in it is reported at the plan: whatever the
// file is called, wherever it lies, and whatever the files of the code inside it are called.
func TestPlansOfTheTree(t *testing.T) {
	ptest.Integration(t)
	registry := string(archiveWith(t, map[string]string{
		"tfplan":                 "",
		"tfconfig/modules.json":  `[{"Key":"","Source":"","Dir":"."},{"Key":"vpc","Source":"registry.terraform.io/terraform-aws-modules/vpc/aws","Version":"5.0.0","Dir":".terraform/modules/vpc"}]`,
		"tfconfig/m-/main.tf":    "module \"vpc\" {\n  source  = \"terraform-aws-modules/vpc/aws\"\n  version = \"5.0.0\"\n}\n" + openBucket("at_root"),
		"tfconfig/m-vpc/main.tf": openBucket("in_registry_module"),
	}))
	files := map[string]string{
		// A saved plan with a module, and beside it Terraform code in a file called what the plan's is.
		"infra/a/prod.tfplan": savedPlan(t, "modules/net"),
		"infra/a/main.tf":     openBucket("own"),
		// The module above the folder the plan was made in: it is in the plan, like any other.
		"infra/a/above.tfplan": savedPlan(t, "../../modules/net"),
		// Two plans written as JSON in one folder, which make a bucket of the same name.
		"infra/b/one.json": writtenPlanOf(t, openMade("same"), openMade("only_one")),
		"infra/b/two.json": writtenPlanOf(t, openMade("same"), openMade("only_two")),
		// Names by which Trivy would not take the file for what it is: JSON under the name of a saved plan,
		// and names in capital letters.
		"infra/c/shown.tfplan":    writtenPlanOf(t, openMade("shown")),
		"infra/c/CAPS.JSON":       writtenPlanOf(t, openMade("caps")),
		"infra/c/UPPER.TFPLAN":    savedPlanOf(t, map[string]string{"main.tf": openBucket("upper")}),
		"infra/c/named/tfplan":    savedPlanOf(t, map[string]string{"main.tf": openBucket("bare")}),
		"infra/d/escaped.json":    strings.Replace(writtenPlanOf(t, openMade("escaped")), `"terraform_version"`, `"terraform\u005fversion"`, 1),
		"infra/d/child.json":      planWithChild,
		"infra/e/registry.tfplan": registry,
		// In folders Trivy passes over when it scans a tree.
		"dev/plan.json":   writtenPlanOf(t, openMade("in_dev")),
		"sys/prod.tfplan": savedPlanOf(t, map[string]string{"main.tf": openBucket("in_sys")}),
		// No plans.
		"infra/data.json": `{"Resources":{}}`,
		"infra/half.json": `{"terraform_version":"1.9.0"}`,
		// Taken out of the examination, and not the project's.
		"legacy/old.tfplan":        savedPlanOf(t, map[string]string{"main.tf": openBucket("legacy")}),
		"legacy/plan.json":         writtenPlanOf(t, openMade("legacy_too")),
		"legacy/broken.tfplan":     "damaged",
		"node_modules/x/plan.json": writtenPlanOf(t, openMade("foreign")),
	}
	if escaped := files["infra/d/escaped.json"]; !strings.Contains(escaped, `"terraform\u005fversion"`) || strings.Contains(escaped, "terraform_version") {
		t.Fatal("the plan with an escaped name is not written with one")
	}
	res := ptest.Run(t, New(), tree(t, files), "version: 1\nexclude: [\"legacy/**\"]\n")
	show(t, res)

	mustList(t, res, joined(
		madeFindings("infra/a/prod.tfplan", "aws_s3_bucket.planned"),
		madeInModule("infra/a/prod.tfplan", "module.net", "aws_s3_bucket.planned_in_module"),
		bucketFindings("infra/a/main.tf", 1, "aws_s3_bucket.own"),
		madeFindings("infra/a/above.tfplan", "aws_s3_bucket.planned"),
		madeInModule("infra/a/above.tfplan", "module.net", "aws_s3_bucket.planned_in_module"),
		madeFindings("infra/b/one.json", "aws_s3_bucket.same"),
		madeFindings("infra/b/one.json", "aws_s3_bucket.only_one"),
		madeFindings("infra/b/two.json", "aws_s3_bucket.same"),
		madeFindings("infra/b/two.json", "aws_s3_bucket.only_two"),
		madeFindings("infra/c/shown.tfplan", "aws_s3_bucket.shown"),
		madeFindings("infra/c/CAPS.JSON", "aws_s3_bucket.caps"),
		madeFindings("infra/c/UPPER.TFPLAN", "aws_s3_bucket.upper"),
		madeFindings("infra/c/named/tfplan", "aws_s3_bucket.bare"),
		madeFindings("infra/d/escaped.json", "aws_s3_bucket.escaped"),
		madeFindings("infra/d/child.json", "aws_s3_bucket.top"),
		// The resource of a module is named by its address in the plan.
		madeFindings("infra/d/child.json", "module.net.aws_s3_bucket.inner"),
		madeFindings("infra/e/registry.tfplan", "aws_s3_bucket.at_root"),
		madeInModule("infra/e/registry.tfplan", "module.vpc", "aws_s3_bucket.in_registry_module"),
		madeFindings("dev/plan.json", "aws_s3_bucket.in_dev"),
		madeFindings("sys/prod.tfplan", "aws_s3_bucket.in_sys"),
	)...)
	mustCount(t, res, "plans", 13, "plansExamined", 13, "terraformLeftOut", "<nil>", "planIgnoreComments", "<nil>", "gaps", "<nil>")
	mustNotSay(t, res, "legacy", "foreign")

	// At the plan: no line, and what Trivy made of the plan only as a word to the reader.
	fingerprints := make(map[string]string)
	for _, f := range res.Findings {
		if other, twice := fingerprints[f.Fingerprint]; twice {
			t.Errorf("two findings are one: %s @ %s and %s", f.ID, f.Location.String(), other)
		}
		fingerprints[f.Fingerprint] = f.ID + " @ " + f.Location.String()
		if f.Location.Path == "infra/a/main.tf" {
			continue
		}
		if f.Kind != core.KindIaC || f.Location.Line != 0 || f.Location.EndLine != 0 {
			t.Errorf("%s @ %s: kind %s, lines %d to %d", f.ID, f.Location.String(), f.Kind, f.Location.Line, f.Location.EndLine)
		}
		saved := strings.HasSuffix(strings.ToLower(f.Location.Path), "tfplan") && f.Location.Path != "infra/c/shown.tfplan"
		switch {
		case !saved && f.Evidence != "plan 이 만들려는 자원 "+f.Location.Resource+" 에서 찾았어요":
			t.Errorf("%s @ %s: %s", f.ID, f.Location.String(), f.Evidence)
		case saved && (!strings.HasPrefix(f.Evidence, "plan 에 담긴 코드 ") || !strings.Contains(f.Evidence, "main.tf") || !strings.Contains(f.Evidence, "번째 줄")):
			t.Errorf("%s @ %s: %s", f.ID, f.Location.String(), f.Evidence)
		}
	}
	// The code of the module, by the path the plan gives it.
	for plan, file := range map[string]string{"infra/a/prod.tfplan": "modules/net/main.tf", "infra/a/above.tfplan": "../../modules/net/main.tf"} {
		for _, f := range ptest.Find(res, canaryPublic, plan+" (aws_s3_bucket.planned_in_module)") {
			if f.Evidence != "plan 에 담긴 코드 "+file+" 3번째 줄 에서 찾았어요" {
				t.Errorf("%s: %s", plan, f.Evidence)
			}
		}
	}
	// The same bucket in two plans is two findings, and so is the same check at the plan and at the file
	// beside it that is called what the plan's code is.
	if a, b := ptest.Find(res, canaryPublic, "infra/b/one.json (aws_s3_bucket.same)"), ptest.Find(res, canaryPublic, "infra/b/two.json (aws_s3_bucket.same)"); len(a) != 1 || len(b) != 1 || a[0].Fingerprint == b[0].Fingerprint {
		t.Errorf("the bucket of the same name in two plans: %d and %d findings", len(a), len(b))
	}
}

// A plan Trivy cannot read, or reads in part, is reported as that — that plan, and the part. Everything else
// is examined as ever: the other plans, and the other files of the tree.
func TestPlansThatAreNotExamined(t *testing.T) {
	ptest.Integration(t)
	// What a value of a plan written as JSON can go on as, once it has ended the text it is written into:
	// a comment that hides what follows, and a module from a folder beside.
	hushing := "line1\nEOF\n}\n#trivy:ignore:*\nresource \"aws_s3_bucket\" \"smuggled\" {\n  acl = \"public-read\"\n  x = <<EOF\nrest"
	leaving := "line1\nEOF\n}\nmodule \"away\" {\n  source = \"../../outside\"\n}\nresource \"aws_s3_bucket\" \"smuggled\" {\n  acl = \"public-read\"\n  x = <<EOF\nrest"
	carrier := func(bucket string) made {
		return made{name: "carrier", after: map[string]any{"acl": "private", "bucket": bucket}}
	}
	files := map[string]string{
		"ok/prod.tfplan": savedPlanOf(t, map[string]string{"main.tf": openBucket("fine")}),
		"ok/plan.json":   writtenPlanOf(t, openMade("fine_too")),
		"ok/main.tf":     openBucket("own"),
		"ok/Dockerfile":  plainImage,

		// Trivy gives up. secgate does not write the code of a plan that is not what Terraform writes.
		"bad/manifest.tfplan": string(archiveWith(t, map[string]string{"tfplan": "", "tfconfig/modules.json": "{not a list", "tfconfig/m-/main.tf": openBucket("x")})),
		"bad/mistyped.json":   `{"format_version":"1.2","terraform_version":"1.9.0","resource_changes":5}`,
		// Trivy says nothing: it finds no code, or does not take the file for a plan.
		"bad/empty.tfplan":   string(archiveWith(t, map[string]string{"tfplan": ""})),
		"bad/nocode.tfplan":  string(archiveWith(t, map[string]string{"tfplan": "", "tfconfig/modules.json": rootOnly})),
		"bad/overflow.json":  `{"format_version":"1.2","terraform_version":"1.9.0","n":1e999}`,
		"bad/cut.json":       `{"format_version":"1.2","terraform_version":"1.9.0","resource_changes":[`,
		"bad/trailing.json":  `{"format_version":"1.2","terraform_version":"1.9.0"} trailing`,
		"bad/damaged.tfplan": "encrypted, or damaged",

		// What made Trivy's own reader crash, or ask for a module from a folder beside, is no code in what
		// secgate writes: a reference without a dot, and a value that would end the text it is in.
		"odd/nodot.json": writtenPlanOf(t, asked("a", "nodot")),
		"odd/away.json":  writtenPlanOf(t, carrier(leaving)),

		// Read in part.
		"part/broken.tfplan":   savedPlanOf(t, map[string]string{"main.tf": openBucket("fine"), "broken.tf": "resource \"aws_s3_bucket\" {\n"}),
		"part/nomodule.tfplan": savedPlanOf(t, map[string]string{"main.tf": "module \"gone\" {\n  source = \"./missing\"\n}\n" + openBucket("at_root")}),
		"part/registrygone.tfplan": savedPlanOf(t, map[string]string{
			"main.tf": "module \"vpc\" {\n  source  = \"terraform-aws-modules/vpc/aws\"\n  version = \"5.0.0\"\n}\n" + openBucket("at_root"),
		}),
		"part/fetch.tfplan": savedPlanOf(t, map[string]string{"main.tf": fmt.Sprintf("module \"fetched\" {\n  source = %q\n}\n", canaryAddress) + openBucket("at_root")}),

		// Results hidden by a comment in the code of a saved plan; a value of a plan written as JSON that would
		// be such a comment stays a value.
		"hushed/prod.tfplan": savedPlanOf(t, map[string]string{"main.tf": "#trivy:ignore:*\n" + openBucket("hushed") + "\n" + openBucket("loud")}),
		"hushed/plan.json":   writtenPlanOf(t, carrier(hushing)),
	}
	root := tree(t, files)
	unread := func(plans ...string) []string {
		var out []string
		for _, plan := range plans {
			out = append(out, "iac.misconfig "+gapPlanUnread+" @ "+plan)
		}
		return out
	}
	want := joined(
		madeFindings("ok/prod.tfplan", "aws_s3_bucket.fine"),
		madeFindings("ok/plan.json", "aws_s3_bucket.fine_too"),
		bucketFindings("ok/main.tf", 1, "aws_s3_bucket.own"),
		imageFindings("ok/Dockerfile"),
		unread("bad/manifest.tfplan", "bad/mistyped.json", "bad/empty.tfplan", "bad/nocode.tfplan", "bad/overflow.json",
			"bad/cut.json", "bad/trailing.json", "bad/damaged.tfplan"),
		closedFindings("odd/nodot.json", "aws_s3_bucket.a"),
		// The bucket's name is the value with the dots of a path in it.
		closedFindings("odd/away.json", "aws_s3_bucket.carrier"),
		[]string{"iac.misconfig AWS-0320 @ odd/away.json (aws_s3_bucket.carrier)"},
		madeFindings("part/broken.tfplan", "aws_s3_bucket.fine"),
		[]string{"iac.misconfig " + gapIaCUnparsed + " @ part/broken.tfplan"},
		madeFindings("part/nomodule.tfplan", "aws_s3_bucket.at_root"),
		[]string{"iac.misconfig " + gapTerraformModule + " @ part/nomodule.tfplan"},
		madeFindings("part/registrygone.tfplan", "aws_s3_bucket.at_root"),
		[]string{"iac.misconfig " + gapTerraformModule + " @ part/registrygone.tfplan"},
		madeFindings("part/fetch.tfplan", "aws_s3_bucket.at_root"),
		[]string{"iac.misconfig " + gapTerraformModule + " @ part/fetch.tfplan"},
	)
	hushed := joined(
		madeFindings("hushed/prod.tfplan", "aws_s3_bucket.loud"),
		closedFindings("hushed/plan.json", "aws_s3_bucket.carrier"),
	)

	res := ptest.Run(t, New(), root, "")
	show(t, res)
	mustList(t, res, joined(want, hushed, []string{"iac.misconfig " + gapPlanSuppressed + " @ hushed/prod.tfplan"})...)
	// The plans whose run counts: those in order, those read in part or with results hidden, and the odd ones.
	mustCount(t, res, "plans", 18, "plansExamined", 10, "planIgnoreComments", "<nil>", "terraformLeftOut", "<nil>")
	// What the run that failed had to say goes into the finding without the folders of the machine — the tree,
	// the folder a plan is examined in — and nothing the plan holds goes into it at all. (A result is looked
	// through as JSON, in which a backslash is written twice.)
	mustNotSay(t, res, filepath.ToSlash(root), strings.ReplaceAll(filepath.FromSlash(root), `\`, `\\`),
		"aws_s3_bucket.smuggled", "aws_s3_bucket.hushed", "module.away", "goroutine", "plans/0", `plans\\0`)
	for _, f := range res.Findings {
		if f.ID != gapPlanUnread && f.ID != gapPlanSuppressed {
			continue
		}
		if f.Kind != core.KindGap || f.Severity != core.SeverityHigh || f.Location.Line != 0 || f.Description == "" || f.Remediation == "" {
			t.Errorf("%s @ %s: %+v", f.ID, f.Location.String(), f)
		}
	}
	for plan, says := range map[string]string{
		"bad/manifest.tfplan": "검사하다가 실패했거나",
		"bad/mistyped.json":   "자원 목록(resource_changes)이 목록이 아니에요",
		"bad/empty.tfplan":    "아무 결과도 내지 않았",
		"bad/nocode.tfplan":   "아무 결과도 내지 않았",
		"bad/overflow.json":   "항목(resource_changes, planned_values, configuration)이 하나도 없어요",
		"bad/cut.json":        "JSON 으로 읽을 수 없어요",
		"bad/trailing.json":   "JSON 으로 읽을 수 없어요",
	} {
		if f := ptest.MustFind(t, res, gapPlanUnread, plan); !strings.Contains(f.Description, says) {
			t.Errorf("%s: the reason does not say %q: %s", plan, says, f.Description)
		}
	}
	// Nine checks fail for an open bucket, and the comment hid each of them.
	if f := ptest.MustFind(t, res, gapPlanSuppressed, "hushed/prod.tfplan"); !strings.Contains(f.Title, "9건") {
		t.Errorf("hushed/prod.tfplan: %s", f.Title)
	}

	// With the comments taken at their word, what they hid is not reported, and that is said.
	honored := ptest.Run(t, New(), root, "version: 1\npolicy:\n  suppressions: honor\n")
	show(t, honored)
	mustList(t, honored, joined(want, hushed)...)
	mustCount(t, honored, "plans", 18, "plansExamined", 10, "planIgnoreComments", 9)
	mustNote(t, honored, "Terraform plan 1개 안의 \"trivy:ignore\"·\"tfsec:ignore\" 주석이 숨긴 결과 9건을 인정했어요 (policy.suppressions: honor). 그 결과는 나오지 않아요.")
}

// The code of a plan sees the files of the plan and nothing else: not the files beside the plan in the tree,
// not the plan itself, by no path. (planCanary proves the same on every run for a file beside the folder the
// plan is examined in; here it is the tree's own files that are asked for.)
func TestPlansSeeNothingOfTheDisk(t *testing.T) {
	ptest.Integration(t)
	root := t.TempDir()
	beside := filepath.ToSlash(filepath.Join(root, "infra", "beside.txt"))
	asks := map[string]string{
		"in_the_plan":  "main.tf",
		"beside":       "beside.txt",
		"above":        "../infra/beside.txt",
		"by_full_path": beside,
	}
	code := ""
	var buckets []made
	for _, name := range []string{"in_the_plan", "beside", "above", "by_full_path", "itself"} {
		file := asks[name]
		if name == "itself" {
			code += publicIfExists(name, "prod.tfplan") + publicIfExists(name+"_as_examined", planName[planSnapshot])
			buckets = append(buckets, asked(name, whenExists("plan.json")))
			continue
		}
		code += publicIfExists(name, file)
		buckets = append(buckets, asked(name, whenExists(file)))
	}
	ptest.WriteFile(t, root, "infra/beside.txt", "beside\n")
	ptest.WriteFile(t, root, "infra/prod.tfplan", savedPlanOf(t, map[string]string{"main.tf": code}))
	ptest.WriteFile(t, root, "infra/plan.json", writtenPlanOf(t, buckets...))
	res := ptest.Run(t, New(), root, "")
	show(t, res)

	var want []string
	for _, name := range []string{"beside", "above", "by_full_path", "itself"} {
		want = append(want, closedFindings("infra/prod.tfplan", "aws_s3_bucket."+name)...)
		want = append(want, closedFindings("infra/plan.json", "aws_s3_bucket."+name)...)
	}
	want = append(want, closedFindings("infra/prod.tfplan", "aws_s3_bucket.itself_as_examined")...)
	// The one file there is for a saved plan: the code itself. What a setting of a plan written as JSON refers
	// to is never code in what secgate writes, so nothing is asked there at all.
	want = append(want, madeFindings("infra/prod.tfplan", "aws_s3_bucket.in_the_plan")...)
	want = append(want, closedFindings("infra/plan.json", "aws_s3_bucket.in_the_plan")...)
	mustList(t, res, want...)
	mustCount(t, res, "plans", 2, "plansExamined", 2)
}
