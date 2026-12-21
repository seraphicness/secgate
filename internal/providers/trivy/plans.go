package trivy

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/seraphicness/secgate/internal/core"
	"github.com/seraphicness/secgate/internal/trivyx"
)

// Each Terraform plan of the tree is examined in a run of its own, over a folder that holds nothing else. What
// Trivy says about a plan cannot be used when it reads plans along with everything else (every point tried out
// with the pinned version, and read off its source):
//
//   - It turns a plan into Terraform code in memory and examines that. What it reports names the files of that
//     code — "main.tf", "modules/net/main.tf" — and not the plan. Read as paths of the tree, they point at
//     files that have nothing to do with the finding, or at none.
//   - The results of all plans of a scan are merged by those names: of two plans written as JSON, nothing says
//     which one a failure belongs to.
//   - One plan it cannot read ends the scan for everything: a saved plan with a damaged list of modules is a
//     fatal error, a JSON plan with a reference written in a way Trivy does not expect makes it crash.
//   - The code is made from a JSON plan as text, without escaping: a value can end the text it is written
//     into and go on as code — as a comment, for one, that hides findings.
//
// So the scans of the tree leave plans alone (misconfigScanners; read refuses a report that shows otherwise),
// and here each plan gets its own run: whatever that run names stands for the plan, and when the run fails,
// that plan was not examined and everything else still was.
//
// Nothing of the machine is read for a plan, whatever paths the plan gives for its modules and whatever files
// its code asks for: the code lies in a file system in memory that has no way to the disk (mapfs.New without
// an underlying root, in both scanners). planCanary proves that for each of the two forms, on every run in
// which a plan of that form is examined.

const (
	// maxPlanRuns bounds how many plans are examined: each costs a run of Trivy. The plans beyond are reported
	// as not examined.
	maxPlanRuns = 200
	// planTimeout is how long the run over one plan may take. Without it, one plan that Trivy does not get done
	// with would use up the time of the whole scan.
	planTimeout = 5 * time.Minute
)

// planScanner names the scanner of Trivy for each form of a plan, planResult the type its results have in a
// report, and planName the name the plan is given in the folder it is examined in — one by which Trivy takes
// it for that form.
var (
	planScanner = map[planKind]string{planSnapshot: "terraformplan-snapshot", planJSON: "terraformplan-json"}
	planResult  = map[planKind]string{planSnapshot: "terraformplan-snapshot", planJSON: "terraformplan"}
	planName    = map[planKind]string{planSnapshot: "plan.tfplan", planJSON: "plan.json"}
)

// isPlanResult reports whether a result of a report is about a plan.
func isPlanResult(result trivyx.Result) bool {
	return result.Class == trivyx.ClassConfig && (result.Type == planResult[planSnapshot] || result.Type == planResult[planJSON])
}

// misplaced says what is wrong with a report that holds results its run was not to produce: about a plan in a
// scan of the tree, or about anything but the plan in the run over one plan. ("" when nothing is.)
func misplaced(r trivyRun, report *trivyx.Report) string {
	if r.scanner != scannerMisconfig {
		return ""
	}
	for _, result := range report.Results {
		switch {
		case r.plan == 0 && isPlanResult(result):
			return "Terraform plan 을 읽지 않게 한 검사에서 Trivy 가 plan 을 읽었어요. 그렇게 나온 결과는 어느 파일의 것인지 가릴 수 없어서, 이 실행의 결과는 쓸 수 없어요"
		case r.plan != 0 && (result.Class != trivyx.ClassConfig || result.Type != planResult[r.plan]):
			return "Terraform plan 하나만 검사하게 한 실행에서 그 plan 이 아닌 것의 결과가 나왔어요"
		}
	}
	return ""
}

// plans examines the Terraform plans of the tree and returns the runs that count. A plan that is not examined
// is reported here, each with the reason.
func (s *scan) plans(ctx context.Context, cache string) ([]scanned, error) {
	if len(s.inv.plans) == 0 {
		return nil, nil
	}
	fit, left := choosePlans(s.inv.plans, maxPlanRuns)
	for _, p := range left {
		s.addGap(planGap(p.path, p.unfit, ""))
	}
	kinds := make(map[planKind]bool)
	for _, p := range fit {
		kinds[p.kind] = true
	}
	s.res.Stats["plans"] = len(s.inv.plans)
	for _, kind := range []planKind{planSnapshot, planJSON} {
		if kinds[kind] {
			if err := s.planCanary(ctx, cache, kind); err != nil {
				return nil, err
			}
		}
	}

	var scans []scanned
	budget := int64(maxMirrorCopy)
	hiding, hidden := 0, 0
	for i, p := range fit {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		sc, why, detail, err := s.scanPlan(ctx, cache, i+1, p, &budget, planTimeout)
		if err != nil {
			return nil, err
		}
		if why != planFit {
			s.addGap(planGap(p.path, why, detail))
			continue
		}
		if n := len(sc.out.ignored); n > 0 {
			hiding++
			hidden += n
			if !s.honor {
				// The comments in a plan cannot be put out of effect the way those in a file of the tree are
				// (mirror.go): what they hid stays hidden, and is reported as that.
				s.addGap(planSuppressedGap(p.path, n))
			}
		}
		scans = append(scans, *sc)
	}
	s.res.Stats["plansExamined"] = len(scans)
	if hidden > 0 && s.honor {
		s.res.Stats["planIgnoreComments"] = hidden
		s.res.Note("Terraform plan %d개 안의 \"trivy:ignore\"·\"tfsec:ignore\" 주석이 숨긴 결과 %d건을 인정했어요 (policy.suppressions: honor). 그 결과는 나오지 않아요.", hiding, hidden)
	}
	return scans, nil
}

// choosePlans splits the plans into those that are examined — no more than limit — and those that are not,
// each of which then says why (unfit).
func choosePlans(all []planFile, limit int) (fit, left []planFile) {
	for _, p := range all {
		switch {
		case p.unfit != planFit:
			left = append(left, p)
		case len(fit) >= limit:
			p.unfit = planTooMany
			left = append(left, p)
		default:
			fit = append(fit, p)
		}
	}
	return fit, left
}

// scanPlan examines one plan: the n-th, in a run that may take no longer than limit. why says why it could not
// be (planFit when it was), and detail what the run that failed had to say. An error is returned only for what
// ends the scan as a whole.
func (s *scan) scanPlan(ctx context.Context, cache string, n int, p planFile, budget *int64, limit time.Duration) (sc *scanned, why planUnfit, detail string, err error) {
	dir := filepath.Join(s.env.WorkDir, "plans", fmt.Sprintf("%03d", n))
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, planFit, "", err
	}
	if err := s.linkOrCopy(p.path, filepath.Join(dir, planName[p.kind]), budget); err != nil {
		return nil, planNotCopied, "", nil
	}
	r := trivyRun{
		name: fmt.Sprintf("plan-%03d", n), scanner: scannerMisconfig, target: dir, root: dir, cache: cache,
		flags: misconfigFlags(planScanner[p.kind]), plan: p.kind, planPath: p.path,
	}
	limited, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	out, err := s.trivy(limited, r)
	switch {
	case ctx.Err() != nil:
		// The scan as a whole was stopped, or ran out of time.
		return nil, planFit, "", ctx.Err()
	case err != nil:
		// Without the name of the run: the finding names the plan.
		return nil, planFailed, strings.TrimPrefix(err.Error(), "Trivy 실행("+r.name+"): "), nil
	}
	if len(out.report.Results) == 0 {
		// Trivy lists a plan it examined even when no check failed. Nothing at all means it did not take the
		// file for a plan, or found no code in it. (What it lists is about the plan and nothing else: read.)
		return nil, planSilent, "", nil
	}
	return &scanned{run: r, out: out}, planFit, "", nil
}

// planPlace is where a check that failed in a plan is reported: at the plan. target is the file Trivy names —
// one of the code it made of the plan, which exists nowhere. It helps the reader of a saved plan, whose code
// is the project's own as it was when the plan was made; of a JSON plan the code is Trivy's, and its lines
// mean nothing. No line is given for the finding itself: a plan has none.
func planPlace(r trivyRun, target string, cause trivyx.CauseMetadata) place {
	resource, identity := failedOn(cause)
	via := "plan 이 만들려는 자원에서 찾았어요"
	if r.plan == planSnapshot {
		via = "plan 에 담긴 코드 " + shownPath(target) + lineSpan(cause.StartLine, cause.EndLine) + " 에서 찾았어요"
	}
	return place{path: r.planPath, resource: resource, identity: "plan|" + core.AnchorOf(target) + "|" + identity, via: via}
}

// lineSpan says which lines, for a sentence: " 3번째 줄", " 3~5번째 줄", or nothing when no line is known.
func lineSpan(start, end int) string {
	switch {
	case start <= 0:
		return ""
	case end <= start:
		return " " + strconv.Itoa(start) + "번째 줄"
	}
	return " " + strconv.Itoa(start) + "~" + strconv.Itoa(end) + "번째 줄"
}

// shownPath makes the path a plan gives for one of its files fit to be shown: it is text of the examined tree,
// and a plan can call a folder anything.
func shownPath(text string) string {
	var b strings.Builder
	shown := 0
	for _, r := range text {
		if shown == 120 {
			b.WriteString("…")
			break
		}
		if r == '/' || r == '.' || r == '_' || r == '-' || unicode.IsLetter(r) || unicode.IsDigit(r) {
			b.WriteRune(r)
		} else {
			b.WriteRune('?')
		}
		shown++
	}
	if shown == 0 {
		return "(이름 없음)"
	}
	return b.String()
}

// What the plan canaries plant.
const (
	canaryArchived = "aws_s3_bucket.secgate_canary_archived"
	canaryArmed    = "aws_s3_bucket.secgate_canary_armed"
	// The file of the disk the planted plans ask for, as seen from the folder a plan lies in.
	canaryOnDisk = "../outside/only-on-disk.txt"
)

// publicBucket is Terraform code for a storage bucket anybody can read.
func publicBucket(name string) string {
	return fmt.Sprintf("resource \"aws_s3_bucket\" %q {\n  bucket = %q\n  acl    = \"public-read\"\n}\n", name, strings.ReplaceAll(name, "_", "-"))
}

// planArchive packs files into a zip archive, which is what a saved plan is.
func planArchive(files map[string]string) (string, error) {
	names := make([]string, 0, len(files))
	for name := range files {
		names = append(names, name)
	}
	sort.Strings(names)
	var buf bytes.Buffer
	w := zip.NewWriter(&buf)
	for _, name := range names {
		f, err := w.Create(name)
		if err != nil {
			return "", err
		}
		if _, err := io.WriteString(f, files[name]); err != nil {
			return "", err
		}
	}
	if err := w.Close(); err != nil {
		return "", err
	}
	return buf.String(), nil
}

// canarySavedPlan is a saved plan made to show what Trivy reads for one. Its code uses a module that the plan
// places in the folder beside the one the plan lies in, and asks whether files exist: one of the plan, and one
// that is on the disk only — in that very folder beside, named onDisk — by a relative path and by the full
// one. A bucket is public for each file that is seen. One more is public under an "ignore" comment.
func canarySavedPlan(onDisk string) (string, error) {
	const away = "secgate_canary_away"
	return planArchive(map[string]string{
		// A plan without a single value for a variable.
		"tfplan": "",
		"tfconfig/modules.json": fmt.Sprintf(
			"[{\"Key\":\"\",\"Source\":\"\",\"Dir\":\".\"},{\"Key\":%q,\"Source\":\"../outside\",\"Dir\":\"../outside\"}]", away),
		"tfconfig/m-/main.tf": fmt.Sprintf("module %q {\n  source = \"../outside\"\n}\n", away) +
			publicIfExists("secgate_canary_seen", "main.tf") +
			publicIfExists("secgate_canary_hidden", canaryOnDisk) +
			publicIfExists("secgate_canary_hidden_too", onDisk) +
			"# trivy:ignore:*\n" + publicBucket("secgate_canary_armed"),
		"tfconfig/m-" + away + "/main.tf": publicBucket("secgate_canary_archived"),
	})
}

// canaryWrittenPlan is a plan written as JSON, made to show what Trivy reads for one. Trivy writes Terraform
// code for the resources of such a plan, and two things of the plan go into that code as they stand: what a
// setting refers to whose value is not known yet, and the name of every setting. So this plan can ask what
// the saved one asks (canarySavedPlan): whether files exist — the one file of that code, and one that is on
// the disk only, named onDisk, by a relative path and by the full one. A bucket is public for each file that
// is seen. One more is public under an "ignore" comment, which stands in the name of the setting.
func canaryWrittenPlan(onDisk string) (string, error) {
	var planned, changes, configured []map[string]any
	// after is what the plan says the bucket will be, and acl what it says its access refers to.
	bucket := func(name string, after map[string]any, acl string) {
		head := func() map[string]any {
			return map[string]any{"address": "aws_s3_bucket." + name, "mode": "managed", "type": "aws_s3_bucket", "name": name}
		}
		after["bucket"] = strings.ReplaceAll(name, "_", "-")
		planned = append(planned, head())
		change := head()
		change["change"] = map[string]any{"actions": []string{"create"}, "after": after}
		changes = append(changes, change)
		if acl != "" {
			resource := head()
			resource["expressions"] = map[string]any{"acl": map[string]any{"references": []string{acl}}}
			configured = append(configured, resource)
		}
	}
	bucket("secgate_canary_seen", map[string]any{}, whenExists("main.tf"))
	bucket("secgate_canary_hidden", map[string]any{}, whenExists(canaryOnDisk))
	bucket("secgate_canary_hidden_too", map[string]any{}, whenExists(onDisk))
	bucket("secgate_canary_armed", map[string]any{"# trivy:ignore:*\n  acl": "public-read"}, "")
	plan, err := json.MarshalIndent(map[string]any{
		"format_version":    "1.2",
		"terraform_version": "1.9.0",
		"planned_values":    map[string]any{"root_module": map[string]any{"resources": planned}},
		"resource_changes":  changes,
		"configuration":     map[string]any{"root_module": map[string]any{"resources": configured}},
	}, "", "  ")
	return string(plan) + "\n", err
}

// planCanary proves, with the options of the run over a plan of the given form, that Trivy examines such a
// plan and reports what it makes, and what that run relies on:
//
//   - the functions with which Terraform code reads files see the files of the plan and none of the disk;
//   - an "ignore" comment in the plan's code that is in effect is logged — which is how a plan that hides
//     results is found out;
//   - for a saved plan, that the code of a module is taken from the plan, also when the plan places the
//     module outside its own folder and a folder of that name lies on the disk. (A plan written as JSON has
//     no modules to place: a module its code asks for is a reason to refuse the run, as in any scan.)
func (s *scan) planCanary(ctx context.Context, cache string, kind planKind) error {
	dir, err := s.canaryDir("plan-" + planScanner[kind])
	if err != nil {
		return err
	}
	onDisk := filepath.ToSlash(filepath.Join(dir, "outside", "only-on-disk.txt"))
	// What must not be read lies beside the folder of the plan.
	files := map[string]string{"outside/only-on-disk.txt": "canary\n"}
	if kind == planSnapshot {
		// The folder the plan places its module in, as it is on the disk.
		files["outside/main.tf"] = publicBucket("secgate_canary_hidden_module")
		files["in/"+planName[kind]], err = canarySavedPlan(onDisk)
	} else {
		files["in/"+planName[kind]], err = canaryWrittenPlan(onDisk)
	}
	if err != nil {
		return err
	}
	if err := plant(dir, files); err != nil {
		return err
	}
	in := filepath.Join(dir, "in")
	out, err := s.trivy(ctx, trivyRun{
		name: "canary-" + planScanner[kind], scanner: scannerMisconfig, target: in, root: in, cache: cache,
		flags: misconfigFlags(planScanner[kind]), planted: true, plan: kind,
	})
	if err != nil {
		return err
	}
	if missing := planCanaryMissing(kind, out); len(missing) > 0 {
		return canaryFailed("Terraform plan", missing)
	}
	return nil
}

// planCanaryMissing lists what the run of a plan canary lacks.
func planCanaryMissing(kind planKind, out *trivyOutput) (missing []string) {
	// How often the check for a public bucket failed, by every name a failure gives for what it is about.
	public := make(map[string]int)
	results := 0
	for _, result := range out.report.Results {
		if result.Class != trivyx.ClassConfig || result.Type != planResult[kind] {
			continue
		}
		results++
		for _, m := range result.Misconfigurations {
			if m.ID != canaryPublic || m.Status != trivyx.StatusFail {
				continue
			}
			names := map[string]bool{m.CauseMetadata.Resource: true}
			for _, step := range m.CauseMetadata.Occurrences {
				names[step.Resource] = true
			}
			for name := range names {
				public[name]++
			}
		}
	}
	hidden := 0
	for name, n := range public {
		if strings.HasPrefix(name, canaryHidden) {
			hidden += n
		}
	}
	form := "저장된 plan"
	if kind == planJSON {
		form = "JSON 으로 적은 plan"
	}
	if results == 0 {
		missing = append(missing, "plan 을 검사한 결과가 없음")
	}
	if hidden != 0 {
		missing = append(missing, form+" 의 코드가 plan 밖의 파일을 봄")
	}
	if public[canarySeen] != 1 {
		missing = append(missing, form+" 의 코드가 plan 안의 파일을 보지 못함")
	}
	if kind == planSnapshot && public[canaryArchived] != 1 {
		missing = append(missing, "저장된 plan 에 담긴 모듈의 "+canaryPublic+" 를 찾지 못함")
	}
	logged := false
	for _, ignored := range out.ignored {
		logged = logged || strings.HasPrefix(ignored.where, "main.tf:")
	}
	if public[canaryArmed] != 0 || !logged {
		missing = append(missing, form+" 안의 \"ignore\" 주석이 적용될 때 로그가 남지 않음")
	}
	return missing
}
