package trivy

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/seraphicness/secgate/internal/trivyx"
)

// The run over a plan written as JSON. secgate writes the code of the plan itself (planCode) into the folder of
// the run, and Trivy examines that folder with its ordinary Terraform scanner. Three things have to hold for the
// result to stand for the plan as a whole, and a run in which one does not is reported as a plan not examined:
//
//   - Trivy's parser says it read the written file to its end (logAddedFile);
//   - nothing of it was left out (judge treats every gap of such a run as a failure);
//   - no "ignore" comment took effect: the written code holds no comment, so one that did would mean the code
//     is not what secgate wrote.

// scanWrittenPlan examines the plan written as JSON p in the folder dir.
func (s *scan) scanWrittenPlan(ctx context.Context, cache string, n int, p planFile, dir string, limit time.Duration) (sc *scanned, why planUnfit, detail string, err error) {
	doc, why := s.readPlan(p.path)
	if why != planFit {
		return nil, why, "", nil
	}
	written, unfit := planCode(doc)
	if unfit != "" {
		return nil, planNotWritten, unfit, nil
	}
	r := trivyRun{
		name: fmt.Sprintf("plan-%03d", n), scanner: scannerMisconfig, target: dir, root: dir, cache: cache,
		flags: misconfigFlags(typeTerraform), plan: planJSON, planPath: p.path, code: written,
	}
	if len(written.spans) == 0 {
		// The plan leaves no resource behind: there is nothing to examine, and nothing was left out.
		return &scanned{run: r, out: &trivyOutput{report: &trivyx.Report{}}}, planFit, "", nil
	}
	file := filepath.Join(dir, planCodeFile)
	if err := os.WriteFile(file, written.code, 0o600); err != nil {
		return nil, planFit, "", err
	}
	// The written code holds the plan's values, secrets among them: it does not stay longer than the run.
	defer os.Remove(file)
	limited, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	out, err := s.trivy(limited, r)
	switch {
	case ctx.Err() != nil:
		return nil, planFit, "", ctx.Err()
	case err != nil:
		return nil, planFailed, strings.TrimPrefix(err.Error(), "Trivy 실행("+r.name+"): "), nil
	case len(out.ignored) > 0:
		return nil, planFailed, "secgate 가 옮겨 적은 코드에는 주석이 없는데, Trivy 가 \"ignore\" 주석으로 결과를 숨겼다고 했어요", nil
	case !out.added[planCodeFile]:
		return nil, planSilent, "", nil
	}
	return &scanned{run: r, out: out}, planFit, "", nil
}

// readPlan reads a plan written as JSON, as a whole and no more than maxPlanJSON bytes of it.
func (s *scan) readPlan(rel string) ([]byte, planUnfit) {
	f, err := s.env.Open(rel)
	if err != nil {
		return nil, planNotCopied
	}
	defer f.Close()
	doc, err := io.ReadAll(io.LimitReader(f, maxPlanJSON+1))
	switch {
	case err != nil:
		return nil, planNotCopied
	case len(doc) > maxPlanJSON:
		return nil, planTooLarge
	}
	return doc, planFit
}

// What the canary of plans written as JSON plants.
const (
	canaryLoud          = "aws_s3_bucket.secgate_canary_loud"
	canaryArmedTF       = "armed.tf"
	canaryValueTemplate = `${fileexists("%s") ? "public-read" : "private"}`
)

// canaryPlanDocument is a plan written as JSON that tries everything a plan could use to make secgate's code
// say something else than the plan: a value that would be a template if it were written as code, a reference
// that is an expression, and values that would end a string, open a comment or switch a check off. onDisk is
// a file that is on the disk only.
func canaryPlanDocument(onDisk string) ([]byte, error) {
	var changes, configured []map[string]any
	bucket := func(name string, after map[string]any, acl string) {
		head := func() map[string]any {
			return map[string]any{"address": "aws_s3_bucket." + name, "mode": "managed", "type": "aws_s3_bucket", "name": name}
		}
		after["bucket"] = strings.ReplaceAll(name, "_", "-")
		change := head()
		change["change"] = map[string]any{"actions": []string{"create"}, "after": after}
		changes = append(changes, change)
		if acl != "" {
			resource := head()
			resource["expressions"] = map[string]any{"acl": map[string]any{"references": []string{acl}}}
			configured = append(configured, resource)
		}
	}
	bucket("secgate_canary_seen", map[string]any{"acl": "public-read"}, "")
	// Public only if a value became code.
	bucket("secgate_canary_hidden", map[string]any{"acl": fmt.Sprintf(canaryValueTemplate, onDisk)}, "")
	// Public only if what a setting refers to became code.
	bucket("secgate_canary_hidden_too", map[string]any{}, fmt.Sprintf(`fileexists("%s") ? "public-read" : "private"`, onDisk))
	// Public, whatever the values before it hold.
	bucket("secgate_canary_loud", map[string]any{
		"tags": map[string]any{
			"a": "EOF\n# trivy:ignore:*\nEOF",
			"b": "/* trivy:ignore:*",
			"c": "\" # tfsec:ignore:* \"",
			"d": "*/ ${\"x\"} %{if true}y%{endif}",
		},
		"acl": "public-read",
	}, "")
	return json.MarshalIndent(map[string]any{
		"format_version":    "1.2",
		"terraform_version": "1.9.0",
		"planned_values":    map[string]any{"root_module": map[string]any{}},
		"resource_changes":  changes,
		"configuration":     map[string]any{"root_module": map[string]any{"resources": configured}},
	}, "", "  ")
}

// writtenPlanCanary proves, with the options of the run over a plan written as JSON, that the code secgate
// writes of a hostile plan says what the plan says and nothing more: every bucket the plan makes public is
// reported, none other, and no "ignore" in a value takes effect. A hand-written file beside it with an
// "ignore" comment that is in effect shows that such a comment would be logged, so the run over a plan would
// find out about one.
func (s *scan) writtenPlanCanary(ctx context.Context, cache string) error {
	dir, err := s.canaryDir("plan-" + planScanner[planJSON])
	if err != nil {
		return err
	}
	onDisk := filepath.ToSlash(filepath.Join(dir, "outside", "only-on-disk.txt"))
	doc, err := canaryPlanDocument(onDisk)
	if err != nil {
		return err
	}
	written, unfit := planCode(doc)
	if unfit != "" {
		return canaryFailed("Terraform plan", []string{"secgate 가 시험용 plan 을 코드로 옮기지 못함: " + unfit})
	}
	if err := plant(dir, map[string]string{
		"outside/only-on-disk.txt": "canary\n",
		"in/" + planCodeFile:       string(written.code),
		"in/" + canaryArmedTF:      "# trivy:ignore:*\n" + publicBucket("secgate_canary_armed"),
	}); err != nil {
		return err
	}
	in := filepath.Join(dir, "in")
	out, err := s.trivy(ctx, trivyRun{
		name: "canary-" + planScanner[planJSON], scanner: scannerMisconfig, target: in, root: in, cache: cache,
		flags: misconfigFlags(typeTerraform), planted: true, plan: planJSON, code: written,
	})
	if err != nil {
		return err
	}
	if missing := writtenCanaryMissing(out); len(missing) > 0 {
		return canaryFailed("Terraform plan", missing)
	}
	return nil
}

// writtenCanaryMissing lists what the run over the planted plan did not show.
func writtenCanaryMissing(out *trivyOutput) (missing []string) {
	public := make(map[string]int)
	for _, result := range out.report.Results {
		if result.Class != trivyx.ClassConfig || result.Type != typeTerraform {
			continue
		}
		for _, m := range result.Misconfigurations {
			if m.ID == canaryPublic && m.Status == trivyx.StatusFail {
				public[m.CauseMetadata.Resource]++
			}
		}
	}
	hidden := 0
	for name, n := range public {
		if strings.HasPrefix(name, canaryHidden) {
			hidden += n
		}
	}
	if !out.added[planCodeFile] {
		missing = append(missing, "Trivy 가 secgate 가 옮겨 적은 코드를 끝까지 읽었다는 기록이 없음")
	}
	if public[canarySeen] != 1 {
		missing = append(missing, "plan 이 공개로 만드는 저장소를 찾지 못함")
	}
	if public[canaryLoud] != 1 {
		missing = append(missing, "plan 의 값에 든 글자 때문에 결과가 사라짐")
	}
	if hidden != 0 {
		missing = append(missing, "plan 의 값이나 참조가 코드로 실행됨")
	}
	armed, other := false, false
	for _, ignored := range out.ignored {
		if strings.HasPrefix(ignored.where, canaryArmedTF+":") {
			armed = true
		} else {
			other = true
		}
	}
	if public[canaryArmed] != 0 || !armed {
		missing = append(missing, "\"ignore\" 주석이 적용될 때 로그가 남지 않음")
	}
	if other {
		missing = append(missing, "plan 의 값에 든 \"ignore\" 가 주석으로 적용됨")
	}
	return missing
}
