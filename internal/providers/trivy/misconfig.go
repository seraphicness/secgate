package trivy

import (
	"context"
	"fmt"
	"path"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/seraphicness/secgate/internal/checks"
	"github.com/seraphicness/secgate/internal/core"
	"github.com/seraphicness/secgate/internal/trivyx"
)

const (
	// misconfigScanners are the kinds of configuration files examined: all that Trivy has but one. Its scanner
	// for Ansible — which Trivy itself leaves off by default — reads whatever a playbook names: a role, an
	// inventory or a file of variables at any path of the machine, besides the machine's own
	// /etc/ansible/ansible.cfg (pkg/iac/scanners/ansible/fsutils of the pinned version opens an absolute path
	// with the operating system, not with the scanned folder). A tree must not decide which files of the machine
	// are read, so that scanner stays off, and Ansible is among what this provider does not examine.
	//
	// The two scanners for Terraform plans are not in the list either: each plan is examined in a run of its
	// own (plans.go), and a scan of the tree that reports on a plan all the same is refused (misplaced).
	misconfigScanners = "azure-arm,cloudformation,dockerfile,helm,kubernetes,terraform"
	// plainScanners are those of them that do not read Terraform code. None of them follows a path that a
	// file of the tree gives: they are what a scan is repeated with when Trivy read a Terraform module from
	// outside the tree (withoutTerraform).
	plainScanners = "azure-arm,cloudformation,dockerfile,helm,kubernetes"
	// dockerfilePattern adds names Trivy does not take for a container build file by itself: "Dockerfile-prod",
	// "dockerfile_dev", "Dockerfile.prod.arm64", in any case. ("Dockerfile.prod" and "prod.Dockerfile" it
	// knows.) isDockerfile is the same rule, for secgate's own list of these files.
	dockerfilePattern = `dockerfile:(?i)(^|/)(dockerfile|containerfile)([-_.][^/]*)?$`
	// typeDockerfile is the type of a result about a container build file, typeTerraform of one about
	// Terraform code.
	typeDockerfile = "dockerfile"
	typeTerraform  = "terraform"
)

// misconfigFlags are the options of a configuration scan with the given scanners.
func misconfigFlags(scanners string) []string {
	return []string{
		// The checks built into the pinned Trivy are used: what is checked changes when the pin does, in a
		// commit, and not when somebody publishes a new bundle.
		"--skip-check-update",
		"--misconfig-scanners", scanners,
		"--file-patterns", dockerfilePattern,
		// Only in its debug log does Trivy say which folders it read Terraform modules from (outsideModule).
		"--debug",
	}
}

// misconfigurations examines infrastructure and container build files.
func (s *scan) misconfigurations(ctx context.Context) error {
	// A cache without downloaded checks, so that the built-in ones are used.
	cache := filepath.Join(s.env.WorkDir, "misconfig-cache")
	if err := s.misconfigCanary(ctx, cache); err != nil {
		return err
	}
	if err := s.moduleCanary(ctx, cache); err != nil {
		return err
	}
	base := trivyRun{
		name: "misconfig", scanner: scannerMisconfig, cache: cache,
		flags: misconfigFlags(misconfigScanners), plain: misconfigFlags(plainScanners),
	}

	// Where they lie, the files are examined with every "ignore" comment in them in effect: Trivy cannot be
	// told otherwise.
	inPlace := base
	// Terraform keeps the modules it downloaded in ".terraform": what they set up is examined with the code
	// that uses them.
	inPlace.skip = s.inv.skippable(terraformData)
	scans, err := s.scanTree(ctx, inPlace, s.env.Root, false)
	if err != nil {
		return err
	}

	rules, files := 0, 0
	for _, n := range s.inv.markers {
		rules += n
		files++
	}
	switch {
	case s.honor:
		if rules > 0 {
			s.res.Stats["ignoreComments"] = rules
			s.res.Note("설정 파일 %d개 안의 \"trivy:ignore\"·\"tfsec:ignore\" 주석 %d개를 인정했어요 (policy.suppressions: honor). 그 주석이 가리키는 결과는 나오지 않아요.", files, rules)
		}
	case rules > 0:
		// The same files once more, in a copy in which no such comment is in effect.
		mirrored, disarmed, err := s.scanMirror(ctx, base)
		if err != nil {
			return err
		}
		level(scans, mirrored)
		if err := dominated(scans, mirrored); err != nil {
			return err
		}
		scans = mirrored
		s.res.Stats["ignoreCommentsDisarmed"] = disarmed
		s.res.Note("설정 파일 %d개 안에 검사 결과를 숨기는 \"trivy:ignore\"·\"tfsec:ignore\" 주석이 %d개 있어요. 이 주석들이 효과를 내지 못하게 고친 사본으로 다시 검사했고, 결과는 그 검사의 것이에요.", files, disarmed)
	}
	if !s.honor {
		// Whatever is still ignored now was ignored by a comment secgate did not recognise as one.
		if err := noneIgnored(scans); err != nil {
			return err
		}
		for _, rel := range s.inv.tooBig {
			if s.reportable(scannerMisconfig, rel) {
				s.addGap(ignoreUncheckedGap(rel))
			}
		}
	}

	// The plans of the tree, each by itself.
	plans, err := s.plans(ctx, cache)
	if err != nil {
		return err
	}

	s.reportOutside(scans)
	s.addMisconfigurations(append(scans, plans...))
	s.unreported(scans)
	for _, chart := range s.inv.charts {
		s.addGap(helmPartialGap(chart))
	}
	for _, archive := range s.inv.chartArchives {
		s.addGap(helmPartialGap(archive))
	}
	return nil
}

// level makes the scans of the tree and of its copy say the same about Terraform. When one of the two scans of
// a folder was repeated without Terraform (withoutTerraform), what the other says about Terraform is dropped
// as well: it cannot be compared with anything, and a folder is not reported as half examined.
func level(inPlace, mirrored []scanned) {
	module := make(map[string]string)
	outside := make(map[string]bool)
	for _, scans := range [][]scanned{inPlace, mirrored} {
		for _, sc := range scans {
			if sc.out.outside && !outside[sc.run.sub] {
				outside[sc.run.sub], module[sc.run.sub] = true, sc.out.module
			}
		}
	}
	for _, scans := range [][]scanned{inPlace, mirrored} {
		for _, sc := range scans {
			if outside[sc.run.sub] {
				sc.out.outside, sc.out.module = true, module[sc.run.sub]
				sc.out.withholdTerraform()
			}
		}
	}
}

// reportOutside records, for each folder that was scanned without Terraform because its code uses a module
// from outside the tree, that its Terraform code was not examined.
func (s *scan) reportOutside(scans []scanned) {
	folders := 0
	for _, sc := range scans {
		if sc.out.outside {
			folders++
			s.addGap(outsideModuleGap(sc.run.sub, sc.out.module))
		}
	}
	if folders > 0 {
		s.res.Stats["terraformLeftOut"] = folders
	}
}

// unreported holds the scans against the list of container build files. Trivy lists every such file it
// examined, also when no check failed, and logs every one it could not parse. A file that is neither listed
// nor logged was not read.
func (s *scan) unreported(scans []scanned) {
	listed := make(map[string]bool)
	for _, sc := range scans {
		for _, result := range sc.out.report.Results {
			if result.Class != trivyx.ClassConfig || result.Type != typeDockerfile {
				continue
			}
			if rel, ok := treePath(sc.run.sub, result.Target); ok {
				listed[rel] = true
			}
		}
	}
	for _, rel := range s.inv.dockerfiles {
		if !listed[rel] && !s.spoken[rel] {
			s.addGap(unreportedGap(rel))
		}
	}
	s.res.Stats["dockerfiles"] = len(s.inv.dockerfiles)
}

// noneIgnored fails when Trivy says it dropped results because a comment told it to.
func noneIgnored(scans []scanned) error {
	var where []string
	total := 0
	for _, sc := range scans {
		for _, ignored := range sc.out.ignored {
			total++
			if len(where) < 5 {
				place := ignored.where
				if file, start, end := splitRange(place); start > 0 {
					if rel, ok := treePath(sc.run.sub, file); ok {
						place = fmt.Sprintf("%s:%d-%d", rel, start, end)
					}
				}
				where = append(where, place)
			}
		}
	}
	if total == 0 {
		return nil
	}
	return fmt.Errorf("저장소 안의 주석이 Trivy 의 검사 결과 %d건을 숨겼는데, secgate 가 그 주석을 찾아내 무력화하지 못했어요 (%s). 숨겨진 결과가 있는 채로는 통과로 볼 수 없어요. 해당 위치의 \"trivy:ignore\"·\"tfsec:ignore\" 주석을 지우거나, 이런 주석을 인정하려면 policy.suppressions 를 honor 로 설정해 주세요", total, strings.Join(where, ", "))
}

// failureKey identifies a failed check within a scan of the tree.
func failureKey(sub, target string, m trivyx.Misconfiguration) string {
	return strings.Join([]string{sub, target, m.ID, m.CauseMetadata.Resource, strconv.Itoa(m.CauseMetadata.StartLine)}, "\x00")
}

// dominated makes sure the scan of the copy found everything the scan of the tree itself found. The copy
// differs from the tree in the disarmed comments alone, so it can only find more. If it finds less, the copy is
// not what Trivy examines in the tree — a file is missing from it, or it reads differently — and its result
// cannot stand for the tree.
func dominated(inPlace, mirrored []scanned) error {
	have := make(map[string]bool)
	for _, sc := range mirrored {
		for _, result := range sc.out.report.Results {
			for _, m := range result.Misconfigurations {
				if m.Status == trivyx.StatusFail {
					have[failureKey(sc.run.sub, result.Target, m)] = true
				}
			}
		}
	}
	for _, sc := range inPlace {
		for _, result := range sc.out.report.Results {
			for _, m := range result.Misconfigurations {
				if m.Status == trivyx.StatusFail && !have[failureKey(sc.run.sub, result.Target, m)] {
					target, _ := treePath(sc.run.sub, result.Target)
					return fmt.Errorf("\"ignore\" 주석을 무력화한 사본의 검사 결과에, 원래 파일을 검사했을 때 나온 결과(%s 의 %s)가 없어요. 사본이 원본과 같은 내용으로 검사되지 않았다는 뜻이라 결과를 쓸 수 없어요", target, m.ID)
				}
			}
		}
	}
	return nil
}

// place is where a failed check is reported.
type place struct {
	path          string
	line, endLine int
	// resource names what failed, for the reader; identity what tells this failure from others of the same
	// check in the same file, for the fingerprint.
	resource string
	identity string
	// via says how the place relates to what Trivy reported when it is not the same spot: the finding lies in a
	// module used there, or in a file inside the archive.
	via string
	// view says how Trivy came to the code when the place is the spot Trivy reported, in a file of the project:
	// as code of its own, or as a module that other code uses.
	view view
}

// view tells the two ways in which Trivy examines Terraform code in a file of the project apart.
type view int

const (
	// viewNone: the place is not such a spot.
	viewNone view = iota
	// viewRoot: the folder of the file was examined as code of its own, with the default of every variable.
	viewRoot
	// viewCalled: the folder of the file was examined as a module, with what the code that uses it passes in.
	viewCalled
)

// viewOf tells how Trivy came to the file at rel, in which a check failed. The steps of a failure lead from
// the spot outwards, through the modules, and the last one lies in the code the examination started from. When
// that is a file of another folder, the file was read as a module used from there. (Terraform code is one
// folder: what lies below it is another module.) A last step that cannot be placed counts as another folder.
func viewOf(sub, rel string, cause trivyx.CauseMetadata) view {
	if n := len(cause.Occurrences); n > 0 {
		if from, ok := treePath(sub, cause.Occurrences[n-1].Filename); !ok || path.Dir(from) != path.Dir(rel) {
			return viewCalled
		}
	}
	return viewRoot
}

// splitArchiveTarget splits "<archive>:<path inside>", the way Trivy names a file inside a chart archive.
func splitArchiveTarget(target string) (archive, inner string, ok bool) {
	for i := 0; i < len(target); i++ {
		if target[i] == ':' && isArchiveName(path.Base(target[:i])) {
			return target[:i], target[i+1:], true
		}
	}
	return "", "", false
}

// locate decides where a failed check belongs in the tree. ok is false when it belongs to nothing that is the
// project's.
func (s *scan) locate(sub, target string, cause trivyx.CauseMetadata) (place, bool) {
	own := func(rel string) bool { return !s.env.Foreign(rel) && !s.excluded(rel) }
	inner, identity := failedOn(cause)

	if archive, member, ok := splitArchiveTarget(target); ok {
		rel, ok := treePath(sub, archive)
		if !ok || !own(rel) {
			return place{}, false
		}
		return place{path: rel, resource: inner, identity: member + "|" + identity + "|" + strconv.Itoa(cause.StartLine), via: "압축 파일 안의 " + member}, true
	}
	rel, ok := treePath(sub, target)
	if !ok {
		// Outside the tree. A run that read a module there is withheld as a whole (withhold), so this is not
		// reached; if it ever is, what lies outside the tree is still not reported.
		return place{}, false
	}
	if !s.env.Foreign(rel) {
		if s.excluded(rel) {
			return place{}, false
		}
		return place{
			path: rel, line: cause.StartLine, endLine: cause.EndLine, resource: inner, identity: identity,
			view: viewOf(sub, rel, cause),
		}, true
	}
	// Not a file of the project: a module Terraform downloaded into the tree (".terraform"), or one in a folder
	// that is not the project's. The steps lead from the resource outwards, through the modules, to the code
	// that uses them. The outermost step that is the project's own is where the finding belongs: that is the
	// line to change.
	for i := len(cause.Occurrences) - 1; i >= 0; i-- {
		step := cause.Occurrences[i]
		rel, ok := treePath(sub, step.Filename)
		if !ok || !own(rel) {
			continue
		}
		via := "이 모듈 안에서 찾았어요"
		if inner != "" && inner != step.Resource {
			via = "이 모듈 안의 " + inner + " 에서 찾았어요"
		}
		return place{
			path: rel, line: step.Location.StartLine, endLine: step.Location.EndLine,
			resource: step.Resource, identity: step.Resource + ">" + identity + "|" + strconv.Itoa(cause.StartLine), via: via,
		}, true
	}
	return place{}, false
}

// failedOn names what a check failed on: for the reader, and for telling this failure from others of the same
// check. Inside a module, Trivy names the module as the resource. When the check failed on one of the
// resource's settings, it gives the resource itself as the first step of the way out; when it failed on the
// resource as a whole, the steps begin with the module, and the lines are all that says which resource it is.
func failedOn(cause trivyx.CauseMetadata) (resource, identity string) {
	resource = cause.Resource
	if len(cause.Occurrences) > 0 && cause.Occurrences[0].Resource != "" {
		resource = cause.Occurrences[0].Resource
	}
	identity = cause.Resource
	if resource != cause.Resource {
		identity += ">" + resource
	}
	return resource, identity
}

// failedCheck is one failed check of a configuration scan, and where it belongs.
type failedCheck struct {
	// scan is the number of the scan that reported it.
	scan      int
	terraform bool
	check     string
	m         trivyx.Misconfiguration
	at        place
}

// spot is what two reports of one failure have in common when Trivy came to the code in two ways: the check,
// the file and the lines. (Not the name of the resource: seen as a module, a resource that fails as a whole is
// called by the name of the module.)
func (f failedCheck) spot() string {
	return strings.Join([]string{f.m.ID, f.at.path, strconv.Itoa(f.at.line), strconv.Itoa(f.at.endLine)}, "\x00")
}

// seenTwice marks the failures that are reported a second time by another scan.
//
// The tree is examined in several scans: Trivy leaves some folders out of the scan of the folder above them
// (isSubRoot), and each is scanned by itself. A Terraform module that only code in such a folder uses is then
// read twice. The scan of the folder follows the module and examines it as it is used. The scan of the tree
// does not see who uses it, takes it for code of its own, and examines it with the default of every variable.
// What fails either way is one failure, in one line of one file.
//
// The one found in the module as it is used is kept: that is how Trivy reports a module when it sees both in
// one scan. The other is dropped only when it has such a twin — the same check at the same lines of the same
// file — in another scan. A failure that shows with the defaults alone stays, and a twin is never dropped: the
// check is reported for those lines at least once.
func seenTwice(failures []failedCheck) map[int]bool {
	called := make(map[string][]int)
	for _, f := range failures {
		if f.terraform && f.at.view == viewCalled {
			called[f.spot()] = append(called[f.spot()], f.scan)
		}
	}
	twice := make(map[int]bool)
	for i, f := range failures {
		if !f.terraform || f.at.view != viewRoot {
			continue
		}
		for _, other := range called[f.spot()] {
			if other != f.scan {
				twice[i] = true
				break
			}
		}
	}
	return twice
}

// addMisconfigurations turns the failed checks of the configuration scans — those of the tree, and those of
// one plan each — into findings.
func (s *scan) addMisconfigurations(scans []scanned) {
	targets, passed, failed := 0, 0, 0
	var failures []failedCheck
	for i, sc := range scans {
		ofPlan := sc.run.plan != 0
		if ofPlan {
			// One file, whatever Trivy makes of it.
			targets++
		}
		for _, result := range sc.out.report.Results {
			if result.Class != trivyx.ClassConfig {
				continue
			}
			if !ofPlan {
				targets++
			}
			if result.MisconfSummary != nil {
				passed += result.MisconfSummary.Successes
			}
			for _, m := range result.Misconfigurations {
				if m.Status != trivyx.StatusFail {
					continue
				}
				failed++
				at, ok := planPlace(sc.run, result.Target, m.CauseMetadata), true
				if !ofPlan {
					at, ok = s.locate(sc.run.sub, result.Target, m.CauseMetadata)
				}
				if !ok {
					s.dropped++
					continue
				}
				check := checks.IaCMisconfig.ID
				if result.Type == typeDockerfile || m.Type == typeDockerfile {
					check = checks.ContainerBuild.ID
				}
				failures = append(failures, failedCheck{scan: i, terraform: result.Type == typeTerraform && sc.run.plan == 0, check: check, m: m, at: at})
			}
		}
	}

	twice := seenTwice(failures)
	// How often the same check failed at the same spot, so that each failure keeps an identity of its own.
	repeats := make(map[string]int)
	for i, f := range failures {
		if twice[i] {
			continue
		}
		m, at := f.m, f.at
		// What identifies the spot: the resource, or the text of the line when there is no resource (a
		// build file, a manifest). A line number would change with every edit above it.
		anchor := at.identity
		if anchor == "" {
			if text, ok := s.lines.text(at.path, at.line); ok {
				anchor = "line:" + core.AnchorOf(text)
			}
		}
		if anchor != "" {
			key := at.path + "\x00" + m.ID + "\x00" + anchor
			if repeats[key]++; repeats[key] > 1 {
				anchor += "#" + strconv.Itoa(repeats[key])
			}
		}
		finding := core.Finding{
			Check:       f.check,
			ID:          m.ID,
			Kind:        core.KindIaC,
			Severity:    trivyx.Severity(m.Severity, core.SeverityHigh),
			Title:       m.Title,
			Location:    core.Location{Path: at.path, Line: at.line, EndLine: at.endLine, Resource: at.resource},
			Description: strings.TrimSpace(m.Message + "\n\n" + m.Description),
			Remediation: m.Resolution,
			Evidence:    at.via,
			Refs:        append([]string{m.PrimaryURL}, m.References...),
			Confidence:  "high",
			Anchor:      anchor,
		}
		if finding.Title == "" {
			finding.Title = "설정 검사 " + m.ID + " 실패"
		}
		if m.AVDID != "" && m.AVDID != m.ID {
			finding.Aliases = []string{m.AVDID}
		}
		s.res.Add(finding)
	}
	if len(twice) > 0 {
		// Counted once, like the failures themselves.
		failed -= len(twice)
		s.res.Stats["configChecksSeenTwice"] = len(twice)
	}
	s.res.Stats["configFiles"] = targets
	s.res.Stats["configChecksPassed"] = passed
	s.res.Stats["configChecksFailed"] = failed
}
