package trivy

import (
	"fmt"
	"sort"
	"strings"
	"testing"

	"github.com/seraphicness/secgate/internal/trivyx"
)

// The shapes below are those of the reports of the pinned Trivy for a bucket that is open to everybody
// (TestModuleBesideAFolderScannedByItself runs the real thing).

// step is one step of the way out of a failure.
func step(resource, file string, start, end int) trivyx.Occurrence {
	o := trivyx.Occurrence{Resource: resource, Filename: file}
	o.Location.StartLine, o.Location.EndLine = start, end
	return o
}

// A check that failed on a resource as a whole, in code examined as code of its own: the resource and its
// lines, and no steps.
func ownFailure(id, resource string, start, end int) trivyx.Misconfiguration {
	m := failure(id, "message of "+id)
	m.CauseMetadata = trivyx.CauseMetadata{Resource: resource, StartLine: start, EndLine: end}
	return m
}

// A check that failed on one setting of a resource, in code examined as code of its own: the lines of the
// setting, and one step — the resource, in the same file.
func ownSetting(id, resource, file string, line, start, end int) trivyx.Misconfiguration {
	m := failure(id, "message of "+id)
	m.CauseMetadata = trivyx.CauseMetadata{Resource: resource, StartLine: line, EndLine: line, Occurrences: []trivyx.Occurrence{step(resource, file, start, end)}}
	return m
}

// A check that failed on a resource as a whole, in a module that other code uses: the module is named as the
// resource, the lines are those of the resource in the module's file, and the only step is the block that
// uses the module, in the file of that code.
func calledFailure(id, module string, start, end int, caller string) trivyx.Misconfiguration {
	m := failure(id, "message of "+id)
	m.CauseMetadata = trivyx.CauseMetadata{Resource: module, StartLine: start, EndLine: end, Occurrences: []trivyx.Occurrence{step(module, caller, 1, 3)}}
	return m
}

// A check that failed on one setting of a resource in such a module: the steps lead from the resource, in
// the module's file, out to the block that uses the module.
func calledSetting(id, module, resource, file string, line, start, end int, caller string) trivyx.Misconfiguration {
	m := failure(id, "message of "+id)
	m.CauseMetadata = trivyx.CauseMetadata{
		Resource: module, StartLine: line, EndLine: line,
		Occurrences: []trivyx.Occurrence{step(resource, file, start, end), step(module, caller, 1, 3)},
	}
	return m
}

// scanOf is a finished scan of a folder of the tree with the results given.
func scanOf(sub string, results ...trivyx.Result) scanned {
	return scanned{run: trivyRun{sub: sub, scanner: scannerMisconfig}, out: &trivyOutput{report: &trivyx.Report{Results: results}}}
}

func terraformFailures(target string, failures ...trivyx.Misconfiguration) trivyx.Result {
	return trivyx.Result{Target: target, Class: trivyx.ClassConfig, Type: typeTerraform, Misconfigurations: failures}
}

// found lists the findings of a scan as "check id @ path:line (resource) anchor".
func found(s *scan) []string {
	var out []string
	for _, f := range s.res.Findings {
		out = append(out, fmt.Sprintf("%s @ %s:%d (%s) %s", f.ID, f.Location.Path, f.Location.Line, f.Location.Resource, f.Anchor))
	}
	sort.Strings(out)
	return out
}

func mustFind(t *testing.T, s *scan, want ...string) {
	t.Helper()
	sort.Strings(want)
	got := found(s)
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("findings:\n  %s\nwant:\n  %s", strings.Join(got, "\n  "), strings.Join(want, "\n  "))
	}
}

// A module that only a folder scanned by itself uses is read by two scans. What both report is one failure.
func TestModuleReportedByTwoScans(t *testing.T) {
	const (
		module = "mods/plain/main.tf"
		bucket = "aws_s3_bucket.in_module"
		asUsed = "module.plain"
	)
	// As the scan of the tree sees the module, and as the scan of "dev" does (from there the file is one up).
	// AWS-0086 fails on the bucket as a whole (lines 5 to 8), AWS-0092 on its "acl" (line 7).
	own := terraformFailures(module, ownFailure("AWS-0086", bucket, 5, 8), ownSetting("AWS-0092", bucket, module, 7, 5, 8))
	used := terraformFailures("../"+module,
		calledFailure("AWS-0086", asUsed, 5, 8, "main.tf"),
		calledSetting("AWS-0092", asUsed, bucket, "../"+module, 7, 5, 8, "main.tf"))
	const (
		wholeAsUsed   = "AWS-0086 @ mods/plain/main.tf:5 (module.plain) module.plain"
		settingAsUsed = "AWS-0092 @ mods/plain/main.tf:7 (aws_s3_bucket.in_module) module.plain>aws_s3_bucket.in_module"
		wholeOwn      = "AWS-0086 @ mods/plain/main.tf:5 (aws_s3_bucket.in_module) aws_s3_bucket.in_module"
		settingOwn    = "AWS-0092 @ mods/plain/main.tf:7 (aws_s3_bucket.in_module) aws_s3_bucket.in_module"
	)

	t.Run("each failure once, as the module is used", func(t *testing.T) {
		s := newScan(t, t.TempDir(), "")
		s.addMisconfigurations([]scanned{scanOf("", own), scanOf("dev", used)})
		mustFind(t, s, wholeAsUsed, settingAsUsed)
		if got := fmt.Sprint(s.res.Stats["configChecksFailed"], s.res.Stats["configChecksSeenTwice"]); got != "2 2" {
			t.Errorf("failed and seen twice: %s, want 2 2", got)
		}
	})

	t.Run("in whichever order the scans come", func(t *testing.T) {
		s := newScan(t, t.TempDir(), "")
		s.addMisconfigurations([]scanned{scanOf("dev", used), scanOf("", own)})
		mustFind(t, s, wholeAsUsed, settingAsUsed)
	})

	t.Run("alone, each is reported as it is", func(t *testing.T) {
		s := newScan(t, t.TempDir(), "")
		s.addMisconfigurations([]scanned{scanOf("", own)})
		mustFind(t, s, wholeOwn, settingOwn)
		if _, counted := s.res.Stats["configChecksSeenTwice"]; counted {
			t.Error("counted as seen twice")
		}
		s = newScan(t, t.TempDir(), "")
		s.addMisconfigurations([]scanned{scanOf("dev", used)})
		mustFind(t, s, wholeAsUsed, settingAsUsed)
	})

	// What fails with the defaults of the module and not the way it is used is reported; so is what fails
	// only the way it is used.
	t.Run("what only one of the two reports stays", func(t *testing.T) {
		s := newScan(t, t.TempDir(), "")
		s.addMisconfigurations([]scanned{
			scanOf("", terraformFailures(module, ownFailure("AWS-0086", bucket, 5, 8), ownFailure("AWS-0090", bucket, 5, 8))),
			scanOf("dev", terraformFailures("../"+module, calledFailure("AWS-0086", asUsed, 5, 8, "main.tf"), calledFailure("AWS-0094", asUsed, 5, 8, "main.tf"))),
		})
		mustFind(t, s,
			wholeAsUsed,
			"AWS-0090 @ mods/plain/main.tf:5 (aws_s3_bucket.in_module) aws_s3_bucket.in_module",
			"AWS-0094 @ mods/plain/main.tf:5 (module.plain) module.plain",
		)
		if got := fmt.Sprint(s.res.Stats["configChecksFailed"], s.res.Stats["configChecksSeenTwice"]); got != "3 1" {
			t.Errorf("failed and seen twice: %s, want 3 1", got)
		}
	})

	// Another check, another file or other lines make it another failure.
	t.Run("only the same check at the same lines of the same file", func(t *testing.T) {
		for name, other := range map[string]trivyx.Result{
			"another check": terraformFailures("../"+module, calledFailure("AWS-0087", asUsed, 5, 8, "main.tf")),
			"another line":  terraformFailures("../"+module, calledFailure("AWS-0086", asUsed, 6, 8, "main.tf")),
			"another end":   terraformFailures("../"+module, calledFailure("AWS-0086", asUsed, 5, 9, "main.tf")),
			"another file":  terraformFailures("../mods/plain/other.tf", calledFailure("AWS-0086", asUsed, 5, 8, "main.tf")),
		} {
			s := newScan(t, t.TempDir(), "")
			s.addMisconfigurations([]scanned{scanOf("", terraformFailures(module, ownFailure("AWS-0086", bucket, 5, 8))), scanOf("dev", other)})
			if n := len(s.res.Findings); n != 2 {
				t.Errorf("%s: %d findings, want both:\n  %s", name, n, strings.Join(found(s), "\n  "))
			}
			if _, counted := s.res.Stats["configChecksSeenTwice"]; counted {
				t.Errorf("%s: counted as seen twice", name)
			}
		}
	})

	// One scan never reports a folder both ways. If it ever does, nothing is taken for a repetition.
	t.Run("not within one scan", func(t *testing.T) {
		s := newScan(t, t.TempDir(), "")
		s.addMisconfigurations([]scanned{scanOf("",
			terraformFailures(module, ownFailure("AWS-0086", bucket, 5, 8)),
			terraformFailures(module, calledFailure("AWS-0086", asUsed, 5, 8, "envs/prod/main.tf")),
		)})
		mustFind(t, s, wholeOwn, wholeAsUsed)
	})

	// Two scans that both take the code for their own, or both for a module, report two things.
	t.Run("not two of a kind", func(t *testing.T) {
		s := newScan(t, t.TempDir(), "")
		s.addMisconfigurations([]scanned{
			scanOf("", terraformFailures(module, ownFailure("AWS-0086", bucket, 5, 8))),
			scanOf("dev", terraformFailures("../"+module, ownFailure("AWS-0086", bucket, 5, 8))),
		})
		mustFind(t, s, wholeOwn, wholeOwn+"#2")
		s = newScan(t, t.TempDir(), "")
		s.addMisconfigurations([]scanned{
			scanOf("dev", terraformFailures("../"+module, calledFailure("AWS-0086", asUsed, 5, 8, "main.tf"))),
			scanOf("proc", terraformFailures("../"+module, calledFailure("AWS-0086", asUsed, 5, 8, "main.tf"))),
		})
		mustFind(t, s, wholeAsUsed, wholeAsUsed+"#2")
	})

	// Three scans, two of which use the module: the scan of the tree's own report goes, the two others stay.
	t.Run("used from two folders", func(t *testing.T) {
		s := newScan(t, t.TempDir(), "")
		s.addMisconfigurations([]scanned{
			scanOf("", own),
			scanOf("dev", used),
			scanOf("proc", used),
		})
		mustFind(t, s, wholeAsUsed, wholeAsUsed+"#2", settingAsUsed, settingAsUsed+"#2")
		if got := fmt.Sprint(s.res.Stats["configChecksFailed"], s.res.Stats["configChecksSeenTwice"]); got != "4 2" {
			t.Errorf("failed and seen twice: %s, want 4 2", got)
		}
	})

	// A setting of a resource in code of its own has a step too — the resource, in the same folder. That does
	// not make the code a module.
	t.Run("a step in the same folder is no use from elsewhere", func(t *testing.T) {
		s := newScan(t, t.TempDir(), "")
		s.addMisconfigurations([]scanned{
			scanOf("", terraformFailures(module, ownSetting("AWS-0092", bucket, module, 7, 5, 8))),
			scanOf("dev", terraformFailures("../"+module, ownSetting("AWS-0092", bucket, "../"+module, 7, 5, 8))),
		})
		mustFind(t, s, settingOwn, settingOwn+"#2")
		// A module in the folder below is another folder.
		s = newScan(t, t.TempDir(), "")
		s.addMisconfigurations([]scanned{
			scanOf("", terraformFailures("mods/plain/inner/main.tf", ownFailure("AWS-0086", bucket, 5, 8))),
			scanOf("dev", terraformFailures("../mods/plain/inner/main.tf", calledFailure("AWS-0086", "module.inner", 5, 8, "../mods/plain/main.tf"))),
		})
		mustFind(t, s, "AWS-0086 @ mods/plain/inner/main.tf:5 (module.inner) module.inner")
	})

	// Only Terraform code is read in two ways. What another scanner reports twice is reported twice.
	t.Run("nothing but Terraform", func(t *testing.T) {
		for _, kind := range []string{"cloudformation", "kubernetes", "terraformplan", "terraformplan-snapshot", "helm", ""} {
			a := terraformFailures(module, ownFailure("AWS-0086", bucket, 5, 8))
			b := terraformFailures("../"+module, calledFailure("AWS-0086", asUsed, 5, 8, "main.tf"))
			for i, pair := range [][2]string{{kind, typeTerraform}, {typeTerraform, kind}, {kind, kind}} {
				a.Type, b.Type = pair[0], pair[1]
				s := newScan(t, t.TempDir(), "")
				s.addMisconfigurations([]scanned{scanOf("", a), scanOf("dev", b)})
				if n := len(s.res.Findings); n != 2 {
					t.Errorf("%q, case %d: %d findings, want both", kind, i, n)
				}
			}
		}
	})

	// A failure in a file that is not the project's is reported where the project's code uses the module: that
	// is another place, and no repetition of anything.
	t.Run("not what lies in a downloaded module", func(t *testing.T) {
		const downloaded = ".terraform/modules/store/main.tf"
		s := newScan(t, t.TempDir(), "")
		if !s.env.Foreign(downloaded) {
			t.Fatal("a downloaded module counts as the project's own")
		}
		s.addMisconfigurations([]scanned{
			scanOf("", terraformFailures(downloaded, calledFailure("AWS-0086", "module.store", 5, 8, "main.tf"))),
			scanOf("dev", terraformFailures("../"+downloaded, calledFailure("AWS-0086", "module.store", 5, 8, "main.tf"))),
		})
		if n := len(s.res.Findings); n != 2 {
			t.Errorf("%d findings, want one for each folder that uses the module:\n  %s", n, strings.Join(found(s), "\n  "))
		}
	})
}

// How Trivy came to a file, read off the steps of a failure.
func TestViewOf(t *testing.T) {
	steps := func(files ...string) trivyx.CauseMetadata {
		var cause trivyx.CauseMetadata
		for _, file := range files {
			cause.Occurrences = append(cause.Occurrences, step("x", file, 1, 2))
		}
		return cause
	}
	for _, c := range []struct {
		name, sub, rel string
		cause          trivyx.CauseMetadata
		want           view
	}{
		{"no steps", "", "mods/plain/main.tf", steps(), viewRoot},
		{"a step in the file itself", "", "mods/plain/main.tf", steps("mods/plain/main.tf"), viewRoot},
		{"a step in another file of the folder", "", "mods/plain/main.tf", steps("mods/plain/variables.tf"), viewRoot},
		{"the last step in the folder above", "", "mods/plain/main.tf", steps("mods/plain/main.tf", "mods/main.tf"), viewCalled},
		{"the last step in the folder below", "", "mods/main.tf", steps("mods/plain/main.tf"), viewCalled},
		{"the last step in a folder beside", "", "mods/plain/main.tf", steps("envs/prod/main.tf"), viewCalled},
		{"at the top of the tree", "", "main.tf", steps("main.tf"), viewRoot},
		{"used from the top of the tree", "", "mods/plain/main.tf", steps("main.tf"), viewCalled},
		{"in a folder scanned by itself", "dev", "dev/main.tf", steps("main.tf"), viewRoot},
		{"used from a folder scanned by itself", "dev", "mods/plain/main.tf", steps("../mods/plain/main.tf", "main.tf"), viewCalled},
		{"only the last step counts", "", "mods/plain/main.tf", steps("envs/prod/main.tf", "mods/plain/main.tf"), viewRoot},
		{"a last step outside the tree", "", "mods/plain/main.tf", steps("../elsewhere/main.tf"), viewCalled},
		{"a last step without a file", "", "mods/plain/main.tf", steps(""), viewCalled},
	} {
		if got := viewOf(c.sub, c.rel, c.cause); got != c.want {
			t.Errorf("%s: view %d, want %d", c.name, got, c.want)
		}
	}
}

// What seenTwice marks, on its own: the failure seen as code of its own that another scan saw as a module.
func TestSeenTwice(t *testing.T) {
	at := func(view view, line int) place {
		return place{path: "m/main.tf", line: line, endLine: line + 2, resource: "aws_s3_bucket.b", view: view}
	}
	check := func(scan int, view view, line int) failedCheck {
		return failedCheck{scan: scan, terraform: true, m: trivyx.Misconfiguration{ID: "AWS-0086"}, at: at(view, line)}
	}
	for name, c := range map[string]struct {
		in   []failedCheck
		want []int
	}{
		"nothing":                 {nil, nil},
		"one":                     {[]failedCheck{check(0, viewRoot, 1)}, nil},
		"the pair":                {[]failedCheck{check(0, viewRoot, 1), check(1, viewCalled, 1)}, []int{0}},
		"the pair, turned":        {[]failedCheck{check(1, viewCalled, 1), check(0, viewRoot, 1)}, []int{1}},
		"the same scan":           {[]failedCheck{check(0, viewRoot, 1), check(0, viewCalled, 1)}, nil},
		"two own":                 {[]failedCheck{check(0, viewRoot, 1), check(1, viewRoot, 1)}, nil},
		"two called":              {[]failedCheck{check(0, viewCalled, 1), check(1, viewCalled, 1)}, nil},
		"a place that is neither": {[]failedCheck{check(0, viewNone, 1), check(1, viewCalled, 1)}, nil},
		"neither, the other way":  {[]failedCheck{check(0, viewRoot, 1), check(1, viewNone, 1)}, nil},
		"other lines":             {[]failedCheck{check(0, viewRoot, 1), check(1, viewCalled, 2)}, nil},
		"two own, one called": {
			[]failedCheck{check(0, viewRoot, 1), check(2, viewRoot, 1), check(1, viewCalled, 1)}, []int{0, 1},
		},
		"called by the same scan and by another": {
			[]failedCheck{check(0, viewRoot, 1), check(0, viewCalled, 1), check(1, viewCalled, 1)}, []int{0},
		},
	} {
		got := seenTwice(c.in)
		var marked []int
		for i := range c.in {
			if got[i] {
				marked = append(marked, i)
			}
		}
		if fmt.Sprint(marked) != fmt.Sprint(c.want) || len(got) != len(c.want) {
			t.Errorf("%s: marked %v, want %v", name, marked, c.want)
		}
	}
	// Not Terraform: never.
	pair := []failedCheck{check(0, viewRoot, 1), check(1, viewCalled, 1)}
	for i := range pair {
		other := []failedCheck{pair[0], pair[1]}
		other[i].terraform = false
		if got := seenTwice(other); len(got) != 0 {
			t.Errorf("with number %d not Terraform: marked %v", i, got)
		}
	}
}
