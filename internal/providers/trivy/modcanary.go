package trivy

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"

	"github.com/seraphicness/secgate/internal/trivyx"
)

// What the module canary plants.
const (
	canaryAway   = "secgate_canary_away"
	canaryCached = "secgate_canary_cached"
	canaryFetch  = "secgate_canary_fetch"
	// canaryAddress is an address Trivy takes for a module to download. Should the block ever fail, the name
	// leads nowhere: ".invalid" is never resolved (RFC 6761).
	canaryAddress = "https://secgate.invalid/canary.zip"
	// blockedDownload is how the reason starts that Trivy gives for a module it did not fetch because it could
	// not make its folder for downloaded modules.
	blockedDownload = "failed to locate cache directory"
	loadFailed      = "Failed to load module."
	// The buckets of the canary for the functions that read files, and the check that fails for a public one.
	canarySeen   = "aws_s3_bucket.secgate_canary_seen"
	canaryHidden = "aws_s3_bucket.secgate_canary_hidden"
	canaryPublic = "AWS-0092"
)

// moduleCanary proves, on every run, what the scan of the tree relies on to keep Trivy from carrying anything
// of the machine into its results:
//
//   - a Terraform module read from a folder outside the scanned one is named in the log, whether the code
//     gives its path or the list of downloaded modules does — which is how such a run is noticed and
//     discarded (withoutTerraform);
//   - a module that would have to be downloaded is given up on before a connection is opened (shutIn);
//   - the functions with which Terraform code reads files see the scanned folder and nothing outside it.
func (s *scan) moduleCanary(ctx context.Context, cache string) error {
	dir, err := s.canaryDir("modules")
	if err != nil {
		return err
	}
	outside := filepath.ToSlash(filepath.Join(dir, "outside", "main.tf"))
	err = plant(dir, map[string]string{
		"outside/main.tf":   "output \"canary\" {\n  value = \"canary\"\n}\n",
		"tree/away/main.tf": fmt.Sprintf("module %q {\n  source = \"../../outside\"\n}\n", canaryAway),
		// Listed as downloaded into a folder outside. Its source leads nowhere: only the list can.
		"tree/cached/main.tf": fmt.Sprintf("module %q {\n  source = \"./missing\"\n}\n", canaryCached),
		"tree/cached/.terraform/modules/modules.json": fmt.Sprintf(
			"{\"Modules\":[{\"Key\":\"\",\"Source\":\"\",\"Dir\":\".\"},{\"Key\":%q,\"Source\":\"./missing\",\"Dir\":\"../../outside\"}]}\n", canaryCached),
		"tree/fetch/main.tf": fmt.Sprintf("module %q {\n  source = %q\n}\n", canaryFetch, canaryAddress),
		// A file in the scanned folder is seen. The same question about a file outside is answered with no,
		// asked by a relative path and by the full one.
		"tree/files/data.tfvars": "canary = \"canary\"\n",
		"tree/files/main.tf": publicIfExists("secgate_canary_seen", "data.tfvars") +
			publicIfExists("secgate_canary_hidden", "../../outside/main.tf") +
			publicIfExists("secgate_canary_hidden_too", outside),
	})
	if err != nil {
		return err
	}
	tree := filepath.Join(dir, "tree")
	run := trivyRun{
		name: "canary-modules", scanner: scannerMisconfig, target: tree, root: tree,
		cache: cache, flags: misconfigFlags(misconfigScanners), planted: true,
	}
	out, lines, err := s.probe(ctx, run)
	if err != nil {
		return err
	}
	if missing := moduleCanaryMissing(run, lines, out.report); len(missing) > 0 {
		return canaryFailed("Terraform 모듈", missing)
	}
	return nil
}

// publicIfExists is Terraform code for a storage bucket that is public when a file exists at the given path.
func publicIfExists(name, file string) string {
	return fmt.Sprintf("resource \"aws_s3_bucket\" %q {\n  bucket = %q\n  acl    = %s\n}\n",
		name, strings.ReplaceAll(name, "_", "-"), whenExists(file))
}

// whenExists is the Terraform expression for the access of a storage bucket that is public when a file
// exists at the given path.
func whenExists(file string) string {
	return "fileexists(" + hclString(file) + ") ? \"public-read\" : \"private\""
}

// moduleCanaryMissing lists what the run of the module canary lacks, given its log and its report.
func moduleCanaryMissing(run trivyRun, lines []trivyx.LogLine, report *trivyx.Report) (missing []string) {
	outside := make(map[string]bool)
	blocked := 0
	for _, line := range lines {
		if name, out := outsideModule(run, line); out {
			outside[name] = true
		}
		if line.Level != trivyx.LevelWarn && line.Level != trivyx.LevelError {
			continue
		}
		if line.Level == trivyx.LevelError && strings.HasPrefix(line.Text, loadFailed) {
			file, _, _ := splitRange(line.Attrs["loc"])
			switch {
			case file != "fetch/main.tf":
				missing = append(missing, "내려받을 것이 없는 모듈을 불러오지 못함")
			case !strings.HasPrefix(line.Attrs["err"], blockedDownload):
				missing = append(missing, "모듈을 내려받지 못하게 막아 둔 장치가 듣지 않음")
			default:
				blocked++
			}
			continue
		}
		if rule, known := ruleFor(line); !known || rule.verdict != logFine {
			missing = append(missing, "예상하지 못한 기록 "+line.Level+" "+quoted(line.Text))
		}
	}
	if !outside["module."+canaryAway] {
		missing = append(missing, "검사 대상 밖의 폴더를 모듈로 읽은 것이 로그에 남지 않음")
	}
	if !outside["module."+canaryCached] {
		missing = append(missing, "내려받은 모듈 목록을 따라 검사 대상 밖의 폴더를 읽은 것이 로그에 남지 않음")
	}
	if outside["module."+canaryFetch] {
		missing = append(missing, "내려받아야 하는 모듈을 검사 대상 밖에서 읽음")
	}
	if blocked != 1 && len(missing) == 0 {
		missing = append(missing, "내려받아야 하는 모듈을 포기했다는 기록이 없음")
	}

	seen, hidden := 0, 0
	if files := resultAt(report, "files/main.tf"); files != nil {
		for _, m := range files.Misconfigurations {
			if m.ID != canaryPublic || m.Status != trivyx.StatusFail {
				continue
			}
			switch resource := m.CauseMetadata.Resource; {
			case resource == canarySeen:
				seen++
			case strings.HasPrefix(resource, canaryHidden):
				hidden++
			}
		}
	}
	if seen != 1 {
		missing = append(missing, "Terraform 코드가 검사 대상 안의 파일을 보지 못함")
	}
	if hidden != 0 {
		missing = append(missing, "Terraform 코드가 검사 대상 밖의 파일을 봄")
	}
	return missing
}
