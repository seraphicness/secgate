// Package checkov examines infrastructure code, container build files and CI pipeline definitions with Checkov:
// Terraform (code, JSON and saved plans), CloudFormation, Kubernetes manifests, Helm charts, Kustomize
// overlays, ARM and Bicep templates, serverless.yml, Ansible playbooks, Argo workflows, Dockerfiles, and the
// pipeline files of GitHub Actions, GitLab CI, Bitbucket, CircleCI and Azure Pipelines. Its findings stand
// beside those of the Trivy provider under the same checks: a finding's provider ("checkov") and id (Checkov's
// own, "CKV_AWS_24", never one of Trivy's) say which tool said what.
//
// What about Checkov shapes this provider. Every point was verified against the pinned image (bridgecrew/
// checkov 3.4.15, by digest) — by reading its source (named in brackets, below checkov/ in site-packages) and by
// running it, unless one of the two is named alone:
//
//   - It runs only in its container (toolchain.RunContainer) with the defaults locked down: no network, a
//     read-only root, no capabilities. Nothing is relaxed. Its entry point is not the image's /entrypoint.sh,
//     which, when GITHUB_ACTIONS is "true", rewrites the Git configuration and passes platform settings, but the
//     checkov program itself. The container gets no variable of secgate's environment, so no API key
//     (BC_API_KEY, PRISMA_API_URL) can reach it: only HOME, LOG_LEVEL and the two variables below are set.
//   - It takes orders from the tree. A ".checkov.yaml" or ".checkov.yml" in the folder it scans, in the
//     directory it runs in or in the home directory can skip checks, frameworks and paths, and what it skips
//     leaves no trace in the report [common/util/config_utils.py; run]. Comments ("checkov:skip=…"),
//     Kubernetes annotations ("checkov.io/skip…") and CloudFormation and ARM metadata skip single checks; those
//     do show in the report, as skipped. No option switches them off. So Checkov scans a private copy of the
//     project's files (copy.go) in which no configuration file is copied and — unless policy.suppressions is
//     "honor" — every suppression is disarmed (disarm.go). A check that is still skipped after that is reported
//     as a gap ("gap.suppressed"), never as passed. A baseline (--baseline) is only read when it is named, and it
//     never is. With "honor", the inline suppressions take effect and are counted in a note; the configuration
//     files never do: they can do much more than suppress (pick frameworks, load checks from a folder, change
//     the output).
//   - Its own walk leaves out every folder and file whose name begins with a dot and folders called
//     node_modules, .terraform and .serverless, without a word [common/runners/base_runner.py]. That is switched
//     off (CKV_IGNORE_HIDDEN_DIRECTORIES=false, CKV_IGNORED_DIRECTORIES naming no folder): the copy already
//     holds only what secgate counts as the project's files.
//   - It reaches for the network on its own: for the platform's check metadata, unless --skip-download is
//     given (run: a request to the platform's API, refused by the missing network, then a warning), and for
//     Terraform modules that are not local paths, which it downloads only when told to and is never told to
//     here. Such a module is reported as not examined, at the line that calls it ("gap.terraform-module"); a
//     module named by a path outside the tree is not in the copy ("gap.terraform-outside").
//   - It leaves things out without saying so: a container build file it cannot parse or that is empty, a
//     workflow that does not match the schema of GitHub Actions [github_actions/utils.py parse_file], a file
//     named "Dockerfile-prod" or "Containerfile" [common/util/dockerfile.py DOCKERFILE_MASK]. secgate lists the
//     container build files and workflows it copied and reports each one that the report does not mention
//     ("gap.iac-unreported"), and each file named like a container build file that Checkov will not read
//     ("gap.dockerfile-name"). Files it could not parse are listed in its report and become gaps
//     ("gap.iac-unparsed"); note that its Terraform plan reader tries every .json file, so a JSON file with
//     comments shows up there.
//   - A scan that did not work looks like a scan that found nothing. Beside the copy lies a canary (canary.go):
//     a planted file for every framework run, each of which must fail one known check, or the run is thrown
//     away. The list of frameworks run is the list of canaries.
//   - Its log is the only trace of a module it did not load or a chart it could not render. Every record of the
//     log is given a meaning (logs.go); one that has none becomes a gap ("gap.scanner-warning").
//   - A tree can make it crash or hang. A Chart.yaml whose name YAML 1.1 reads as a boolean ("name: on") makes
//     its Helm runner raise TypeError; with the Helm framework alone it exits with code 2, with all frameworks
//     its pool of worker processes stopped without exiting (run, 3.4.15). Either way the run ends as an error:
//     a crash by its exit code, a hang by the time limit (40 minutes) — never as a pass.
//   - Its report is a list of framework reports, a single framework report, or a bare summary, depending on how
//     many frameworks produced results [run]. It is read strictly (report.go): every field of the pinned
//     version is known, an unknown one is an error, and so are a duplicate key, the counts of the summary
//     disagreeing with the lists, and another version. Its exit code must be 1 (the canary always fails).
//
// Severity. Checkov gives a severity only with an account on its commercial platform; without one every result
// carries none (run: "severity": null throughout). A result without a severity is "high": nobody rated it, which
// is not the same as harmless, and a policy can lower it. A severity the report does give is used.
//
// Where a finding is placed. In the file and at the lines Checkov names; a finding in a module that lies in the
// tree is placed in the module's file. Two exceptions: for a Helm chart Checkov names the rendered file below the
// chart's own name ("chart/<name>/templates/x.yaml"), which is mapped back to the template, without lines (they
// count lines of the rendered manifest); for Kustomize it names the kustomization file, also without lines. The
// anchor of a finding is the framework and the resource, so a line moving does not change its identity.
//
// Checks. Findings about a Dockerfile are filed under container.build, those about a CI pipeline under
// ci.workflow, all others under iac.misconfig.
//
// Settings: none besides the common ones (enabled, timeout); any other key under providers.checkov is an error.
//
// What this provider does not examine. Where it can tell for a given file, it reports a gap for that file; the
// rest is pinned down by TestKnownGaps:
//
//   - secrets (Checkov's secrets framework): the "secret.files" check of other providers does that, and
//     Checkov's own check of whether a secret is live needs the network;
//   - vulnerable packages and images (sca_package, sca_image) and SAST: those frameworks need an account on the
//     commercial platform; the settings of GitHub, GitLab and Bitbucket repositories (*_configuration): they are
//     fetched from the platform's API; OpenAPI documents; and the generic json and yaml frameworks, which have
//     no checks of their own;
//   - Terraform modules that are not in the tree, and whatever depends on variables without a value in the tree;
//   - of a Helm chart: everything that depends on values other than the defaults, and sub-charts that would be
//     downloaded ("gap.helm-partial"); of Kustomize: remote bases;
//   - files whose ending Checkov does not read: an upper-case ending (".YAML", ".TF"), YAML in a file with
//     another ending, a container build file under another name (reported, "gap.dockerfile-name");
//   - a Terraform, CloudFormation, Kubernetes or other file that Checkov reads and on which no check applies
//     (only data sources or variables, a kind of resource no check knows): it does not appear in the report, and
//     cannot be told apart from a file Checkov passed over;
//   - a GitHub Actions workflow below .github/workflows of another folder than the root is read like one at the
//     root (Checkov's rule), and a GitHub Actions workflow file outside .github/workflows is not one;
//   - what a link in the tree points to: links are not followed, and not reported;
//   - files above the read limit (8 MiB) or that cannot be read (reported, "gap.too-large", "gap.unreadable").
package checkov

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"
	"time"

	"github.com/seraphicness/secgate/internal/checks"
	"github.com/seraphicness/secgate/internal/core"
	"github.com/seraphicness/secgate/internal/engine"
	"github.com/seraphicness/secgate/internal/toolchain"
)

// ID is the provider's name in configuration and results.
const ID = "checkov"

const (
	// imageName is the key of the pinned image; version is its tag, which the report must repeat.
	imageName = "checkov"
	version   = "3.4.15"
	// maxOutput bounds the report. A report lists every check that passed, with the configuration it judged.
	maxOutput = 256 << 20
	// toolTimeout bounds one run of Checkov; the provider's own time limit still applies.
	toolTimeout = 40 * time.Minute
)

// containerRunner runs a container. It is the toolchain's RunContainer, replaced in tests.
type containerRunner func(ctx context.Context, c toolchain.Container) (*toolchain.Output, error)

type provider struct {
	run containerRunner
	// canaryName names the canary folder; tests that replay a recorded report fix it.
	canaryName func() (string, error)
}

// New returns the provider.
func New() engine.Provider { return provider{} }

func (provider) Info() engine.ProviderInfo {
	return engine.ProviderInfo{
		ID:      ID,
		Title:   "Checkov — IaC · Dockerfile · CI 파이프라인 설정",
		Stage:   core.StageSource,
		Checks:  []engine.CheckSpec{checks.IaCMisconfig, checks.ContainerBuild, checks.CIWorkflow},
		Timeout: 45 * time.Minute,
	}
}

// settings are the keys under providers.checkov besides the common ones: none.
type settings struct{}

// Applicable reports whether the tree holds a file one of the frameworks would read.
func (provider) Applicable(_ context.Context, env *engine.Env) (bool, string, error) {
	found := false
	charts := map[string]bool{}
	err := env.Walk(func(rel string, _ fs.DirEntry) error {
		base := baseName(rel)
		if wanted(rel, charts) || looksLikeDockerfile.MatchString(base) {
			found = true
			return filepath.SkipAll
		}
		return nil
	})
	if err != nil {
		return false, "", err
	}
	if !found {
		return false, "Checkov 가 읽는 형식의 파일(.tf, .yaml, .json, Dockerfile 등)이 없어요", nil
	}
	return true, "", nil
}

func (p provider) Run(ctx context.Context, env *engine.Env) (*core.Result, error) {
	res := core.NewResult(ID, core.StageSource)
	res.Stats = make(map[string]any)
	var cfg settings
	if err := env.Decode(&cfg); err != nil {
		return res, err
	}
	run := p.run
	if run == nil {
		if env.Tools == nil {
			return res, errors.New("도구 실행기가 없어요")
		}
		run = env.Tools.RunContainer
		img, err := env.Tools.Image(imageName)
		if err != nil {
			return res, err
		}
		if img.Tag != version {
			return res, fmt.Errorf("고정된 Checkov 이미지의 버전(%s)이 이 제공자가 검증된 버전(%s)과 달라요", img.Tag, version)
		}
		res.Tool = &core.ToolInfo{Name: "checkov", Version: img.Tag, Digest: img.Digest}
	}
	s := &scan{env: env, res: res, honor: env.HonorSuppressions(), canaryName: p.canaryName}
	if s.canaryName == nil {
		s.canaryName = newCanaryName
	}
	return res, s.do(ctx, run)
}
