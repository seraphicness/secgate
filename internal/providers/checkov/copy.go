package checkov

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/seraphicness/secgate/internal/engine"
)

// Checkov never sees the examined tree itself. It sees a private copy (the scan directory, mounted read-only),
// made of the project's files that one of the frameworks run here reads:
//
//   - The copy holds exactly the files secgate counts as the project's (engine.Env.Walk: what Git tracks, never
//     .git, never what tools fill, minus the configured exclusions). Checkov's own walk leaves out every folder
//     and file whose name begins with a dot, and folders called node_modules, .terraform or .serverless
//     (common/runners/base_runner.py, filter_ignored_paths); that is switched off (CKV_IGNORE_HIDDEN_DIRECTORIES,
//     CKV_IGNORED_DIRECTORIES), so the copy is what it walks.
//   - Checkov reads ".checkov.yaml" or ".checkov.yml" in the folder it is pointed at, in the directory it runs
//     in and in the home directory (common/util/config_utils.py), and such a file can skip checks, frameworks
//     and paths without a trace in the report (run). No such file is copied; the directory it runs in and its
//     home are empty folders of the container.
//   - Unless suppressions are honoured, every suppression a file of the copy holds is disarmed (disarm.go).
//   - Beside the copy of the tree lies the canary (canary.go), in a folder with a random name.

const (
	// scanRoot is where the scan directory is mounted in the container; scanTree is the copy of the tree in it.
	scanRoot = "/scan"
	scanTree = scanRoot + "/" + treeDir
	treeDir  = "tree"
	// maxFiles and maxBytes bound the copy.
	maxFiles = 200_000
	maxBytes = 2 << 30
)

// copyExtensions are the endings of the files the frameworks run here read: Terraform (.tf, .hcl, .tfvars,
// .tf.json), the frameworks that read JSON or YAML (CloudFormation also .template), Bicep. Checkov compares
// endings case-sensitively (os.path.splitext), and so does this list.
var copyExtensions = map[string]bool{
	".tf": true, ".hcl": true, ".tfvars": true, ".json": true, ".yml": true, ".yaml": true, ".template": true,
	".bicep": true,
}

// checkovDockerfile is common/util/dockerfile.py DOCKERFILE_MASK, the names Checkov takes for a container build
// file: "Dockerfile", "x.Dockerfile", "Dockerfile.x", with a capital or a small d. The mask's negative look-behind
// (not ending in ".dockerignore") is checked in isCheckovDockerfile.
var checkovDockerfile = regexp.MustCompile(`^(?:.+\.)?[Dd]ockerfile(?:\..+)?$`)

func isCheckovDockerfile(base string) bool {
	return checkovDockerfile.MatchString(base) && !strings.HasSuffix(base, ".dockerignore") && !strings.HasSuffix(base, ".Dockerignore")
}

// looksLikeDockerfile is the wider rule for a name that is meant as a container build file: any case,
// "Containerfile", and a dash or underscore after the word ("Dockerfile-prod", "dockerfile_dev").
var looksLikeDockerfile = regexp.MustCompile(`(?i)^((dockerfile|containerfile)([-_.].*)?|.+\.(dockerfile|containerfile))$`)

// isWorkflow is github_actions/utils.py is_workflow_file: a path containing ".github/workflows/" that ends in
// "yml" or "yaml".
func isWorkflow(rel string) bool {
	p := "/" + rel
	return strings.Contains(p, "/.github/workflows/") && (strings.HasSuffix(p, "yml") || strings.HasSuffix(p, "yaml"))
}

// isConfigFile reports a Checkov configuration file.
func isConfigFile(base string) bool { return base == ".checkov.yaml" || base == ".checkov.yml" }

// inventory is what was put into the scan directory, and what was left out.
type inventory struct {
	// files are the repository-relative paths of the files copied.
	files map[string]bool
	// dockerfiles and workflows are the copied files that Checkov must report on when it read them.
	dockerfiles []string
	workflows   []string
	// charts are the folders holding a Chart.yaml ("" for the root).
	charts []string
	// modules are the module calls in the Terraform files.
	modules []moduleRef
	// misnamed are files named as container build files that Checkov does not take for one.
	misnamed []string
	// configs are the Checkov configuration files that were not copied.
	configs []string
	// tooLarge and unreadable are files that would have been copied.
	tooLarge   []string
	unreadable []string
	// disarmed counts the suppressions disarmed, per file.
	disarmed map[string]int
	bytes    int64
}

// wanted reports whether a file goes into the copy.
func wanted(rel string, charts map[string]bool) bool {
	base := path.Base(rel)
	if isConfigFile(base) {
		return false
	}
	if isCheckovDockerfile(base) {
		return true
	}
	ext := path.Ext(base)
	if strings.HasSuffix(base, ".tf.json") {
		ext = ".json"
	}
	if copyExtensions[ext] {
		return true
	}
	// A Helm chart is rendered as a whole: templates of any name, helpers, files it reads.
	for dir := path.Dir(rel); ; dir = path.Dir(dir) {
		if dir == "." {
			return charts[""]
		}
		if charts[dir] {
			return true
		}
	}
}

// buildCopy writes the copy of the tree into dst (the tree folder of the scan directory).
func buildCopy(env *engine.Env, dst string, honor bool) (*inventory, error) {
	var all []string
	charts := make(map[string]bool)
	err := env.Walk(func(rel string, _ fs.DirEntry) error {
		if len(all) >= maxFiles {
			return fmt.Errorf("검사 대상 파일이 너무 많아요 (%d개 넘음). secgate.yml 의 exclude 로 범위를 줄여 주세요", maxFiles)
		}
		all = append(all, rel)
		if path.Base(rel) == "Chart.yaml" {
			dir := path.Dir(rel)
			if dir == "." {
				dir = ""
			}
			charts[dir] = true
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("저장소의 파일 목록을 만들지 못했어요: %w", err)
	}
	sort.Strings(all)

	inv := &inventory{files: make(map[string]bool), disarmed: make(map[string]int)}
	for dir := range charts {
		inv.charts = append(inv.charts, dir)
	}
	sort.Strings(inv.charts)
	for _, rel := range all {
		base := path.Base(rel)
		switch {
		case isConfigFile(base):
			inv.configs = append(inv.configs, rel)
			continue
		case looksLikeDockerfile.MatchString(base) && !isCheckovDockerfile(base):
			inv.misnamed = append(inv.misnamed, rel)
			continue
		case !wanted(rel, charts):
			continue
		}
		data, err := env.ReadFile(rel)
		switch {
		case errors.Is(err, engine.ErrTooLarge):
			inv.tooLarge = append(inv.tooLarge, rel)
			continue
		case err != nil:
			inv.unreadable = append(inv.unreadable, rel)
			continue
		}
		if inv.bytes += int64(len(data)); inv.bytes > maxBytes {
			return nil, fmt.Errorf("검사할 파일이 모두 합쳐 너무 커요 (%d바이트 넘음). secgate.yml 의 exclude 로 범위를 줄여 주세요", int64(maxBytes))
		}
		if !honor {
			var n int
			if data, n = disarm(data); n > 0 {
				inv.disarmed[rel] = n
			}
		}
		target := filepath.Join(dst, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
			return nil, err
		}
		if err := os.WriteFile(target, data, 0o644); err != nil {
			return nil, err
		}
		inv.files[rel] = true
		if isCheckovDockerfile(base) {
			inv.dockerfiles = append(inv.dockerfiles, rel)
		}
		if isWorkflow(rel) {
			inv.workflows = append(inv.workflows, rel)
		}
		if strings.HasSuffix(base, ".tf") {
			inv.modules = append(inv.modules, findModules(rel, data)...)
		}
	}
	return inv, nil
}
