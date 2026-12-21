package main

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/seraphicness/secgate/internal/config"
	"github.com/seraphicness/secgate/internal/policy"
)

// Bounds on the files this command reads itself.
const (
	maxConfigBytes   = 4 << 20
	maxBaselineBytes = 64 << 20
	maxDecisionBytes = 512 << 20
	maxRunBytes      = 1 << 20
)

// placement says where the configuration and the policy files may come from.
type placement struct {
	tree       string // resolved examined tree
	configFlag string // --config, "" when not given
	policyFlag string // --policy-dir, "" when not given
	defaults   bool   // --defaults
	trustTree  bool   // --trust-tree-config
}

// configChoice is the configuration chosen for a run and where it came from.
type configChoice struct {
	cfg *config.Config
	// source is "file" or "default".
	source string
	path   string // resolved path of the file; "" for the defaults
	sha256 string // of the file's bytes; "" for the defaults
	inTree bool   // the file lies in the examined tree (only with --trust-tree-config)
	// ignored names a configuration file of the tree that was not used (with --defaults).
	ignored string
}

// chooseConfig applies the rules of the package documentation. Every refusal names the option that would
// lift it: the refusal must not look like a defect.
func chooseConfig(p placement) (*configChoice, error) {
	if p.defaults && p.configFlag != "" {
		return nil, usagef("--config 와 --defaults 는 함께 쓸 수 없어요")
	}
	path := ""
	switch {
	case p.configFlag != "":
		path = p.configFlag
	case p.trustTree && !p.defaults:
		if found, ok := config.Discover(p.tree); ok {
			path = found
		}
	}
	if path == "" {
		choice := &configChoice{cfg: config.Default(), source: "default"}
		if found, ok := config.Discover(p.tree); ok {
			if !p.defaults {
				return nil, fmt.Errorf("검사할 트리 안에 설정 파일(%s)이 있지만 쓰지 않아요: 검사받는 트리가 자기 설정을 고를 수 없어요. "+
					"트리 밖의 설정을 --config 로 주거나, 기본 설정이면 --defaults, 이 파일을 믿고 쓰려면 --trust-tree-config 를 주세요", relTo(p.tree, found))
			}
			choice.ignored = relTo(p.tree, found)
		}
		return choice, nil
	}
	resolved, err := resolvePath(path)
	if err != nil {
		return nil, fmt.Errorf("설정 파일 경로를 확인하지 못했어요: %w", err)
	}
	inTree := within(resolved, p.tree)
	if inTree && !p.trustTree {
		return nil, fmt.Errorf("설정 파일 %s 가 검사할 트리 안에 있어요. 검사받는 트리가 자기 판정 기준을 바꿀 수 없도록 트리 밖의 설정만 써요 "+
			"(이 파일을 믿고 쓰려면 --trust-tree-config)", path)
	}
	data, err := readBounded(resolved, maxConfigBytes)
	if err != nil {
		return nil, fmt.Errorf("설정 파일을 읽지 못했어요: %w", err)
	}
	cfg, err := config.Parse(data)
	if err != nil {
		return nil, fmt.Errorf("설정 파일 %s: %w", path, err)
	}
	cfg.Path = resolved
	sum := sha256.Sum256(data)
	return &configChoice{cfg: cfg, source: "file", path: resolved, sha256: hex.EncodeToString(sum[:]), inTree: inTree}, nil
}

// choosePolicyDir returns the folder the files of the configuration are read from, and whether it was made
// for this run (and has to be removed afterwards). It is never empty: an empty folder of our own is clearer
// than none, and keeps working should the engine's handling of an empty PolicyDir ever change.
func choosePolicyDir(p placement, c *configChoice) (dir string, temporary bool, err error) {
	switch {
	case p.policyFlag != "":
		dir, err = resolvePath(p.policyFlag)
		if err != nil {
			return "", false, fmt.Errorf("정책 폴더 경로를 확인하지 못했어요: %w", err)
		}
		info, err := os.Stat(dir)
		if err != nil || !info.IsDir() {
			return "", false, fmt.Errorf("정책 폴더 %s 가 없거나 폴더가 아니에요", p.policyFlag)
		}
	case c.source == "file":
		dir, err = resolvePath(c.cfg.Dir())
		if err != nil {
			return "", false, fmt.Errorf("정책 폴더 경로를 확인하지 못했어요: %w", err)
		}
	default:
		// The built-in defaults refer to no file. An empty folder of our own makes sure nothing is read from
		// anywhere else.
		dir, err = os.MkdirTemp("", "secgate-policy-*")
		if err != nil {
			return "", false, err
		}
		return dir, true, nil
	}
	if overlaps(dir, p.tree) && !p.trustTree {
		return "", false, fmt.Errorf("정책 폴더 %s 가 검사할 트리와 겹쳐요 (트리 안이거나 트리를 품고 있어요). 예외·기준선·확인 기록을 검사받는 트리에서 읽지 않도록 "+
			"트리와 겹치지 않는 폴더를 --policy-dir 로 주세요 (믿고 쓰려면 --trust-tree-config)", dir)
	}
	return dir, false, nil
}

// loadBaseline reads policy.baseline from the policy folder, when the configuration names one. A baseline
// that cannot be read stops the run: judging without it would block what was accepted, judging with a part
// of it is not possible.
func loadBaseline(cfg *config.Config, policyDir string) (*policy.Baseline, error) {
	if cfg.Policy.Baseline == "" {
		return nil, nil
	}
	data, err := readInside(policyDir, cfg.Policy.Baseline, maxBaselineBytes)
	if err != nil {
		return nil, fmt.Errorf("기준선(policy.baseline)을 읽지 못했어요: %w", err)
	}
	b, err := policy.ParseBaseline(data)
	if err != nil {
		return nil, fmt.Errorf("기준선(policy.baseline) %s: %w", cfg.Policy.Baseline, err)
	}
	return b, nil
}

// relTo names path relative to dir for a message, or the path itself when that is not possible.
func relTo(dir, path string) string {
	r, err := resolvePath(path)
	if err != nil {
		return path
	}
	if rel, err := relPath(dir, r); err == nil {
		return rel
	}
	return path
}

var errNotBelow = errors.New("not below")

func relPath(dir, p string) (string, error) {
	if !within(p, dir) {
		return "", errNotBelow
	}
	rel, err := filepath.Rel(dir, p)
	if err != nil {
		return "", err
	}
	return filepath.ToSlash(rel), nil
}
