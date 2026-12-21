package plugin

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"path/filepath"

	"github.com/seraphicness/secgate/internal/core"
	"github.com/seraphicness/secgate/internal/engine"
	"github.com/seraphicness/secgate/internal/glob"
)

// Definition describes a provider whose checks a plugin performs. Everything in it is fixed when secgate is
// built; where the plugin executable is and which hash it must have comes from the configuration.
type Definition struct {
	// Info is the provider's description. Its checks are the only ones the plugin may report on.
	Info engine.ProviderInfo
	// Plugin is the name the plugin must announce in its hello message, and its name in messages.
	Plugin string
	// Select decides whether a file is sent to the plugin, from its repository-relative path and its first
	// bytes (up to headBytes; fewer when the file is shorter).
	Select func(rel string, head []byte) bool
	// ApplyExclude makes the configuration's exclude list apply. Leave it off for checks that look for
	// credentials: a credential is a leak in any folder.
	ApplyExclude bool
	// Nothing is the reason given when no file of the tree is selected.
	Nothing string
}

// headBytes is how much of a file Select gets to see.
const headBytes = 8000

// Settings bounds.
const (
	defaultMaxFindings = 1000
	limitMaxFindings   = 100000
	defaultBatchBytes  = 32 << 20
	minBatchBytes      = 1 << 20
	limitBatchBytes    = 256 << 20
	// maxBatchFiles bounds how many files one run of the plugin gets.
	maxBatchFiles = 4096
	// maxFiles bounds how many files one provider run sends in all. Above it the run is an error.
	maxFiles = 200000
)

// Gap ids the host reports itself.
const (
	gapTooLarge   = "gap.file-too-large"
	gapUnreadable = "gap.file-unreadable"
)

// settings are the keys under providers.<id> besides the common ones. Anything else written there is an error.
type settings struct {
	// Path is the plugin executable: absolute, or relative to the folder of the policy files.
	Path string `yaml:"path"`
	// SHA256 is the hash the executable must have (lowercase hex). Required: an unpinned plugin never runs.
	SHA256 string `yaml:"sha256"`
	// MaxFindings bounds what one run of the plugin may report (default 1000, at most 100000).
	MaxFindings int `yaml:"maxFindings"`
	// BatchBytes bounds the content of the files sent to one run of the plugin (default 32 MiB, from 1 MiB to
	// 256 MiB). More files are sent to further runs.
	BatchBytes int `yaml:"batchBytes"`
}

type provider struct{ def Definition }

// NewProvider returns a provider that runs the plugin def describes.
func NewProvider(def Definition) engine.Provider { return provider{def: def} }

func (p provider) Info() engine.ProviderInfo { return p.def.Info }

// load reads and checks the settings. configured is false when neither path nor hash is given.
func (p provider) load(env *engine.Env) (cfg settings, configured bool, err error) {
	if err := env.Decode(&cfg); err != nil {
		return cfg, false, err
	}
	if cfg.Path == "" && cfg.SHA256 == "" {
		return cfg, false, nil
	}
	id := p.def.Info.ID
	switch {
	case cfg.Path == "":
		return cfg, true, fmt.Errorf("providers.%s.path 가 없어요", id)
	case !sha256Hex.MatchString(cfg.SHA256):
		return cfg, true, fmt.Errorf("providers.%s.sha256 은 소문자 16진수 64자여야 해요 (고정하지 않은 플러그인은 실행하지 않아요)", id)
	}
	if !filepath.IsAbs(cfg.Path) {
		if env.PolicyDir == "" {
			return cfg, true, fmt.Errorf("providers.%s.path 가 상대 경로인데 정책 폴더가 정해지지 않았어요. 절대 경로를 쓰거나 정책 폴더를 정해 주세요", id)
		}
		cfg.Path = filepath.Join(env.PolicyDir, filepath.FromSlash(cfg.Path))
	}
	if cfg.MaxFindings == 0 {
		cfg.MaxFindings = defaultMaxFindings
	}
	if cfg.MaxFindings < 1 || cfg.MaxFindings > limitMaxFindings {
		return cfg, true, fmt.Errorf("providers.%s.maxFindings 는 1 이상 %d 이하여야 해요", id, limitMaxFindings)
	}
	if cfg.BatchBytes == 0 {
		cfg.BatchBytes = defaultBatchBytes
	}
	if cfg.BatchBytes < minBatchBytes || cfg.BatchBytes > limitBatchBytes {
		return cfg, true, fmt.Errorf("providers.%s.batchBytes 는 %d 이상 %d 이하여야 해요", id, minBatchBytes, limitBatchBytes)
	}
	return cfg, true, nil
}

func (p provider) Applicable(_ context.Context, env *engine.Env) (bool, string, error) {
	_, configured, err := p.load(env)
	if err != nil {
		return false, "", err
	}
	if !configured {
		return false, fmt.Sprintf("플러그인이 설정돼 있지 않아요 (providers.%s.path 와 sha256)", p.def.Info.ID), nil
	}
	found := false
	err = p.walk(env, func(string, int64) error {
		found = true
		return errStop
	})
	if err != nil && !errors.Is(err, errStop) {
		return false, "", err
	}
	if !found {
		return false, p.def.Nothing, nil
	}
	return true, "", nil
}

var errStop = errors.New("stop")

// walk visits the files of the tree Select chooses, with their size. Folders and files that are not the
// project's own are left out; the configuration's exclude list only when the definition says so. Symbolic
// links are not followed. A file whose first bytes cannot be read is visited, so that it becomes a gap rather
// than disappearing.
func (p provider) walk(env *engine.Env, visit func(rel string, size int64) error) error {
	return filepath.WalkDir(env.Root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if path == env.Root {
			return nil
		}
		rel, err := filepath.Rel(env.Root, path)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		if d.IsDir() {
			if env.ForeignDir(rel) {
				return filepath.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() || env.Foreign(rel) {
			return nil
		}
		if p.def.ApplyExclude && glob.Any(env.Config.Exclude, glob.Clean(rel)) {
			return nil
		}
		f, err := env.Open(rel)
		if err != nil {
			return visit(rel, -1)
		}
		defer f.Close()
		info, err := f.Stat()
		if err != nil {
			return visit(rel, -1)
		}
		head := make([]byte, headBytes)
		n, err := io.ReadFull(f, head)
		if err != nil && !errors.Is(err, io.ErrUnexpectedEOF) && !errors.Is(err, io.EOF) {
			return visit(rel, -1)
		}
		if !p.def.Select(rel, head[:n]) {
			return nil
		}
		return visit(rel, info.Size())
	})
}

func (p provider) Run(ctx context.Context, env *engine.Env) (*core.Result, error) {
	info := p.def.Info
	res := core.NewResult(info.ID, info.Stage)
	cfg, configured, err := p.load(env)
	if err != nil {
		return res, err
	}
	if !configured {
		return res, fmt.Errorf("providers.%s 에 플러그인이 설정돼 있지 않아요", info.ID)
	}
	pin, err := pinPlugin(p.def.Plugin, cfg.Path, cfg.SHA256, filepath.Join(env.WorkDir, "plugin"))
	if err != nil {
		return res, err
	}
	res.Tool = &core.ToolInfo{Name: p.def.Plugin, Digest: "sha256:" + cfg.SHA256}
	gapCheck := info.Checks[0].ID

	var batch []batchFile
	batchSize, sent, runs := 0, 0, 0
	flush := func() error {
		if len(batch) == 0 {
			return nil
		}
		exp := expectation{plugin: p.def.Plugin, checks: info.Checks, files: batch, maxFindings: cfg.MaxFindings}
		maxOutput := int64(cfg.MaxFindings+3) * (maxOutputFrame + frameHeader)
		ans, stderr, err := runOnce(ctx, env, pin, exp, maxOutput)
		if note := stderrNote(p.def.Plugin, stderr); note != "" {
			res.Note("%s", note)
		}
		if err != nil {
			return err
		}
		runs++
		res.Tool.Version = ans.Version
		res.Add(ans.Findings...)
		batch, batchSize = nil, 0
		return nil
	}
	err = p.walk(env, func(rel string, size int64) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if size > engine.MaxFileBytes {
			res.Add(hostGap(gapCheck, gapTooLarge, rel, fmt.Sprintf("파일이 %d바이트라 읽는 한도(%d바이트)를 넘어서 플러그인에 보내지 않았어요.", size, engine.MaxFileBytes)))
			return nil
		}
		content, err := env.ReadFile(rel)
		if err != nil {
			if errors.Is(err, engine.ErrTooLarge) {
				res.Add(hostGap(gapCheck, gapTooLarge, rel, fmt.Sprintf("파일이 읽는 한도(%d바이트)를 넘어서 플러그인에 보내지 않았어요.", engine.MaxFileBytes)))
				return nil
			}
			res.Add(hostGap(gapCheck, gapUnreadable, rel, "파일을 읽지 못해서 플러그인에 보내지 않았어요."))
			return nil
		}
		if sent == maxFiles {
			return fmt.Errorf("플러그인에 보낼 파일이 %d개를 넘어요", maxFiles)
		}
		if len(batch) > 0 && (batchSize+len(content) > cfg.BatchBytes || len(batch) == maxBatchFiles) {
			if err := flush(); err != nil {
				return err
			}
		}
		batch = append(batch, batchFile{Path: rel, Content: content})
		batchSize += len(content)
		sent++
		return nil
	})
	if err == nil {
		err = flush()
	}
	if err != nil {
		return res, err
	}
	res.Stats = map[string]any{"files": sent, "runs": runs}
	return res, nil
}

// hostGap is a file the host could not send to the plugin.
func hostGap(check, id, rel, why string) core.Finding {
	return core.Finding{
		Check:       check,
		ID:          id,
		Kind:        core.KindGap,
		Severity:    core.SeverityHigh,
		Title:       "플러그인에 보내지 못한 파일이 있어요",
		Location:    core.Location{Path: rel},
		Description: why,
		Remediation: "이 파일은 검사되지 않았어요. 직접 확인해 주세요.",
		Anchor:      id,
	}
}
