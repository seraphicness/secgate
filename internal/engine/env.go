package engine

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/seraphicness/secgate/internal/config"
	"github.com/seraphicness/secgate/internal/glob"
	"github.com/seraphicness/secgate/internal/redact"
	"github.com/seraphicness/secgate/internal/toolchain"
)

// Env is everything a provider may use. A provider that needs something else (the network, a file outside the
// tree, an environment variable) has to get it added here, where it is visible.
type Env struct {
	// Root is the absolute path of the tree being examined.
	Root string
	// PolicyDir holds the files the configuration refers to (custom rules, a baseline). When a pull request is
	// examined it is a copy taken from the base branch, so the change under review cannot edit its own rules.
	PolicyDir string
	Config    *config.Config
	// Common holds the settings every provider has (enabled, timeout).
	Common config.ProviderCommon
	// WorkDir is a private scratch directory for this run. It is removed afterwards.
	WorkDir  string
	Tools    *toolchain.Toolchain
	Redactor *redact.Redactor
	Resolver *config.Resolver
	Log      *Logger
	Now      func() time.Time
	// CI is true when running in a pipeline: development conveniences are off.
	CI bool
	// Experimental is true when unproven checks were asked for.
	Experimental bool
	// Image is set for artifact-stage runs: the image this run is about.
	Image *ImageSubject

	settings *yaml.Node
	root     *os.Root
}

// ImageSubject is a container image under examination.
type ImageSubject struct {
	Name string // name from the configuration
	Ref  string // resolved reference, ideally with a digest
}

// HonorSuppressions reports whether scanner-native suppressions found inside the tree (ignore files, inline
// "ignore" comments, per-tool configuration) may take effect. By default they may not: the tree is what is being
// judged, and it must not be able to switch its own checks off.
func (e *Env) HonorSuppressions() bool {
	return e.Config.Policy.Suppressions == "honor"
}

// Decode reads the provider's own settings into out, strictly: an unknown key is an error.
func (e *Env) Decode(out any) error {
	return config.DecodeStrict(e.settings, out)
}

// Rel turns a path reported by a tool into a repository-relative, forward-slash path.
// A path outside the tree is returned cleaned but otherwise as it was.
func (e *Env) Rel(path string) string {
	if path == "" {
		return ""
	}
	p := path
	if filepath.IsAbs(p) {
		if rel, err := filepath.Rel(e.Root, p); err == nil && !strings.HasPrefix(rel, "..") {
			p = rel
		}
	}
	return glob.Clean(filepath.ToSlash(p))
}

// Excluded reports whether a repository-relative path is outside what file-walking checks examine.
func (e *Env) Excluded(rel string) bool {
	return glob.Any(e.Config.Excludes(), glob.Clean(rel))
}

// MaxFileBytes bounds what native checks read from one file of the tree.
const MaxFileBytes = 8 << 20

// ErrTooLarge is returned by ReadFile for a file above the read limit.
var ErrTooLarge = errors.New("파일이 너무 커요")

func (e *Env) openRoot() (*os.Root, error) {
	if e.root == nil {
		r, err := os.OpenRoot(e.Root)
		if err != nil {
			return nil, err
		}
		e.root = r
	}
	return e.root, nil
}

// close releases what the environment holds open.
func (e *Env) close() {
	if e.root != nil {
		e.root.Close()
		e.root = nil
	}
}

// ReadFile reads a file of the tree by repository-relative path. The tree is untrusted input: a path or symbolic
// link that leads outside the tree is refused, so a hostile repository cannot make secgate read — and then
// report — files of the machine it runs on.
func (e *Env) ReadFile(rel string) ([]byte, error) {
	root, err := e.openRoot()
	if err != nil {
		return nil, err
	}
	f, err := root.Open(filepath.FromSlash(rel))
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%s: 일반 파일이 아니에요", rel)
	}
	if info.Size() > MaxFileBytes {
		return nil, fmt.Errorf("%s: %w", rel, ErrTooLarge)
	}
	data, err := io.ReadAll(io.LimitReader(f, MaxFileBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > MaxFileBytes {
		return nil, fmt.Errorf("%s: %w", rel, ErrTooLarge)
	}
	return data, nil
}

// Exists reports whether a regular file exists at a repository-relative path (inside the tree).
func (e *Env) Exists(rel string) bool {
	root, err := e.openRoot()
	if err != nil {
		return false
	}
	info, err := root.Stat(filepath.FromSlash(rel))
	return err == nil && info.Mode().IsRegular()
}

// Walk visits every regular file of the tree that is not excluded, in a stable order, giving its
// repository-relative path. Symbolic links are not followed and not reported; excluded directories are not entered.
func (e *Env) Walk(visit func(rel string, d fs.DirEntry) error) error {
	return filepath.WalkDir(e.Root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if path == e.Root {
			return nil
		}
		rel, err := filepath.Rel(e.Root, path)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		if d.IsDir() {
			// A directory is skipped when everything below it is excluded.
			if e.Excluded(rel + "/x") {
				return filepath.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() || e.Excluded(rel) {
			return nil
		}
		return visit(rel, d)
	})
}

// Find lists the non-excluded files whose repository-relative path matches one of the patterns.
func (e *Env) Find(patterns ...string) ([]string, error) {
	var out []string
	err := e.Walk(func(rel string, _ fs.DirEntry) error {
		if glob.Any(patterns, rel) {
			out = append(out, rel)
		}
		return nil
	})
	return out, err
}
