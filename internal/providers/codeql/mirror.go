package codeql

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"

	"github.com/seraphicness/secgate/internal/engine"
)

// codeqlConfigNames are files by which a tree configures CodeQL itself: query and model packs, workspaces, and
// their lock files. They are not copied unless the configuration outside the tree allows it (treeConfig).
var codeqlConfigNames = map[string]bool{
	"qlpack.yml":           true,
	"qlpack.lock.yml":      true,
	"codeql-pack.yml":      true,
	"codeql-pack.lock.yml": true,
	"codeql-workspace.yml": true,
	".codeqlmanifest.json": true,
}

// isCodeQLConfig reports whether a repository-relative path is CodeQL's own configuration rather than code to
// examine: the files above, anything below a ".github/codeql" folder (where code scanning keeps its
// configuration file and its "extensions" model packs), and QL source (queries, libraries, suites).
func isCodeQLConfig(rel string) bool {
	lower := strings.ToLower(rel)
	if codeqlConfigNames[path.Base(lower)] {
		return true
	}
	if strings.HasPrefix(lower, ".github/codeql/") || strings.Contains(lower, "/.github/codeql/") {
		return true
	}
	switch path.Ext(lower) {
	case ".ql", ".qll", ".qls":
		return true
	}
	return false
}

// mirror is the copy of the tree CodeQL reads.
type mirror struct {
	dir   string
	files int
	bytes int64
	inv   inventory
	// held lists the CodeQL configuration files of the tree that were not copied.
	held []string
}

// errBudget is returned when the tree is larger than the configured bounds.
var errBudget = errors.New("budget")

// copyTree copies the files of the tree that are in scope into dir — through the confined reader of the
// environment, never following a link, never writing outside dir — and lists what languages they hold.
//
// CodeQL is given this copy and not the tree itself, for three reasons: it then sees exactly the files every
// other check of secgate sees (the configured exclusions and the folders tools fill are not in it); a link in
// the tree cannot lead it to files of the machine; and the tree's own CodeQL configuration is not in it.
func copyTree(env *engine.Env, dir string, s *settings) (*mirror, error) {
	m := &mirror{dir: dir, inv: inventory{}}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	err := env.Walk(func(rel string, _ fs.DirEntry) error {
		if !s.TreeConfig && isCodeQLConfig(rel) {
			if len(m.held) < maxListed {
				m.held = append(m.held, rel)
			}
			return nil
		}
		if m.files >= s.MaxSourceFiles {
			return fmt.Errorf("%w: 파일이 %d개를 넘어요 (providers.codeql.maxSourceFiles)", errBudget, s.MaxSourceFiles)
		}
		n, err := copyOne(env, rel, dir, s.MaxSourceBytes-m.bytes)
		m.bytes += n
		if err != nil {
			return err
		}
		m.files++
		m.inv.add(rel)
		return nil
	})
	if err != nil {
		return m, err
	}
	return m, nil
}

// copyOne copies one file and returns how many bytes it wrote. room is what is left of the byte budget.
func copyOne(env *engine.Env, rel, dir string, room int64) (int64, error) {
	if !safeRel(rel) {
		return 0, fmt.Errorf("%s: 복사할 수 없는 경로예요", rel)
	}
	src, err := env.Open(rel)
	if err != nil {
		return 0, fmt.Errorf("%s 를 읽지 못했어요: %w", rel, err)
	}
	defer src.Close()
	dest := filepath.Join(dir, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(dest), 0o700); err != nil {
		return 0, err
	}
	out, err := os.OpenFile(dest, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return 0, err
	}
	n, err := io.Copy(out, io.LimitReader(src, room+1))
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return n, fmt.Errorf("%s 를 복사하지 못했어요: %w", rel, err)
	}
	if n > room {
		return n, fmt.Errorf("%w: %s 까지 복사하니 파일 크기의 합이 providers.codeql.maxSourceBytes 를 넘어요", errBudget, rel)
	}
	return n, nil
}

// safeRel reports whether a repository-relative path given by the walk can be joined below a directory: not
// empty, not absolute, no "." or ".." element, no drive or stream name, no backslash.
func safeRel(rel string) bool {
	if rel == "" || strings.HasPrefix(rel, "/") || strings.ContainsAny(rel, `\:`) || strings.ContainsRune(rel, 0) {
		return false
	}
	for _, part := range strings.Split(rel, "/") {
		if part == "" || part == "." || part == ".." {
			return false
		}
	}
	return true
}
