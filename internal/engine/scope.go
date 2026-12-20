package engine

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"

	"github.com/seraphicness/secgate/internal/config"
	"github.com/seraphicness/secgate/internal/gitx"
	"github.com/seraphicness/secgate/internal/glob"
	"github.com/seraphicness/secgate/internal/toolchain"
)

// scope knows which files of the examined tree are the project's own.
//
// Tools fill some folders with what is not the project's source: installed dependencies, build output, caches
// (config.ToolFolders). The checks that walk files leave those folders alone. A folder's name must not be a way
// out of the examination, though: an infrastructure definition or a build file put in a folder called "target"
// would be used and never looked at. So what decides is Git, which the author of a change cannot talk around —
// whatever a change adds is, by that very fact, tracked:
//
//   - a path Git tracks is the project's wherever it lies, and so is everything below a tracked path that is a
//     folder (a submodule mounted inside a tool folder);
//   - a path Git does not track is foreign when it lies in a tool folder;
//   - Git's own folder is always foreign: nothing in it can be committed.
//
// The repository that is asked is the one the tool folder itself sits in — the examined repository, or a
// submodule or another checkout inside the tree. A clone inside the tool folder (a module Terraform fetched, a
// package installed from Git) has no say: it is content of that folder like any other.
//
// Where there is no repository nothing is known to be tracked, and the name of the folder decides alone.
type scope struct {
	ctx   context.Context
	tools *toolchain.Toolchain
	root  string

	mu    sync.Mutex
	dir   *os.Root
	repos map[string]*tracked // folder relative to the tree ("" is the tree itself) → what the repository there tracks
	err   error
}

// tracked is what one repository tracks inside tool folders.
type tracked struct {
	// none: there is no repository at this folder; the next one up decides.
	none bool
	// all: Git could not be asked. Nothing is taken to be foreign then: leaving a file out needs proof.
	all   bool
	paths map[string]bool // tracked paths, relative to the repository's folder
	above map[string]bool // every folder above one of them
}

func newScope(ctx context.Context, tools *toolchain.Toolchain, root string) *scope {
	return &scope{ctx: ctx, tools: tools, root: root, repos: make(map[string]*tracked)}
}

func (s *scope) close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.dir != nil {
		s.dir.Close()
		s.dir = nil
	}
}

// failure returns why the tree's own repository could not be asked, when that happened. A run that needed the
// answer cannot count: until it is known what the project's files are, nothing was left out — but the result
// then holds what is not the project's, and nobody can say whether the answer would have been had the next time.
func (s *scope) failure() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.err
}

// tracking reports whether the tree is, or lies in, a Git repository.
func (s *scope) tracking() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return !s.repoAt("").none
}

func isToolFolder(name string) bool { return slices.Contains(config.ToolFolders, name) }

// foreign reports whether a path of the tree is not the project's own. For a folder (isDir) it says that nothing
// in it is.
func (s *scope) foreign(rel string, isDir bool) bool {
	rel = glob.Clean(rel)
	// A path that leads out of the tree is nobody's to examine.
	if strings.HasPrefix(rel, "/") || filepath.IsAbs(filepath.FromSlash(rel)) {
		return true
	}
	rel = strings.Trim(rel, "/")
	if rel == "" || rel == "." {
		return false
	}
	segs := strings.Split(rel, "/")
	if slices.Contains(segs, "..") || slices.Contains(segs, ".git") {
		return true
	}
	folders := segs
	if !isDir {
		folders = segs[:len(segs)-1]
	}
	first := slices.IndexFunc(folders, isToolFolder)
	if first < 0 {
		return false
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	depth, t := s.repoAbove(segs[:first])
	switch {
	case t.none:
		return true
	case t.all:
		return false
	}
	inner := segs[depth:]
	// Tracked itself, or below a tracked path.
	for n := len(inner); n > 0; n-- {
		if t.paths[fold(strings.Join(inner[:n], "/"))] {
			return false
		}
	}
	// A folder that holds something tracked.
	return !isDir || !t.above[fold(strings.Join(inner, "/"))]
}

// repoAbove finds the repository that folders lies in: the nearest folder, from the innermost outwards, that is
// a repository of its own, and failing that the tree's. depth is how many of the folders lead to it.
func (s *scope) repoAbove(folders []string) (depth int, t *tracked) {
	for n := len(folders); n > 0; n-- {
		if t := s.repoAt(strings.Join(folders[:n], "/")); !t.none {
			return n, t
		}
	}
	return 0, s.repoAt("")
}

func (s *scope) repoAt(dir string) *tracked {
	if t, ok := s.repos[dir]; ok {
		return t
	}
	t := s.ask(dir)
	s.repos[dir] = t
	return t
}

// ask finds out what the repository at dir tracks inside tool folders.
func (s *scope) ask(dir string) *tracked {
	abs := s.root
	if dir != "" {
		// Only a folder with a ".git" of its own can be a repository of its own. The look-up stays inside the tree.
		if s.dir == nil {
			root, err := os.OpenRoot(s.root)
			if err != nil {
				return &tracked{none: true}
			}
			s.dir = root
		}
		if _, err := s.dir.Lstat(filepath.Join(filepath.FromSlash(dir), ".git")); err != nil {
			return &tracked{none: true}
		}
		abs = filepath.Join(s.root, filepath.FromSlash(dir))
	}
	if s.tools == nil {
		return s.unknown(dir, errors.New("Git 을 실행할 도구 모음이 없어요"))
	}
	repo, err := gitx.Open(s.ctx, s.tools, abs)
	switch {
	case errors.Is(err, gitx.ErrNotARepo):
		return &tracked{none: true}
	case err != nil:
		return s.unknown(dir, err)
	}
	if dir != "" && !sameFolder(repo.Top, abs) {
		// Git says this folder belongs to a repository further up: that one decides.
		return &tracked{none: true}
	}
	paths, err := repo.TrackedUnder(s.ctx, config.ToolFolders)
	if err != nil {
		return s.unknown(dir, err)
	}
	t := &tracked{paths: make(map[string]bool, len(paths)), above: make(map[string]bool)}
	for _, p := range paths {
		p = fold(p)
		t.paths[p] = true
		for cut := strings.LastIndexByte(p, '/'); cut > 0; cut = strings.LastIndexByte(p[:cut], '/') {
			t.above[p[:cut]] = true
		}
	}
	return t
}

// unknown is the answer when Git could not be asked. For the tree's own repository the reason is kept: the run
// that needed the answer fails (see failure).
func (s *scope) unknown(dir string, err error) *tracked {
	if dir == "" && s.err == nil {
		s.err = err
	}
	return &tracked{all: true}
}

// fold makes a path comparable with what Git recorded where the file system does not tell upper from lower
// case: there the name on disk may differ in case from the name in the index, and a tracked file must not be
// taken for an untracked one because of that.
func fold(path string) string {
	if runtime.GOOS == "windows" || runtime.GOOS == "darwin" {
		return strings.ToLower(path)
	}
	return path
}

func sameFolder(a, b string) bool {
	ia, errA := os.Stat(a)
	ib, errB := os.Stat(b)
	if errA == nil && errB == nil {
		return os.SameFile(ia, ib)
	}
	return filepath.Clean(a) == filepath.Clean(b)
}
