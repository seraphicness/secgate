// Package gitx asks Git about the repository being examined.
//
// The repository is untrusted input, including its own configuration. Two rules follow from that:
//
//   - Inside the repository only read-only plumbing commands are run, with the settings that could make Git start
//     a program (file-system monitor, hooks, pager, remote helpers) switched off on the command line.
//   - A scanner that reads the history never runs inside the repository. It is given a Snapshot: a private, empty
//     repository that borrows the objects and has none of the repository's files, configuration or hooks.
package gitx

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/seraphicness/secgate/internal/fsx"
	"github.com/seraphicness/secgate/internal/toolchain"
)

// ErrNotARepo is returned when the directory is not inside a Git work tree.
var ErrNotARepo = errors.New("Git 저장소가 아니에요")

// ErrPartialClone is returned when file contents of the history are missing by design (a "--filter" clone).
var ErrPartialClone = errors.New("부분 복제(--filter)라 기록의 파일 내용이 다 있지 않아요. 필터 없이 전체를 받아 주세요")

// Repo is a Git work tree.
type Repo struct {
	tools *toolchain.Toolchain
	// Dir is the directory being examined.
	Dir string
	// Top is the root of the work tree, which may be above Dir.
	Top string
	// Prefix is Dir relative to Top with forward slashes; empty when Dir is the top.
	Prefix string
	// safe are the spellings of Dir that Git is told to accept even when another user owns the checkout.
	safe []string
}

// hardening is put before every Git command. It switches off the settings through which a repository's own
// configuration could make a read-only command start a program or reach the network.
var hardening = []string{
	"-c", "core.fsmonitor=false",
	"-c", "core.hooksPath=" + nullDevice,
	"-c", "core.pager=cat",
	"-c", "protocol.allow=never",
	"-c", "gc.auto=0",
	"-c", "maintenance.auto=false",
	"--no-pager",
}

// sourceEnv is the environment of commands run inside the examined repository. Replacement objects and grafts
// are ignored: what is examined is the history as it is stored, not a view someone laid over it.
var sourceEnv = map[string]string{
	"GIT_TERMINAL_PROMPT":    "0",
	"GIT_OPTIONAL_LOCKS":     "0",
	"GIT_NO_REPLACE_OBJECTS": "1",
	"GIT_GRAFT_FILE":         nullDevice,
	"LC_ALL":                 "C",
}

// testEnv is added to commands run inside the examined repository. Only tests set it.
var testEnv map[string]string

// NeutralEnv makes Git behave the same on every machine: no system or per-user configuration or attributes, no
// replacement objects, no prompts. It is for Git running in a Snapshot, where the result must not depend on who
// runs the scan.
func NeutralEnv() map[string]string {
	return map[string]string{
		"GIT_CONFIG_NOSYSTEM":    "1",
		"GIT_CONFIG_GLOBAL":      nullDevice,
		"GIT_ATTR_NOSYSTEM":      "1",
		"GIT_NO_REPLACE_OBJECTS": "1",
		"GIT_TERMINAL_PROMPT":    "0",
		"GIT_OPTIONAL_LOCKS":     "0",
		"LC_ALL":                 "C",
	}
}

// Open returns the repository containing dir. It returns ErrNotARepo only when Git itself says there is none;
// any other failure (Git missing, a checkout Git refuses to open) is an error, so that a repository that could
// not be read is never mistaken for a folder without history.
func Open(ctx context.Context, tools *toolchain.Toolchain, dir string) (*Repo, error) {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return nil, err
	}
	r := &Repo{tools: tools, Dir: abs, safe: []string{filepath.ToSlash(abs)}}
	if real, err := filepath.EvalSymlinks(abs); err == nil && real != abs {
		r.safe = append(r.safe, filepath.ToSlash(real))
	}
	if _, err := toolchain.LookHost("git"); err != nil {
		// Without Git nothing can be asked. That a folder with no ".git" at or above it is no work tree can be
		// said without it, though.
		if !hasGitEntry(abs) {
			return nil, ErrNotARepo
		}
		return nil, fmt.Errorf("git 이 필요해요: %w", err)
	}
	out, err := r.source(ctx, toolchain.Cmd{}, "rev-parse", "--show-toplevel")
	if err != nil {
		return nil, err
	}
	if out.ExitCode != 0 {
		lower := bytes.ToLower(out.Stderr)
		switch {
		case bytes.Contains(lower, []byte("not a git repository")):
			return nil, ErrNotARepo
		case bytes.Contains(lower, []byte("dubious ownership")):
			return nil, errors.New("이 폴더가 속한 Git 저장소의 맨 위 폴더를 다른 사용자가 소유하고 있어서 git 이 열지 않았어요. " +
				"저장소 맨 위 폴더에서 실행하거나, 믿을 수 있는 저장소라면 'git config --global --add safe.directory <저장소 맨 위 경로>' 로 허용해 주세요")
		}
		return nil, fmt.Errorf("git 이 저장소를 열지 못했어요: %s", tools.Tail(out.Stderr, 3))
	}
	r.Top = filepath.FromSlash(trimEOL(out.Stdout))
	prefix, err := r.text(ctx, "rev-parse", "--show-prefix")
	if err != nil {
		return nil, err
	}
	r.Prefix = strings.TrimSuffix(prefix, "/")
	return r, nil
}

// source runs a read-only command inside the examined repository. Only c's Stdin and MaxStdout are used.
func (r *Repo) source(ctx context.Context, c toolchain.Cmd, args ...string) (*toolchain.Output, error) {
	full := make([]string, 0, 2*len(r.safe)+len(hardening)+len(args))
	for _, dir := range r.safe {
		full = append(full, "-c", "safe.directory="+dir)
	}
	full = append(full, hardening...)
	env := make(map[string]string, len(sourceEnv)+len(testEnv))
	for k, v := range sourceEnv {
		env[k] = v
	}
	for k, v := range testEnv {
		env[k] = v
	}
	return r.tools.RunHost(ctx, "git", toolchain.Cmd{
		Args: append(full, args...), Dir: r.Dir, Env: env, Stdin: c.Stdin, MaxStdout: c.MaxStdout,
	})
}

// text runs a command inside the examined repository and returns its output without the final line break.
func (r *Repo) text(ctx context.Context, args ...string) (string, error) {
	out, err := r.source(ctx, toolchain.Cmd{}, args...)
	if err != nil {
		return "", err
	}
	if out.ExitCode != 0 {
		return "", fmt.Errorf("git %s: %s", args[0], r.tools.Tail(out.Stderr, 3))
	}
	if out.StdoutTruncated {
		return "", fmt.Errorf("git %s: 출력이 너무 커요", args[0])
	}
	return trimEOL(out.Stdout), nil
}

func trimEOL(b []byte) string {
	return strings.TrimRight(string(b), "\r\n")
}

// Version returns the version of the Git that is used, such as "2.47.1".
func (r *Repo) Version(ctx context.Context) (string, error) {
	out, err := r.text(ctx, "version")
	if err != nil {
		return "", err
	}
	return strings.TrimPrefix(out, "git version "), nil
}

// IsShallow reports whether the checkout lacks part of the history (a "fetch-depth: 1" clone).
func (r *Repo) IsShallow(ctx context.Context) (bool, error) {
	out, err := r.text(ctx, "rev-parse", "--is-shallow-repository")
	if err != nil {
		return false, err
	}
	switch out {
	case "true":
		return true, nil
	case "false":
		return false, nil
	}
	return false, fmt.Errorf("git rev-parse --is-shallow-repository: 예상하지 못한 출력 %q", out)
}

// IsPartial reports whether the clone was made with a filter, so that file contents are fetched on demand.
func (r *Repo) IsPartial(ctx context.Context) (bool, error) {
	out, err := r.source(ctx, toolchain.Cmd{}, "config", "--get-regexp", `^(extensions\.partialclone|remote\..*\.promisor)$`)
	if err != nil {
		return false, err
	}
	switch out.ExitCode {
	case 0:
		for _, line := range strings.Split(trimEOL(out.Stdout), "\n") {
			key, value, _ := strings.Cut(strings.TrimSpace(line), " ")
			if key != "" && !strings.EqualFold(value, "false") {
				return true, nil
			}
		}
		return false, nil
	case 1: // no such key
		return false, nil
	}
	return false, fmt.Errorf("git config: %s", r.tools.Tail(out.Stderr, 3))
}

// Head returns the commit that is checked out.
func (r *Repo) Head(ctx context.Context) (string, error) {
	return r.text(ctx, "rev-parse", "--verify", "HEAD^{commit}")
}

// CommitCount returns how many commits are reachable from any ref.
func (r *Repo) CommitCount(ctx context.Context) (int, error) {
	out, err := r.text(ctx, "rev-list", "--all", "--count")
	if err != nil {
		return 0, err
	}
	return atoi("rev-list --count", out)
}

func atoi(what, s string) (int, error) {
	n, err := strconv.Atoi(s)
	if err != nil || n < 0 {
		return 0, fmt.Errorf("git %s: 예상하지 못한 출력 %q", what, s)
	}
	return n, nil
}

// MaxShowBytes bounds what Show returns.
const MaxShowBytes = 8 << 20

// Show returns the content of a file, given relative to Dir, as it is at a commit, branch or tag.
func (r *Repo) Show(ctx context.Context, ref, path string) ([]byte, error) {
	if ref == "" || strings.HasPrefix(ref, "-") || strings.ContainsAny(ref, ": \t\r\n") {
		return nil, fmt.Errorf("쓸 수 없는 Git 참조예요: %q", ref)
	}
	clean := filepath.ToSlash(filepath.Clean(filepath.FromSlash(path)))
	if path == "" || fsx.AbsAnywhere(path) || filepath.IsAbs(filepath.FromSlash(path)) || clean == "." || clean == ".." || strings.HasPrefix(clean, "../") || strings.ContainsAny(path, "\r\n") {
		return nil, fmt.Errorf("저장소 안의 파일 경로가 아니에요: %q", path)
	}
	// "<ref>:./<path>" names the file relative to the current directory, and cat-file prints it byte for byte
	// (no filters, no text conversion).
	out, err := r.source(ctx, toolchain.Cmd{MaxStdout: MaxShowBytes + 1}, "cat-file", "blob", ref+":./"+clean)
	if err != nil {
		return nil, err
	}
	if out.ExitCode != 0 {
		return nil, fmt.Errorf("%s 의 %s 를 읽지 못했어요: %s", ref, clean, r.tools.Tail(out.Stderr, 3))
	}
	if out.StdoutTruncated || len(out.Stdout) > MaxShowBytes {
		return nil, fmt.Errorf("%s 의 %s 가 너무 커요 (%d MB 초과)", ref, clean, MaxShowBytes>>20)
	}
	return out.Stdout, nil
}

// Tracked lists the files Git tracks below Dir, relative to Dir, with forward slashes.
func (r *Repo) Tracked(ctx context.Context) ([]string, error) {
	out, err := r.text(ctx, "ls-files", "-z")
	if err != nil {
		return nil, err
	}
	var files []string
	for _, f := range strings.Split(out, "\x00") {
		if f != "" {
			files = append(files, f)
		}
	}
	return files, nil
}

// TrackedUnder lists the paths Git tracks that lie in a folder with one of the given names, at any depth below
// Dir, and the paths that carry such a name themselves (a submodule mounted there). They are relative to Dir,
// with forward slashes. Only this repository is asked: what a submodule tracks is for the submodule to say.
func (r *Repo) TrackedUnder(ctx context.Context, names []string) ([]string, error) {
	if len(names) == 0 {
		return nil, nil
	}
	args := []string{"ls-files", "-z", "--"}
	for _, name := range names {
		// The name goes into a path pattern: it must be a plain folder name.
		if name == "" || name == "." || name == ".." || strings.ContainsAny(name, "/\\*?[]{}:()!^\x00") {
			return nil, fmt.Errorf("폴더 이름으로 쓸 수 없어요: %q", name)
		}
		args = append(args, ":(glob)**/"+name+"/**", ":(glob)**/"+name)
	}
	out, err := r.text(ctx, args...)
	if err != nil {
		return nil, err
	}
	var paths []string
	for _, p := range strings.Split(out, "\x00") {
		if p != "" {
			paths = append(paths, p)
		}
	}
	return paths, nil
}

// hasGitEntry reports whether dir or a folder above it holds a ".git" (a folder, or the file of a submodule or
// linked work tree).
func hasGitEntry(dir string) bool {
	for {
		if _, err := os.Lstat(filepath.Join(dir, ".git")); err == nil {
			return true
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return false
		}
		dir = parent
	}
}

// MaxTopFileBytes bounds what ReadTopFile returns.
const MaxTopFileBytes = 1 << 20

// ReadTopFile reads a small regular file from the top of the work tree. It returns nil when there is none.
// A link that leads out of the work tree is refused.
func (r *Repo) ReadTopFile(name string) ([]byte, error) {
	root, err := os.OpenRoot(r.Top)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	f, err := root.Open(name)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() > MaxTopFileBytes {
		return nil, fmt.Errorf("%s: 일반 파일이 아니거나 너무 커요", name)
	}
	return io.ReadAll(io.LimitReader(f, MaxTopFileBytes))
}

// File is a file to place in the sentinel commit of a Snapshot.
type File struct {
	Path    string
	Content []byte
}

// SnapshotRef is the only ref of a Snapshot. Every commit of the examined repository is reachable from it.
const SnapshotRef = "refs/heads/secgate-snapshot"

// Snapshot is a private copy of a repository's history for a scanner to read.
//
// It is an empty bare repository that borrows the examined repository's objects. Nothing else of that repository
// is in it: no work tree (so no scanner configuration or ignore file the repository carries), no configuration,
// no hooks, no attributes. A scanner running there reads the same commits but cannot be steered by the
// repository it is judging.
//
// All commits are joined under one ref, and on top of them sits one more commit — the sentinel — that adds a file
// chosen by the caller. The sentinel is a descendant of every commit. Read oldest first in topological order
// (see LogArgs), it is therefore the very last commit of the output: a scanner that reports the sentinel's
// content has provably read the stream to its end.
type Snapshot struct {
	// Dir is the bare repository.
	Dir string
	// Tip is the sentinel commit.
	Tip string
	// Commits is the number of commits of the examined repository that are reachable from any of its refs.
	Commits int
	// Synthetic is the number of commits secgate added (the joins and the sentinel).
	Synthetic int
	// Shallow is true when the examined repository holds only part of its history.
	Shallow bool
	// OtherRefs is the number of refs that lead to no commit (a tag put directly on a file or a folder). What
	// they point at is part of no commit, so a scanner that reads the log of the snapshot does not see it.
	OtherRefs int

	repo *Repo
	home string
}

// LogArgs are the "git log --patch" options under which a scanner is shown everything the history added, with
// the sentinel as the last commit of the output. None of them contains a space.
//
// Git's defaults leave things out; each option puts one of them back:
//
//	--full-history --topo-order --reverse  every commit, parents before children, so the sentinel comes last
//	--root                                 the first commit of a history is shown as adding its files
//	--diff-merges=first-parent             a merge is shown as what it changed on the branch it was merged
//	                                       into. By default a merge is shown without content, which hides
//	                                       whatever was typed while resolving it
//	--no-renames                           a moved file is shown whole at its new path, not as "renamed"
//	--diff-filter=d                        everything except deletions, including a link or a submodule that
//	                                       became a regular file (left out by the filter scanners default to)
//	--no-textconv --no-ext-diff            contents as stored, never through a conversion program
//
// A commit that adds nothing (an empty commit, a merge that changed nothing) is not listed at all.
func (s *Snapshot) LogArgs() []string {
	return []string{
		"--full-history", "--topo-order", "--reverse",
		"--root", "--diff-merges=first-parent", "--no-renames", "--diff-filter=d",
		"--no-textconv", "--no-ext-diff",
		SnapshotRef,
	}
}

// The oldest Git whose "log" can show a merge as a diff against its first parent.
const minGitMajor, minGitMinor = 2, 31

var versionRe = regexp.MustCompile(`^(\d+)\.(\d+)`)

// versionAtLeast reports whether a version as printed by "git version" ("2.47.1", "2.39.5 (Apple Git-154)",
// "2.54.0.windows.1") is at least major.minor. A version that cannot be read is not.
func versionAtLeast(version string, major, minor int) bool {
	m := versionRe.FindStringSubmatch(version)
	if m == nil {
		return false
	}
	gotMajor, err1 := strconv.Atoi(m[1])
	gotMinor, err2 := strconv.Atoi(m[2])
	if err1 != nil || err2 != nil {
		return false
	}
	return gotMajor > major || (gotMajor == major && gotMinor >= minor)
}

var (
	objectName     = regexp.MustCompile(`^(?:[0-9a-f]{40}|[0-9a-f]{64})$`)
	sentinelPathRe = regexp.MustCompile(`^[A-Za-z0-9._-]+(?:/[A-Za-z0-9._-]+)*$`)
)

// joinFanIn is how many commits one join commit takes in besides its first parent. Sixteen parents at most is
// what Git's own tools produce, and it keeps the "Merge:" line of the log short.
const joinFanIn = 15

// Snapshot builds a snapshot of the history in dest, which must not exist yet. The examined repository is only
// read. A partial clone yields ErrPartialClone.
func (r *Repo) Snapshot(ctx context.Context, dest string, sentinel File) (*Snapshot, error) {
	if !sentinelPathRe.MatchString(sentinel.Path) {
		return nil, fmt.Errorf("쓸 수 없는 표식 파일 경로예요: %q", sentinel.Path)
	}
	if _, err := os.Lstat(dest); err == nil {
		return nil, fmt.Errorf("%s 가 이미 있어요", dest)
	}
	version, err := r.Version(ctx)
	if err != nil {
		return nil, err
	}
	if !versionAtLeast(version, minGitMajor, minGitMinor) {
		return nil, fmt.Errorf("Git %d.%d 이상이 필요해요 (지금은 %s)", minGitMajor, minGitMinor, version)
	}
	partial, err := r.IsPartial(ctx)
	if err != nil {
		return nil, err
	}
	if partial {
		return nil, ErrPartialClone
	}
	format, err := r.text(ctx, "rev-parse", "--show-object-format")
	if err != nil {
		return nil, err
	}
	if format != "sha1" && format != "sha256" {
		return nil, fmt.Errorf("모르는 객체 형식이에요: %q", format)
	}
	objects, err := r.gitPath(ctx, "objects")
	if err != nil {
		return nil, err
	}
	if info, err := os.Stat(objects); err != nil || !info.IsDir() {
		return nil, errors.New("저장소의 객체 폴더를 찾지 못했어요")
	}
	stores, err := objectStores(objects)
	if err != nil {
		return nil, err
	}
	shallow, err := r.IsShallow(ctx)
	if err != nil {
		return nil, err
	}
	var shallowData []byte
	if shallow {
		if shallowData, err = r.shallowFile(ctx); err != nil {
			return nil, err
		}
	}
	// The tips of everything "--all" reaches: every ref, HEAD, and the HEADs of other work trees.
	listing, err := r.text(ctx, "rev-list", "--all", "--no-walk")
	if err != nil {
		return nil, err
	}
	var tips []string
	seen := make(map[string]bool)
	for _, line := range strings.Split(listing, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || seen[line] {
			continue
		}
		if !objectName.MatchString(line) {
			return nil, errors.New("git rev-list: 예상하지 못한 출력이에요")
		}
		seen[line] = true
		tips = append(tips, line)
	}
	commits, err := r.CommitCount(ctx)
	if err != nil {
		return nil, err
	}
	otherRefs, err := r.otherRefs(ctx)
	if err != nil {
		return nil, err
	}

	// A home of its own: Git in the snapshot must not read anybody's configuration.
	home := dest + ".home"
	if err := os.MkdirAll(home, 0o700); err != nil {
		return nil, err
	}
	initArgs := []string{"init", "--bare", "--quiet", "--template="}
	if format != "sha1" {
		initArgs = append(initArgs, "--object-format="+format)
	}
	if _, err := r.scratch(ctx, filepath.Dir(dest), home, nil, append(initArgs, dest)...); err != nil {
		return nil, err
	}
	info := filepath.Join(dest, "objects", "info")
	if err := os.MkdirAll(info, 0o700); err != nil {
		return nil, err
	}
	if err := os.WriteFile(filepath.Join(info, "alternates"), []byte(strings.Join(stores, "\n")+"\n"), 0o600); err != nil {
		return nil, err
	}
	if shallow {
		if err := os.WriteFile(filepath.Join(dest, "shallow"), shallowData, 0o600); err != nil {
			return nil, err
		}
	}

	stream, synthetic := importStream(tips, sentinel, time.Now().Unix())
	if _, err := r.scratch(ctx, dest, home, bytes.NewReader(stream), "fast-import", "--quiet", "--done", "--date-format=raw"); err != nil {
		return nil, err
	}
	tip, err := r.scratch(ctx, dest, home, nil, "rev-parse", "--verify", SnapshotRef+"^{commit}")
	if err != nil {
		return nil, err
	}
	if !objectName.MatchString(tip) {
		return nil, errors.New("git rev-parse: 예상하지 못한 출력이에요")
	}
	counted, err := r.scratch(ctx, dest, home, nil, "rev-list", "--count", SnapshotRef)
	if err != nil {
		return nil, err
	}
	total, err := atoi("rev-list --count", counted)
	if err != nil {
		return nil, err
	}
	if total != commits+synthetic {
		return nil, fmt.Errorf("기록 사본에서 보이는 커밋 수(%d)가 저장소의 커밋 수(%d)와 달라요. 검사하는 동안 저장소가 바뀌었을 수 있어요 — 다시 실행해 주세요",
			total-synthetic, commits)
	}
	return &Snapshot{
		Dir: dest, Tip: tip, Commits: commits, Synthetic: synthetic, Shallow: shallow, OtherRefs: otherRefs,
		repo: r, home: home,
	}, nil
}

// maxAlternatesBytes bounds the list of borrowed object stores that is read from the examined repository.
const maxAlternatesBytes = 1 << 20

// objectStores lists the directories the snapshot borrows objects from: the repository's own, and those the
// repository itself borrows from (a clone made with --reference or --shared). Git follows such a chain on its
// own only where it is written with absolute paths, so the repository's list is written out here in full.
func objectStores(objects string) ([]string, error) {
	stores := []string{objects}
	f, err := os.Open(filepath.Join(objects, "info", "alternates"))
	switch {
	case errors.Is(err, os.ErrNotExist):
	case err != nil:
		return nil, err
	default:
		defer f.Close()
		data, err := io.ReadAll(io.LimitReader(f, maxAlternatesBytes+1))
		if err != nil {
			return nil, err
		}
		if len(data) > maxAlternatesBytes {
			return nil, errors.New("저장소의 objects/info/alternates 가 너무 커요")
		}
		for _, line := range strings.Split(string(data), "\n") {
			line = strings.TrimRight(line, "\r")
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			if strings.HasPrefix(line, `"`) {
				unquoted, err := strconv.Unquote(line)
				if err != nil {
					return nil, errors.New("저장소의 objects/info/alternates 에 읽을 수 없는 경로가 있어요")
				}
				line = unquoted
			}
			if !filepath.IsAbs(filepath.FromSlash(line)) {
				line = filepath.Join(objects, filepath.FromSlash(line))
			}
			stores = append(stores, line)
		}
	}
	for i, store := range stores {
		store = filepath.ToSlash(filepath.Clean(store))
		// The list is one path per line; a line that starts with '#' or '"' would be read as something else.
		if strings.ContainsAny(store, "\r\n") || strings.HasPrefix(store, "#") || strings.HasPrefix(store, `"`) {
			return nil, errors.New("저장소 경로를 기록 사본에 적을 수 없어요 (줄바꿈이나 특수한 첫 글자)")
		}
		stores[i] = store
	}
	return stores, nil
}

// otherRefs counts the refs that lead to no commit.
func (r *Repo) otherRefs(ctx context.Context) (int, error) {
	listing, err := r.text(ctx, "for-each-ref", "--format=%(objectname)")
	if err != nil {
		return 0, err
	}
	var ask bytes.Buffer
	asked := 0
	for _, line := range strings.Split(listing, "\n") {
		if line = strings.TrimSpace(line); line == "" {
			continue
		}
		if !objectName.MatchString(line) {
			return 0, errors.New("git for-each-ref: 예상하지 못한 출력이에요")
		}
		ask.WriteString(line + "^{commit}\n")
		asked++
	}
	if asked == 0 {
		return 0, nil
	}
	// One answer per line: the commit a ref leads to (through any number of tags), or "<what was asked> missing".
	out, err := r.source(ctx, toolchain.Cmd{Stdin: &ask}, "cat-file", "--batch-check")
	if err != nil {
		return 0, err
	}
	if out.ExitCode != 0 || out.StdoutTruncated {
		return 0, fmt.Errorf("git cat-file: %s", r.tools.Tail(out.Stderr, 3))
	}
	answers := strings.Split(trimEOL(out.Stdout), "\n")
	if len(answers) != asked {
		return 0, errors.New("git cat-file: 예상하지 못한 출력이에요")
	}
	other := 0
	for _, answer := range answers {
		switch {
		case strings.HasSuffix(strings.TrimRight(answer, "\r"), "^{commit} missing"):
			other++
		case !batchHeader.MatchString(strings.TrimRight(answer, "\r")):
			return 0, errors.New("git cat-file: 예상하지 못한 출력이에요")
		}
	}
	return other, nil
}

// batchHeader is what "git cat-file --batch" and "--batch-check" print for an object: name, type, size.
var batchHeader = regexp.MustCompile(`^([0-9a-f]{40}|[0-9a-f]{64}) ([a-z]+) (\d+)$`)

// FileAt names a file as it is at a commit.
type FileAt struct {
	Commit string
	// Path is relative to the top of the repository, with forward slashes.
	Path string
}

// batchBytes bounds how much file content one run of "git cat-file" returns.
var batchBytes int64 = 64 << 20

// EachFile calls fn with the content of each of the files, read from the snapshot byte for byte. A file that does
// not exist at its commit, is not a regular file, or is larger than maxBytes is left out: fn is not called for
// it. The content is only valid during the call.
func (s *Snapshot) EachFile(ctx context.Context, files []FileAt, maxBytes int64, fn func(f FileAt, content []byte)) error {
	// What to ask for, once each.
	var specs []string
	bySpec := make(map[string][]FileAt)
	for _, f := range files {
		if !objectName.MatchString(f.Commit) || f.Path == "" || strings.ContainsAny(f.Path, "\r\n") {
			continue
		}
		spec := f.Commit + ":" + f.Path
		if _, dup := bySpec[spec]; !dup {
			specs = append(specs, spec)
		}
		bySpec[spec] = append(bySpec[spec], f)
	}
	if len(specs) == 0 {
		return nil
	}
	// First the sizes, so that nothing large is read. Several files are often the same stored object.
	out, err := s.git(ctx, toolchain.Cmd{Stdin: strings.NewReader(strings.Join(specs, "\n") + "\n")}, "cat-file", "--batch-check")
	if err != nil {
		return err
	}
	answers := strings.Split(trimEOL(out), "\n")
	if len(answers) != len(specs) {
		return errors.New("git cat-file: 예상하지 못한 출력이에요")
	}
	type object struct {
		name  string
		size  int64
		files []FileAt
	}
	var objects []*object
	byName := make(map[string]*object)
	for i, answer := range answers {
		answer = strings.TrimRight(answer, "\r")
		if answer == specs[i]+" missing" {
			continue
		}
		m := batchHeader.FindStringSubmatch(answer)
		if m == nil {
			return errors.New("git cat-file: 예상하지 못한 출력이에요")
		}
		size, err := strconv.ParseInt(m[3], 10, 64)
		if err != nil || m[2] != "blob" || size > maxBytes {
			continue
		}
		o := byName[m[1]]
		if o == nil {
			o = &object{name: m[1], size: size}
			byName[m[1]] = o
			objects = append(objects, o)
		}
		o.files = append(o.files, bySpec[specs[i]]...)
	}
	// Then the contents, a bounded amount at a time.
	for start := 0; start < len(objects); {
		end, total := start, int64(0)
		for end < len(objects) && (end == start || total+objects[end].size <= batchBytes) {
			total += objects[end].size
			end++
		}
		var ask strings.Builder
		for _, o := range objects[start:end] {
			ask.WriteString(o.name + "\n")
		}
		// Per object: a header line, the content, a line break.
		limit := total + int64(end-start)*200
		out, err := s.git(ctx, toolchain.Cmd{Stdin: strings.NewReader(ask.String()), MaxStdout: limit}, "cat-file", "--batch")
		if err != nil {
			return err
		}
		for _, o := range objects[start:end] {
			header, rest, ok := bytes.Cut(out, []byte("\n"))
			m := batchHeader.FindStringSubmatch(strings.TrimRight(string(header), "\r"))
			if !ok || m == nil || m[1] != o.name || m[3] != strconv.FormatInt(o.size, 10) || int64(len(rest)) < o.size+1 || rest[o.size] != '\n' {
				return errors.New("git cat-file: 예상하지 못한 출력이에요")
			}
			for _, f := range o.files {
				fn(f, rest[:o.size:o.size])
			}
			out = rest[o.size+1:]
		}
		if len(out) != 0 {
			return errors.New("git cat-file: 예상하지 못한 출력이에요")
		}
		start = end
	}
	return nil
}

// CommitInfo says how a commit sits in the history.
type CommitInfo struct {
	// Parents is the number of parents: none for the first commit of a history, two or more for a merge.
	Parents int
	// Time is when the commit was made, by the clock of whoever made it, in seconds since 1970.
	Time int64
}

// CommitInfos looks up commits of the snapshot. An id that is not a commit there is left out.
func (s *Snapshot) CommitInfos(ctx context.Context, ids []string) (map[string]CommitInfo, error) {
	var ask strings.Builder
	var asked []string
	seen := make(map[string]bool)
	for _, id := range ids {
		if objectName.MatchString(id) && !seen[id] {
			seen[id] = true
			asked = append(asked, id)
			ask.WriteString(id + "\n")
		}
	}
	infos := make(map[string]CommitInfo, len(asked))
	if len(asked) == 0 {
		return infos, nil
	}
	out, err := s.git(ctx, toolchain.Cmd{Stdin: strings.NewReader(ask.String())}, "cat-file", "--batch")
	if err != nil {
		return nil, err
	}
	for _, id := range asked {
		header, rest, ok := bytes.Cut(out, []byte("\n"))
		if !ok {
			return nil, errors.New("git cat-file: 예상하지 못한 출력이에요")
		}
		line := strings.TrimRight(string(header), "\r")
		if line == id+" missing" {
			out = rest
			continue
		}
		m := batchHeader.FindStringSubmatch(line)
		if m == nil || m[1] != id {
			return nil, errors.New("git cat-file: 예상하지 못한 출력이에요")
		}
		size, err := strconv.Atoi(m[3])
		if err != nil || len(rest) < size+1 || rest[size] != '\n' {
			return nil, errors.New("git cat-file: 예상하지 못한 출력이에요")
		}
		if m[2] == "commit" {
			infos[id] = parseCommit(rest[:size])
		}
		out = rest[size+1:]
	}
	if len(out) != 0 {
		return nil, errors.New("git cat-file: 예상하지 못한 출력이에요")
	}
	return infos, nil
}

// parseCommit reads the header of a stored commit: "parent <id>" lines and "committer <who> <seconds> <zone>".
func parseCommit(object []byte) CommitInfo {
	var info CommitInfo
	for _, line := range strings.Split(string(object), "\n") {
		if line == "" {
			break // the message follows
		}
		switch {
		case strings.HasPrefix(line, "parent "):
			info.Parents++
		case strings.HasPrefix(line, "committer "):
			if fields := strings.Fields(line); len(fields) >= 3 {
				info.Time, _ = strconv.ParseInt(fields[len(fields)-2], 10, 64)
			}
		}
	}
	return info
}

// git runs Git in the snapshot and returns what it printed.
func (s *Snapshot) git(ctx context.Context, c toolchain.Cmd, args ...string) ([]byte, error) {
	return s.repo.scratchOutput(ctx, s.Dir, s.home, c, args...)
}

// importStream writes the "git fast-import" input that joins the tips and puts the sentinel commit on top.
// It returns the stream and the number of commits it creates.
func importStream(tips []string, sentinel File, now int64) ([]byte, int) {
	var b bytes.Buffer
	b.WriteString("feature done\n")
	fmt.Fprintf(&b, "blob\nmark :1\ndata %d\n", len(sentinel.Content))
	b.Write(sentinel.Content)
	b.WriteString("\n")
	commit := func(message string) {
		fmt.Fprintf(&b, "commit %s\ncommitter secgate <secgate@localhost> %d +0000\ndata %d\n%s\n", SnapshotRef, now, len(message), message)
	}
	created := 0
	next := 0
	// Each join continues the branch (its first parent is the previous join) and takes in up to joinFanIn tips.
	for len(tips) >= 2 && next < len(tips) {
		commit("secgate: join the tips of the history")
		if next == 0 {
			fmt.Fprintf(&b, "from %s\n", tips[0])
			next = 1
		}
		for n := 0; n < joinFanIn && next < len(tips); n++ {
			fmt.Fprintf(&b, "merge %s\n", tips[next])
			next++
		}
		b.WriteString("\n")
		created++
	}
	commit("secgate: sentinel")
	if len(tips) == 1 {
		fmt.Fprintf(&b, "from %s\n", tips[0])
	}
	fmt.Fprintf(&b, "M 100644 :1 %s\n\n", sentinel.Path)
	created++
	b.WriteString("done\n")
	return b.Bytes(), created
}

// scratch runs Git in a directory secgate created, with neutral settings, and returns its trimmed output.
func (r *Repo) scratch(ctx context.Context, dir, home string, stdin io.Reader, args ...string) (string, error) {
	out, err := r.scratchOutput(ctx, dir, home, toolchain.Cmd{Stdin: stdin}, args...)
	return trimEOL(out), err
}

// scratchOutput is scratch returning the output as it is. Only c's Stdin and MaxStdout are used.
func (r *Repo) scratchOutput(ctx context.Context, dir, home string, c toolchain.Cmd, args ...string) ([]byte, error) {
	env := NeutralEnv()
	// For a Git too old to know GIT_CONFIG_GLOBAL, an empty home has the same effect.
	env["HOME"], env["USERPROFILE"], env["XDG_CONFIG_HOME"] = home, home, home
	out, err := r.tools.RunHost(ctx, "git", toolchain.Cmd{
		Args: append(append([]string{}, hardening...), args...), Dir: dir, Env: env, Stdin: c.Stdin, MaxStdout: c.MaxStdout,
	})
	if err != nil {
		return nil, err
	}
	if out.ExitCode != 0 {
		return nil, fmt.Errorf("git %s: %s", args[0], r.tools.Tail(out.Stderr, 3))
	}
	if out.StdoutTruncated {
		return nil, fmt.Errorf("git %s: 출력이 너무 커요", args[0])
	}
	return out.Stdout, nil
}

// gitPath resolves a path inside the repository's Git directory (which may be elsewhere, as for a linked work tree).
func (r *Repo) gitPath(ctx context.Context, name string) (string, error) {
	p, err := r.text(ctx, "rev-parse", "--git-path", name)
	if err != nil {
		return "", err
	}
	p = filepath.FromSlash(p)
	if !filepath.IsAbs(p) {
		p = filepath.Join(r.Dir, p)
	}
	return filepath.Clean(p), nil
}

// shallowFile returns the list of commits at which a shallow history stops. Its content is checked before it is
// copied anywhere: the file belongs to the examined repository and must not be able to smuggle other text along.
func (r *Repo) shallowFile(ctx context.Context) ([]byte, error) {
	path, err := r.gitPath(ctx, "shallow")
	if err != nil {
		return nil, err
	}
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() > 64<<20 {
		return nil, errors.New("얕은 체크아웃의 경계 목록을 읽지 못했어요")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, errors.New("얕은 체크아웃의 경계 목록을 읽지 못했어요")
	}
	for _, line := range strings.Split(strings.TrimRight(string(data), "\n"), "\n") {
		if !objectName.MatchString(line) {
			return nil, errors.New("얕은 체크아웃의 경계 목록이 올바른 형식이 아니에요")
		}
	}
	return data, nil
}
