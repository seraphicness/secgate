package gitx

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/seraphicness/secgate/internal/toolchain"
)

// gitIn runs a set-up command with an identity and configuration of its own (nothing from the developer's
// machine), optionally feeding it input.
func gitIn(t *testing.T, dir string, stdin []byte, args ...string) string {
	t.Helper()
	// No automatic maintenance: since Git 2.47 a commit starts "git maintenance run --auto --detach" in the
	// background, which holds objects/maintenance.lock and may repack the repository while a test examines it.
	cmd := exec.Command("git", append([]string{"-c", "user.name=fixture", "-c", "user.email=fixture@example.invalid", "-c", "commit.gpgsign=false", "-c", "init.defaultBranch=main", "-c", "protocol.file.allow=always", "-c", "maintenance.auto=false", "-c", "gc.auto=0"}, args...)...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL="+nullDevice, "GIT_CONFIG_NOSYSTEM=1", "GIT_NO_REPLACE_OBJECTS=1")
	if stdin != nil {
		cmd.Stdin = bytes.NewReader(stdin)
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
	return strings.TrimRight(string(out), "\r\n")
}

func git(t *testing.T, dir string, args ...string) string {
	t.Helper()
	return gitIn(t, dir, nil, args...)
}

func needGit(t *testing.T) {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git is not installed")
	}
}

// newRepo makes a repository with two commits on main.
func newRepo(t *testing.T) string {
	t.Helper()
	needGit(t)
	dir := t.TempDir()
	git(t, dir, "init", "-q", "-b", "main")
	write(t, dir, "a.txt", "one\n")
	write(t, dir, "sub/b.txt", "two\n")
	git(t, dir, "add", ".")
	git(t, dir, "commit", "-q", "-m", "first")
	write(t, dir, "a.txt", "one changed\n")
	git(t, dir, "commit", "-q", "-am", "second")
	return dir
}

func write(t *testing.T, dir, rel, content string) {
	t.Helper()
	p := filepath.Join(dir, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o755); err != nil {
		t.Fatal(err)
	}
}

func tools(t *testing.T) *toolchain.Toolchain {
	t.Helper()
	tc, err := toolchain.New(toolchain.Options{CacheDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { tc.Close() })
	return tc
}

func open(t *testing.T, dir string) *Repo {
	t.Helper()
	r, err := Open(context.Background(), tools(t), dir)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

var sentinel = File{Path: "secgate-sentinel/marker", Content: []byte("marker = present\n")}

func snapshot(t *testing.T, r *Repo) *Snapshot {
	t.Helper()
	s, err := r.Snapshot(context.Background(), filepath.Join(t.TempDir(), "history.git"), sentinel)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// lines splits command output into its non-empty lines.
func lines(s string) []string {
	var out []string
	for _, l := range strings.Split(s, "\n") {
		if l = strings.TrimSpace(l); l != "" {
			out = append(out, l)
		}
	}
	return out
}

// mustHoldHistory checks the two properties scanners rely on: every commit of the source is in the snapshot,
// and the sentinel is the last commit of the log.
func mustHoldHistory(t *testing.T, src string, s *Snapshot) {
	t.Helper()
	in := make(map[string]bool)
	for _, c := range lines(git(t, s.Dir, "rev-list", SnapshotRef)) {
		in[c] = true
	}
	source := lines(git(t, src, "rev-list", "--all"))
	if len(source) != s.Commits {
		t.Errorf("Commits = %d, the repository has %d", s.Commits, len(source))
	}
	for _, c := range source {
		if !in[c] {
			t.Errorf("commit %s of the repository is missing from the snapshot", c)
		}
	}
	if len(in) != s.Commits+s.Synthetic {
		t.Errorf("the snapshot holds %d commits, want %d + %d", len(in), s.Commits, s.Synthetic)
	}
	// Commits that add nothing are not listed. The sentinel adds a file, and must come last. The log is read the
	// way scanners read it, with the changes ("-p -U0", as gitleaks runs it): without a diff format, whether
	// "--diff-filter" still lists a commit depends on the Git version (2.47 lists none at all). Only the header
	// lines are of interest here; every line of a change starts with "+", "-", "@" or a diff keyword.
	const header = "secgate-commit "
	var order []string
	for _, line := range lines(git(t, s.Dir, append([]string{"log", "-p", "-U0", "--format=" + header + "%H"}, s.LogArgs()...)...)) {
		if id, ok := strings.CutPrefix(line, header); ok && objectName.MatchString(id) {
			order = append(order, id)
		}
	}
	if len(order) == 0 || order[len(order)-1] != s.Tip {
		t.Errorf("the sentinel is not the last commit of the log (%d listed)", len(order))
	}
	for _, c := range order {
		if !in[c] {
			t.Errorf("the log lists %s, which is not in the snapshot", c)
		}
	}
	if got := git(t, s.Dir, "cat-file", "blob", s.Tip+":"+sentinel.Path); got != strings.TrimRight(string(sentinel.Content), "\n") {
		t.Errorf("sentinel content = %q", got)
	}
	if refs := lines(git(t, s.Dir, "for-each-ref", "--format=%(refname)")); len(refs) != 1 || refs[0] != SnapshotRef {
		t.Errorf("refs of the snapshot = %v", refs)
	}
}

func TestRepoFacts(t *testing.T) {
	dir := newRepo(t)
	ctx := context.Background()
	r := open(t, dir)
	if same, _ := sameDir(r.Top, dir); !same || r.Prefix != "" {
		t.Errorf("Top = %q, Prefix = %q; want %q and none", r.Top, r.Prefix, dir)
	}
	if shallow, err := r.IsShallow(ctx); err != nil || shallow {
		t.Errorf("IsShallow = %v, %v", shallow, err)
	}
	if partial, err := r.IsPartial(ctx); err != nil || partial {
		t.Errorf("IsPartial = %v, %v", partial, err)
	}
	head, err := r.Head(ctx)
	if err != nil || !regexp.MustCompile(`^[0-9a-f]{40}$`).MatchString(head) {
		t.Errorf("Head = %q, %v", head, err)
	}
	if n, err := r.CommitCount(ctx); err != nil || n != 2 {
		t.Errorf("CommitCount = %d, %v", n, err)
	}
	if v, err := r.Version(ctx); err != nil || !regexp.MustCompile(`^\d+\.\d+`).MatchString(v) {
		t.Errorf("Version = %q, %v", v, err)
	}
	files, err := r.Tracked(ctx)
	if err != nil || strings.Join(files, ",") != "a.txt,sub/b.txt" {
		t.Errorf("Tracked = %v, %v", files, err)
	}

	// From a sub-directory the top is still the repository root, and paths are relative to the sub-directory.
	sub := open(t, filepath.Join(dir, "sub"))
	if same, _ := sameDir(sub.Top, dir); !same || sub.Prefix != "sub" {
		t.Errorf("from a sub-directory: Top = %q, Prefix = %q", sub.Top, sub.Prefix)
	}
	if files, err := sub.Tracked(ctx); err != nil || strings.Join(files, ",") != "b.txt" {
		t.Errorf("Tracked from a sub-directory = %v, %v", files, err)
	}
	if got, err := sub.Show(ctx, "HEAD", "b.txt"); err != nil || string(got) != "two\n" {
		t.Errorf("Show from a sub-directory = %q, %v", got, err)
	}
}

func TestShow(t *testing.T) {
	dir := newRepo(t)
	ctx := context.Background()
	r := open(t, dir)
	if got, err := r.Show(ctx, "HEAD~1", "a.txt"); err != nil || string(got) != "one\n" {
		t.Errorf("Show(HEAD~1) = %q, %v", got, err)
	}
	if got, err := r.Show(ctx, "main", "sub/b.txt"); err != nil || string(got) != "two\n" {
		t.Errorf("Show(main) = %q, %v", got, err)
	}
	if _, err := r.Show(ctx, "HEAD", "missing.txt"); err == nil {
		t.Error("showing a missing file must fail")
	}
	if _, err := r.Show(ctx, "HEAD", "sub"); err == nil {
		t.Error("showing a directory must fail")
	}
	for _, ref := range []string{"", "--output=/tmp/x", "-p", "HEAD:a.txt", "HEAD a.txt", "HEAD\n"} {
		if _, err := r.Show(ctx, ref, "a.txt"); err == nil {
			t.Errorf("Show accepted the reference %q", ref)
		}
	}
	for _, path := range []string{"", ".", "..", "../a.txt", "sub/../../a.txt", "/etc/passwd", "a.txt\n"} {
		if _, err := r.Show(ctx, "HEAD", path); err == nil {
			t.Errorf("Show accepted the path %q", path)
		}
	}
	// Content is returned byte for byte, without the line-ending conversion a checkout may apply.
	write(t, dir, "crlf.txt", "a\r\nb\r\n")
	git(t, dir, "-c", "core.autocrlf=false", "add", "crlf.txt")
	git(t, dir, "commit", "-q", "-m", "crlf")
	git(t, dir, "config", "core.autocrlf", "true")
	if got, err := r.Show(ctx, "HEAD", "crlf.txt"); err != nil || string(got) != "a\r\nb\r\n" {
		t.Errorf("Show altered the content: %q, %v", got, err)
	}
}

func TestNotARepo(t *testing.T) {
	needGit(t)
	if _, err := Open(context.Background(), tools(t), t.TempDir()); !errors.Is(err, ErrNotARepo) {
		t.Fatalf("want ErrNotARepo, got %v", err)
	}
}

func TestShallowCloneIsDetected(t *testing.T) {
	src := newRepo(t)
	dst := filepath.Join(t.TempDir(), "clone")
	git(t, filepath.Dir(dst), "clone", "-q", "--depth", "1", "file://"+filepath.ToSlash(src), dst)
	r := open(t, dst)
	shallow, err := r.IsShallow(context.Background())
	if err != nil || !shallow {
		t.Fatalf("a depth-1 clone must be reported as shallow: %v, %v", shallow, err)
	}
	s := snapshot(t, r)
	if !s.Shallow || s.Commits != 1 {
		t.Errorf("snapshot of a shallow clone: Shallow = %v, Commits = %d", s.Shallow, s.Commits)
	}
	mustHoldHistory(t, dst, s)
}

func TestPartialCloneIsRefused(t *testing.T) {
	src := newRepo(t)
	git(t, src, "config", "uploadpack.allowFilter", "true")
	dst := filepath.Join(t.TempDir(), "clone")
	git(t, filepath.Dir(dst), "clone", "-q", "--filter=blob:none", "file://"+filepath.ToSlash(src), dst)
	r := open(t, dst)
	partial, err := r.IsPartial(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !partial {
		t.Skip("this Git did not make a partial clone from a local repository")
	}
	if _, err := r.Snapshot(context.Background(), filepath.Join(t.TempDir(), "history.git"), sentinel); !errors.Is(err, ErrPartialClone) {
		t.Fatalf("a partial clone lacks file contents and must be refused, got %v", err)
	}
}

// A repository's own configuration can tell Git to run a program (core.fsmonitor is run by "git status").
// secgate examines repositories it does not trust, so its Git commands must not do that.
func TestHostileRepositoryConfigDoesNotRunPrograms(t *testing.T) {
	dir := newRepo(t)
	marker := filepath.Join(t.TempDir(), "executed")
	hook := filepath.Join(t.TempDir(), "hook.sh")
	if err := os.WriteFile(hook, []byte("#!/bin/sh\necho ran > '"+filepath.ToSlash(marker)+"'\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	git(t, dir, "config", "core.fsmonitor", filepath.ToSlash(hook))

	r := open(t, dir)
	if _, err := r.text(context.Background(), "status", "--porcelain"); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Tracked(context.Background()); err != nil {
		t.Fatal(err)
	}
	snapshot(t, r)
	if _, err := os.Stat(marker); err == nil {
		t.Fatal("the repository's fsmonitor program was executed by a secgate Git command")
	}

	// Control: without the hardening the same command does run the program — otherwise this test proves nothing.
	git(t, dir, "status", "--porcelain")
	if _, err := os.Stat(marker); err != nil {
		t.Skip("this Git does not run core.fsmonitor for 'status', so the hardening could not be demonstrated here")
	}
}

// In CI containers the checkout often belongs to another user, and Git then refuses to open it. The directory
// secgate was asked to examine is accepted; a repository further up, which nobody named, is not.
func TestCheckoutOwnedBySomeoneElse(t *testing.T) {
	dir := newRepo(t)
	testEnv = map[string]string{
		"GIT_TEST_ASSUME_DIFFERENT_OWNER": "1", // Git's own switch for testing the ownership check
		"GIT_CONFIG_GLOBAL":               nullDevice,
		"GIT_CONFIG_NOSYSTEM":             "1",
	}
	t.Cleanup(func() { testEnv = nil })

	r, err := Open(context.Background(), tools(t), dir)
	if err != nil {
		t.Fatalf("the examined directory itself must be accepted: %v", err)
	}
	if n, err := r.CommitCount(context.Background()); err != nil || n != 2 {
		t.Errorf("CommitCount = %d, %v", n, err)
	}
	mustHoldHistory(t, dir, snapshot(t, r))

	_, err = Open(context.Background(), tools(t), filepath.Join(dir, "sub"))
	if err == nil {
		t.Skip("this Git has no ownership check")
	}
	if errors.Is(err, ErrNotARepo) {
		t.Fatal("a repository Git refused to open was reported as 'not a repository': its history would be skipped silently")
	}
	if !strings.Contains(err.Error(), "safe.directory") {
		t.Errorf("the error should say how to allow the repository: %v", err)
	}
}

// TestCheckoutOwnedBySomeoneElseThroughJunction: the examined directory named through a Windows junction is
// still accepted (filepath.EvalSymlinks leaves the junction as it is; the spelling as given is what Git needs).
func TestCheckoutOwnedBySomeoneElseThroughJunction(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("junctions exist on Windows only")
	}
	dir := newRepo(t)
	link := filepath.Join(t.TempDir(), "j")
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", link, dir).CombinedOutput(); err != nil {
		t.Fatalf("mklink /J: %v\n%s", err, out)
	}
	testEnv = map[string]string{
		"GIT_TEST_ASSUME_DIFFERENT_OWNER": "1",
		"GIT_CONFIG_GLOBAL":               nullDevice,
		"GIT_CONFIG_NOSYSTEM":             "1",
	}
	t.Cleanup(func() { testEnv = nil })
	r, err := Open(context.Background(), tools(t), link)
	if err != nil {
		t.Fatalf("the examined directory named through a junction must be accepted: %v", err)
	}
	if n, err := r.CommitCount(context.Background()); err != nil || n != 2 {
		t.Errorf("CommitCount = %d, %v", n, err)
	}
}

func TestSnapshotHoldsTheWholeHistory(t *testing.T) {
	dir := newRepo(t)
	// History that no branch points at any more except through other kinds of refs.
	git(t, dir, "checkout", "-q", "-b", "side")
	write(t, dir, "side.txt", "side\n")
	git(t, dir, "add", ".")
	git(t, dir, "commit", "-q", "-m", "side work")
	git(t, dir, "tag", "-a", "v1", "-m", "annotated tag")
	git(t, dir, "checkout", "-q", "main")
	git(t, dir, "branch", "-q", "-D", "side") // now only the tag keeps it
	git(t, dir, "update-ref", "refs/remotes/origin/feature", git(t, dir, "commit-tree", "HEAD^{tree}", "-p", "HEAD", "-m", "remote only"))
	git(t, dir, "checkout", "-q", "--detach")
	git(t, dir, "commit", "-q", "--allow-empty", "-m", "only HEAD points here")
	before := listFiles(t, filepath.Join(dir, ".git"))

	r := open(t, dir)
	s := snapshot(t, r)
	if s.Commits != 5 || s.Shallow {
		t.Errorf("Commits = %d, Shallow = %v; want 5 commits", s.Commits, s.Shallow)
	}
	mustHoldHistory(t, dir, s)

	// The examined repository is only read.
	if after := listFiles(t, filepath.Join(dir, ".git")); after != before {
		t.Errorf("building the snapshot changed the repository:\nbefore:\n%s\nafter:\n%s", before, after)
	}
	// Nothing of the repository but its objects is in the snapshot.
	git(t, dir, "config", "user.name", "from-the-examined-repository")
	s2 := snapshot(t, r)
	config, err := os.ReadFile(filepath.Join(s2.Dir, "config"))
	if err != nil || strings.Contains(string(config), "from-the-examined-repository") {
		t.Errorf("the snapshot carries configuration of the repository: %s, %v", config, err)
	}
	for _, name := range []string{"hooks", "info/attributes", "info/exclude"} {
		info, err := os.Stat(filepath.Join(s2.Dir, name))
		if err != nil {
			continue
		}
		if !info.IsDir() {
			t.Errorf("the snapshot has %s", name)
		} else if entries, _ := os.ReadDir(filepath.Join(s2.Dir, name)); len(entries) > 0 {
			t.Errorf("the snapshot has files in %s", name)
		}
	}
}

func TestSnapshotJoinsManyTips(t *testing.T) {
	dir := newRepo(t)
	base := git(t, dir, "rev-parse", "HEAD")
	const tips = 40
	var stream strings.Builder
	for i := 0; i < tips; i++ {
		msg := fmt.Sprintf("tip %d", i)
		fmt.Fprintf(&stream, "commit refs/heads/tip-%02d\ncommitter fixture <fixture@example.invalid> %d +0000\ndata %d\n%s\nfrom %s\n\n", i, 1700000000+i, len(msg), msg, base)
	}
	gitIn(t, dir, []byte(stream.String()), "fast-import", "--quiet")

	s := snapshot(t, open(t, dir))
	// 41 tips (main and 40 branches): the first join takes 16, the next two take 15 and 10; then the sentinel.
	if s.Commits != 2+tips || s.Synthetic != 4 {
		t.Errorf("Commits = %d, Synthetic = %d; want %d and 4", s.Commits, s.Synthetic, 2+tips)
	}
	mustHoldHistory(t, dir, s)
	for _, parents := range lines(git(t, s.Dir, "rev-list", "--parents", "--max-count=4", SnapshotRef)) {
		if n := len(strings.Fields(parents)) - 1; n > joinFanIn+1 {
			t.Errorf("a join commit has %d parents, more than %d", n, joinFanIn+1)
		}
	}
}

func TestSnapshotOfARepositoryWithoutCommits(t *testing.T) {
	needGit(t)
	dir := t.TempDir()
	git(t, dir, "init", "-q", "-b", "main")
	s := snapshot(t, open(t, dir))
	if s.Commits != 0 || s.Synthetic != 1 {
		t.Errorf("Commits = %d, Synthetic = %d; want 0 and 1", s.Commits, s.Synthetic)
	}
	mustHoldHistory(t, dir, s)
}

func TestSnapshotFromALinkedWorkTree(t *testing.T) {
	dir := newRepo(t)
	linked := filepath.Join(t.TempDir(), "linked")
	git(t, dir, "worktree", "add", "-q", "-b", "other", linked)
	write(t, linked, "other.txt", "other\n")
	git(t, linked, "add", ".")
	git(t, linked, "commit", "-q", "-m", "in the linked work tree")
	git(t, linked, "checkout", "-q", "--detach")
	git(t, linked, "commit", "-q", "--allow-empty", "-m", "only this work tree's HEAD points here")

	// Seen from the main work tree, the other work tree's HEAD is part of the history too.
	s := snapshot(t, open(t, dir))
	if s.Commits != 4 {
		t.Errorf("Commits = %d, want 4", s.Commits)
	}
	mustHoldHistory(t, dir, s)
	mustHoldHistory(t, linked, snapshot(t, open(t, linked)))
}

func TestSnapshotIgnoresReplacementObjects(t *testing.T) {
	dir := newRepo(t)
	// "git replace --graft" lays a view over the history in which HEAD has no parent, hiding the first commit.
	git(t, dir, "replace", "--graft", "HEAD")
	view := exec.Command("git", "rev-list", "--count", "main")
	view.Dir = dir
	if out, err := view.Output(); err != nil || strings.TrimSpace(string(out)) != "1" {
		t.Skipf("could not set up a replacement that hides history: %s, %v", out, err)
	}
	s := snapshot(t, open(t, dir))
	// The real history: two commits, plus the replacement commit itself (a ref points at it).
	if s.Commits != 3 {
		t.Errorf("Commits = %d, want 3: the replaced view must not hide commits", s.Commits)
	}
	first := git(t, dir, "rev-parse", "main~1")
	if got := lines(git(t, s.Dir, "rev-list", SnapshotRef)); !contains(got, first) {
		t.Error("the commit hidden by the replacement is missing from the snapshot")
	}
}

func TestSnapshotOfSHA256Repository(t *testing.T) {
	needGit(t)
	dir := t.TempDir()
	cmd := exec.Command("git", "init", "-q", "-b", "main", "--object-format=sha256")
	cmd.Dir = dir
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Skipf("this Git cannot create SHA-256 repositories: %s", out)
	}
	write(t, dir, "a.txt", "one\n")
	git(t, dir, "add", ".")
	git(t, dir, "commit", "-q", "-m", "first")
	s := snapshot(t, open(t, dir))
	if len(s.Tip) != 64 || s.Commits != 1 {
		t.Errorf("Tip = %q, Commits = %d", s.Tip, s.Commits)
	}
	mustHoldHistory(t, dir, s)
}

func TestSnapshotOfARepositoryAtAnUnusualPath(t *testing.T) {
	src := newRepo(t)
	dir := filepath.Join(t.TempDir(), "저장소 with spaces & (signs)")
	git(t, filepath.Dir(src), "clone", "-q", "file://"+filepath.ToSlash(src), dir)
	mustHoldHistory(t, dir, snapshot(t, open(t, dir)))
}

// A clone made with --shared or --reference keeps no copy of the objects it was made from: it borrows them.
// The snapshot borrows from such a repository in turn, and must reach what that one borrows.
func TestSnapshotOfARepositoryThatBorrowsObjects(t *testing.T) {
	src := newRepo(t)
	base := t.TempDir()
	clone := filepath.Join(base, "clone")
	git(t, base, "clone", "-q", "--shared", src, clone)
	write(t, clone, "more.txt", "more\n")
	git(t, clone, "add", ".")
	git(t, clone, "commit", "-q", "-m", "a commit of its own")
	alternates := filepath.Join(clone, ".git", "objects", "info", "alternates")
	if data, err := os.ReadFile(alternates); err != nil || strings.TrimSpace(string(data)) == "" {
		t.Fatalf("fixture is wrong: the clone does not borrow objects (%v)", err)
	}
	s := snapshot(t, open(t, clone))
	if s.Commits != 3 {
		t.Errorf("Commits = %d, want 3", s.Commits)
	}
	mustHoldHistory(t, clone, s)

	// Written relative to the clone's own object folder: older versions of Git do not follow that from a third
	// repository, which is why the snapshot lists the stores itself.
	rel, err := filepath.Rel(filepath.Join(clone, ".git", "objects"), filepath.Join(src, ".git", "objects"))
	if err != nil {
		t.Skipf("no relative path between the two repositories: %v", err)
	}
	if err := os.WriteFile(alternates, []byte("# borrowed\n"+filepath.ToSlash(rel)+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := git(t, clone, "rev-list", "--count", "HEAD"); got != "3" {
		t.Fatalf("fixture is wrong: the clone cannot read its history through the relative path (%s)", got)
	}
	mustHoldHistory(t, clone, snapshot(t, open(t, clone)))
}

func TestObjectStores(t *testing.T) {
	objects := filepath.Join(t.TempDir(), "objects")
	if err := os.MkdirAll(filepath.Join(objects, "info"), 0o755); err != nil {
		t.Fatal(err)
	}
	if stores, err := objectStores(objects); err != nil || len(stores) != 1 || stores[0] != filepath.ToSlash(objects) {
		t.Errorf("without a list: %v, %v", stores, err)
	}
	elsewhere := filepath.ToSlash(filepath.Join(t.TempDir(), "elsewhere", "objects"))
	list := "# a comment\r\n\n" + elsewhere + "\r\n../../other/objects\n" + strconv.Quote(elsewhere+"/quoted") + "\n"
	if err := os.WriteFile(filepath.Join(objects, "info", "alternates"), []byte(list), 0o644); err != nil {
		t.Fatal(err)
	}
	stores, err := objectStores(objects)
	want := []string{filepath.ToSlash(objects), elsewhere, filepath.ToSlash(filepath.Join(objects, "..", "..", "other", "objects")), elsewhere + "/quoted"}
	if err != nil || strings.Join(stores, "|") != strings.Join(want, "|") {
		t.Errorf("stores = %v, %v\nwant     %v", stores, err, want)
	}
	for _, bad := range []string{"\"unterminated\n", strconv.Quote("/a/b\nc") + "\n"} {
		if err := os.WriteFile(filepath.Join(objects, "info", "alternates"), []byte(bad), 0o644); err != nil {
			t.Fatal(err)
		}
		if stores, err := objectStores(objects); err == nil {
			t.Errorf("accepted %q: %v", bad, stores)
		}
	}
}

func TestSnapshotArguments(t *testing.T) {
	r := open(t, newRepo(t))
	ctx := context.Background()
	for _, path := range []string{"", "/abs", "../up/x y", "a b", "a\nb", "a//b", `a\b`, "a/", "\"q\"", "a:b"} {
		if _, err := r.Snapshot(ctx, filepath.Join(t.TempDir(), "h.git"), File{Path: path}); err == nil {
			t.Errorf("accepted the sentinel path %q", path)
		}
	}
	existing := t.TempDir()
	if _, err := r.Snapshot(ctx, existing, sentinel); err == nil {
		t.Error("an existing destination must be refused")
	}
}

// patch returns "git log --patch" for the given options, the way a history scanner asks for it.
func patch(t *testing.T, dir string, args ...string) string {
	t.Helper()
	return git(t, dir, append([]string{"log", "-p", "-U0"}, args...)...)
}

// What Git shows by default leaves out content that the history nevertheless added. LogArgs must show all of it.
// Each case is checked both ways: missing from the default output (so the case is real), present with LogArgs.
func TestLogArgsShowWhatDefaultsHide(t *testing.T) {
	dir := newRepo(t)
	// A merge whose result has text that neither side had: a conflict resolution, and a file added on the way.
	git(t, dir, "checkout", "-q", "-b", "side")
	write(t, dir, "conflict.txt", "side\n")
	git(t, dir, "add", ".")
	git(t, dir, "commit", "-q", "-m", "side")
	git(t, dir, "checkout", "-q", "main")
	write(t, dir, "conflict.txt", "main\n")
	git(t, dir, "add", ".")
	git(t, dir, "commit", "-q", "-m", "main")
	git(t, dir, "merge", "-q", "--no-commit", "-s", "ours", "side")
	write(t, dir, "conflict.txt", "MARK-RESOLUTION\n")
	write(t, dir, "added-by-merge.txt", "MARK-MERGE-ADDED\n")
	git(t, dir, "add", ".")
	git(t, dir, "commit", "-q", "-m", "merge")
	// A path that was a symbolic link and became a regular file.
	link := gitIn(t, dir, []byte("target.txt"), "hash-object", "-w", "--stdin")
	git(t, dir, "update-index", "--add", "--cacheinfo", "120000,"+link+",was-a-link.txt")
	git(t, dir, "commit", "-q", "-m", "a link")
	git(t, dir, "rm", "-q", "--cached", "was-a-link.txt")
	write(t, dir, "was-a-link.txt", "MARK-TYPE-CHANGE\n")
	git(t, dir, "add", "was-a-link.txt")
	git(t, dir, "commit", "-q", "-m", "now a file")
	// A file moved without a change.
	write(t, dir, "old/place.txt", "MARK-MOVED\nwith\nsome\nmore\nlines\n")
	git(t, dir, "add", ".")
	git(t, dir, "commit", "-q", "-m", "a file")
	git(t, dir, "mv", "old/place.txt", "new-place.txt")
	git(t, dir, "commit", "-q", "-m", "moved")
	// Work that exists only as a stash.
	write(t, dir, "a.txt", "MARK-STASHED\n")
	git(t, dir, "stash", "-q")

	// What scanners ask for unless told otherwise.
	usual := patch(t, dir, "--full-history", "--all", "--diff-filter=tuxdb")
	s := snapshot(t, open(t, dir))
	full := patch(t, s.Dir, s.LogArgs()...)
	for _, mark := range []string{"+MARK-RESOLUTION", "+MARK-MERGE-ADDED", "+MARK-TYPE-CHANGE", "+MARK-STASHED"} {
		if strings.Contains(usual, mark) {
			t.Errorf("%s: the usual options already show it, so this case proves nothing", mark)
		}
		if !strings.Contains(full, mark) {
			t.Errorf("%s is not shown with LogArgs", mark)
		}
	}
	moved := "diff --git a/new-place.txt b/new-place.txt\nnew file mode"
	if strings.Contains(usual, moved) || !strings.Contains(usual, "rename to new-place.txt") {
		t.Error("the usual options were expected to show the move as a rename")
	}
	if !strings.Contains(full, moved) || strings.Count(full, "+MARK-MOVED") != 2 {
		t.Error("with LogArgs a moved file must be shown whole at its new path")
	}
	// The first commit of the history is shown as adding its files.
	if !strings.Contains(full, "+one\n") && !strings.HasSuffix(full, "+one") {
		t.Error("the content of the first commit is not shown")
	}
	// Deletions are left out: they add nothing.
	if strings.Contains(full, "deleted file mode 100") {
		t.Error("deleted regular files should not be listed")
	}
	mustHoldHistory(t, dir, s)
}

// Attributes can tell Git not to show a file's content ("binary", "-diff"). The repository under examination
// must not be able to hide files from a scanner that way.
func TestSnapshotIgnoresAttributes(t *testing.T) {
	dir := newRepo(t)
	write(t, dir, ".gitattributes", "hidden-a.txt binary\nhidden-b.txt -diff\n")
	write(t, dir, "hidden-a.txt", "MARK-A\n")
	write(t, dir, "hidden-b.txt", "MARK-B\n")
	write(t, dir, "hidden-c.txt", "MARK-C\n")
	git(t, dir, "add", ".")
	git(t, dir, "commit", "-q", "-m", "hidden")
	// Attributes that are not even committed: they live in the repository's own Git directory.
	write(t, dir, ".git/info/attributes", "hidden-c.txt -diff\n")

	inPlace := patch(t, dir, "--all")
	for _, mark := range []string{"+MARK-A", "+MARK-B", "+MARK-C"} {
		if strings.Contains(inPlace, mark) {
			t.Fatalf("%s is shown in the repository itself: the attributes did not take effect, so this test proves nothing", mark)
		}
	}
	s := snapshot(t, open(t, dir))
	full := patch(t, s.Dir, s.LogArgs()...)
	for _, mark := range []string{"+MARK-A", "+MARK-B", "+MARK-C"} {
		if !strings.Contains(full, mark) {
			t.Errorf("%s is hidden in the snapshot by the repository's attributes", mark)
		}
	}
}

func TestOtherRefs(t *testing.T) {
	dir := newRepo(t)
	if s := snapshot(t, open(t, dir)); s.OtherRefs != 0 {
		t.Errorf("OtherRefs = %d in an ordinary repository", s.OtherRefs)
	}
	blob := gitIn(t, dir, []byte("only a tag points here\n"), "hash-object", "-w", "--stdin")
	git(t, dir, "tag", "on-a-file", blob)
	git(t, dir, "tag", "-a", "-m", "annotated", "annotated-on-a-file", blob)
	git(t, dir, "tag", "on-a-folder", "HEAD^{tree}")
	// Tags that do lead to a commit, directly or through another tag, are ordinary.
	git(t, dir, "tag", "-a", "-m", "release", "v1", "HEAD")
	git(t, dir, "-c", "advice.nestedTag=false", "tag", "-a", "-m", "tag of a tag", "v1-again", "v1")
	s := snapshot(t, open(t, dir))
	if s.OtherRefs != 3 {
		t.Errorf("OtherRefs = %d, want 3", s.OtherRefs)
	}
	mustHoldHistory(t, dir, s)
}

func TestEachFile(t *testing.T) {
	dir := newRepo(t)
	git(t, dir, "config", "core.autocrlf", "false")
	contents := map[string]string{
		"plain.txt":          "first\nsecond\n",
		"crlf.txt":           "a\r\nb\r\n",
		"no-newline.txt":     "no line break at the end",
		"empty.txt":          "",
		"with nul.bin":       "a\x00b\n",
		"설정 파일/운영 환경.env":    "KEY=value\n",
		"big.txt":            strings.Repeat("0123456789abcdef", 100), // 1600 bytes
		"same-as-plain.copy": "first\nsecond\n",
	}
	for name, content := range contents {
		write(t, dir, name, content)
	}
	git(t, dir, "add", ".")
	git(t, dir, "commit", "-q", "-m", "files")
	first := git(t, dir, "rev-parse", "HEAD")
	write(t, dir, "plain.txt", "changed\n")
	git(t, dir, "commit", "-q", "-am", "change")
	second := git(t, dir, "rev-parse", "HEAD")
	s := snapshot(t, open(t, dir))

	var ask []FileAt
	want := map[FileAt]string{}
	for name, content := range contents {
		f := FileAt{Commit: first, Path: name}
		ask = append(ask, f)
		if name != "big.txt" {
			want[f] = content
		}
	}
	changed := FileAt{Commit: second, Path: "plain.txt"}
	unchanged := FileAt{Commit: second, Path: "crlf.txt"} // the same stored object as at the first commit
	ask = append(ask, changed, unchanged, changed)        // asking twice is answered twice
	want[changed], want[unchanged] = "changed\n", contents["crlf.txt"]
	ask = append(ask,
		FileAt{Commit: first, Path: "missing.txt"},
		FileAt{Commit: first, Path: "sub"},                     // a folder
		FileAt{Commit: first, Path: "sub/b.txt\nplain.txt"},    // not a name that can be asked for
		FileAt{Commit: "HEAD", Path: "plain.txt"},              // not a commit id
		FileAt{Commit: strings.Repeat("0", 40), Path: "a.txt"}, // no such commit
		FileAt{Commit: first, Path: ""},
	)

	for _, chunk := range []int64{64 << 20, 1} { // everything at once, and one object per run
		batchBytes = chunk
		got := map[FileAt]string{}
		calls := 0
		err := s.EachFile(context.Background(), ask, 1000, func(f FileAt, content []byte) {
			got[f] = string(content)
			calls++
		})
		if err != nil {
			t.Fatal(err)
		}
		if len(got) != len(want) || calls != len(want)+1 {
			t.Errorf("chunk %d: %d files in %d calls, want %d files in %d calls", chunk, len(got), calls, len(want), len(want)+1)
		}
		for f, content := range want {
			if got[f] != content {
				t.Errorf("chunk %d: %s = %q, want %q", chunk, f.Path, got[f], content)
			}
		}
	}
	batchBytes = 64 << 20
	if err := s.EachFile(context.Background(), nil, 1000, func(FileAt, []byte) { t.Error("called for nothing") }); err != nil {
		t.Error(err)
	}
}

func TestCommitInfos(t *testing.T) {
	dir := newRepo(t)
	first := git(t, dir, "rev-parse", "HEAD~1")
	second := git(t, dir, "rev-parse", "HEAD")
	git(t, dir, "checkout", "-q", "-b", "side", first)
	write(t, dir, "side.txt", "side\n")
	git(t, dir, "add", ".")
	gitIn(t, dir, nil, "-c", "user.name=Odd <Name> 12 +34", "commit", "-q", "-m", "side\n\nparent 0000\ncommitter nobody <x@y> 1 +0000", "--date=@1000000000 +0900")
	side := git(t, dir, "rev-parse", "HEAD")
	git(t, dir, "checkout", "-q", "main")
	git(t, dir, "merge", "-q", "--no-ff", "-m", "merge", "side")
	merge := git(t, dir, "rev-parse", "HEAD")
	blob := git(t, dir, "rev-parse", "HEAD:a.txt")
	s := snapshot(t, open(t, dir))

	infos, err := s.CommitInfos(context.Background(), []string{merge, first, second, side, first, blob, strings.Repeat("0", 40), "HEAD", ""})
	if err != nil {
		t.Fatal(err)
	}
	if len(infos) != 4 {
		t.Fatalf("got %d commits, want 4: %v", len(infos), infos)
	}
	for id, parents := range map[string]int{first: 0, second: 1, side: 1, merge: 2} {
		want := git(t, dir, "show", "-s", "--format=%ct", id)
		if info := infos[id]; info.Parents != parents || fmt.Sprint(info.Time) != want {
			t.Errorf("%s: %+v, want %d parents and time %s", id[:7], info, parents, want)
		}
	}
	// The sentinel is a commit of the snapshot as well.
	if tip, err := s.CommitInfos(context.Background(), []string{s.Tip}); err != nil || tip[s.Tip].Parents != 1 || tip[s.Tip].Time == 0 {
		t.Errorf("sentinel: %v, %v", tip, err)
	}
	if none, err := s.CommitInfos(context.Background(), nil); err != nil || len(none) != 0 {
		t.Errorf("nothing asked: %v, %v", none, err)
	}
}

func TestVersionAtLeast(t *testing.T) {
	for version, want := range map[string]bool{
		"2.31.0": true, "2.31": true, "2.54.0.windows.1": true, "2.39.5 (Apple Git-154)": true, "3.0.0": true, "10.1": true,
		"2.30.9": false, "2.9.5": false, "1.8.3.1": false, "": false, "git": false, "v2.40": false, "2": false,
	} {
		if got := versionAtLeast(version, 2, 31); got != want {
			t.Errorf("versionAtLeast(%q) = %v, want %v", version, got, want)
		}
	}
}

func TestImportStream(t *testing.T) {
	tip := func(i int) string { return fmt.Sprintf("%040x", i+1) }
	for _, c := range []struct{ tips, commits int }{
		{0, 1}, {1, 1}, {2, 2}, {16, 2}, {17, 3}, {31, 3}, {32, 4}, {1000, 68}, // 1000 = 16 + 65*15 + 9: 67 joins and the sentinel
	} {
		var tips []string
		for i := 0; i < c.tips; i++ {
			tips = append(tips, tip(i))
		}
		stream, created := importStream(tips, sentinel, 1700000000)
		text := string(stream)
		if created != c.commits || strings.Count(text, "\ncommit "+SnapshotRef+"\n") != c.commits {
			t.Errorf("%d tips: %d commits, want %d", c.tips, created, c.commits)
		}
		froms, merges := strings.Count(text, "\nfrom "), strings.Count(text, "\nmerge ")
		if froms+merges != c.tips {
			t.Errorf("%d tips: %d from + %d merge lines", c.tips, froms, merges)
		}
		for _, name := range tips {
			if strings.Count(text, " "+name+"\n") != 1 {
				t.Errorf("%d tips: %s is not joined exactly once", c.tips, name)
			}
		}
		if !strings.HasPrefix(text, "feature done\n") || !strings.HasSuffix(text, "M 100644 :1 "+sentinel.Path+"\n\ndone\n") {
			t.Errorf("%d tips: the stream must end with the sentinel commit and 'done'", c.tips)
		}
	}
}

func TestReadTopFile(t *testing.T) {
	dir := newRepo(t)
	r := open(t, filepath.Join(dir, "sub"))
	if got, err := r.ReadTopFile("a.txt"); err != nil || string(got) != "one changed\n" {
		t.Errorf("ReadTopFile = %q, %v", got, err)
	}
	if got, err := r.ReadTopFile("absent.toml"); err != nil || got != nil {
		t.Errorf("a missing file is not an error: %q, %v", got, err)
	}
	if _, err := r.ReadTopFile("sub"); err == nil {
		t.Error("a directory must be refused")
	}
	outside := filepath.Join(t.TempDir(), "outside.txt")
	if err := os.WriteFile(outside, []byte("not part of the repository"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(dir, "link.toml")); err != nil {
		t.Logf("cannot create symbolic links here (%v): skipping the link part", err)
		return
	}
	if got, err := r.ReadTopFile("link.toml"); err == nil {
		t.Errorf("a link out of the work tree was followed: %q", got)
	}
}

func TestNeutralEnv(t *testing.T) {
	env := NeutralEnv()
	for _, name := range []string{"GIT_CONFIG_NOSYSTEM", "GIT_CONFIG_GLOBAL", "GIT_ATTR_NOSYSTEM", "GIT_NO_REPLACE_OBJECTS", "GIT_TERMINAL_PROMPT"} {
		if env[name] == "" {
			t.Errorf("%s is not set", name)
		}
	}
	env["X"] = "changed"
	if NeutralEnv()["X"] != "" {
		t.Error("NeutralEnv must return a fresh map")
	}
}

// listFiles describes every file below dir (name and size), for before/after comparison.
func listFiles(t *testing.T, dir string) string {
	t.Helper()
	var out []string
	err := filepath.Walk(dir, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if !info.IsDir() {
			rel, _ := filepath.Rel(dir, path)
			out = append(out, fmt.Sprintf("%s %d", filepath.ToSlash(rel), info.Size()))
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	sort.Strings(out)
	return strings.Join(out, "\n")
}

func contains(list []string, want string) bool {
	for _, v := range list {
		if v == want {
			return true
		}
	}
	return false
}

func sameDir(a, b string) (bool, error) {
	ra, err := filepath.EvalSymlinks(a)
	if err != nil {
		return false, err
	}
	rb, err := filepath.EvalSymlinks(b)
	if err != nil {
		return false, err
	}
	return strings.EqualFold(filepath.Clean(ra), filepath.Clean(rb)), nil
}

// What Git tracks inside folders of a given name is what decides whether such a folder is examined.
func TestTrackedUnder(t *testing.T) {
	dir := newRepo(t)
	for _, rel := range []string{"infra/target/main.tf", "target/a.txt", "x/node_modules/y/z.js", "plain/file.txt", "misc/target", "targets/not-a-match.txt"} {
		write(t, dir, rel, "tracked\n")
	}
	git(t, dir, "add", ".")
	git(t, dir, "commit", "-q", "-m", "files in folders that tools fill")
	// A submodule mounted in such a folder, and one mounted under such a name: entries of the index that are folders.
	head := git(t, dir, "rev-parse", "HEAD")
	git(t, dir, "update-index", "--add", "--cacheinfo", "160000,"+head+",deps/node_modules/sub")
	git(t, dir, "update-index", "--add", "--cacheinfo", "160000,"+head+",mounted/target")
	// Not tracked: must not be listed.
	write(t, dir, "target/build.out", "generated\n")
	write(t, dir, "x/node_modules/dep/index.js", "installed\n")

	ctx := context.Background()
	got, err := open(t, dir).TrackedUnder(ctx, []string{"node_modules", "target"})
	if err != nil {
		t.Fatal(err)
	}
	sort.Strings(got)
	want := []string{"deps/node_modules/sub", "infra/target/main.tf", "misc/target", "mounted/target", "target/a.txt", "x/node_modules/y/z.js"}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("TrackedUnder =\n  %s\nwant\n  %s", strings.Join(got, "\n  "), strings.Join(want, "\n  "))
	}

	// Asked from a folder below the top, the answer covers that folder and is relative to it.
	got, err = open(t, filepath.Join(dir, "infra")).TrackedUnder(ctx, []string{"node_modules", "target"})
	if err != nil || len(got) != 1 || got[0] != "target/main.tf" {
		t.Errorf("from a subfolder: %v, %v", got, err)
	}
	if got, err := open(t, dir).TrackedUnder(ctx, nil); err != nil || got != nil {
		t.Errorf("no names: %v, %v", got, err)
	}
	if got, err := open(t, dir).TrackedUnder(ctx, []string{".venv"}); err != nil || len(got) != 0 {
		t.Errorf("a name nothing is tracked under: %v, %v", got, err)
	}
	// A name is put into a path pattern: anything but a plain folder name is refused.
	for _, bad := range []string{"", ".", "..", "a/b", `a\b`, "*", "tar?et", "a:b", "(x)", "!x", "[t]arget"} {
		if _, err := open(t, dir).TrackedUnder(ctx, []string{bad}); err == nil {
			t.Errorf("the name %q was accepted", bad)
		}
	}
}

// Without Git installed, a folder that cannot be a work tree is still recognised as none; a work tree is an error.
func TestOpenWithoutGit(t *testing.T) {
	repo := newRepo(t)
	plain := t.TempDir()
	tc := tools(t)
	t.Setenv("PATH", t.TempDir())
	if _, err := Open(context.Background(), tc, plain); !errors.Is(err, ErrNotARepo) {
		t.Errorf("a folder without .git: want ErrNotARepo, got %v", err)
	}
	if _, err := Open(context.Background(), tc, filepath.Join(repo, "sub")); err == nil || errors.Is(err, ErrNotARepo) {
		t.Errorf("a work tree that cannot be read must be an error, got %v", err)
	}
}
