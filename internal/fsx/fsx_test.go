package fsx

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func mkdir(t *testing.T, parts ...string) string {
	t.Helper()
	p := filepath.Join(parts...)
	if err := os.MkdirAll(p, 0o755); err != nil {
		t.Fatal(err)
	}
	return p
}

func mustWithin(t *testing.T, root, path string, want bool) {
	t.Helper()
	got, err := Within(root, path)
	if err != nil {
		t.Fatalf("Within(%s, %s): %v", root, path, err)
	}
	if got != want {
		t.Fatalf("Within(%s, %s) = %v, want %v", root, path, got, want)
	}
}

func samePath(a, b string) bool {
	if caseInsensitive {
		return strings.EqualFold(a, b)
	}
	return a == b
}

// junction makes a Windows junction (a mount point, not a symbolic link: no privilege is needed).
func junction(t *testing.T, link, target string) {
	t.Helper()
	if runtime.GOOS != "windows" {
		t.Skip("junctions exist on Windows only")
	}
	out, err := exec.Command("cmd", "/c", "mklink", "/J", link, target).CombinedOutput()
	if err != nil {
		t.Fatalf("mklink /J: %v\n%s", err, out)
	}
	info, err := os.Lstat(link)
	if err != nil || info.Mode()&os.ModeSymlink != 0 || info.Mode()&os.ModeIrregular == 0 {
		// Go reports a junction as irregular, not as a symbolic link; the test is about exactly that case.
		t.Fatalf("not a junction as Go sees it: %v %v", info.Mode(), err)
	}
}

func symlink(t *testing.T, target, link string) {
	t.Helper()
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("cannot make a symbolic link here (privilege?): %v", err)
	}
}

func TestWithinPlainFolders(t *testing.T) {
	base := t.TempDir()
	tree := mkdir(t, base, "tree")
	sub := mkdir(t, tree, "a", "b")
	sibling := mkdir(t, base, "tree2") // shares a prefix of the name, not the folder
	mustWithin(t, tree, tree, true)
	mustWithin(t, tree, sub, true)
	mustWithin(t, tree, sibling, false)
	mustWithin(t, sub, tree, false)
	mustWithin(t, tree, filepath.Join(sub, "..", "..", "..", "tree2"), false)
	if caseInsensitive {
		mustWithin(t, strings.ToUpper(tree[:len(tree)-4])+"TREE", sub, true)
	}
}

func TestWithinNeedsExistingPaths(t *testing.T) {
	tree := t.TempDir()
	for _, c := range [][2]string{{tree, filepath.Join(tree, "missing")}, {filepath.Join(tree, "missing"), tree}, {"", tree}, {tree, ""}} {
		if got, err := Within(c[0], c[1]); err == nil {
			t.Errorf("Within(%q, %q) = %v without an error", c[0], c[1], got)
		}
	}
	if _, err := Resolve(""); err == nil {
		t.Error("Resolve of an empty path")
	}
}

// TestWithinThroughJunction: the cases filepath.EvalSymlinks gets wrong, because it leaves a junction as it is.
func TestWithinThroughJunction(t *testing.T) {
	base := t.TempDir()
	tree := mkdir(t, base, "tree")
	inTree := mkdir(t, tree, "policy")
	outside := mkdir(t, base, "outside")

	// A junction outside the tree that leads into it: the folder is part of the tree.
	intoTree := filepath.Join(outside, "j")
	junction(t, intoTree, inTree)
	if ev, err := filepath.EvalSymlinks(intoTree); err == nil && !samePath(ev, intoTree) {
		t.Logf("note: EvalSymlinks resolved the junction here (%s); the case still has to hold", ev)
	}
	// Resolve answers with the system's final name, which need not be the spelling of TEMP: that may hold short
	// (8.3) names, the final name has the long ones. So the folder is compared by identity, and by its name as
	// Resolve gives it for the folder itself.
	real, err := Resolve(intoTree)
	if err != nil {
		t.Fatalf("Resolve(%s): %v", intoTree, err)
	}
	if want := mustResolve(t, inTree); !samePath(real, want) {
		t.Fatalf("Resolve(%s) = %q; want %s", intoTree, real, want)
	}
	if a, err1 := os.Stat(real); err1 != nil || !os.SameFile(a, mustStat(t, inTree)) {
		t.Fatalf("Resolve(%s) = %q, which is not the folder %s: %v", intoTree, real, inTree, err1)
	}
	mustWithin(t, tree, intoTree, true)
	mustWithin(t, tree, filepath.Join(intoTree, "."), true)

	// The tree itself named through a junction.
	treeLink := filepath.Join(outside, "tree-link")
	junction(t, treeLink, tree)
	mustWithin(t, treeLink, inTree, true)
	mustWithin(t, treeLink, outside, false)

	// A junction inside the tree that leads out of it: the tree chooses where it points, so it counts as
	// inside.
	away := filepath.Join(tree, "away")
	junction(t, away, outside)
	mustWithin(t, tree, away, true)

	// Control: a junction outside that leads elsewhere outside is outside.
	other := mkdir(t, base, "other")
	elsewhere := filepath.Join(outside, "elsewhere")
	junction(t, elsewhere, other)
	mustWithin(t, tree, elsewhere, false)
}

func TestWithinThroughSymlink(t *testing.T) {
	base := t.TempDir()
	tree := mkdir(t, base, "tree")
	inTree := mkdir(t, tree, "policy")
	outside := mkdir(t, base, "outside")
	link := filepath.Join(outside, "l")
	symlink(t, inTree, link)
	real, err := Resolve(link)
	if err != nil || !samePath(real, mustResolve(t, inTree)) {
		t.Fatalf("Resolve(%s) = %q, %v", link, real, err)
	}
	mustWithin(t, tree, link, true)
	away := filepath.Join(tree, "away")
	symlink(t, outside, away)
	mustWithin(t, tree, away, true)
	other := mkdir(t, base, "other")
	elsewhere := filepath.Join(outside, "elsewhere")
	symlink(t, other, elsewhere)
	mustWithin(t, tree, elsewhere, false)
}

func mustStat(t *testing.T, p string) os.FileInfo {
	t.Helper()
	info, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	return info
}

func mustResolve(t *testing.T, p string) string {
	t.Helper()
	r, err := Resolve(p)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// TestWithinByIdentity: the identity comparison on its own sees through a junction to the root, whatever the
// names say.
func TestWithinByIdentity(t *testing.T) {
	base := t.TempDir()
	tree := mkdir(t, base, "tree")
	mkdir(t, tree, "sub")
	link := filepath.Join(mkdir(t, base, "outside"), "tl")
	junction(t, link, tree)
	target, err := os.Stat(tree)
	if err != nil {
		t.Fatal(err)
	}
	if !withinByIdentity(target, filepath.Join(link, "sub")) || withinByName(tree, filepath.Join(link, "sub")) {
		t.Fatal("identity should see the folder inside, names should not")
	}
	if withinByIdentity(target, filepath.Dir(link)) {
		t.Fatal("control: the folder holding the junction is not inside")
	}
}

// TestAbsAnywhere: a path that is absolute, or names a drive, on any system is taken as such on every system.
func TestAbsAnywhere(t *testing.T) {
	for _, p := range []string{
		"/", "/etc/x", "//server/share/x", `\`, `\x`, `\\server\share\x`, `\\?\C:\x`, `\\.\pipe\x`,
		"C:", "C:/x", `C:\x`, "C:x", "c:x", "x:y", "Z:", `z:\`,
	} {
		if !AbsAnywhere(p) {
			t.Errorf("AbsAnywhere(%q) = false", p)
		}
	}
	for _, p := range []string{
		"", ".", "..", "x", "x/y", `x\y`, "../x", `..\x`, "./C:/x", "1:x", ":x", "é:x", "C", "x/C:/y", "rules.yaml",
	} {
		if AbsAnywhere(p) {
			t.Errorf("AbsAnywhere(%q) = true", p)
		}
	}
}

// TestAbsAnywhereCoversTheSystem: whatever this system takes as absolute or as a volume, AbsAnywhere does too.
func TestAbsAnywhereCoversTheSystem(t *testing.T) {
	for _, p := range []string{
		"/x", `\x`, `\\server\share`, `\\server\share\x`, "//server/share", `\\?\C:\x`, `\\?\UNC\s\h`,
		`\\.\C:\x`, `\??\C:\x`, "C:", "C:x", `C:\x`, "C:/x", "x", "x/y", `x\y`, "..", "NUL", "COM1", "x:y",
	} {
		if (filepath.IsAbs(p) || filepath.VolumeName(p) != "") && !AbsAnywhere(p) {
			t.Errorf("%q is absolute or a volume here (%s), but not to AbsAnywhere", p, runtime.GOOS)
		}
	}
}
