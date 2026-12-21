//go:build windows

package fsx

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

func TestTrimPrefix(t *testing.T) {
	for in, want := range map[string]string{
		`\\?\C:\x\y`:             `C:\x\y`,
		`\\?\UNC\server\share\x`: `\\server\share\x`,
		`C:\x`:                   `C:\x`,
		`\\?\Volume{0-1}\x`:      `\\?\Volume{0-1}\x`,
	} {
		if got := trimPrefix(in); got != want {
			t.Errorf("trimPrefix(%q) = %q, want %q", in, got, want)
		}
	}
}

// shortName and longName give the 8.3 and the long spelling of an existing path.
func shortName(t *testing.T, p string) string {
	t.Helper()
	return pathName(t, p, windows.GetShortPathName)
}

func longName(t *testing.T, p string) string {
	t.Helper()
	return pathName(t, p, windows.GetLongPathName)
}

func pathName(t *testing.T, p string, get func(*uint16, *uint16, uint32) (uint32, error)) string {
	t.Helper()
	in, err := windows.UTF16PtrFromString(p)
	if err != nil {
		t.Fatal(err)
	}
	buf := make([]uint16, windows.MAX_PATH)
	for range 4 {
		n, err := get(in, &buf[0], uint32(len(buf)))
		if err != nil {
			t.Fatalf("%s: %v", p, err)
		}
		if int(n) < len(buf) {
			return windows.UTF16ToString(buf[:n])
		}
		buf = make([]uint16, n+1)
	}
	t.Fatalf("%s: the name keeps growing", p)
	return ""
}

// TestWithinShortNames: root and path spelled one with short (8.3) names and the other with long ones still
// name the same folders, both ways round, also through a junction; and a folder outside stays outside whatever
// the spelling. (TEMP itself is spelled with short names on some machines.)
func TestWithinShortNames(t *testing.T) {
	base := t.TempDir()
	tree := mkdir(t, base, "a tree with a long name")
	inTree := mkdir(t, tree, "policy folder with a long name")
	outside := mkdir(t, base, "a folder outside the tree")
	sibling := mkdir(t, base, "a tree with a long name too") // shares a prefix of the long name
	intoTree := filepath.Join(outside, "junction into the tree")
	junction(t, intoTree, inTree)

	short := func(p string) string { return shortName(t, p) }
	long := func(p string) string { return longName(t, p) }
	if strings.EqualFold(short(tree), long(tree)) {
		t.Skip("this volume makes no short (8.3) names")
	}
	if want := long(inTree); !samePath(mustResolve(t, short(inTree)), want) || !samePath(mustResolve(t, long(inTree)), want) {
		t.Errorf("Resolve gives the long name of a folder whichever way it is spelled: %s, %s; want %s", mustResolve(t, short(inTree)), mustResolve(t, long(inTree)), want)
	}
	for _, spell := range []struct {
		name       string
		root, path func(string) string
	}{
		{"short root, long path", short, long},
		{"long root, short path", long, short},
		{"short root, short path", short, short},
	} {
		t.Run(spell.name, func(t *testing.T) {
			mustWithin(t, spell.root(tree), spell.path(tree), true)
			mustWithin(t, spell.root(tree), spell.path(inTree), true)
			mustWithin(t, spell.root(tree), filepath.Join(spell.path(outside), filepath.Base(intoTree)), true)
			mustWithin(t, spell.root(tree), spell.path(outside), false)
			mustWithin(t, spell.root(tree), spell.path(sibling), false)
			mustWithin(t, spell.root(inTree), spell.path(tree), false)
		})
	}
	// The spellings differ in more than case: the names alone would not tell.
	if withinByName(strings.ToLower(short(tree)), strings.ToLower(long(inTree))) {
		t.Error("control: the short and the long name should not match as names")
	}
	if _, err := os.Stat(short(inTree)); err != nil {
		t.Errorf("the short name does not lead to the folder: %v", err)
	}
}
