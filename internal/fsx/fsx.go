// Package fsx answers questions about file system paths that security decisions rest on: where a path really
// leads, and whether it is part of a tree.
//
// filepath.EvalSymlinks is not enough for either on Windows: since Go 1.23 it leaves junctions and other mount
// points unresolved, so a folder reached through a junction keeps a name outside the tree it lies in (and the
// other way round). Resolve asks the system for the final path of an open handle instead, which follows every
// kind of reparse point; Within compares by name and by identity.
package fsx

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// caseInsensitive is true where the usual file systems ignore the case of names. Comparing without regard to
// case there errs on the side of "inside".
var caseInsensitive = runtime.GOOS == "windows" || runtime.GOOS == "darwin"

// Resolve returns the absolute path p leads to, with every symbolic link, junction and mount point on the way
// resolved. p has to exist.
func Resolve(p string) (string, error) {
	if p == "" {
		return "", errors.New("fsx: empty path")
	}
	abs, err := filepath.Abs(p)
	if err != nil {
		return "", err
	}
	real, err := resolve(abs)
	if err != nil {
		return "", err
	}
	return filepath.Clean(real), nil
}

// Within reports whether path is root or lies below it.
//
// It is meant for refusals ("this folder must not be part of the examined tree"), so it errs on the side of
// inside. path counts as inside root when any of these says so:
//
//   - the names as written (absolute and cleaned): a folder reached through a link that lies in root is
//     chosen by root's contents, wherever the link points;
//   - the names after Resolve, also crossed with the names as written;
//   - identity: root is the same folder (os.SameFile, which follows every kind of link) as path or as one of
//     its ancestors, by either name. This catches what names miss: short (8.3) names, a second mount of the
//     same volume, a junction to a drive root.
//
// Names are compared without regard to case on Windows and macOS. Both paths have to exist; when either cannot
// be resolved the answer is an error, which the caller has to treat as a refusal, never as "outside".
func Within(root, path string) (bool, error) {
	if root == "" || path == "" {
		return false, errors.New("fsx: empty path")
	}
	lexRoot, err := filepath.Abs(root)
	if err != nil {
		return false, err
	}
	lexPath, err := filepath.Abs(path)
	if err != nil {
		return false, err
	}
	realRoot, err := Resolve(lexRoot)
	if err != nil {
		return false, err
	}
	realPath, err := Resolve(lexPath)
	if err != nil {
		return false, err
	}
	for _, r := range []string{lexRoot, realRoot} {
		for _, p := range []string{lexPath, realPath} {
			if withinByName(r, p) {
				return true, nil
			}
		}
	}
	target, err := os.Stat(realRoot)
	if err != nil {
		return false, err
	}
	for _, p := range []string{lexPath, realPath} {
		if withinByIdentity(target, p) {
			return true, nil
		}
	}
	return false, nil
}

// AbsAnywhere reports whether p, a path written in a configuration or reported by a tool, is anything other than
// relative to a folder on some system: rooted ("/x", `\x`, and so UNC `\\server\share` and the `\\?\` forms), or
// naming a drive ("C:/x", `C:\x`, and the drive-relative "C:x"). Such a path is refused, or taken as outside a
// tree, on every system alike: configuration is shared between machines, and a tool may report a path written on
// another system. Backslashes count as separators here whatever the system.
//
// That covers everything filepath.IsAbs or filepath.VolumeName see on either system: on Unix an absolute path
// starts with "/", and on Windows a volume or an absolute path starts with a drive letter or a separator.
// (TestAbsAnywhereCoversTheSystem holds that.)
func AbsAnywhere(p string) bool {
	return strings.HasPrefix(p, "/") || strings.HasPrefix(p, `\`) || len(p) >= 2 && p[1] == ':' && isLetter(p[0])
}

// isLetter reports whether c is an ASCII letter, as a drive letter is.
func isLetter(c byte) bool { return 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' }

// withinByName compares two absolute, cleaned paths by their names only.
func withinByName(root, p string) bool {
	if caseInsensitive {
		root, p = strings.ToLower(root), strings.ToLower(p)
	}
	rel, err := filepath.Rel(root, p)
	if err != nil {
		// Different volumes: the names say nothing more.
		return false
	}
	return rel == "." || filepath.IsLocal(rel)
}

// withinByIdentity reports whether target is p or one of the folders above it, by identity.
func withinByIdentity(target os.FileInfo, p string) bool {
	for cur := p; ; {
		if info, err := os.Stat(cur); err == nil && os.SameFile(info, target) {
			return true
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return false
		}
		cur = parent
	}
}
