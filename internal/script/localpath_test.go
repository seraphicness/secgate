package script

import "testing"

// A path of the configuration that names a drive or a root on any system is never local, whatever system runs.
func TestLocalPathRefusesOtherSystemsRoots(t *testing.T) {
	for _, p := range []string{"C:x.star", "C:/x.star", "c:rules/x.star", "/x.star", `\x.star`, `\\server\share\x.star`} {
		if localPath(p) {
			t.Errorf("%q counts as local", p)
		}
	}
	for _, p := range []string{"x.star", "rules/x.star", "a.b/c.star"} {
		if !localPath(p) {
			t.Errorf("%q does not count as local", p)
		}
	}
}
