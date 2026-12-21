//go:build windows

package fsx

import "testing"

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
