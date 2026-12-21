//go:build !windows

package fsx

import "path/filepath"

// resolve follows every symbolic link in abs; elsewhere than on Windows there are no other kinds.
func resolve(abs string) (string, error) { return filepath.EvalSymlinks(abs) }
