//go:build windows

package fsx

import (
	"errors"
	"os"
	"strings"

	"golang.org/x/sys/windows"
)

// resolve opens abs (which follows every reparse point: symbolic links, junctions, mount points) and asks the
// system for the final path of the handle, with long names and a drive letter where there is one.
func resolve(abs string) (string, error) {
	f, err := os.Open(abs)
	if err != nil {
		return "", err
	}
	defer f.Close()
	sc, err := f.SyscallConn()
	if err != nil {
		return "", err
	}
	var name string
	var nameErr error
	if err := sc.Control(func(fd uintptr) { name, nameErr = finalPath(windows.Handle(fd)) }); err != nil {
		return "", err
	}
	if nameErr != nil {
		return "", &os.PathError{Op: "GetFinalPathNameByHandle", Path: abs, Err: nameErr}
	}
	return name, nil
}

// Flags of GetFinalPathNameByHandle (fileapi.h), which golang.org/x/sys/windows does not name.
const (
	fileNameNormalized = 0x0
	volumeNameDOS      = 0x0
)

func finalPath(h windows.Handle) (string, error) {
	buf := make([]uint16, windows.MAX_PATH)
	for range 4 {
		n, err := windows.GetFinalPathNameByHandle(h, &buf[0], uint32(len(buf)), fileNameNormalized|volumeNameDOS)
		if err != nil {
			return "", err
		}
		if int(n) < len(buf) {
			return trimPrefix(windows.UTF16ToString(buf[:n])), nil
		}
		buf = make([]uint16, n+1)
	}
	return "", errors.New("the final path keeps growing")
}

// trimPrefix turns the extended-length form the system answers with into the usual one:
// \\?\C:\x becomes C:\x, \\?\UNC\server\share\x becomes \\server\share\x. Any other form (a volume
// without a drive letter) stays as it is: still absolute, and compared as it is.
func trimPrefix(s string) string {
	switch {
	case strings.HasPrefix(s, `\\?\UNC\`):
		return `\\` + s[len(`\\?\UNC\`):]
	case len(s) >= 6 && strings.HasPrefix(s, `\\?\`) && s[5] == ':' && isLetter(s[4]):
		return s[len(`\\?\`):]
	}
	return s
}

func isLetter(c byte) bool { return 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' }
