//go:build !windows

package plugin

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// lockFile makes a file unreadable for the rest of the test by taking away every permission. A process that
// ignores permissions (root) can still read it; the test then cannot show anything and is skipped.
func lockFile(t *testing.T, path string) {
	t.Helper()
	if os.Geteuid() == 0 {
		t.Skip("running as root: permissions do not make a file unreadable")
	}
	if err := os.Chmod(path, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(path, 0o600) })
}

// A named pipe configured as the plugin would make the copy wait for a writer forever; it is refused.
func TestPluginPathIsAPipe(t *testing.T) {
	fifo := filepath.Join(t.TempDir(), "fifo")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Skip("cannot make a named pipe here:", err)
	}
	done := make(chan error, 1)
	go func() {
		// Opening a FIFO for reading blocks until a writer comes; give it one that writes nothing.
		go func() {
			if w, err := os.OpenFile(fifo, os.O_WRONLY, 0); err == nil {
				time.Sleep(2 * time.Second)
				w.Close()
			}
		}()
		_, err := pinPlugin("p", fifo, strings.Repeat("0", 64), t.TempDir())
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil || !strings.Contains(err.Error(), "일반 파일이 아니에요") {
			t.Fatalf("err = %v", err)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("pinPlugin hung on a named pipe")
	}
}
