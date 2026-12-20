//go:build windows

package toolchain

import (
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"syscall"
)

// setProcessGroup starts the program in a new process group (so console signals do not reach secgate itself).
func setProcessGroup(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: syscall.CREATE_NEW_PROCESS_GROUP}
}

// killProcessTree stops the program and the processes it started. Windows has no process-group kill, so the
// system's own taskkill walks the tree; it is addressed by absolute path, not looked up on PATH.
func killProcessTree(cmd *exec.Cmd) error {
	if cmd.Process == nil {
		return nil
	}
	root := os.Getenv("SystemRoot")
	if root == "" {
		root = `C:\Windows`
	}
	kill := exec.Command(filepath.Join(root, "System32", "taskkill.exe"), "/T", "/F", "/PID", strconv.Itoa(cmd.Process.Pid))
	_ = kill.Run() // best effort; the direct kill below is what guarantees the parent stops
	return cmd.Process.Kill()
}

// currentUser is empty on Windows: Docker Desktop maps file ownership itself.
func currentUser() string { return "" }
