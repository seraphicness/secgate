//go:build unix

package toolchain

import (
	"os/exec"
	"strconv"
	"syscall"
)

// setProcessGroup puts the program in its own process group so that everything it starts can be stopped with it.
func setProcessGroup(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
}

// killProcessTree stops the program and every process in its group.
func killProcessTree(cmd *exec.Cmd) error {
	if cmd.Process == nil {
		return nil
	}
	if err := syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL); err != nil {
		return cmd.Process.Kill()
	}
	return nil
}

// currentUser returns the "uid:gid" a container should run as so that files it writes belong to the caller.
func currentUser() string {
	return strconv.Itoa(syscall.Getuid()) + ":" + strconv.Itoa(syscall.Getgid())
}
