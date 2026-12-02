//go:build linux

package parsers

import (
	"os/exec"
	"syscall"
)

// setPDFWorkerDeathSignal asks the kernel to SIGKILL a worker when the thread
// that spawned it exits (golang/go#27505) - nothing here locks an OS thread, so
// that normally coincides with the death of the process.
func setPDFWorkerDeathSignal(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
}
