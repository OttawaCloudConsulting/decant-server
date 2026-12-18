// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build unix

package update

import (
	"os"
	"os/exec"
	"strconv"
	"syscall"
)

// startDetached runs the helper in its own session, so quitting Decant does not stop it.
func startDetached(script string, args []string) error {
	closeInherited()
	cmd := exec.Command("/bin/sh", append([]string{script}, args...)...)
	cmd.Env = withoutAppImageEnv(os.Environ())
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := cmd.Start(); err != nil {
		return err
	}
	return cmd.Process.Release()
}

// closeInherited keeps descriptors that Decant inherited out of the helper. Go marks its own
// close-on-exec, but the AppImage runtime leaves one open on its mount. Passed on, it would keep
// the old AppImage mounted for as long as the reopened app runs.
func closeInherited() {
	entries, err := os.ReadDir("/dev/fd")
	if err != nil {
		return
	}
	for _, e := range entries {
		if fd, err := strconv.Atoi(e.Name()); err == nil && fd > 2 {
			syscall.CloseOnExec(fd)
		}
	}
}
