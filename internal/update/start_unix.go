// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build unix

package update

import (
	"os/exec"
	"syscall"
)

// startDetached runs the helper in its own session, so quitting Decant does not stop it.
func startDetached(script string, args []string) error {
	cmd := exec.Command("/bin/sh", append([]string{script}, args...)...)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := cmd.Start(); err != nil {
		return err
	}
	return cmd.Process.Release()
}
