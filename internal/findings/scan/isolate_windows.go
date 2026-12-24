// SPDX-License-Identifier: AGPL-3.0-or-later

package scan

import (
	"os/exec"
	"syscall"

	"golang.org/x/sys/windows"
)

// isolate gives cmd an environment that holds only a home and a temporary directory, both dir.
// os/exec adds SYSTEMROOT, which Windows programs need to start. Decant Desktop has no console,
// so without CREATE_NO_WINDOW every scan would open one.
func isolate(cmd *exec.Cmd, dir string) {
	cmd.Env = []string{"USERPROFILE=" + dir, "LOCALAPPDATA=" + dir, "APPDATA=" + dir, "TEMP=" + dir, "TMP=" + dir}
	// A trivy installed as a batch file runs through cmd.exe, which would look for it on the PATH
	// that this environment leaves out.
	cmd.Args[0] = cmd.Path
	cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: windows.CREATE_NO_WINDOW}
}
