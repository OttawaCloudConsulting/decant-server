// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build !windows

package scan

import "os/exec"

// isolate gives cmd an environment that holds only a home and a temporary directory, both dir.
func isolate(cmd *exec.Cmd, dir string) {
	cmd.Env = []string{"HOME=" + dir, "TMPDIR=" + dir}
}
