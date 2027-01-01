// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"os"
	"strings"

	"golang.org/x/sys/unix"
)

// osVersion names the kernel, for a bug report, and the distribution on a desktop.
func osVersion(desktop bool) string {
	var u unix.Utsname
	_ = unix.Uname(&u)
	kernel := "Linux " + unix.ByteSliceToString(u.Release[:])
	if !desktop {
		return kernel
	}
	release, _ := os.ReadFile("/etc/os-release")
	for line := range strings.Lines(string(release)) {
		if name, ok := strings.CutPrefix(line, "PRETTY_NAME="); ok {
			return strings.Trim(strings.TrimSpace(name), `"'`) + ", " + kernel
		}
	}
	return kernel
}
