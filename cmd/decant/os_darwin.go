// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import "golang.org/x/sys/unix"

// osVersion names the macOS version, for a bug report.
func osVersion(bool) string {
	v, _ := unix.Sysctl("kern.osproductversion")
	return "macOS " + v
}
