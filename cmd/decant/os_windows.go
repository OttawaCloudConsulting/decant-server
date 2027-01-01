// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"fmt"

	"golang.org/x/sys/windows"
)

// osVersion names the Windows version and build, for a bug report.
func osVersion(bool) string {
	v := windows.RtlGetVersion()
	return fmt.Sprintf("Windows %d.%d.%d", v.MajorVersion, v.MinorVersion, v.BuildNumber)
}
