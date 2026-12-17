// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build unix

package update

import (
	"os"
	"syscall"
)

// ownedByUser reports whether the current user owns path. Replacing an app that another user
// owns would leave its files behind.
func ownedByUser(path string) bool {
	info, err := os.Stat(path)
	if err != nil {
		return false
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	return ok && int(st.Uid) == os.Geteuid()
}
