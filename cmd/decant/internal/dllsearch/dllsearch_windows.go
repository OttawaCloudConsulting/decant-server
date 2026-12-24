// SPDX-License-Identifier: AGPL-3.0-or-later

package dllsearch

import "syscall"

func init() {
	const loadLibrarySearchSystem32 = 0x800
	ok, _, err := syscall.NewLazyDLL("kernel32.dll").NewProc("SetDefaultDllDirectories").Call(loadLibrarySearchSystem32)
	if ok == 0 {
		panic("dllsearch: " + err.Error())
	}
}
