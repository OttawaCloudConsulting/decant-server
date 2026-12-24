// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build desktop && production

package main

import "golang.org/x/sys/windows"

// alert shows a startup error, such as a busy port, in a dialog. The app has no console, so
// standard error reaches nobody when it starts from Explorer.
func alert(message string) {
	text, err := windows.UTF16PtrFromString(message)
	if err != nil {
		return
	}
	title, _ := windows.UTF16PtrFromString("Decant Desktop")
	_, _ = windows.MessageBox(0, text, title, windows.MB_OK|windows.MB_ICONERROR|windows.MB_SETFOREGROUND)
}
