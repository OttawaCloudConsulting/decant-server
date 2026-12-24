// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build desktop && production && !windows

package main

import (
	"os/exec"
	"runtime"
)

// alert shows a startup error, such as a busy port, in a dialog. Launches from Finder or an app
// menu have no terminal to show it in. Linux uses zenity (GNOME and most others) or kdialog (KDE),
// whichever is installed. Without either, the error goes only to standard error.
func alert(message string) {
	switch runtime.GOOS {
	case "darwin":
		const script = `on run argv
			display alert "Decant Desktop" message (item 1 of argv) as critical
		end run`
		_ = exec.Command("/usr/bin/osascript", "-e", script, "--", message).Run()
	case "linux":
		if zenity, err := exec.LookPath("zenity"); err == nil {
			_ = exec.Command(zenity, "--error", "--no-markup", "--title=Decant Desktop", "--text="+message).Run()
		} else if kdialog, err := exec.LookPath("kdialog"); err == nil {
			_ = exec.Command(kdialog, "--title", "Decant Desktop", "--error", message).Run()
		}
	}
}
