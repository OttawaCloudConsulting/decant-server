// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build desktop && production

package main

import (
	"context"
	_ "embed"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"runtime"

	"github.com/OttawaCloudConsulting/decant-server/cmd/decant/internal/desktopmenu"
	"github.com/wailsapp/wails/v2"
	"github.com/wailsapp/wails/v2/pkg/options"
	"github.com/wailsapp/wails/v2/pkg/options/assetserver"
	"github.com/wailsapp/wails/v2/pkg/options/linux"
	wailsruntime "github.com/wailsapp/wails/v2/pkg/runtime"
)

// icon is the window icon on Linux. The macOS build makes Decant.icns from the same image.
//
//go:embed Decant.png
var icon []byte

func main() {
	port, err := parseDesktopArgs(os.Args[1:])
	if errors.Is(err, flag.ErrHelp) {
		fmt.Println("Usage: Decant [-port number] [-version]")
		return
	}
	if errors.Is(err, errShowVersion) {
		fmt.Println(version())
		return
	}
	if err == nil {
		err = desktop(port, func(site http.Handler) error {
			app := &options.App{
				Title: "Decant Desktop",
				Width: 1280, Height: 860,
				MinWidth: 800, MinHeight: 560,
				AssetServer: &assetserver.Options{Handler: site},
				Bind:        []interface{}{&AgentSkill{port: port}},
				// Wails disables GPU acceleration when Linux options are nil, because some drivers
				// draw a blank window (wailsapp/wails#2977). Keep that when setting the icon.
				Linux: &linux.Options{Icon: icon, ProgramName: "decant", WebviewGpuPolicy: linux.WebviewGpuPolicyNever},
			}
			desktopmenu.Configure(app)
			started := app.OnStartup
			app.OnStartup = func(ctx context.Context) {
				quit := func() { wailsruntime.Quit(ctx) }
				quitWindow.Store(&quit)
				if started != nil {
					started(ctx)
				}
			}
			return wails.Run(app)
		})
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "Decant Desktop:", err)
		alert(err.Error())
		os.Exit(1)
	}
}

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
