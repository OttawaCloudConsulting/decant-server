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
	"path/filepath"

	"github.com/OttawaCloudConsulting/decant-server/cmd/decant/internal/desktopmenu"
	_ "github.com/OttawaCloudConsulting/decant-server/cmd/decant/internal/dllsearch"
	"github.com/wailsapp/wails/v2"
	"github.com/wailsapp/wails/v2/pkg/options"
	"github.com/wailsapp/wails/v2/pkg/options/assetserver"
	"github.com/wailsapp/wails/v2/pkg/options/linux"
	"github.com/wailsapp/wails/v2/pkg/options/windows"
	wailsruntime "github.com/wailsapp/wails/v2/pkg/runtime"
)

// icon is the window icon on Linux. The macOS and Windows builds make their icons from the same image.
//
//go:embed Decant.png
var icon []byte

func main() {
	port, overrides, err := parseDesktopArgs(os.Args[1:])
	if errors.Is(err, flag.ErrHelp) {
		fmt.Println("Usage: Decant [-port number] [-version]")
		return
	}
	if errors.Is(err, errShowVersion) {
		fmt.Println(version())
		return
	}
	if err == nil {
		err = desktop(port, overrides, func(site http.Handler, dirs desktopDirs) error {
			app := &options.App{
				Title: "Decant Desktop",
				Width: 1280, Height: 860,
				MinWidth: 800, MinHeight: 560,
				AssetServer: &assetserver.Options{Handler: site},
				Bind:        []interface{}{&AgentSkill{port: port}},
				// Wails disables GPU acceleration when Linux options are nil, because some drivers
				// draw a blank window (wailsapp/wails#2977). Keep that when setting the icon.
				Linux: &linux.Options{Icon: icon, ProgramName: "decant", WebviewGpuPolicy: linux.WebviewGpuPolicyNever},
				// The default is a folder in the roaming profile, named after the executable.
				Windows: &windows.Options{WebviewUserDataPath: filepath.Join(dirs.Data, "webview")},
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
