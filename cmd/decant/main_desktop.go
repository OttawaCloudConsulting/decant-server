// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build desktop && production

package main

import (
	"context"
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
	wailsruntime "github.com/wailsapp/wails/v2/pkg/runtime"
)

func main() {
	port, err := parseDesktopArgs(os.Args[1:])
	if errors.Is(err, flag.ErrHelp) {
		fmt.Println("Usage: Decant [-port number]")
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
		if runtime.GOOS == "darwin" {
			// Finder launches have no terminal for startup errors such as a busy port.
			const alert = `on run argv
				display alert "Decant Desktop" message (item 1 of argv) as critical
			end run`
			_ = exec.Command("/usr/bin/osascript", "-e", alert, "--", err.Error()).Run()
		}
		os.Exit(1)
	}
}
