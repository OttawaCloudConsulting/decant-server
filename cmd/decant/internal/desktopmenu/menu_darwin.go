// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build desktop && production

package desktopmenu

/*
#cgo CFLAGS: -x objective-c
#cgo LDFLAGS: -framework Cocoa
#import <Cocoa/Cocoa.h>

// Wails v2 expands AppMenu in AppKit only. Move the Wails item, including
// its callback and accelerator, into that menu after the optional About group.
static void placeSettings(void) {
	dispatch_async(dispatch_get_main_queue(), ^{
		NSMenu *bar = NSApp.mainMenu;
		NSMenu *app = bar.itemArray.firstObject.submenu;
		NSMenuItem *settings = [bar itemWithTitle:@"Settings…"];
		if (!app || !settings) return;

		NSInteger hide = [app indexOfItemWithTarget:nil andAction:@selector(hide:)];
		NSInteger index = hide < 0 ? 0 : hide;
		[settings retain];
		[bar removeItem:settings];
		[app insertItem:settings atIndex:index];
		[settings release];
		[app insertItem:[NSMenuItem separatorItem] atIndex:index + 1];
	});
}
*/
import "C"

import (
	"context"
	"sync/atomic"

	"github.com/wailsapp/wails/v2/pkg/options"
	"github.com/wailsapp/wails/v2/pkg/runtime"
)

func Configure(app *options.App) {
	var startup atomic.Value
	app.Menu = New(func(event string) {
		if ctx, ok := startup.Load().(context.Context); ok {
			runtime.EventsEmit(ctx, event)
		}
	})
	app.OnStartup = func(ctx context.Context) {
		startup.Store(ctx)
		C.placeSettings()
	}
}
