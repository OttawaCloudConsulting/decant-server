// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build desktop && production

package desktopmenu

/*
#cgo CFLAGS: -x objective-c
#cgo LDFLAGS: -framework Cocoa
#import <Cocoa/Cocoa.h>

// Wails v2 expands AppMenu in AppKit only. Move the Wails items, including
// their callbacks and accelerators, into that menu after the optional About group.
static void placeItems(void) {
	dispatch_async(dispatch_get_main_queue(), ^{
		NSMenu *bar = NSApp.mainMenu;
		NSMenu *app = bar.itemArray.firstObject.submenu;
		if (!app) return;

		NSInteger hide = [app indexOfItemWithTarget:nil andAction:@selector(hide:)];
		NSInteger index = hide < 0 ? 0 : hide;
		for (NSString *title in @[@"Settings…", @"Report a Bug…"]) {
			NSMenuItem *item = [bar itemWithTitle:title];
			if (!item) continue;
			[item retain];
			[bar removeItem:item];
			[app insertItem:item atIndex:index++];
			[item release];
		}
		[app insertItem:[NSMenuItem separatorItem] atIndex:index];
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
		C.placeItems()
	}
}
