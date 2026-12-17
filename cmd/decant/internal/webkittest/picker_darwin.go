// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build desktop && production

// Package webkittest supplies a disk URL to the Wails file picker in a test subprocess.
package webkittest

/*
#cgo CFLAGS: -x objective-c
#cgo LDFLAGS: -framework Foundation -framework WebKit
#import <WebKit/WebKit.h>
#import <objc/runtime.h>

static void pick(id self, SEL cmd, WKWebView *view, WKOpenPanelParameters *params,
                 WKFrameInfo *frame, void (^complete)(NSArray<NSURL *> *)) {
    NSString *path = NSProcessInfo.processInfo.environment[@"DECANT_TEST_FILE"];
    complete(@[[NSURL fileURLWithPath:path]]);
}

static int installPicker(void) {
    Method panel = class_getInstanceMethod(objc_getClass("WailsContext"),
        @selector(webView:runOpenPanelWithParameters:initiatedByFrame:completionHandler:));
    if (!panel) return 0;
    method_setImplementation(panel, (IMP)pick);
    return 1;
}
*/
import "C"

func InstallPicker() bool { return C.installPicker() != 0 }
