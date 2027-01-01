// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build desktop && production

package main

/*
#cgo CFLAGS: -x objective-c
#cgo LDFLAGS: -framework WebKit
#import <WebKit/WebKit.h>

static const char *webkitVersion(void) {
	return [[[NSBundle bundleForClass:[WKWebView class]] objectForInfoDictionaryKey:@"CFBundleVersion"] UTF8String];
}
*/
import "C"

// webEngine names WebKit's version, which the window's user agent does not give.
func webEngine() string { return "WKWebView " + C.GoString(C.webkitVersion()) }
