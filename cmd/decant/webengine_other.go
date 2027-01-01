// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build !desktop || !production || windows

package main

// webEngine is empty where the browser's user agent names its version: WebView2 and a server's
// browsers.
func webEngine() string { return "" }
