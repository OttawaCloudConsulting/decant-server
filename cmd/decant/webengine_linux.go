// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build desktop && production

package main

/*
#cgo pkg-config: webkit2gtk-4.1
#include <webkit2/webkit2.h>
*/
import "C"

import "fmt"

// webEngine names WebKitGTK's version, which the window's user agent does not give.
func webEngine() string {
	return fmt.Sprintf("WebKitGTK %d.%d.%d", C.webkit_get_major_version(), C.webkit_get_minor_version(), C.webkit_get_micro_version())
}
