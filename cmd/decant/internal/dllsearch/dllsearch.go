// SPDX-License-Identifier: AGPL-3.0-or-later

// Package dllsearch makes Windows load system libraries only from System32. Wails loads some by bare
// name, and Windows would look beside Decant.exe first, where a download folder can hold a planted one.
//
// Wails loads the first during its own package initialization, before main. This package imports only
// the standard library, so that Go initializes it earlier: Go orders ready packages by import path.
package dllsearch
