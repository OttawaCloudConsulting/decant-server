// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build !desktoptest

package main

import "flag"

// desktopOverrides is empty in release builds so test-only switches are absent from shipping binaries.
type desktopOverrides struct{}

func registerDesktopTestFlags(*flag.FlagSet, *desktopOverrides) {}

func (desktopOverrides) applyDirs(dirs desktopDirs) desktopDirs { return dirs }

func (desktopOverrides) applyConfig(*config) error { return nil }
