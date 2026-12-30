// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build !desktoptest

package main

import (
	"strings"
	"testing"
)

// TestDesktopReleaseRejectsTestSwitches proves that release builds (without -tags desktoptest)
// do not accept any Desktop test build override flags.
func TestDesktopReleaseRejectsTestSwitches(t *testing.T) {
	for _, args := range []string{
		"-data-dir /tmp/x",
		"-osv-base-url http://127.0.0.1:9999",
		"-upstream go=http://127.0.0.1:9999",
		"-artifact-origin go=https://storage.googleapis.com/proxy-golang-org-prod/=http://127.0.0.1:9998",
		"-osv-poll-interval 1s",
		"-metadata-ttl 1s",
	} {
		if _, _, err := parseDesktopArgs(strings.Fields(args)); err == nil {
			t.Errorf("release build accepted test flag %q", args)
		}
	}
}
