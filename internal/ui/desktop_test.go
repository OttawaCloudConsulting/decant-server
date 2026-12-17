// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build desktop && production

package ui_test

import (
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/OttawaCloudConsulting/decant-server/internal/ui"
	"github.com/wailsapp/wails/v2/pkg/assetserver"
)

type bridge struct{}

func (bridge) RuntimeDesktopJS() []byte { return nil }
func (bridge) DesktopIPC() []byte       { return nil }
func (bridge) WebsocketIPC() []byte     { return nil }

func TestDesktopBridgeOnReload(t *testing.T) {
	h, err := assetserver.NewAssetServerWithHandler(ui.DesktopHandler(), "", false, nil, bridge{})
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"/", "/index.html", "/settings", "/settings/", "/requests/123", "/audit"} {
		r := httptest.NewRecorder()
		h.ServeHTTP(r, httptest.NewRequest("GET", path, nil))
		for _, script := range []string{"/wails/ipc.js", "/wails/runtime.js"} {
			if count := strings.Count(r.Body.String(), script); r.Code != 200 || count != 1 {
				t.Errorf("%s: status %d, %d copies of %s", path, r.Code, count, script)
			}
		}
	}
}
