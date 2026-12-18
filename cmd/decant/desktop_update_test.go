// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/OttawaCloudConsulting/decant-server/internal/update"
)

// The update routes belong to the window. A local process on the loopback gateway must not
// reach them, because they can replace the app.
func TestDesktopUpdatesStayInTheWindow(t *testing.T) {
	feed := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"tag_name":"v9.9.9","html_url":"https://example.test/r","assets":[
			{"name":"Decant-macOS.zip","size":1,"browser_download_url":"https://github.com/x","state":"uploaded"},
			{"name":"Decant-macOS.zip.sha256","size":83,"browser_download_url":"https://github.com/y","state":"uploaded"},
			{"name":"Decant-Linux-x86_64.AppImage","size":1,"browser_download_url":"https://github.com/x","state":"uploaded"},
			{"name":"Decant-Linux-x86_64.AppImage.sha256","size":95,"browser_download_url":"https://github.com/y","state":"uploaded"}]}`))
	}))
	defer feed.Close()
	cfg := desktopTestConfig(t, http.NotFound)
	mgr, err := update.New(update.Config{Version: "0.1.0", Feed: feed.URL, Dir: filepath.Join(t.TempDir(), "update")})
	if err != nil {
		t.Fatal(err)
	}
	err = runWithOptions(t.Context(), cfg, "", func(site http.Handler) error {
		got := desktopAPI(t, site, "GET", "update", "", 200)
		if !strings.Contains(got, `"latest":"9.9.9"`) || !strings.Contains(got, `"state":"available"`) {
			t.Errorf("update status: %s", got)
		}
		for _, route := range []string{"update", "update/check", "update/download", "update/install"} {
			desktopGet(t, cfg, "/api/v1/"+route, cfg.Listen.Gateway, "", 404)
			resp, err := http.Post(cfg.GatewayURL+"/api/v1/"+route, "application/json", nil)
			if err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()
			if resp.StatusCode != 404 && resp.StatusCode != 405 {
				t.Errorf("gateway POST %s: %d", route, resp.StatusCode)
			}
		}
		return nil
	}, runOptions{updates: mgr})
	if err != nil {
		t.Fatal(err)
	}
}

func TestQuitDesktopBeforeTheWindowStarts(t *testing.T) {
	quitWindow.Store(nil)
	quitDesktop() // does nothing, and does not panic
	called := false
	quit := func() { called = true }
	quitWindow.Store(&quit)
	t.Cleanup(func() { quitWindow.Store(nil) })
	quitDesktop()
	if !called {
		t.Error("the window was not asked to quit")
	}
}
