// SPDX-License-Identifier: AGPL-3.0-or-later

package api

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/OttawaCloudConsulting/decant-server/internal/update"
)

func updateFeed(t *testing.T) *httptest.Server {
	t.Helper()
	zip := []byte("zip bytes")
	sum := sha256.Sum256(zip)
	var srv *httptest.Server
	mux := http.NewServeMux()
	mux.HandleFunc("/releases/latest", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, `{"tag_name":"v0.14.2","html_url":"https://example.test/r","assets":[
			{"name":"Decant-macOS.zip","size":%d,"browser_download_url":"%s/Decant-macOS.zip","state":"uploaded"},
			{"name":"Decant-macOS.zip.sha256","size":83,"browser_download_url":"%s/Decant-macOS.zip.sha256","state":"uploaded"},
			{"name":"Decant-Linux-x86_64.AppImage","size":%d,"browser_download_url":"%s/Decant-Linux-x86_64.AppImage","state":"uploaded"},
			{"name":"Decant-Linux-x86_64.AppImage.sha256","size":95,"browser_download_url":"%s/Decant-Linux-x86_64.AppImage.sha256","state":"uploaded"}]}`,
			len(zip), srv.URL, srv.URL, len(zip), srv.URL, srv.URL)
	})
	for _, name := range []string{"Decant-macOS.zip", "Decant-Linux-x86_64.AppImage"} {
		mux.HandleFunc("/"+name, func(w http.ResponseWriter, r *http.Request) { w.Write(zip) })
		mux.HandleFunc("/"+name+".sha256", func(w http.ResponseWriter, r *http.Request) {
			fmt.Fprintf(w, "%s  %s\n", hex.EncodeToString(sum[:]), name)
		})
	}
	srv = httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func TestDesktopUpdateRoutes(t *testing.T) {
	feed := updateFeed(t)
	mgr, err := update.New(update.Config{Version: "0.14.1", Feed: feed.URL, Dir: filepath.Join(t.TempDir(), "update")})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(mgr.Close)
	site := newAgent(t, DesktopOptions{Updates: mgr}).site

	call := func(method, path string, status int) update.Status {
		t.Helper()
		w := httptest.NewRecorder()
		site.ServeHTTP(w, httptest.NewRequest(method, path, nil))
		if w.Code != status {
			t.Fatalf("%s %s: %d %s", method, path, w.Code, w.Body)
		}
		var st update.Status
		json.Unmarshal(w.Body.Bytes(), &st)
		return st
	}
	st := call("GET", "/api/v1/update", 200)
	if st.Current != "0.14.1" || st.Latest != "0.14.2" || st.State != update.StateAvailable {
		t.Errorf("%+v", st)
	}
	call("POST", "/api/v1/update/check", 200)
	call("POST", "/api/v1/update/install", 409)
	// The test binary is not an installed bundle, so there is nothing to install into.
	if st.Blocker == "" {
		t.Fatal("a test binary may not replace itself")
	}
	w := httptest.NewRecorder()
	site.ServeHTTP(w, httptest.NewRequest("POST", "/api/v1/update/download", nil))
	if w.Code != http.StatusUnprocessableEntity || !strings.Contains(w.Body.String(), st.Blocker) {
		t.Errorf("blocked download: %d %s", w.Code, w.Body)
	}
}

func TestDesktopWithoutUpdatesHasNoUpdateRoutes(t *testing.T) {
	site := newAgent(t, DesktopOptions{}).site
	for _, c := range [][2]string{{"GET", "/api/v1/update"}, {"POST", "/api/v1/update/check"}, {"POST", "/api/v1/update/download"}, {"POST", "/api/v1/update/install"}} {
		w := httptest.NewRecorder()
		site.ServeHTTP(w, httptest.NewRequest(c[0], c[1], nil))
		if w.Code != http.StatusNotFound && w.Code != http.StatusMethodNotAllowed {
			t.Errorf("%s %s: %d", c[0], c[1], w.Code)
		}
	}
}

func TestServerAPIHasNoUpdateRoutes(t *testing.T) {
	_, patterns := routes(nil, nil, nil, nil, nil, "", nil, time.Second, time.Second, &kevFeed{}, nil, BugReports{}, nil)
	for _, p := range patterns {
		if strings.Contains(p, "/update") {
			t.Errorf("the server API serves %s", p)
		}
	}
}
