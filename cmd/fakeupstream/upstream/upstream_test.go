// SPDX-License-Identifier: AGPL-3.0-or-later

package upstream

import (
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func serveDir(t *testing.T) (string, http.Handler) {
	t.Helper()
	dir := t.TempDir()
	h, err := New(Config{Dir: dir})
	if err != nil {
		t.Fatal(err)
	}
	return dir, h
}

func get(h http.Handler, path, accept string) *http.Response {
	r := httptest.NewRequest(http.MethodGet, path, nil)
	if accept != "" {
		r.Header.Set("Accept", accept)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w.Result()
}

func write(t *testing.T, dir, path, accept, body string) {
	t.Helper()
	r := httptest.NewRequest(http.MethodGet, path, nil)
	if accept != "" {
		r.Header.Set("Accept", accept)
	}
	if err := os.WriteFile(File(dir, r), []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

func wantFile(t *testing.T, resp *http.Response, body, contentType string) {
	t.Helper()
	got, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK || string(got) != body || resp.Header.Get("Content-Type") != contentType {
		t.Errorf("got %d, Content-Type %q, body %q; want 200, %q, %q", resp.StatusCode, resp.Header.Get("Content-Type"), got, contentType, body)
	}
}

func TestServesNPMFiles(t *testing.T) {
	const abbreviated = "application/vnd.npm.install-v1+json"
	dir, h := serveDir(t)
	write(t, dir, "/is-number", "", "full")
	write(t, dir, "/is-number", abbreviated, "abbreviated")
	write(t, dir, "/left-pad", "", "left-pad full")
	write(t, dir, "/is-number/-/is-number-7.0.0.tgz", "", "tarball")

	if got := File(dir, httptest.NewRequest(http.MethodGet, "/@sideway/formula", nil)); got != filepath.Join(dir, "@sideway%2Fformula") {
		t.Errorf("File = %q", got)
	}
	r := httptest.NewRequest(http.MethodGet, "/is-number", nil)
	r.Header.Set("Accept", abbreviated+"; q=1.0, application/json; q=0.8, */*")
	if got := File(dir, r); got != filepath.Join(dir, "is-number.abbreviated") {
		t.Errorf("File for the abbreviated packument = %q", got)
	}
	wantFile(t, get(h, "/is-number", ""), "full", "application/json")
	wantFile(t, get(h, "/is-number", abbreviated+"; q=1.0, application/json; q=0.8, */*"), "abbreviated", abbreviated)
	wantFile(t, get(h, "/left-pad", abbreviated), "left-pad full", "application/json")
	wantFile(t, get(h, "/is-number/-/is-number-7.0.0.tgz", ""), "tarball", "application/octet-stream")
	if resp := get(h, "/missing", ""); resp.StatusCode != http.StatusNotFound {
		t.Errorf("a missing file got %d, want 404", resp.StatusCode)
	}
}

func TestServesEveryTableRow(t *testing.T) {
	for _, v := range variants {
		t.Run(v.accept, func(t *testing.T) {
			dir, h := serveDir(t)
			write(t, dir, "/pkg", "", "plain")
			write(t, dir, "/pkg", v.accept, "variant")
			wantFile(t, get(h, "/pkg", "text/plain, "+v.accept+"; q=0.9"), "variant", v.contentType)
			wantFile(t, get(h, "/pkg", ""), "plain", "application/json")
		})
	}
	for _, ft := range fileTypes {
		t.Run(ft.suffix, func(t *testing.T) {
			dir, h := serveDir(t)
			write(t, dir, "/pkg/file"+ft.suffix, "", "bytes")
			wantFile(t, get(h, "/pkg/file"+ft.suffix, ""), "bytes", ft.contentType)
		})
	}
}
