// SPDX-License-Identifier: AGPL-3.0-or-later

package ui_test

import (
	"net/http"
	"net/http/httptest"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/OttawaCloudConsulting/decant-server/internal/ui"
)

var security = map[string]string{
	"Content-Security-Policy": "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; " +
		"connect-src 'self'; font-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'",
	"X-Content-Type-Options":       "nosniff",
	"Referrer-Policy":              "no-referrer",
	"X-Frame-Options":              "DENY",
	"Cross-Origin-Opener-Policy":   "same-origin",
	"Cross-Origin-Resource-Policy": "same-origin",
}

const (
	noCache   = "no-cache"
	immutable = "public, max-age=31536000, immutable"
)

func serve(t *testing.T, h http.Handler, method, target string, header ...string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, target, nil)
	for i := 0; i+1 < len(header); i += 2 {
		req.Header.Set(header[i], header[i+1])
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	for k, want := range security {
		if got := w.Header().Get(k); got != want {
			t.Errorf("%s %s: %s is %q, want %q", method, target, k, got, want)
		}
	}
	return w
}

func TestPagesFallBackToIndex(t *testing.T) {
	h := ui.Handler()
	root := serve(t, h, "GET", "/")
	etag := root.Header().Get("ETag")
	if root.Code != http.StatusOK || !strings.HasPrefix(root.Body.String(), "<!doctype html>") ||
		root.Header().Get("Content-Type") != "text/html; charset=utf-8" || root.Header().Get("Cache-Control") != noCache ||
		!regexp.MustCompile(`^"[0-9a-f]{64}"$`).MatchString(etag) {
		t.Fatalf("GET /: %d %v %.40q, want 200 index.html, no-cache and a sha256 ETag", root.Code, root.Header(), root.Body)
	}
	for _, target := range []string{"/requests/abc", "/exceptions", "/index.html", "/a/b/c/"} {
		w := serve(t, h, "GET", target)
		if w.Code != http.StatusOK || w.Body.String() != root.Body.String() || w.Header().Get("ETag") != etag ||
			w.Header().Get("Cache-Control") != noCache {
			t.Errorf("GET %s: %d %v, want index.html as for /", target, w.Code, w.Header())
		}
	}
	for _, target := range []string{"/", "/requests/abc"} {
		if w := serve(t, h, "GET", target, "If-None-Match", etag); w.Code != http.StatusNotModified || w.Body.Len() != 0 {
			t.Errorf("GET %s with If-None-Match %s: %d with %d bytes, want 304 and no body", target, etag, w.Code, w.Body.Len())
		}
	}
	if w := serve(t, h, "HEAD", "/"); w.Code != http.StatusOK || w.Body.Len() != 0 || w.Header().Get("ETag") != etag {
		t.Errorf("HEAD /: %d with %d bytes, ETag %s, want 200, no body and %s", w.Code, w.Body.Len(), w.Header().Get("ETag"), etag)
	}
}

func TestEveryReferenceInIndexIsServed(t *testing.T) {
	h := ui.Handler()
	page := serve(t, h, "GET", "/").Body.String()
	var types []string
	for _, m := range regexp.MustCompile(`(?:src|href)="(/[^"]+)"`).FindAllStringSubmatch(page, -1) {
		target := m[1]
		w := serve(t, h, "GET", target)
		cache := noCache
		if strings.HasPrefix(target, "/assets/") {
			cache = immutable
		}
		if w.Code != http.StatusOK || w.Body.Len() == 0 || w.Header().Get("Cache-Control") != cache || w.Header().Get("ETag") == "" {
			t.Errorf("GET %s: %d with %d bytes, %v, want 200 with a body, Cache-Control %q and an ETag", target, w.Code, w.Body.Len(), w.Header(), cache)
		}
		types = append(types, w.Header().Get("Content-Type"))
	}
	slices.Sort(types)
	want := []string{"image/svg+xml", "text/css; charset=utf-8", "text/javascript; charset=utf-8"}
	if !slices.Equal(types, want) {
		t.Errorf("index.html references files of types %q, want one each of %q", types, want)
	}
}

func TestMissingFilesAndOtherMethods(t *testing.T) {
	h := ui.Handler()
	for _, target := range []string{"/assets/missing.js", "/assets/", "/assets", "/missing.ico", "/favicon.ico", "/requests/abc.json"} {
		if w := serve(t, h, "GET", target); w.Code != http.StatusNotFound || strings.Contains(w.Body.String(), "<!doctype html>") {
			t.Errorf("GET %s: %d %.40q, want 404 and never index.html", target, w.Code, w.Body)
		}
	}
	for _, method := range []string{"POST", "PUT", "PATCH", "DELETE", "OPTIONS"} {
		for _, target := range []string{"/", "/favicon.svg"} {
			if w := serve(t, h, method, target); w.Code != http.StatusMethodNotAllowed || w.Header().Get("Allow") != "GET, HEAD" {
				t.Errorf("%s %s: %d, Allow %q, want 405 with Allow: GET, HEAD", method, target, w.Code, w.Header().Get("Allow"))
			}
		}
	}
}
