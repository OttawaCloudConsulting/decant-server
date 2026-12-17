// SPDX-License-Identifier: AGPL-3.0-or-later

// Package ui serves the web UI that web/ builds into dist.
package ui

import (
	"bytes"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"fmt"
	"io/fs"
	"mime"
	"net/http"
	"path"
	"strings"
	"time"
)

//go:embed all:dist
var dist embed.FS

var headers = map[string]string{
	"Content-Security-Policy": "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; " +
		"connect-src 'self'; font-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'",
	"X-Content-Type-Options":       "nosniff",
	"Referrer-Policy":              "no-referrer",
	"X-Frame-Options":              "DENY",
	"Cross-Origin-Opener-Policy":   "same-origin",
	"Cross-Origin-Resource-Policy": "same-origin",
}

// types fixes the Content-Type of what the build writes, which nosniff makes the browser obey, so
// the host's MIME tables cannot change it.
var types = map[string]string{
	".html": "text/html; charset=utf-8",
	".js":   "text/javascript; charset=utf-8",
	".css":  "text/css; charset=utf-8",
	".svg":  "image/svg+xml",
}

type file struct {
	body        []byte
	etag        string
	contentType string
}

// Handler serves dist:
//   - a file under /assets/, whose name holds its content hash, as immutable, and 404 when missing,
//   - any other file as no-cache,
//   - a missing path with an extension as 404, and
//   - any other path as index.html with no-cache, so the page routes it.
//
// Every file has its sha256 as ETag. Methods other than GET and HEAD get 405.
func Handler() http.Handler { return handler(false) }

// DesktopHandler also serves the native bridge on direct loads of client
// routes. Wails injects these scripts itself on / and /index.html.
func DesktopHandler() http.Handler { return handler(true) }

func handler(desktop bool) http.Handler {
	files := map[string]file{}
	err := fs.WalkDir(dist, "dist", func(name string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		body, err := dist.ReadFile(name)
		if err != nil {
			return err
		}
		sum := sha256.Sum256(body)
		ct, ok := types[path.Ext(name)]
		if !ok {
			ct = mime.TypeByExtension(path.Ext(name))
		}
		files[strings.TrimPrefix(name, "dist/")] = file{body, `"` + hex.EncodeToString(sum[:]) + `"`, ct}
		return nil
	})
	index, ok := files["index.html"]
	if err != nil || !ok {
		panic(fmt.Sprintf("ui: the embedded dist is unreadable or has no index.html: %v", err))
	}
	routeIndex := index
	if desktop {
		const scripts = `<head><script src="/wails/ipc.js"></script><script src="/wails/runtime.js"></script>`
		routeIndex.body = bytes.Replace(index.body, []byte("<head>"), []byte(scripts), 1)
		routeIndex.etag = fmt.Sprintf(`"%x"`, sha256.Sum256(routeIndex.body))
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		for k, v := range headers {
			h.Set(k, v)
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			h.Set("Allow", "GET, HEAD")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		name := strings.TrimPrefix(path.Clean("/"+r.URL.Path), "/")
		f, found := files[name]
		switch {
		case name == "assets" || strings.HasPrefix(name, "assets/"):
			if !found {
				http.NotFound(w, r)
				return
			}
			h.Set("Cache-Control", "public, max-age=31536000, immutable")
		case found:
			h.Set("Cache-Control", "no-cache")
		case path.Ext(name) != "":
			http.NotFound(w, r)
			return
		default:
			f, name = index, "index.html"
			if !strings.HasSuffix(r.URL.Path, "/") {
				f = routeIndex
			}
			h.Set("Cache-Control", "no-cache")
		}
		h.Set("Content-Type", f.contentType)
		h.Set("ETag", f.etag)
		http.ServeContent(w, r, name, time.Time{}, bytes.NewReader(f.body))
	})
}
