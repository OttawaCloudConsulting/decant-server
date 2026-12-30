// SPDX-License-Identifier: AGPL-3.0-or-later

package cache_test

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/OttawaCloudConsulting/decant-server/internal/adapter"
	"github.com/OttawaCloudConsulting/decant-server/internal/cache"
	blobfs "github.com/OttawaCloudConsulting/decant-server/internal/cache/blob/fs"
	"github.com/OttawaCloudConsulting/decant-server/internal/core"
	"github.com/OttawaCloudConsulting/decant-server/internal/store/storetest"
)

func openTestCache(t *testing.T, repos []cache.Repo) *cache.Cache {
	t.Helper()
	db := storetest.Open(t, 2*time.Second)
	blobs, err := blobfs.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { blobs.Close() })
	c, err := cache.New(t.Context(), db, cache.Config{Repos: repos, Blobs: blobs})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestLocalHashOptInAndPersistence(t *testing.T) {
	var body atomic.Value
	body.Store([]byte("first-complete-zip-bytes"))
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write(body.Load().([]byte))
	}))
	defer up.Close()
	upURL, _ := url.Parse(up.URL)

	c := openTestCache(t, []cache.Repo{
		{ID: "go", Upstream: upURL, AllowLocalHash: true},
		{ID: "npm", Upstream: upURL, AllowLocalHash: false},
	})

	at := adapter.Located{
		Version:   core.VersionRef{Version: "v1.0.0"},
		Source:    core.UpstreamRef{Path: "example.com/mod/@v/v1.0.0.zip"},
		Integrity: core.Integrity{Algorithm: core.LocalSHA256},
	}

	// Non-opt-in repository must refuse LocalSHA256 and HashNone.
	if _, err := c.Fill(t.Context(), "npm", "mod.tgz", at); !errors.Is(err, cache.ErrIntegrity) {
		t.Fatalf("npm Fill(LocalSHA256) = %v, want ErrIntegrity", err)
	}
	atNone := at
	atNone.Integrity = core.Integrity{Algorithm: core.HashNone}
	if _, err := c.Fill(t.Context(), "go", "k-none", atNone); !errors.Is(err, cache.ErrIntegrity) {
		t.Fatalf("go Fill(HashNone) = %v, want ErrIntegrity", err)
	}

	// Opt-in repository records SHA-256 and marks it LocalSHA256.
	entry, err := c.Fill(t.Context(), "go", "example.com/mod/@v/v1.0.0.zip", at)
	if err != nil {
		t.Fatalf("go Fill: %v", err)
	}
	wantSum := sha256.Sum256([]byte("first-complete-zip-bytes"))
	if entry.Integrity.Algorithm != core.LocalSHA256 || !bytes.Equal(entry.Integrity.Digest, wantSum[:]) {
		t.Fatalf("entry.Integrity = %+v, want LocalSHA256 %x", entry.Integrity, wantSum)
	}

	// Even if upstream bytes change, Decant keeps serving the first copy until purged.
	body.Store([]byte("mutated-upstream-bytes"))
	looked, ok, err := c.Lookup(t.Context(), "go", "example.com/mod/@v/v1.0.0.zip")
	if err != nil || !ok || looked.Integrity.Algorithm != core.LocalSHA256 || !bytes.Equal(looked.Integrity.Digest, wantSum[:]) {
		t.Fatalf("Lookup = %+v, %v, %v", looked, ok, err)
	}
	rc, err := c.Open(t.Context(), looked)
	if err != nil {
		t.Fatal(err)
	}
	got, _ := io.ReadAll(rc)
	rc.Close()
	if string(got) != "first-complete-zip-bytes" {
		t.Fatalf("served %q, want first-complete-zip-bytes", got)
	}
}

func TestTruncatedDownloadNeverEntersCache(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", "1000")
		w.WriteHeader(http.StatusOK)
		w.Write([]byte("partial"))
		if f, ok := w.(http.Flusher); ok {
			f.Flush()
		}
		if hj, ok := w.(http.Hijacker); ok {
			conn, _, err := hj.Hijack()
			if err == nil {
				conn.Close()
			}
		}
	}))
	defer up.Close()
	upURL, _ := url.Parse(up.URL)

	c := openTestCache(t, []cache.Repo{{ID: "go", Upstream: upURL, AllowLocalHash: true}})
	at := adapter.Located{
		Version:   core.VersionRef{Version: "v1.0.0"},
		Source:    core.UpstreamRef{Path: "example.com/trunc/@v/v1.0.0.zip"},
		Integrity: core.Integrity{Algorithm: core.LocalSHA256},
	}
	if _, err := c.Fill(t.Context(), "go", "trunc.zip", at); err == nil {
		t.Fatal("expected truncated download to fail")
	}
	if _, ok, err := c.Lookup(t.Context(), "go", "trunc.zip"); err != nil || ok {
		t.Fatalf("truncated artifact entered cache: ok=%v err=%v", ok, err)
	}
}

func TestAllowedRedirectAndQueryRedaction(t *testing.T) {
	const redirectPrefix = "https://storage.googleapis.com/proxy-golang-org-prod/"
	const secretQuery = "Expires=9999999999&Signature=SUPERSECRETSIGNATURE"

	var sawAuthHeader atomic.Bool
	storage := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" || r.Header.Get("X-Custom") != "" {
			sawAuthHeader.Store(true)
		}
		switch r.URL.Path {
		case "/6c63e6375d93395c-github.com:aws:aws-sdk-go-v1.55.8.zip":
			w.Write([]byte("redirected-zip-payload"))
		case "/fail-object.zip":
			http.Error(w, "forbidden", http.StatusForbidden)
		default:
			http.NotFound(w, r)
		}
	}))
	defer storage.Close()

	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/ok.zip":
			http.Redirect(w, r, redirectPrefix+"6c63e6375d93395c-github.com:aws:aws-sdk-go-v1.55.8.zip?"+secretQuery, http.StatusFound)
		case "/fail.zip":
			http.Redirect(w, r, redirectPrefix+"fail-object.zip?"+secretQuery, http.StatusFound)
		case "/evil-host.zip":
			http.Redirect(w, r, "https://evil.example/proxy-golang-org-prod/ok.zip", http.StatusFound)
		case "/evil-path.zip":
			http.Redirect(w, r, "https://storage.googleapis.com/other-bucket/ok.zip", http.StatusFound)
		case "/evil-scheme.zip":
			http.Redirect(w, r, "http://storage.googleapis.com/proxy-golang-org-prod/ok-object.zip", http.StatusFound)
		case "/evil-dotdot.zip":
			http.Redirect(w, r, redirectPrefix+"../other-bucket/ok.zip", http.StatusFound)
		default:
			http.NotFound(w, r)
		}
	}))
	defer up.Close()
	upURL, _ := url.Parse(up.URL)
	storageURL, _ := url.Parse(storage.URL)

	c := openTestCache(t, []cache.Repo{{
		ID:              "go",
		Upstream:        upURL,
		AllowLocalHash:  true,
		RedirectOrigins: []string{redirectPrefix},
		ArtifactOrigins: map[string]*url.URL{redirectPrefix: storageURL},
	}})

	// 1. Approved redirect succeeds and forwards no custom/auth headers.
	entry, err := c.Fill(t.Context(), "go", "ok.zip", adapter.Located{
		Version: core.VersionRef{Version: "v1.55.8"},
		Source: core.UpstreamRef{
			Path:   "ok.zip",
			Header: map[string][]string{"Authorization": {"Bearer secret"}, "X-Custom": {"nope"}},
		},
		Integrity: core.Integrity{Algorithm: core.LocalSHA256},
	})
	if err != nil {
		t.Fatalf("approved redirect failed: %v", err)
	}
	if sawAuthHeader.Load() {
		t.Fatal("redirect forwarded request headers to storage host")
	}
	rc, err := c.Open(t.Context(), entry)
	if err != nil {
		t.Fatal(err)
	}
	got, _ := io.ReadAll(rc)
	rc.Close()
	if string(got) != "redirected-zip-payload" {
		t.Fatalf("got %q, want redirected-zip-payload", got)
	}

	// 2. Failed redirect target redacts signed query from error.
	_, err = c.Fill(t.Context(), "go", "fail.zip", adapter.Located{
		Version:   core.VersionRef{Version: "v1.55.8"},
		Source:    core.UpstreamRef{Path: "fail.zip"},
		Integrity: core.Integrity{Algorithm: core.LocalSHA256},
	})
	if err == nil {
		t.Fatal("expected error for 403 on redirect target")
	}
	if strings.Contains(err.Error(), "SUPERSECRETSIGNATURE") || strings.Contains(err.Error(), "Expires=") {
		t.Fatalf("error leaked signed query string: %v", err)
	}

	// 3. Disallowed redirects are refused.
	for _, p := range []string{"evil-host.zip", "evil-path.zip", "evil-scheme.zip", "evil-dotdot.zip"} {
		if _, err := c.Fill(t.Context(), "go", core.ArtifactKey(p), adapter.Located{
			Version:   core.VersionRef{Version: "v1.0.0"},
			Source:    core.UpstreamRef{Path: p},
			Integrity: core.Integrity{Algorithm: core.LocalSHA256},
		}); !errors.Is(err, cache.ErrUpstream) {
			t.Errorf("%s: err = %v, want ErrUpstream", p, err)
		}
	}
}
