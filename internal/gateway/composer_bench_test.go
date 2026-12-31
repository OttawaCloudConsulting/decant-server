// SPDX-License-Identifier: AGPL-3.0-or-later

package gateway_test

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"testing"
	"time"

	"github.com/OttawaCloudConsulting/decant-server/internal/adapter/composer"
	"github.com/OttawaCloudConsulting/decant-server/internal/audit"
	"github.com/OttawaCloudConsulting/decant-server/internal/cache"
	blobfs "github.com/OttawaCloudConsulting/decant-server/internal/cache/blob/fs"
	"github.com/OttawaCloudConsulting/decant-server/internal/core"
	"github.com/OttawaCloudConsulting/decant-server/internal/findings"
	"github.com/OttawaCloudConsulting/decant-server/internal/gateway"
	"github.com/OttawaCloudConsulting/decant-server/internal/identity"
	"github.com/OttawaCloudConsulting/decant-server/internal/policy"
	"github.com/OttawaCloudConsulting/decant-server/internal/store"
)

type benchComposerHarness struct {
	gw    http.Handler
	cache *cache.Cache
	token string
}

func newBenchComposerHarness(b *testing.B) *benchComposerHarness {
	b.Helper()
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(io.Discard, nil)))
	b.Cleanup(func() { slog.SetDefault(prev) })

	ctx := context.Background()
	dir := b.TempDir()
	db, err := store.Open(ctx, store.Config{Path: filepath.Join(dir, "gw-composer.db")})
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { db.Close() })
	rec, err := audit.New(ctx, db, audit.Config{})
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(rec.Close)
	blobs, err := blobfs.New(filepath.Join(dir, "blobs"))
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { blobs.Close() })

	smallZip := bytes.Repeat([]byte("small-composer-zip-payload-0123\n"), 256)   // 8 KiB
	largeZip := bytes.Repeat([]byte("large-aws-sdk-php-zip-payload-0\n"), 32768) // 1 MiB

	const smallRef = "f16e1d5863e37f8d8c2a01719f5b34baa2b714d3"
	const largeRef = "1234567890abcdef1234567890abcdef12345678"

	packagesJSON := []byte(`{"packages":[],"metadata-url":"https://repo.packagist.org/p2/%package%.json","security-advisories":{"metadata":true,"api-url":"/api/security-advisories/"},"filter":{"metadata":true,"lists":{"malware":{"enabled":true}},"summary-url":"/lists/all/summary.json"}}`)
	smallP2 := []byte(`{"minified":"composer/2.0","packages":{"psr/log":[{"name":"psr/log","version":"3.0.2","type":"library","dist":{"type":"zip","url":"https://api.github.com/repos/php-fig/log/zipball/` + smallRef + `","reference":"` + smallRef + `","shasum":""}}]}}`)
	largeP2 := []byte(`{"minified":"composer/2.0","packages":{"aws/aws-sdk-php":[{"name":"aws/aws-sdk-php","version":"3.300.0","type":"library","dist":{"type":"zip","url":"https://api.github.com/repos/aws/aws-sdk-php/zipball/` + largeRef + `","reference":"` + largeRef + `","shasum":""}}]}}`)

	codeloadSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/php-fig/log/legacy.zip/" + smallRef:
			w.Header().Set("Content-Type", "application/zip")
			w.Write(smallZip)
		case "/aws/aws-sdk-php/legacy.zip/" + largeRef:
			w.Header().Set("Content-Type", "application/zip")
			w.Write(largeZip)
		default:
			http.NotFound(w, r)
		}
	}))
	b.Cleanup(codeloadSrv.Close)

	upSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/packages.json":
			w.Write(packagesJSON)
		case "/p2/psr/log.json":
			w.Write(smallP2)
		case "/p2/aws/aws-sdk-php.json":
			w.Write(largeP2)
		default:
			http.NotFound(w, r)
		}
	}))
	b.Cleanup(upSrv.Close)

	upURL, _ := url.Parse(upSrv.URL)
	clURL, _ := url.Parse(codeloadSrv.URL)
	c, err := cache.New(ctx, db, cache.Config{
		Repos: []cache.Repo{{
			ID:              "composer",
			Upstream:        upURL,
			ArtifactOrigins: map[string]*url.URL{"https://codeload.github.com/": clURL},
			AllowLocalHash:  true,
		}},
		Blobs: blobs,
		TTL:   time.Hour,
	})
	if err != nil {
		b.Fatal(err)
	}

	pol, err := policy.New(ctx, db, rec, policy.Config{
		Repos:    map[core.RepoID]core.Ecosystem{"composer": core.Composer},
		Findings: func(core.Ecosystem) findings.Source { return fakeComposerFindings{} },
	})
	if err != nil {
		b.Fatal(err)
	}
	ids, err := identity.New(ctx, db, rec, identity.Config{Repos: []core.RepoID{"composer"}})
	if err != nil {
		b.Fatal(err)
	}
	if _, err := ids.CreateAccount(ctx, identity.Actor{ID: identity.AdminActor}, "bench"); err != nil {
		b.Fatal(err)
	}
	_, tok, err := ids.CreateToken(ctx, identity.Actor{ID: identity.AdminActor}, "bench", []core.RepoID{"composer"})
	if err != nil {
		b.Fatal(err)
	}

	gwURL, _ := url.Parse("https://decant.example/")
	gw := gateway.New([]gateway.Repo{{ID: "composer", Adapter: composer.Adapter{}}}, ids, pol, c, rec, nil, "https://decant.example", gwURL)
	return &benchComposerHarness{gw: gw, cache: c, token: tok}
}

func (h *benchComposerHarness) doGet(b *testing.B, path string) int {
	b.Helper()
	req := httptest.NewRequest(http.MethodGet, path, nil)
	req.RemoteAddr = "127.0.0.1:12345"
	req.SetBasicAuth("__token__", h.token)
	rw := httptest.NewRecorder()
	h.gw.ServeHTTP(rw, req)
	if rw.Code != http.StatusOK {
		b.Fatalf("GET %s: status %d body %q", path, rw.Code, rw.Body.String())
	}
	return rw.Body.Len()
}

// BenchmarkPerfComposerArchive benchmarks Composer archive downloads, cold and warm, for a
// small archive and a 1 MiB archive served via codeload.github.com ArtifactOrigins.
func BenchmarkPerfComposerArchive(b *testing.B) {
	for _, tc := range []struct {
		name string
		path string
	}{
		{"small", "/composer/dist/psr/log/3.0.2/f16e1d5863e37f8d8c2a01719f5b34baa2b714d3.zip"},
		{"large", "/composer/dist/aws/aws-sdk-php/3.300.0/1234567890abcdef1234567890abcdef12345678.zip"},
	} {
		b.Run(tc.name+"/warm", func(b *testing.B) {
			h := newBenchComposerHarness(b)
			n := h.doGet(b, tc.path)
			b.ReportAllocs()
			b.SetBytes(int64(n))
			b.ResetTimer()
			for b.Loop() {
				h.doGet(b, tc.path)
			}
		})
		b.Run(tc.name+"/cold", func(b *testing.B) {
			h := newBenchComposerHarness(b)
			n := h.doGet(b, tc.path)
			b.ReportAllocs()
			b.SetBytes(int64(n))
			b.ResetTimer()
			for b.Loop() {
				b.StopTimer()
				if err := h.cache.ClearCatalog(context.Background(), nil); err != nil {
					b.Fatal(err)
				}
				b.StartTimer()
				h.doGet(b, tc.path)
			}
		})
	}
}

// BenchmarkPerfComposerPackagesJSON benchmarks packages.json pass-through rendering, warm and cold.
func BenchmarkPerfComposerPackagesJSON(b *testing.B) {
	b.Run("warm", func(b *testing.B) {
		h := newBenchComposerHarness(b)
		n := h.doGet(b, "/composer/packages.json")
		b.ReportAllocs()
		b.SetBytes(int64(n))
		b.ResetTimer()
		for b.Loop() {
			h.doGet(b, "/composer/packages.json")
		}
	})
	b.Run("cold", func(b *testing.B) {
		h := newBenchComposerHarness(b)
		n := h.doGet(b, "/composer/packages.json")
		b.ReportAllocs()
		b.SetBytes(int64(n))
		b.ResetTimer()
		for b.Loop() {
			b.StopTimer()
			if err := h.cache.ClearCatalog(context.Background(), nil); err != nil {
				b.Fatal(err)
			}
			b.StartTimer()
			h.doGet(b, "/composer/packages.json")
		}
	})
}
