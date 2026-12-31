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

	"github.com/OttawaCloudConsulting/decant-server/internal/adapter/gomod"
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

const benchRedirectPrefix = "https://storage.googleapis.com/proxy-golang-org-prod/"

type benchGoHarness struct {
	gw      http.Handler
	cache   *cache.Cache
	token   string
	smallSz int64
	largeSz int64
}

func newBenchGoHarness(b *testing.B) *benchGoHarness {
	b.Helper()
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(io.Discard, nil)))
	b.Cleanup(func() { slog.SetDefault(prev) })

	ctx := context.Background()
	dir := b.TempDir()
	db, err := store.Open(ctx, store.Config{Path: filepath.Join(dir, "gw-go.db")})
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

	smallZip := bytes.Repeat([]byte("small-go-zip-payload-0123456789\n"), 256)    // 8 KiB
	largeZip := bytes.Repeat([]byte("large-aws-sdk-go-zip-payload-012\n"), 32768) // 1 MiB
	infoBody := []byte(`{"Version":"v1.5.2","Time":"2018-02-14T15:44:20Z"}`)
	awsInfo := []byte(`{"Version":"v1.55.8","Time":"2025-07-31T16:05:54Z"}`)
	modBody := []byte("module rsc.io/quote\n\ngo 1.22\n")

	storageSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/zip")
		w.Write(largeZip)
	}))
	b.Cleanup(storageSrv.Close)

	upSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/rsc.io/quote/@v/v1.5.2.info":
			w.Header().Set("Content-Type", "application/json")
			w.Write(infoBody)
		case "/rsc.io/quote/@v/v1.5.2.mod":
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			w.Write(modBody)
		case "/rsc.io/quote/@v/v1.5.2.zip":
			w.Header().Set("Content-Type", "application/zip")
			w.Write(smallZip)
		case "/github.com/aws/aws-sdk-go/@v/v1.55.8.info":
			w.Header().Set("Content-Type", "application/json")
			w.Write(awsInfo)
		case "/github.com/aws/aws-sdk-go/@v/v1.55.8.zip":
			http.Redirect(w, r, benchRedirectPrefix+"aws-sdk-go-v1.55.8.zip?Expires=9999999999&Signature=bench", http.StatusFound)
		default:
			http.NotFound(w, r)
		}
	}))
	b.Cleanup(upSrv.Close)

	upURL, _ := url.Parse(upSrv.URL)
	stURL, _ := url.Parse(storageSrv.URL)
	c, err := cache.New(ctx, db, cache.Config{
		Repos: []cache.Repo{{
			ID:              "go",
			Upstream:        upURL,
			AllowLocalHash:  true,
			RedirectOrigins: []string{benchRedirectPrefix},
			ArtifactOrigins: map[string]*url.URL{benchRedirectPrefix: stURL},
		}},
		Blobs: blobs,
		TTL:   time.Hour,
	})
	if err != nil {
		b.Fatal(err)
	}

	pol, err := policy.New(ctx, db, rec, policy.Config{
		Repos:    map[core.RepoID]core.Ecosystem{"go": core.Go},
		Findings: func(core.Ecosystem) findings.Source { return fakeGoFindings{} },
	})
	if err != nil {
		b.Fatal(err)
	}
	ids, err := identity.New(ctx, db, rec, identity.Config{Repos: []core.RepoID{"go"}})
	if err != nil {
		b.Fatal(err)
	}
	if _, err := ids.CreateAccount(ctx, identity.Actor{ID: identity.AdminActor}, "bench"); err != nil {
		b.Fatal(err)
	}
	_, tok, err := ids.CreateToken(ctx, identity.Actor{ID: identity.AdminActor}, "bench", []core.RepoID{"go"})
	if err != nil {
		b.Fatal(err)
	}

	gwURL, _ := url.Parse("https://decant.example/")
	gw := gateway.New([]gateway.Repo{{ID: "go", Adapter: gomod.Adapter{}}}, ids, pol, c, rec, nil, "https://decant.example", gwURL)
	return &benchGoHarness{gw: gw, cache: c, token: tok, smallSz: int64(len(smallZip)), largeSz: int64(len(largeZip))}
}

func (h *benchGoHarness) doGet(b *testing.B, path string) int {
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

// BenchmarkPerfGoModSmallDocs benchmarks .info and .mod pass-through requests, cold and warm.
func BenchmarkPerfGoModSmallDocs(b *testing.B) {
	for _, tc := range []struct {
		name string
		path string
	}{
		{"info", "/go/rsc.io/quote/@v/v1.5.2.info"},
		{"mod", "/go/rsc.io/quote/@v/v1.5.2.mod"},
	} {
		b.Run(tc.name+"/warm", func(b *testing.B) {
			h := newBenchGoHarness(b)
			n := h.doGet(b, tc.path)
			b.ReportAllocs()
			b.SetBytes(int64(n))
			b.ResetTimer()
			for b.Loop() {
				h.doGet(b, tc.path)
			}
		})
		b.Run(tc.name+"/cold", func(b *testing.B) {
			h := newBenchGoHarness(b)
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

// BenchmarkPerfGoModZip benchmarks .zip artifact downloads, cold and warm, for a small module
// and a redirected module (replayed locally via ArtifactOrigins).
func BenchmarkPerfGoModZip(b *testing.B) {
	for _, tc := range []struct {
		name string
		path string
	}{
		{"small", "/go/rsc.io/quote/@v/v1.5.2.zip"},
		{"redirected", "/go/github.com/aws/aws-sdk-go/@v/v1.55.8.zip"},
	} {
		b.Run(tc.name+"/warm", func(b *testing.B) {
			h := newBenchGoHarness(b)
			n := h.doGet(b, tc.path)
			b.ReportAllocs()
			b.SetBytes(int64(n))
			b.ResetTimer()
			for b.Loop() {
				h.doGet(b, tc.path)
			}
		})
		b.Run(tc.name+"/cold", func(b *testing.B) {
			h := newBenchGoHarness(b)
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
