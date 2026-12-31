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
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/OttawaCloudConsulting/decant-server/internal/adapter/cargo"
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

const benchCargoOriginPrefix = "https://static.crates.io/crates/"

type benchCargoHarness struct {
	gw       http.Handler
	cache    *cache.Cache
	token    string
	smallSz  int64
	largeSz  int64
	itoaSz   int64
	awsEC2Sz int64
}

func newBenchCargoHarness(b *testing.B) *benchCargoHarness {
	b.Helper()
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(io.Discard, nil)))
	b.Cleanup(func() { slog.SetDefault(prev) })

	ctx := context.Background()
	dir := b.TempDir()
	db, err := store.Open(ctx, store.Config{Path: filepath.Join(dir, "gw-cargo.db")})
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

	smallCrate := bytes.Repeat([]byte("small-cargo-crate-payload-012345\n"), 256)   // ~8 KiB
	largeCrate := bytes.Repeat([]byte("large-cargo-crate-payload-012345\n"), 32768) // ~1 MiB
	smallIdx := []byte(`{"name":"smallpkg","vers":"1.0.0","deps":[],"cksum":"` + cargoSHA256Hex(smallCrate) + `","features":{},"yanked":false}` + "\n")
	largeIdx := []byte(`{"name":"largepkg","vers":"1.0.0","deps":[],"cksum":"` + cargoSHA256Hex(largeCrate) + `","features":{},"yanked":false}` + "\n")

	itoaIdx, err := os.ReadFile(filepath.Join("..", "adapter", "cargo", "testdata", "it", "oa", "itoa"))
	if err != nil {
		b.Fatal(err)
	}
	awsEC2Idx, err := os.ReadFile(filepath.Join("..", "adapter", "cargo", "testdata", "aw", "s-", "aws-sdk-ec2"))
	if err != nil {
		b.Fatal(err)
	}

	fileSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/crates/smallpkg/1.0.0/download":
			w.Header().Set("Content-Type", "application/octet-stream")
			w.Write(smallCrate)
		case "/crates/largepkg/1.0.0/download":
			w.Header().Set("Content-Type", "application/octet-stream")
			w.Write(largeCrate)
		default:
			http.NotFound(w, r)
		}
	}))
	b.Cleanup(fileSrv.Close)

	upSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/config.json":
			w.Header().Set("Content-Type", "application/json")
			w.Write([]byte(`{"dl":"https://static.crates.io/crates","api":"https://crates.io"}`))
		case "/sm/al/smallpkg":
			w.Header().Set("Content-Type", "text/plain")
			w.Write(smallIdx)
		case "/la/rg/largepkg":
			w.Header().Set("Content-Type", "text/plain")
			w.Write(largeIdx)
		case "/it/oa/itoa":
			w.Header().Set("Content-Type", "text/plain")
			w.Write(itoaIdx)
		case "/aw/s-/aws-sdk-ec2":
			w.Header().Set("Content-Type", "text/plain")
			w.Write(awsEC2Idx)
		default:
			http.NotFound(w, r)
		}
	}))
	b.Cleanup(upSrv.Close)

	upURL, _ := url.Parse(upSrv.URL)
	fileURL, _ := url.Parse(fileSrv.URL + "/crates/")
	c, err := cache.New(ctx, db, cache.Config{
		Repos: []cache.Repo{{
			ID:              "cargo",
			Upstream:        upURL,
			ArtifactOrigins: map[string]*url.URL{benchCargoOriginPrefix: fileURL},
		}},
		Blobs: blobs,
		TTL:   time.Hour,
	})
	if err != nil {
		b.Fatal(err)
	}

	pol, err := policy.New(ctx, db, rec, policy.Config{
		Repos:    map[core.RepoID]core.Ecosystem{"cargo": core.Cargo},
		Findings: func(core.Ecosystem) findings.Source { return fakeCargoFindings{} },
	})
	if err != nil {
		b.Fatal(err)
	}
	ids, err := identity.New(ctx, db, rec, identity.Config{Repos: []core.RepoID{"cargo"}})
	if err != nil {
		b.Fatal(err)
	}
	if _, err := ids.CreateAccount(ctx, identity.Actor{ID: identity.AdminActor}, "bench"); err != nil {
		b.Fatal(err)
	}
	_, tok, err := ids.CreateToken(ctx, identity.Actor{ID: identity.AdminActor}, "bench", []core.RepoID{"cargo"})
	if err != nil {
		b.Fatal(err)
	}

	gwURL, _ := url.Parse("https://decant.example/")
	gw := gateway.New([]gateway.Repo{{ID: "cargo", Adapter: cargo.Adapter{}}}, ids, pol, c, rec, nil, "https://decant.example", gwURL)
	return &benchCargoHarness{
		gw:       gw,
		cache:    c,
		token:    tok,
		smallSz:  int64(len(smallCrate)),
		largeSz:  int64(len(largeCrate)),
		itoaSz:   int64(len(itoaIdx)),
		awsEC2Sz: int64(len(awsEC2Idx)),
	}
}

func (h *benchCargoHarness) doGet(b *testing.B, path, inm string, wantStatus int) (int, string) {
	b.Helper()
	req := httptest.NewRequest(http.MethodGet, path, nil)
	req.RemoteAddr = "127.0.0.1:12345"
	req.Header.Set("Authorization", h.token)
	if inm != "" {
		req.Header.Set("If-None-Match", inm)
	}
	rw := httptest.NewRecorder()
	h.gw.ServeHTTP(rw, req)
	if rw.Code != wantStatus {
		b.Fatalf("GET %s: status %d (want %d) body %q", path, rw.Code, wantStatus, rw.Body.String())
	}
	return rw.Body.Len(), rw.Header().Get("ETag")
}

// BenchmarkPerfCargoIndex304 benchmarks conditional repeat index requests answered with
// 304 Not Modified (which Cargo issues once per crate on warm indexes).
func BenchmarkPerfCargoIndex304(b *testing.B) {
	for _, tc := range []struct {
		name string
		path string
	}{
		{"small", "/cargo/it/oa/itoa"},
		{"aws-sdk-ec2", "/cargo/aw/s-/aws-sdk-ec2"},
	} {
		b.Run(tc.name, func(b *testing.B) {
			h := newBenchCargoHarness(b)
			_, tag := h.doGet(b, tc.path, "", http.StatusOK)
			if tag == "" {
				b.Fatalf("GET %s returned empty ETag", tc.path)
			}
			// Warm 304 path once outside timer.
			h.doGet(b, tc.path, tag, http.StatusNotModified)
			b.ReportAllocs()
			b.ResetTimer()
			for b.Loop() {
				h.doGet(b, tc.path, tag, http.StatusNotModified)
			}
		})
	}
}

// BenchmarkPerfCargoCrate benchmarks .crate package file downloads: cold (with SHA-256
// cksum verification before entering cache) and warm (delivery of verified cached file).
func BenchmarkPerfCargoCrate(b *testing.B) {
	for _, tc := range []struct {
		name string
		path string
	}{
		{"small", "/cargo/crates/smallpkg/1.0.0/download"},
		{"large", "/cargo/crates/largepkg/1.0.0/download"},
	} {
		b.Run(tc.name+"/warm", func(b *testing.B) {
			h := newBenchCargoHarness(b)
			n, _ := h.doGet(b, tc.path, "", http.StatusOK)
			b.ReportAllocs()
			b.SetBytes(int64(n))
			b.ResetTimer()
			for b.Loop() {
				h.doGet(b, tc.path, "", http.StatusOK)
			}
		})
		b.Run(tc.name+"/cold", func(b *testing.B) {
			h := newBenchCargoHarness(b)
			n, _ := h.doGet(b, tc.path, "", http.StatusOK)
			b.ReportAllocs()
			b.SetBytes(int64(n))
			b.ResetTimer()
			for b.Loop() {
				b.StopTimer()
				if err := h.cache.ClearCatalog(context.Background(), nil); err != nil {
					b.Fatal(err)
				}
				b.StartTimer()
				h.doGet(b, tc.path, "", http.StatusOK)
			}
		})
	}
}
