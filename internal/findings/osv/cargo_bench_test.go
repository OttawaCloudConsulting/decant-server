// SPDX-License-Identifier: AGPL-3.0-or-later

package osv

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/OttawaCloudConsulting/decant-server/internal/core"
	"github.com/OttawaCloudConsulting/decant-server/internal/store"
)

func loadOrBuildCargoOSVZip(b *testing.B) (zipBytes []byte, targetPkg string, rawName string, isFull bool) {
	b.Helper()
	if p := os.Getenv("DECANT_CARGO_OSV_ZIP"); p != "" {
		raw, err := os.ReadFile(p)
		if err != nil {
			b.Fatalf("read DECANT_CARGO_OSV_ZIP %q: %v", p, err)
		}
		// wasmtime has 200+ advisories and openssl-src has 50+ advisories in the crates.io export.
		return raw, "wasmtime", "OpenSSL_Src", true
	}
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	now := time.Now().UTC().Truncate(time.Second)
	for i := range 50 {
		id := fmt.Sprintf("GHSA-cargo-bench-%04d", i+1)
		rec, _ := json.Marshal(map[string]any{
			"id": id, "modified": now.Add(-time.Duration(i) * time.Second).Format(time.RFC3339),
			"summary": "Cargo benchmark advisory", "aliases": []string{},
			"database_specific": map[string]string{"severity": "HIGH"},
			"affected": []any{
				map[string]any{
					"package": map[string]string{"ecosystem": "crates.io", "name": "wasmtime"},
					"ranges": []any{map[string]any{"type": "SEMVER", "events": []map[string]string{
						{"introduced": fmt.Sprintf("1.%d.0", i)},
						{"fixed": fmt.Sprintf("1.%d.5", i)},
					}}},
				},
				map[string]any{
					"package": map[string]string{"ecosystem": "crates.io", "name": "openssl-src"},
					"ranges": []any{map[string]any{"type": "SEMVER", "events": []map[string]string{
						{"introduced": fmt.Sprintf("1.%d.0", i)},
						{"fixed": fmt.Sprintf("1.%d.5", i)},
					}}},
				},
			},
		})
		fw, _ := zw.Create(id + ".json")
		fw.Write(rec)
	}
	zw.Close()
	return buf.Bytes(), "wasmtime", "OpenSSL_Src", false
}

// BenchmarkPerfOSVCargoMatch benchmarks advisory matching for a crate with many advisories
// against the crates.io OSV export, including '_'/'-' and case name normalization.
// Set DECANT_CARGO_OSV_ZIP=/path/to/crates.io/all.zip to measure against the full recorded export.
func BenchmarkPerfOSVCargoMatch(b *testing.B) {
	ctx := context.Background()
	zipBytes, targetPkg, rawName, _ := loadOrBuildCargoOSVZip(b)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/crates.io/all.zip" {
			w.Write(zipBytes)
			return
		}
		http.NotFound(w, r)
	}))
	b.Cleanup(srv.Close)

	db, err := store.Open(ctx, store.Config{Path: filepath.Join(b.TempDir(), "osv-cargo.db")})
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { db.Close() })

	src, err := New(ctx, db, Config{
		Ecosystem: core.Cargo,
		BaseURL:   srv.URL,
		Log:       slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		b.Fatal(err)
	}
	if _, err := src.Sync(ctx); err != nil {
		b.Fatal(err)
	}

	versions := make([]core.VersionRef, 100)
	for i := range versions {
		versions[i] = core.VersionRef{Version: fmt.Sprintf("1.%d.%d", i/2, (i%2)*3)}
	}
	pkg := core.PackageRef{Ecosystem: core.Cargo, Name: targetPkg}

	b.Run("LookupWarm100", func(b *testing.B) {
		if _, err := src.Lookup(ctx, pkg, versions); err != nil {
			b.Fatal(err)
		}
		b.ReportAllocs()
		b.ResetTimer()
		for b.Loop() {
			if _, err := src.Lookup(ctx, pkg, versions); err != nil {
				b.Fatal(err)
			}
		}
	})

	b.Run("LookupSingle", func(b *testing.B) {
		one := versions[:1]
		if _, err := src.Lookup(ctx, pkg, one); err != nil {
			b.Fatal(err)
		}
		b.ReportAllocs()
		b.ResetTimer()
		for b.Loop() {
			if _, err := src.Lookup(ctx, pkg, one); err != nil {
				b.Fatal(err)
			}
		}
	})

	b.Run("LookupNormalized", func(b *testing.B) {
		one := versions[:1]
		normPkg := core.PackageRef{Ecosystem: core.Cargo, Name: core.Cargo.NormalizeName(rawName)}
		if _, err := src.Lookup(ctx, normPkg, one); err != nil {
			b.Fatal(err)
		}
		b.ReportAllocs()
		b.ResetTimer()
		for b.Loop() {
			p := core.PackageRef{Ecosystem: core.Cargo, Name: core.Cargo.NormalizeName(rawName)}
			if _, err := src.Lookup(ctx, p, one); err != nil {
				b.Fatal(err)
			}
		}
	})
}

// BenchmarkPerfOSVCargoFirstLoad benchmarks the first bulk load of the crates.io OSV export,
// reporting elapsed time, allocations, post-sync HeapInuse, and SQLite database growth.
// Set DECANT_CARGO_OSV_ZIP=/path/to/crates.io/all.zip to measure against the full recorded export.
func BenchmarkPerfOSVCargoFirstLoad(b *testing.B) {
	ctx := context.Background()
	zipBytes, _, _, _ := loadOrBuildCargoOSVZip(b)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/crates.io/all.zip" {
			w.Write(zipBytes)
			return
		}
		http.NotFound(w, r)
	}))
	b.Cleanup(srv.Close)

	b.ReportAllocs()
	var totalDBBytes int64
	var peakHeap uint64
	b.ResetTimer()
	for range b.N {
		b.StopTimer()
		dir := b.TempDir()
		dbPath := filepath.Join(dir, "osv-cargo-load.db")
		db, err := store.Open(ctx, store.Config{Path: dbPath})
		if err != nil {
			b.Fatal(err)
		}
		src, err := New(ctx, db, Config{
			Ecosystem: core.Cargo,
			BaseURL:   srv.URL,
			TempDir:   dir,
			Log:       slog.New(slog.NewTextHandler(io.Discard, nil)),
		})
		if err != nil {
			db.Close()
			b.Fatal(err)
		}
		var beforeSize int64
		if fi, err := os.Stat(dbPath); err == nil {
			beforeSize = fi.Size()
		}
		runtime.GC()
		b.StartTimer()
		if _, err := src.Sync(ctx); err != nil {
			db.Close()
			b.Fatal(err)
		}
		b.StopTimer()
		var ms runtime.MemStats
		runtime.ReadMemStats(&ms)
		if ms.HeapInuse > peakHeap {
			peakHeap = ms.HeapInuse
		}
		db.Close()
		var afterSize int64
		for _, suffix := range []string{"", "-wal", "-shm"} {
			if fi, err := os.Stat(dbPath + suffix); err == nil {
				afterSize += fi.Size()
			}
		}
		totalDBBytes += max(0, afterSize-beforeSize)
	}
	b.StartTimer()
	if b.N > 0 {
		b.ReportMetric(float64(totalDBBytes)/float64(b.N), "db-bytes/op")
		b.ReportMetric(float64(peakHeap), "peak-heap-bytes/op")
	}
}
