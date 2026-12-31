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

func loadOrBuildComposerOSVZip(b *testing.B) (zipBytes []byte, targetPkg string, isFull bool) {
	b.Helper()
	if p := os.Getenv("DECANT_COMPOSER_OSV_ZIP"); p != "" {
		raw, err := os.ReadFile(p)
		if err != nil {
			b.Fatalf("read DECANT_COMPOSER_OSV_ZIP %q: %v", p, err)
		}
		// drupal/core has hundreds of advisories in the Packagist export.
		return raw, "drupal/core", true
	}
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	now := time.Now().UTC().Truncate(time.Second)
	for i := range 50 {
		id := fmt.Sprintf("GHSA-composer-bench-%04d", i+1)
		rec, _ := json.Marshal(map[string]any{
			"id": id, "modified": now.Add(-time.Duration(i) * time.Second).Format(time.RFC3339),
			"summary": "Composer benchmark advisory", "aliases": []string{},
			"database_specific": map[string]string{"severity": "HIGH"},
			"affected": []any{map[string]any{
				"package": map[string]string{"ecosystem": "Packagist", "name": "drupal/core"},
				"ranges": []any{map[string]any{"type": "ECOSYSTEM", "events": []map[string]string{
					{"introduced": fmt.Sprintf("10.%d.0", i)},
					{"fixed": fmt.Sprintf("10.%d.5", i)},
				}}},
			}},
		})
		fw, _ := zw.Create(id + ".json")
		fw.Write(rec)
	}
	zw.Close()
	return buf.Bytes(), "drupal/core", false
}

// BenchmarkPerfOSVComposerMatch benchmarks advisory matching for a Composer package with many
// advisories (drupal/core). Set DECANT_COMPOSER_OSV_ZIP=/path/to/Packagist/all.zip to measure
// against the full recorded OSV Packagist export.
func BenchmarkPerfOSVComposerMatch(b *testing.B) {
	ctx := context.Background()
	zipBytes, targetPkg, _ := loadOrBuildComposerOSVZip(b)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/Packagist/all.zip" {
			w.Write(zipBytes)
			return
		}
		http.NotFound(w, r)
	}))
	b.Cleanup(srv.Close)

	db, err := store.Open(ctx, store.Config{Path: filepath.Join(b.TempDir(), "osv-composer.db")})
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { db.Close() })

	src, err := New(ctx, db, Config{
		Ecosystem: core.Composer,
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
		versions[i] = core.VersionRef{Version: fmt.Sprintf("10.%d.%d", i/2, (i%2)*3)}
	}
	pkg := core.PackageRef{Ecosystem: core.Composer, Name: targetPkg}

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
}

// BenchmarkPerfOSVComposerFirstLoad benchmarks the first bulk load of the Packagist OSV export,
// reporting elapsed time, heap allocations, post-sync HeapInuse (peak-heap-bytes/op), and
// SQLite database size growth (db-bytes/op).
// Set DECANT_COMPOSER_OSV_ZIP=/path/to/Packagist/all.zip to measure against the full export.
func BenchmarkPerfOSVComposerFirstLoad(b *testing.B) {
	ctx := context.Background()
	zipBytes, _, _ := loadOrBuildComposerOSVZip(b)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/Packagist/all.zip" {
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
		dbPath := filepath.Join(dir, "osv-composer-load.db")
		db, err := store.Open(ctx, store.Config{Path: dbPath})
		if err != nil {
			b.Fatal(err)
		}
		src, err := New(ctx, db, Config{
			Ecosystem: core.Composer,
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
