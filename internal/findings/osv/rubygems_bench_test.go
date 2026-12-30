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

func loadOrBuildRubyGemsOSVZip(b *testing.B) (zipBytes []byte, targetPkg string, isFull bool) {
	b.Helper()
	if p := os.Getenv("DECANT_RUBYGEMS_OSV_ZIP"); p != "" {
		raw, err := os.ReadFile(p)
		if err != nil {
			b.Fatalf("read DECANT_RUBYGEMS_OSV_ZIP %q: %v", p, err)
		}
		// actionpack has the highest advisory count (~161) in the RubyGems OSV export.
		return raw, "actionpack", true
	}
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	now := time.Now().UTC().Truncate(time.Second)
	for i := range 50 {
		id := fmt.Sprintf("GHSA-ruby-bench-%04d", i+1)
		rec, _ := json.Marshal(map[string]any{
			"id": id, "modified": now.Add(-time.Duration(i) * time.Second).Format(time.RFC3339),
			"summary": "RubyGems benchmark advisory", "aliases": []string{},
			"database_specific": map[string]string{"severity": "HIGH"},
			"affected": []any{map[string]any{
				"package": map[string]string{"ecosystem": "RubyGems", "name": "actionpack"},
				"ranges": []any{map[string]any{"type": "ECOSYSTEM", "events": []map[string]string{
					{"introduced": fmt.Sprintf("%d.0.0", i+1)},
					{"fixed": fmt.Sprintf("%d.0.5", i+1)},
				}}},
			}},
		})
		fw, _ := zw.Create(id + ".json")
		fw.Write(rec)
	}
	zw.Close()
	return buf.Bytes(), "actionpack", false
}

// BenchmarkPerfOSVRubyGemsMatch benchmarks advisory matching for a Ruby gem with many
// advisories (actionpack). Set DECANT_RUBYGEMS_OSV_ZIP=/path/to/RubyGems/all.zip to measure
// against the full recorded OSV RubyGems export.
func BenchmarkPerfOSVRubyGemsMatch(b *testing.B) {
	ctx := context.Background()
	zipBytes, targetPkg, _ := loadOrBuildRubyGemsOSVZip(b)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/RubyGems/all.zip" {
			w.Write(zipBytes)
			return
		}
		http.NotFound(w, r)
	}))
	b.Cleanup(srv.Close)

	db, err := store.Open(ctx, store.Config{Path: filepath.Join(b.TempDir(), "osv-rubygems.db")})
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { db.Close() })

	src, err := New(ctx, db, Config{
		Ecosystem: core.RubyGems,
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
		versions[i] = core.VersionRef{Version: fmt.Sprintf("%d.%d.%d", (i/10)+1, i%5, (i%2)*3)}
	}
	pkg := core.PackageRef{Ecosystem: core.RubyGems, Name: targetPkg}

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

// BenchmarkPerfOSVRubyGemsFirstLoad benchmarks the first bulk load of the RubyGems OSV export,
// reporting elapsed time, allocations, post-sync HeapInuse, and SQLite database growth.
// Set DECANT_RUBYGEMS_OSV_ZIP=/path/to/RubyGems/all.zip to measure against the full export.
func BenchmarkPerfOSVRubyGemsFirstLoad(b *testing.B) {
	ctx := context.Background()
	zipBytes, _, _ := loadOrBuildRubyGemsOSVZip(b)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/RubyGems/all.zip" {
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
		dbPath := filepath.Join(dir, "osv-load.db")
		db, err := store.Open(ctx, store.Config{Path: dbPath})
		if err != nil {
			b.Fatal(err)
		}
		src, err := New(ctx, db, Config{
			Ecosystem: core.RubyGems,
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
