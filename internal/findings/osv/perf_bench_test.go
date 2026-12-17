// SPDX-License-Identifier: AGPL-3.0-or-later

package osv

import (
	"archive/zip"
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/OttawaCloudConsulting/decant-server/internal/core"
	"github.com/OttawaCloudConsulting/decant-server/internal/findings"
	"github.com/OttawaCloudConsulting/decant-server/internal/store"
)

func BenchmarkPerfOSV(b *testing.B) {
	ctx := context.Background()
	raw, err := os.ReadFile(filepath.Join("..", "..", "vercmp", "testdata", "renovate-ranges.json"))
	if err != nil {
		b.Fatal(err)
	}
	var sets []core.VersionSet
	if err := json.Unmarshal(raw, &sets); err != nil {
		b.Fatal(err)
	}
	var zipBuf bytes.Buffer
	zw := zip.NewWriter(&zipBuf)
	now := time.Now().UTC().Truncate(time.Second)
	for i, set := range sets {
		id := fmt.Sprintf("GHSA-bench-%04d", i+1)
		var events []map[string]string
		for _, r := range set.Ranges {
			events = append(events, map[string]string{"introduced": cmp.Or(r.Introduced, "0")})
			switch {
			case r.Fixed != "":
				events = append(events, map[string]string{"fixed": r.Fixed})
			case r.LastAffected != "":
				events = append(events, map[string]string{"last_affected": r.LastAffected})
			}
		}
		rec, err := json.Marshal(map[string]any{
			"id":       id,
			"modified": now.Add(-time.Duration(i) * time.Second).Format(time.RFC3339),
			"summary":  "bench range " + id,
			"aliases":  []string{fmt.Sprintf("CVE-2025-%05d", i+1)},
			"affected": []any{map[string]any{
				"package":  map[string]string{"ecosystem": "npm", "name": "renovate"},
				"ranges":   []any{map[string]any{"type": "SEMVER", "events": events}},
				"versions": set.Exact,
			}},
			"database_specific": map[string]string{"severity": "MODERATE"},
		})
		if err != nil {
			b.Fatal(err)
		}
		fw, err := zw.Create(id + ".json")
		if err != nil {
			b.Fatal(err)
		}
		if _, err := fw.Write(rec); err != nil {
			b.Fatal(err)
		}
	}
	// Seed 200 additional packages with 1 advisory each for batch benchmarks.
	for i := range 200 {
		id := fmt.Sprintf("GHSA-pkg-%04d", i+1)
		rec, err := json.Marshal(map[string]any{
			"id":       id,
			"modified": now.Format(time.RFC3339),
			"summary":  "pkg advisory",
			"aliases":  []string{},
			"affected": []any{map[string]any{
				"package": map[string]string{"ecosystem": "npm", "name": fmt.Sprintf("pkg-%04d", i)},
				"ranges": []any{map[string]any{"type": "SEMVER", "events": []map[string]string{
					{"introduced": "1.0.0"}, {"fixed": "2.0.0"},
				}}},
			}},
			"database_specific": map[string]string{"severity": "HIGH"},
		})
		if err != nil {
			b.Fatal(err)
		}
		fw, err := zw.Create(id + ".json")
		if err != nil {
			b.Fatal(err)
		}
		if _, err := fw.Write(rec); err != nil {
			b.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		b.Fatal(err)
	}
	zipBytes := zipBuf.Bytes()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/npm/all.zip" {
			w.Write(zipBytes)
			return
		}
		http.NotFound(w, r)
	}))
	b.Cleanup(srv.Close)

	db, err := store.Open(ctx, store.Config{Path: filepath.Join(b.TempDir(), "osv.db")})
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { db.Close() })
	src, err := New(ctx, db, Config{
		Ecosystem:  core.NPM,
		BaseURL:    srv.URL,
		MaxDataAge: func(core.Ecosystem) time.Duration { return 1000 * time.Hour },
		Log:        slog.New(slog.DiscardHandler),
	})
	if err != nil {
		b.Fatal(err)
	}
	if _, err := src.Sync(ctx); err != nil {
		b.Fatal(err)
	}

	vs := make([]core.VersionRef, 0, 1000)
	for maj := 0; maj < 40; maj++ {
		for min := 0; min < 5; min++ {
			for pat := 0; pat < 5; pat++ {
				vs = append(vs, core.VersionRef{Version: fmt.Sprintf("%d.%d.%d", maj, min, pat)})
			}
		}
	}

	b.Run("Lookup/ranges50_1000v", func(b *testing.B) {
		p := core.PackageRef{Ecosystem: core.NPM, Name: "renovate"}
		for b.Loop() {
			if _, err := src.Lookup(ctx, p, vs); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("Lookup/none_1000v", func(b *testing.B) {
		p := core.PackageRef{Ecosystem: core.NPM, Name: "clean-pkg"}
		for b.Loop() {
			if _, err := src.Lookup(ctx, p, vs); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("LookupBatch/200pkgs", func(b *testing.B) {
		qs := make([]findings.BatchQuery, 200)
		v1 := []core.VersionRef{{Version: "1.5.0"}, {Version: "2.1.0"}}
		for i := range 200 {
			qs[i] = findings.BatchQuery{
				Package:  core.PackageRef{Ecosystem: core.NPM, Name: fmt.Sprintf("pkg-%04d", i)},
				Versions: v1,
			}
		}
		for b.Loop() {
			if _, err := src.LookupBatch(ctx, qs); err != nil {
				b.Fatal(err)
			}
		}
	})
}
