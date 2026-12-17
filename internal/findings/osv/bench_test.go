// SPDX-License-Identifier: AGPL-3.0-or-later

package osv

import (
	"cmp"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/OttawaCloudConsulting/decant-server/internal/core"
	"github.com/OttawaCloudConsulting/decant-server/internal/store"
)

// dataPath reads a path from env, or falls back to a file in the repository's ignored data
// directory.
func dataPath(env, fallback string) string {
	if p := os.Getenv(env); p != "" {
		return p
	}
	return filepath.Join("..", "..", "..", "data", fallback)
}

// recordedVersions reads the version keys of a packument that scripts/record-npm-fixtures
// recorded with -abbreviated -out data/npm/abbreviated.
func recordedVersions(tb testing.TB, name string) []core.VersionRef {
	raw, err := os.ReadFile(dataPath("", filepath.Join("npm", "abbreviated", name+".json")))
	if err != nil {
		tb.Skipf("packument not recorded: %v. Run: go run ./scripts/record-npm-fixtures -abbreviated -out data/npm/abbreviated %s", err, name)
	}
	var doc struct {
		Versions map[string]json.RawMessage `json:"versions"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		tb.Fatal(err)
	}
	vs := make([]core.VersionRef, 0, len(doc.Versions))
	for v := range doc.Versions {
		vs = append(vs, core.VersionRef{Version: v})
	}
	slices.SortFunc(vs, func(x, y core.VersionRef) int { return cmp.Compare(x.Version, y.Version) })
	return vs
}

// latency runs op b.N times and reports the median and the 95th percentile of one call.
func latency(b *testing.B, op func() error) {
	took := make([]time.Duration, 0, b.N)
	for b.Loop() {
		t0 := time.Now()
		if err := op(); err != nil {
			b.Fatal(err)
		}
		took = append(took, time.Since(t0))
	}
	slices.Sort(took)
	b.ReportMetric(float64(took[len(took)/2].Microseconds())/1000, "p50-ms")
	b.ReportMetric(float64(took[len(took)*95/100].Microseconds())/1000, "p95-ms")
}

// BenchmarkLookup measures Lookup on the database that the live sync wrote, which
// DECANT_OSV_DB names (default data/osv/live.db). pk-select, one primary-key SELECT of
// one osv_advisory row, is the baseline. is-number has no advisories, and none/6103 asks
// about renovate's 6,103 version strings under its name. openclaw has the most advisories.
func BenchmarkLookup(b *testing.B) {
	path := dataPath("DECANT_OSV_DB", filepath.Join("osv", "live.db"))
	if _, err := os.Stat(path); err != nil {
		b.Skipf("no synced database: %v", err)
	}
	ctx := context.Background()
	db, err := store.Open(ctx, store.Config{Path: path})
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { db.Close() })
	src, err := New(ctx, db, Config{Ecosystem: core.NPM})
	if err != nil {
		b.Fatal(err)
	}
	var someID string
	err = db.Read(ctx, func(tx store.Tx) error {
		return tx.QueryRow(`SELECT id FROM osv_advisory WHERE ecosystem = 'npm' ORDER BY id LIMIT 1 OFFSET 100000`).Scan(&someID)
	})
	if err != nil {
		b.Fatal(err)
	}
	renovate := recordedVersions(b, "renovate")
	openclaw := recordedVersions(b, "openclaw")
	cases := []struct {
		name, pkg string
		vs        []core.VersionRef
	}{
		{"none/is-number", "is-number", recordedVersions(b, "is-number")},
		{"none/6103", "is-number", renovate},
		{"openclaw/1", "openclaw", openclaw[len(openclaw)-1:]},
		{"openclaw/all", "openclaw", openclaw},
		{"renovate/all", "renovate", renovate},
	}
	b.Run("pk-select", func(b *testing.B) {
		latency(b, func() error {
			return db.Read(ctx, func(tx store.Tx) error {
				var modified int64
				return tx.QueryRow(`SELECT modified FROM osv_advisory WHERE ecosystem = 'npm' AND id = ?`, someID).Scan(&modified)
			})
		})
	})
	for _, c := range cases {
		b.Run(c.name, func(b *testing.B) {
			p := core.PackageRef{Ecosystem: core.NPM, Name: c.pkg}
			fs, err := src.Lookup(ctx, p, c.vs)
			if err != nil {
				b.Fatal(err)
			}
			states := map[core.DataState]int{}
			var findings int
			for _, vf := range fs.ByVersion {
				states[vf.State]++
				findings += len(vf.Findings)
			}
			b.Logf("%s: %d versions, states %v, %d findings in all", c.pkg, len(c.vs), states, findings)
			latency(b, func() error {
				_, err := src.Lookup(ctx, p, c.vs)
				return err
			})
		})
	}
}

// BenchmarkLoad bulk-loads the npm export that DECANT_OSV_ZIP names (default
// data/osv/npm-all.zip) into a new database, served from a local HTTP server, and reports how
// long each 250-record write transaction held the writer. one-row-commit, a write transaction
// that bumps the generation and nothing else, is the baseline: what a commit costs on this disk.
func BenchmarkLoad(b *testing.B) {
	zipPath := dataPath("DECANT_OSV_ZIP", filepath.Join("osv", "npm-all.zip"))
	if _, err := os.Stat(zipPath); err != nil {
		b.Skipf("no export: %v", err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/npm/all.zip" {
			http.NotFound(w, r)
			return
		}
		http.ServeFile(w, r, zipPath)
	}))
	b.Cleanup(srv.Close)
	b.Run("one-row-commit", func(b *testing.B) {
		db, src, _ := loadTarget(b, srv.URL)
		latency(b, func() error {
			return db.Write(context.Background(), func(tx store.Tx) error {
				_, err := tx.Exec(bumpGen, string(src.eco))
				return err
			})
		})
	})
	b.Run("load-250", func(b *testing.B) {
		var all []time.Duration
		var total time.Duration
		for b.Loop() {
			_, src, held := loadTarget(b, srv.URL)
			t0 := time.Now()
			res, err := src.Sync(context.Background())
			total += time.Since(t0)
			if err != nil {
				b.Fatal(err)
			}
			h := held()
			if len(h) != res.Commits {
				b.Fatalf("%d write transactions during the load, want the %d that Sync reported", len(h), res.Commits)
			}
			all = append(all, h[:len(h)-1]...)
		}
		slices.Sort(all)
		b.ReportMetric(float64(all[len(all)/2].Microseconds())/1000, "p50-ms")
		b.ReportMetric(float64(all[len(all)*95/100].Microseconds())/1000, "p95-ms")
		b.ReportMetric(float64(all[len(all)-1].Microseconds())/1000, "max-ms")
		b.ReportMetric(total.Seconds()/float64(b.N), "load-s")
	})
}

// loadTarget opens an empty database and a Source on it, and returns a function that hands
// back the held time of every write transaction since the Source was created.
func loadTarget(b *testing.B, base string) (*store.DB, *Source, func() []time.Duration) {
	var (
		mu   sync.Mutex
		held []time.Duration
		on   bool
	)
	ctx := context.Background()
	db, err := store.Open(ctx, store.Config{
		Path: filepath.Join(b.TempDir(), "load.db"),
		OnWrite: func(d time.Duration) {
			mu.Lock()
			defer mu.Unlock()
			if on {
				held = append(held, d)
			}
		},
	})
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { db.Close() })
	src, err := New(ctx, db, Config{Ecosystem: core.NPM, BaseURL: base, TempDir: b.TempDir()})
	if err != nil {
		b.Fatal(err)
	}
	mu.Lock()
	on = true
	mu.Unlock()
	return db, src, func() []time.Duration {
		mu.Lock()
		defer mu.Unlock()
		return slices.Clone(held)
	}
}
