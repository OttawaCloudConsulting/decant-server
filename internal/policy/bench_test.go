// SPDX-License-Identifier: AGPL-3.0-or-later

package policy

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/OttawaCloudConsulting/decant-server/internal/audit"
	"github.com/OttawaCloudConsulting/decant-server/internal/core"
	"github.com/OttawaCloudConsulting/decant-server/internal/findings"
	"github.com/OttawaCloudConsulting/decant-server/internal/findings/osv"
	"github.com/OttawaCloudConsulting/decant-server/internal/store"
)

// dataPath reads a path from env, or falls back to a file in the repository's ignored data
// directory.
func dataPath(env, fallback string) string {
	if p := os.Getenv(env); p != "" {
		return p
	}
	return filepath.Join("..", "..", "data", fallback)
}

// BenchmarkDecide compares Decide with Lookup alone, its baseline, for the 6,103 versions of the
// full renovate packument (DECANT_RENOVATE_PACKUMENT, default data/npm/full/renovate.json). It
// runs on a copy of the database that the P5 live sync wrote (DECANT_OSV_DB, default
// data/osv/live.db), and seeds the 50 ranges of the P3 benchmark into it as 50 advisories for
// decant-bench-ranges, through an osv poll of a local export.
//
//   - none: is-number, which has no advisories and no rules. This is Decide's fast path.
//   - ranges50: the 50 seeded advisories and no rules.
//   - exact50: decant-bench-exact, which has no advisories and one block rule that lists 50 of
//     the versions as exact versions.
//   - renovate+rules: renovate's own advisories, one block rule over a range, and one block rule
//     that lists the same 50 exact versions.
//
// Each case runs lookup and then decide, so -count alternates baseline and change.
func BenchmarkDecide(b *testing.B) {
	ctx := context.Background()
	db := liveCopy(b)
	versions := renovateVersions(b)
	src := seedRanges(b, db)
	rec, err := audit.New(ctx, db, audit.Config{})
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(rec.Close)
	pol, err := New(ctx, db, rec, Config{
		Repos:    map[core.RepoID]core.Ecosystem{"npm-public": core.NPM},
		Findings: func(core.Ecosystem) findings.Source { return src },
	})
	if err != nil {
		b.Fatal(err)
	}
	_, err = pol.PutRule(ctx, admin, rule(core.Block, exact("renovate"),
		core.VersionSet{Ranges: []core.VersionRange{{Introduced: "40.0.0", Fixed: "41.0.0"}}}, everyone))
	if err != nil {
		b.Fatal(err)
	}
	var fifty []string
	for i := range 50 {
		fifty = append(fifty, versions[i*len(versions)/50].Version)
	}
	for _, name := range []string{"renovate", "decant-bench-exact"} {
		if _, err := pol.PutRule(ctx, admin, rule(core.Block, exact(name), core.VersionSet{Exact: fifty}, everyone)); err != nil {
			b.Fatal(err)
		}
	}

	for _, name := range []string{"is-number", "decant-bench-ranges", "decant-bench-exact", "renovate"} {
		p := core.PackageRef{Ecosystem: core.NPM, Name: name}
		q := Query{Consumer: ciA, Repo: "npm-public", Package: p, Versions: versions}
		pd, err := pol.Decide(ctx, q)
		if err != nil {
			b.Fatal(err)
		}
		outcomes := map[string]int{}
		for _, d := range pd.Decisions {
			outcomes[effectNames[d.Effect]+"/"+basisNames[d.Basis]+"/"+stateNames[d.Data]]++
		}
		b.Logf("%s: %d versions, %v", name, len(versions), outcomes)

		label := map[string]string{"is-number": "none", "decant-bench-ranges": "ranges50", "decant-bench-exact": "exact50", "renovate": "renovate+rules"}[name]
		b.Run(label+"/lookup", func(b *testing.B) {
			latency(b, func() error {
				_, err := src.Lookup(ctx, p, versions)
				return err
			})
		})
		b.Run(label+"/decide", func(b *testing.B) {
			latency(b, func() error {
				_, err := pol.Decide(ctx, q)
				return err
			})
		})
	}
}

// BenchmarkDecideExceptions is the limiter of P52's perf box: Decide for ci-a over renovate's
// 6,103 versions (DECANT_RENOVATE_PACKUMENT), with no findings, under no rule and under 333
// approved exceptions for renovate, each for another person, whose scope never matches ci-a.
func BenchmarkDecideExceptions(b *testing.B) {
	ctx := context.Background()
	versions := renovateVersions(b)
	q := Query{Consumer: ciA, Repo: "npm-a", Package: core.PackageRef{Ecosystem: core.NPM, Name: "renovate"}, Versions: versions}
	for _, n := range []int{0, 333} {
		s, _, _ := newService(b, fakeFindings{})
		for i := range n {
			person := core.Consumer{ID: core.ConsumerID(fmt.Sprintf("bench-%04d", i)), Kind: core.ConsumerUser}
			x, err := s.RequestException(ctx, person, ExceptionRequest{Repo: "npm-a", Package: "renovate",
				Versions: []string{fmt.Sprintf("0.0.%d", i)}, Reason: "bench", ExpiresIn: MaxExceptionLife})
			if err != nil {
				b.Fatal(err)
			}
			if _, err := s.ApproveException(ctx, admin, x.ID, 0, ""); err != nil {
				b.Fatal(err)
			}
		}
		b.Run(fmt.Sprintf("exceptions=%d", n), func(b *testing.B) {
			latency(b, func() error {
				_, err := s.Decide(ctx, q)
				return err
			})
		})
	}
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

func liveCopy(b *testing.B) *store.DB {
	path := dataPath("DECANT_OSV_DB", filepath.Join("osv", "live.db"))
	in, err := os.Open(path)
	if err != nil {
		b.Skipf("no synced database: %v", err)
	}
	defer in.Close()
	copyPath := filepath.Join(b.TempDir(), "live.db")
	out, err := os.Create(copyPath)
	if err != nil {
		b.Fatal(err)
	}
	if _, err := io.Copy(out, in); err != nil {
		b.Fatal(err)
	}
	if err := out.Close(); err != nil {
		b.Fatal(err)
	}
	db, err := store.Open(context.Background(), store.Config{Path: copyPath})
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { db.Close() })
	return db
}

func renovateVersions(b *testing.B) []core.VersionRef {
	raw, err := os.ReadFile(dataPath("DECANT_RENOVATE_PACKUMENT", filepath.Join("npm", "full", "renovate.json")))
	if err != nil {
		b.Skipf("renovate packument not recorded: %v. Run: go run ./scripts/record-npm-fixtures renovate", err)
	}
	var doc struct {
		Versions map[string]json.RawMessage `json:"versions"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		b.Fatal(err)
	}
	var vs []core.VersionRef
	for _, v := range slices.Sorted(func(yield func(string) bool) {
		for v := range doc.Versions {
			if !yield(v) {
				return
			}
		}
	}) {
		vs = append(vs, core.VersionRef{Version: v})
	}
	return vs
}

// seedRanges serves the 50 ranges of internal/vercmp/testdata/renovate-ranges.json as changed
// OSV records, one advisory each, and polls them into db.
func seedRanges(b *testing.B, db *store.DB) *osv.Source {
	raw, err := os.ReadFile(filepath.Join("..", "vercmp", "testdata", "renovate-ranges.json"))
	if err != nil {
		b.Fatal(err)
	}
	var sets []core.VersionSet
	if err := json.Unmarshal(raw, &sets); err != nil {
		b.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	records := map[string][]byte{}
	var csv strings.Builder
	for i, set := range sets {
		id := fmt.Sprintf("DECANT-BENCH-%04d", i+1)
		modified := now.Add(-time.Duration(i) * time.Second).Format(time.RFC3339)
		var events []map[string]string
		for _, r := range set.Ranges {
			events = append(events, map[string]string{"introduced": cmpOr(r.Introduced, "0")})
			switch {
			case r.Fixed != "":
				events = append(events, map[string]string{"fixed": r.Fixed})
			case r.LastAffected != "":
				events = append(events, map[string]string{"last_affected": r.LastAffected})
			}
		}
		rec, err := json.Marshal(map[string]any{
			"id": id, "modified": modified, "summary": "P3 benchmark range " + id,
			"affected": []any{map[string]any{
				"package":  map[string]string{"ecosystem": "npm", "name": "decant-bench-ranges"},
				"ranges":   []any{map[string]any{"type": "SEMVER", "events": events}},
				"versions": set.Exact,
			}},
			"database_specific": map[string]string{"severity": "MODERATE"},
		})
		if err != nil {
			b.Fatal(err)
		}
		records["/npm/"+id+".json"] = rec
		fmt.Fprintf(&csv, "%s,%s\n", modified, id)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/npm/modified_id.csv" {
			io.WriteString(w, csv.String())
			return
		}
		rec, ok := records[r.URL.Path]
		if !ok {
			http.NotFound(w, r)
			return
		}
		w.Write(rec)
	}))
	b.Cleanup(srv.Close)
	src, err := osv.New(context.Background(), db, osv.Config{
		Ecosystem:  core.NPM,
		BaseURL:    srv.URL,
		MaxDataAge: func(core.Ecosystem) time.Duration { return 1000 * time.Hour },
		Log:        slog.New(slog.DiscardHandler),
	})
	if err != nil {
		b.Fatal(err)
	}
	res, err := src.Sync(context.Background())
	if err != nil {
		b.Fatal(err)
	}
	if res.Bulk || res.Fetched != len(sets) {
		b.Fatalf("seeding fetched %d records (bulk %v), want a poll of %d", res.Fetched, res.Bulk, len(sets))
	}
	return src
}
