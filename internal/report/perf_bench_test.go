// SPDX-License-Identifier: AGPL-3.0-or-later

package report_test

import (
	"archive/zip"
	"bytes"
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

	"github.com/OttawaCloudConsulting/decant-server/internal/audit"
	"github.com/OttawaCloudConsulting/decant-server/internal/core"
	"github.com/OttawaCloudConsulting/decant-server/internal/findings"
	"github.com/OttawaCloudConsulting/decant-server/internal/findings/osv"
	"github.com/OttawaCloudConsulting/decant-server/internal/identity"
	"github.com/OttawaCloudConsulting/decant-server/internal/lockfile"
	"github.com/OttawaCloudConsulting/decant-server/internal/policy"
	"github.com/OttawaCloudConsulting/decant-server/internal/report"
	"github.com/OttawaCloudConsulting/decant-server/internal/store"
)

func BenchmarkPerfReport(b *testing.B) {
	ctx := context.Background()
	db, err := store.Open(ctx, store.Config{Path: filepath.Join(b.TempDir(), "report.db")})
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { db.Close() })
	rec, err := audit.New(ctx, db, audit.Config{})
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(rec.Close)

	// Seed OSV with 100 npm advisories.
	var zipBuf bytes.Buffer
	zw := zip.NewWriter(&zipBuf)
	t0 := time.Now().UTC().Truncate(time.Second)
	for i := range 100 {
		id := fmt.Sprintf("GHSA-rep-%04d", i+1)
		pkg := fmt.Sprintf("pkg-%03d", i)
		if i == 0 {
			pkg = "semver"
		}
		recBytes, _ := json.Marshal(map[string]any{
			"id":       id,
			"modified": t0.Format(time.RFC3339),
			"summary":  "advisory " + id,
			"aliases":  []string{},
			"affected": []any{map[string]any{
				"package": map[string]string{"ecosystem": "npm", "name": pkg},
				"ranges": []any{map[string]any{"type": "SEMVER", "events": []map[string]string{
					{"introduced": "1.0.0"}, {"fixed": "2.0.0"},
				}}},
			}},
			"database_specific": map[string]string{"severity": "HIGH"},
		})
		fw, _ := zw.Create(id + ".json")
		fw.Write(recBytes)
	}
	zw.Close()
	zipBytes := zipBuf.Bytes()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/npm/all.zip" {
			w.Write(zipBytes)
			return
		}
		http.NotFound(w, r)
	}))
	b.Cleanup(srv.Close)

	src, err := osv.New(ctx, db, osv.Config{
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

	repos := map[core.RepoID]core.Ecosystem{"npm-a": core.NPM}
	ids, err := identity.New(ctx, db, rec, identity.Config{Repos: []core.RepoID{"npm-a"}})
	if err != nil {
		b.Fatal(err)
	}
	if _, err := ids.CreateUser(ctx, identity.Actor{ID: "root"}, "dave", ""); err != nil {
		b.Fatal(err)
	}
	for i := range 20 {
		if _, err := ids.CreateAccount(ctx, identity.Actor{ID: "root"}, core.ConsumerID(fmt.Sprintf("ci-%02d", i))); err != nil {
			b.Fatal(err)
		}
	}
	pol, err := policy.New(ctx, db, rec, policy.Config{
		Repos:    repos,
		Findings: func(core.Ecosystem) findings.Source { return src },
	})
	if err != nil {
		b.Fatal(err)
	}
	views := report.New(db, ids, pol, repos)

	b.Run("Check/ci-load", func(b *testing.B) {
		raw, err := os.ReadFile(filepath.Join("..", "lockfile", "testdata", "ci-load.lock-v2.json"))
		if err != nil {
			b.Fatal(err)
		}
		lf, err := lockfile.Parse(lockfile.PackageLock, raw)
		if err != nil {
			b.Fatal(err)
		}
		b.ResetTimer()
		for b.Loop() {
			if _, err := views.Check(ctx, "dave", lf, []core.RepoID{"npm-a"}); err != nil {
				b.Fatal(err)
			}
		}
	})

	b.Run("DryRun/20x50", func(b *testing.B) {
		// Seed 20 consumers x 50 packages = 1,000 consumer-packages into audit_pulled.
		day := time.Now().UTC().Add(-time.Hour)
		for ci := range 20 {
			c := core.Consumer{ID: core.ConsumerID(fmt.Sprintf("ci-%02d", ci)), Kind: core.ConsumerService, Credential: core.CredentialID(fmt.Sprintf("tok-%02d", ci))}
			for pi := range 50 {
				pkg := fmt.Sprintf("pkg-%03d", pi)
				if pi == 0 {
					pkg = "semver"
				}
				ev := audit.Event{
					ID: audit.NewEventID(), At: day, Kind: audit.ArtifactServed, Repo: "npm-a",
					Consumer: c, Package: core.PackageRef{Ecosystem: core.NPM, Name: pkg}, Version: "1.5.0",
					Decision: audit.DecisionFacts{Effect: core.EffectAllow, Enforced: true, Basis: core.ByBaseline, Reason: "no_findings"},
				}
				if _, err := rec.Record(ctx, ev); err != nil {
					b.Fatal(err)
				}
			}
		}
		r := core.Rule{
			Target: core.Target{Ecosystem: core.NPM, Name: core.NameMatch{Kind: core.NameExact, Value: "semver"}, Versions: core.VersionSet{All: true}},
			Scope:  core.Scope{Kind: core.ScopeEveryone},
			Action: core.Block,
		}
		prop, err := pol.Propose(identity.Actor{ID: "an1"}, &r, "")
		if err != nil {
			b.Fatal(err)
		}
		at := time.Now().UTC()
		b.ResetTimer()
		for b.Loop() {
			run, err := views.DryRun(ctx, prop, at)
			if err != nil {
				b.Fatal(err)
			}
			if run.Decided != 1000 {
				b.Fatalf("decided %d, want 1000", run.Decided)
			}
		}
	})
}
