// SPDX-License-Identifier: AGPL-3.0-or-later

package gateway_test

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
	"net/url"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/OttawaCloudConsulting/decant-server/internal/adapter/npm"
	"github.com/OttawaCloudConsulting/decant-server/internal/audit"
	"github.com/OttawaCloudConsulting/decant-server/internal/cache"
	"github.com/OttawaCloudConsulting/decant-server/internal/cache/blob/fs"
	"github.com/OttawaCloudConsulting/decant-server/internal/core"
	"github.com/OttawaCloudConsulting/decant-server/internal/findings"
	"github.com/OttawaCloudConsulting/decant-server/internal/findings/osv"
	"github.com/OttawaCloudConsulting/decant-server/internal/gateway"
	"github.com/OttawaCloudConsulting/decant-server/internal/identity"
	"github.com/OttawaCloudConsulting/decant-server/internal/policy"
	"github.com/OttawaCloudConsulting/decant-server/internal/ratelimit"
	"github.com/OttawaCloudConsulting/decant-server/internal/store"
)

func BenchmarkPerfGateway(b *testing.B) {
	ctx := context.Background()
	dir := b.TempDir()
	db, err := store.Open(ctx, store.Config{Path: filepath.Join(dir, "gw.db")})
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { db.Close() })
	rec, err := audit.New(ctx, db, audit.Config{})
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(rec.Close)

	// Build a 1,000-version npm packument.
	var pbuf bytes.Buffer
	pbuf.WriteString(`{"name":"renovate","dist-tags":{"latest":"39.4.4"},"versions":{`)
	var tbuf bytes.Buffer
	tbuf.WriteString(`"time":{"created":"2020-01-01T00:00:00.000Z"`)
	first := true
	for maj := 0; maj < 40; maj++ {
		for min := 0; min < 5; min++ {
			for pat := 0; pat < 5; pat++ {
				v := fmt.Sprintf("%d.%d.%d", maj, min, pat)
				if !first {
					pbuf.WriteByte(',')
				}
				first = false
				fmt.Fprintf(&pbuf, `"%s":{"name":"renovate","version":"%s","description":"Benchmark package","dependencies":{"semver":"^7.0.0"},"dist":{"shasum":"0123456789abcdef0123456789abcdef01234567","integrity":"sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==","tarball":"https://registry.npmjs.org/renovate/-/renovate-%s.tgz"}}`, v, v, v)
				fmt.Fprintf(&tbuf, `,"%s":"2025-01-01T00:00:00.000Z"`, v)
			}
		}
	}
	pbuf.WriteString(`},`)
	pbuf.Write(tbuf.Bytes())
	pbuf.WriteString(`}}`)
	packument := pbuf.Bytes()

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("ETag", `"v1"`)
		w.Write(packument)
	}))
	b.Cleanup(upstream.Close)

	// Seed OSV with the 50 renovate ranges as MODERATE advisories (warn).
	raw, err := os.ReadFile(filepath.Join("..", "vercmp", "testdata", "renovate-ranges.json"))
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
		id := fmt.Sprintf("GHSA-gw-%04d", i+1)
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
		recBytes, _ := json.Marshal(map[string]any{
			"id": id, "modified": now.Format(time.RFC3339), "summary": "warn " + id, "aliases": []string{},
			"affected": []any{map[string]any{
				"package":  map[string]string{"ecosystem": "npm", "name": "renovate"},
				"ranges":   []any{map[string]any{"type": "SEMVER", "events": events}},
				"versions": set.Exact,
			}},
			"database_specific": map[string]string{"severity": "MODERATE"},
		})
		fw, _ := zw.Create(id + ".json")
		fw.Write(recBytes)
	}
	zw.Close()
	osvZip := zipBuf.Bytes()
	osvSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/npm/all.zip" {
			w.Write(osvZip)
			return
		}
		http.NotFound(w, r)
	}))
	b.Cleanup(osvSrv.Close)

	osvSrc, err := osv.New(ctx, db, osv.Config{
		Ecosystem:  core.NPM,
		BaseURL:    osvSrv.URL,
		MaxDataAge: func(core.Ecosystem) time.Duration { return 1000 * time.Hour },
		Log:        slog.New(slog.DiscardHandler),
	})
	if err != nil {
		b.Fatal(err)
	}
	if _, err := osvSrc.Sync(ctx); err != nil {
		b.Fatal(err)
	}

	ids, err := identity.New(ctx, db, rec, identity.Config{Repos: []core.RepoID{"npm-public"}})
	if err != nil {
		b.Fatal(err)
	}
	if _, err := ids.CreateAccount(ctx, identity.Actor{ID: "root"}, "ci-a"); err != nil {
		b.Fatal(err)
	}
	_, secret, err := ids.CreateToken(ctx, identity.Actor{ID: "root"}, "ci-a", []core.RepoID{"npm-public"})
	if err != nil {
		b.Fatal(err)
	}
	pol, err := policy.New(ctx, db, rec, policy.Config{
		Repos:    map[core.RepoID]core.Ecosystem{"npm-public": core.NPM},
		Findings: func(core.Ecosystem) findings.Source { return osvSrc },
	})
	if err != nil {
		b.Fatal(err)
	}
	blobs, err := fs.New(filepath.Join(dir, "blobs"))
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { blobs.Close() })
	upURL, _ := url.Parse(upstream.URL)
	c, err := cache.New(ctx, db, cache.Config{
		Repos: []cache.Repo{{ID: "npm-public", Upstream: upURL}},
		Blobs: blobs,
		TTL:   time.Hour,
	})
	if err != nil {
		b.Fatal(err)
	}
	lim, err := ratelimit.New(ratelimit.Config{
		Consumer: ratelimit.Rate{Burst: 1_000_000_000, PerSecond: 1_000_000_000},
		Source:   ratelimit.Rate{Burst: 1_000_000_000, PerSecond: 1_000_000_000},
	})
	if err != nil {
		b.Fatal(err)
	}
	oldLog := slog.Default()
	slog.SetDefault(slog.New(slog.DiscardHandler))
	b.Cleanup(func() { slog.SetDefault(oldLog) })
	gw := gateway.New([]gateway.Repo{{ID: "npm-public", Adapter: npm.Adapter{}}}, ids, pol, c, rec, lim, "", nil)

	// Warm the cache.
	warm := httptest.NewRequest(http.MethodGet, "http://decant.example/npm-public/renovate", nil)
	warm.RemoteAddr = "192.0.2.1:12345"
	warm.Header.Set("Authorization", "Bearer "+secret)
	warm.Header.Set("Accept", "application/json")
	wrec := httptest.NewRecorder()
	gw.ServeHTTP(wrec, warm)
	if wrec.Code != http.StatusOK {
		b.Fatalf("warm status %d: %s", wrec.Code, wrec.Body.String())
	}

	b.Run("Metadata/npm_1000v_ranges50", func(b *testing.B) {
		b.SetBytes(int64(len(packument)))
		for b.Loop() {
			req := httptest.NewRequest(http.MethodGet, "http://decant.example/npm-public/renovate", nil)
			req.RemoteAddr = "192.0.2.1:12345"
			req.Header.Set("Authorization", "Bearer "+secret)
			req.Header.Set("Accept", "application/json")
			rr := httptest.NewRecorder()
			gw.ServeHTTP(rr, req)
			if rr.Code != http.StatusOK {
				b.Fatalf("status %d", rr.Code)
			}
		}
	})
}
