// SPDX-License-Identifier: AGPL-3.0-or-later

package osv

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/OttawaCloudConsulting/decant-server/internal/core"
	"github.com/OttawaCloudConsulting/decant-server/internal/findings"
	"github.com/OttawaCloudConsulting/decant-server/internal/store"
)

func TestOSVComposerSyncAndLookup(t *testing.T) {
	ctx := t.Context()
	now := time.Now().UTC().Truncate(time.Second)

	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	addRec := func(id string, rec map[string]any) {
		b, _ := json.Marshal(rec)
		fw, _ := zw.Create(id + ".json")
		fw.Write(b)
	}
	addRec("GHSA-q9p4-qfc8-fvpp", map[string]any{
		"id":       "GHSA-q9p4-qfc8-fvpp",
		"modified": now.Format(time.RFC3339),
		"summary":  "SQL injection in Medoo",
		"database_specific": map[string]string{
			"severity": "CRITICAL",
		},
		"affected": []any{map[string]any{
			"package": map[string]string{"ecosystem": "Packagist", "name": "catfan/medoo"},
			"ranges": []any{map[string]any{
				"type":   "ECOSYSTEM",
				"events": []map[string]string{{"introduced": "0"}, {"fixed": "1.7.5"}},
			}},
		}},
	})
	addRec("DRUPAL-CORE-2026-020", map[string]any{
		"id":       "DRUPAL-CORE-2026-020",
		"modified": now.Format(time.RFC3339),
		"summary":  "Drupal core advisory",
		"affected": []any{map[string]any{
			"package": map[string]string{"ecosystem": "Packagist", "name": "drupal/core"},
			"ranges": []any{map[string]any{
				"type":   "ECOSYSTEM",
				"events": []map[string]string{{"introduced": "12.0.0"}, {"fixed": "12.0.1"}},
			}},
		}},
	})
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/Packagist/all.zip":
			w.Write(buf.Bytes())
		case "/Packagist/modified_id.csv":
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)

	db, err := store.Open(ctx, store.Config{Path: filepath.Join(t.TempDir(), "osv-composer.db")})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })

	src, err := New(ctx, db, Config{
		Ecosystem: core.Composer,
		BaseURL:   srv.URL,
		Log:       slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := src.Sync(ctx); err != nil {
		t.Fatal(err)
	}

	// Leading-v Packagist version v1.7.4 matches fixed 1.7.5; v1.7.5 is clean; unparseable is Unparseable.
	res, err := src.Lookup(ctx, core.PackageRef{Ecosystem: core.Composer, Name: "catfan/medoo"}, []core.VersionRef{
		{Version: "v1.7.4"},
		{Version: "1.7.4"},
		{Version: "v1.7.5"},
		{Version: "not-a-version"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.ByVersion[0].State != core.Complete || len(res.ByVersion[0].Findings) != 1 || res.ByVersion[0].Findings[0].Severity != core.SeverityCritical {
		t.Errorf("v1.7.4 = %+v", res.ByVersion[0])
	}
	if res.ByVersion[1].State != core.Complete || len(res.ByVersion[1].Findings) != 1 {
		t.Errorf("1.7.4 = %+v", res.ByVersion[1])
	}
	if res.ByVersion[2].State != core.Complete || len(res.ByVersion[2].Findings) != 0 {
		t.Errorf("v1.7.5 = %+v", res.ByVersion[2])
	}
	if res.ByVersion[3].State != core.Unparseable {
		t.Errorf("not-a-version state = %v, want Unparseable", res.ByVersion[3].State)
	}

	// DRUPAL credit and Unrated severity.
	dres, err := src.Lookup(ctx, core.PackageRef{Ecosystem: core.Composer, Name: "drupal/core"}, []core.VersionRef{
		{Version: "12.0.0"},
		{Version: "12.0.1"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if dres.ByVersion[0].State != core.Complete || len(dres.ByVersion[0].Findings) != 1 {
		t.Fatalf("drupal/core 12.0.0 = %+v", dres.ByVersion[0])
	}
	f := dres.ByVersion[0].Findings[0]
	if f.Severity != core.SeverityUnrated {
		t.Errorf("drupal severity = %v, want Unrated", f.Severity)
	}
	credit := findings.OSVCredit(f.ID)
	if !strings.Contains(credit, "Drupal Advisory Database") || !strings.Contains(credit, "MIT") {
		t.Errorf("DRUPAL credit = %q", credit)
	}
	if dres.ByVersion[1].State != core.Complete || len(dres.ByVersion[1].Findings) != 0 {
		t.Errorf("drupal/core 12.0.1 = %+v, want clean", dres.ByVersion[1])
	}
}
