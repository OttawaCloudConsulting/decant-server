// SPDX-License-Identifier: AGPL-3.0-or-later

package scan

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/OttawaCloudConsulting/decant-server/internal/core"
	"github.com/OttawaCloudConsulting/decant-server/internal/store"
)

func scanMetrics(t *testing.T, s *Source) map[string]any {
	t.Helper()
	var got map[string]any
	sample := s.Metrics(func(e core.Ecosystem) time.Duration {
		if e == core.Helm {
			return 2 * time.Hour
		}
		return time.Hour
	})
	check(t, json.Unmarshal([]byte(sample.String()), &got))
	return got
}

func TestQueueMetrics(t *testing.T) {
	ctx := t.Context()
	img, b := image(t, []byte("{}"))
	dir := t.TempDir()
	open := func() *Source {
		db, err := store.Open(ctx, store.Config{Path: filepath.Join(dir, "queue.db")})
		check(t, err)
		s, err := New(ctx, db, dir, b.fetch)
		check(t, err)
		return s
	}
	s := open()
	if got := scanMetrics(t, s); got["db_available"] != false || got["pending_jobs"] != 0.0 || got["oldest_wait_seconds"] != 0.0 {
		t.Fatalf("cold: %v", got)
	}
	check(t, s.Enqueue(ctx, img))
	m := metadata{UpdatedAt: time.Now().Add(-3 * time.Hour), NextUpdate: time.Now().Add(-time.Hour)}
	setDB(t, s, m)
	check(t, os.WriteFile(filepath.Join(dir, "db", "trivy.db"), []byte("fixture"), 0600))
	s.fetch = func(context.Context, Image, string, int64) (io.ReadCloser, error) {
		return nil, errors.New("offline")
	}
	if more, err := s.work(ctx); !more || err == nil {
		t.Fatalf("expected a failed attempt, got %t, %v", more, err)
	}
	got := scanMetrics(t, s)
	if got["db_available"] != true || got["db_expired"] != true || got["db_next_update_unix"] != float64(m.NextUpdate.Unix()) ||
		got["db_age_seconds"].(float64) < 10800 || got["failed_attempts"] != 1.0 || got["pending_jobs"] != 1.0 {
		t.Fatalf("retry: %v", got)
	}
	wait := got["oldest_wait_seconds"].(float64)
	check(t, s.db.Close())
	s = open()
	defer s.db.Close()
	check(t, s.Enqueue(ctx, img))
	take(t, s, m, "")
	got = scanMetrics(t, s)
	if got["pending_jobs"] != 1.0 || wait <= 0 || got["oldest_wait_seconds"].(float64) < wait {
		t.Fatalf("restart or duplicate pull reset wait %v: %v", wait, got)
	}
	expire(t, s)
	j := take(t, s, m, img.Digest)
	if got := scanMetrics(t, s); got["pending_jobs"] != 1.0 || got["oldest_wait_seconds"].(float64) < wait {
		t.Fatalf("claim: %v", got)
	}
	check(t, s.finish(ctx, j, nil, nil))
	check(t, s.Enqueue(ctx, img))
	got = scanMetrics(t, s)
	if got["pending_jobs"] != 0.0 || got["oldest_wait_seconds"] != 0.0 {
		t.Fatalf("completed: %v", got)
	}
	m.UpdatedAt = time.Now().Add(-90 * time.Minute)
	m.NextUpdate = time.Now().Add(time.Hour)
	m.DownloadedAt, _ = json.Marshal(time.Now().Add(-time.Minute))
	setDB(t, s, m)
	got = scanMetrics(t, s)
	limits := got["max_data_age_seconds"].(map[string]any)
	if got["db_expired"] != false || limits["oci"] != 3600.0 || limits["helm"] != 7200.0 ||
		got["pending_jobs"] != 1.0 || got["oldest_wait_seconds"].(float64) < 60 {
		t.Fatalf("waiting for refresh: %v", got)
	}
	take(t, s, m, img.Digest)
	if got := scanMetrics(t, s); got["pending_jobs"] != 1.0 || got["oldest_wait_seconds"].(float64) < 60 {
		t.Fatalf("claim reset refresh wait: %v", got)
	}
}

func TestMigratePendingScan(t *testing.T) {
	ctx := t.Context()
	schemaV1 := schema
	schemaV1.Migrations = schemaV1.Migrations[:1]
	db, err := store.Open(ctx, store.Config{Path: filepath.Join(t.TempDir(), "queue.db")})
	check(t, err)
	defer db.Close()
	check(t, db.Migrate(ctx, schemaV1))
	check(t, db.Write(ctx, func(tx store.Tx) error {
		_, err := tx.Exec(`INSERT INTO scan_image(digest,repo,name,manifest,ready_at)
			VALUES ('one','repo','private',x'',0), ('two','repo','private',x'',NULL)`)
		return err
	}))
	s, err := New(ctx, db, t.TempDir(), blobs{}.fetch)
	check(t, err)
	if got := scanMetrics(t, s); got["pending_jobs"] != 1.0 || got["oldest_wait_seconds"].(float64) > 10 {
		t.Fatalf("migration: %v", got)
	}
}
