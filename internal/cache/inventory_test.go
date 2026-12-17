// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build unix

package cache_test

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/OttawaCloudConsulting/decant-server/internal/cache"
	"github.com/OttawaCloudConsulting/decant-server/internal/core"
	"github.com/OttawaCloudConsulting/decant-server/internal/store"
)

func TestInventory(t *testing.T) {
	ctx := t.Context()
	path := filepath.Join(t.TempDir(), "cache ?#.db")
	db, err := store.Open(ctx, store.Config{Path: path})
	if err != nil {
		t.Fatal(err)
	}
	f := &fixture{fakeServer: newFakeServer(t), blobs: t.TempDir(), db: db}
	f.c = f.open(t, f.srv.URL, 0)
	for _, image := range []string{"team/one", "team/two"} {
		for _, body := range []string{"shared", image} {
			digest := imageSum(body)
			f.put(t, "v2/"+image+"/blobs/"+digest, "", []byte(body))
			if _, err := f.c.ImageBlob(ctx, repo, image, digest, int64(len(body))); err != nil {
				t.Fatal(err)
			}
		}
	}
	for _, body := range []string{"shared", "missing"} {
		f.put(t, body, "", []byte(body))
		if _, err := f.c.Source(repo, cache.DefaultBudget).Read(ctx, core.UpstreamRef{Path: body}); err != nil {
			t.Fatal(err)
		}
	}
	stats, err := f.c.Stats(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cache.Inventory(ctx, path, f.blobs); err == nil {
		t.Fatal("inventory accepted an open WAL database")
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}

	digest := func(body string) string { return strings.TrimPrefix(imageSum(body), "sha256:") }
	file := func(body string) string {
		d := digest(body)
		return filepath.Join(f.blobs, "sha256", d[:2], d)
	}
	if err := os.Remove(file("missing")); err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(file("team/one"), 2); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file("orphan"), []byte("orphan"), 0600); err != nil {
		t.Fatal(err)
	}
	partial := filepath.Join(f.blobs, "staging", "blob-123")
	if err := os.WriteFile(partial, []byte("partial"), 0600); err != nil {
		t.Fatal(err)
	}
	got, err := cache.Inventory(ctx, path, f.blobs)
	if err != nil {
		t.Fatal(err)
	}
	if got.CatalogBytes != stats.ReferencedBytes || got.CatalogBytes != 29 || got.ReferencedFiles != 3 || got.ReferencedBytes != 16 {
		t.Errorf("dashboard %d, inventory %+v", stats.ReferencedBytes, got)
	}
	if !slices.Equal(got.Missing, []cache.BlobSize{{Digest: digest("missing"), Bytes: 7}}) ||
		!slices.Equal(got.SizeMismatches, []cache.SizeMismatch{{BlobSize: cache.BlobSize{Digest: digest("team/one"), Bytes: 2}, CatalogBytes: 8}}) ||
		!slices.Equal(got.Orphans, []cache.BlobSize{{Digest: digest("orphan"), Bytes: 6}}) || got.ReclaimableBytes != 6 {
		t.Errorf("unexpected discrepancies: %+v", got)
	}
	if got.StagedFiles != 1 || got.StagedBytes != 7 || len(got.Unknown) != 0 {
		t.Errorf("other files: %+v", got.OtherFiles)
	}
	if data, err := os.ReadFile(partial); err != nil || string(data) != "partial" {
		t.Errorf("staged file after inventory = %q, %v", data, err)
	}
	if entries, err := os.ReadDir(filepath.Dir(path)); err != nil || len(entries) != 1 {
		t.Errorf("unexpected database side files: %v, %v", entries, err)
	}
}

func TestInventoryRejectsConflictingSizes(t *testing.T) {
	ctx := t.Context()
	path := filepath.Join(t.TempDir(), "cache.db")
	db, err := store.Open(ctx, store.Config{Path: path})
	if err != nil {
		t.Fatal(err)
	}
	c, err := cache.New(ctx, db, cache.Config{})
	if err != nil {
		t.Fatal(err)
	}
	for i, ref := range []string{"one", "two"} {
		if err := c.PinManifest(ctx, repo, core.UpstreamRef{Path: ref}, imageSum("manifest"), int64(8+i)); err != nil {
			t.Fatal(err)
		}
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := cache.Inventory(ctx, path, t.TempDir()); err == nil {
		t.Fatal("accepted conflicting sizes for the same digest")
	}
}
