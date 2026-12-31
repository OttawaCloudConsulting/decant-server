// SPDX-License-Identifier: AGPL-3.0-or-later

package cache_test

import (
	"bytes"
	"crypto/sha256"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync/atomic"
	"testing"
	"time"

	"github.com/OttawaCloudConsulting/decant-server/internal/cache"
	blobfs "github.com/OttawaCloudConsulting/decant-server/internal/cache/blob/fs"
	"github.com/OttawaCloudConsulting/decant-server/internal/core"
	"github.com/OttawaCloudConsulting/decant-server/internal/store/storetest"
)

func TestFetchMetadataStreamAndOpenRange(t *testing.T) {
	var body atomic.Pointer[[]byte]
	var etag atomic.Pointer[string]
	v1 := []byte("created_at: 2026-12-30T00:00:00Z\n---\nrexml 3.4.1 abc\n")
	v2 := append(append([]byte{}, v1...), []byte("ffi 1.17.4 def\n")...)
	e1, e2 := `"v1"`, `"v2"`
	body.Store(&v1)
	etag.Store(&e1)

	var hits atomic.Int64
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		curTag := *etag.Load()
		if r.Header.Get("If-None-Match") == curTag {
			w.Header().Set("ETag", curTag)
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("ETag", curTag)
		w.Write(*body.Load())
	}))
	defer up.Close()

	db := storetest.Open(t, 2*time.Second)
	blobs, err := blobfs.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer blobs.Close()

	u, _ := url.Parse(up.URL)
	c, err := cache.New(t.Context(), db, cache.Config{
		Repos: []cache.Repo{{ID: "rubygems", Upstream: u}},
		Blobs: blobs,
		TTL:   50 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}

	ref := core.UpstreamRef{Path: "versions"}
	doc, err := c.FetchMetadataStream(t.Context(), "rubygems", ref, cache.DefaultBudget)
	if err != nil {
		t.Fatal(err)
	}
	if doc.Size != int64(len(v1)) || doc.Digest != sha256.Sum256(v1) || doc.Gen != 1 {
		t.Fatalf("unexpected stream metadata: size=%d gen=%d", doc.Size, doc.Gen)
	}
	if hits.Load() != 1 {
		t.Fatalf("upstream hits = %d, want 1", hits.Load())
	}

	// Within TTL, second fetch does not contact upstream.
	doc2, err := c.FetchMetadataStream(t.Context(), "rubygems", ref, cache.DefaultBudget)
	if err != nil {
		t.Fatal(err)
	}
	if hits.Load() != 1 || doc2.Digest != doc.Digest {
		t.Fatalf("expected warm hit without upstream request: hits=%d", hits.Load())
	}

	// Stream partial range from blob store.
	rc, err := c.OpenMetadataRange(t.Context(), doc, 10, 12)
	if err != nil {
		t.Fatal(err)
	}
	part, err := io.ReadAll(rc)
	rc.Close()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(part, v1[10:22]) {
		t.Errorf("range [10,22) = %q, want %q", part, v1[10:22])
	}

	// Wait for TTL expiry, confirm 304 revalidation keeps same gen & digest.
	time.Sleep(60 * time.Millisecond)
	doc3, err := c.FetchMetadataStream(t.Context(), "rubygems", ref, cache.DefaultBudget)
	if err != nil {
		t.Fatal(err)
	}
	if hits.Load() != 2 || doc3.Gen != 1 || doc3.Digest != doc.Digest {
		t.Fatalf("304 revalidation mismatch: hits=%d gen=%d", hits.Load(), doc3.Gen)
	}

	// Grow upstream file, wait for TTL expiry, confirm new size & digest & gen=2, and range read of tail.
	body.Store(&v2)
	etag.Store(&e2)
	time.Sleep(60 * time.Millisecond)
	doc4, err := c.FetchMetadataStream(t.Context(), "rubygems", ref, cache.DefaultBudget)
	if err != nil {
		t.Fatal(err)
	}
	if doc4.Size != int64(len(v2)) || doc4.Digest != sha256.Sum256(v2) || doc4.Gen != 2 {
		t.Fatalf("grown stream mismatch: size=%d gen=%d", doc4.Size, doc4.Gen)
	}
	tailStart := int64(len(v1) - 1)
	rc, err = c.OpenMetadataRange(t.Context(), doc4, tailStart, doc4.Size-tailStart)
	if err != nil {
		t.Fatal(err)
	}
	tail, err := io.ReadAll(rc)
	rc.Close()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(tail, v2[tailStart:]) {
		t.Errorf("tail = %q, want %q", tail, v2[tailStart:])
	}
}
