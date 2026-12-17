// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build live

package cache_test

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/OttawaCloudConsulting/decant-server/internal/cache"
	"github.com/OttawaCloudConsulting/decant-server/internal/core"
	"github.com/OttawaCloudConsulting/decant-server/internal/store"
)

func localRegistry(t testing.TB, body []byte, digest string, images ...string) (string, *atomic.Int64) {
	t.Helper()
	var gets atomic.Int64
	mux := http.NewServeMux()
	for _, image := range images {
		mux.HandleFunc("GET /v2/"+image+"/blobs/"+digest, func(w http.ResponseWriter, r *http.Request) {
			gets.Add(1)
			w.Header().Set("Docker-Content-Digest", digest)
			w.Write(body)
		})
	}
	s := httptest.NewServer(mux)
	t.Cleanup(s.Close)
	return s.URL, &gets
}

func openImageCache(t testing.TB, dir, upstream string) *fixture {
	t.Helper()
	db, err := store.Open(t.Context(), store.Config{Path: filepath.Join(dir, "cache.db")})
	if err != nil {
		t.Fatal(err)
	}
	f := &fixture{blobs: filepath.Join(dir, "blobs"), db: db}
	f.c = f.open(t, upstream, 0)
	return f
}

func TestLiveImageCacheRestart(t *testing.T) {
	ctx := t.Context()
	const image, body = "team/app", "shared layer"
	digest, size := imageSum(body), int64(len(body))
	upstream, gets := localRegistry(t, []byte(body), digest, image)
	dir := t.TempDir()
	f := openImageCache(t, dir, upstream)
	if _, err := f.c.ImageBlob(ctx, repo, image, digest, size); err != nil {
		t.Fatal(err)
	}
	alice := core.Consumer{ID: "alice", Kind: core.ConsumerUser, Credential: "alice-token"}
	bob := core.Consumer{ID: "bob", Kind: core.ConsumerUser, Credential: "bob-token"}
	now := time.Now()
	until := now.Add(time.Minute)
	checkImageParents(t, f.c, repo, alice, image, digest, now)
	checkImageParents(t, f.c, repo, bob, image, digest, now)
	manifest := imageSum("team/app manifest")
	if err := f.c.AdmitImage(ctx, repo, alice, image, manifest, map[string]cache.ImageReference{digest: {Size: size}}, until); err != nil {
		t.Fatal(err)
	}
	if err := f.db.Close(); err != nil {
		t.Fatal(err)
	}

	if err := f.files.Close(); err != nil {
		t.Fatal(err)
	}
	f = openImageCache(t, dir, upstream)
	defer f.db.Close()
	checkImageParents(t, f.c, repo, alice, image, digest, until.Add(-1), cache.ImageParent{Manifest: manifest, Size: size, Cached: true})
	checkImageParents(t, f.c, repo, bob, image, digest, now)
	checkImageParents(t, f.c, repo, alice, image, digest, until)
	entry, err := f.c.ImageBlob(ctx, repo, image, digest, size)
	if err != nil {
		t.Fatal(err)
	}
	r, err := f.c.Open(ctx, entry)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	if got, err := io.ReadAll(r); err != nil || !bytes.Equal(got, []byte(body)) || gets.Load() != 1 {
		t.Fatalf("read %q after restart, err %v, %d GETs", got, err, gets.Load())
	}
}

// BenchmarkImageBlob starts each pair with an empty catalog and blob store.
func BenchmarkImageBlob(b *testing.B) {
	body := make([]byte, 4<<20)
	digest := imageSum(string(body))
	images := []string{"team/one", "team/two"}
	upstream, gets := localRegistry(b, body, digest, images...)
	b.SetBytes(int64(len(body)))
	var stored int64
	for b.Loop() {
		b.StopTimer()
		dir := b.TempDir()
		f := openImageCache(b, dir, upstream)
		b.StartTimer()
		for _, image := range images {
			if _, err := f.c.ImageBlob(b.Context(), repo, image, digest, int64(len(body))); err != nil {
				b.Fatal(err)
			}
		}
		b.StopTimer()
		for _, path := range f.blobFiles(b) {
			info, err := os.Stat(path)
			if err != nil {
				b.Fatal(err)
			}
			stored += info.Size()
		}
		if err := f.db.Close(); err != nil {
			b.Fatal(err)
		}
		if err := os.RemoveAll(dir); err != nil {
			b.Fatal(err)
		}
		b.StartTimer()
	}
	b.ReportMetric(float64(stored)/float64(b.N), "stored-B/op")
	b.ReportMetric(float64(gets.Load())/float64(b.N), "GETs/op")
}
