// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build live

package cache_test

import (
	"context"
	"crypto/sha256"
	"crypto/sha512"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/OttawaCloudConsulting/decant-server/cmd/fakeupstream/upstream"
	"github.com/OttawaCloudConsulting/decant-server/internal/adapter"
	"github.com/OttawaCloudConsulting/decant-server/internal/cache"
	"github.com/OttawaCloudConsulting/decant-server/internal/core"
	"github.com/OttawaCloudConsulting/decant-server/internal/store/storetest"
)

// BenchmarkFill times Fill of one tarball from fakeupstream serving it from disk. impl=get, a
// plain GET to io.Discard, is the baseline. impl=get-256k is the same GET through Fill's copy
// buffer, and the impl=get+... variants add Fill's costs one at a time, in the order Fill pays
// them, so the gap between neighbours names what each step costs: both hashes (SHA-512 to verify,
// SHA-256 to name the blob), the staging write, then fsync or F_FULLFSYNC with the rename. Every
// Fill uses a new key, so none is a catalog hit.
//
// DECANT_FILL_DIR is a directory that fakeupstream -record filled, and DECANT_FILL_PATH the
// tarball's path below the registry, such as next/-/next-16.5.1.tgz. With DECANT_FILL_PROXY set
// to a registry URL, fakeupstream proxies to it instead of serving the file.
func BenchmarkFill(b *testing.B) {
	dir, path := os.Getenv("DECANT_FILL_DIR"), os.Getenv("DECANT_FILL_PATH")
	if dir == "" || path == "" {
		b.Skip("set DECANT_FILL_DIR and DECANT_FILL_PATH")
	}
	body, err := os.ReadFile(upstream.File(dir, httpGet(path)))
	if err != nil {
		b.Fatal(err)
	}
	sum := sha512.Sum512(body)
	source := []string{"-dir", dir}
	if proxy := os.Getenv("DECANT_FILL_PROXY"); proxy != "" {
		source = []string{"-proxy", proxy}
	}
	fake := startFakeUpstream(b, buildFakeUpstream(b), source...)
	target := fake.url + "/" + path
	staging := b.TempDir()

	b.Run("impl=get", func(b *testing.B) {
		b.SetBytes(int64(len(body)))
		for b.Loop() {
			get(b, target, io.Discard)
		}
	})
	b.Run("impl=get-256k", func(b *testing.B) {
		b.SetBytes(int64(len(body)))
		for b.Loop() {
			get(b, target, struct{ io.Writer }{io.Discard})
		}
	})
	b.Run("impl=get+hash", func(b *testing.B) {
		b.SetBytes(int64(len(body)))
		for b.Loop() {
			get(b, target, io.MultiWriter(sha512.New(), sha256.New()))
		}
	})
	for _, sync := range []string{"none", "fsync", "fullfsync"} {
		b.Run("impl=get+hash+write+"+sync, func(b *testing.B) {
			b.SetBytes(int64(len(body)))
			for b.Loop() {
				f, err := os.CreateTemp(staging, "blob-")
				if err != nil {
					b.Fatal(err)
				}
				get(b, target, io.MultiWriter(f, sha512.New(), sha256.New()))
				switch sync {
				case "fsync":
					err = syscall.Fsync(int(f.Fd()))
				case "fullfsync":
					err = f.Sync()
				}
				if err != nil {
					b.Fatal(err)
				}
				f.Close()
				if err := os.Rename(f.Name(), filepath.Join(staging, "final")); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
	for _, tc := range []struct {
		impl, upstream, listed string
		origins                map[string]*url.URL
	}{
		{"fill", fake.url, path, nil},
		{"fill-origin", registry, registry + path, map[string]*url.URL{registry: parseURL(b, fake.url)}},
	} {
		b.Run("impl="+tc.impl, func(b *testing.B) {
			b.SetBytes(int64(len(body)))
			f := &fixture{blobs: b.TempDir(), db: storetest.Open(b, 5*time.Second)}
			c := f.openConfig(b, cache.Config{Repos: []cache.Repo{{ID: repo, Upstream: parseURL(b, tc.upstream), ArtifactOrigins: tc.origins}}})
			at := adapter.Located{
				Version:   core.VersionRef{Version: "bench"},
				Source:    core.UpstreamRef{Path: tc.listed},
				Integrity: core.Integrity{Algorithm: core.SHA512, Digest: sum[:]},
			}
			i := 0
			for b.Loop() {
				i++
				if _, err := c.Fill(context.Background(), repo, core.ArtifactKey(fmt.Sprintf("%s#%d", path, i)), at); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func httpGet(path string) *http.Request {
	r, _ := http.NewRequest(http.MethodGet, "/"+path, nil)
	return r
}

// get copies the body to w the way Fill does, unless w is io.Discard, which reads through its
// own 8 KiB buffers as a plain io.Copy would.
func get(b *testing.B, url string, w io.Writer) {
	resp, err := http.Get(url)
	if err != nil {
		b.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		b.Fatal(resp.Status)
	}
	if _, err := io.CopyBuffer(w, resp.Body, make([]byte, 256<<10)); err != nil {
		b.Fatal(err)
	}
}
