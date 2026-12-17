// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build live

package scan

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/OttawaCloudConsulting/decant-server/internal/core"
	"github.com/OttawaCloudConsulting/decant-server/internal/store"
)

func nodeImage(t *testing.T, name string) (Image, blobs) {
	t.Helper()
	var layer bytes.Buffer
	w := tar.NewWriter(&layer)
	pkg := fmt.Sprintf(`{"name":%q,"version":"4.17.10"}`, name)
	check(t, w.WriteHeader(&tar.Header{Name: "app/node_modules/" + name + "/package.json", Size: int64(len(pkg)), Mode: 0644}))
	_, err := io.WriteString(w, pkg)
	check(t, err)
	check(t, w.Close())
	cfg := fmt.Sprintf(`{"architecture":"amd64","os":"linux","rootfs":{"type":"layers","diff_ids":[%q]}}`, digest(layer.Bytes()))
	return image(t, []byte(cfg), layer.Bytes())
}

// Compare with the unconverted CLI report, including the count of repeated IDs.
func direct(t *testing.T, s *Source, img Image) []string {
	t.Helper()
	dir := t.TempDir()
	_, err := s.layout(t.Context(), dir, img)
	check(t, err)
	cmd := exec.CommandContext(t.Context(), "trivy", "image", "--cache-dir", s.cacheDir, "--cache-backend", "memory",
		"--offline-scan", "--skip-db-update", "--skip-java-db-update", "--skip-version-check", "--disable-telemetry",
		"--scanners", "vuln", "--ignorefile=", "--list-all-pkgs=false", "--format", "json", "--input", dir)
	cmd.Stderr = os.Stderr
	start := time.Now()
	data, err := cmd.Output()
	check(t, err)
	t.Logf("direct %v", time.Since(start))
	var report struct {
		Results []struct {
			Vulnerabilities []struct{ VulnerabilityID string }
		}
	}
	check(t, json.Unmarshal(data, &report))
	var ids []string
	for _, r := range report.Results {
		for _, v := range r.Vulnerabilities {
			ids = append(ids, v.VulnerabilityID)
		}
	}
	slices.Sort(ids)
	return ids
}

func startWorker(t *testing.T, s *Source) func() {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() {
		defer close(done)
		s.Run(ctx)
	}()
	stop := func() {
		cancel()
		<-done
	}
	t.Cleanup(stop)
	return stop
}

// DECANT_TRIVY_CACHE=/path/to/cache go test -tags live -run TestLiveTrivy -v ./internal/findings/scan
func TestLiveTrivy(t *testing.T) {
	cache := os.Getenv("DECANT_TRIVY_CACHE")
	if cache == "" {
		t.Skip("set DECANT_TRIVY_CACHE to a populated Trivy cache")
	}
	for _, name := range []string{"decant-fixture-clean", "lodash"} {
		t.Run(name, func(t *testing.T) {
			img, b := nodeImage(t, name)
			ctx := t.Context()
			cfg := store.Config{Path: filepath.Join(t.TempDir(), "decant.db")}
			db, err := store.Open(ctx, cfg)
			check(t, err)
			s, err := New(ctx, db, cache, b.fetch)
			check(t, err)
			meta, err := s.metadata()
			check(t, err)
			t.Logf("image %s, DB %s", img.Digest, meta.UpdatedAt)
			want := direct(t, s, img)
			if (len(want) > 0) != (name == "lodash") {
				t.Fatalf("unexpected direct results: %v", want)
			}
			// Stop in the middle of the first blob fetch. Reopen the file
			// and let a new worker recover without another Enqueue.
			blocked := make(chan struct{})
			s.fetch = func(ctx context.Context, _ Image, _ string, _ int64) (io.ReadCloser, error) {
				close(blocked)
				<-ctx.Done()
				return nil, ctx.Err()
			}
			stop := startWorker(t, s)
			check(t, s.Enqueue(ctx, img))
			select {
			case <-blocked:
			case <-time.After(5 * time.Second):
				t.Fatal("worker never fetched image")
			}
			if fs := lookup(t, s, img.Digest); fs.ByVersion[0].State != core.Pending {
				t.Fatal("unscanned image reported complete")
			}
			stop()
			check(t, db.Close())
			db, err = store.Open(ctx, cfg)
			check(t, err)
			t.Cleanup(func() { check(t, db.Close()) })
			firstFetch := make(chan time.Time, 1)
			s, err = New(ctx, db, cache, func(ctx context.Context, img Image, key string, size int64) (io.ReadCloser, error) {
				select {
				case firstFetch <- time.Now():
				default:
				}
				return b.fetch(ctx, img, key, size)
			})
			check(t, err)
			start := time.Now()
			startWorker(t, s)
			for {
				fs := lookup(t, s, img.Digest)
				result := fs.ByVersion[0]
				if result.State == core.Complete || result.State == core.Stale {
					if fs.Gen != 1 || !fs.AsOf.Equal(meta.UpdatedAt) || (result.State == core.Complete) != time.Now().Before(meta.NextUpdate) {
						t.Fatalf("unexpected result %+v", fs)
					}
					var got []string
					for _, f := range result.Findings {
						got = append(got, f.ID)
					}
					slices.Sort(got)
					if !slices.Equal(got, want) {
						t.Fatalf("worker %v, direct %v", got, want)
					}
					fetch := <-firstFetch
					t.Logf("restart to fetch %v, fetch to publication observed %v, IDs %v", fetch.Sub(start), time.Since(fetch), got)
					return
				}
				if time.Since(start) > 30*time.Second {
					t.Fatal("worker failed to publish after restart")
				}
				time.Sleep(time.Millisecond)
			}
		})
	}
}
