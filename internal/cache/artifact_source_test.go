// SPDX-License-Identifier: AGPL-3.0-or-later

package cache_test

import (
	"net/url"
	"path/filepath"
	"testing"

	"github.com/OttawaCloudConsulting/decant-server/internal/cache"
	blobfs "github.com/OttawaCloudConsulting/decant-server/internal/cache/blob/fs"
	"github.com/OttawaCloudConsulting/decant-server/internal/core"
	"github.com/OttawaCloudConsulting/decant-server/internal/store"
)

func TestArtifactSourceAndUpstream(t *testing.T) {
	ctx := t.Context()
	dir := t.TempDir()
	db, err := store.Open(ctx, store.Config{Path: filepath.Join(dir, "cache.db")})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	blobs, err := blobfs.New(filepath.Join(dir, "blobs"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { blobs.Close() })

	upURL, _ := url.Parse("https://repo.packagist.org/")
	codeloadURL, _ := url.Parse("https://codeload.github.com/")
	c, err := cache.New(ctx, db, cache.Config{
		Repos: []cache.Repo{{
			ID:              "composer",
			Upstream:        upURL,
			ArtifactOrigins: map[string]*url.URL{"https://codeload.github.com/": codeloadURL},
			AllowLocalHash:  true,
		}},
		Blobs: blobs,
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := c.Upstream("composer"); got == nil || got.String() != "https://repo.packagist.org/" {
		t.Fatalf("Upstream(composer) = %v", got)
	}
	if got := c.Upstream("missing"); got != nil {
		t.Fatalf("Upstream(missing) = %v, want nil", got)
	}

	good := []struct {
		raw  string
		want string
	}{
		{"https://codeload.github.com/php-fig/log/legacy.zip/abc123", "https://codeload.github.com/php-fig/log/legacy.zip/abc123"},
		{"https://repo.packagist.org/dists/psr/log-3.0.2.zip", "dists/psr/log-3.0.2.zip"},
		{"dists/psr/log-3.0.2.zip", "dists/psr/log-3.0.2.zip"},
	}
	for _, tc := range good {
		got, ok := c.ArtifactSource(core.RepoID("composer"), tc.raw)
		if !ok || got != tc.want {
			t.Errorf("ArtifactSource(%q) = %q, %v; want %q, true", tc.raw, got, ok, tc.want)
		}
	}

	bad := []string{
		"",
		"https://evil.example/file.zip",
		"https://codeload.github.com/php-fig/log/legacy.zip/abc?token=1",
		"https://codeload.github.com/php-fig/log/legacy.zip/abc#frag",
		"https://codeload.github.com/php-fig/../etc/passwd",
		"https://codeload.github.com/php-fig/%2e%2e/etc/passwd",
		"https://user:pass@codeload.github.com/php-fig/log/legacy.zip/abc",
		"ftp://codeload.github.com/php-fig/log/legacy.zip/abc",
	}
	for _, raw := range bad {
		if got, ok := c.ArtifactSource(core.RepoID("composer"), raw); ok {
			t.Errorf("ArtifactSource(%q) = %q, true; want false", raw, got)
		}
	}
}
