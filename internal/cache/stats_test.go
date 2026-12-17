// SPDX-License-Identifier: AGPL-3.0-or-later

package cache_test

import (
	"testing"
	"time"

	"github.com/OttawaCloudConsulting/decant-server/internal/cache"
	"github.com/OttawaCloudConsulting/decant-server/internal/core"
)

func TestStatsAcrossRestart(t *testing.T) {
	f := newFixture(t, time.Minute)
	ctx := t.Context()
	read := func() cache.Stats {
		t.Helper()
		s, err := f.c.Stats(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	empty := read()
	if empty.Since.IsZero() || empty != (cache.Stats{Since: empty.Since}) {
		t.Fatalf("new cache: %+v", empty)
	}

	// Both artifact keys and a metadata document point to the same blob. Another
	// document has the same length and a different digest.
	key, at, body := tarball(t, f, "one.tgz", 100)
	for _, k := range []core.ArtifactKey{key, "two.tgz"} {
		if _, err := f.c.Fill(ctx, repo, k, at); err != nil {
			t.Fatal(err)
		}
	}
	for _, path := range []string{"one", "two"} {
		f.put(t, path, "", body)
		if _, err := f.c.Source(repo, cache.DefaultBudget).Read(ctx, core.UpstreamRef{Path: path}); err != nil {
			t.Fatal(err)
		}
		body[0] ^= 1
	}
	f.c.RecordServed(false)
	f.c.RecordServed(true)
	want := cache.Stats{Since: empty.Since, Hits: 1, Misses: 1, ReferencedBytes: int64(2 * len(body))}
	if got := read(); got != want {
		t.Errorf("stats = %+v, want %+v", got, want)
	}

	f.c = f.open(t, f.srv.URL, time.Minute)
	got := read()
	if !got.Since.After(empty.Since) || got.Hits != 0 || got.Misses != 0 || got.ReferencedBytes != want.ReferencedBytes {
		t.Errorf("after restart: %+v, want fresh counters and %d referenced bytes", got, want.ReferencedBytes)
	}
}
