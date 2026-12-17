// SPDX-License-Identifier: AGPL-3.0-or-later

package cache

import (
	"context"
	"sync/atomic"
	"time"

	"github.com/OttawaCloudConsulting/decant-server/internal/store"
)

type traffic struct {
	since        time.Time
	hits, misses atomic.Int64
}

// Stats counts completed artifact responses since this cache started. A restart resets
// the counts and preserves the catalog. ReferencedBytes measures the current contents of
// distinct blobs across both catalogs, excluding orphaned files and filesystem overhead.
type Stats struct {
	Since           time.Time `json:"since"`
	Hits            int64     `json:"hits"`
	Misses          int64     `json:"misses"`
	ReferencedBytes int64     `json:"referenced_bytes"`
}

// RecordServed uses the request's first lookup. Concurrent misses can share a single fill.
func (c *Cache) RecordServed(hit bool) {
	if hit {
		c.traffic.hits.Add(1)
	} else {
		c.traffic.misses.Add(1)
	}
}

func (c *Cache) Stats(ctx context.Context) (Stats, error) {
	var s Stats
	err := c.db.Read(ctx, func(tx store.Tx) error {
		return tx.QueryRow(`SELECT coalesce(sum(size), 0) FROM (
			SELECT blob, size FROM cache_artifact
			UNION
			SELECT blob, size FROM cache_metadata
		)`).Scan(&s.ReferencedBytes)
	})
	if err != nil {
		return Stats{}, err
	}
	s.Since = c.traffic.since
	s.Hits = c.traffic.hits.Load()
	s.Misses = c.traffic.misses.Load()
	return s, nil
}
