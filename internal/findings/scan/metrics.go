// SPDX-License-Identifier: AGPL-3.0-or-later

package scan

import (
	"encoding/json"
	"expvar"
	"os"
	"path/filepath"
	"time"

	"github.com/OttawaCloudConsulting/decant-server/internal/core"
	"github.com/OttawaCloudConsulting/decant-server/internal/store"
)

func (m metadata) refreshQueuedAt() time.Time {
	var at time.Time
	if json.Unmarshal(m.DownloadedAt, &at) != nil || at.Before(m.UpdatedAt) || at.After(time.Now()) {
		return m.UpdatedAt
	}
	return at
}

// Metrics includes leased jobs and retries until their results are published.
// A new revision also queues every completed image for refresh.
func (s *Source) Metrics(maxDataAge func(core.Ecosystem) time.Duration) expvar.Func {
	return func() any {
		now := time.Now()
		meta, err := s.metadata()
		file, statErr := os.Stat(filepath.Join(s.cacheDir, "db", "trivy.db"))
		m := map[string]any{
			"db_available": err == nil && statErr == nil && file.Mode().IsRegular() && file.Size() > 0,
			"max_data_age_seconds": map[core.Ecosystem]float64{
				core.OCI:  maxDataAge(core.OCI).Seconds(),
				core.Helm: maxDataAge(core.Helm).Seconds(),
			},
			"failed_attempts": s.failedAttempts.Value(),
		}
		var revision int64
		if err == nil {
			m["db_age_seconds"] = now.Sub(meta.UpdatedAt).Seconds()
			m["db_next_update_unix"] = meta.NextUpdate.Unix()
			m["db_expired"] = !now.Before(meta.NextUpdate)
			if now.Before(meta.NextUpdate) {
				revision = meta.UpdatedAt.UnixNano()
			}
		}
		var pending, oldest, refresh int64
		err = s.db.ReadMetrics(func(tx store.Tx) error {
			return tx.QueryRow(`SELECT count(*), coalesce(min(queued_at),0),
				(SELECT count(*) FROM scan_image WHERE ready_at IS NULL AND revision < ?)
				FROM scan_image WHERE queued_at IS NOT NULL`, revision).Scan(&pending, &oldest, &refresh)
		})
		if err != nil {
			return nil
		}
		var wait time.Duration
		if pending > 0 {
			wait = max(0, now.Sub(time.Unix(0, oldest)))
		}
		if refresh > 0 {
			wait = max(wait, now.Sub(meta.refreshQueuedAt()))
		}
		m["pending_jobs"] = pending + refresh
		m["oldest_wait_seconds"] = wait.Seconds()
		return m
	}
}
