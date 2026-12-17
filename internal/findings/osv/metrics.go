// SPDX-License-Identifier: AGPL-3.0-or-later

package osv

import (
	"database/sql"
	"errors"
	"expvar"

	"github.com/OttawaCloudConsulting/decant-server/internal/store"
)

// Metrics reports the committed data age separately from the last successful
// sync. A poll can succeed while a stale mirror holds back as_of.
func (s *Source) Metrics() expvar.Func {
	return func() any {
		var loaded, pending bool
		var asOf, success int64
		err := s.db.ReadMetrics(func(tx store.Tx) error {
			return tx.QueryRow(`SELECT loaded, pending, as_of, last_success FROM osv_state WHERE ecosystem=?`,
				string(s.eco)).Scan(&loaded, &pending, &asOf, &success)
		})
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		limit := s.cfg.MaxDataAge(s.eco)
		age := s.cfg.Now().Sub(unixTime(asOf))
		m := map[string]any{
			"available":            loaded,
			"stale":                loaded && (pending || age > limit),
			"max_data_age_seconds": limit.Seconds(),
			"last_success_unix":    success / 1e9,
			"failed_attempts":      s.failedAttempts.Value(),
		}
		if loaded {
			m["data_age_seconds"] = age.Seconds()
		}
		return m
	}
}
