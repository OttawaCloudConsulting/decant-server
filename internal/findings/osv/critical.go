// SPDX-License-Identifier: AGPL-3.0-or-later

package osv

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/OttawaCloudConsulting/decant-server/internal/core"
	"github.com/OttawaCloudConsulting/decant-server/internal/findings"
	"github.com/OttawaCloudConsulting/decant-server/internal/store"
)

// CriticalAdvisory names the first affected package and counts all packages in this ecosystem.
type CriticalAdvisory struct {
	ID        string         `json:"id"`
	Modified  time.Time      `json:"modified"`
	Summary   string         `json:"summary"`
	Ecosystem core.Ecosystem `json:"ecosystem"`
	Package   string         `json:"package"`
	Packages  int            `json:"packages"`
	Source    string         `json:"source"`
}

// Critical reads the newest updates from a completed export. Limit advisories before
// counting packages so that a single record with many packages takes just one slot.
func (s *Source) Critical(ctx context.Context, limit int) ([]CriticalAdvisory, core.DataState, error) {
	const query = `WITH latest AS (
		SELECT a.id, a.modified, a.summary FROM osv_advisory a
		WHERE a.ecosystem = ?1 AND a.withdrawn IS NULL AND a.class = 'vulnerability' AND a.severity = 'critical'
			AND a.modified <= ?2
			AND EXISTS (SELECT 1 FROM osv_affected WHERE ecosystem = ?1 AND advisory_id = a.id)
			AND NOT EXISTS (SELECT 1 FROM osv_defective WHERE ecosystem = ?1 AND id = a.id)
		ORDER BY a.modified DESC, a.id LIMIT ?3
	)
	SELECT l.id, l.modified, l.summary, min(f.package), count(*)
	FROM latest l JOIN osv_affected f ON f.ecosystem = ?1 AND f.advisory_id = l.id
	GROUP BY l.id ORDER BY l.modified DESC, l.id`
	var entries []CriticalAdvisory
	status := core.Unavailable
	now, maxAge := s.cfg.Now(), s.cfg.MaxDataAge(s.eco)
	err := s.db.Read(ctx, func(tx store.Tx) error {
		var loaded, pending bool
		var asOf int64
		err := tx.QueryRow("SELECT loaded, pending, as_of FROM osv_state WHERE ecosystem = ?", string(s.eco)).Scan(&loaded, &pending, &asOf)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil || !loaded || pending {
			return err
		}
		status = core.Complete
		if now.Sub(unixTime(asOf)) > maxAge {
			status = core.Stale
		}
		rows, err := tx.Query(query, string(s.eco), now.UnixNano(), limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			a := CriticalAdvisory{Ecosystem: s.eco}
			var modified int64
			if err := rows.Scan(&a.ID, &modified, &a.Summary, &a.Package, &a.Packages); err != nil {
				return err
			}
			a.Modified, a.Source = unixTime(modified), findings.OSVCredit(a.ID)
			entries = append(entries, a)
		}
		return rows.Err()
	})
	return entries, status, err
}
