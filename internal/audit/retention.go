// SPDX-License-Identifier: AGPL-3.0-or-later

package audit

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/OttawaCloudConsulting/decant-server/internal/store"
)

const RetentionBatch = 100

// Only the oldest prefix can expire. A nonempty served or refused group
// therefore keeps its maximum, while its minimum needs an indexed lookup.
const retentionSchema = `
CREATE TABLE audit_retention_state (
	id INTEGER PRIMARY KEY CHECK (id = 1),
	pruned_before INTEGER NOT NULL
) STRICT;
CREATE INDEX audit_export_at ON audit_event (at) WHERE kind = 'audit_exported';
CREATE INDEX audit_pull_at ON audit_event
	(consumer_kind, consumer_id, credential_id, repo, ecosystem, package, version, at)
	WHERE kind IN ('artifact_served', 'artifact_refused');

CREATE TRIGGER audit_prune_artifact AFTER DELETE ON audit_event
WHEN OLD.kind IN ('artifact_served', 'artifact_refused')
BEGIN
	UPDATE audit_daily SET events = events - 1
	WHERE (day, ecosystem, effect, enforced, basis, reason, top_severity) =
		(OLD.at / 86400000000000, OLD.ecosystem, OLD.effect, OLD.enforced, OLD.basis, OLD.reason, OLD.top_severity);
	DELETE FROM audit_daily WHERE events = 0 AND (day, ecosystem, effect, enforced, basis, reason, top_severity) =
		(OLD.at / 86400000000000, OLD.ecosystem, OLD.effect, OLD.enforced, OLD.basis, OLD.reason, OLD.top_severity);

	DELETE FROM audit_pulled WHERE served + refused = 1 AND
		(consumer_kind, consumer_id, credential_id, repo, ecosystem, package, version) =
		(OLD.consumer_kind, OLD.consumer_id, OLD.credential_id, OLD.repo, OLD.ecosystem, OLD.package, OLD.version);
	UPDATE audit_pulled SET
		served = served - (OLD.kind = 'artifact_served'),
		refused = refused - (OLD.kind = 'artifact_refused'),
		last_served_at = iif(served = 1 AND OLD.kind = 'artifact_served', 0, last_served_at),
		last_refused_at = iif(refused = 1 AND OLD.kind = 'artifact_refused', 0, last_refused_at),
		first_at = (SELECT at FROM audit_event WHERE kind IN ('artifact_served', 'artifact_refused') AND
			(consumer_kind, consumer_id, credential_id, repo, ecosystem, package, version) =
			(OLD.consumer_kind, OLD.consumer_id, OLD.credential_id, OLD.repo, OLD.ecosystem, OLD.package, OLD.version)
			ORDER BY at LIMIT 1)
	WHERE (consumer_kind, consumer_id, credential_id, repo, ecosystem, package, version) =
		(OLD.consumer_kind, OLD.consumer_id, OLD.credential_id, OLD.repo, OLD.ecosystem, OLD.package, OLD.version);

	DELETE FROM audit_served_version WHERE OLD.kind = 'artifact_served'
		AND (ecosystem, package, version, last_served_at) = (OLD.ecosystem, OLD.package, OLD.version, OLD.at)
		AND NOT EXISTS (SELECT 1 FROM audit_event WHERE ecosystem = OLD.ecosystem AND package = OLD.package
			AND at = OLD.at AND version = OLD.version AND kind = 'artifact_served');
END;
`

// Stop at the first protected timestamp, including ties. Only match events
// visible to the export's owner. The marker and the delete use the same writer.
const pruneBatch = `WITH batch AS MATERIALIZED (
	SELECT rowid AS seq, at, consumer_id, consumer_kind, ecosystem, package FROM audit_event
	WHERE at < ?1 ORDER BY at, id LIMIT ?2
), protected AS (
	SELECT min(b.at) AS first_at FROM batch b JOIN audit_event e INDEXED BY audit_export_at ON
		e.kind = 'audit_exported' AND e.at > ?3 AND b.seq < e.rowid
		AND b.at >= json_extract(e.detail, '$.since_ns') AND b.at < json_extract(e.detail, '$.until_ns')
		AND coalesce(json_extract(e.detail, '$.account'), b.consumer_id) = b.consumer_id
		AND coalesce(json_extract(e.detail, '$.consumer_kind'), b.consumer_kind) = b.consumer_kind
		AND coalesce(json_extract(e.detail, '$.ecosystem'), b.ecosystem) = b.ecosystem
		AND coalesce(json_extract(e.detail, '$.package'), b.package) = b.package
)
DELETE FROM audit_event WHERE rowid IN (
	SELECT seq FROM batch WHERE at < coalesce((SELECT first_at FROM protected), ?1)
) RETURNING at`

// Prune removes at most RetentionBatch events strictly before cutoff. Callers
// must preserve the reporting windows and constrain cutoff to the agreed export policy.
func Prune(ctx context.Context, db *store.DB, now, cutoff time.Time) (int, error) {
	if cutoff.IsZero() || !cutoff.Equal(time.Unix(0, cutoff.UnixNano())) || cutoff.After(now.Add(-30*24*time.Hour)) {
		return 0, errors.New("audit: retention must preserve at least 30 days")
	}
	var n int
	err := db.Write(ctx, func(tx store.Tx) error {
		rows, err := tx.Query(pruneBatch, cutoff.UnixNano(), RetentionBatch, now.Add(-exportLifetime).UnixNano())
		if err != nil {
			return err
		}
		defer rows.Close()
		var last int64
		for rows.Next() {
			var at int64
			if err := rows.Scan(&at); err != nil {
				return err
			}
			if n == 0 || at > last {
				last = at
			}
			n++
		}
		if err := rows.Err(); err != nil || n == 0 {
			return err
		}
		_, err = tx.Exec(`INSERT INTO audit_retention_state VALUES(1, ?)
			ON CONFLICT(id) DO UPDATE SET pruned_before = max(pruned_before, excluded.pruned_before)`, last+1)
		return err
	})
	if err != nil {
		return 0, err
	}
	return n, nil
}

// PrunedBefore returns the earliest time after the last expired event, or
// zero if nothing has expired. Older counts and first-seen dates may be partial.
func PrunedBefore(ctx context.Context, db *store.DB) (time.Time, error) {
	var ns int64
	err := db.Read(ctx, func(tx store.Tx) error {
		return tx.QueryRow("SELECT pruned_before FROM audit_retention_state WHERE id = 1").Scan(&ns)
	})
	if errors.Is(err, sql.ErrNoRows) {
		return time.Time{}, nil
	}
	if err != nil {
		return time.Time{}, readError(ctx, "retention", err)
	}
	return time.Unix(0, ns).UTC(), nil
}
