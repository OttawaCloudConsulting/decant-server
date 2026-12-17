// SPDX-License-Identifier: AGPL-3.0-or-later

package audit

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/netip"
	"strings"
	"time"

	"github.com/OttawaCloudConsulting/decant-server/internal/core"
	"github.com/OttawaCloudConsulting/decant-server/internal/store"
)

const (
	exportLifetime = 24 * time.Hour
	exportMarker   = `SELECT rowid, at FROM audit_event
		WHERE id = ? AND kind = 'audit_exported' AND actor = ? AND detail = ?`
	// Never fetch raw detail, source addresses, credentials or groups for export.
	exportRows = `SELECT id, request_id, at, kind, consumer_id, consumer_kind, '', NULL, '', actor,
		repo, ecosystem, package, version, effect, enforced, basis, reason, rule_id,
		finding_ids, top_severity, policy_gen, findings_gen, NULL FROM audit_event
		WHERE (at, id) > (?1, ?2) AND at >= ?3 AND at < ?4 AND rowid < ?5`
	exportOrder   = ` ORDER BY at, id LIMIT ?6`
	exportEvents  = exportRows + exportOrder
	exportAccount = exportRows + ` AND consumer_id = ?7 AND (?8 = 0 OR consumer_kind = ?8)
		AND (?9 = '' OR ecosystem = ?9 AND package = ?10)` + exportOrder
	exportPackage = exportRows + ` AND ecosystem = ?7 AND package = ?8` + exportOrder
)

var (
	ErrExportWindow  = errors.New("export needs since < until, at most 31 days apart, within the nanosecond time range")
	ErrExportExpired = errors.New("the export expired, start a new export")
)

type ExportPage struct {
	Page
	Snapshot EventID
	Expires  time.Time
}

type exportScope struct {
	Since     int64             `json:"since_ns"`
	Until     int64             `json:"until_ns"`
	Account   core.ConsumerID   `json:"account,omitzero"`
	Kind      core.ConsumerKind `json:"consumer_kind,omitzero"`
	Ecosystem core.Ecosystem    `json:"ecosystem,omitzero"`
	Package   string            `json:"package,omitzero"`
}

// Export starts or resumes a redacted export in ascending (event time, ID) order.
// The caller must authorize f on every page. The marker is both the audit trail
// and the insertion boundary. SQLite allocates later inserts a higher rowid while
// the marker exists, even when their event times and UUIDs predate the marker.
func Export(ctx context.Context, db *store.DB, actor core.ActorID, source netip.Addr, f Filter, limit int, cursor string) (ExportPage, error) {
	lo, hi := f.atBounds()
	if f.Since.IsZero() || f.Until.IsZero() || !f.Since.Equal(time.Unix(0, lo)) ||
		!f.Until.Equal(time.Unix(0, hi)) || lo >= hi || f.Until.Sub(f.Since) > 31*24*time.Hour {
		return ExportPage{}, ErrExportWindow
	}
	if limit == 0 {
		limit = DefaultPage
	}
	if limit < 1 || limit > MaxPage {
		return ExportPage{}, ErrBadLimit
	}
	detail, err := json.Marshal(exportScope{lo, hi, f.Account.ID, f.Account.Kind, f.Package.Ecosystem, f.Package.Name})
	if err != nil {
		return ExportPage{}, err
	}
	var page ExportPage
	after := position{at: lo}
	if cursor == "" {
		page.Snapshot = NewEventID()
		err := db.Write(ctx, func(tx store.Tx) error {
			args, err := encode(&Event{ID: page.Snapshot, Kind: AuditExported, Actor: actor, Source: source, Detail: detail})
			if err != nil {
				return err
			}
			return insert(tx, args)
		})
		if err != nil {
			return ExportPage{}, readError(ctx, "record export", err)
		}
	} else {
		id, pos, ok := strings.Cut(cursor, ".")
		if !ok || pos == "" {
			return ExportPage{}, ErrBadCursor
		}
		page.Snapshot = EventID(id)
		after, err = parseCursor(pos, f.fingerprint())
		if err != nil {
			return ExportPage{}, err
		}
	}
	err = db.Read(ctx, func(tx store.Tx) error {
		var boundary, at int64
		err := tx.QueryRow(exportMarker, page.Snapshot, actor, string(detail)).Scan(&boundary, &at)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrBadCursor
		}
		if err != nil {
			return err
		}
		page.Expires = time.Unix(0, at).UTC().Add(exportLifetime)
		if !time.Now().Before(page.Expires) {
			return ErrExportExpired
		}
		query := exportEvents
		args := []any{after.at, after.id, lo, hi, boundary, limit + 1}
		if f.Account.ID != "" {
			query = exportAccount
			args = append(args, f.Account.ID, f.Account.Kind, f.Package.Ecosystem, f.Package.Name)
		} else if f.Package != (core.PackageRef{}) {
			query = exportPackage
			args = append(args, f.Package.Ecosystem, f.Package.Name)
		}
		page.Events, err = queryEvents(tx, query, args...)
		return err
	})
	if err != nil {
		return ExportPage{}, readError(ctx, "export", err)
	}
	if len(page.Events) > limit {
		page.Events = page.Events[:limit]
		last := page.Events[limit-1]
		page.Next = string(page.Snapshot) + "." + cursorOf(f.fingerprint(), last.At.UnixNano(), last.ID)
	}
	return page, nil
}
