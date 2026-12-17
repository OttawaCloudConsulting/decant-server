// SPDX-License-Identifier: AGPL-3.0-or-later

package api

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"time"

	"github.com/OttawaCloudConsulting/decant-server/internal/audit"
	"github.com/OttawaCloudConsulting/decant-server/internal/identity"
	"github.com/OttawaCloudConsulting/decant-server/internal/store"
)

func exportAudit(w http.ResponseWriter, r *http.Request, by identity.Actor, db *store.DB, deadline time.Duration, retentionCutoff func(time.Time) time.Time) error {
	q := r.URL.Query()
	f, err := auditFilter(q, by)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return nil
	}
	limit := audit.DefaultPage
	if q.Has("limit") {
		limit, err = strconv.Atoi(q.Get("limit"))
		if err != nil || limit < 1 || limit > audit.MaxPage {
			writeError(w, http.StatusBadRequest, audit.ErrBadLimit.Error())
			return nil
		}
	}
	// Only a new snapshot can extend protection. A cursor keeps its original
	// window and expiry even if the retention cutoff has moved since page one.
	cursor := q.Get("cursor")
	if cursor == "" && retentionCutoff != nil && !f.Since.IsZero() {
		if cutoff := retentionCutoff(time.Now()); f.Since.Before(cutoff) {
			writeError(w, http.StatusBadRequest, "new audit exports require since at or after the retention cutoff "+cutoff.UTC().Format(time.RFC3339Nano))
			return nil
		}
	}
	ctx, cancel := context.WithTimeout(r.Context(), deadline)
	defer cancel()
	page, err := audit.Export(ctx, db, by.ID, by.Source, f, limit, cursor)
	switch {
	case errors.Is(err, audit.ErrExportWindow):
		writeError(w, http.StatusBadRequest, err.Error())
	case errors.Is(err, audit.ErrExportExpired):
		writeError(w, http.StatusGone, audit.ErrExportExpired.Error())
	case err != nil:
		return err
	default:
		pruned, err := audit.PrunedBefore(ctx, db)
		if err != nil {
			return err
		}
		w.Header().Set("Cache-Control", "no-store")
		writeJSON(w, http.StatusOK, struct {
			PrunedBefore time.Time     `json:"pruned_before,omitzero"`
			Snapshot     audit.EventID `json:"snapshot"`
			Expires      time.Time     `json:"expires"`
			Events       []eventJSON   `json:"events"`
			Next         string        `json:"next,omitzero"`
		}{pruned, page.Snapshot, page.Expires, eventsJSON(page.Events), page.Next})
	}
	return nil
}
