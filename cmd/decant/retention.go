// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"errors"
	"log/slog"
	"time"

	"github.com/OttawaCloudConsulting/decant-server/internal/audit"
	"github.com/OttawaCloudConsulting/decant-server/internal/report"
	"github.com/OttawaCloudConsulting/decant-server/internal/store"
)

type auditRetention struct {
	Days int `json:"days"`
	// ExportedBefore is the exclusive end of history the operator confirms
	// is archived. AllowUnexported explicitly waives that requirement.
	ExportedBefore  time.Time `json:"exported_before"`
	AllowUnexported bool      `json:"allow_unexported"`
}

func (p auditRetention) validate() error {
	const day = 24 * time.Hour
	const minimum = max(report.PulledWindow, report.DryRunWindow, report.DashboardDays*day)
	if p == (auditRetention{}) {
		return nil
	}
	if p.Days < int(minimum/day) || p.Days > int((1<<63-1)/day) {
		return errors.New("audit_retention.days must cover the 30-day report windows and fit a duration")
	}
	if p.ExportedBefore.IsZero() != p.AllowUnexported {
		return errors.New("audit_retention requires either exported_before or allow_unexported=true")
	}
	if p.ExportedBefore.After(time.Now()) || !p.ExportedBefore.IsZero() && !p.ExportedBefore.Equal(time.Unix(0, p.ExportedBefore.UnixNano())) {
		return errors.New("audit_retention.exported_before must be a past timestamp in the nanosecond time range")
	}
	return nil
}

func (p auditRetention) cutoff(now time.Time) time.Time {
	if p.Days == 0 {
		return time.Time{}
	}
	cutoff := now.UTC().Truncate(24*time.Hour).AddDate(0, 0, -p.Days)
	if !p.AllowUnexported && p.ExportedBefore.Before(cutoff) {
		return p.ExportedBefore
	}
	return cutoff
}

func (p auditRetention) run(ctx context.Context, db *store.DB) {
	for ctx.Err() == nil {
		now := time.Now()
		n, err := audit.Prune(ctx, db, now, p.cutoff(now))
		delay := time.Hour
		if err != nil && ctx.Err() == nil {
			slog.Error("audit retention failed", "err", err)
		} else if n == audit.RetentionBatch {
			delay = 100 * time.Millisecond
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(delay):
		}
	}
}
