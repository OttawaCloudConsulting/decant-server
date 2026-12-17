// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build live

package audit

import (
	"context"
	"testing"

	"github.com/OttawaCloudConsulting/decant-server/internal/store"
	"github.com/OttawaCloudConsulting/decant-server/internal/store/storetest"
)

func TestKillRecord(t *testing.T) {
	storetest.Kill{
		Rounds: 20,
		Write: func(ctx context.Context, db *store.DB, ack func(string)) error {
			w, err := New(ctx, db, Config{})
			if err != nil {
				return err
			}
			errs := make(chan error)
			for range 32 {
				go func() {
					for {
						r, err := w.Record(ctx, servedEvent("kill"))
						if err != nil {
							errs <- err
							return
						}
						ack(string(r.EventID))
					}
				}()
			}
			return <-errs
		},
		Missing: func(ctx context.Context, db *store.DB, acked []string) ([]string, error) {
			have := ids(t, db)
			var missing []string
			for _, id := range acked {
				if !have[EventID(id)] {
					missing = append(missing, id)
				}
			}
			return missing, nil
		},
	}.Run(t)
}
