// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build live

package store_test

import (
	"context"
	"crypto/rand"
	"fmt"
	"sync/atomic"
	"testing"

	"github.com/OttawaCloudConsulting/decant-server/internal/store"
	"github.com/OttawaCloudConsulting/decant-server/internal/store/storetest"
)

var killSchema = store.Schema{Owner: "kill", Migrations: []string{
	`CREATE TABLE kill_row (id TEXT PRIMARY KEY, payload BLOB NOT NULL) WITHOUT ROWID`,
}}

func TestKill(t *testing.T) {
	storetest.Kill{
		Rounds: 20,
		Write: func(ctx context.Context, db *store.DB, ack func(string)) error {
			if err := db.Migrate(ctx, killSchema); err != nil {
				return err
			}
			process := rand.Text()
			var n atomic.Int64
			errs := make(chan error)
			for range 8 {
				go func() {
					for {
						id := fmt.Sprintf("%s-%d", process, n.Add(1))
						err := db.Write(ctx, func(tx store.Tx) error {
							_, err := tx.Exec(`INSERT INTO kill_row (id, payload) VALUES (?, randomblob(1024))`, id)
							return err
						})
						if err != nil {
							errs <- err
							return
						}
						ack(id)
					}
				}()
			}
			return <-errs
		},
		Missing: func(ctx context.Context, db *store.DB, acked []string) ([]string, error) {
			have := map[string]bool{}
			err := db.Read(ctx, func(tx store.Tx) error {
				rows, err := tx.Query(`SELECT id FROM kill_row`)
				if err != nil {
					return err
				}
				defer rows.Close()
				for rows.Next() {
					var id string
					if err := rows.Scan(&id); err != nil {
						return err
					}
					have[id] = true
				}
				return rows.Err()
			})
			var missing []string
			for _, id := range acked {
				if !have[id] {
					missing = append(missing, id)
				}
			}
			return missing, err
		},
	}.Run(t)
}
