// SPDX-License-Identifier: AGPL-3.0-or-later

// Command seedaudit writes 90 days of a team's package traffic into decant's audit table: the 1x
// table that slice 6's perf boxes read. It ports the prototype's generator, gen.py, draw for draw,
// so at scale 1 it writes the prototype's 2,933,966 events: 2,866,690 artifact_served, 16,990
// artifact_refused, 48,986 metadata_filtered and 1,300 sign_in. See generator for the model.
//
//	go run ./scripts/slice-e2e/seedaudit -db decant.db [-scale 1] [-end 2026-12-10T12:00:00Z] [-tx 5000]
//
// The events end at -end, by default ten minutes ago, so that a live install's events come after
// every seeded one. Event IDs are UUIDv7s minted from each event's time, and the events go in
// in time order, through audit.New and Writer.RecordTx, in transactions of -tx events. Those two
// exist on trunk, so seedaudit built in a trunk checkout writes trunk's audit schema.
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"sort"
	"time"

	"github.com/OttawaCloudConsulting/decant-server/internal/audit"
	"github.com/OttawaCloudConsulting/decant-server/internal/store"
)

func main() {
	path := flag.String("db", "", "decant database to write into")
	scale := flag.Float64("scale", 1, "team size and installs, relative to 20 developers")
	end := flag.String("end", "", "time of the last event, RFC 3339; default ten minutes ago")
	tx := flag.Int("tx", 5000, "events per write transaction")
	flag.Parse()
	now := time.Now().Add(-10 * time.Minute)
	if *end != "" {
		t, err := time.Parse(time.RFC3339, *end)
		if err != nil {
			fmt.Fprintln(os.Stderr, "seedaudit: -end:", err)
			os.Exit(2)
		}
		now = t
	}
	if *path == "" || *scale <= 0 || *tx < 1 {
		flag.Usage()
		os.Exit(2)
	}
	if err := run(context.Background(), *path, *scale, now, *tx); err != nil {
		fmt.Fprintln(os.Stderr, "seedaudit:", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, path string, scale float64, now time.Time, tx int) error {
	in, err := loadInputs()
	if err != nil {
		return err
	}
	db, err := store.Open(ctx, store.Config{Path: path})
	if err != nil {
		return err
	}
	defer db.Close()
	w, err := audit.New(ctx, db, audit.Config{})
	if err != nil {
		return err
	}
	defer w.Close()
	start := time.Now()
	kinds := map[audit.Kind]int{}
	total := 0
	err = newGenerator(in, scale, now).days(func(d int, rows []row) error {
		for len(rows) > 0 {
			chunk := rows[:min(tx, len(rows))]
			rows = rows[len(chunk):]
			err := db.Write(ctx, func(t store.Tx) error {
				for _, r := range chunk {
					ev, err := r.auditEvent()
					if err != nil {
						return err
					}
					if err := w.RecordTx(t, ev); err != nil {
						return err
					}
					kinds[ev.Kind]++
				}
				return nil
			})
			if err != nil {
				return fmt.Errorf("day %d: %w", d, err)
			}
			total += len(chunk)
		}
		if d%10 == 0 || d == 89 {
			fmt.Printf("day %d: %d events so far, %.0f s\n", d, total, time.Since(start).Seconds())
		}
		return nil
	})
	if err != nil {
		return err
	}
	names := make([]string, 0, len(kinds))
	for k := range kinds {
		names = append(names, string(k))
	}
	sort.Strings(names)
	fmt.Printf("%d events in %.0f s:", total, time.Since(start).Seconds())
	for _, k := range names {
		fmt.Printf(" %s %d", k, kinds[audit.Kind(k)])
	}
	fmt.Println()
	return nil
}
