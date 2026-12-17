// SPDX-License-Identifier: AGPL-3.0-or-later

package store

import (
	"context"
	"database/sql"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const (
	benchCreate = `CREATE TABLE bench_row (id INTEGER PRIMARY KEY, v BLOB NOT NULL)`
	benchInsert = `INSERT INTO bench_row (v) VALUES (?)`
)

var benchValue = make([]byte, 100)

// BenchmarkWrite measures committed single-row write transactions per second, and the time each
// caller spends inside one call, queueing included, at 1, 16 and 64 concurrent callers.
// impl=raw is the baseline: database/sql on the same driver, DSN and statement, with one
// connection. The -sync-off pair turns off the WAL sync, which removes the fsync stalls and
// shows what the WAL sync costs and what Write itself adds.
func BenchmarkWrite(b *testing.B) {
	for _, callers := range []int{1, 16, 64} {
		b.Run(fmt.Sprintf("callers=%d", callers), func(b *testing.B) {
			b.Run("impl=raw", func(b *testing.B) {
				benchCallers(b, callers, rawWriter(b, dsn(benchPath(b), true)))
			})
			b.Run("impl=store", func(b *testing.B) {
				benchCallers(b, callers, storeWriter(b, ""))
			})
			b.Run("impl=raw-sync-off", func(b *testing.B) {
				off := strings.Replace(dsn(benchPath(b), true), "_synchronous=FULL", "_synchronous=OFF", 1)
				benchCallers(b, callers, rawWriter(b, off))
			})
			b.Run("impl=store-sync-off", func(b *testing.B) {
				benchCallers(b, callers, storeWriter(b, "PRAGMA synchronous=OFF"))
			})
		})
	}
}

func benchPath(b *testing.B) string {
	return filepath.Join(b.TempDir(), "bench.db")
}

func rawWriter(b *testing.B, dsn string) func(context.Context) error {
	raw, err := sql.Open("sqlite", dsn)
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { raw.Close() })
	raw.SetMaxOpenConns(1)
	raw.SetMaxIdleConns(1)
	if _, err := raw.Exec(benchCreate); err != nil {
		b.Fatal(err)
	}
	return func(ctx context.Context) error {
		tx, err := raw.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, benchInsert, benchValue); err != nil {
			tx.Rollback()
			return err
		}
		return tx.Commit()
	}
}

func storeWriter(b *testing.B, pragma string) func(context.Context) error {
	ctx := context.Background()
	db, err := Open(ctx, Config{Path: benchPath(b)})
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { db.Close() })
	if pragma != "" {
		if _, err := db.write.Exec(pragma); err != nil {
			b.Fatal(err)
		}
	}
	if err := db.Migrate(ctx, Schema{Owner: "bench", Migrations: []string{benchCreate}}); err != nil {
		b.Fatal(err)
	}
	return func(ctx context.Context) error {
		return db.Write(ctx, func(tx Tx) error {
			_, err := tx.Exec(benchInsert, benchValue)
			return err
		})
	}
}

func benchCallers(b *testing.B, callers int, write func(context.Context) error) {
	ctx := context.Background()
	took := make([]time.Duration, b.N)
	var next atomic.Int64
	errs := make(chan error, callers)
	var wg sync.WaitGroup
	b.ResetTimer()
	start := time.Now()
	for range callers {
		wg.Go(func() {
			for {
				i := next.Add(1) - 1
				if i >= int64(b.N) {
					return
				}
				t0 := time.Now()
				if err := write(ctx); err != nil {
					errs <- err
					return
				}
				took[i] = time.Since(t0)
			}
		})
	}
	wg.Wait()
	elapsed := time.Since(start)
	b.StopTimer()
	close(errs)
	for err := range errs {
		b.Fatal(err)
	}
	slices.Sort(took)
	b.ReportMetric(float64(b.N)/elapsed.Seconds(), "tx/s")
	b.ReportMetric(took[len(took)/2].Seconds()*1000, "p50-ms")
	b.ReportMetric(took[len(took)*95/100].Seconds()*1000, "p95-ms")
	b.ReportMetric(took[len(took)*99/100].Seconds()*1000, "p99-ms")
	b.ReportMetric(took[len(took)-1].Seconds()*1000, "max-ms")
}
