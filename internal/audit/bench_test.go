// SPDX-License-Identifier: AGPL-3.0-or-later

package audit

import (
	"context"
	"fmt"
	"path/filepath"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/OttawaCloudConsulting/decant-server/internal/store"
)

// BenchmarkCommitWait measures how long a caller waits until its event is durable, queueing
// included, at 1, 16 and 128 concurrent recorders. impl=write is the baseline: one store.Write
// per event, with the same encoding and insert. impl=group is Record. Run it with a fixed
// -benchtime=Nx so that both sides commit the same events. The held metrics are how long each
// write transaction held the store's writer, which shows the fsync stalls.
func BenchmarkCommitWait(b *testing.B) {
	for _, recorders := range []int{1, 16, 128} {
		b.Run(fmt.Sprintf("recorders=%d", recorders), func(b *testing.B) {
			b.Run("impl=write", func(b *testing.B) {
				db, held := benchDB(b)
				if err := db.Migrate(context.Background(), schema); err != nil {
					b.Fatal(err)
				}
				benchRecorders(b, recorders, held, func(ctx context.Context, ev Event) error {
					args, err := encode(&ev)
					if err != nil {
						return err
					}
					return db.Write(ctx, func(tx store.Tx) error { return insert(tx, args) })
				})
			})
			b.Run("impl=group", func(b *testing.B) {
				db, held := benchDB(b)
				w, err := New(context.Background(), db, Config{})
				if err != nil {
					b.Fatal(err)
				}
				b.Cleanup(w.Close)
				benchRecorders(b, recorders, held, func(ctx context.Context, ev Event) error {
					_, err := w.Record(ctx, ev)
					return err
				})
			})
		})
	}
}

// heldLog collects how long each write transaction held the writer, once enabled.
type heldLog struct {
	on   atomic.Bool
	mu   sync.Mutex
	held []time.Duration
}

func benchDB(b *testing.B) (*store.DB, *heldLog) {
	h := &heldLog{}
	db, err := store.Open(context.Background(), store.Config{
		Path: filepath.Join(b.TempDir(), "bench.db"),
		OnWrite: func(d time.Duration) {
			if h.on.Load() {
				h.mu.Lock()
				h.held = append(h.held, d)
				h.mu.Unlock()
			}
		},
	})
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { db.Close() })
	return db, h
}

func benchRecorders(b *testing.B, recorders int, held *heldLog, record func(context.Context, Event) error) {
	ctx := context.Background()
	ev := servedEvent("bench")
	took := make([]time.Duration, b.N)
	var next atomic.Int64
	errs := make(chan error, recorders)
	var wg sync.WaitGroup
	held.on.Store(true)
	b.ResetTimer()
	start := time.Now()
	for range recorders {
		wg.Go(func() {
			for {
				i := next.Add(1) - 1
				if i >= int64(b.N) {
					return
				}
				t0 := time.Now()
				if err := record(ctx, ev); err != nil {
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
	held.on.Store(false)
	close(errs)
	for err := range errs {
		b.Fatal(err)
	}
	slices.Sort(took)
	ms := func(d time.Duration) float64 { return d.Seconds() * 1000 }
	b.ReportMetric(float64(b.N)/elapsed.Seconds(), "events/s")
	b.ReportMetric(ms(took[len(took)/2]), "p50-ms")
	b.ReportMetric(ms(took[len(took)*95/100]), "p95-ms")
	b.ReportMetric(ms(took[len(took)*99/100]), "p99-ms")
	b.ReportMetric(ms(took[len(took)-1]), "max-ms")
	held.mu.Lock()
	defer held.mu.Unlock()
	slices.Sort(held.held)
	if n := len(held.held); n > 0 {
		b.ReportMetric(float64(b.N)/float64(n), "events/commit")
		b.ReportMetric(ms(held.held[n/2]), "held-p50-ms")
		b.ReportMetric(ms(held.held[n-1]), "held-max-ms")
	}
}
