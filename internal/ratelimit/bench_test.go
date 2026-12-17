// SPDX-License-Identifier: AGPL-3.0-or-later

package ratelimit_test

import (
	"fmt"
	"math/rand/v2"
	"net/netip"
	"runtime"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/OttawaCloudConsulting/decant-server/internal/core"
	"github.com/OttawaCloudConsulting/decant-server/internal/ratelimit"
)

const (
	benchKeys    = 100_000
	benchWorkers = 12
)

// defaults are decision 4's limits.
var defaults = ratelimit.Config{
	Consumer: ratelimit.Rate{Burst: 5_000, PerSecond: 500},
	Source:   ratelimit.Rate{Burst: 20_000, PerSecond: 2_000},
}

// BenchmarkAllow measures one Allow call's latency from 12 goroutines on the real clock. Every
// call starts and ends with a clock read, so impl=clock, which makes only those reads, is the
// baseline. impl=allow spreads the calls over 100,000 consumers and 100,000 sources that already
// hold a bucket, each goroutine in its own random order. impl=hot sends every call to one consumer
// and one source, under limits that admit every call. Run it with a fixed -benchtime=Nx and one
// sub-benchmark per process, alternating, so every side does the same work.
func BenchmarkAllow(b *testing.B) {
	consumers, sources := benchKeyspace()
	orders := make([][]int, benchWorkers)
	for w := range orders {
		orders[w] = rand.New(rand.NewPCG(uint64(w), 3)).Perm(benchKeys)
	}
	b.Run("impl=clock", func(b *testing.B) {
		benchWorkersLatency(b, func(int, int) bool { return true })
	})
	b.Run("impl=allow", func(b *testing.B) {
		l := newFilled(b, defaults, consumers, sources)
		benchWorkersLatency(b, func(w, i int) bool {
			k := orders[w][i%benchKeys]
			return l.Allow(consumers[k], sources[k], time.Now()).OK()
		})
	})
	b.Run("impl=hot", func(b *testing.B) {
		most := ratelimit.Rate{Burst: 1_000_000_000, PerSecond: 1_000_000_000}
		l := newFilled(b, ratelimit.Config{Consumer: most, Source: most}, consumers, sources)
		benchWorkersLatency(b, func(int, int) bool {
			return l.Allow(consumers[0], sources[0], time.Now()).OK()
		})
	})
}

// BenchmarkSweep measures the one Allow call a minute that sweeps 100,000 consumer buckets and
// 100,000 source buckets. Each bucket is full one second after start. keep=all sweeps a minute
// after start, keeps every bucket and copies it into a new map. keep=none sweeps a second later and
// deletes every bucket.
func BenchmarkSweep(b *testing.B) {
	consumers, sources := benchKeyspace()
	start := time.Now()
	for _, c := range []struct {
		name string
		at   time.Duration
	}{{"keep=all", time.Minute}, {"keep=none", time.Minute + time.Second}} {
		b.Run(c.name, func(b *testing.B) {
			took := make([]time.Duration, 0, b.N)
			kept := 0
			for range b.N {
				b.StopTimer()
				l, err := ratelimit.New(ratelimit.Config{
					Consumer: ratelimit.Rate{Burst: 5_000, PerSecond: 1},
					Source:   ratelimit.Rate{Burst: 20_000, PerSecond: 1},
				})
				if err != nil {
					b.Fatal(err)
				}
				for k := range benchKeys {
					l.Allow(consumers[k], sources[k], start)
				}
				b.StartTimer()
				t0 := time.Now()
				l.Allow("", netip.Addr{}, start.Add(c.at))
				took = append(took, time.Since(t0))
				b.StopTimer()
				kept = ratelimit.Buckets(l)
				b.StartTimer()
			}
			slices.Sort(took)
			b.ReportMetric(float64(took[len(took)/2])/float64(time.Millisecond), "median-ms")
			b.ReportMetric(float64(took[len(took)-1])/float64(time.Millisecond), "max-ms")
			b.ReportMetric(float64(kept), "kept")
		})
	}
}

// BenchmarkMemory reports the heap that 100,000 consumer buckets and 100,000 source buckets hold,
// per key, including each consumer ID's string. B-after-sweep is the heap the limiter still holds
// after a sweep has deleted every bucket.
func BenchmarkMemory(b *testing.B) {
	for range b.N {
		before := heapAlloc()
		consumers, sources := benchKeyspace()
		start := time.Now()
		l := newFilled(b, defaults, consumers, sources)
		filled := heapAlloc()
		l.Allow("", netip.Addr{}, start.Add(2*time.Minute))
		swept := heapAlloc()
		b.ReportMetric(float64(filled-before)/(2*benchKeys), "B/key")
		b.ReportMetric(float64(swept-before), "B-after-sweep")
		b.ReportMetric(float64(ratelimit.Buckets(l)), "kept")
	}
}

func benchKeyspace() ([]core.ConsumerID, []netip.Addr) {
	consumers := make([]core.ConsumerID, benchKeys)
	sources := make([]netip.Addr, benchKeys)
	for i := range benchKeys {
		consumers[i] = core.ConsumerID(fmt.Sprintf("ci-account-%06d", i))
		sources[i] = netip.AddrFrom4([4]byte{10, byte(i >> 16), byte(i >> 8), byte(i)})
	}
	r := rand.New(rand.NewPCG(1, 2))
	r.Shuffle(benchKeys, func(i, j int) { consumers[i], consumers[j] = consumers[j], consumers[i] })
	r.Shuffle(benchKeys, func(i, j int) { sources[i], sources[j] = sources[j], sources[i] })
	return consumers, sources
}

func newFilled(b *testing.B, c ratelimit.Config, consumers []core.ConsumerID, sources []netip.Addr) *ratelimit.Limiter {
	l, err := ratelimit.New(c)
	if err != nil {
		b.Fatal(err)
	}
	now := time.Now()
	for k := range benchKeys {
		l.Allow(consumers[k], sources[k], now)
	}
	return l
}

// benchWorkersLatency splits b.N calls of op over 12 goroutines, times each call, and reports the
// percentiles over all of them and the count that op refused. op gets the goroutine and the call.
func benchWorkersLatency(b *testing.B, op func(w, i int) bool) {
	took := make([][]time.Duration, benchWorkers)
	refused := make([]int, benchWorkers)
	per := max(b.N/benchWorkers, 1)
	var wg sync.WaitGroup
	b.ResetTimer()
	for w := range benchWorkers {
		took[w] = make([]time.Duration, per)
		wg.Go(func() {
			for i := range per {
				t0 := time.Now()
				ok := op(w, i)
				took[w][i] = time.Since(t0)
				if !ok {
					refused[w]++
				}
			}
		})
	}
	wg.Wait()
	b.StopTimer()
	all := slices.Concat(took...)
	slices.Sort(all)
	ns := func(d time.Duration) float64 { return float64(d) }
	b.ReportMetric(ns(all[len(all)/2]), "p50-ns")
	b.ReportMetric(ns(all[len(all)*99/100]), "p99-ns")
	b.ReportMetric(ns(all[len(all)*999/1000]), "p99.9-ns")
	b.ReportMetric(ns(all[len(all)-1]), "max-ns")
	var n int
	for _, r := range refused {
		n += r
	}
	b.ReportMetric(float64(n), "refused")
}

func heapAlloc() uint64 {
	runtime.GC()
	runtime.GC()
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	return m.HeapAlloc
}
