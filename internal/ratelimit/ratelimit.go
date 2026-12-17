// SPDX-License-Identifier: AGPL-3.0-or-later

// Package ratelimit keeps one token bucket per consumer and one per source address, or per IPv6
// /64, in memory.
// Section 3.1 of docs/go-core-architecture.md describes the data shape.
package ratelimit

import (
	"fmt"
	"hash/maphash"
	"math"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/OttawaCloudConsulting/decant-server/internal/core"
)

// Rate sets one key class's buckets: Burst tokens when full, and PerSecond tokens added each second.
type Rate struct {
	Burst     int
	PerSecond int
}

type Config struct {
	Consumer, Source Rate
}

// Result is Allow's answer. ConsumerEmpty and SourceEmpty name the buckets that had no token, and
// RetryAfter is the time until each of them holds one. A request that passes has neither, and a
// RetryAfter of 0.
type Result struct {
	ConsumerEmpty, SourceEmpty bool
	RetryAfter                 time.Duration
}

// OK reports whether the request passed.
func (r Result) OK() bool { return !r.ConsumerEmpty && !r.SourceEmpty }

const (
	shardCount = 1024
	idle       = int64(time.Minute)
	// maxRate bounds Burst and PerSecond, so a full bucket spans at most 1e18 ns and fits an int64.
	maxRate = 1_000_000_000
)

// Limiter is safe for concurrent use.
type Limiter struct {
	epoch     time.Time
	nextSweep atomic.Int64
	consumer  class[core.ConsumerID]
	source    class[netip.Addr]
}

// class holds every bucket of one key class. Each bucket is the time at which it is full again, in
// nanoseconds since New ran. Taking a token adds interval to that time, and a bucket is empty when
// the result would run more than tolerance, Burst intervals, ahead of now.
type class[K comparable] struct {
	interval, tolerance int64
	seed                maphash.Seed
	shards              [shardCount]shard[K]
}

type shard[K comparable] struct {
	mu      sync.Mutex
	full    map[K]int64
	peak    int
	minFull int64
	maxFull int64
}

// New returns a Limiter, or an error when a Rate is out of range.
func New(c Config) (*Limiter, error) {
	l := &Limiter{epoch: time.Now()}
	if err := l.consumer.init(c.Consumer); err != nil {
		return nil, fmt.Errorf("ratelimit: consumer: %w", err)
	}
	if err := l.source.init(c.Source); err != nil {
		return nil, fmt.Errorf("ratelimit: source: %w", err)
	}
	l.nextSweep.Store(math.MinInt64)
	return l, nil
}

func (c *class[K]) init(r Rate) error {
	if r.Burst < 1 || r.Burst > maxRate {
		return fmt.Errorf("burst %d is outside 1 to %d", r.Burst, maxRate)
	}
	if r.PerSecond < 1 || r.PerSecond > maxRate {
		return fmt.Errorf("per_second %d is outside 1 to %d", r.PerSecond, maxRate)
	}
	perSecond := int64(r.PerSecond)
	c.interval = (int64(time.Second) + perSecond - 1) / perSecond
	c.tolerance = int64(r.Burst) * c.interval
	c.seed = maphash.MakeSeed()
	for i := range c.shards {
		c.shards[i].minFull = math.MaxInt64
		c.shards[i].maxFull = math.MinInt64
	}
	return nil
}

// Allow takes one token from the consumer's bucket and one from the source's, or none when either
// is empty. An empty consumer skips the consumer bucket, and an invalid source skips the source
// bucket. An IPv4 source has a bucket of its own, and an IPv6 source shares one with its /64, as
// sourceKey says. Allow measures now from New's monotonic clock reading, so a caller that passes
// time.Now() is unaffected when the wall clock steps.
func (l *Limiter) Allow(consumer core.ConsumerID, source netip.Addr, now time.Time) Result {
	source = sourceKey(source)
	t := int64(now.Sub(l.epoch))
	l.sweep(t)
	var r Result
	var cs *shard[core.ConsumerID]
	var cFull int64
	if consumer != "" {
		var wait int64
		cs, cFull, wait = l.consumer.reserve(consumer, t)
		defer cs.mu.Unlock()
		if wait > 0 {
			r.ConsumerEmpty, r.RetryAfter = true, time.Duration(wait)
		}
	}
	var ss *shard[netip.Addr]
	var sFull int64
	if source.IsValid() {
		var wait int64
		ss, sFull, wait = l.source.reserve(source, t)
		defer ss.mu.Unlock()
		if wait > 0 {
			r.SourceEmpty, r.RetryAfter = true, max(r.RetryAfter, time.Duration(wait))
		}
	}
	if r.OK() {
		if cs != nil {
			cs.set(consumer, cFull)
		}
		if ss != nil {
			ss.set(source, sFull)
		}
	}
	return r
}

// sourceKey is the bucket key of a source address. An IPv4 address, or an IPv4-mapped IPv6 one, is
// its own key. An IPv6 address is keyed by its /64, without its zone: one subscriber is usually
// given a /64 or more, and can rotate through its addresses at will, so a key per address would
// let it escape the source bucket.
func sourceKey(a netip.Addr) netip.Addr {
	a = a.Unmap()
	if !a.Is6() {
		return a
	}
	p, _ := a.WithZone("").Prefix(64)
	return p.Addr()
}

// reserve locks k's shard and returns it, with the time at which k's bucket would be full after
// one more token, and how long until that token is free. A positive wait means the bucket is empty.
// Allow always reserves the consumer before the source, so two callers cannot deadlock.
func (c *class[K]) reserve(k K, now int64) (s *shard[K], full, wait int64) {
	s = &c.shards[maphash.Comparable(c.seed, k)%shardCount]
	s.mu.Lock()
	full, ok := s.full[k]
	if !ok || full < now {
		full = now
	}
	full += c.interval
	return s, full, full - now - c.tolerance
}

// sweep runs once a minute, in the first Allow call that sees the minute pass. It deletes every
// bucket that has been full for one minute, which Allow would treat exactly as a missing bucket.
func (l *Limiter) sweep(now int64) {
	next := l.nextSweep.Load()
	if now < next || !l.nextSweep.CompareAndSwap(next, now+idle) {
		return
	}
	l.consumer.sweep(now - idle)
	l.source.sweep(now - idle)
}

func (s *shard[K]) set(k K, full int64) {
	if s.full == nil {
		s.full = map[K]int64{}
	}
	s.full[k] = full
	if full < s.minFull {
		s.minFull = full
	}
	if full > s.maxFull {
		s.maxFull = full
	}
}

// sweep deletes in place, and a Go map keeps its table after a delete. Only a sweep deletes, so
// peak is the most buckets the shard's map has held. A shard left with fewer than half of that is
// copied into a new map, so memory follows the count of active keys and not its peak.
func (c *class[K]) sweep(fullBy int64) {
	for i := range c.shards {
		s := &c.shards[i]
		s.mu.Lock()
		n := len(s.full)
		if n == 0 || s.minFull > fullBy {
			s.mu.Unlock()
			continue
		}
		if s.maxFull <= fullBy {
			s.full = nil
			s.peak = 0
			s.minFull = math.MaxInt64
			s.maxFull = math.MinInt64
			s.mu.Unlock()
			continue
		}
		s.peak = max(s.peak, n)
		minF := int64(math.MaxInt64)
		maxF := int64(math.MinInt64)
		for k, full := range s.full {
			if full <= fullBy {
				delete(s.full, k)
				continue
			}
			if full < minF {
				minF = full
			}
			if full > maxF {
				maxF = full
			}
		}
		if len(s.full) == 0 {
			s.full = nil
			s.peak = 0
			s.minFull = math.MaxInt64
			s.maxFull = math.MinInt64
		} else {
			s.minFull = minF
			s.maxFull = maxF
			if len(s.full) < s.peak/2 {
				kept := make(map[K]int64, len(s.full))
				for k, full := range s.full {
					kept[k] = full
				}
				s.full, s.peak = kept, len(kept)
			}
		}
		s.mu.Unlock()
	}
}
