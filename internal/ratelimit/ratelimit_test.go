// SPDX-License-Identifier: AGPL-3.0-or-later

package ratelimit_test

import (
	"fmt"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/OttawaCloudConsulting/decant-server/internal/core"
	"github.com/OttawaCloudConsulting/decant-server/internal/ratelimit"
)

var (
	t0        = time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)
	consumerA = core.ConsumerID("ci-a")
	consumerB = core.ConsumerID("ci-b")
	sourceA   = netip.MustParseAddr("10.0.0.1")
	sourceB   = netip.MustParseAddr("2001:db8::2")
	noSource  netip.Addr
	// roomy never runs out in these tests, so the other bucket decides.
	roomy = ratelimit.Rate{Burst: 1_000_000, PerSecond: 1}
)

func newLimiter(t *testing.T, consumer, source ratelimit.Rate) *ratelimit.Limiter {
	t.Helper()
	l, err := ratelimit.New(ratelimit.Config{Consumer: consumer, Source: source})
	if err != nil {
		t.Fatal(err)
	}
	return l
}

// passes makes n calls at now and returns how many passed.
func passes(l *ratelimit.Limiter, consumer core.ConsumerID, source netip.Addr, now time.Time, n int) int {
	passed := 0
	for range n {
		if l.Allow(consumer, source, now).OK() {
			passed++
		}
	}
	return passed
}

func TestBurstThenRefill(t *testing.T) {
	burst10 := ratelimit.Rate{Burst: 10, PerSecond: 5}
	for _, c := range []struct {
		name             string
		consumer, source ratelimit.Rate
		key              core.ConsumerID
		addr             netip.Addr
		empty            ratelimit.Result
	}{
		{"consumer", burst10, roomy, consumerA, noSource, ratelimit.Result{ConsumerEmpty: true, RetryAfter: 200 * time.Millisecond}},
		{"source", roomy, burst10, "", sourceA, ratelimit.Result{SourceEmpty: true, RetryAfter: 200 * time.Millisecond}},
	} {
		t.Run(c.name, func(t *testing.T) {
			l := newLimiter(t, c.consumer, c.source)
			if got := passes(l, c.key, c.addr, t0, 10); got != 10 {
				t.Fatalf("%d of the first 10 calls passed, want 10", got)
			}
			if got := l.Allow(c.key, c.addr, t0); got != c.empty {
				t.Fatalf("11th call = %+v, want %+v", got, c.empty)
			}
			if got := l.Allow(c.key, c.addr, t0.Add(199*time.Millisecond)); got.OK() {
				t.Fatal("a call 199 ms later passed")
			}
			if got := l.Allow(c.key, c.addr, t0.Add(200*time.Millisecond)); got != (ratelimit.Result{}) {
				t.Fatalf("a call 200 ms later = %+v, want it to pass", got)
			}
			if l.Allow(c.key, c.addr, t0.Add(200*time.Millisecond)).OK() {
				t.Fatal("a second call 200 ms later passed, but only one token had refilled")
			}
		})
	}
}

func TestRetryAfterIsWhenTheCallPasses(t *testing.T) {
	for _, perSecond := range []int{3, 7, 500} {
		l := newLimiter(t, ratelimit.Rate{Burst: 1, PerSecond: perSecond}, roomy)
		l.Allow(consumerA, sourceA, t0)
		r := l.Allow(consumerA, sourceA, t0)
		if r.OK() || r.RetryAfter < time.Second/time.Duration(perSecond) {
			t.Fatalf("per second %d: second call = %+v, want refused for at least 1/%d s", perSecond, r, perSecond)
		}
		if l.Allow(consumerA, sourceA, t0.Add(r.RetryAfter-1)).OK() {
			t.Errorf("per second %d: a call 1 ns before RetryAfter %v passed", perSecond, r.RetryAfter)
		}
		if !l.Allow(consumerA, sourceA, t0.Add(r.RetryAfter)).OK() {
			t.Errorf("per second %d: a call at RetryAfter %v was refused", perSecond, r.RetryAfter)
		}
	}
}

func TestKeysDoNotShareTokens(t *testing.T) {
	two := ratelimit.Rate{Burst: 2, PerSecond: 1}
	l := newLimiter(t, two, roomy)
	if got := passes(l, consumerA, sourceA, t0, 5); got != 2 {
		t.Fatalf("consumer A: %d of 5 calls passed, want 2", got)
	}
	if got := passes(l, consumerB, sourceA, t0, 5); got != 2 {
		t.Errorf("consumer B after A emptied its bucket: %d of 5 calls passed, want 2", got)
	}
	l = newLimiter(t, roomy, two)
	if got := passes(l, consumerA, sourceA, t0, 5); got != 2 {
		t.Fatalf("source A: %d of 5 calls passed, want 2", got)
	}
	if got := passes(l, consumerA, sourceB, t0, 5); got != 2 {
		t.Errorf("source B after A emptied its bucket: %d of 5 calls passed, want 2", got)
	}
}

func TestRefusedCallTakesNothing(t *testing.T) {
	l := newLimiter(t, ratelimit.Rate{Burst: 2, PerSecond: 1}, ratelimit.Rate{Burst: 3, PerSecond: 1})
	if got := passes(l, consumerA, sourceA, t0, 2); got != 2 {
		t.Fatalf("%d of 2 calls passed, want 2", got)
	}
	// Consumer A is empty and source A holds 1 token. Every refusal leaves that token.
	if got := passes(l, consumerA, sourceA, t0, 5); got != 0 {
		t.Fatalf("%d calls passed from an empty consumer bucket", got)
	}
	if got := passes(l, consumerB, sourceA, t0, 5); got != 1 {
		t.Errorf("consumer B on source A: %d of 5 calls passed, want 1, the token the refusals left", got)
	}
	// Source A is empty and consumer B holds 1 token. Every refusal above left that token too.
	if got := passes(l, consumerB, sourceB, t0, 5); got != 1 {
		t.Errorf("consumer B on source B: %d of 5 calls passed, want 1, the token the refusals left", got)
	}
}

func TestResultNamesTheEmptyBuckets(t *testing.T) {
	// A consumer token refills in 500 ms and a source token in 1 s.
	newEmpty := func(t *testing.T) *ratelimit.Limiter {
		l := newLimiter(t, ratelimit.Rate{Burst: 1, PerSecond: 2}, ratelimit.Rate{Burst: 1, PerSecond: 1})
		l.Allow(consumerA, noSource, t0)
		l.Allow("", sourceA, t0)
		return l
	}
	for _, c := range []struct {
		name     string
		consumer core.ConsumerID
		source   netip.Addr
		want     ratelimit.Result
	}{
		{"consumer only", consumerA, sourceB, ratelimit.Result{ConsumerEmpty: true, RetryAfter: 500 * time.Millisecond}},
		{"source only", consumerB, sourceA, ratelimit.Result{SourceEmpty: true, RetryAfter: time.Second}},
		{"both, waiting for the slower", consumerA, sourceA, ratelimit.Result{ConsumerEmpty: true, SourceEmpty: true, RetryAfter: time.Second}},
		{"neither", consumerB, sourceB, ratelimit.Result{}},
	} {
		t.Run(c.name, func(t *testing.T) {
			got := newEmpty(t).Allow(c.consumer, c.source, t0)
			if got != c.want {
				t.Errorf("Allow = %+v, want %+v", got, c.want)
			}
			if got.OK() != (c.want == ratelimit.Result{}) {
				t.Errorf("OK() = %v for %+v", got.OK(), got)
			}
		})
	}
}

func TestEmptyKeysSkipTheirBucket(t *testing.T) {
	one := ratelimit.Rate{Burst: 1, PerSecond: 1}
	three := ratelimit.Rate{Burst: 3, PerSecond: 1}
	l := newLimiter(t, one, three)
	if got := passes(l, "", sourceA, t0, 5); got != 3 {
		t.Errorf("no consumer: %d of 5 calls passed, want the source's 3", got)
	}
	l = newLimiter(t, three, one)
	if got := passes(l, consumerA, noSource, t0, 5); got != 3 {
		t.Errorf("no source: %d of 5 calls passed, want the consumer's 3", got)
	}
	if got := passes(l, "", noSource, t0, 100); got != 100 {
		t.Errorf("no consumer and no source: %d of 100 calls passed, want all", got)
	}
}

func TestOlderNowEarnsNothing(t *testing.T) {
	l := newLimiter(t, ratelimit.Rate{Burst: 1, PerSecond: 1}, roomy)
	if !l.Allow(consumerA, noSource, t0).OK() {
		t.Fatal("first call refused")
	}
	if l.Allow(consumerA, noSource, t0.Add(-10*time.Second)).OK() {
		t.Error("a call 10 s in the past passed")
	}
	if !l.Allow(consumerA, noSource, t0.Add(time.Second)).OK() {
		t.Error("a call 1 s later was refused after a refused call from the past")
	}
	if l.Allow(consumerA, noSource, t0.Add(500*time.Millisecond)).OK() {
		t.Error("a call 500 ms in the past passed after the bucket's next token was taken")
	}
}

// TestConcurrentCallsAdmitExactly runs 12 goroutines making 100,000 calls over 100 ticks of a test
// clock, 10 ms apart. Each tick's calls share one now, so the count cannot depend on scheduling.
func TestConcurrentCallsAdmitExactly(t *testing.T) {
	const (
		workers  = 12
		ticks    = 100
		perTick  = 1_000
		tick     = 10 * time.Millisecond
		burst    = 50
		refill   = 1_000 // one token a millisecond
		srcBurst = 5_000
	)
	l := newLimiter(t, ratelimit.Rate{Burst: burst, PerSecond: refill}, ratelimit.Rate{Burst: srcBurst, PerSecond: refill})
	var admitted, made atomic.Int64
	for k := range ticks {
		now := t0.Add(time.Duration(k) * tick)
		var next atomic.Int64
		var wg sync.WaitGroup
		for range workers {
			wg.Go(func() {
				for next.Add(1) <= perTick {
					made.Add(1)
					if l.Allow(consumerA, sourceA, now).OK() {
						admitted.Add(1)
					}
				}
			})
		}
		wg.Wait()
	}
	span := (ticks - 1) * tick
	want := burst + int64(span/time.Millisecond)
	if made.Load() != ticks*perTick || admitted.Load() != want {
		t.Errorf("admitted %d of %d calls, want %d: the burst plus %v of refill", admitted.Load(), made.Load(), want, span)
	}
	// The source bucket gave one token to each admitted call and none to the refused ones.
	end := t0.Add(span)
	left := srcBurst + int(span/time.Millisecond) - int(want)
	if got := passes(l, "", sourceA, end, 2*srcBurst); got != left {
		t.Errorf("source bucket held %d tokens after the run, want %d", got, left)
	}
}

func TestIdleBucketsAreDeleted(t *testing.T) {
	ten := ratelimit.Rate{Burst: 10, PerSecond: 10}
	l := newLimiter(t, ten, ten)
	sweep := func(at time.Duration) int {
		l.Allow("", noSource, t0.Add(at))
		return ratelimit.Buckets(l)
	}
	l.Allow(consumerA, sourceA, t0) // full again 100 ms later
	if got := sweep(time.Minute); got != 2 {
		t.Errorf("after the sweep at 1 min, %d buckets, want consumer A's and source A's, full for 59.9 s", got)
	}
	l.Allow(consumerB, sourceB, t0.Add(90*time.Second))
	if got := sweep(2 * time.Minute); got != 2 {
		t.Errorf("after the sweep at 2 min, %d buckets, want consumer B's and source B's, full for 29.9 s", got)
	}
	if got := sweep(3 * time.Minute); got != 0 {
		t.Errorf("after the sweep at 3 min, %d buckets, want 0", got)
	}
}

func TestSweepKeepsBucketsThatAreNotFull(t *testing.T) {
	l := newLimiter(t, ratelimit.Rate{Burst: 100, PerSecond: 1}, roomy)
	if got := passes(l, consumerA, noSource, t0, 100); got != 100 {
		t.Fatalf("%d of 100 calls passed", got)
	}
	// The call at 1 min sweeps first. Consumer A is full again only at 100 s, so it keeps its debt.
	if got := passes(l, consumerA, noSource, t0.Add(time.Minute), 100); got != 60 {
		t.Errorf("after the sweep, %d calls passed, want the 60 tokens refilled in a minute", got)
	}
}

// TestSweepKeepsDebtAmongIdleBuckets fills 4,096 consumers and 4,096 sources, about 4 to a shard.
// One key in 8 takes its whole burst and still owes tokens at the sweep, and the rest go idle. 12
// goroutines then call Allow for the owing keys, and the first of those calls sweeps.
func TestSweepKeepsDebtAmongIdleBuckets(t *testing.T) {
	const (
		keys    = 4_096
		every   = 8
		workers = 12
	)
	rate := ratelimit.Rate{Burst: 100, PerSecond: 1}
	l := newLimiter(t, rate, rate)
	consumers := make([]core.ConsumerID, keys)
	sources := make([]netip.Addr, keys)
	for i := range keys {
		consumers[i] = core.ConsumerID(fmt.Sprintf("ci-%04d", i))
		sources[i] = netip.AddrFrom4([4]byte{10, 1, byte(i >> 8), byte(i)})
		take := 1
		if i%every == 0 {
			take = rate.Burst
		}
		passes(l, consumers[i], sources[i], t0, take)
	}
	// Idle buckets are full at 1 s and owing ones at 100 s. The sweep at 61 s deletes the idle ones.
	at := t0.Add(61 * time.Second)
	passed := make([]int, keys)
	var wg sync.WaitGroup
	for w := range workers {
		wg.Go(func() {
			for i := w * every; i < keys; i += workers * every {
				passed[i] = passes(l, consumers[i], sources[i], at, rate.Burst)
			}
		})
	}
	wg.Wait()
	for i := 0; i < keys; i += every {
		if passed[i] != 61 {
			t.Errorf("key %d: %d calls passed after the sweep, want the 61 tokens refilled in 61 s", i, passed[i])
		}
	}
	if got, want := ratelimit.Buckets(l), 2*keys/every; got != want {
		t.Errorf("%d buckets after the sweep, want the %d owing ones", got, want)
	}
}

func TestNewRefusesRatesOutOfRange(t *testing.T) {
	ok := ratelimit.Rate{Burst: 1, PerSecond: 1}
	for _, r := range []ratelimit.Rate{
		{Burst: 0, PerSecond: 1},
		{Burst: -1, PerSecond: 1},
		{Burst: 1, PerSecond: 0},
		{Burst: 1, PerSecond: -1},
		{Burst: 1_000_000_001, PerSecond: 1},
		{Burst: 1, PerSecond: 1_000_000_001},
	} {
		if _, err := ratelimit.New(ratelimit.Config{Consumer: r, Source: ok}); err == nil {
			t.Errorf("consumer %+v: New succeeded", r)
		}
		if _, err := ratelimit.New(ratelimit.Config{Consumer: ok, Source: r}); err == nil {
			t.Errorf("source %+v: New succeeded", r)
		}
	}
	if _, err := ratelimit.New(ratelimit.Config{
		Consumer: ok,
		Source:   ratelimit.Rate{Burst: 1_000_000_000, PerSecond: 1_000_000_000},
	}); err != nil {
		t.Errorf("rates at both ends of the range: %v", err)
	}
}

// TestIPv6SourcesShareTheirSlash64 checks that a client cannot escape its source bucket by
// rotating through the addresses of its IPv6 /64, while another /64 and each IPv4 address keep
// buckets of their own.
func TestIPv6SourcesShareTheirSlash64(t *testing.T) {
	l := newLimiter(t, roomy, ratelimit.Rate{Burst: 10, PerSecond: 1})
	for i := range 10 {
		a := netip.MustParseAddr("2001:db8:1:2::").As16()
		a[8], a[15] = byte(i), byte(i+1)
		if res := l.Allow("", netip.AddrFrom16(a), t0); !res.OK() {
			t.Fatalf("request %d from %s: %+v, want it to pass", i+1, netip.AddrFrom16(a), res)
		}
	}
	if n := ratelimit.Buckets(l); n != 1 {
		t.Errorf("10 addresses in one /64 hold %d buckets, want 1", n)
	}
	for _, s := range []string{"2001:db8:1:2:ffff:ffff:ffff:ffff", "2001:db8:1:2::9%eth0"} {
		if res := l.Allow("", netip.MustParseAddr(s), t0); !res.SourceEmpty {
			t.Errorf("an 11th address in the drained /64, %s: %+v, want SourceEmpty", s, res)
		}
	}
	if res := l.Allow("", netip.MustParseAddr("2001:db8:1:3::1"), t0); !res.OK() {
		t.Errorf("another /64: %+v, want it to pass", res)
	}

	v4 := newLimiter(t, roomy, ratelimit.Rate{Burst: 1, PerSecond: 1})
	if !v4.Allow("", netip.MustParseAddr("10.0.0.1"), t0).OK() || !v4.Allow("", netip.MustParseAddr("10.0.0.2"), t0).OK() {
		t.Error("two IPv4 addresses share a bucket, want one each")
	}
	if res := v4.Allow("", netip.MustParseAddr("::ffff:10.0.0.1"), t0); !res.SourceEmpty {
		t.Errorf("10.0.0.1 written as IPv4-mapped IPv6: %+v, want its drained IPv4 bucket", res)
	}
}
