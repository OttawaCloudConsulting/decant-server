// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build live

package ratelimit_test

import (
	"testing"
	"time"

	"github.com/OttawaCloudConsulting/decant-server/internal/ratelimit"
)

// TestRealClock calls Allow 2,000 times a second for 10 s on the real clock, each call due at a
// fixed offset from the start. A burst of 1,000 and a refill of 500 a second admit 6,000.
func TestRealClock(t *testing.T) {
	const (
		calls = 20_000
		every = 500 * time.Microsecond
		want  = 6_000
	)
	rate := ratelimit.Rate{Burst: 1_000, PerSecond: 500}
	l := newLimiter(t, rate, rate)
	admitted := 0
	start := time.Now()
	for i := range calls {
		if wait := time.Until(start.Add(time.Duration(i) * every)); wait > 0 {
			time.Sleep(wait)
		}
		if l.Allow(consumerA, sourceA, time.Now()).OK() {
			admitted++
		}
	}
	took := time.Since(start)
	t.Logf("admitted %d of %d calls in %v", admitted, calls, took)
	if admitted < want*99/100 || admitted > want*101/100 {
		t.Errorf("admitted %d, want %d within 1%%", admitted, want)
	}
}
