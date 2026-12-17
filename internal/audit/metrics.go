// SPDX-License-Identifier: AGPL-3.0-or-later

package audit

import (
	"expvar"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

// The audit map in expvar holds commit_wait, the time from Record queueing an event to the end
// of its batch's write, committed or not, and queue_depth, the events waiting for the writer.
// Both are per process: every Writer in the process adds to them.
var (
	commitWait histogram
	queueDepth expvar.Int
)

func init() {
	m := expvar.NewMap("audit")
	m.Set("commit_wait", &commitWait)
	m.Set("queue_depth", &queueDepth)
}

var bounds = [...]time.Duration{
	100 * time.Microsecond, 250 * time.Microsecond, 500 * time.Microsecond,
	time.Millisecond, 2500 * time.Microsecond, 5 * time.Millisecond,
	10 * time.Millisecond, 25 * time.Millisecond, 50 * time.Millisecond,
	100 * time.Millisecond, 250 * time.Millisecond, 500 * time.Millisecond,
	time.Second, 2500 * time.Millisecond,
}

// histogram counts durations in fixed buckets. Bucket i counts durations up to bounds[i] and
// above bounds[i-1]; the last bucket counts everything above the last bound.
type histogram struct {
	buckets [len(bounds) + 1]atomic.Uint64
	sum     atomic.Int64
}

func (h *histogram) observe(d time.Duration) {
	i, _ := slices.BinarySearch(bounds[:], d)
	h.buckets[i].Add(1)
	h.sum.Add(int64(d))
}

// String implements expvar.Var: {"count":n,"sum_ms":s,"buckets":[{"le_ms":"0.1","count":n},...]}.
func (h *histogram) String() string {
	var b strings.Builder
	var count uint64
	b.WriteString(`"buckets":[`)
	for i := range h.buckets {
		n := h.buckets[i].Load()
		count += n
		le := "+Inf"
		if i < len(bounds) {
			le = strconv.FormatFloat(float64(bounds[i])/float64(time.Millisecond), 'f', -1, 64)
		}
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(`{"le_ms":"` + le + `","count":` + strconv.FormatUint(n, 10) + `}`)
	}
	b.WriteByte(']')
	sum := strconv.FormatFloat(float64(h.sum.Load())/float64(time.Millisecond), 'f', 3, 64)
	return `{"count":` + strconv.FormatUint(count, 10) + `,"sum_ms":` + sum + `,` + b.String() + `}`
}
