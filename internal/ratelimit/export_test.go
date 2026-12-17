// SPDX-License-Identifier: AGPL-3.0-or-later

package ratelimit

// Buckets returns the number of buckets l holds, over both key classes.
func Buckets(l *Limiter) int {
	return buckets(&l.consumer) + buckets(&l.source)
}

func buckets[K comparable](c *class[K]) int {
	n := 0
	for i := range c.shards {
		s := &c.shards[i]
		s.mu.Lock()
		n += len(s.full)
		s.mu.Unlock()
	}
	return n
}
