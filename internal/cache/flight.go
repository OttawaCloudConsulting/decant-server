// SPDX-License-Identifier: AGPL-3.0-or-later

package cache

import (
	"context"
	"sync"
)

// group runs one call per key at a time and hands its result to every caller that asked while it
// ran. The call runs on a context detached from the caller that started it, so that caller
// leaving does not fail the others, and it is cancelled once every caller has left.
type group[T any] struct {
	active sync.WaitGroup
	mu     sync.Mutex
	m      map[string]*flight[T]
}

type flight[T any] struct {
	done    chan struct{}
	val     T
	err     error
	waiters int
	cancel  context.CancelFunc
}

func (g *group[T]) do(ctx context.Context, key string, fn func(context.Context) (T, error)) (T, error) {
	g.mu.Lock()
	f, ok := g.m[key]
	if !ok {
		if g.m == nil {
			g.m = map[string]*flight[T]{}
		}
		fctx, cancel := context.WithCancel(context.WithoutCancel(ctx))
		f = &flight[T]{done: make(chan struct{}), cancel: cancel}
		g.m[key] = f
		g.active.Go(func() {
			f.val, f.err = fn(fctx)
			cancel()
			g.forget(key, f)
			close(f.done)
		})
	}
	f.waiters++
	g.mu.Unlock()
	select {
	case <-f.done:
		return f.val, f.err
	case <-ctx.Done():
		g.mu.Lock()
		f.waiters--
		if f.waiters == 0 {
			f.cancel()
			if g.m[key] == f {
				delete(g.m, key)
			}
		}
		g.mu.Unlock()
		var zero T
		return zero, ctx.Err()
	}
}

func (g *group[T]) forget(key string, f *flight[T]) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.m[key] == f {
		delete(g.m, key)
	}
}
