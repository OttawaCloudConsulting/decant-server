// SPDX-License-Identifier: AGPL-3.0-or-later

package audit

import (
	"context"
	"fmt"
	"sync"
	"time"

	"github.com/OttawaCloudConsulting/decant-server/internal/store"
)

const defaultQueueSize = 1024

type Config struct {
	// QueueSize bounds how many events wait for the writer, and so how many one batch commits.
	// Record fails with ErrQueueFull beyond it. Zero means 1024.
	QueueSize int
}

// Writer is the process's group-commit Recorder. One goroutine takes every event waiting in a
// bounded queue, commits them in one store.Write, and then releases every caller in that batch.
type Writer struct {
	db *store.DB
	// mu orders Close against Record's send, so that nothing is sent on a closed queue.
	mu     sync.RWMutex
	closed bool
	queue  chan *pending
	done   chan struct{}
}

var _ Recorder = (*Writer)(nil)

type pending struct {
	args   []any
	queued time.Time
	// result has room for one value, so the writer never waits for a caller that gave up.
	result chan error
}

// New applies the audit schema to db and starts the writer.
func New(ctx context.Context, db *store.DB, cfg Config) (*Writer, error) {
	if err := db.Migrate(ctx, schema); err != nil {
		return nil, err
	}
	w := newWriter(db, cfg)
	go w.run()
	return w, nil
}

func newWriter(db *store.DB, cfg Config) *Writer {
	size := cfg.QueueSize
	if size <= 0 {
		size = defaultQueueSize
	}
	return &Writer{db: db, queue: make(chan *pending, size), done: make(chan struct{})}
}

// Record queues ev and waits until the batch holding it commits. It returns a receipt only for
// a committed event. Every caller in a batch whose write or commit fails gets that error. When
// ctx ends first, Record returns ctx.Err(), and the event may still commit: no receipt does not
// mean no row. Record must not be called inside a store.Write callback, since the batch waits
// for that callback's transaction. Use RecordTx there.
func (w *Writer) Record(ctx context.Context, ev Event) (Receipt, error) {
	if err := ctx.Err(); err != nil {
		return Receipt{}, err
	}
	args, err := encode(&ev)
	if err != nil {
		return Receipt{}, err
	}
	p := &pending{args: args, queued: time.Now(), result: make(chan error, 1)}
	if err := w.enqueue(p); err != nil {
		return Receipt{}, err
	}
	select {
	case err := <-p.result:
		if err != nil {
			return Receipt{}, err
		}
		return Receipt{EventID: ev.ID}, nil
	case <-ctx.Done():
		return Receipt{}, ctx.Err()
	}
}

func (w *Writer) enqueue(p *pending) error {
	w.mu.RLock()
	defer w.mu.RUnlock()
	if w.closed {
		return ErrClosed
	}
	queueDepth.Add(1)
	select {
	case w.queue <- p:
		return nil
	default:
		queueDepth.Add(-1)
		return ErrQueueFull
	}
}

// RecordTx writes ev inside tx, so it commits or rolls back with the change it describes.
func (w *Writer) RecordTx(tx store.Tx, ev Event) error {
	args, err := encode(&ev)
	if err != nil {
		return err
	}
	return insert(tx, args)
}

// Close stops accepting events, commits the ones already queued, and returns when the writer
// has stopped. Record returns ErrClosed afterwards.
func (w *Writer) Close() {
	w.mu.Lock()
	if !w.closed {
		w.closed = true
		close(w.queue)
	}
	w.mu.Unlock()
	<-w.done
}

func (w *Writer) run() {
	defer close(w.done)
	batch := make([]*pending, 0, cap(w.queue))
	rows := make([][]any, 0, cap(w.queue))
	for first := range w.queue {
		batch = append(batch[:0], first)
	drain:
		for len(batch) < cap(w.queue) {
			select {
			case p, ok := <-w.queue:
				if !ok {
					break drain
				}
				batch = append(batch, p)
			default:
				break drain
			}
		}
		queueDepth.Add(-int64(len(batch)))
		rows = rows[:0]
		for _, p := range batch {
			rows = append(rows, p.args)
		}
		err := w.db.Write(context.Background(), func(tx store.Tx) error {
			return insert(tx, rows...)
		})
		if err != nil {
			err = fmt.Errorf("audit: batch of %d events: %w", len(batch), err)
		}
		now := time.Now()
		for _, p := range batch {
			commitWait.observe(now.Sub(p.queued))
			p.result <- err
		}
	}
}
