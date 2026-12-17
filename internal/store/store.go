// SPDX-License-Identifier: AGPL-3.0-or-later

// Package store owns the database handle: serialized writes, pooled reads and per-package migrations.
package store

import (
	"context"
	"database/sql"
	"errors"
	"expvar"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"sync/atomic"
	"time"

	_ "modernc.org/sqlite"
)

// reads counts Read calls in the process, as reads in the store map in expvar.
var reads expvar.Int

func init() { expvar.NewMap("store").Set("reads", &reads) }

// DB is one SQLite database in WAL mode, with one write connection and a pool of query-only
// read connections.
type DB struct {
	write *sql.DB
	read  *sql.DB
	// writer holds one token while a Write runs. The runtime wakes blocked channel senders in
	// arrival order, while database/sql hands a freed connection to a random waiter, so queueing
	// here keeps the tail of the wait short.
	writer  chan struct{}
	onWrite func(held time.Duration)
	closed  atomic.Bool
	epochMu sync.RWMutex
	epochs  map[string]*atomic.Uint64
}

type Config struct {
	Path string
	// OnWrite, when set, is called after every write transaction, committed or not, with how
	// long it held the writer, from taking it to commit or rollback.
	OnWrite func(held time.Duration)
}

// Tx is the transaction a Write or Read callback receives. It is valid only until the callback
// returns, and every statement runs under the context given to Write or Read.
type Tx struct {
	ctx context.Context
	tx  *sql.Tx
}

func (t Tx) Exec(query string, args ...any) (sql.Result, error) {
	return t.tx.ExecContext(t.ctx, query, args...)
}

func (t Tx) Query(query string, args ...any) (*sql.Rows, error) {
	return t.tx.QueryContext(t.ctx, query, args...)
}

func (t Tx) QueryRow(query string, args ...any) *sql.Row {
	return t.tx.QueryRowContext(t.ctx, query, args...)
}

// Prepare returns a statement that is closed when the transaction ends.
func (t Tx) Prepare(query string) (*sql.Stmt, error) {
	return t.tx.PrepareContext(t.ctx, query)
}

// Open opens or creates the database at cfg.Path and its schema_version table.
func Open(ctx context.Context, cfg Config) (*DB, error) {
	abs, err := filepath.Abs(cfg.Path)
	if err != nil {
		return nil, err
	}
	if err := private(abs); err != nil {
		return nil, fmt.Errorf("store: open %s: %w", abs, err)
	}
	write, err := sql.Open("sqlite", dsn(abs, true))
	if err != nil {
		return nil, err
	}
	write.SetMaxOpenConns(1)
	write.SetMaxIdleConns(1)
	var mode string
	if err := write.QueryRowContext(ctx, "PRAGMA journal_mode").Scan(&mode); err != nil {
		write.Close()
		return nil, fmt.Errorf("store: open %s: %w", abs, err)
	}
	if mode != "wal" {
		write.Close()
		return nil, fmt.Errorf("store: open %s: journal mode is %q, not wal", abs, mode)
	}
	read, err := sql.Open("sqlite", dsn(abs, false))
	if err != nil {
		write.Close()
		return nil, err
	}
	readers := max(4, runtime.GOMAXPROCS(0))
	read.SetMaxOpenConns(readers)
	read.SetMaxIdleConns(readers)
	db := &DB{write: write, read: read, writer: make(chan struct{}, 1), onWrite: cfg.OnWrite, epochs: map[string]*atomic.Uint64{}}
	err = db.Write(ctx, func(tx Tx) error {
		_, err := tx.Exec(`CREATE TABLE IF NOT EXISTS schema_version (
			owner   TEXT PRIMARY KEY,
			version INTEGER NOT NULL
		) STRICT`)
		return err
	})
	if err != nil {
		db.Close()
		return nil, fmt.Errorf("store: open %s: %w", abs, err)
	}
	return db, nil
}

// private makes the database file at abs, and the -wal and -shm files beside it if they exist,
// readable and writable by their owner only, creating the database file if it is missing. SQLite
// creates the -wal and -shm files with the database file's mode, so they follow. The database
// holds password hashes, the key that seals sign-in state and the audit trail, and an older
// version created it with the umask's mode.
func private(abs string) error {
	f, err := os.OpenFile(abs, os.O_RDONLY|os.O_CREATE, 0o600)
	if err != nil {
		return err
	}
	f.Close()
	for _, name := range []string{abs, abs + "-wal", abs + "-shm"} {
		info, err := os.Stat(name)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		if info.Mode().Perm() != 0o600 {
			if err := os.Chmod(name, 0o600); err != nil {
				return err
			}
		}
	}
	return nil
}

// dsn names the file as a URI so that '?' and '#' in the path stay part of it. synchronous=FULL
// calls fsync on the WAL at every commit. On Linux that makes a commit survive power loss. On
// darwin, fsync leaves data in the drive's cache, so a commit survives a process or kernel crash
// but not certainly a power cut; fullfsync would close that at about 4 ms per commit.
func dsn(abs string, write bool) string {
	q := url.Values{"_busy_timeout": {"5000"}}
	if write {
		q.Set("_journal_mode", "WAL")
		q.Set("_synchronous", "FULL")
		q.Set("_foreign_keys", "1")
		q.Set("_txlock", "immediate")
	} else {
		q.Set("_query_only", "1")
	}
	return "file:" + (&url.URL{Path: abs}).EscapedPath() + "?" + q.Encode()
}

func (db *DB) Close() error {
	db.closed.Store(true)
	return errors.Join(db.read.Close(), db.write.Close())
}

// Closed reports whether Close has been called.
func (db *DB) Closed() bool {
	return db.closed.Load()
}

// Epoch returns the current in-process write epoch for owner.
func (db *DB) Epoch(owner string) uint64 {
	return db.epochCounter(owner).Load()
}

// BumpEpoch advances the in-process write epoch for owner.
func (db *DB) BumpEpoch(owner string) uint64 {
	return db.epochCounter(owner).Add(1)
}

func (db *DB) epochCounter(owner string) *atomic.Uint64 {
	db.epochMu.RLock()
	c := db.epochs[owner]
	db.epochMu.RUnlock()
	if c != nil {
		return c
	}
	db.epochMu.Lock()
	c = db.epochs[owner]
	if c == nil {
		c = &atomic.Uint64{}
		db.epochs[owner] = c
	}
	db.epochMu.Unlock()
	return c
}

// Write runs fn in a write transaction and commits it when fn returns nil. Callbacks run one at
// a time, in arrival order, so no caller sees SQLITE_BUSY from another. A caller still waiting
// when ctx ends gets ctx.Err(). fn must not call Write: the inner call waits for the outer one
// and returns only when its context ends.
func (db *DB) Write(ctx context.Context, fn func(Tx) error) error {
	select {
	case db.writer <- struct{}{}:
	case <-ctx.Done():
		return ctx.Err()
	}
	start := time.Now()
	defer func() {
		<-db.writer
		if db.onWrite != nil {
			db.onWrite(time.Since(start))
		}
	}()
	tx, err := db.write.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := fn(Tx{ctx, tx}); err != nil {
		return err
	}
	return tx.Commit()
}

// Read runs fn in a read transaction on the pool. fn sees one consistent snapshot that includes
// every Write committed before Read began, and any statement that writes fails.
func (db *DB) Read(ctx context.Context, fn func(Tx) error) error {
	reads.Add(1)
	return db.readTx(ctx, fn)
}

// ReadMetrics keeps diagnostic samples out of the Read counter that probes
// use to measure the SQL cost of a request.
func (db *DB) ReadMetrics(fn func(Tx) error) error {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	return db.readTx(ctx, fn)
}

func (db *DB) readTx(ctx context.Context, fn func(Tx) error) error {
	tx, err := db.read.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	return fn(Tx{ctx, tx})
}
