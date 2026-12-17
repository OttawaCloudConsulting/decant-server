// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build unix

package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

// ReadOffline reads a stopped, checkpointed database without creating SQLite side files.
// The caller must keep the database offline for the entire read.
func ReadOffline(ctx context.Context, path string, fn func(Tx) error) error {
	abs, err := filepath.Abs(path)
	if err != nil {
		return err
	}
	if _, err := CheckOffline(abs); err != nil {
		return err
	}
	db, err := sql.Open("sqlite", dsn(abs, false)+"&mode=ro&immutable=1")
	if err != nil {
		return err
	}
	defer db.Close()
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	return fn(Tx{ctx, tx})
}

// CheckOffline returns the file identity only if an immutable read is safe.
func CheckOffline(abs string) (os.FileInfo, error) {
	info, err := os.Lstat(abs)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Sys().(*syscall.Stat_t).Nlink != 1 {
		return nil, fmt.Errorf("store: expected a regular database file without links at %q", abs)
	}
	// An immutable connection could miss committed rows that only exist in the WAL.
	for _, suffix := range []string{"-wal", "-shm", "-journal"} {
		if _, err := os.Lstat(abs + suffix); err == nil {
			return nil, fmt.Errorf("store: found %q, use a cleanly stopped database", abs+suffix)
		} else if !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
	}
	return info, nil
}

// LockOffline excludes SQLite writers and the backup tool. Apply also excludes
// readers. Keep the descriptor and the immutable transaction open until done:
// closing any descriptor for this inode releases process-wide POSIX locks.
func LockOffline(path string, exclusive bool) (*os.File, error) {
	initial, err := CheckOffline(path)
	if err != nil {
		return nil, err
	}
	mode, lock := os.O_RDONLY, syscall.F_RDLCK
	if exclusive {
		mode, lock = os.O_RDWR, syscall.F_WRLCK
	}
	db, err := os.OpenFile(path, mode|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	if err := syscall.FcntlFlock(db.Fd(), syscall.F_SETLK, &syscall.Flock_t{Type: int16(lock)}); err != nil {
		db.Close()
		return nil, fmt.Errorf("store: cannot lock database: %w", err)
	}
	info, err := db.Stat()
	if err != nil || !os.SameFile(initial, info) {
		db.Close()
		return nil, errors.New("store: database changed")
	}
	return db, nil
}
