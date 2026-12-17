// SPDX-License-Identifier: AGPL-3.0-or-later

// Package fs stores blobs as files under one root directory. A blob is written to
// root/staging, synced, and renamed to root/sha256/<first two hex digits>/<digest>, so a reader
// sees either the whole blob or no file.
package fs

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"hash"
	"io"
	"os"
	"path/filepath"

	"github.com/OttawaCloudConsulting/decant-server/internal/cache/blob"
)

type Store struct {
	root string
	lock *os.File
}

// New opens the store at root, creating its directories. It deletes whatever a crashed process
// left in staging, so only one process may use root at a time.
func New(root string) (*Store, error) {
	if err := os.MkdirAll(root, 0o700); err != nil {
		return nil, err
	}
	root = filepath.Clean(root)
	lock, err := lockDirectory(root)
	if err != nil {
		return nil, err
	}
	s := &Store{root: root, lock: lock}
	if err := s.prepare(); err != nil {
		s.Close()
		return nil, err
	}
	return s, nil
}

// Close releases the directory after all users of the store have stopped.
func (s *Store) Close() error { return s.lock.Close() }

func (s *Store) prepare() error {
	if err := os.RemoveAll(s.staging()); err != nil {
		return err
	}
	if err := os.MkdirAll(s.staging(), 0o700); err != nil {
		return err
	}
	for i := range 256 {
		if err := os.MkdirAll(filepath.Join(s.root, "sha256", fmt.Sprintf("%02x", i)), 0o700); err != nil {
			return err
		}
	}
	return syncDir(filepath.Join(s.root, "sha256"))
}

func (s *Store) staging() string { return filepath.Join(s.root, "staging") }

func (s *Store) path(d blob.Digest) string {
	hex := d.String()
	return filepath.Join(s.root, "sha256", hex[:2], hex)
}

func (s *Store) Stage(ctx context.Context) (blob.Staged, error) {
	f, err := os.CreateTemp(s.staging(), "blob-")
	if err != nil {
		return nil, err
	}
	return &staged{s: s, f: f, h: sha256.New()}, nil
}

func (s *Store) Open(ctx context.Context, d blob.Digest) (io.ReadCloser, error) {
	return os.Open(s.path(d))
}

type staged struct {
	s    *Store
	f    *os.File
	h    hash.Hash
	done bool
}

func (w *staged) Write(p []byte) (int, error) {
	n, err := w.f.Write(p)
	w.h.Write(p[:n])
	return n, err
}

func (w *staged) Commit(ctx context.Context) (blob.Digest, error) {
	var d blob.Digest
	if w.done {
		return d, errors.New("blob: commit of a finished blob")
	}
	w.h.Sum(d[:0])
	final := w.s.path(d)
	err := w.f.Sync()
	err = errors.Join(err, w.f.Close())
	if err == nil {
		err = os.Rename(w.f.Name(), final)
	}
	w.done = true
	if err != nil {
		os.Remove(w.f.Name())
		return d, err
	}
	return d, syncDir(filepath.Dir(final))
}

func (w *staged) Abort() error {
	if w.done {
		return nil
	}
	w.done = true
	return errors.Join(w.f.Close(), os.Remove(w.f.Name()))
}

// syncDir makes a rename into dir durable.
func syncDir(dir string) error {
	f, err := os.Open(dir)
	if err != nil {
		return err
	}
	return errors.Join(f.Sync(), f.Close())
}
