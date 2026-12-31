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
	"strings"

	"github.com/OttawaCloudConsulting/decant-server/internal/cache/blob"
)

type Store struct {
	root      string
	sha256Dir string
	lock      *os.File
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
	s := &Store{
		root:      root,
		sha256Dir: filepath.Join(root, "sha256") + string(filepath.Separator),
		lock:      lock,
	}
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

const hexDigits = "0123456789abcdef"

func (s *Store) path(d blob.Digest) string {
	dir := s.sha256Dir
	if dir == "" {
		dir = filepath.Join(s.root, "sha256") + string(filepath.Separator)
	}
	var buf [512]byte
	need := len(dir) + 2 + 1 + 64
	var out []byte
	if need <= len(buf) {
		out = buf[:need]
	} else {
		out = make([]byte, need)
	}
	n := copy(out, dir)
	out[n] = hexDigits[d[0]>>4]
	out[n+1] = hexDigits[d[0]&0x0f]
	out[n+2] = filepath.Separator
	n += 3
	for _, b := range d {
		out[n] = hexDigits[b>>4]
		out[n+1] = hexDigits[b&0x0f]
		n += 2
	}
	return string(out)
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

// OpenRange opens a committed blob starting at byte offset. When length is negative, it returns
// the underlying *os.File positioned at offset so callers can stream to EOF with sendfile;
// otherwise it caps reads to length bytes without reading beyond the range.
func (s *Store) OpenRange(ctx context.Context, d blob.Digest, offset, length int64) (io.ReadCloser, error) {
	if offset < 0 {
		return nil, fmt.Errorf("blob: negative range offset %d", offset)
	}
	f, err := os.Open(s.path(d))
	if err != nil {
		return nil, err
	}
	if offset > 0 {
		if _, err := f.Seek(offset, io.SeekStart); err != nil {
			f.Close()
			return nil, err
		}
	}
	if length < 0 {
		return f, nil
	}
	return &rangeFile{f: f, lr: io.LimitedReader{R: f, N: length}}, nil
}

type rangeFile struct {
	f  *os.File
	lr io.LimitedReader
}

func (r *rangeFile) Read(p []byte) (int, error) { return r.lr.Read(p) }
func (r *rangeFile) Close() error               { return r.f.Close() }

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

// Sum256 returns the SHA-256 digest of all bytes written to w so far without mutating hash
// state or committing the blob.
func (w *staged) Sum256() blob.Digest {
	var d blob.Digest
	w.h.Sum(d[:0])
	return d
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
		err = publish(w.f.Name(), final, d)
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

const marker = ".decant-catalog"

func binding(id, db, root string) string { return id + " " + db + " " + root + "\n" }

// bind writes the marker that ties root to a catalog ID and database. A restore copies the catalog
// ID but changes both file IDs. A database copy alone must never authorize deletion.
func (s *Store) bind(id, db, root string) error {
	want := binding(id, db, root)
	old, err := readMarker(s.root)
	if err == nil {
		if old == want {
			return nil
		}
		fields := strings.Fields(old)
		if len(fields) != 3 || fields[0] != id || fields[2] == root {
			return errors.New("cache: blob directory already belongs to a different database")
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	f, err := os.CreateTemp(s.staging(), "catalog-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.WriteString(want)
	if err := errors.Join(err, f.Sync(), f.Close()); err != nil {
		return err
	}
	if err := os.Rename(f.Name(), filepath.Join(s.root, marker)); err != nil {
		return err
	}
	return syncDir(s.root)
}

func shardDigest(shard, name string) (blob.Digest, bool) {
	d, err := blob.ParseDigest(name)
	return d, err == nil && d.String() == name && name[:2] == shard
}

// A layer may take seconds to hash. Stop between reads when the app quits.
type digestReader struct {
	ctx  context.Context
	file *os.File
}

func (r digestReader) Read(b []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.file.Read(b)
}

func digestOf(ctx context.Context, f *os.File) (blob.Digest, error) {
	h := sha256.New()
	_, err := io.Copy(h, digestReader{ctx, f})
	return blob.Digest(h.Sum(nil)), err
}
