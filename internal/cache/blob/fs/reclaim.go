// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build unix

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
	"syscall"

	"github.com/OttawaCloudConsulting/decant-server/internal/cache/blob"
	"golang.org/x/sys/unix"
)

// Offline holds the store lock without opening or clearing staging.
type Offline struct {
	dir    *os.File
	root   os.FileInfo
	sum    hash.Hash
	shards map[string]os.FileInfo
}

func CleanPath(path string) (string, error) {
	if path == "" || strings.Contains("/"+path+"/", "/../") {
		return "", fmt.Errorf("cache: unsafe path %q", path)
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}
	real, err := filepath.EvalSymlinks(abs)
	if err != nil || real != abs || real == "/" {
		return "", fmt.Errorf("cache: expected an existing path without symlinks: %q", path)
	}
	return abs, nil
}

func LockOffline(root string) (*Offline, error) {
	dir, err := lockDirectory(root)
	if err != nil {
		return nil, err
	}
	info, err := dir.Stat()
	if err != nil {
		dir.Close()
		return nil, err
	}
	return &Offline{dir: dir, root: info, sum: sha256.New(), shards: make(map[string]os.FileInfo)}, nil
}

func (o *Offline) Close() error { return o.dir.Close() }

func (o *Offline) Verify(database string, db os.FileInfo, id string) error {
	got, err := readMarker(o.dir.Name())
	if err != nil {
		return err
	}
	if got != binding(id, db, o.root) {
		return errors.New("cache: database and blob directory do not match")
	}
	fmt.Fprintf(o.sum, "%q %q %s %d %d\n", database, o.dir.Name(), got, db.Size(), db.ModTime().UnixNano())
	return nil
}

func (o *Offline) Walk(root string, visit func(blob.Digest, int64)) (OtherFiles, error) {
	if root != o.dir.Name() {
		return OtherFiles{}, errors.New("cache: blob root changed")
	}
	return walkBlobs(root, visit, func(path string, info os.FileInfo) error {
		if !info.IsDir() && !singleFile(info) || info.Sys().(*syscall.Stat_t).Dev != o.root.Sys().(*syscall.Stat_t).Dev {
			return fmt.Errorf("cache: unsafe path %q", path)
		}
		rel := strings.TrimPrefix(path, root+"/")
		if info.IsDir() && (rel == "sha256" || shard(rel)) {
			o.shards[rel] = info
		}
		fmt.Fprintf(o.sum, "%q %s %d %d %d\n", rel, identity(info), info.Mode(), info.Size(), info.ModTime().UnixNano())
		return nil
	})
}

func (o *Offline) Fingerprint() []byte { return o.sum.Sum(nil) }

type Candidate struct {
	digest blob.Digest
	stat   unix.Stat_t
}

func (o *Offline) openShard(d blob.Digest) (*os.File, error) {
	root := o.dir.Name()
	if _, err := CleanPath(root); err != nil {
		return nil, err
	}
	now, err := os.Lstat(root)
	if err != nil || !os.SameFile(now, o.root) {
		return nil, errors.New("cache: blob root changed")
	}
	parent := o.dir
	for _, name := range []string{"sha256", d.String()[:2]} {
		path := filepath.Join(parent.Name(), name)
		fd, err := unix.Openat(int(parent.Fd()), name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if parent != o.dir {
			parent.Close()
		}
		if err != nil {
			return nil, err
		}
		parent = os.NewFile(uintptr(fd), path)
		got, err := parent.Stat()
		if err != nil || !os.SameFile(got, o.shards[strings.TrimPrefix(path, root+"/")]) {
			parent.Close()
			return nil, fmt.Errorf("cache: directory changed: %q", path)
		}
	}
	return parent, nil
}

func (o *Offline) Check(d blob.Digest, size int64) (Candidate, error) {
	return o.check(context.Background(), d, size)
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

func (o *Offline) check(ctx context.Context, d blob.Digest, size int64) (Candidate, error) {
	dir, err := o.openShard(d)
	if err != nil {
		return Candidate{}, err
	}
	defer dir.Close()
	name := d.String()
	fd, err := unix.Openat(int(dir.Fd()), name, unix.O_RDONLY|unix.O_NONBLOCK|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return Candidate{}, err
	}
	f := os.NewFile(uintptr(fd), name)
	defer f.Close()
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return Candidate{}, err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG || st.Nlink != 1 || st.Size != size || uint64(st.Dev) != uint64(o.root.Sys().(*syscall.Stat_t).Dev) {
		return Candidate{}, fmt.Errorf("cache: unsafe candidate %s", name)
	}
	h := sha256.New()
	if _, err := io.Copy(h, digestReader{ctx, f}); err != nil {
		return Candidate{}, err
	}
	if blob.Digest(h.Sum(nil)) != d {
		return Candidate{}, fmt.Errorf("cache: content does not match digest %s", name)
	}
	fmt.Fprintf(o.sum, "%s %d %d\n", name, st.Ino, st.Ctim.Nano())
	return Candidate{d, st}, nil
}

func (o *Offline) Remove(c Candidate) error {
	dir, err := o.openShard(c.digest)
	if err != nil {
		return err
	}
	defer dir.Close()
	name := c.digest.String()
	var st unix.Stat_t
	if err := unix.Fstatat(int(dir.Fd()), name, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return err
	}
	want := c.stat
	if st.Mode != want.Mode || st.Nlink != 1 || st.Dev != want.Dev || st.Ino != want.Ino ||
		st.Size != want.Size || st.Ctim != want.Ctim || st.Mtim != want.Mtim {
		return fmt.Errorf("cache: candidate changed: %s", name)
	}
	return unix.Unlinkat(int(dir.Fd()), name, 0)
}

// Purge requires exclusive access. Verify the open store and its binding
// before dropping references. Never unlink until the reset has committed.
func (s *Store) Purge(ctx context.Context, database, id string, reset func() error) (blob.PurgeResult, error) {
	var result blob.PurgeResult
	root, err := s.lock.Stat()
	if err != nil {
		return result, err
	}
	db, err := os.Stat(database)
	if err != nil {
		return result, err
	}
	o := Offline{dir: s.lock, root: root, sum: sha256.New(), shards: make(map[string]os.FileInfo)}
	if err := o.Verify(database, db, id); err != nil {
		return result, err
	}
	base := filepath.Join(s.root, "sha256")
	if _, err := CleanPath(base); err != nil {
		return result, err
	}
	current, err := os.Lstat(s.root)
	if err != nil || !os.SameFile(root, current) {
		return result, errors.New("cache: blob root changed")
	}
	index, err := os.Lstat(base)
	if err != nil || !index.IsDir() || index.Sys().(*syscall.Stat_t).Dev != root.Sys().(*syscall.Stat_t).Dev {
		return result, errors.New("cache: unsafe blob index")
	}
	o.shards["sha256"] = index
	dirs, err := os.ReadDir(base)
	if err != nil {
		return result, err
	}
	if err := ctx.Err(); err != nil {
		return result, err
	}
	if err := reset(); err != nil {
		return result, err
	}

	// Only visit canonical shards. An unreadable shard or damaged file must
	// not prevent reclaiming independently verified blobs in the rest.
	for _, dir := range dirs {
		if err := ctx.Err(); err != nil {
			return result, err
		}
		rel := filepath.Join("sha256", dir.Name())
		if !shard(rel) {
			continue
		}
		info, err := dir.Info()
		if err != nil || !info.IsDir() || info.Sys().(*syscall.Stat_t).Dev != root.Sys().(*syscall.Stat_t).Dev {
			result.Skipped++
			continue
		}
		o.shards[rel] = info
		files, err := os.ReadDir(filepath.Join(s.root, rel))
		if err != nil {
			result.Skipped++
			continue
		}
		for _, file := range files {
			if err := ctx.Err(); err != nil {
				return result, err
			}
			d, ok := shardDigest(dir.Name(), file.Name())
			if !ok {
				continue
			}
			stat, err := file.Info()
			if err != nil || !singleFile(stat) {
				result.Skipped++
				continue
			}
			candidate, err := o.check(ctx, d, stat.Size())
			if ctx.Err() != nil {
				return result, ctx.Err()
			}
			if err != nil || o.Remove(candidate) != nil {
				result.Skipped++
				continue
			}
			result.RemovedBytes += stat.Size()
		}
	}
	return result, nil
}
