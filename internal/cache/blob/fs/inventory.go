// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build unix

package fs

import (
	"context"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/OttawaCloudConsulting/decant-server/internal/cache/blob"
	"golang.org/x/sys/unix"
)

type OtherFiles struct {
	StagedFiles  int      `json:"staged_files"`
	StagedBytes  int64    `json:"staged_bytes"`
	Unknown      []string `json:"unknown"`
	UnknownBytes int64    `json:"unknown_bytes"`
}

func singleFile(info fs.FileInfo) bool {
	return info.Mode().IsRegular() && info.Sys().(*syscall.Stat_t).Nlink == 1
}

// WalkBlobs visits each single-link regular file at its canonical location.
// Unlike New it leaves staging intact and never creates directories.
func WalkBlobs(root string, visit func(blob.Digest, int64)) (OtherFiles, error) {
	return walkBlobs(root, visit, nil)
}

func walkBlobs(root string, visit func(blob.Digest, int64), check func(string, fs.FileInfo) error) (OtherFiles, error) {
	s := Store{root: filepath.Clean(root)}
	other := OtherFiles{Unknown: []string{}}
	err := filepath.WalkDir(s.root, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if path == s.root {
			if !entry.IsDir() {
				return fmt.Errorf("cache: expected a directory at %q", path)
			}
			return nil
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		if check != nil {
			if err := check(path, info); err != nil {
				return err
			}
		}
		if singleFile(info) {
			if strings.HasPrefix(entry.Name(), "blob-") && filepath.Dir(path) == s.staging() {
				other.StagedFiles++
				other.StagedBytes += info.Size()
				return nil
			}
			if d, err := blob.ParseDigest(entry.Name()); err == nil && path == s.path(d) {
				visit(d, info.Size())
				return nil
			}
			other.UnknownBytes += info.Size()
		}
		rel, err := filepath.Rel(s.root, path)
		if err != nil {
			return err
		}
		if entry.IsDir() && (rel == "sha256" || rel == "staging" || shard(rel)) {
			return nil
		}
		other.Unknown = append(other.Unknown, rel)
		return nil
	})
	return other, err
}

func shard(rel string) bool {
	dir, name := filepath.Split(rel)
	return dir == "sha256/" && len(name) == 2 && strings.Trim(name, "0123456789abcdef") == ""
}

func shardDigest(shard, name string) (blob.Digest, bool) {
	d, err := blob.ParseDigest(name)
	return d, err == nil && d.String() == name && name[:2] == shard
}

// Usage sums committed blob sizes without locking out pulls or hashing contents.
// A concurrent commit or purge may be reflected in the next reading.
func (s *Store) Usage(ctx context.Context) (int64, error) {
	root, err := s.lock.Stat()
	if err != nil {
		return 0, err
	}
	return usageDir(ctx, s.lock, "sha256", uint64(root.Sys().(*syscall.Stat_t).Dev))
}

// Open one component at a time relative to the locked root so a replaced
// index or shard cannot redirect the scan through a symlink.
func usageDir(ctx context.Context, parent *os.File, name string, dev uint64) (int64, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	fd, err := unix.Openat(int(parent.Fd()), name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err == unix.ENOENT || err == unix.ENOTDIR || err == unix.ELOOP {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	dir := os.NewFile(uintptr(fd), name)
	defer dir.Close()
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return 0, err
	}
	if uint64(st.Dev) != dev {
		return 0, nil
	}
	entries, err := dir.Readdirnames(-1)
	if err != nil {
		return 0, err
	}
	var total int64
	for _, entry := range entries {
		if err := ctx.Err(); err != nil {
			return 0, err
		}
		if name == "sha256" {
			if shard("sha256/" + entry) {
				size, err := usageDir(ctx, dir, entry, dev)
				if err != nil {
					return 0, err
				}
				total += size
			}
			continue
		}
		if _, ok := shardDigest(name, entry); !ok {
			continue
		}
		err := unix.Fstatat(fd, entry, &st, unix.AT_SYMLINK_NOFOLLOW)
		if err == unix.ENOENT {
			continue
		}
		if err != nil {
			return 0, err
		}
		if st.Mode&unix.S_IFMT == unix.S_IFREG && st.Nlink == 1 && uint64(st.Dev) == dev {
			total += st.Size
		}
	}
	return total, nil
}
