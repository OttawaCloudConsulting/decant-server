// SPDX-License-Identifier: AGPL-3.0-or-later

package fs

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"unsafe"

	"github.com/OttawaCloudConsulting/decant-server/internal/cache/blob"
	"golang.org/x/sys/windows"
)

const (
	marker   = ".decant-catalog"
	lockName = ".decant-lock"
)

// openPath opens a file or directory without following a symlink or junction at path. Leaving
// FILE_SHARE_DELETE out of share stops anyone renaming or deleting path while the handle is open.
func openPath(path string, access, share uint32) (*os.File, error) {
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	h, err := windows.CreateFile(name, access, share, nil, windows.OPEN_EXISTING,
		windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	return os.NewFile(uintptr(h), path), nil
}

func fileInfo(f *os.File) (windows.ByHandleFileInformation, error) {
	var info windows.ByHandleFileInformation
	err := windows.GetFileInformationByHandle(windows.Handle(f.Fd()), &info)
	return info, err
}

func plainDir(info windows.ByHandleFileInformation) bool {
	return info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0 && info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT == 0
}

func singleFile(info windows.ByHandleFileInformation) bool {
	return info.FileAttributes&(windows.FILE_ATTRIBUTE_DIRECTORY|windows.FILE_ATTRIBUTE_REPARSE_POINT) == 0 && info.NumberOfLinks == 1
}

// pinDir opens a real directory and keeps it, and every directory above it, in place until closed.
func pinDir(path string) (*os.File, error) {
	dir, err := openPath(path, windows.GENERIC_READ, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE)
	if err != nil {
		return nil, err
	}
	info, err := fileInfo(dir)
	if err == nil && !plainDir(info) {
		err = fmt.Errorf("cache: expected a directory at %q", path)
	}
	if err != nil {
		dir.Close()
		return nil, err
	}
	return dir, nil
}

// lockDirectory locks a file inside root, because Windows cannot lock a directory. The system
// releases the lock when the process ends, however it ends.
func lockDirectory(root string) (*os.File, error) {
	dir, err := pinDir(root)
	if err != nil {
		return nil, err
	}
	defer dir.Close()
	f, err := os.OpenFile(filepath.Join(root, lockName), os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, err
	}
	if err := windows.LockFileEx(windows.Handle(f.Fd()), windows.LOCKFILE_EXCLUSIVE_LOCK|windows.LOCKFILE_FAIL_IMMEDIATELY,
		0, 1, 0, new(windows.Overlapped)); err != nil {
		f.Close()
		return nil, fmt.Errorf("cache: cannot lock blob directory %q: %w", root, err)
	}
	return f, nil
}

// syncDir makes a rename into dir durable. Windows flushes a directory only through a handle
// with write access, which os.Open does not ask for.
func syncDir(dir string) error {
	f, err := openPath(dir, windows.GENERIC_WRITE, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE)
	if err != nil {
		return err
	}
	return errors.Join(f.Sync(), f.Close())
}

// publish moves a finished staged file to its canonical path. Windows refuses to replace a file
// that a pull is reading. That file is the same blob, so once its content checks out it stays.
func publish(staged, final string, d blob.Digest) error {
	err := os.Rename(staged, final)
	if err == nil {
		return nil
	}
	f, openErr := os.Open(final)
	if openErr != nil {
		return err
	}
	defer f.Close()
	if got, hashErr := digestOf(context.Background(), f); hashErr != nil || got != d {
		return err
	}
	return os.Remove(staged)
}

// digestOf stops between reads when ctx ends. A layer may take seconds to hash.
func digestOf(ctx context.Context, r io.Reader) (blob.Digest, error) {
	h := sha256.New()
	buf := make([]byte, 256<<10)
	for {
		if err := ctx.Err(); err != nil {
			return blob.Digest{}, err
		}
		n, err := r.Read(buf)
		h.Write(buf[:n])
		if err == io.EOF {
			return blob.Digest(h.Sum(nil)), nil
		}
		if err != nil {
			return blob.Digest{}, err
		}
	}
}

func identity(path string) (string, error) {
	f, err := openPath(path, windows.FILE_READ_ATTRIBUTES, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE)
	if err != nil {
		return "", err
	}
	defer f.Close()
	info, err := fileInfo(f)
	if err != nil {
		return "", err
	}
	if info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return "", fmt.Errorf("cache: unsafe path %q", path)
	}
	return fmt.Sprintf("%d:%d", info.VolumeSerialNumber, uint64(info.FileIndexHigh)<<32|uint64(info.FileIndexLow)), nil
}

func readMarker(root string) (string, error) {
	path := filepath.Join(root, marker)
	f, err := openPath(path, windows.GENERIC_READ, windows.FILE_SHARE_READ)
	if err != nil {
		return "", err
	}
	defer f.Close()
	info, err := fileInfo(f)
	if err != nil {
		return "", err
	}
	if !singleFile(info) || info.FileSizeHigh != 0 || info.FileSizeLow > 256 {
		return "", fmt.Errorf("cache: unsafe catalog marker %q", path)
	}
	b, err := io.ReadAll(f)
	return string(b), err
}

// Bind records the service's configured pair. A restore copies the catalog ID
// but changes both file IDs. A database copy alone must never authorize deletion.
func (s *Store) Bind(database, id string) error {
	db, err := identity(database)
	if err != nil {
		return err
	}
	root, err := identity(s.root)
	if err != nil {
		return err
	}
	want := id + " " + db + " " + root + "\n"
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

func isShard(name string) bool {
	return len(name) == 2 && strings.Trim(name, "0123456789abcdef") == ""
}

func shardDigest(shard, name string) (blob.Digest, bool) {
	d, err := blob.ParseDigest(name)
	return d, err == nil && d.String() == name && name[:2] == shard
}

// Usage sums committed blob sizes without locking out pulls or hashing contents.
// A concurrent commit or purge may be reflected in the next reading.
func (s *Store) Usage(ctx context.Context) (int64, error) {
	base := filepath.Join(s.root, "sha256")
	// Lstat and directory entries report symlinks and junctions as neither directories nor
	// regular files, so the scan stays inside the store.
	if info, err := os.Lstat(base); errors.Is(err, os.ErrNotExist) || err == nil && !info.IsDir() {
		return 0, nil
	} else if err != nil {
		return 0, err
	}
	shards, err := os.ReadDir(base)
	if err != nil {
		return 0, err
	}
	var total int64
	for _, shard := range shards {
		if err := ctx.Err(); err != nil {
			return 0, err
		}
		if !shard.IsDir() || !isShard(shard.Name()) {
			continue
		}
		files, err := os.ReadDir(filepath.Join(base, shard.Name()))
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return 0, err
		}
		for _, file := range files {
			if _, ok := shardDigest(shard.Name(), file.Name()); !ok || !file.Type().IsRegular() {
				continue
			}
			info, err := file.Info()
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			if err != nil {
				return 0, err
			}
			total += info.Size()
		}
	}
	return total, nil
}

// Purge requires exclusive access. Verify the open store and its binding
// before dropping references. Never delete until the reset has committed.
func (s *Store) Purge(ctx context.Context, database, id string, reset func() error) (blob.PurgeResult, error) {
	var result blob.PurgeResult
	root, err := pinDir(s.root)
	if err != nil {
		return result, err
	}
	defer root.Close()
	rootID, err := identity(s.root)
	if err != nil {
		return result, err
	}
	db, err := identity(database)
	if err != nil {
		return result, err
	}
	got, err := readMarker(s.root)
	if err != nil {
		return result, err
	}
	if got != id+" "+db+" "+rootID+"\n" {
		return result, errors.New("cache: database and blob directory do not match")
	}
	base := filepath.Join(s.root, "sha256")
	index, err := pinDir(base)
	if err != nil {
		return result, err
	}
	defer index.Close()
	shards, err := os.ReadDir(base)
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
	for _, shard := range shards {
		if err := ctx.Err(); err != nil {
			return result, err
		}
		if isShard(shard.Name()) {
			if err := purgeShard(ctx, base, shard.Name(), &result); err != nil {
				return result, err
			}
		}
	}
	return result, nil
}

// purgeShard returns an error only when ctx ends.
func purgeShard(ctx context.Context, base, shard string, result *blob.PurgeResult) error {
	path := filepath.Join(base, shard)
	dir, err := pinDir(path)
	if err != nil {
		result.Skipped++
		return nil
	}
	defer dir.Close()
	files, err := os.ReadDir(path)
	if err != nil {
		result.Skipped++
		return nil
	}
	for _, file := range files {
		d, ok := shardDigest(shard, file.Name())
		if !ok {
			continue
		}
		size, err := removeBlob(ctx, filepath.Join(path, file.Name()), d)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err != nil {
			result.Skipped++
			continue
		}
		result.RemovedBytes += size
	}
	return nil
}

// removeBlob checks a blob and deletes it through the same handle, which lets nobody else write,
// rename or replace the file in between.
func removeBlob(ctx context.Context, path string, d blob.Digest) (int64, error) {
	f, err := openPath(path, windows.GENERIC_READ|windows.DELETE, windows.FILE_SHARE_READ)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	info, err := fileInfo(f)
	if err != nil {
		return 0, err
	}
	if !singleFile(info) {
		return 0, fmt.Errorf("cache: unsafe candidate %s", d)
	}
	got, err := digestOf(ctx, f)
	if err != nil {
		return 0, err
	}
	if got != d {
		return 0, fmt.Errorf("cache: content does not match digest %s", d)
	}
	remove := byte(1) // FILE_DISPOSITION_INFO.DeleteFile
	if err := windows.SetFileInformationByHandle(windows.Handle(f.Fd()), windows.FileDispositionInfo, &remove, uint32(unsafe.Sizeof(remove))); err != nil {
		return 0, err
	}
	return int64(info.FileSizeHigh)<<32 | int64(info.FileSizeLow), nil
}
