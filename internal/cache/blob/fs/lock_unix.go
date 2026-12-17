// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build unix

package fs

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

func lockDirectory(root string) (*os.File, error) {
	dir, err := os.OpenFile(root, os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(dir.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		dir.Close()
		return nil, fmt.Errorf("cache: cannot lock blob directory %q: %w", root, err)
	}
	return dir, nil
}

const marker = ".decant-catalog"

func identity(info os.FileInfo) string {
	st := info.Sys().(*syscall.Stat_t)
	return fmt.Sprintf("%d:%d", st.Dev, st.Ino)
}

func binding(id string, db, root os.FileInfo) string {
	return id + " " + identity(db) + " " + identity(root) + "\n"
}

func readMarker(root string) (string, error) {
	path := filepath.Join(root, marker)
	info, err := os.Lstat(path)
	if err != nil {
		return "", err
	}
	if !singleFile(info) || info.Size() > 256 {
		return "", fmt.Errorf("cache: unsafe catalog marker %q", path)
	}
	b, err := os.ReadFile(path)
	return string(b), err
}

// Bind records the service's configured pair. A restore copies the catalog ID
// but changes both inodes. A database copy alone must never authorize deletion.
func (s *Store) Bind(database, id string) error {
	db, err := os.Stat(database)
	if err != nil {
		return err
	}
	root, err := s.lock.Stat()
	if err != nil {
		return err
	}
	want := binding(id, db, root)
	old, err := readMarker(s.root)
	if err == nil {
		if old == want {
			return nil
		}
		fields := strings.Fields(old)
		if len(fields) != 3 || fields[0] != id || fields[2] == identity(root) {
			return fmt.Errorf("cache: blob directory already belongs to a different database")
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
	return s.lock.Sync()
}
