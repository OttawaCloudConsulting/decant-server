// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build unix

package fs

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"

	"github.com/OttawaCloudConsulting/decant-server/internal/cache/blob"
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

func identity(info os.FileInfo) string {
	st := info.Sys().(*syscall.Stat_t)
	return fmt.Sprintf("%d:%d", st.Dev, st.Ino)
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

// Bind records the service's configured pair. See bind.
func (s *Store) Bind(database, id string) error {
	db, err := os.Stat(database)
	if err != nil {
		return err
	}
	root, err := s.lock.Stat()
	if err != nil {
		return err
	}
	return s.bind(id, identity(db), identity(root))
}

// publish moves a finished staged file to its canonical path.
func publish(staged, final string, _ blob.Digest) error { return os.Rename(staged, final) }

// syncDir makes a rename into dir durable.
func syncDir(dir string) error {
	f, err := os.Open(dir)
	if err != nil {
		return err
	}
	return errors.Join(f.Sync(), f.Close())
}
