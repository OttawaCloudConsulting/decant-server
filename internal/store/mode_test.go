// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build unix

package store_test

import (
	"context"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/OttawaCloudConsulting/decant-server/internal/store"
)

// TestDatabaseFilesArePrivate checks that the database and the WAL and shared-memory files that
// SQLite creates beside it are readable by their owner only under the common umask 022, both for a
// new database and for one that an older version left world-readable.
func TestDatabaseFilesArePrivate(t *testing.T) {
	old := syscall.Umask(0o022)
	t.Cleanup(func() { syscall.Umask(old) })
	path := filepath.Join(t.TempDir(), "decant.db")
	check := func(when string) {
		t.Helper()
		db := open(t, path)
		defer db.Close()
		ctx := context.Background()
		if err := db.Migrate(ctx, rowSchema); err != nil {
			t.Fatal(err)
		}
		err := db.Write(ctx, func(tx store.Tx) error {
			_, err := tx.Exec(`INSERT INTO test_row (writer) VALUES (1)`)
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
		for _, name := range []string{path, path + "-wal", path + "-shm"} {
			info, err := os.Stat(name)
			if err != nil {
				t.Fatal(err)
			}
			if got := info.Mode().Perm(); got != 0o600 {
				t.Errorf("%s: %s has mode %v, want -rw-------", when, filepath.Base(name), got)
			}
		}
	}
	check("new database")
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	check("reopened world-readable database")
}
