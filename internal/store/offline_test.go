// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build unix

package store_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/OttawaCloudConsulting/decant-server/internal/store"
)

func TestReadOffline(t *testing.T) {
	ctx := t.Context()
	dir := t.TempDir()
	path := filepath.Join(dir, "db")
	db, err := store.Open(ctx, store.Config{Path: path})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	if err := store.ReadOffline(ctx, path, func(tx store.Tx) error {
		if _, err := tx.Exec("CREATE TABLE forbidden(x)"); err == nil {
			t.Error("database accepted a write")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	refuse := func(name string) {
		t.Helper()
		if err := store.ReadOffline(ctx, name, func(store.Tx) error { return nil }); err == nil {
			t.Errorf("accepted %q", name)
		}
	}
	refuse(path + "-absent")
	for _, suffix := range []string{"-wal", "-shm", "-journal"} {
		if err := os.Symlink("absent", path+suffix); err != nil {
			t.Fatal(err)
		}
		refuse(path)
		if err := os.Remove(path + suffix); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(path, path+"-alias"); err != nil {
		t.Fatal(err)
	}
	refuse(path + "-alias")
	if err := os.Link(path, path+"-copy"); err != nil {
		t.Fatal(err)
	}
	refuse(path)
}
