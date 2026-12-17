// SPDX-License-Identifier: AGPL-3.0-or-later

// Package storetest holds test helpers for packages that write through store.
package storetest

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/OttawaCloudConsulting/decant-server/internal/store"
)

// Open opens a database in a temporary directory, closes it when t ends, and fails t whenever a
// write transaction holds the writer for longer than budget. Long writers must chunk their work,
// and the budget is how a test proves they do. The held time includes the commit's fsync, which
// on a busy development Mac occasionally takes 0.7 s by itself.
func Open(t testing.TB, budget time.Duration) *store.DB {
	t.Helper()
	db, err := store.Open(context.Background(), store.Config{
		Path: filepath.Join(t.TempDir(), "decant.db"),
		OnWrite: func(held time.Duration) {
			if held > budget {
				t.Errorf("storetest: a write transaction held the writer for %v, over its %v budget", held, budget)
			}
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := db.Close(); err != nil {
			t.Error(err)
		}
	})
	return db
}
