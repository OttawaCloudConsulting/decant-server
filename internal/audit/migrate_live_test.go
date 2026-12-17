// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build live

package audit

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/OttawaCloudConsulting/decant-server/internal/store"
)

// TestMigration2Parts times each statement of migration 2, each in its own store.Write as Migrate
// runs a migration, on the database that AUDIT_MIGRATION_DB names: a copy at audit's migration 1,
// such as the 1x template, which the test changes. decant serve runs the same statements in one
// transaction at startup.
//
//	AUDIT_MIGRATION_DB=/path/to/copy.db go test -tags live -run TestMigration2Parts -v ./internal/audit/
func TestMigration2Parts(t *testing.T) {
	path := os.Getenv("AUDIT_MIGRATION_DB")
	if path == "" {
		t.Skip("AUDIT_MIGRATION_DB names no database")
	}
	ctx := context.Background()
	db, err := store.Open(ctx, store.Config{Path: path})
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var v int
	err = db.Read(ctx, func(tx store.Tx) error {
		return tx.QueryRow(`SELECT version FROM schema_version WHERE owner = 'audit'`).Scan(&v)
	})
	if err != nil || v != 1 {
		t.Fatalf("audit schema version %d, %v: want a database at migration 1", v, err)
	}
	var total time.Duration
	for stmt := range strings.SplitSeq(schema.Migrations[1], ";\n") {
		if stmt = strings.TrimSpace(stmt); stmt == "" {
			continue
		}
		start := time.Now()
		err := db.Write(ctx, func(tx store.Tx) error {
			_, err := tx.Exec(stmt)
			return err
		})
		took := time.Since(start)
		if err != nil {
			t.Fatal(err)
		}
		total += took
		first, _, _ := strings.Cut(stmt, "\n")
		t.Logf("%7.2f s  %s", took.Seconds(), first)
	}
	t.Logf("%7.2f s  in all", total.Seconds())
}
