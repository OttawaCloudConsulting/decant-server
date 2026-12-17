// SPDX-License-Identifier: AGPL-3.0-or-later

package store

import (
	"cmp"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
)

// Schema is one package's migrations, oldest first. The list only grows: Migrate applies the
// migrations past the version recorded for Owner and never runs one twice.
type Schema struct {
	// Owner is the owning package's name. Every table, index, view and trigger that a migration
	// creates, changes or drops must be named Owner + "_" + something, and so must the table it
	// belongs to.
	Owner      string
	Migrations []string
}

var ownerName = regexp.MustCompile(`^[a-z][a-z0-9]*$`)

// Migrate applies s's pending migrations, each in its own write transaction with its
// schema_version row. A migration that touches an object outside Owner's prefix is rolled back
// and returned as an error.
func (db *DB) Migrate(ctx context.Context, s Schema) error {
	if !ownerName.MatchString(s.Owner) {
		return fmt.Errorf("store: schema owner %q is not a lower-case package name", s.Owner)
	}
	var applied int
	err := db.Read(ctx, func(tx Tx) (err error) {
		applied, err = version(tx, s.Owner)
		return err
	})
	if err != nil {
		return fmt.Errorf("store: %s schema: %w", s.Owner, err)
	}
	if applied > len(s.Migrations) {
		return fmt.Errorf("store: %s schema is at version %d, newer than the %d migrations this build knows", s.Owner, applied, len(s.Migrations))
	}
	for i := applied; i < len(s.Migrations); i++ {
		err := db.Write(ctx, func(tx Tx) error {
			return migrate(tx, s.Owner, i+1, s.Migrations[i])
		})
		if err != nil {
			return fmt.Errorf("store: %s migration %d: %w", s.Owner, i+1, err)
		}
	}
	return nil
}

func version(tx Tx, owner string) (int, error) {
	var v int
	err := tx.QueryRow(`SELECT version FROM schema_version WHERE owner = ?`, owner).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	return v, err
}

func migrate(tx Tx, owner string, to int, migration string) error {
	at, err := version(tx, owner)
	if err != nil || at >= to {
		return err
	}
	before, err := objects(tx)
	if err != nil {
		return err
	}
	if _, err := tx.Exec(migration); err != nil {
		return err
	}
	after, err := objects(tx)
	if err != nil {
		return err
	}
	prefix := owner + "_"
	for _, o := range changed(before, after) {
		switch {
		case !strings.HasPrefix(o.name, prefix):
			return fmt.Errorf("%s %q lacks the prefix %q", o.kind, o.name, prefix)
		case !strings.HasPrefix(o.table, prefix):
			return fmt.Errorf("%s %q is on table %q, which lacks the prefix %q", o.kind, o.name, o.table, prefix)
		}
	}
	_, err = tx.Exec(`INSERT INTO schema_version (owner, version) VALUES (?, ?)
		ON CONFLICT (owner) DO UPDATE SET version = excluded.version`, owner, to)
	return err
}

type object struct{ kind, name, table, sql string }

// objects lists the schema objects that migrations may own. SQLite's own objects, named
// sqlite_*, are left out: SQLite creates them as a side effect of a migration's own tables.
func objects(tx Tx) (map[string]object, error) {
	rows, err := tx.Query(`SELECT type, name, tbl_name, coalesce(sql, '') FROM sqlite_schema WHERE name NOT LIKE 'sqlite\_%' ESCAPE '\'`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	m := map[string]object{}
	for rows.Next() {
		var o object
		if err := rows.Scan(&o.kind, &o.name, &o.table, &o.sql); err != nil {
			return nil, err
		}
		m[o.name] = o
	}
	return m, rows.Err()
}

// changed returns every object that after adds or alters and every object it drops, by name.
func changed(before, after map[string]object) []object {
	var c []object
	for name, o := range after {
		if before[name] != o {
			c = append(c, o)
		}
	}
	for name, o := range before {
		if _, ok := after[name]; !ok {
			c = append(c, o)
		}
	}
	slices.SortFunc(c, func(a, b object) int { return cmp.Compare(a.name, b.name) })
	return c
}
