// SPDX-License-Identifier: AGPL-3.0-or-later

package store_test

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/OttawaCloudConsulting/decant-server/internal/store"
	"github.com/OttawaCloudConsulting/decant-server/internal/store/storetest"
)

// testBudget is generous because a commit's fsync alone stalls for up to 0.7 s on a busy
// development Mac. TestBudgetFailsSlowTransaction checks the budget itself.
const testBudget = 30 * time.Second

var rowSchema = store.Schema{Owner: "test", Migrations: []string{
	`CREATE TABLE test_row (id INTEGER PRIMARY KEY, writer INTEGER NOT NULL)`,
}}

func count(t *testing.T, db *store.DB, table string) int {
	t.Helper()
	var n int
	err := db.Read(context.Background(), func(tx store.Tx) error {
		return tx.QueryRow("SELECT count(*) FROM " + table).Scan(&n)
	})
	if err != nil {
		t.Fatal(err)
	}
	return n
}

func TestConcurrentWrites(t *testing.T) {
	ctx := context.Background()
	db := storetest.Open(t, testBudget)
	if err := db.Migrate(ctx, rowSchema); err != nil {
		t.Fatal(err)
	}
	const writers = 64
	deadline := time.Now().Add(5 * time.Second)
	var acked, inside, overlapped atomic.Int64
	errs := make(chan error, writers)
	var wg sync.WaitGroup
	for w := range writers {
		wg.Go(func() {
			for time.Now().Before(deadline) {
				err := db.Write(ctx, func(tx store.Tx) error {
					if inside.Add(1) > 1 {
						overlapped.Add(1)
					}
					defer inside.Add(-1)
					_, err := tx.Exec(`INSERT INTO test_row (writer) VALUES (?)`, w)
					return err
				})
				if err != nil {
					errs <- err
					return
				}
				acked.Add(1)
			}
		})
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Errorf("Write: %v", err)
	}
	if n := overlapped.Load(); n > 0 {
		t.Errorf("%d callbacks ran while another was running", n)
	}
	if got, want := count(t, db, "test_row"), int(acked.Load()); got != want {
		t.Errorf("table holds %d rows, %d writes were acknowledged", got, want)
	}
	t.Logf("%d acknowledged writes from %d goroutines in 5s", acked.Load(), writers)
}

func TestFailedCallbackLeavesNoRows(t *testing.T) {
	ctx := context.Background()
	db := storetest.Open(t, testBudget)
	if err := db.Migrate(ctx, rowSchema); err != nil {
		t.Fatal(err)
	}
	failed := errors.New("callback failed")
	err := db.Write(ctx, func(tx store.Tx) error {
		for w := range 3 {
			if _, err := tx.Exec(`INSERT INTO test_row (writer) VALUES (?)`, w); err != nil {
				return err
			}
		}
		return failed
	})
	if !errors.Is(err, failed) {
		t.Fatalf("Write returned %v, want the callback's error", err)
	}
	if n := count(t, db, "test_row"); n != 0 {
		t.Errorf("table holds %d rows after a failed callback", n)
	}
}

func TestPanickingCallbackReleasesWriter(t *testing.T) {
	ctx := context.Background()
	db := storetest.Open(t, testBudget)
	if err := db.Migrate(ctx, rowSchema); err != nil {
		t.Fatal(err)
	}
	func() {
		defer func() { recover() }()
		db.Write(ctx, func(tx store.Tx) error {
			tx.Exec(`INSERT INTO test_row (writer) VALUES (1)`)
			panic("callback panicked")
		})
	}()
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	err := db.Write(ctx, func(tx store.Tx) error {
		_, err := tx.Exec(`INSERT INTO test_row (writer) VALUES (2)`)
		return err
	})
	if err != nil {
		t.Fatalf("Write after a panic: %v", err)
	}
	if n := count(t, db, "test_row"); n != 1 {
		t.Errorf("table holds %d rows, want only the row written after the panic", n)
	}
}

func TestQueuedWriteHonoursContext(t *testing.T) {
	db := storetest.Open(t, testBudget)
	holding, release, done := make(chan struct{}), make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		db.Write(context.Background(), func(store.Tx) error {
			close(holding)
			<-release
			return nil
		})
	}()
	<-holding
	defer func() {
		close(release)
		<-done
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	err := db.Write(ctx, func(store.Tx) error {
		t.Error("a queued callback ran while another held the writer")
		return nil
	})
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("queued Write returned %v, want context.DeadlineExceeded", err)
	}
}

func TestReadCannotWrite(t *testing.T) {
	ctx := context.Background()
	db := storetest.Open(t, testBudget)
	if err := db.Migrate(ctx, rowSchema); err != nil {
		t.Fatal(err)
	}
	err := db.Read(ctx, func(tx store.Tx) error {
		_, err := tx.Exec(`INSERT INTO test_row (writer) VALUES (1)`)
		return err
	})
	if err == nil {
		t.Error("an insert inside Read succeeded")
	}
	if n := count(t, db, "test_row"); n != 0 {
		t.Errorf("table holds %d rows after Read", n)
	}
}

func TestBudgetFailsSlowTransaction(t *testing.T) {
	rec := &recorder{TB: t}
	db := storetest.Open(rec, 50*time.Millisecond)
	before := rec.count()
	err := db.Write(context.Background(), func(store.Tx) error {
		time.Sleep(200 * time.Millisecond)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := rec.count() - before; got != 1 {
		t.Fatalf("the helper reported %d failures for one transaction over budget, want 1", got)
	}
	if msg := rec.last(); !strings.Contains(msg, "50ms budget") {
		t.Errorf("failure %q does not name the budget", msg)
	}
}

// recorder captures Errorf so a test can check that storetest fails its caller.
type recorder struct {
	testing.TB
	mu     sync.Mutex
	errors []string
}

func (r *recorder) Errorf(format string, args ...any) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.errors = append(r.errors, fmt.Sprintf(format, args...))
}

func (r *recorder) count() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.errors)
}

func (r *recorder) last() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.errors[len(r.errors)-1]
}

func open(t *testing.T, path string) *store.DB {
	t.Helper()
	db, err := store.Open(context.Background(), store.Config{Path: path})
	if err != nil {
		t.Fatal(err)
	}
	return db
}

// snapshot returns every schema_version row and every schema object, one string each.
func snapshot(t *testing.T, db *store.DB) []string {
	t.Helper()
	var rows []string
	err := db.Read(context.Background(), func(tx store.Tx) error {
		for _, q := range []string{
			`SELECT owner || ' ' || version FROM schema_version ORDER BY owner`,
			`SELECT type || ' ' || name || ' ' || coalesce(sql, '') FROM sqlite_schema ORDER BY name`,
		} {
			rs, err := tx.Query(q)
			if err != nil {
				return err
			}
			for rs.Next() {
				var s string
				if err := rs.Scan(&s); err != nil {
					rs.Close()
					return err
				}
				rows = append(rows, s)
			}
			if err := rs.Close(); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return rows
}

func TestMigrateTwice(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "decant.db")
	schemas := []store.Schema{
		{Owner: "policy", Migrations: []string{
			`CREATE TABLE policy_rule (id INTEGER PRIMARY KEY, name TEXT NOT NULL)`,
			`INSERT INTO policy_rule (name) VALUES ('seeded once');
			 CREATE INDEX policy_rule_name ON policy_rule (name)`,
		}},
		{Owner: "osv", Migrations: []string{
			`CREATE TABLE osv_advisory (id TEXT PRIMARY KEY) WITHOUT ROWID`,
		}},
	}
	var snapshots [][]string
	for range 2 {
		db := open(t, path)
		for _, s := range schemas {
			if err := db.Migrate(ctx, s); err != nil {
				t.Fatal(err)
			}
		}
		snapshots = append(snapshots, snapshot(t, db))
		if n := count(t, db, "policy_rule"); n != 1 {
			t.Errorf("policy_rule holds %d rows, want the 1 a migration seeded", n)
		}
		db.Close()
	}
	if !slices.Equal(snapshots[0], snapshots[1]) {
		t.Errorf("schema after the second run differs\nfirst:  %q\nsecond: %q", snapshots[0], snapshots[1])
	}
	if want := []string{"osv 1", "policy 2"}; !slices.Equal(snapshots[1][:2], want) {
		t.Errorf("schema_version rows %q, want %q", snapshots[1][:2], want)
	}

	db := open(t, path)
	defer db.Close()
	older := store.Schema{Owner: "policy", Migrations: schemas[0].Migrations[:1]}
	if err := db.Migrate(ctx, older); err == nil {
		t.Error("a build that knows fewer migrations than the database holds migrated without an error")
	}
}

func TestMigrateRefusesAnotherPackagesPrefix(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct{ name, migration string }{
		{"table", `CREATE TABLE cache_x (id INTEGER)`},
		{"quoted table", `CREATE TABLE IF NOT EXISTS "cache_x" (id INTEGER)`},
		{"index on own table with foreign name", `CREATE TABLE policy_rule (id INTEGER); CREATE INDEX cache_x ON policy_rule (id)`},
		{"own index on another table", `CREATE INDEX policy_owner ON schema_version (owner)`},
		{"view", `CREATE VIEW cache_x AS SELECT 1`},
		{"store's own table", `DROP TABLE schema_version`},
		{"second statement", `CREATE TABLE policy_rule (id INTEGER); CREATE TABLE cache_x (id INTEGER)`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db := storetest.Open(t, testBudget)
			before := snapshot(t, db)
			err := db.Migrate(ctx, store.Schema{Owner: "policy", Migrations: []string{tc.migration}})
			if err == nil {
				t.Fatal("Migrate accepted a migration outside the policy_ prefix")
			}
			t.Log(err)
			if after := snapshot(t, db); !slices.Equal(before, after) {
				t.Errorf("a refused migration changed the schema\nbefore: %q\nafter:  %q", before, after)
			}
		})
	}
	t.Run("owner that is not a package name", func(t *testing.T) {
		db := storetest.Open(t, testBudget)
		err := db.Migrate(ctx, store.Schema{Owner: "cache_x", Migrations: []string{`CREATE TABLE cache_x_y (id INTEGER)`}})
		if err == nil {
			t.Fatal("Migrate accepted the owner cache_x")
		}
	})
}
