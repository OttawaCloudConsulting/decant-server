// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build live

package audit

import (
	"context"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/OttawaCloudConsulting/decant-server/internal/store"
)

const (
	createFault = `CREATE TRIGGER audit_fail BEFORE INSERT ON audit_event BEGIN SELECT RAISE(ABORT, 'injected'); END;`
	dropFault   = `DROP TRIGGER audit_fail;`
)

// TestTriggerFaultInjection adds and drops a failing trigger with the sqlite3 CLI, a separate
// process, while the writer holds its connection open. This is the fault switch later PRs use:
// production code has none.
func TestTriggerFaultInjection(t *testing.T) {
	cliPath, err := exec.LookPath("sqlite3")
	if err != nil {
		t.Fatalf("the fault injection test needs the sqlite3 CLI: %v", err)
	}
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "audit.db")
	db, err := store.Open(ctx, store.Config{Path: path})
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	w, err := New(ctx, db, Config{})
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()

	var driver string
	err = db.Read(ctx, func(tx store.Tx) error { return tx.QueryRow(`SELECT sqlite_version()`).Scan(&driver) })
	if err != nil {
		t.Fatal(err)
	}
	cliVersion, err := exec.Command(cliPath, "--version").Output()
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("driver SQLite %s; %s %s", driver, cliPath, strings.Fields(string(cliVersion))[0])

	cli := func(sql string) time.Duration {
		t.Helper()
		start := time.Now()
		out, err := exec.Command(cliPath, "-cmd", ".timeout 60000", path, sql).CombinedOutput()
		if err != nil {
			t.Fatalf("sqlite3 %q: %v: %s", sql, err, out)
		}
		return time.Since(start)
	}

	t.Run("idle", func(t *testing.T) {
		recordAll(t, w, 32, true)
		took := cli(createFault)
		errs := recordAll(t, w, 32, false)
		t.Logf("trigger created in %v; first error: %v", took, errs[0])
		took = cli(dropFault)
		recordAll(t, w, 32, true)
		t.Logf("trigger dropped in %v; 32 Records succeed again", took)
	})

	t.Run("under load", func(t *testing.T) {
		type result struct {
			id         EventID
			start, end time.Time
			err        error
		}
		var (
			mu      sync.Mutex
			results []result
			stop    atomic.Bool
			wg      sync.WaitGroup
		)
		for range 32 {
			wg.Go(func() {
				for !stop.Load() {
					ev := servedEvent("load")
					ev.ID = NewEventID()
					start := time.Now()
					_, err := w.Record(ctx, ev)
					mu.Lock()
					results = append(results, result{ev.ID, start, time.Now(), err})
					mu.Unlock()
				}
			})
		}
		time.Sleep(300 * time.Millisecond)
		createStart := time.Now()
		createTook := cli(createFault)
		created := time.Now()
		time.Sleep(300 * time.Millisecond)
		dropStart := time.Now()
		dropTook := cli(dropFault)
		dropped := time.Now()
		time.Sleep(300 * time.Millisecond)
		stop.Store(true)
		wg.Wait()

		have := ids(t, db)
		var before, faulted, after, failed, receipted, other int
		for _, r := range results {
			if r.err != nil {
				failed++
				if have[r.id] {
					t.Errorf("event %s failed with %v but is in audit_event", r.id, r.err)
				}
				if !strings.Contains(r.err.Error(), "injected") {
					other++
					t.Errorf("event %s failed with %v, not the injected fault", r.id, r.err)
				}
			} else {
				receipted++
				if !have[r.id] {
					t.Errorf("event %s has a receipt but is not in audit_event", r.id)
				}
			}
			switch {
			case r.end.Before(createStart):
				before++
				if r.err != nil {
					t.Errorf("event %s ended before the trigger existed and failed: %v", r.id, r.err)
				}
			case r.start.After(created) && r.end.Before(dropStart):
				faulted++
				if r.err == nil {
					t.Errorf("event %s ran while the trigger existed and got a receipt", r.id)
				}
			case r.start.After(dropped):
				after++
				if r.err != nil {
					t.Errorf("event %s started after the trigger was dropped and failed: %v", r.id, r.err)
				}
			}
		}
		t.Logf("32 recorders: %d Records, %d receipts, %d failed (%d not injected)", len(results), receipted, failed, other)
		t.Logf("sqlite3 took %v to create the trigger and %v to drop it while the writer was busy", createTook, dropTook)
		t.Logf("%d Records ended before the create, all succeeded; %d ran wholly while the trigger existed, all failed; %d started after the drop, all succeeded",
			before, faulted, after)
		if before == 0 || faulted == 0 || after == 0 {
			t.Errorf("a phase saw no Records: before %d, faulted %d, after %d", before, faulted, after)
		}
	})
}

// recordAll runs n concurrent Records and checks that all succeed, or that all fail with the
// injected fault and leave no row. It returns the errors.
func recordAll(t *testing.T, w *Writer, n int, succeed bool) []error {
	t.Helper()
	rowsBefore := count(t, w.db)
	errs := make([]error, n)
	var wg sync.WaitGroup
	for i := range n {
		wg.Go(func() {
			_, errs[i] = w.Record(context.Background(), servedEvent("all"))
		})
	}
	wg.Wait()
	for _, err := range errs {
		switch {
		case succeed && err != nil:
			t.Fatalf("Record: %v", err)
		case !succeed && err == nil:
			t.Fatal("Record returned a receipt while the trigger existed")
		case !succeed && !strings.Contains(err.Error(), "injected"):
			t.Fatalf("Record: %v, want the injected fault", err)
		}
	}
	want := rowsBefore
	if succeed {
		want += n
	}
	if got := count(t, w.db); got != want {
		t.Fatalf("audit_event holds %d rows, want %d", got, want)
	}
	return errs
}
