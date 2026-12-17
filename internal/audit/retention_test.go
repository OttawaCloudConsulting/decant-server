// SPDX-License-Identifier: AGPL-3.0-or-later

package audit

import (
	"errors"
	"math/rand/v2"
	"net/netip"
	"path/filepath"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/OttawaCloudConsulting/decant-server/internal/store"
)

func TestPruneCutoffAndRollback(t *testing.T) {
	db := openDB(t)
	w := newStarted(t, db, Config{})
	now := t0.Add(30 * 24 * time.Hour)
	ev := servedEvent("kept")
	ev.At, ev.ID = t0, NewEventID()
	old := ev
	old.At, old.ID = t0.Add(-1), NewEventID()
	record(t, db, w, ev, old)
	if _, err := Prune(t.Context(), db, now, t0.Add(1)); err == nil {
		t.Fatal("pruned inside report window")
	}
	if err := db.Write(t.Context(), func(tx store.Tx) error {
		_, err := tx.Exec(`CREATE TRIGGER audit_fail BEFORE INSERT ON audit_retention_state BEGIN SELECT RAISE(ABORT,'disk full'); END`)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if n, err := Prune(t.Context(), db, now, t0); err == nil || n != 0 || count(t, db) != 2 {
		t.Fatalf("rollback: %d %v", n, err)
	}
	checkRollups(t, db, "rollback")
	if since, err := PrunedBefore(t.Context(), db); err != nil || !since.IsZero() {
		t.Fatalf("history after rollback %v %v", since, err)
	}
	if err := db.Write(t.Context(), func(tx store.Tx) error { _, err := tx.Exec("DROP TRIGGER audit_fail"); return err }); err != nil {
		t.Fatal(err)
	}
	for _, expected := range []int{1, 0} {
		if n, err := Prune(t.Context(), db, now, t0); err != nil || n != expected {
			t.Fatalf("prune: %d %v", n, err)
		}
		checkRollups(t, db, "prune")
	}
	if since, err := PrunedBefore(t.Context(), db); err != nil || !since.Equal(t0) {
		t.Fatalf("pruned before %v %v", since, err)
	}
	if _, err := Get(t.Context(), db, old.ID); !errors.Is(err, ErrNotFound) {
		t.Fatal(err)
	}
	got, err := Get(t.Context(), db, ev.ID)
	if err != nil || !got.At.Equal(ev.At) || !reflect.DeepEqual(got.Decision, ev.Decision) {
		t.Fatalf("lost decision: %+v %v", got, err)
	}
}

func TestPruneDuringExport(t *testing.T) {
	db := openDB(t)
	w := newStarted(t, db, Config{})
	now := time.Now()
	start := now.Add(-60 * 24 * time.Hour)
	var evs []Event
	for i := range 6 {
		ev := servedEvent("install")
		ev.ID, ev.At = NewEventID(), start.Add(time.Duration(i)*time.Hour)
		if i >= 2 {
			ev.Consumer = alice
		}
		evs = append(evs, ev)
	}
	record(t, db, w, evs...)
	f := Filter{Account: Account{ID: alice.ID, Kind: alice.Kind}, Window: Window{Since: start, Until: start.Add(24 * time.Hour)}}
	first, err := Export(t.Context(), db, "alice", netip.Addr{}, f, 2, "")
	if err != nil || first.Next == "" {
		t.Fatalf("first: %+v %v", first, err)
	}
	cutoff := f.Until
	if n, err := Prune(t.Context(), db, now, cutoff); err != nil || n != 2 {
		t.Fatalf("pruned %d events: %v", n, err)
	}
	checkRollups(t, db, "active export")
	last, err := Export(t.Context(), db, "alice", netip.Addr{}, f, 2, first.Next)
	if err != nil || len(last.Events) != 2 || last.Events[0].ID != evs[4].ID || last.Events[1].ID != evs[5].ID {
		t.Fatalf("resume: %+v %v", last, err)
	}
	if n, err := Prune(t.Context(), db, first.Expires, cutoff); err != nil || n != 4 {
		t.Fatalf("expired: %d %v", n, err)
	}
	daily, pulled := rollups(t, db)
	versions, err := ServedVersions(t.Context(), db, Window{})
	if err != nil || len(daily)+len(pulled)+len(versions) != 0 {
		t.Fatalf("empty rollups: %v %v %v %v", daily, pulled, versions, err)
	}
}

func TestPruneRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.db")
	open := func() *store.DB {
		db, err := store.Open(t.Context(), store.Config{Path: path})
		if err != nil {
			t.Fatal(err)
		}
		return db
	}
	db := open()
	w, err := New(t.Context(), db, Config{})
	if err != nil {
		t.Fatal(err)
	}
	evs := randomEvents(rand.New(rand.NewPCG(23, 98)), 731)
	cutoff := t0.Add(3 * 24 * time.Hour)
	for i := range 150 {
		evs[i] = servedEvent("tie")
		evs[i].At, evs[i].ID = t0, NewEventID()
	}
	record(t, db, w, evs...)
	w.Close()
	var retained []EventID
	for _, ev := range evs {
		if !ev.At.Before(cutoff) {
			retained = append(retained, ev.ID)
		}
	}
	now := cutoff.Add(31 * 24 * time.Hour)
	for round := 0; ; round++ {
		n, err := Prune(t.Context(), db, now, cutoff)
		if err != nil || n > RetentionBatch || round == 0 && n != RetentionBatch {
			t.Fatalf("batch %d: %d %v", round, n, err)
		}
		checkRollups(t, db, "after batch")
		if round == 0 {
			if err := db.Close(); err != nil {
				t.Fatal(err)
			}
			db = open()
			defer db.Close()
		}
		if n == 0 {
			break
		}
	}
	page, err := Events(t.Context(), db, Filter{}, MaxPage, "")
	if err != nil {
		t.Fatal(err)
	}
	var ids []EventID
	for _, ev := range page.Events {
		ids = append(ids, ev.ID)
	}
	slices.Sort(ids)
	slices.Sort(retained)
	if !slices.Equal(ids, retained) {
		t.Fatalf("%d retained events, want %d exact IDs", len(ids), len(retained))
	}
}
