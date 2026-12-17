// SPDX-License-Identifier: AGPL-3.0-or-later

package audit

import (
	"errors"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/OttawaCloudConsulting/decant-server/internal/store"
)

func TestExportSnapshot(t *testing.T) {
	db := openDB(t)
	w := newStarted(t, db, Config{})
	f := Filter{Window: Window{Since: t0, Until: t0.Add(time.Hour)}}
	event := func(n int, at time.Time) Event {
		ev := servedEvent("install")
		ev.ID, ev.At = idAt(t0, n), at
		return ev
	}
	record(t, db, w, event(0, t0.Add(-1)), event(4, t0), event(1, t0), event(3, t0), event(5, f.Until.Add(-1)), event(6, f.Until))
	get := func(cursor string) ExportPage {
		t.Helper()
		page, err := Export(t.Context(), db, "sam", netip.Addr{}, f, 2, cursor)
		if err != nil {
			t.Fatal(err)
		}
		return page
	}
	first := get("")
	if first.Next == "" || len(first.Events) != 2 || first.Events[0].ID != idAt(t0, 1) || first.Events[1].ID != idAt(t0, 3) {
		t.Fatalf("first page %+v", first)
	}
	record(t, db, w, event(7, t0), event(8, t0.Add(1)))
	for range 2 {
		last := get(first.Next)
		if last.Snapshot != first.Snapshot || !last.Expires.Equal(first.Expires) || last.Next != "" ||
			len(last.Events) != 2 || last.Events[0].ID != idAt(t0, 4) || last.Events[1].ID != idAt(t0, 5) {
			t.Fatalf("resumed page %+v", last)
		}
	}
	for _, pos := range []string{"bad", string(first.Snapshot) + ".", first.Next} {
		if _, err := Export(t.Context(), db, "other", netip.Addr{}, f, 2, pos); !errors.Is(err, ErrBadCursor) {
			t.Fatalf("cursor %q: %v", pos, err)
		}
	}
	if err := db.Write(t.Context(), func(tx store.Tx) error {
		_, err := tx.Exec("UPDATE audit_event SET at=? WHERE id=?", time.Now().Add(-exportLifetime).UnixNano(), first.Snapshot)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := Export(t.Context(), db, "sam", netip.Addr{}, f, 2, first.Next); !errors.Is(err, ErrExportExpired) {
		t.Fatal(err)
	}
}

func TestExportRandomPages(t *testing.T) {
	db, evs := pagingDB(t)
	f := Filter{Window: Window{Since: t0, Until: t0.Add(10 * 24 * time.Hour)}}
	for _, filter := range []Filter{f, {Window: f.Window, Account: Account{ID: alice.ID, Kind: alice.Kind}}, {Window: f.Window, Package: evs[0].Package}} {
		var ids []EventID
		for cursor := ""; ; {
			page, err := Export(t.Context(), db, "sam", netip.Addr{}, filter, 37, cursor)
			if err != nil {
				t.Fatal(err)
			}
			for _, ev := range page.Events {
				ids = append(ids, ev.ID)
			}
			if page.Next == "" {
				break
			}
			cursor = page.Next
		}
		expected := want(evs, filter, false)
		slices.Reverse(expected)
		if !slices.Equal(ids, expected) {
			t.Fatalf("%+v: %d events, want %d in order", filter, len(ids), len(expected))
		}
	}
}
