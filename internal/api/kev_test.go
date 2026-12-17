// SPDX-License-Identifier: AGPL-3.0-or-later

package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func TestWatchlist(t *testing.T) {
	today := time.Now().UTC()
	entry := func(i int, days int) kevEntry {
		return kevEntry{ID: fmt.Sprintf("CVE-2026-%04d", i), Product: "Example", Title: "Example vulnerability", Added: today.AddDate(0, 0, -days).Format(time.DateOnly)}
	}
	items := []kevEntry{entry(1, 7), entry(2, 6), entry(3, -1), entry(2, 6), {ID: "unsafe", Product: "a", Title: "b", Added: today.Format(time.DateOnly)}}
	for i := 4; i < 15; i++ {
		items = append(items, entry(i, 1))
	}
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) > 1 {
			http.Error(w, "offline", 503)
			return
		}
		json.NewEncoder(w).Encode(map[string]any{"vulnerabilities": items})
	}))
	defer srv.Close()
	feed := kevFeed{url: srv.URL}
	got := feed.read()
	if got.Stale || len(got.Entries) != 10 || got.Weekly != 12 || got.Entries[0].ID != entry(4, 1).ID || got.Entries[9].ID != entry(13, 1).ID {
		t.Fatalf("unexpected watchlist: %+v", got)
	}
	feed.read()
	if calls.Load() != 1 {
		t.Fatal("repeated read fetched catalog again")
	}
	feed.next = time.Time{}
	if stale := feed.read(); !stale.Stale || !stale.Checked.Equal(got.Checked) || len(stale.Entries) != 10 {
		t.Fatal("expected stale data after failed refresh")
	}
	feed.last.Checked = today.Add(-25 * time.Hour)
	if expired := feed.read(); len(expired.Entries) != 0 || !expired.Stale || calls.Load() != 2 {
		t.Fatal("expected expired data to be hidden during backoff")
	}
}

func TestWatchlistRejectsInvalidCatalog(t *testing.T) {
	for _, body := range []string{"{", `{"vulnerabilities":[]}`, `{"vulnerabilities":[{"cveID":"javascript:foo","product":"a","vulnerabilityName":"b","dateAdded":"2026-01-01"}]}`} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, body) }))
		_, err := downloadKEV(srv.URL, time.Now().UTC())
		srv.Close()
		if err == nil {
			t.Errorf("accepted invalid data: %s", body)
		}
	}
}
