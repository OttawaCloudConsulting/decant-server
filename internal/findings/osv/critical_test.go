// SPDX-License-Identifier: AGPL-3.0-or-later

package osv

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/OttawaCloudConsulting/decant-server/internal/core"
	"github.com/OttawaCloudConsulting/decant-server/internal/store"
)

func TestCritical(t *testing.T) {
	h := newHarness(t)
	check := func(want core.DataState, count int) []CriticalAdvisory {
		t.Helper()
		entries, state, err := h.src.Critical(t.Context(), 10)
		if err != nil || state != want || len(entries) != count {
			t.Fatalf("got %+v, state %v, %v, want %d entries, state %v", entries, state, err, count, want)
		}
		return entries
	}
	check(core.Unavailable, 0)
	h.bucket.publish(t, true, fixture...)
	h.sync()
	a := check(core.Complete, 1)[0]
	if a.ID != "GHSA-0004" || a.Package != "nextish" || a.Ecosystem != core.NPM || !a.Modified.Equal(parseTime("2026-11-01T00:00:05.15Z")) {
		t.Fatalf("wrong advisory: %+v", a)
	}
	if b, _ := json.Marshal(a); !strings.Contains(string(b), `"source":"GitHub Advisory Database (https://github.com/advisories) via OSV, CC-BY-4.0, shown as a modified excerpt"`) {
		t.Errorf("watchlist entry %s does not credit its source", b)
	}
	err := h.db.Write(t.Context(), func(tx store.Tx) error {
		_, err := tx.Exec(`UPDATE osv_advisory SET severity = 'critical' WHERE class = 'malware' OR withdrawn IS NOT NULL;
			INSERT INTO osv_affected VALUES ('npm','another','GHSA-0004','{}');
			INSERT INTO osv_advisory VALUES ('npm','no-package',1,NULL,'vulnerability','critical','','[]');`)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	a = check(core.Complete, 1)[0]
	if a.Packages != 2 || a.Package != "another" {
		t.Fatalf("wrong package summary: %+v", a)
	}
	if err := h.db.Write(t.Context(), func(tx store.Tx) error {
		_, err := tx.Exec(markPending, "npm")
		return err
	}); err != nil {
		t.Fatal(err)
	}
	check(core.Unavailable, 0)
}
