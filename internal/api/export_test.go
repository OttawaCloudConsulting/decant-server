// SPDX-License-Identifier: AGPL-3.0-or-later

package api

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/OttawaCloudConsulting/decant-server/internal/audit"
	"github.com/OttawaCloudConsulting/decant-server/internal/store"
)

func TestExportAuditAccess(t *testing.T) {
	f := newFixture(t)
	dev := f.signIn("dave", f.person("dave", "developer"), nil)
	analyst := f.signIn("sam", f.person("sam", "security_analyst"), nil)
	events, _ := f.eventSets()
	now := time.Now().UTC()
	path := "/api/v1/audit/export?since=" + now.Add(-2*time.Hour).Format(time.RFC3339) + "&until=" + now.Add(time.Hour).Format(time.RFC3339)
	resp, body := f.send("POST", path+"&account=erin", "", dev)
	if resp.StatusCode != 200 || resp.Header.Get("Cache-Control") != "no-store" || len(body["events"].([]any)) != len(events["own"]) {
		t.Fatalf("developer: %d %v", resp.StatusCode, body)
	}
	for i, row := range body["events"].([]any) {
		if row.(map[string]any)["id"] != events["own"][i] {
			t.Fatalf("developer read %v", row)
		}
	}
	marker, err := audit.Get(t.Context(), f.db, audit.EventID(body["snapshot"].(string)))
	if err != nil || marker.Kind != audit.AuditExported || marker.Actor != "dave" || !marker.Source.IsValid() || !strings.Contains(string(marker.Detail), `"account":"dave"`) {
		t.Fatalf("export marker %+v: %v", marker, err)
	}
	resp, body = f.send("POST", path, "", analyst)
	if resp.StatusCode != 200 || !strings.Contains(toString(body), "GHSA-x") || !strings.Contains(toString(body), events["another"][0]) {
		t.Fatalf("analyst: %d %v", resp.StatusCode, body)
	}
	for _, field := range []string{"credential", "source", "groups", "detail"} {
		if strings.Contains(toString(body), `"`+field+`":`) {
			t.Errorf("export leaked %s", field)
		}
	}
	_, body = f.send("POST", path+"&limit=1", "", analyst)
	cursor := body["next"].(string)
	if r, b := f.send("POST", path+"&cursor="+cursor, "", dev); r.StatusCode != 400 {
		t.Fatalf("developer resumed analyst export: %d %v", r.StatusCode, b)
	}
	for _, bad := range []string{"/api/v1/audit/export", "/api/v1/audit/export?since=2026-01-01T00:00:00Z&until=2026-03-01T00:00:00Z",
		"/api/v1/audit/export?since=2026-02-01T00:00:00Z&until=2026-01-01T00:00:00Z", path + "&limit=0", path + "&limit=1001", path + "&account=dave&cursor=" + cursor} {
		if r, b := f.send("POST", bad, "", analyst); r.StatusCode != http.StatusBadRequest {
			t.Errorf("%s: %d %v", bad, r.StatusCode, b)
		}
	}
}

func TestExportRequiresDurableMarker(t *testing.T) {
	f := newFixture(t)
	if err := f.db.Write(t.Context(), func(tx store.Tx) error {
		_, err := tx.Exec(`CREATE TRIGGER audit_fail_export BEFORE INSERT ON audit_event
			WHEN NEW.kind = 'audit_exported' BEGIN SELECT RAISE(ABORT, 'disk full'); END`)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	status, _, body := f.call("POST", "/api/v1/audit/export?since=2026-01-01T00:00:00Z&until=2026-01-02T00:00:00Z", "", "")
	if status != http.StatusInternalServerError || body["events"] != nil {
		t.Fatalf("failed export returned %d %v", status, body)
	}
}

func TestExportAcrossRetentionCutoff(t *testing.T) {
	f := newFixture(t)
	now := time.Now().UTC()
	start := now.Truncate(24*time.Hour).AddDate(0, 0, -31)
	for i := range 2 {
		if _, err := f.rec.Record(t.Context(), audit.Event{Kind: audit.SignIn, Actor: "sam", At: start.Add(time.Duration(i) * time.Minute)}); err != nil {
			t.Fatal(err)
		}
	}
	path := "/api/v1/audit/export?limit=1&since=" + start.Format(time.RFC3339) + "&until=" + start.Add(time.Hour).Format(time.RFC3339)
	serve := func(cutoff time.Time) {
		f.srv = httptest.NewServer(New(f.db, f.ids, f.pol, f.cache, f.repos, "", nil, func(time.Time) time.Time { return cutoff }, BugReports{}))
		t.Cleanup(f.srv.Close)
	}
	serve(start)
	status, _, first := f.call("POST", path, "", "")
	cursor, ok := first["next"].(string)
	if status != http.StatusOK || !ok {
		t.Fatalf("export at cutoff: %d %v", status, first)
	}

	// The next day's cutoff passes the snapshot. It can finish, but no new
	// snapshot may extend protection for the same events.
	cutoff := start.Add(24 * time.Hour)
	serve(cutoff)
	for range 3 {
		status, _, body := f.call("POST", path, "", "")
		if status != http.StatusBadRequest || !strings.Contains(toString(body), cutoff.Format(time.RFC3339)) {
			t.Fatalf("repeated export: %d %v", status, body)
		}
	}
	if n, err := audit.Prune(t.Context(), f.db, now, cutoff); err != nil || n != 0 {
		t.Fatalf("pruned %d during active export: %v", n, err)
	}
	resume := path + "&cursor=" + cursor
	status, _, last := f.call("POST", resume, "", "")
	if status != http.StatusOK || last["snapshot"] != first["snapshot"] || last["expires"] != first["expires"] ||
		len(last["events"].([]any)) != 1 || last["next"] != nil {
		t.Fatalf("resume: %d %v", status, last)
	}
	if err := f.db.Write(t.Context(), func(tx store.Tx) error {
		_, err := tx.Exec("UPDATE audit_event SET at=? WHERE id=?", now.Add(-24*time.Hour).UnixNano(), first["snapshot"])
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if n, err := audit.Prune(t.Context(), f.db, now, cutoff); err != nil || n != 2 {
		t.Fatalf("pruned %d after expiry, want 2: %v", n, err)
	}
	status, _, body := f.call("POST", resume, "", "")
	if status != http.StatusGone || body["error"] != audit.ErrExportExpired.Error() {
		t.Fatalf("expired cursor: %d %v", status, body)
	}
}

func TestPrunedHistory(t *testing.T) {
	f := newFixture(t)
	dev := f.signIn("dave", f.person("dave", "developer"), nil)
	now := time.Now().UTC().Truncate(time.Second)
	old := now.Add(-60 * 24 * time.Hour)
	_, err := f.rec.Record(t.Context(), audit.Event{Kind: audit.SignIn, Actor: "dave", At: old})
	if err != nil {
		t.Fatal(err)
	}
	if n, err := audit.Prune(t.Context(), f.db, now, now.Add(-30*24*time.Hour)); err != nil || n != 1 {
		t.Fatalf("expired %d events: %v", n, err)
	}
	for _, request := range []struct{ method, path string }{
		{"GET", "/api/v1/audit"},
		{"GET", "/api/v1/pulled"},
		{"POST", "/api/v1/audit/export?since=" + old.Format(time.RFC3339) + "&until=" + old.Add(time.Hour).Format(time.RFC3339)},
	} {
		resp, body := f.send(request.method, request.path, "", dev)
		if resp.StatusCode != 200 || body["pruned_before"] != old.Add(1).Format(time.RFC3339Nano) {
			t.Errorf("%s: %d %v", request.path, resp.StatusCode, body)
		}
	}
}
