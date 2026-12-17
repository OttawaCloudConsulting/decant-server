// SPDX-License-Identifier: AGPL-3.0-or-later

package osv

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/OttawaCloudConsulting/decant-server/internal/core"
)

func TestSyncMetrics(t *testing.T) {
	h := newHarness(t)
	limit := time.Hour
	h.src.cfg.MaxDataAge = func(core.Ecosystem) time.Duration { return limit }
	sample := func() map[string]any {
		t.Helper()
		var got map[string]any
		if err := json.Unmarshal([]byte(h.src.Metrics().String()), &got); err != nil {
			t.Fatal(err)
		}
		return got
	}
	if got := sample(); got["available"] != false || got["last_success_unix"] != 0.0 || got["data_age_seconds"] != nil {
		t.Fatalf("cold: %v", got)
	}
	h.bucket.publish(t, true, fixture...)
	h.sync()
	h.now = h.now.Add(2 * time.Hour)
	h.bucket.publish(t, false, poll1...)
	h.sync()
	got := sample()
	if got["available"] != true || got["last_success_unix"] != float64(h.now.Unix()) || got["stale"] != true ||
		got["data_age_seconds"] != 7200.0 || got["max_data_age_seconds"] != 3600.0 {
		t.Fatalf("successful poll with a missing record: %v", got)
	}
	limit = 3 * time.Hour
	if got := sample(); got["stale"] != false || got["max_data_age_seconds"] != 10800.0 {
		t.Fatalf("updated limit: %v", got)
	}
	h.bucket.mu.Lock()
	h.bucket.records["MAL-2026-0005"] = "500"
	h.bucket.mu.Unlock()
	h.now = h.now.Add(time.Minute)
	if _, err := h.src.Sync(t.Context()); err == nil {
		t.Fatal("expected sync failure")
	}
	if after := sample(); after["failed_attempts"] != 1.0 || after["last_success_unix"] != got["last_success_unix"] || after["data_age_seconds"] != 7260.0 {
		t.Fatalf("failed poll: %v", after)
	}
	src, err := New(t.Context(), h.db, h.src.cfg)
	if err != nil {
		t.Fatal(err)
	}
	h.src = src
	if after := sample(); after["last_success_unix"] != got["last_success_unix"] || after["data_age_seconds"] != 7260.0 {
		t.Fatalf("restart: %v", after)
	}
}
