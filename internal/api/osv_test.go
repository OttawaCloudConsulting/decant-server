// SPDX-License-Identifier: AGPL-3.0-or-later

package api

import (
	"fmt"
	"testing"
	"time"

	"github.com/OttawaCloudConsulting/decant-server/internal/core"
	"github.com/OttawaCloudConsulting/decant-server/internal/findings"
	"github.com/OttawaCloudConsulting/decant-server/internal/findings/osv"
	"github.com/OttawaCloudConsulting/decant-server/internal/store"
)

func TestPackageWatchlist(t *testing.T) {
	f := newFixture(t)
	now := time.Now().UTC()
	for _, eco := range []core.Ecosystem{core.NPM, core.PyPI, core.Maven, core.NuGet} {
		src, err := osv.New(t.Context(), f.db, osv.Config{Ecosystem: eco})
		if err != nil {
			t.Fatal(err)
		}
		prev := findings.For(eco)
		findings.Register(eco, src)
		t.Cleanup(func() { findings.Register(eco, prev) })
	}
	// Two npm repositories share an export. NuGet is no longer configured,
	// Maven hasn't synced, and the PyPI export is stale.
	err := f.db.Write(t.Context(), func(tx store.Tx) error {
		for _, eco := range []string{"npm", "pypi", "nuget"} {
			asOf := now
			if eco == "pypi" {
				asOf = now.Add(-48 * time.Hour)
			}
			if _, err := tx.Exec("INSERT INTO osv_state (ecosystem, gen, loaded, as_of, cursor) VALUES (?, 1, 1, ?, 0)", eco, asOf.UnixNano()); err != nil {
				return err
			}
			for i := 0; i < 12; i++ {
				id := fmt.Sprintf("GHSA-%s-%02d", eco, i)
				if i == 0 {
					id = "GHSA-shared"
				}
				if _, err := tx.Exec(`INSERT INTO osv_advisory VALUES (?, ?, ?, NULL, 'vulnerability', 'critical', 'demo', '[]')`,
					eco, id, now.Add(-time.Duration(i)*time.Hour).UnixNano()); err != nil {
					return err
				}
				if _, err := tx.Exec("INSERT INTO osv_affected VALUES (?, 'demo', ?, '{}')", eco, id); err != nil {
					return err
				}
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	viewer := f.signIn("vic", f.person("vic", "viewer"), nil)
	got := f.dashboard("osv", viewer)
	entries := got["entries"].([]any)
	if len(entries) != 10 || fmt.Sprint(got["unavailable"]) != "[maven]" || fmt.Sprint(got["stale"]) != "[pypi]" {
		t.Fatalf("unexpected coverage or number of advisories: %v", got)
	}
	if entries[0].(map[string]any)["packages"] != float64(2) {
		t.Fatalf("wrong package count across ecosystems: %v", entries[0])
	}
	for i, entry := range entries {
		want := "GHSA-shared"
		if i > 0 {
			want = fmt.Sprintf("GHSA-%s-%02d", []string{"pypi", "npm"}[i%2], (i+1)/2)
		}
		if entry.(map[string]any)["id"] != want {
			t.Errorf("entry %d: got %v, want %s", i, entry, want)
		}
	}
}
