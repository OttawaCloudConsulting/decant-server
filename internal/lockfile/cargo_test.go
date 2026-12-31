// SPDX-License-Identifier: AGPL-3.0-or-later

package lockfile_test

import (
	"testing"

	"github.com/OttawaCloudConsulting/decant-server/internal/core"
	"github.com/OttawaCloudConsulting/decant-server/internal/lockfile"
)

func TestCycloneDXCargoPURL(t *testing.T) {
	bom := `{
		"bomFormat": "CycloneDX",
		"specVersion": "1.5",
		"components": [
			{"type": "library", "name": "remove_dir_all", "version": "0.7.0", "purl": "pkg:cargo/remove_dir_all@0.7.0"},
			{"type": "library", "name": "Inflector", "version": "0.11.4", "purl": "pkg:cargo/Inflector@0.11.4"},
			{"type": "library", "name": "h2", "version": "0.4.15", "purl": "pkg:cargo/h2@0.4.15"}
		]
	}`
	f, err := lockfile.Parse(lockfile.CycloneDX, []byte(bom))
	if err != nil {
		t.Fatal(err)
	}
	if len(f.Skipped) != 0 {
		t.Fatalf("unexpected skipped: %+v", f.Skipped)
	}
	want := []struct {
		name, norm, ver string
	}{
		{"remove_dir_all", "remove-dir-all", "0.7.0"},
		{"Inflector", "inflector", "0.11.4"},
		{"h2", "h2", "0.4.15"},
	}
	if len(f.Entries) != len(want) {
		t.Fatalf("got %d entries, want %d: %+v", len(f.Entries), len(want), f.Entries)
	}
	for i, w := range want {
		e := f.Entries[i]
		if e.Ecosystem != core.Cargo || e.Name != w.name || e.Ecosystem.NormalizeName(e.Name) != w.norm || e.Version != w.ver {
			t.Errorf("entry[%d] = %+v (norm %q), want cargo %q (norm %q) @ %q", i, e, e.Ecosystem.NormalizeName(e.Name), w.name, w.norm, w.ver)
		}
	}
}
