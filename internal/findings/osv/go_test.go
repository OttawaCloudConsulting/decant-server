// SPDX-License-Identifier: AGPL-3.0-or-later

package osv

import (
	"testing"
	"time"

	"github.com/OttawaCloudConsulting/decant-server/internal/core"
	"github.com/OttawaCloudConsulting/decant-server/internal/findings"
	"github.com/OttawaCloudConsulting/decant-server/internal/store/storetest"
)

func TestPadGoBound(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{"", ""},
		{"3.4", "3.4.0"},
		{"v3.4", "v3.4.0"},
		{"136", "136.0.0"},
		{"2.10-rc2", "2.10.0-rc2"},
		{"v2.10-rc2", "v2.10.0-rc2"},
		{"2.10+incompatible", "2.10.0+incompatible"},
		{"3.4.0", "3.4.0"},
		{"v3.4.0-rc1", "v3.4.0-rc1"},
		{"4.072", "4.072"},
		{"1.07", "1.07"},
		{"19.03.9", "19.03.9"},
		{"0.4.4.3", "0.4.4.3"},
		{"9.6.0b1", "9.6.0b1"},
	} {
		if got := padGoBound(tc.in); got != tc.want {
			t.Errorf("padGoBound(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestGoShortBoundAndOpenLower(t *testing.T) {
	raw := []byte(`{
		"id": "GHSA-66vw-v2x9-hw75",
		"modified": "2026-01-01T00:00:00Z",
		"summary": "Podman short fixed bound",
		"database_specific": {"severity": "HIGH"},
		"affected": [{
			"package": {"ecosystem": "Go", "name": "github.com/containers/podman/v3"},
			"ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "3.4"}]}]
		}]
	}`)
	rec := parseRecord(raw, "GHSA-66vw-v2x9-hw75", "Go")
	if rec.defect != "" {
		t.Fatalf("unexpected defect: %s", rec.defect)
	}
	if len(rec.affected) != 1 {
		t.Fatalf("affected = %+v", rec.affected)
	}
	rg := rec.affected[0].set.Ranges[0]
	if rg.Introduced != "" || rg.Fixed != "3.4.0" {
		t.Fatalf("range = %+v, want {Introduced:\"\", Fixed:\"3.4.0\"}", rg)
	}

	// Verify open lower bound still matches v0.0.0- pseudo-versions and 3.4.0 is fixed.
	db := storetest.Open(t, 2*time.Second)
	src, err := New(t.Context(), db, Config{Ecosystem: core.Go})
	if err != nil {
		t.Fatal(err)
	}
	m, err := src.matchSet(`{"ranges":[{"fixed":"3.4.0"}]}`)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		v    string
		want bool
	}{
		{"v0.0.0-20200101000000-abcdef123456", true},
		{"v3.3.1", true},
		{"v3.4.0", false},
	} {
		pv, err := src.cmp.Parse(tc.v)
		if err != nil {
			t.Fatalf("Parse(%q): %v", tc.v, err)
		}
		got, err := m.m.Contains(pv)
		if err != nil || got != tc.want {
			t.Errorf("Contains(%q) = %v, %v; want %v", tc.v, got, err, tc.want)
		}
	}

	// Verify GO credit entry
	credit := findings.OSVCredit("GO-2026-7077")
	want := "Go Vulnerability Database (https://pkg.go.dev/vuln/) via OSV, CC-BY-4.0, shown as a modified excerpt"
	if credit != want {
		t.Errorf("OSVCredit(GO-2026-7077) = %q, want %q", credit, want)
	}
}
