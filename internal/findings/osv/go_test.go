// SPDX-License-Identifier: AGPL-3.0-or-later

package osv

import (
	"archive/zip"
	"encoding/json"
	"io"
	"os"
	"reflect"
	"strings"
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

func TestEncodeSetAndAliasesByteIdentical(t *testing.T) {
	sets := []core.VersionSet{
		{},
		{Exact: []string{"v1.0.0", "v2.0.0+incompatible"}},
		{Ranges: []core.VersionRange{{Fixed: "3.4.0"}}},
		{Exact: []string{"1.0.0"}, Ranges: []core.VersionRange{{Introduced: "1.0.0", Fixed: "2.0.0"}, {Introduced: "3.0.0", LastAffected: "3.1.0"}, {}}},
		{Exact: []string{`a"b\c<d>e&f`, "v1.0.0-ünicode"}},
	}
	for _, s := range sets {
		j := setJSON{Exact: s.Exact}
		for _, r := range s.Ranges {
			j.Ranges = append(j.Ranges, rangeJSON(r))
		}
		want, err := json.Marshal(j)
		if err != nil {
			t.Fatal(err)
		}
		got, err := encodeSet(s)
		if err != nil {
			t.Fatal(err)
		}
		if got != string(want) {
			t.Errorf("encodeSet(%+v) = %q, want %q", s, got, string(want))
		}
	}
	for _, al := range [][]string{
		{},
		{"CVE-2025-0001"},
		{"CVE-2025-0001", "GHSA-xxxx-yyyy-zzzz"},
		{`odd"<>&\alias`, "utf8-é"},
	} {
		want, _ := json.Marshal(al)
		got, err := appendEncodedAliases(nil, al)
		if err != nil {
			t.Fatal(err)
		}
		if string(got) != string(want) {
			t.Errorf("appendEncodedAliases(%v) = %q, want %q", al, string(got), string(want))
		}
	}
}

func TestParseRecordStreamMatchesFallback(t *testing.T) {
	samples := []struct {
		id, dir, body string
	}{
		{"GO-2026-0001", "Go", `{"id":"GO-2026-0001","modified":"2026-01-02T03:04:05.123Z","summary":"Escaped \"quote\" & <tag>","aliases":["CVE-2026-0001"],"affected":[{"package":{"ecosystem":"Go","name":"github.com/Foo/Bar"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"1.2"}]}]},{"package":{"ecosystem":"Go","name":"github.com/foo/bar"},"versions":["v0.1.0"],"ranges":[{"type":"GIT","events":[{"introduced":"abc"}]},{"type":"ECOSYSTEM","events":[{"introduced":"2.0"},{"last_affected":"2.1"}]}]}],"database_specific":{"url":"https://pkg.go.dev","severity":"HIGH"}}`},
		{"GHSA-1111", "Go", `{"id":"GHSA-1111","modified":"2026-01-01T00:00:00Z","withdrawn":"2026-01-02T00:00:00Z","affected":[{"package":{"ecosystem":"Go","name":"x"},"ranges":[{"type":"DATES","events":[]}]}],"database_specific":{"severity":"MODERATE"}}`},
		{"GHSA-2222", "Go", `{"ID":"GHSA-2222","Modified":"2026-01-01T00:00:00Z","Summary":"case-folded","database_specific":{"Severity":"critical"}}`},
		{"GHSA-3333", "Go", `{"id":"GHSA-3333","modified":"2026-01-01T00:00:00Z","database_specific":{"severity":123}}`},
		{"GHSA-4444", "Go", `{"id":"GHSA-4444","modified":"2026-01-01T00:00:00Z","database_specific":["not","an","object"]}`},
		{"GHSA-5555", "Go", `{"id":"GHSA-5555","modified":"2026-01-01T00:00:00Z","aliases":[],"affected":[{"ranges":[{"type":"SEMVER","events":[{"introduced":"1.0.0"}]}],"package":{"ecosystem":"npm","name":"other"}},{"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"1.5"}]}],"package":{"ecosystem":"Go","name":"example.com/a"}}]}`},
	}
	p := newRecordParser()
	for _, s := range samples {
		got := p.parse([]byte(s.body), s.id, s.dir)
		want := parseRecordFallback([]byte(s.body), s.id, s.dir)
		if !reflect.DeepEqual(got, want) {
			t.Errorf("%s:\n got  %+v\n want %+v", s.id, got, want)
		}
	}
	if zipPath := os.Getenv("DECANT_GO_OSV_ZIP"); zipPath != "" {
		zr, err := zip.OpenReader(zipPath)
		if err != nil {
			t.Fatal(err)
		}
		defer zr.Close()
		var checked int
		for _, zf := range zr.File {
			id, ok := strings.CutSuffix(zf.Name, ".json")
			if !ok || strings.Contains(id, "/") {
				continue
			}
			rc, err := zf.Open()
			if err != nil {
				t.Fatal(err)
			}
			b, err := io.ReadAll(rc)
			rc.Close()
			if err != nil {
				t.Fatal(err)
			}
			got := p.parse(b, id, "Go")
			want := parseRecordFallback(b, id, "Go")
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("mismatch on real OSV record %s:\n got  %+v\n want %+v", id, got, want)
			}
			checked++
		}
		t.Logf("verified exact parse equivalence across %d real Go OSV records", checked)
	}
}
