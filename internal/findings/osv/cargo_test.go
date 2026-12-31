// SPDX-License-Identifier: AGPL-3.0-or-later

package osv

import (
	"archive/zip"
	"bytes"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/OttawaCloudConsulting/decant-server/internal/core"
	"github.com/OttawaCloudConsulting/decant-server/internal/findings"
	"github.com/OttawaCloudConsulting/decant-server/internal/store/storetest"
)

func TestPadCargoBound(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{"", ""},
		{"0.9", "0.9.0"},
		{"0.65", "0.65.0"},
		{"1.72", "1.72.0"},
		{"1", "1.0.0"},
		{"0.9-rc.1", "0.9.0-rc.1"},
		{"0.9+build.1", "0.9.0+build.1"},
		{"0.9.0", "0.9.0"},
		{"0.0.0-0", "0.0.0-0"},
		{"v0.9", "v0.9"},
		{"0.09", "0.09"},
		{"01.2", "01.2"},
		{"0.4.4.3", "0.4.4.3"},
		{"0.*", "0.*"},
	} {
		if got := padCargoBound(tc.in); got != tc.want {
			t.Errorf("padCargoBound(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestCargoShortBoundRisc0AggregationAndCredit(t *testing.T) {
	// GHSA-jqq4-c7wq-36h7 uses short fixed bound "0.9" on risc0-aggregation.
	raw := []byte(`{
		"id": "GHSA-jqq4-c7wq-36h7",
		"modified": "2025-10-02T00:00:00Z",
		"summary": "RISC Zero aggregation vulnerability",
		"database_specific": {"severity": "CRITICAL"},
		"affected": [{
			"package": {"ecosystem": "crates.io", "name": "risc0-aggregation"},
			"ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "0.9"}]}]
		}]
	}`)

	// Both streaming fast path and fallback path must agree identically.
	p := newRecordParser()
	rec := p.parse(raw, "GHSA-jqq4-c7wq-36h7", "crates.io")
	fb := parseRecordFallback(raw, "GHSA-jqq4-c7wq-36h7", "crates.io")
	if !reflect.DeepEqual(rec, fb) {
		t.Fatalf("stream != fallback:\n got  %+v\n want %+v", rec, fb)
	}
	if rec.defect != "" || len(rec.affected) != 1 {
		t.Fatalf("rec = %+v", rec)
	}
	rg := rec.affected[0].set.Ranges[0]
	if rg.Introduced != "" || rg.Fixed != "0.9.0" {
		t.Fatalf("range = %+v, want {Introduced:\"\", Fixed:\"0.9.0\"}", rg)
	}

	// End-to-end sync + Lookup: 0.8.1 is Critical (complete), 0.9.0 is clean (complete).
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	fw, err := zw.Create("GHSA-jqq4-c7wq-36h7.json")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fw.Write(raw); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/crates.io/all.zip" {
			w.Write(buf.Bytes())
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()

	db := storetest.Open(t, 2*time.Second)
	src, err := New(t.Context(), db, Config{
		Ecosystem: core.Cargo,
		BaseURL:   srv.URL,
		Log:       slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := src.Sync(t.Context()); err != nil {
		t.Fatal(err)
	}

	pkg := core.PackageRef{Ecosystem: core.Cargo, Name: "risc0-aggregation"}
	res, err := src.Lookup(t.Context(), pkg, []core.VersionRef{
		{Version: "0.8.1"},
		{Version: "0.9.0"},
		{Version: "0.9"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.ByVersion[0].State != core.Complete || len(res.ByVersion[0].Findings) != 1 ||
		res.ByVersion[0].Findings[0].ID != "GHSA-jqq4-c7wq-36h7" ||
		res.ByVersion[0].Findings[0].Severity != core.SeverityCritical {
		t.Errorf("0.8.1 = %+v, want Complete + Critical GHSA-jqq4-c7wq-36h7", res.ByVersion[0])
	}
	if res.ByVersion[1].State != core.Complete || len(res.ByVersion[1].Findings) != 0 {
		t.Errorf("0.9.0 = %+v, want Complete + 0 findings", res.ByVersion[1])
	}
	if res.ByVersion[2].State != core.Unparseable {
		t.Errorf("0.9 (partial version) = %+v, want Unparseable", res.ByVersion[2])
	}

	// Verify RUSTSEC credit entry.
	credit := findings.OSVCredit("RUSTSEC-2026-0258")
	want := "RustSec Advisory Database (https://github.com/rustsec/advisory-db) via OSV, CC0-1.0, or CC-BY-4.0 for advisories imported from GitHub, shown as a modified excerpt"
	if credit != want {
		t.Errorf("OSVCredit(RUSTSEC-2026-0258) = %q, want %q", credit, want)
	}
}

func TestCargoParseRecordStreamMatchesFallback(t *testing.T) {
	samples := []struct {
		id, body string
	}{
		{"GHSA-jqq4-c7wq-36h7", `{"id":"GHSA-jqq4-c7wq-36h7","modified":"2025-10-02T00:00:00Z","database_specific":{"severity":"CRITICAL"},"affected":[{"package":{"ecosystem":"crates.io","name":"risc0_aggregation"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"0.9"}]}]}]}`},
		{"RUSTSEC-2023-0018", `{"id":"RUSTSEC-2023-0018","modified":"2026-01-01T00:00:00Z","summary":"race condition","affected":[{"package":{"ecosystem":"crates.io","name":"remove_dir_all"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0.0.0-0"},{"fixed":"0.8.0"}]}]}]}`},
		{"MAL-DECANT-TEST-0007", `{"id":"MAL-DECANT-TEST-0007","modified":"2026-01-01T00:00:00Z","affected":[{"package":{"ecosystem":"crates.io","name":"itoa"},"versions":["1.0.0"]}]}`},
	}
	p := newRecordParser()
	for _, s := range samples {
		got := p.parse([]byte(s.body), s.id, "crates.io")
		want := parseRecordFallback([]byte(s.body), s.id, "crates.io")
		if !reflect.DeepEqual(got, want) {
			t.Errorf("%s:\n got  %+v\n want %+v", s.id, got, want)
		}
	}
	if zipPath := os.Getenv("DECANT_CARGO_OSV_ZIP"); zipPath != "" {
		zr, err := zip.OpenReader(zipPath)
		if err != nil {
			t.Fatal(err)
		}
		defer zr.Close()
		var checked, defectiveCount int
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
			got := p.parse(b, id, "crates.io")
			want := parseRecordFallback(b, id, "crates.io")
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("mismatch on real OSV record %s:\n got  %+v\n want %+v", id, got, want)
			}
			if got.defect != "" {
				defectiveCount++
				t.Logf("defective record %s: %s", id, got.defect)
			}
			checked++
		}
		t.Logf("verified exact parse equivalence across %d real crates.io OSV records (%d defective)", checked, defectiveCount)
	}
}

func TestParseRecordStreamRefillBoundaries(t *testing.T) {
	p := newRecordParser()
	trailing := strings.Repeat("Z", 8192)
	wsPad := strings.Repeat(" ", 5000)

	ecosystems := []struct {
		dir    string
		pkg    string
		events string
	}{
		{
			dir:    "crates.io",
			pkg:    "demo-crate",
			events: `[{"introduced":"0.1"},{"fixed":"0.9"},{"introduced":"1.2.3"},{"last_affected":"1.4"}]`,
		},
		{
			dir:    "Go",
			pkg:    "example.com/mod",
			events: `[{"introduced":"0"},{"fixed":"1.2.3"},{"introduced":"2.1"},{"last_affected":"2.4.0"}]`,
		},
		{
			dir:    "npm",
			pkg:    "demo-pkg",
			events: `[{"introduced":"1.0.0"},{"fixed":"1.2.3"},{"introduced":"2.0.0"},{"last_affected":"2.5.0"}]`,
		},
	}

	// Sweep padding around common decoder buffer refill sizes (512B..8KiB) so range bounds
	// land directly on refill boundaries before PeekKind/ReadToken.
	boundaries := []int{512, 1024, 2048, 4096, 8192}
	for _, eco := range ecosystems {
		for _, boundary := range boundaries {
			for delta := -32; delta <= 32; delta++ {
				padLen := boundary + delta
				if padLen < 0 {
					continue
				}
				raw := []byte(`{"id":"GHSA-refill-0001","modified":"2026-01-01T00:00:00Z","details":"` +
					strings.Repeat("A", padLen) +
					`","affected":[{"package":{"ecosystem":"` + eco.dir + `","name":"` + eco.pkg +
					`"},"ranges":[{"type":"SEMVER","events":` + eco.events +
					`}]}],"summary":"` + trailing + `"}`)
				got, ok := p.parseStream(raw, "GHSA-refill-0001", eco.dir)
				if !ok {
					t.Fatalf("%s boundary=%d delta=%d: parseStream unexpectedly fell back", eco.dir, boundary, delta)
				}
				want := parseRecordFallback(raw, "GHSA-refill-0001", eco.dir)
				if !reflect.DeepEqual(got, want) {
					t.Fatalf("%s boundary=%d delta=%d:\n got  %+v\n want %+v", eco.dir, boundary, delta, got, want)
				}
			}
		}

		// Also force a decoder refill inside the event object right after ReadValue returns the bound.
		raw := []byte(`{"id":"GHSA-refill-0002","modified":"2026-01-01T00:00:00Z","affected":[{"package":{"ecosystem":"` +
			eco.dir + `","name":"` + eco.pkg +
			`"},"ranges":[{"type":"SEMVER","events":[{"introduced":"1.2.3"` + wsPad + `},{"fixed":"4.5.6"` + wsPad + `}]}]}],"summary":"` + trailing + `"}`)
		got, ok := p.parseStream(raw, "GHSA-refill-0002", eco.dir)
		if !ok {
			t.Fatalf("%s ws-padded event: parseStream unexpectedly fell back", eco.dir)
		}
		want := parseRecordFallback(raw, "GHSA-refill-0002", eco.dir)
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("%s ws-padded event:\n got  %+v\n want %+v", eco.dir, got, want)
		}
	}
}

func TestParseRecordDuplicateRangeTypeMatchesFallback(t *testing.T) {
	cases := []struct {
		name string
		id   string
		dir  string
		body string
	}{
		{
			name: "semver then events then git",
			id:   "GHSA-dup-0001",
			dir:  "crates.io",
			body: `{"id":"GHSA-dup-0001","modified":"2026-01-01T00:00:00Z","affected":[{"package":{"ecosystem":"crates.io","name":"demo"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"1.0.0"}],"type":"GIT"}]}]}`,
		},
		{
			name: "git then events then semver",
			id:   "GHSA-dup-0002",
			dir:  "crates.io",
			body: `{"id":"GHSA-dup-0002","modified":"2026-01-01T00:00:00Z","affected":[{"package":{"ecosystem":"crates.io","name":"demo"},"ranges":[{"type":"GIT","events":[{"introduced":"0"},{"fixed":"1.0.0"}],"type":"SEMVER"}]}]}`,
		},
		{
			name: "npm semver then events then git",
			id:   "GHSA-dup-0003",
			dir:  "npm",
			body: `{"id":"GHSA-dup-0003","modified":"2026-01-01T00:00:00Z","affected":[{"package":{"ecosystem":"npm","name":"demo"},"ranges":[{"type":"SEMVER","events":[{"introduced":"1.0.0"},{"fixed":"2.0.0"}],"type":"GIT"}]}]}`,
		},
	}
	p := newRecordParser()
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			raw := []byte(tc.body)
			got := p.parse(raw, tc.id, tc.dir)
			want := parseRecordFallback(raw, tc.id, tc.dir)
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("stream != fallback:\n got  %+v\n want %+v", got, want)
			}
		})
	}
}
