// SPDX-License-Identifier: AGPL-3.0-or-later

package osv

import (
	"archive/zip"
	"bytes"
	"fmt"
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
	"github.com/OttawaCloudConsulting/decant-server/internal/store/storetest"
)

func TestRubyGemsOSVLookupAndCaseSensitivity(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	addRec := func(name, body string) {
		fw, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := fw.Write([]byte(body)); err != nil {
			t.Fatal(err)
		}
	}
	ts := now.Format(time.RFC3339)
	addRec("GHSA-3fhf-6939-qg8p.json", `{"id":"GHSA-3fhf-6939-qg8p","modified":"`+ts+`","summary":"rest-client session fixation","database_specific":{"severity":"CRITICAL"},"affected":[{"package":{"ecosystem":"RubyGems","name":"rest-client"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"1.6.1.a"},{"fixed":"1.8.0"}]}]}]}`)
	addRec("MAL-DECANT-TEST-0008.json", `{"id":"MAL-DECANT-TEST-0008","modified":"`+ts+`","summary":"crafted malware","affected":[{"package":{"ecosystem":"RubyGems","name":"colorize"},"versions":["1.0.5"]}]}`)
	addRec("DECANT-TEST-0009.json", `{"id":"DECANT-TEST-0009","modified":"`+ts+`","summary":"crafted unrated","affected":[{"package":{"ecosystem":"RubyGems","name":"rainbow"},"versions":["3.1.0"]}]}`)
	addRec("GHSA-case-test.json", `{"id":"GHSA-case-test","modified":"`+ts+`","summary":"case sensitive","database_specific":{"severity":"HIGH"},"affected":[{"package":{"ecosystem":"RubyGems","name":"My-Gem"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"2.0.0"}]}]}]}`)
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/RubyGems/all.zip":
			w.Header().Set("Last-Modified", now.Format(http.TimeFormat))
			w.Write(buf.Bytes())
		case "/RubyGems/modified_id.csv":
			w.Header().Set("Last-Modified", now.Format(http.TimeFormat))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	db := storetest.Open(t, 2*time.Second)
	src, err := New(t.Context(), db, Config{
		Ecosystem: core.RubyGems,
		BaseURL:   srv.URL,
		Log:       slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := src.Sync(t.Context()); err != nil {
		t.Fatal(err)
	}

	// Range matching + unparseable version must be reported as core.Unparseable, never clean.
	fs, err := src.Lookup(t.Context(), core.PackageRef{Ecosystem: core.RubyGems, Name: "rest-client"}, []core.VersionRef{
		{Version: "1.7.3"},
		{Version: "1.8.0.rc1"},
		{Version: "1.8.0"},
		{Version: "not-a-version"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if fs.ByVersion[0].State != core.Complete || len(fs.ByVersion[0].Findings) != 1 || fs.ByVersion[0].Findings[0].Severity != core.SeverityCritical {
		t.Errorf("rest-client 1.7.3 = %+v, want Complete + Critical", fs.ByVersion[0])
	}
	if fs.ByVersion[1].State != core.Complete || len(fs.ByVersion[1].Findings) != 1 {
		t.Errorf("rest-client 1.8.0.rc1 = %+v, want Complete + matched", fs.ByVersion[1])
	}
	if fs.ByVersion[2].State != core.Complete || len(fs.ByVersion[2].Findings) != 0 {
		t.Errorf("rest-client 1.8.0 = %+v, want Complete + clean", fs.ByVersion[2])
	}
	if fs.ByVersion[3].State != core.Unparseable {
		t.Errorf("rest-client unparseable = %+v, want State=Unparseable", fs.ByVersion[3])
	}

	// Malware class on colorize 1.0.5.
	fsMal, err := src.Lookup(t.Context(), core.PackageRef{Ecosystem: core.RubyGems, Name: "colorize"}, []core.VersionRef{{Version: "1.0.5"}, {Version: "1.1.0"}})
	if err != nil {
		t.Fatal(err)
	}
	if len(fsMal.ByVersion[0].Findings) != 1 || fsMal.ByVersion[0].Findings[0].Class != core.Malware {
		t.Errorf("colorize 1.0.5 = %+v, want Malware", fsMal.ByVersion[0])
	}
	if len(fsMal.ByVersion[1].Findings) != 0 {
		t.Errorf("colorize 1.1.0 = %+v, want clean", fsMal.ByVersion[1])
	}

	// Unrated on rainbow 3.1.0.
	fsUnrated, err := src.Lookup(t.Context(), core.PackageRef{Ecosystem: core.RubyGems, Name: "rainbow"}, []core.VersionRef{{Version: "3.1.0"}})
	if err != nil {
		t.Fatal(err)
	}
	if len(fsUnrated.ByVersion[0].Findings) != 1 || fsUnrated.ByVersion[0].Findings[0].Severity != core.SeverityUnrated {
		t.Errorf("rainbow 3.1.0 = %+v, want Unrated", fsUnrated.ByVersion[0])
	}

	// Gem names are case-sensitive and '-' vs '_' differ.
	for _, tc := range []struct {
		name string
		want int
	}{
		{"My-Gem", 1},
		{"my-gem", 0},
		{"My_Gem", 0},
	} {
		got, err := src.Lookup(t.Context(), core.PackageRef{Ecosystem: core.RubyGems, Name: tc.name}, []core.VersionRef{{Version: "1.0.0"}})
		if err != nil {
			t.Fatal(err)
		}
		if len(got.ByVersion[0].Findings) != tc.want {
			t.Errorf("%q findings = %d, want %d", tc.name, len(got.ByVersion[0].Findings), tc.want)
		}
	}
}

// TestBulkAndPollStoreIdenticalSets checks that the bulk-load parser, the poll parser and the
// reflection fallback agree on what is stored. An ecosystem that normalizes bounds belongs here
// with a short bound, because a parser that skips the normalizer stores one its comparer rejects.
func TestBulkAndPollStoreIdenticalSets(t *testing.T) {
	const events = `{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":%[1]q},{"introduced":%[1]q},{"last_affected":%[1]q}]}`
	for _, tc := range []struct {
		dir, pkg, bound, stored string
		affected                string // replaces the default affected entry
		slow                    bool   // the bulk parser hands the record to the fallback
	}{
		{dir: "Go", pkg: "example.com/a", bound: "1.2", stored: "1.2.0"},
		{dir: "Go", pkg: "example.com/a", bound: "v1", stored: "v1.0.0"},
		{dir: "Go", pkg: "example.com/a", bound: "2.10-rc2", stored: "2.10.0-rc2"},
		{dir: "Go", pkg: "example.com/a", bound: "1.07", stored: "1.07"},
		{dir: "crates.io", pkg: "risc0-zkvm", bound: "0.9", stored: "0.9.0"},
		{dir: "crates.io", pkg: "risc0-zkvm", bound: "1", stored: "1.0.0"},
		{dir: "crates.io", pkg: "risc0-zkvm", bound: "0.9-rc.1", stored: "0.9.0-rc.1"},
		{dir: "crates.io", pkg: "risc0-zkvm", bound: "0.09", stored: "0.09"},
		{dir: "Packagist", pkg: "vendor/pkg", bound: "1.2", stored: "1.2"},
		{dir: "Packagist", pkg: "vendor/pkg", bound: "v1", stored: "v1"},
		{dir: "Packagist", pkg: "vendor/pkg", bound: "2.10-RC2", stored: "2.10-RC2"},
		{dir: "Packagist", pkg: "vendor/pkg", bound: "1.0.x-dev", stored: "1.0.x-dev"},
		{dir: "RubyGems", pkg: "rexml", bound: "1.2", stored: "1.2"},
		{dir: "RubyGems", pkg: "rexml", bound: "3.0.0.pre1", stored: "3.0.0.pre1"},
		{dir: "npm", pkg: "left-pad", bound: "1.2", stored: "1.2"},
		{dir: "PyPI", pkg: "requests", bound: "1.2", stored: "1.2"},
		{dir: "NuGet", pkg: "newtonsoft.json", bound: "1.2", stored: "1.2"},
		{dir: "Maven", pkg: "org.example:a", bound: "1.2", stored: "1.2"},
		{
			dir: "RubyGems", pkg: "rexml", stored: "3.3.9",
			affected: `{"package":{"ecosystem":"npm","name":"other"},"versions":["9.9.9"]},` +
				`{"package":{"ecosystem":"RubyGems","name":"rexml"},"versions":["3.0.0","3.0.1"],"ranges":[{"type":"GIT","events":[{"introduced":"abc"}]}]},` +
				`{"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"3.3.9"}]}],"package":{"ecosystem":"RubyGems","name":"rexml"}}`,
		},
		{
			dir: "crates.io", pkg: "remove-dir-all", stored: "0.8.0",
			affected: `{"package":{"ecosystem":"crates.io","name":"Remove_Dir_All"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0.0.0-0"},{"fixed":"0.8"}]}]}`,
		},
		{
			dir: "Packagist", pkg: "vendor/pkg", stored: "1.1.0",
			affected: `{"package":{"ecosystem":"Packagist","name":"Vendor/Pkg"},"versions":["1.0.0","1.0.1"],"ranges":[{"type":"GIT","events":[{"introduced":"abc"}]},{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"1.1.0"}]}]},` +
				`{"package":{"ecosystem":"npm","name":"other"},"versions":["9.9.9"]},` +
				`{"package":{"ecosystem":"Packagist","name":"vendor/pkg"},"versions":["2.0.0"],"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"2.0.0"},{"last_affected":"2.0.5"}]}]}`,
		},
		{
			dir: "Packagist", pkg: "vendor/pkg", stored: "1.1.0", slow: true,
			affected: `{"package":{"ecosystem":"Packagist","name":"Vendor/Pkg"},"versions":["1.0.0","1.0.1<beta>",null,"1.0.2\"x\""],"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"1.1.0"}]}]}`,
		},
		{
			dir: "Go", pkg: "example.com/a", stored: "1.2.0", slow: true,
			affected: `{"package":{"ecosystem":"Go","name":"example.com/a"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"1\u002e2"}]}]}`,
		},
	} {
		t.Run(tc.dir+"/"+tc.bound+"->"+tc.stored, func(t *testing.T) {
			affected := tc.affected
			if affected == "" {
				affected = fmt.Sprintf(`{"package":{"ecosystem":%q,"name":%q},"versions":["0.1"],"ranges":[%s]}`, tc.dir, tc.pkg, fmt.Sprintf(events, tc.bound))
			}
			raw := []byte(`{"id":"GHSA-x","modified":"2026-01-02T03:04:05Z","summary":"Escaped \"summary\" <x>",` +
				`"aliases":["CVE-2026-0001"],"database_specific":{"severity":"HIGH"},"affected":[` + affected + `]}`)

			p := newRecordParser()
			if _, ok := p.parseEncodedStream(raw, "GHSA-x", tc.dir); ok == tc.slow {
				t.Fatalf("bulk parser took the record = %v, want %v", ok, !tc.slow)
			}
			want := parseRecordFallback(raw, "GHSA-x", tc.dir)
			if want.defect != "" {
				t.Fatalf("defect: %s", want.defect)
			}
			if got := p.parse(raw, "GHSA-x", tc.dir); !reflect.DeepEqual(got, want) {
				t.Errorf("poll parser:\n got  %+v\n want %+v", got, want)
			}
			wantStored := p.encodeRecord(want)
			if got := p.parseEncoded(raw, "GHSA-x", tc.dir); !reflect.DeepEqual(got, wantStored) {
				t.Errorf("bulk parser:\n got  %+v\n want %+v", got, wantStored)
			}
			if len(wantStored.affected) != 1 || wantStored.affected[0].pkg != tc.pkg {
				t.Fatalf("affected = %+v", wantStored.affected)
			}
			if set := wantStored.affected[0].versionsJSON; !strings.Contains(set, `"fixed":"`+tc.stored+`"`) {
				t.Errorf("stored set %s has no fixed bound %q", set, tc.stored)
			}
		})
	}
}

func TestRubyGemsParseRecordStreamMatchesFallback(t *testing.T) {
	zipPath := os.Getenv("DECANT_RUBYGEMS_OSV_ZIP")
	if zipPath == "" {
		t.Skip("DECANT_RUBYGEMS_OSV_ZIP is not set")
	}
	zr, err := zip.OpenReader(zipPath)
	if err != nil {
		t.Fatal(err)
	}
	defer zr.Close()
	p := newRecordParser()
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
		got := p.parse(b, id, "RubyGems")
		want := parseRecordFallback(b, id, "RubyGems")
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("mismatch on real RubyGems OSV record %s:\n got  %+v\n want %+v", id, got, want)
		}
		gotEnc := p.parseEncoded(b, id, "RubyGems")
		wantEnc := p.encodeRecord(want)
		if !reflect.DeepEqual(gotEnc, wantEnc) {
			t.Fatalf("parseEncoded mismatch on real RubyGems OSV record %s:\n got  %+v\n want %+v", id, gotEnc, wantEnc)
		}
		checked++
	}
	t.Logf("verified exact parse equivalence across %d real RubyGems OSV records", checked)
}
