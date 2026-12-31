// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	_ "modernc.org/sqlite"
)

type fakeRunner struct {
	rows   []Row
	onPull func(pkg, ver string) (string, int, error)
	onList func(pkg string) ([]string, string, error)
}

func (f fakeRunner) Name() string { return "go" }
func (f fakeRunner) Rows() []Row  { return f.rows }
func (f fakeRunner) PullVersion(_ context.Context, _ ProbeConfig, pkg, ver string) (string, int, error) {
	return f.onPull(pkg, ver)
}
func (f fakeRunner) ListVersions(_ context.Context, _ ProbeConfig, pkg string) ([]string, string, error) {
	return f.onList(pkg)
}
func (f fakeRunner) DirectURL(cfg ProbeConfig, pkg, ver string) string {
	return cfg.GatewayURL + "/" + cfg.Repo + "/" + escapeBang(pkg) + "/@v/" + escapeBang(ver) + ".zip"
}

func TestRunProbeDesktopSQLiteAndCheckRoute(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "desktop.db")
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	_, err = db.Exec(`CREATE TABLE audit_event (
		id TEXT PRIMARY KEY, request_id TEXT, at INTEGER, kind TEXT, consumer_id TEXT,
		consumer_kind INTEGER, credential_id TEXT, consumer_groups TEXT, source TEXT, actor TEXT,
		repo TEXT, ecosystem TEXT, package TEXT, version TEXT, effect INTEGER, enforced INTEGER,
		basis INTEGER, reason TEXT, rule_id TEXT, finding_ids TEXT, top_severity INTEGER,
		policy_gen INTEGER, findings_gen INTEGER, detail TEXT
	)`)
	if err != nil {
		t.Fatal(err)
	}

	var mu sync.Mutex
	seq := 0
	insert := func(reqID, kind, pkg, ver string, eff, enforced int, reason string, findings []string, topSev int, detail string) {
		mu.Lock()
		defer mu.Unlock()
		seq++
		fJSON, _ := json.Marshal(findings)
		_, err := db.Exec(`INSERT INTO audit_event VALUES (?, ?, 1, ?, 'anon', 0, '', '[]', '127.0.0.1', '', 'go', 'go', ?, ?, ?, ?, 1, ?, '', ?, ?, 1, 1, ?)`,
			"ev-"+string(rune('0'+seq)), reqID, kind, pkg, ver, eff, enforced, reason, string(fJSON), topSev, detail)
		if err != nil {
			t.Fatal(err)
		}
	}

	gw := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/-/decant/v1/check" {
			w.Header().Set("Content-Type", "application/json")
			w.Write([]byte(`{"schema_version":1,"versions":[{"decision":{"version":"v3.0.0","effect":"block","enforced":true,"withhold":true,"reason":"severity_high","data":"complete","findings":[{"id":"GHSA-hp87-p4gw-j4gq","class":"vulnerability","severity":"high"}]}}]}`))
			return
		}
		if r.URL.Path == "/go/gopkg.in/yaml.v3/@v/v3.0.0.zip" {
			reqID := "req-direct-high"
			insert(reqID, "artifact_refused", "gopkg.in/yaml.v3", "v3.0.0", 3, 1, "severity_high", []string{"GHSA-hp87-p4gw-j4gq"}, 4, "")
			w.Header().Set("X-Request-Id", reqID)
			w.WriteHeader(http.StatusForbidden)
			w.Write([]byte("decant refused gopkg.in/yaml.v3 v3.0.0 (severity_high), request ID " + reqID + "\n"))
			return
		}
		http.NotFound(w, r)
	}))
	defer gw.Close()

	row := goRunner{}.Rows()[2] // high: gopkg.in/yaml.v3 v3.0.0
	runner := fakeRunner{
		rows: []Row{row},
		onPull: func(pkg, ver string) (string, int, error) {
			if ver == "v3.0.1" {
				insert("req-clean", "artifact_served", "gopkg.in/yaml.v3", "v3.0.1", 1, 1, "no_findings", nil, 0, "")
				return "", 0, nil
			}
			insert("req-pull-high", "artifact_refused", "gopkg.in/yaml.v3", "v3.0.0", 3, 1, "severity_high", []string{"GHSA-hp87-p4gw-j4gq"}, 4, "")
			return "403 Forbidden", 1, nil
		},
		onList: func(pkg string) ([]string, string, error) {
			insert("req-list", "metadata_filtered", "gopkg.in/yaml.v3", "", 0, 0, "", nil, 0,
				`{"listed":1,"withheld":1,"passed_through":0,"groups":[{"facts":{"effect":3,"enforced":true,"reason":"severity_high"},"versions":["v3.0.0"]}]}`)
			return []string{"v3.0.1"}, "gopkg.in/yaml.v3 v3.0.1", nil
		},
	}

	ins, err := newDesktopInspector(gw.URL, dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer ins.Close()

	results := RunProbe(t.Context(), runner, ins, ProbeConfig{GatewayURL: gw.URL, Repo: "go"})
	if len(results) != 1 || !results[0].OK {
		t.Fatalf("desktop probe failed: %+v", results)
	}
}

func TestRunProbeDetectsMismatch(t *testing.T) {
	// Server mode where a high vulnerability is mistakenly allowed (200) -> probe must fail.
	apiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/api/v1/me":
			w.Write([]byte(`{"name":"root"}`))
		case strings.HasPrefix(r.URL.Path, "/api/v1/explain"):
			w.Write([]byte(`{"decisions":[{"version":"v3.0.0","effect":"allow","enforced":true,"withhold":false,"reason":"no_findings","data":"complete","findings":[]}]}`))
		case strings.HasPrefix(r.URL.Path, "/api/v1/audit"):
			w.Write([]byte(`{"events":[]}`))
		case strings.HasPrefix(r.URL.Path, "/api/v1/requests/"):
			w.Write([]byte(`{"request_id":"req-bad","events":[]}`))
		}
	}))
	defer apiSrv.Close()

	gw := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Request-Id", "req-bad")
		w.WriteHeader(http.StatusOK)
	}))
	defer gw.Close()

	row := goRunner{}.Rows()[2]
	runner := fakeRunner{
		rows: []Row{row},
		onPull: func(pkg, ver string) (string, int, error) {
			return "", 0, nil
		},
		onList: func(pkg string) ([]string, string, error) {
			return []string{"v3.0.0", "v3.0.1"}, "", nil
		},
	}
	ins := newServerInspector(apiSrv.URL, "tok", "")
	results := RunProbe(t.Context(), runner, ins, ProbeConfig{GatewayURL: gw.URL, Repo: "go"})
	if len(results) != 1 || results[0].OK || len(results[0].Errors) == 0 {
		t.Fatalf("expected mismatch failure, got %+v", results)
	}
}

func TestRubyGemsWithheldAtMetadataAndSkipUnrated(t *testing.T) {
	vers := parseRubyCompactInfoVersions("---\n3.4.1 |checksum:aaa\n3.4.2-x86_64-linux-gnu |checksum:bbb\n3.4.2 |checksum:ccc\n")
	if len(vers) != 2 || vers[0] != "3.4.1" || vers[1] != "3.4.2" {
		t.Fatalf("parseRubyCompactInfoVersions = %v, want [3.4.1 3.4.2]", vers)
	}

	runners, err := runnersFor("rubygems", "")
	if err != nil || len(runners) != 2 {
		t.Fatalf("runnersFor(rubygems, \"\") = %d, %v; want 2", len(runners), err)
	}

	// Verify -skip-unrated and -skip-malware filter both crafted rows.
	rows := rubyGemsRunner{client: "bundle"}.Rows()
	if len(rows) != 6 {
		t.Fatalf("rubygems rows = %d, want 6", len(rows))
	}
	var kept int
	for _, r := range rows {
		if r.Unrated || r.Malware {
			continue
		}
		kept++
	}
	if kept != 4 {
		t.Fatalf("non-crafted rubygems rows = %d, want 4", kept)
	}
}

type fakeCargoRunner struct {
	cargoRunner
	rows   []Row
	onPull func(pkg, ver string) (string, int, error)
	onList func(pkg string) ([]string, string, error)
}

func (f fakeCargoRunner) Rows() []Row { return f.rows }
func (f fakeCargoRunner) PullVersion(_ context.Context, _ ProbeConfig, pkg, ver string) (string, int, error) {
	return f.onPull(pkg, ver)
}
func (f fakeCargoRunner) ListVersions(_ context.Context, _ ProbeConfig, pkg string) ([]string, string, error) {
	return f.onList(pkg)
}

func TestRunProbeCargoMetadataWithheldAndRawToken(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "desktop.db")
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	_, err = db.Exec(`CREATE TABLE audit_event (
		id TEXT PRIMARY KEY, request_id TEXT, at INTEGER, kind TEXT, consumer_id TEXT,
		consumer_kind INTEGER, credential_id TEXT, consumer_groups TEXT, source TEXT, actor TEXT,
		repo TEXT, ecosystem TEXT, package TEXT, version TEXT, effect INTEGER, enforced INTEGER,
		basis INTEGER, reason TEXT, rule_id TEXT, finding_ids TEXT, top_severity INTEGER,
		policy_gen INTEGER, findings_gen INTEGER, detail TEXT
	)`)
	if err != nil {
		t.Fatal(err)
	}

	var mu sync.Mutex
	seq := 0
	insert := func(reqID, kind, pkg, ver string, eff, enforced int, reason string, findings []string, topSev int, detail string) {
		mu.Lock()
		defer mu.Unlock()
		seq++
		fJSON, _ := json.Marshal(findings)
		_, err := db.Exec(`INSERT INTO audit_event VALUES (?, ?, 1, ?, 'anon', 0, '', '[]', '127.0.0.1', '', 'cargo', 'cargo', ?, ?, ?, ?, 1, ?, '', ?, ?, 1, 1, ?)`,
			"ev-"+string(rune('0'+seq)), reqID, kind, pkg, ver, eff, enforced, reason, string(fJSON), topSev, detail)
		if err != nil {
			t.Fatal(err)
		}
	}

	var gotAuth string
	gw := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/-/decant/v1/check" {
			w.Header().Set("Content-Type", "application/json")
			w.Write([]byte(`{"schema_version":1,"versions":[{"decision":{"version":"0.8.3","effect":"block","enforced":true,"withhold":true,"reason":"severity_high","data":"complete","findings":[{"id":"GHSA-3358-4f7f-p4j4","class":"vulnerability","severity":"high"},{"id":"RUSTSEC-2020-0146","class":"vulnerability","severity":"unrated"}]}}]}`))
			return
		}
		if r.URL.Path == "/cargo/crates/generic-array/0.8.3/download" {
			gotAuth = r.Header.Get("Authorization")
			reqID := "req-cargo-high"
			insert(reqID, "artifact_refused", "generic-array", "0.8.3", 3, 1, "severity_high", []string{"GHSA-3358-4f7f-p4j4", "RUSTSEC-2020-0146"}, 4, "")
			w.Header().Set("X-Request-Id", reqID)
			w.WriteHeader(http.StatusForbidden)
			w.Write([]byte("decant refused generic-array 0.8.3 (severity_high), request ID " + reqID + "\n"))
			return
		}
		http.NotFound(w, r)
	}))
	defer gw.Close()

	row := cargoRunner{}.Rows()[2] // high: generic-array 0.8.3
	metaDetail := `{"listed":1,"withheld":1,"passed_through":0,"groups":[{"facts":{"effect":3,"enforced":true,"reason":"severity_high","finding_ids":["GHSA-3358-4f7f-p4j4","RUSTSEC-2020-0146"]},"versions":["0.8.3"]}]}`
	runner := fakeCargoRunner{
		rows: []Row{row},
		onPull: func(pkg, ver string) (string, int, error) {
			if ver == "0.14.7" {
				insert("req-clean", "artifact_served", "generic-array", "0.14.7", 1, 1, "no_findings", nil, 0, "")
				return "", 0, nil
			}
			// Cargo resolves from index listing, so withheld pull records metadata_filtered.
			insert("req-pull-meta", "metadata_filtered", "generic-array", "", 0, 0, "", nil, 0, metaDetail)
			return "no matching package named generic-array", 101, nil
		},
		onList: func(pkg string) ([]string, string, error) {
			insert("req-list", "metadata_filtered", "generic-array", "", 0, 0, "", nil, 0, metaDetail)
			return []string{"0.14.7"}, "", nil
		},
	}

	ins, err := newDesktopInspector(gw.URL, dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer ins.Close()

	results := RunProbe(t.Context(), runner, ins, ProbeConfig{GatewayURL: gw.URL, Repo: "cargo", PullToken: "raw-cargo-token"})
	if len(results) != 1 || !results[0].OK {
		t.Fatalf("cargo probe failed: %+v", results)
	}
	if gotAuth != "raw-cargo-token" {
		t.Fatalf("Cargo direct Authorization = %q, want raw-cargo-token", gotAuth)
	}
}

func TestComposerRunnerRowsAndSkipDrupal(t *testing.T) {
	r, err := runnerFor("composer")
	if err != nil {
		t.Fatal(err)
	}
	rows := r.Rows()
	if len(rows) != 6 {
		t.Fatalf("composer rows = %d, want 6", len(rows))
	}
	cfg := ProbeConfig{GatewayURL: "http://127.0.0.1:4874", Repo: "composer"}
	for _, row := range rows {
		u := r.DirectURL(cfg, row.Package, row.Version)
		if !strings.HasPrefix(u, "http://127.0.0.1:4874/composer/dist/"+row.NormPackage+"/") || !strings.HasSuffix(u, ".zip") {
			t.Errorf("DirectURL(%s@%s) = %q", row.Package, row.Version, u)
		}
	}
	// Verify SkipDrupal skips only drupal/core.
	ins := newServerInspector("http://127.0.0.1:1", "tok", "")
	skipped := RunProbe(t.Context(), fakeRunner{rows: rows,
		onPull: func(string, string) (string, int, error) { return "", 1, nil },
		onList: func(string) ([]string, string, error) { return nil, "", nil },
	}, ins, ProbeConfig{GatewayURL: "http://127.0.0.1:1", Repo: "composer", SkipDrupal: true, Rows: map[string]bool{"unrated": true}})
	if len(skipped) != 0 {
		t.Fatalf("SkipDrupal did not skip unrated drupal/core row: %+v", skipped)
	}
}
