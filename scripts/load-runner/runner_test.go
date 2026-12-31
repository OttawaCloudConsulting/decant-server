// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	_ "modernc.org/sqlite"
)

func TestRecordReplayAndVerification(t *testing.T) {
	const redirectPrefix = "https://storage.googleapis.com/proxy-golang-org-prod/"
	storagePayload := []byte("redirected-zip-bytes")
	normalPayload := []byte("normal-zip-bytes")

	// Mock upstream + redirect target.
	storageSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/zip")
		w.Write(storagePayload)
	}))
	defer storageSrv.Close()

	upSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/example.com/!big/mod/@v/v1.0.0.zip":
			http.Redirect(w, r, storageSrv.URL+"/obj.zip?Signature=secret", http.StatusFound)
		case "/example.com/small/@v/v1.0.0.zip":
			w.Header().Set("Content-Type", "application/zip")
			w.Write(normalPayload)
		default:
			http.NotFound(w, r)
		}
	}))
	defer upSrv.Close()

	outDir := t.TempDir()
	rp := NewRecordingProxy(upSrv.URL, storageSrv.URL+"/", outDir)
	recSrv := httptest.NewServer(rp)
	defer recSrv.Close()

	for _, p := range []string{"/example.com/!big/mod/@v/v1.0.0.zip", "/example.com/small/@v/v1.0.0.zip"} {
		resp, err := http.Get(recSrv.URL + p)
		if err != nil || resp.StatusCode != 200 {
			t.Fatalf("GET %s: %v", p, err)
		}
		io.ReadAll(resp.Body)
		resp.Body.Close()
	}
	m, err := rp.WriteManifest("go")
	if err != nil {
		t.Fatal(err)
	}
	if len(m.Files) != 2 || len(m.Artifacts) != 2 {
		t.Fatalf("manifest = %+v", m)
	}

	// Start offline replay cluster and confirm both normal and redirected responses work.
	rc, err := StartReplay(outDir)
	if err != nil {
		t.Fatal(err)
	}
	defer rc.Close()

	noRedir := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := noRedir.Get(rc.UpstreamServer.URL + "/example.com/!big/mod/@v/v1.0.0.zip")
	if err != nil || resp.StatusCode != http.StatusFound {
		t.Fatalf("replay redirect: status=%d err=%v", resp.StatusCode, err)
	}
	resp.Body.Close()
	if !strings.HasPrefix(resp.Header.Get("Location"), storageSrv.URL+"/") || strings.Contains(resp.Header.Get("Location"), "secret") {
		t.Fatalf("unexpected replay Location: %q", resp.Header.Get("Location"))
	}

	resp2, err := http.Get(rc.RedirectServer.URL + "/obj.zip")
	if err != nil || resp2.StatusCode != 200 {
		t.Fatalf("replay redirect target: %v", err)
	}
	got, _ := io.ReadAll(resp2.Body)
	resp2.Body.Close()
	if string(got) != string(storagePayload) {
		t.Fatalf("got %q, want %q", got, storagePayload)
	}

	// Verify cache validation catches missing and corrupted files.
	modCache := t.TempDir()
	if err := verifyGoModCache(modCache, m.Artifacts); err == nil {
		t.Fatal("expected error for missing cached files")
	}
	writeCache := func(mod, ver string, b []byte) {
		p := filepath.Join(modCache, "cache", "download", filepath.FromSlash(escapeBang(mod)), "@v", escapeBang(ver)+".zip")
		os.MkdirAll(filepath.Dir(p), 0o755)
		os.WriteFile(p, b, 0o644)
	}
	writeCache("example.com/Big/mod", "v1.0.0", storagePayload)
	writeCache("example.com/small", "v1.0.0", []byte("corrupted"))
	if err := verifyGoModCache(modCache, m.Artifacts); err == nil {
		t.Fatal("expected error for corrupted cached file")
	}
	writeCache("example.com/small", "v1.0.0", normalPayload)
	if err := verifyGoModCache(modCache, m.Artifacts); err != nil {
		t.Fatalf("valid cache rejected: %v", err)
	}

	// Verify audit event check via read-only SQLite.
	dbPath := filepath.Join(t.TempDir(), "decant.db")
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	db.Exec(`CREATE TABLE audit_event (repo TEXT, kind TEXT, package TEXT, version TEXT)`)
	db.Exec(`INSERT INTO audit_event VALUES ('go', 'artifact_served', 'example.com/big/mod', 'v1.0.0')`)
	db.Close()
	if err := verifyAuditEventsSQLite(dbPath, "go", m.Artifacts); err == nil {
		t.Fatal("expected missing audit event error for example.com/small")
	}
	db, _ = sql.Open("sqlite", dbPath)
	db.Exec(`INSERT INTO audit_event VALUES ('go', 'artifact_served', 'example.com/small', 'v1.0.0')`)
	db.Close()
	if err := verifyAuditEventsSQLite(dbPath, "go", m.Artifacts); err != nil {
		t.Fatalf("valid audit rejected: %v", err)
	}
	_ = redirectPrefix
	_ = sha256.Sum256
	_ = hex.EncodeToString
}

func TestMetadataBenchFormatAndDriftDetection(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Write([]byte("v1.0.0\nv1.1.0\n"))
	}))
	defer srv.Close()

	lines, err := RunMetadataBench(t.Context(), srv.Client(), srv.URL, srv.URL, "", "none", []string{"example.com/mod/@v/list"}, 2, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(lines) != 4 {
		t.Fatalf("got %d lines, want 4: %v", len(lines), lines)
	}
	for _, l := range lines {
		if !strings.HasPrefix(l, "BenchmarkMetadata/none/example.com_mod_@v_list/") || !strings.Contains(l, "ns/op") || !strings.Contains(l, "added-ns/op") {
			t.Errorf("unexpected benchstat line: %q", l)
		}
	}
}

func TestParseGemfileLockAndVerifyRubyVendorCache(t *testing.T) {
	lockPath := filepath.Join("..", "slice-e2e", "lockfiles", "ruby-load", "Gemfile.lock")
	specs, err := parseGemfileLock(lockPath)
	if err != nil {
		t.Fatal(err)
	}
	unique := map[string]bool{}
	hasPlat := false
	for _, s := range specs {
		unique[s.Name] = true
		if s.Platform != "" {
			hasPlat = true
		}
	}
	if len(unique) < 100 {
		t.Fatalf("ruby-load unique gems = %d, want >= 100", len(unique))
	}
	if !hasPlat {
		t.Fatalf("ruby-load Gemfile.lock has no platform-specific specs")
	}

	// Verify vendor/cache byte + audit verification catches mismatches.
	cacheDir := t.TempDir()
	good := []byte("gem-payload-ok")
	sum := sha256.Sum256(good)
	artifacts := []ExpectedAsset{{
		Module:   "rexml",
		Version:  "3.4.2",
		Filename: "rexml-3.4.2.gem",
		Path:     "/gems/rexml-3.4.2.gem",
		Size:     int64(len(good)),
		SHA256:   hex.EncodeToString(sum[:]),
	}}
	if _, err := verifyRubyVendorCache(cacheDir, "", artifacts); err == nil {
		t.Fatal("expected error for empty vendor/cache")
	}
	os.WriteFile(filepath.Join(cacheDir, "rexml-3.4.2.gem"), []byte("bad"), 0o644)
	if _, err := verifyRubyVendorCache(cacheDir, "", artifacts); err == nil {
		t.Fatal("expected error for corrupted gem")
	}
	os.WriteFile(filepath.Join(cacheDir, "rexml-3.4.2.gem"), good, 0o644)
	pulled, err := verifyRubyVendorCache(cacheDir, "", artifacts)
	if err != nil || len(pulled) != 1 {
		t.Fatalf("valid vendor/cache failed: pulled=%d err=%v", len(pulled), err)
	}
}
