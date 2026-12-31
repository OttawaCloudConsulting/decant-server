// SPDX-License-Identifier: AGPL-3.0-or-later

package gateway_test

import (
	"bytes"
	"context"
	"crypto/sha1"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/OttawaCloudConsulting/decant-server/internal/adapter/composer"
	"github.com/OttawaCloudConsulting/decant-server/internal/audit"
	"github.com/OttawaCloudConsulting/decant-server/internal/cache"
	blobfs "github.com/OttawaCloudConsulting/decant-server/internal/cache/blob/fs"
	"github.com/OttawaCloudConsulting/decant-server/internal/core"
	"github.com/OttawaCloudConsulting/decant-server/internal/findings"
	"github.com/OttawaCloudConsulting/decant-server/internal/gateway"
	"github.com/OttawaCloudConsulting/decant-server/internal/identity"
	"github.com/OttawaCloudConsulting/decant-server/internal/policy"
	"github.com/OttawaCloudConsulting/decant-server/internal/store"
)

type fakeComposerFindings struct {
	blocked map[string]core.Finding
}

func (f fakeComposerFindings) Lookup(_ context.Context, pkg core.PackageRef, vs []core.VersionRef) (core.FindingSet, error) {
	out := core.FindingSet{ByVersion: make([]core.VersionFindings, len(vs))}
	for i, v := range vs {
		out.ByVersion[i].State = core.Complete
		if finding, ok := f.blocked[pkg.Name+"@"+v.Version]; ok {
			out.ByVersion[i].Findings = []core.Finding{finding}
		}
	}
	return out, nil
}

func TestGatewayComposerEndToEnd(t *testing.T) {
	ctx := t.Context()
	dir := t.TempDir()
	db, err := store.Open(ctx, store.Config{Path: filepath.Join(dir, "gw-composer.db")})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	rec, err := audit.New(ctx, db, audit.Config{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(rec.Close)
	blobs, err := blobfs.New(filepath.Join(dir, "blobs"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { blobs.Close() })

	goodZip := []byte("PK\x03\x04good-archive-v1")
	repubZip := []byte("PK\x03\x04republished-archive-v1")
	badZip := []byte("PK\x03\x04corrupted-bytes")
	goodSHA1 := sha1.Sum(goodZip)
	goodSHA1Hex := hex.EncodeToString(goodSHA1[:])
	wrongSHA1Hex := strings.Repeat("a", 40)

	var refVersion atomic.Value
	refVersion.Store("1111111111111111111111111111111111111111")

	codeload := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/acme/pkg/legacy.zip/1111111111111111111111111111111111111111":
			w.Write(goodZip)
		case "/acme/pkg/legacy.zip/2222222222222222222222222222222222222222":
			w.Write(repubZip)
		case "/acme/pkg/legacy.zip/3333333333333333333333333333333333333333":
			w.Write(goodZip)
		case "/acme/pkg/legacy.zip/4444444444444444444444444444444444444444":
			w.Write(badZip)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(codeload.Close)

	packagist := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Last-Modified", "Wed, 30 Dec 2026 00:00:00 GMT")
		w.Header().Set("ETag", `"upstream-etag"`)
		switch r.URL.Path {
		case "/packages.json":
			w.Write([]byte(`{
				"packages": {"evil/pkg": {}},
				"metadata-url": "/p2/%package%.json",
				"mirrors": [{"dist-url": "https://mirror.example/%package%.zip", "preferred": true}],
				"providers-url": "/p/%package%$%hash%.json",
				"notify-batch": "https://packagist.org/downloads/",
				"security-advisories": {"metadata": true, "api-url": "/api/security-advisories/"},
				"filter": {"metadata": true, "lists": {"malware": {"enabled": true}}, "summary-url": "/lists/all/summary.json"}
			}`))
		case "/p2/acme/pkg.json":
			curRef := refVersion.Load().(string)
			fmt.Fprintf(w, `{
				"minified": "composer/2.0",
				"security-advisories": [{"advisoryId": "PKSA-demo", "affectedVersions": "<1.0.0"}],
				"packages": {
					"acme/pkg": [
						{
							"name": "acme/pkg",
							"version": "v1.0.0",
							"type": "library",
							"source": {"type": "git", "url": "https://github.com/acme/pkg.git", "reference": %q},
							"dist": {"type": "zip", "url": "https://api.github.com/repos/acme/pkg/zipball/%s", "reference": %q, "shasum": ""}
						},
						{
							"version": "v0.9.0",
							"dist": {"type": "zip", "url": "https://api.github.com/repos/acme/pkg/zipball/3333333333333333333333333333333333333333", "reference": "3333333333333333333333333333333333333333", "shasum": %q}
						},
						{
							"version": "v0.8.0",
							"dist": {"type": "zip", "url": "https://api.github.com/repos/acme/pkg/zipball/4444444444444444444444444444444444444444", "reference": "4444444444444444444444444444444444444444", "shasum": %q}
						},
						{
							"version": "v0.7.0",
							"dist": {"type": "zip", "url": "https://api.github.com/repos/acme/pkg/zipball/5555555555555555555555555555555555555555", "reference": "5555555555555555555555555555555555555555", "shasum": ""}
						}
					]
				}
			}`, curRef, curRef, curRef, goodSHA1Hex, wrongSHA1Hex)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(packagist.Close)

	upURL, _ := url.Parse(packagist.URL)
	clURL, _ := url.Parse(codeload.URL)
	c, err := cache.New(ctx, db, cache.Config{
		Repos: []cache.Repo{{
			ID:              "composer",
			Upstream:        upURL,
			ArtifactOrigins: map[string]*url.URL{"https://codeload.github.com/": clURL},
			AllowLocalHash:  true,
		}},
		Blobs: blobs,
		TTL:   0, // always revalidate so republish test sees new p2 immediately
	})
	if err != nil {
		t.Fatal(err)
	}
	fsrc := fakeComposerFindings{
		blocked: map[string]core.Finding{
			"acme/pkg@v0.7.0": {ID: "GHSA-composer-high", Class: core.Vulnerability, Severity: core.SeverityHigh},
		},
	}
	pol, err := policy.New(ctx, db, rec, policy.Config{
		Repos:    map[core.RepoID]core.Ecosystem{"composer": core.Composer},
		Findings: func(core.Ecosystem) findings.Source { return fsrc },
	})
	if err != nil {
		t.Fatal(err)
	}
	ids, err := identity.New(ctx, db, rec, identity.Config{Repos: []core.RepoID{"composer"}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ids.CreateAccount(ctx, identity.Actor{ID: identity.AdminActor}, "dev"); err != nil {
		t.Fatal(err)
	}
	_, tok, err := ids.CreateToken(ctx, identity.Actor{ID: identity.AdminActor}, "dev", []core.RepoID{"composer"})
	if err != nil {
		t.Fatal(err)
	}

	gwURL, _ := url.Parse("https://decant.example/")
	gw := gateway.New([]gateway.Repo{{ID: "composer", Adapter: composer.Adapter{}}}, ids, pol, c, rec, nil, "https://decant.example", gwURL)

	doGet := func(path string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.RemoteAddr = "127.0.0.1:12345"
		req.SetBasicAuth("__token__", tok)
		rw := httptest.NewRecorder()
		gw.ServeHTTP(rw, req)
		return rw
	}

	// 1. packages.json rewritten cleanly.
	rw := doGet("/composer/packages.json")
	if rw.Code != 200 {
		t.Fatalf("packages.json: %d %s", rw.Code, rw.Body.String())
	}
	var root map[string]any
	if err := json.Unmarshal(rw.Body.Bytes(), &root); err != nil {
		t.Fatal(err)
	}
	if root["metadata-url"] != "https://decant.example/composer/p2/%package%.json" {
		t.Errorf("metadata-url = %v", root["metadata-url"])
	}
	if _, has := root["mirrors"]; has {
		t.Error("mirrors not stripped")
	}
	if root["security-advisories"].(map[string]any)["api-url"] != packagist.URL+"/api/security-advisories/" {
		t.Errorf("security-advisories api-url = %v", root["security-advisories"])
	}
	if root["filter"].(map[string]any)["summary-url"] != packagist.URL+"/lists/all/summary.json" {
		t.Errorf("filter summary-url = %v", root["filter"])
	}

	// 2. ~dev.json returns 404.
	if rw := doGet("/composer/p2/acme/pkg~dev.json"); rw.Code != 404 {
		t.Errorf("~dev.json status = %d, want 404", rw.Code)
	}

	// 3. p2 metadata filters withheld v0.7.0, never forwards upstream Last-Modified or ETag.
	rw = doGet("/composer/p2/acme/pkg.json")
	if rw.Code != 200 {
		t.Fatalf("p2 status = %d: %s", rw.Code, rw.Body.String())
	}
	if lm := rw.Header().Get("Last-Modified"); lm != "" {
		t.Errorf("p2 leaked upstream Last-Modified: %q", lm)
	}
	if et := rw.Header().Get("ETag"); et == "" || et == `"upstream-etag"` {
		t.Errorf("p2 ETag = %q, want Decant's own ETag", et)
	}
	if strings.Contains(rw.Body.String(), `"v0.7.0"`) {
		t.Errorf("withheld v0.7.0 appeared in p2: %s", rw.Body.String())
	}

	// 4. Direct download of withheld v0.7.0 -> 403 naming package, version, reason, request ID.
	rw = doGet("/composer/dist/acme/pkg/v0.7.0/5555555555555555555555555555555555555555.zip")
	if rw.Code != 403 {
		t.Fatalf("withheld dist status = %d, want 403 (%s)", rw.Code, rw.Body.String())
	}
	reqID := rw.Header().Get("X-Request-Id")
	for _, want := range []string{"acme/pkg", "v0.7.0", "severity_high", reqID} {
		if !strings.Contains(rw.Body.String(), want) {
			t.Errorf("403 body %q missing %q", rw.Body.String(), want)
		}
	}

	// 5. Valid SHA-1 shasum (v0.9.0) verified and cached.
	rw = doGet("/composer/dist/acme/pkg/v0.9.0/3333333333333333333333333333333333333333.zip")
	if rw.Code != 200 || !bytes.Equal(rw.Body.Bytes(), goodZip) {
		t.Fatalf("valid shasum dist: %d %q", rw.Code, rw.Body.String())
	}

	// 6. Wrong SHA-1 shasum (v0.8.0) refused with 502 and NEVER enters cache.
	keyWrong := core.ArtifactKey("dist/acme/pkg/v0.8.0/4444444444444444444444444444444444444444.zip")
	rw = doGet("/composer/" + string(keyWrong))
	if rw.Code != 502 {
		t.Fatalf("wrong shasum dist status = %d, want 502", rw.Code)
	}
	if _, cached, err := c.Lookup(ctx, "composer", keyWrong); err != nil || cached {
		t.Fatalf("wrong shasum artifact entered cache: cached=%v err=%v", cached, err)
	}

	// 7. Empty shasum (v1.0.0) uses LocalSHA256 and republish with new ref fetches new bytes!
	rw = doGet("/composer/dist/acme/pkg/v1.0.0/1111111111111111111111111111111111111111.zip")
	if rw.Code != 200 || !bytes.Equal(rw.Body.Bytes(), goodZip) {
		t.Fatalf("v1.0.0 first ref: %d %q", rw.Code, rw.Body.String())
	}
	refVersion.Store("2222222222222222222222222222222222222222")
	rw = doGet("/composer/dist/acme/pkg/v1.0.0/2222222222222222222222222222222222222222.zip")
	if rw.Code != 200 || !bytes.Equal(rw.Body.Bytes(), repubZip) {
		t.Fatalf("v1.0.0 republished ref: %d %q (want %q)", rw.Code, rw.Body.String(), repubZip)
	}
	_ = io.Discard
}
