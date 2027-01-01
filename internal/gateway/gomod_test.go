// SPDX-License-Identifier: AGPL-3.0-or-later

package gateway_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/OttawaCloudConsulting/decant-server/internal/adapter/gomod"
	"github.com/OttawaCloudConsulting/decant-server/internal/audit"
	"github.com/OttawaCloudConsulting/decant-server/internal/cache"
	blobfs "github.com/OttawaCloudConsulting/decant-server/internal/cache/blob/fs"
	"github.com/OttawaCloudConsulting/decant-server/internal/core"
	"github.com/OttawaCloudConsulting/decant-server/internal/findings"
	"github.com/OttawaCloudConsulting/decant-server/internal/gateway"
	"github.com/OttawaCloudConsulting/decant-server/internal/identity"
	"github.com/OttawaCloudConsulting/decant-server/internal/policy"
	"github.com/OttawaCloudConsulting/decant-server/internal/ratelimit"
	"github.com/OttawaCloudConsulting/decant-server/internal/store/storetest"
)

type fakeGoFindings struct {
	byPkg map[string]map[string][]core.Finding
}

func (f fakeGoFindings) Lookup(_ context.Context, p core.PackageRef, vs []core.VersionRef) (core.FindingSet, error) {
	fs := core.FindingSet{Gen: 1, AsOf: time.Now(), ByVersion: make([]core.VersionFindings, len(vs))}
	for i, v := range vs {
		fs.ByVersion[i] = core.VersionFindings{
			State:    core.Complete,
			Findings: f.byPkg[p.Name][v.Version],
		}
	}
	return fs, nil
}

func TestGatewayGoModules(t *testing.T) {
	var upstreamHits atomic.Int64
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamHits.Add(1)
		switch r.URL.Path {
		case "/gopkg.in/yaml.v3/@v/list":
			w.Write([]byte("v3.0.0\nv3.0.1\n"))
		case "/gopkg.in/yaml.v3/@v/v3.0.0.info":
			w.Header().Set("Content-Type", "application/json")
			w.Write([]byte(`{"Version":"v3.0.0","Time":"2022-05-21T10:33:21Z"}`))
		case "/gopkg.in/yaml.v3/@v/v3.0.0.mod":
			w.Write([]byte("module gopkg.in/yaml.v3\n"))
		case "/gopkg.in/yaml.v3/@v/v3.0.0.zip":
			w.Write([]byte("yaml-v3.0.0-zip"))
		case "/gopkg.in/yaml.v3/@v/v3.0.1.info":
			w.Write([]byte(`{"Version":"v3.0.1","Time":"2022-05-27T08:35:30Z"}`))
		case "/gopkg.in/yaml.v3/@v/v3.0.1.zip":
			w.Write([]byte("yaml-v3.0.1-zip"))
		case "/gopkg.in/yaml.v3/@v/v3.0.0-20210107192922-496545a6307b.info":
			w.Write([]byte(`{"Version":"v3.0.0-20210107192922-496545a6307b","Time":"2021-01-07T19:29:22Z"}`))
		case "/gopkg.in/yaml.v3/@v/v3.0.0-20210107192922-496545a6307b.zip":
			w.Write([]byte("yaml-pseudo-zip"))
		case "/example.com/allbad/@v/list":
			w.Write([]byte("v1.0.0\nv1.1.0\n"))
		case "/example.com/!foo/bar/@v/v1.0.0.info":
			w.Write([]byte(`{"Version":"v1.0.0"}`))
		case "/example.com/!foo/bar/@v/v1.0.0.zip":
			w.Write([]byte("UPPER-FOO-ZIP"))
		case "/example.com/foo/bar/@v/v1.0.0.info":
			w.Write([]byte(`{"Version":"v1.0.0"}`))
		case "/example.com/foo/bar/@v/v1.0.0.zip":
			w.Write([]byte("lower-foo-zip"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer up.Close()
	upURL, _ := url.Parse(up.URL)

	db := storetest.Open(t, 2*time.Second)
	rec, err := audit.New(t.Context(), db, audit.Config{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { rec.Close() })
	blobs, err := blobfs.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { blobs.Close() })

	c, err := cache.New(t.Context(), db, cache.Config{
		Repos: []cache.Repo{{ID: "go", Upstream: upURL, AllowLocalHash: true}},
		Blobs: blobs,
		TTL:   time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}

	highFinding := []core.Finding{{ID: "GHSA-hp87-p4gw-j4gq", Class: core.Vulnerability, Severity: core.SeverityHigh}}
	find := fakeGoFindings{byPkg: map[string]map[string][]core.Finding{
		"gopkg.in/yaml.v3": {
			"v3.0.0":                             highFinding,
			"v3.0.0-20210107192922-496545a6307b": highFinding,
		},
		"example.com/allbad": {
			"v1.0.0": highFinding,
			"v1.1.0": highFinding,
		},
	}}
	pol, err := policy.New(t.Context(), db, rec, policy.Config{
		Repos:    map[core.RepoID]core.Ecosystem{"go": core.Go},
		Findings: func(core.Ecosystem) findings.Source { return find },
	})
	if err != nil {
		t.Fatal(err)
	}
	ids, err := identity.New(t.Context(), db, rec, identity.Config{Repos: []core.RepoID{"go"}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ids.CreateAccount(t.Context(), identity.Actor{ID: identity.AdminActor}, "ci-go"); err != nil {
		t.Fatal(err)
	}
	_, pullSecret, err := ids.CreateToken(t.Context(), identity.Actor{ID: identity.AdminActor}, "ci-go", []core.RepoID{"go"})
	if err != nil {
		t.Fatal(err)
	}
	limits, err := ratelimit.New(ratelimit.Config{
		Consumer: ratelimit.Rate{Burst: 100, PerSecond: 100},
		Source:   ratelimit.Rate{Burst: 100, PerSecond: 100},
	})
	if err != nil {
		t.Fatal(err)
	}
	gw := gateway.New([]gateway.Repo{{ID: "go", Adapter: gomod.Adapter{}}}, ids, pol, c, rec, limits, "https://decant.example", nil)
	srv := httptest.NewServer(gw)
	defer srv.Close()

	get := func(path string) *http.Response {
		t.Helper()
		req, err := http.NewRequest(http.MethodGet, srv.URL+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.SetBasicAuth("__token__", pullSecret)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		return resp
	}

	// 0. Anonymous caller receives 401 with Basic challenge on PassThrough and Metadata endpoints.
	if resp, err := http.Get(srv.URL + "/go/gopkg.in/yaml.v3/@v/v3.0.0.info"); err != nil {
		t.Fatal(err)
	} else {
		resp.Body.Close()
		if resp.StatusCode != 401 || resp.Header.Get("WWW-Authenticate") != `Basic realm="decant"` {
			t.Fatalf("anonymous PassThrough = %d %q, want 401 Basic realm=\"decant\"", resp.StatusCode, resp.Header.Get("WWW-Authenticate"))
		}
	}

	// 1. /sumdb/ returns 404.
	if resp := get("/go/sumdb/sum.golang.org/supported"); resp.StatusCode != 404 {
		t.Errorf("/sumdb/ status = %d, want 404", resp.StatusCode)
	} else {
		resp.Body.Close()
	}

	// 2. PassThrough .info and .mod serve even for withheld v3.0.0, cache cleanly, and write NO audit events.
	beforeHits := upstreamHits.Load()
	for _, path := range []string{"/go/gopkg.in/yaml.v3/@v/v3.0.0.info", "/go/gopkg.in/yaml.v3/@v/v3.0.0.mod"} {
		resp := get(path)
		var buf bytes.Buffer
		buf.ReadFrom(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != 200 || buf.Len() == 0 {
			t.Fatalf("GET %s = %d %q", path, resp.StatusCode, buf.String())
		}
		// Second request must hit cache (no extra upstream hit).
		hitsAfterFirst := upstreamHits.Load()
		resp2 := get(path)
		resp2.Body.Close()
		if resp2.StatusCode != 200 || upstreamHits.Load() != hitsAfterFirst {
			t.Errorf("second GET %s did not hit cache", path)
		}
	}
	if upstreamHits.Load() != beforeHits+2 {
		t.Errorf("expected 2 upstream hits for .info+.mod, got %d", upstreamHits.Load()-beforeHits)
	}
	page, err := audit.Events(t.Context(), db, audit.Filter{}, 100, "")
	if err != nil {
		t.Fatal(err)
	}
	for _, ev := range page.Events {
		if ev.Kind == audit.ArtifactServed || ev.Kind == audit.ArtifactRefused || ev.Kind == audit.MetadataFiltered {
			t.Fatalf("PassThrough wrote decision audit event: %+v", ev)
		}
	}

	// 3. /@v/list omits withheld v3.0.0 and writes metadata_filtered.
	resp := get("/go/gopkg.in/yaml.v3/@v/list")
	var listBuf bytes.Buffer
	listBuf.ReadFrom(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || listBuf.String() != "v3.0.1\n" {
		t.Fatalf("/@v/list = %d %q, want 200 v3.0.1\\n", resp.StatusCode, listBuf.String())
	}

	// 4. /@latest when all versions are withheld returns uncached 403 without ETag and unique RequestID per call.
	var idsSeen []string
	for range 2 {
		resp := get("/go/example.com/allbad/@latest")
		var b bytes.Buffer
		b.ReadFrom(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != 403 {
			t.Fatalf("allbad /@latest status = %d, want 403", resp.StatusCode)
		}
		if et := resp.Header.Get("ETag"); et != "" {
			t.Errorf("allbad /@latest 403 set ETag %q, want none", et)
		}
		reqID := resp.Header.Get(gateway.RequestIDHeader)
		if !strings.Contains(b.String(), "example.com/allbad") || !strings.Contains(b.String(), "v1.1.0") ||
			!strings.Contains(b.String(), "severity_high") || !strings.Contains(b.String(), reqID) {
			t.Errorf("allbad /@latest body = %q (reqID %s)", b.String(), reqID)
		}
		idsSeen = append(idsSeen, reqID)
	}
	if idsSeen[0] == idsSeen[1] {
		t.Errorf("allbad /@latest reused request ID %q (was cached!)", idsSeen[0])
	}

	// 5. Pseudo-version .zip resolves via .info (not in /@v/list) and is refused with 403.
	resp = get("/go/gopkg.in/yaml.v3/@v/v3.0.0-20210107192922-496545a6307b.zip")
	var pseudoBuf bytes.Buffer
	pseudoBuf.ReadFrom(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 403 || !strings.Contains(pseudoBuf.String(), "v3.0.0-20210107192922-496545a6307b") {
		t.Fatalf("pseudo-version .zip = %d %q, want 403 naming version", resp.StatusCode, pseudoBuf.String())
	}

	// 6. Case-sensitive cache keys + case-insensitive rules (block then allow on lower-case path).
	for _, tc := range []struct{ path, want string }{
		{"/go/example.com/!foo/bar/@v/v1.0.0.zip", "UPPER-FOO-ZIP"},
		{"/go/example.com/foo/bar/@v/v1.0.0.zip", "lower-foo-zip"},
	} {
		resp := get(tc.path)
		var b bytes.Buffer
		b.ReadFrom(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != 200 || b.String() != tc.want {
			t.Fatalf("GET %s = %d %q, want 200 %q", tc.path, resp.StatusCode, b.String(), tc.want)
		}
	}
	// Verify stored digest equals SHA-256 and is marked LocalSHA256.
	entry, ok, err := c.Lookup(t.Context(), "go", "example.com/Foo/bar/@v/v1.0.0.zip")
	wantSum := sha256.Sum256([]byte("UPPER-FOO-ZIP"))
	if err != nil || !ok || entry.Integrity.Algorithm != core.LocalSHA256 || !bytes.Equal(entry.Integrity.Digest, wantSum[:]) {
		t.Fatalf("cached entry = %+v, ok=%v, err=%v", entry, ok, err)
	}
	// Block rule on lower-case path blocks BOTH casings.
	blockRule, err := pol.PutRule(t.Context(), identity.Actor{ID: "admin"}, core.Rule{
		Action: core.Block,
		Scope:  core.Scope{Kind: core.ScopeEveryone},
		Target: core.Target{
			Ecosystem: core.Go,
			Name:      core.NameMatch{Kind: core.NameExact, Value: "example.com/foo/bar"},
			Versions:  core.VersionSet{Exact: []string{"v1.0.0"}},
		},
		Reason: "block both casings",
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"/go/example.com/!foo/bar/@v/v1.0.0.zip", "/go/example.com/foo/bar/@v/v1.0.0.zip"} {
		resp := get(path)
		resp.Body.Close()
		if resp.StatusCode != 403 {
			t.Errorf("after block rule GET %s = %d, want 403", path, resp.StatusCode)
		}
	}
	// Delete block rule and confirm allow rule works on both casings too.
	if err := pol.DeleteRule(t.Context(), identity.Actor{ID: "admin"}, blockRule.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := pol.PutRule(t.Context(), identity.Actor{ID: "admin"}, core.Rule{
		Action: core.Allow,
		Scope:  core.Scope{Kind: core.ScopeEveryone},
		Target: core.Target{
			Ecosystem: core.Go,
			Name:      core.NameMatch{Kind: core.NameExact, Value: "example.com/foo/bar"},
			Versions:  core.VersionSet{Exact: []string{"v1.0.0"}},
		},
		Reason: "allow both casings",
	}); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ path, want string }{
		{"/go/example.com/!foo/bar/@v/v1.0.0.zip", "UPPER-FOO-ZIP"},
		{"/go/example.com/foo/bar/@v/v1.0.0.zip", "lower-foo-zip"},
	} {
		resp := get(tc.path)
		var b bytes.Buffer
		b.ReadFrom(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != 200 || b.String() != tc.want {
			t.Errorf("after allow rule GET %s = %d %q, want 200 %q", tc.path, resp.StatusCode, b.String(), tc.want)
		}
	}

	// 7. Report-only serves High v3.0.0 (not enforced), then enforced refuses now-cached v3.0.0 with 403.
	snap := pol.Current()
	st := snap.Settings()
	st.ReportOnly["go"] = true
	if err := pol.PutSettings(t.Context(), identity.Actor{ID: "admin"}, snap.Gen(), st); err != nil {
		t.Fatal(err)
	}
	resp = get("/go/gopkg.in/yaml.v3/@v/v3.0.0.zip")
	var roBuf bytes.Buffer
	roBuf.ReadFrom(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || roBuf.String() != "yaml-v3.0.0-zip" {
		t.Fatalf("report-only GET v3.0.0.zip = %d %q, want 200", resp.StatusCode, roBuf.String())
	}
	snap = pol.Current()
	st = snap.Settings()
	delete(st.ReportOnly, "go")
	if err := pol.PutSettings(t.Context(), identity.Actor{ID: "admin"}, snap.Gen(), st); err != nil {
		t.Fatal(err)
	}
	resp = get("/go/gopkg.in/yaml.v3/@v/v3.0.0.zip")
	resp.Body.Close()
	if resp.StatusCode != 403 {
		t.Fatalf("enforced GET cached v3.0.0.zip = %d, want 403", resp.StatusCode)
	}

	// Confirm /@latest returns valid JSON for gopkg.in/yaml.v3 (v3.0.1 since v3.0.0 is withheld).
	resp = get("/go/gopkg.in/yaml.v3/@latest")
	var latest struct{ Version string }
	if err := json.NewDecoder(resp.Body).Decode(&latest); err != nil || resp.StatusCode != 200 || latest.Version != "v3.0.1" {
		t.Fatalf("yaml.v3 /@latest = %d %+v err=%v, want 200 v3.0.1", resp.StatusCode, latest, err)
	}
	resp.Body.Close()

	// A blocked module answers 403, never the 404 that sends go to its next proxy.
	if _, err := pol.PutRule(t.Context(), identity.Actor{ID: identity.AdminActor}, core.Rule{
		Target: core.Target{Ecosystem: core.Go, Name: core.NameMatch{Kind: core.NamePrefix, Value: "corp.example/"}, Versions: core.VersionSet{All: true}},
		Scope:  core.Scope{Kind: core.ScopeEveryone}, Action: core.Block, Reason: "test",
	}); err != nil {
		t.Fatal(err)
	}
	before := upstreamHits.Load()
	for _, file := range []string{"@v/list", "@latest", "@v/v1.0.0.info", "@v/v1.0.0.mod", "@v/v1.0.0.zip"} {
		resp := get("/go/corp.example/secret/" + file)
		resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Errorf("blocked module %s: status %d, want 403", file, resp.StatusCode)
		}
	}
	if n := upstreamHits.Load() - before; n != 0 {
		t.Errorf("a blocked module made %d upstream requests", n)
	}
}
