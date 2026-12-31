// SPDX-License-Identifier: AGPL-3.0-or-later

package gateway_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/OttawaCloudConsulting/decant-server/internal/adapter/cargo"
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

type fakeCargoFindings struct {
	byPkg map[string]map[string][]core.Finding
}

func (f fakeCargoFindings) Lookup(_ context.Context, p core.PackageRef, vs []core.VersionRef) (core.FindingSet, error) {
	fs := core.FindingSet{Gen: 1, AsOf: time.Now(), ByVersion: make([]core.VersionFindings, len(vs))}
	for i, v := range vs {
		fs.ByVersion[i] = core.VersionFindings{
			State:    core.Complete,
			Findings: f.byPkg[p.Name][v.Version],
		}
	}
	return fs, nil
}

func cargoSHA256Hex(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

func TestGatewayCargoProtocolAndSecurity(t *testing.T) {
	crateRemove07 := []byte("remove_dir_all-0.7.0-crate-bytes")
	crateRemove08 := []byte("remove_dir_all-0.8.0-crate-bytes")
	crateInflector := []byte("Inflector-0.11.4-crate-bytes")
	crateCorruptGood := []byte("expected-bytes")
	crateCorruptBad := []byte("tampered-bytes")
	crateHigh := []byte("generic-array-0.8.3-crate-bytes")

	removeIndex := `{"name":"remove_dir_all","vers":"0.7.0","deps":[],"cksum":"` + cargoSHA256Hex(crateRemove07) + `","features":{},"yanked":false}` + "\n" +
		`{"name":"remove_dir_all","vers":"0.8.0","deps":[],"cksum":"` + cargoSHA256Hex(crateRemove08) + `","features":{},"yanked":false}` + "\n"
	inflectorIndex := `{"name":"Inflector","vers":"0.11.4","deps":[],"cksum":"` + cargoSHA256Hex(crateInflector) + `","features":{},"yanked":false}` + "\n"
	corruptIndex := `{"name":"corrupt","vers":"1.0.0","deps":[],"cksum":"` + cargoSHA256Hex(crateCorruptGood) + `","features":{},"yanked":false}` + "\n"
	highIndex := `{"name":"generic-array","vers":"0.8.3","deps":[],"cksum":"` + cargoSHA256Hex(crateHigh) + `","features":{},"yanked":false}` + "\n"

	var fileHostHits atomic.Int64
	fileHost := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fileHostHits.Add(1)
		switch r.URL.Path {
		case "/crates/remove_dir_all/0.7.0/download":
			w.Write(crateRemove07)
		case "/crates/remove_dir_all/0.8.0/download":
			w.Write(crateRemove08)
		case "/crates/Inflector/0.11.4/download":
			w.Write(crateInflector)
		case "/crates/corrupt/1.0.0/download":
			w.Write(crateCorruptBad)
		case "/crates/generic-array/0.8.3/download":
			w.Write(crateHigh)
		default:
			http.NotFound(w, r)
		}
	}))
	defer fileHost.Close()

	var untrustedHits atomic.Int64
	untrustedHost := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		untrustedHits.Add(1)
		w.Write([]byte("evil"))
	}))
	defer untrustedHost.Close()

	// Main upstream uses static.crates.io artifact origin.
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/config.json":
			w.Header().Set("Content-Type", "application/json")
			w.Write([]byte(`{"dl":"https://static.crates.io/crates","api":"https://crates.io"}`))
		case "/re/mo/remove_dir_all":
			w.Write([]byte(removeIndex))
		case "/in/fl/inflector":
			w.Write([]byte(inflectorIndex))
		case "/co/rr/corrupt":
			w.Write([]byte(corruptIndex))
		case "/ge/ne/generic-array":
			w.Write([]byte(highIndex))
		default:
			http.NotFound(w, r)
		}
	}))
	defer up.Close()

	// Self-hosted upstream whose dl uses Cargo markers under its own address (no artifact_origins).
	crateSelf := []byte("self-hosted-crate-bytes")
	selfIndex := `{"name":"SelfCrate","vers":"1.2.3","deps":[],"cksum":"` + cargoSHA256Hex(crateSelf) + `","features":{},"yanked":false}` + "\n"
	var selfUp *httptest.Server
	selfUp = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/config.json":
			w.Write([]byte(`{"dl":"` + selfUp.URL + `/dl/{lowerprefix}/{crate}-{version}-{sha256-checksum}.crate"}`))
		case "/se/lf/selfcrate":
			w.Write([]byte(selfIndex))
		case "/dl/se/lf/SelfCrate-1.2.3-" + cargoSHA256Hex(crateSelf) + ".crate":
			w.Write(crateSelf)
		default:
			http.NotFound(w, r)
		}
	}))
	defer selfUp.Close()

	// Untrusted-dl upstream whose config.json points at an unconfigured host.
	badDLUp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/config.json":
			w.Write([]byte(`{"dl":"` + untrustedHost.URL + `/crates"}`))
		case "/re/mo/remove_dir_all":
			w.Write([]byte(removeIndex))
		default:
			http.NotFound(w, r)
		}
	}))
	defer badDLUp.Close()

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

	upURL, _ := url.Parse(up.URL)
	fileURL, _ := url.Parse(fileHost.URL + "/crates/")
	selfURL, _ := url.Parse(selfUp.URL)
	badDLURL, _ := url.Parse(badDLUp.URL)

	c, err := cache.New(t.Context(), db, cache.Config{
		Repos: []cache.Repo{
			{
				ID:              "cargo",
				Upstream:        upURL,
				ArtifactOrigins: map[string]*url.URL{"https://static.crates.io/crates/": fileURL},
			},
			{
				ID:       "cargo-self",
				Upstream: selfURL,
			},
			{
				ID:       "cargo-baddl",
				Upstream: badDLURL,
			},
		},
		Blobs: blobs,
		TTL:   time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}

	highFinding := []core.Finding{{ID: "GHSA-3358-4f7f-p4j4", Class: core.Vulnerability, Severity: core.SeverityHigh}}
	find := fakeCargoFindings{byPkg: map[string]map[string][]core.Finding{
		"generic-array": {"0.8.3": highFinding},
	}}
	pol, err := policy.New(t.Context(), db, rec, policy.Config{
		Repos: map[core.RepoID]core.Ecosystem{
			"cargo":       core.Cargo,
			"cargo-self":  core.Cargo,
			"cargo-baddl": core.Cargo,
		},
		Findings: func(core.Ecosystem) findings.Source { return find },
	})
	if err != nil {
		t.Fatal(err)
	}
	ids, err := identity.New(t.Context(), db, rec, identity.Config{Repos: []core.RepoID{"cargo", "cargo-self", "cargo-baddl"}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ids.CreateAccount(t.Context(), identity.Actor{ID: identity.AdminActor}, "ci-rust"); err != nil {
		t.Fatal(err)
	}
	_, pullSecret, err := ids.CreateToken(t.Context(), identity.Actor{ID: identity.AdminActor}, "ci-rust", []core.RepoID{"cargo", "cargo-self", "cargo-baddl"})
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
	gw := gateway.New([]gateway.Repo{
		{ID: "cargo", Adapter: cargo.Adapter{}},
		{ID: "cargo-self", Adapter: cargo.Adapter{}},
		{ID: "cargo-baddl", Adapter: cargo.Adapter{}},
	}, ids, pol, c, rec, limits, "https://decant.example", nil)
	srv := httptest.NewServer(gw)
	defer srv.Close()

	doReq := func(path, auth, inm string) *http.Response {
		t.Helper()
		req, err := http.NewRequest(http.MethodGet, srv.URL+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		if auth != "" {
			req.Header.Set("Authorization", auth)
		}
		if inm != "" {
			req.Header.Set("If-None-Match", inm)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		return resp
	}

	// 1. Auth required: anonymous GET config.json gets 401; Bearer/Basic gets 401; raw token gets 200 with auth-required:true.
	resp := doReq("/cargo/config.json", "", "")
	resp.Body.Close()
	if resp.StatusCode != 401 {
		t.Fatalf("anonymous config.json = %d, want 401", resp.StatusCode)
	}
	for _, badAuth := range []string{"Bearer " + pullSecret, "Basic dXNlcjpwdw=="} {
		resp := doReq("/cargo/config.json", badAuth, "")
		resp.Body.Close()
		if resp.StatusCode != 401 {
			t.Fatalf("config.json auth=%q status=%d, want 401", badAuth, resp.StatusCode)
		}
	}
	resp = doReq("/cargo/config.json", pullSecret, "")
	var cfgDoc map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&cfgDoc); err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 200 || cfgDoc["auth-required"] != true || cfgDoc["dl"] != srv.URL+"/cargo/crates/{crate}/{version}/download" {
		t.Fatalf("auth config.json = %d %+v", resp.StatusCode, cfgDoc)
	}
	if _, hasAPI := cfgDoc["api"]; hasAPI {
		t.Errorf("config.json unexpectedly has api: %+v", cfgDoc)
	}
	if resp.Header.Get("Cache-Control") != "private, no-store" || resp.Header.Get("Vary") != "Authorization" {
		t.Errorf("auth config.json headers: Cache-Control=%q Vary=%q", resp.Header.Get("Cache-Control"), resp.Header.Get("Vary"))
	}

	// 2. Enable anonymous on cargo-self: anonymous config.json returns 200 WITHOUT auth-required,
	// while Bearer header is STILL rejected (401).
	if _, err := ids.SetAnonymousAccess(t.Context(), identity.Actor{ID: identity.AdminActor}, "cargo-self", identity.AnonymousAccess{
		Enabled: true,
		Ranges:  []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")},
	}); err != nil {
		t.Fatal(err)
	}
	resp = doReq("/cargo-self/config.json", "", "")
	var anonCfg map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&anonCfg); err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("anon config.json = %d, want 200", resp.StatusCode)
	}
	if _, hasAuth := anonCfg["auth-required"]; hasAuth {
		t.Errorf("anon config.json must not include auth-required: %+v", anonCfg)
	}
	resp = doReq("/cargo-self/config.json", "Bearer "+pullSecret, "")
	resp.Body.Close()
	if resp.StatusCode != 401 {
		t.Fatalf("anon repo with Bearer header = %d, want 401", resp.StatusCode)
	}

	// 3. Mixed-case Inflector downloads using exact "Inflector" from index line.
	resp = doReq("/cargo/crates/Inflector/0.11.4/download", pullSecret, "")
	var buf bytes.Buffer
	buf.ReadFrom(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || !bytes.Equal(buf.Bytes(), crateInflector) {
		t.Fatalf("Inflector download = %d %q, want 200", resp.StatusCode, buf.String())
	}

	// 4. remove_dir_all downloads; remove-dir-all returns 404 upstream; rule for remove-dir-all blocks remove_dir_all AND updates ETag!
	resp = doReq("/cargo/re/mo/remove-dir-all", pullSecret, "")
	resp.Body.Close()
	if resp.StatusCode != 404 {
		t.Fatalf("remove-dir-all index = %d, want 404", resp.StatusCode)
	}
	resp = doReq("/cargo/re/mo/remove_dir_all", pullSecret, "")
	var idx1 bytes.Buffer
	idx1.ReadFrom(resp.Body)
	resp.Body.Close()
	etag1 := resp.Header.Get("ETag")
	if resp.StatusCode != 200 || etag1 == "" || !strings.Contains(idx1.String(), `"vers":"0.7.0"`) {
		t.Fatalf("initial remove_dir_all index = %d etag=%q", resp.StatusCode, etag1)
	}
	// Conditional GET with matching ETag returns 304.
	resp = doReq("/cargo/re/mo/remove_dir_all", pullSecret, etag1)
	resp.Body.Close()
	if resp.StatusCode != 304 {
		t.Fatalf("304 check = %d, want 304", resp.StatusCode)
	}

	// Add block rule using normalized name "remove-dir-all" for version 0.7.0.
	rule, err := pol.PutRule(t.Context(), identity.Actor{ID: "admin"}, core.Rule{
		Action: core.Block,
		Scope:  core.Scope{Kind: core.ScopeEveryone},
		Target: core.Target{
			Ecosystem: core.Cargo,
			Name:      core.NameMatch{Kind: core.NameExact, Value: "remove-dir-all"},
			Versions:  core.VersionSet{Exact: []string{"0.7.0"}},
		},
		Reason: "block underscored crate via normalized rule",
	})
	if err != nil {
		t.Fatal(err)
	}
	// Same old ETag must NOT get 304 now; must return 200 with filtered index and new ETag!
	resp = doReq("/cargo/re/mo/remove_dir_all", pullSecret, etag1)
	var idx2 bytes.Buffer
	idx2.ReadFrom(resp.Body)
	resp.Body.Close()
	etag2 := resp.Header.Get("ETag")
	if resp.StatusCode != 200 || etag2 == "" || etag2 == etag1 || strings.Contains(idx2.String(), `"vers":"0.7.0"`) || !strings.Contains(idx2.String(), `"vers":"0.8.0"`) {
		t.Fatalf("filtered index = %d etag=%q (old %q) body=%q", resp.StatusCode, etag2, etag1, idx2.String())
	}
	// Direct download of remove_dir_all 0.7.0 gets 403 naming crate, version, reason, request ID.
	resp = doReq("/cargo/crates/remove_dir_all/0.7.0/download", pullSecret, "")
	var refBuf bytes.Buffer
	refBuf.ReadFrom(resp.Body)
	resp.Body.Close()
	reqID := resp.Header.Get(gateway.RequestIDHeader)
	if resp.StatusCode != 403 || !strings.Contains(refBuf.String(), "remove-dir-all") || !strings.Contains(refBuf.String(), "0.7.0") || !strings.Contains(refBuf.String(), reqID) {
		t.Fatalf("403 refusal = %d %q (reqID %s)", resp.StatusCode, refBuf.String(), reqID)
	}
	// Delete rule -> ETag returns to etag1 and 0.7.0 reappears.
	if err := pol.DeleteRule(t.Context(), identity.Actor{ID: "admin"}, rule.ID); err != nil {
		t.Fatal(err)
	}
	resp = doReq("/cargo/re/mo/remove_dir_all", pullSecret, etag2)
	var idx3 bytes.Buffer
	idx3.ReadFrom(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || resp.Header.Get("ETag") != etag1 || !strings.Contains(idx3.String(), `"vers":"0.7.0"`) {
		t.Fatalf("restored index = %d etag=%q (want %q)", resp.StatusCode, resp.Header.Get("ETag"), etag1)
	}

	// 5. Corrupted .crate (cksum mismatch) is refused with 502 and NOT cached.
	resp = doReq("/cargo/crates/corrupt/1.0.0/download", pullSecret, "")
	resp.Body.Close()
	if resp.StatusCode != 502 {
		t.Fatalf("corrupt .crate status = %d, want 502", resp.StatusCode)
	}
	if _, ok, err := c.Lookup(t.Context(), "cargo", "corrupt/1.0.0"); err != nil || ok {
		t.Fatalf("corrupt .crate entered cache: ok=%v err=%v", ok, err)
	}

	// 6. Self-hosted upstream whose dl uses Cargo markers under upstream itself (no artifact_origins).
	resp = doReq("/cargo-self/crates/SelfCrate/1.2.3/download", "", "")
	var selfBuf bytes.Buffer
	selfBuf.ReadFrom(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || !bytes.Equal(selfBuf.Bytes(), crateSelf) {
		t.Fatalf("self-hosted crate download = %d %q, want 200 %q", resp.StatusCode, selfBuf.String(), crateSelf)
	}

	// 7. Untrusted dl host refused without contacting it.
	resp = doReq("/cargo-baddl/crates/remove_dir_all/0.7.0/download", pullSecret, "")
	resp.Body.Close()
	if resp.StatusCode != 502 && resp.StatusCode != 503 {
		t.Fatalf("untrusted dl status = %d, want 502/503", resp.StatusCode)
	}
	if untrustedHits.Load() != 0 {
		t.Fatalf("untrusted dl host was contacted %d times, want 0", untrustedHits.Load())
	}

	// 8. Report-only serves High generic-array 0.8.3, then enforcement refuses the now-cached file with 403.
	snap := pol.Current()
	st := snap.Settings()
	st.ReportOnly["cargo"] = true
	if err := pol.PutSettings(t.Context(), identity.Actor{ID: "admin"}, snap.Gen(), st); err != nil {
		t.Fatal(err)
	}
	resp = doReq("/cargo/crates/generic-array/0.8.3/download", pullSecret, "")
	var roBuf bytes.Buffer
	roBuf.ReadFrom(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || !bytes.Equal(roBuf.Bytes(), crateHigh) {
		t.Fatalf("report-only high crate = %d %q, want 200", resp.StatusCode, roBuf.String())
	}
	snap = pol.Current()
	st = snap.Settings()
	delete(st.ReportOnly, "cargo")
	if err := pol.PutSettings(t.Context(), identity.Actor{ID: "admin"}, snap.Gen(), st); err != nil {
		t.Fatal(err)
	}
	resp = doReq("/cargo/crates/generic-array/0.8.3/download", pullSecret, "")
	resp.Body.Close()
	if resp.StatusCode != 403 {
		t.Fatalf("enforced cached high crate = %d, want 403", resp.StatusCode)
	}
}
