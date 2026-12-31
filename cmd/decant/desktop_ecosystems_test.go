// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/OttawaCloudConsulting/decant-server/cmd/decant/internal/agentfixture"
	"github.com/OttawaCloudConsulting/decant-server/internal/audit"
	"github.com/OttawaCloudConsulting/decant-server/internal/core"
	"github.com/OttawaCloudConsulting/decant-server/internal/identity"
	"github.com/OttawaCloudConsulting/decant-server/internal/policy"
	"github.com/OttawaCloudConsulting/decant-server/internal/store"
)

// TestDesktopEcosystemParity verifies that the default Desktop configuration,
// GET /api/v1/health, and POST /-/decant/v1/check name the exact same OSV-backed
// ecosystems (OCI is reported separately).
func TestDesktopEcosystemParity(t *testing.T) {
	preserveFindings(t)
	reg := agentfixture.NewRegistry()
	f := agentfixture.Fixture{Registry: reg}
	upstream := httptest.NewServer(f.Handler())
	defer upstream.Close()

	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := desktopConfig(root, int(netip.MustParseAddrPort(freeAddr(t)).Port()))
	if err != nil {
		t.Fatal(err)
	}
	var configOSV []core.Ecosystem
	for _, r := range cfg.Repositories {
		if !registryEcosystem(r.Ecosystem) {
			configOSV = append(configOSV, r.Ecosystem)
		}
	}
	slices.Sort(configOSV)

	cfg.OSV.BaseURL = upstream.URL
	for i := range cfg.Repositories {
		cfg.Repositories[i].Upstream = upstream.URL
	}
	opts := runOptions{prepare: f.Prepare, scans: reg}
	err = runWithOptions(t.Context(), cfg, "", func(site http.Handler) error {
		// 1. Check GET /api/v1/health
		body := desktopAPI(t, site, "GET", "health", "", 200)
		var health struct {
			Ecosystems map[core.Ecosystem]struct{ State string } `json:"ecosystems"`
		}
		if err := json.Unmarshal([]byte(body), &health); err != nil {
			t.Fatalf("health JSON: %v", err)
		}
		var healthOSV []core.Ecosystem
		for eco, st := range health.Ecosystems {
			if registryEcosystem(eco) {
				continue
			}
			if st.State != "complete" {
				t.Errorf("health[%s] = %q, want complete", eco, st.State)
			}
			healthOSV = append(healthOSV, eco)
		}
		slices.Sort(healthOSV)

		// 2. Check POST /-/decant/v1/check
		out := checkRoute(t, cfg.GatewayURL, `{"versions":[]}`, 200)
		var checkOSV []core.Ecosystem
		for eco, st := range out.Feeds {
			if st != "complete" {
				t.Errorf("check.Feeds[%s] = %q, want complete", eco, st)
			}
			checkOSV = append(checkOSV, eco)
		}
		slices.Sort(checkOSV)

		if !slices.Equal(configOSV, healthOSV) {
			t.Errorf("Desktop config OSV ecosystems %v != /api/v1/health %v", configOSV, healthOSV)
		}
		if !slices.Equal(configOSV, checkOSV) {
			t.Errorf("Desktop config OSV ecosystems %v != /-/decant/v1/check %v", configOSV, checkOSV)
		}
		if !slices.Contains(configOSV, core.Go) {
			t.Errorf("Desktop config OSV ecosystems %v missing go", configOSV)
		}
		if !slices.Contains(configOSV, core.RubyGems) {
			t.Errorf("Desktop config OSV ecosystems %v missing rubygems", configOSV)
		}
		if !slices.Contains(configOSV, core.Cargo) {
			t.Errorf("Desktop config OSV ecosystems %v missing cargo", configOSV)
		}
		if !slices.Contains(configOSV, core.Composer) {
			t.Errorf("Desktop config OSV ecosystems %v missing composer", configOSV)
		}
		return nil
	}, opts)
	if err != nil {
		t.Fatal(err)
	}
}

// TestDesktopUpgradeWithPreGoSettings ensures a Desktop database saved before Go support
// upgrades cleanly and exposes the go repository and settings.
func TestDesktopUpgradeWithPreGoSettings(t *testing.T) {
	preserveFindings(t)
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := desktopConfig(root, int(netip.MustParseAddrPort(freeAddr(t)).Port()))
	if err != nil {
		t.Fatal(err)
	}
	// Seed a database with saved settings from a previous release (without "go").
	db, err := store.Open(t.Context(), store.Config{Path: cfg.Database})
	if err != nil {
		t.Fatal(err)
	}
	preGoRepos := map[core.RepoID]core.Ecosystem{
		"images": core.OCI, "npm": core.NPM, "pypi": core.PyPI, "maven": core.Maven, "nuget": core.NuGet,
	}
	pol, err := policy.New(t.Context(), db, nopAudit{}, policy.Config{Repos: preGoRepos})
	if err != nil {
		db.Close()
		t.Fatal(err)
	}
	snap := pol.Current()
	if err := pol.PutSettings(t.Context(), identity.Actor{ID: "desktop"}, snap.Gen(), snap.Settings()); err != nil {
		db.Close()
		t.Fatal(err)
	}
	db.Close()

	// Now start upgraded Desktop with Go included.
	up := httptest.NewServer(http.NotFoundHandler())
	defer up.Close()
	cfg.OSV.BaseURL = up.URL
	for i := range cfg.Repositories {
		cfg.Repositories[i].Upstream = up.URL
	}
	err = run(t.Context(), cfg, "", func(site http.Handler) error {
		body := desktopAPI(t, site, "GET", "repositories", "", 200)
		if !strings.Contains(body, `"id":"go"`) || !strings.Contains(body, `"ecosystem":"go"`) {
			t.Errorf("upgraded Desktop missing go repository: %s", body)
		}
		if !strings.Contains(body, `"id":"rubygems"`) || !strings.Contains(body, `"ecosystem":"rubygems"`) {
			t.Errorf("upgraded Desktop missing rubygems repository: %s", body)
		}
		if !strings.Contains(body, `"id":"cargo"`) || !strings.Contains(body, `"ecosystem":"cargo"`) {
			t.Errorf("upgraded Desktop missing cargo repository: %s", body)
		}
		if !strings.Contains(body, `"id":"composer"`) || !strings.Contains(body, `"ecosystem":"composer"`) {
			t.Errorf("upgraded Desktop missing composer repository: %s", body)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

type nopAudit struct{}

func (nopAudit) Record(context.Context, audit.Event) (audit.Receipt, error) {
	return audit.Receipt{}, nil
}
func (nopAudit) RecordTx(store.Tx, audit.Event) error { return nil }
