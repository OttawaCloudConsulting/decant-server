// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build live

package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/OttawaCloudConsulting/decant-server/internal/audit"
	"github.com/OttawaCloudConsulting/decant-server/internal/cache"
	"github.com/OttawaCloudConsulting/decant-server/internal/core"
	"github.com/OttawaCloudConsulting/decant-server/internal/identity"
	"github.com/OttawaCloudConsulting/decant-server/internal/policy"
	"github.com/OttawaCloudConsulting/decant-server/internal/store"
)

func TestLivePyPIRules(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "decant.db")
	db, err := store.Open(ctx, store.Config{Path: path})
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	rec, err := audit.New(ctx, db, audit.Config{})
	if err != nil {
		t.Fatal(err)
	}
	defer rec.Close()
	repos := map[core.RepoID]core.Ecosystem{"npm-public": core.NPM, "pypi-public": core.PyPI}
	ids, err := identity.New(ctx, db, rec, identity.Config{BootstrapToken: bootstrapToken, Repos: []core.RepoID{"npm-public", "pypi-public"}})
	if err != nil {
		t.Fatal(err)
	}
	admin := adminToken(t, ids)
	pol, err := policy.New(ctx, db, rec, policy.Config{Repos: repos})
	if err != nil {
		t.Fatal(err)
	}
	c, err := cache.New(ctx, db, cache.Config{})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(New(db, ids, pol, c, repos, "", nil, nil))
	defer srv.Close()
	f := &fixture{t: t, srv: srv, db: db, admin: admin}
	t.Logf("database %s", path)

	ruleChanged := func() int {
		t.Helper()
		var n int
		err := db.Read(ctx, func(tx store.Tx) error {
			return tx.QueryRow(`SELECT count(*) FROM audit_event WHERE kind = 'rule_changed'`).Scan(&n)
		})
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	post := func(name, versions string) (int, map[string]any) {
		t.Helper()
		status, _, body := f.call("POST", "/api/v1/rules", `{"target":{"ecosystem":"pypi","name":{"kind":"exact","value":"`+name+`"},`+
			`"versions":`+versions+`},"scope":{"kind":"everyone"},"action":"block"}`, "")
		t.Logf("POST rule %s %s: %d %s; rule_changed rows: %d", name, versions, status, toString(body), ruleChanged())
		return status, body
	}

	status, body := post("PyYAML", `{"all":true}`)
	if msg, _ := body["error"].(string); status != http.StatusBadRequest || !strings.Contains(msg, `use "pyyaml"`) {
		t.Errorf("PyYAML: %d %v, want 400 naming pyyaml", status, body)
	}
	if n := ruleChanged(); n != 0 {
		t.Errorf("%d rule_changed rows after the refused rule, want 0", n)
	}
	if status, _ := post("pyyaml", `{"all":true}`); status != http.StatusCreated {
		t.Errorf("pyyaml: %d, want 201", status)
	}
	if n := ruleChanged(); n != 1 {
		t.Errorf("%d rule_changed rows after the stored rule, want 1", n)
	}

	status, body = post("six", `{"exact":["1.16x"]}`)
	if msg, _ := body["error"].(string); status != http.StatusBadRequest || !strings.Contains(msg, "target.versions.exact") {
		t.Errorf("six 1.16x: %d %v, want 400 naming target.versions.exact", status, body)
	}
	if n := ruleChanged(); n != 1 {
		t.Errorf("%d rule_changed rows after the refused version, want 1", n)
	}
	status, body = post("six", `{"exact":["1.16"]}`)
	if status != http.StatusCreated {
		t.Fatalf("six 1.16: %d, want 201", status)
	}
	f.accounts("ci-a")
	for _, tc := range []struct{ version, want string }{
		{"1.16.0", "effect=block basis=rule reason=rule_block data=complete rule=" + toString(body["id"])},
		{"1.16.1", "effect=allow basis=baseline reason=no_findings data=complete rule=null"},
	} {
		d := f.explain("account=ci-a&package=six&version=" + tc.version + "&repository=pypi-public")
		t.Logf("explain six %s: %s", tc.version, toString(d))
		if got := get(d, "effect", "basis", "reason", "data", "rule"); got != tc.want {
			t.Errorf("explain six %s: %s, want %s", tc.version, got, tc.want)
		}
	}
}
