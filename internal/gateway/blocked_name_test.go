// SPDX-License-Identifier: AGPL-3.0-or-later

package gateway_test

import (
	"context"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/OttawaCloudConsulting/decant-server/internal/audit"
	"github.com/OttawaCloudConsulting/decant-server/internal/core"
	"github.com/OttawaCloudConsulting/decant-server/internal/gateway"
	"github.com/OttawaCloudConsulting/decant-server/internal/policy"
)

// A name that a rule blocks at every version must not reach upstream, where it would reveal an
// internal package. Everything else still resolves there.
func TestBlockedNameStaysLocal(t *testing.T) {
	var asked atomic.Int64
	f := newFixtureWith(t, setup{ttl: time.Minute, hold: func(*http.Request) { asked.Add(1) }})
	put := func(action core.Action, kind core.NameMatchKind, name string, vs core.VersionSet) core.RuleID {
		t.Helper()
		r, err := f.pol.PutRule(context.Background(), admin, core.Rule{
			Target: core.Target{Ecosystem: core.NPM, Name: core.NameMatch{Kind: kind, Value: name}, Versions: vs},
			Scope:  everyone, Action: action, Reason: "test",
		})
		if err != nil {
			t.Fatal(err)
		}
		return r.ID
	}
	get := func(path string, status int, upstream bool) response {
		t.Helper()
		before := asked.Load()
		r := f.get("/npm-public/"+path, f.tokens["ci-a"])
		if r.status != status || (asked.Load() > before) != upstream {
			t.Errorf("%s: status %d, upstream asked %t; want %d, %t: %.200s", path, r.status, asked.Load() > before, status, upstream, r.body)
		}
		return r
	}
	all := core.VersionSet{All: true}
	rule := put(core.Block, core.NamePrefix, "is-", all)

	for path, status := range map[string]int{"is-number": 404, "is-number/-/is-number-7.0.0.tgz": 403} {
		r := get(path, status, false)
		id := r.header.Get(gateway.RequestIDHeader)
		if !strings.Contains(string(r.body), "rule_block") || !strings.Contains(string(r.body), id) {
			t.Errorf("%s: body %s does not explain the refusal", path, r.body)
		}
		evs := f.eventsOf(audit.ArtifactRefused, id)
		if len(evs) != 1 || evs[0].Package.Name != "is-number" || evs[0].Version != "" || evs[0].Decision.Rule != rule || !evs[0].Decision.Enforced {
			t.Errorf("%s: events = %+v, want one refusal by %s", path, evs, rule)
		}
	}
	get("simple-plist", 200, true)

	put(core.Allow, core.NameExact, "is-number", core.VersionSet{Exact: []string{"7.0.0"}})
	if p := decode(t, get("is-number", 200, true)); len(p.Versions) != 1 {
		t.Errorf("an exception for 7.0.0 listed %d versions, want 1", len(p.Versions))
	}

	put(core.BlockHard, core.NameExact, "is-number", core.VersionSet{Exact: []string{"7.0.0"}})
	get("is-number", 404, false)

	st := policy.Defaults()
	st.ReportOnly = map[core.RepoID]bool{repo: true}
	if err := f.pol.PutSettings(context.Background(), admin, f.pol.Current().Gen(), st); err != nil {
		t.Fatal(err)
	}
	get("is-odd", 404, true)
}

func TestBlockedImageNameStaysLocal(t *testing.T) {
	f := newImageFixture(t)
	f.upstream.Close()
	if _, err := f.pol.PutRule(t.Context(), admin, core.Rule{
		Target: core.Target{Ecosystem: core.OCI, Name: core.NameMatch{Kind: core.NamePrefix, Value: "team/"}, Versions: core.VersionSet{All: true}},
		Scope:  everyone, Action: core.Block, Reason: "test",
	}); err != nil {
		t.Fatal(err)
	}
	r := f.get(imagePath+"manifests/latest", f.token)
	if r.status != http.StatusForbidden || !strings.Contains(string(r.body), "rule_block") {
		t.Errorf("status %d, body %s; want 403 rule_block with upstream down", r.status, r.body)
	}
	f.one(audit.ArtifactRefused, r)
}
