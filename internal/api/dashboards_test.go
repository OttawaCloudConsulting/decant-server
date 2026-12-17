// SPDX-License-Identifier: AGPL-3.0-or-later

package api

import (
	"context"
	"encoding/json"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/OttawaCloudConsulting/decant-server/internal/audit"
	"github.com/OttawaCloudConsulting/decant-server/internal/core"
	"github.com/OttawaCloudConsulting/decant-server/internal/findings"
)

var dashboards = []string{"blocks", "fail-open", "impact", "exceptions", "cache"}

// registerFindings makes the fixture's fake the findings source that findings.For returns, which
// the advisory impact reads, until the test ends, as cmd/decant registers the OSV sources.
func (f *fixture) registerFindings() {
	for _, eco := range []core.Ecosystem{core.NPM, core.PyPI, core.Maven} {
		prev := findings.For(eco)
		findings.Register(eco, f.findings)
		f.t.Cleanup(func() { findings.Register(eco, prev) })
	}
}

// dashboard reads one dashboard as header, and decodes its 200 answer.
func (f *fixture) dashboard(name string, header http.Header) map[string]any {
	f.t.Helper()
	resp, raw := f.sendRaw("GET", "/api/v1/dashboards/"+name, nil, header)
	if resp.StatusCode != http.StatusOK {
		f.t.Fatalf("dashboard %s: %d %s", name, resp.StatusCode, raw)
	}
	var out map[string]any
	if err := json.Unmarshal(raw, &out); err != nil {
		f.t.Fatal(err)
	}
	return out
}

// TestDashboards: a Viewer reads all dashboards and a person with no role gets 403. A latest
// event gives only its time, repository, package, version, reason, severity and request ID, and
// no dashboard names a consumer or a credential.
func TestDashboards(t *testing.T) {
	f := newFixture(t)
	f.registerFindings()
	viewer := f.signIn("vic", f.person("vic", "viewer"), nil)
	nobody := f.signIn("nora", f.person("nora"), nil)
	f.findings.byPackage = map[string][]core.Finding{"lodash@4.17.20": {finding("GHSA-high", core.Vulnerability, core.SeverityHigh)}}
	f.requested("dave")
	at := time.Now().Add(-time.Hour)
	consumer := core.Consumer{ID: "secret-consumer", Kind: core.ConsumerUser, Credential: "secret-credential", Source: netip.MustParseAddr("10.9.8.7")}
	for _, d := range []audit.DecisionFacts{
		{Effect: core.EffectBlock, Enforced: true, Basis: core.ByBaseline, Reason: "severity_high", TopSeverity: core.SeverityHigh},
		{Effect: core.EffectAllow, Enforced: true, Basis: core.ByUnverified, Reason: "pass_through_stale", TopSeverity: core.SeverityHigh},
	} {
		kind := audit.ArtifactRefused
		if !d.Enforced || d.Effect != core.EffectBlock {
			kind = audit.ArtifactServed
		}
		ev := audit.Event{RequestID: "req-" + string(d.Reason), At: at, Kind: kind, Consumer: consumer, Repo: "npm-a",
			Package: core.PackageRef{Ecosystem: core.NPM, Name: "lodash"}, Version: "4.17.20", Decision: d}
		if _, err := f.rec.Record(context.Background(), ev); err != nil {
			t.Fatal(err)
		}
	}

	for _, name := range dashboards {
		if resp, body := f.send("GET", "/api/v1/dashboards/"+name, "", nobody); resp.StatusCode != http.StatusForbidden {
			t.Errorf("dashboard %s for a person with no role: %d %v, want 403", name, resp.StatusCode, body)
		}
		resp, raw := f.sendRaw("GET", "/api/v1/dashboards/"+name, nil, viewer)
		if resp.StatusCode != http.StatusOK {
			t.Errorf("dashboard %s for a Viewer: %d %s", name, resp.StatusCode, raw)
		}
		for _, secret := range []string{"secret-consumer", "secret-credential", "10.9.8.7", "dave"} {
			if strings.Contains(string(raw), secret) {
				t.Errorf("dashboard %s names %s: %s", name, secret, raw)
			}
		}
	}

	blocks, failOpen := f.dashboard("blocks", viewer), f.dashboard("fail-open", viewer)
	since, _ := time.Parse(time.RFC3339, blocks["since"].(string))
	until, _ := time.Parse(time.RFC3339, blocks["until"].(string))
	if until.Sub(since) != 30*24*time.Hour || since.Hour() != 0 || at.Before(since) || !at.Before(until) {
		t.Errorf("window %v to %v", since, until)
	}
	for _, d := range []map[string]any{blocks, failOpen} {
		days := d["days"].([]any)
		latest := d["latest"].([]any)
		if len(days) != 30 || len(latest) != 1 {
			t.Fatalf("%d days and %d latest: %v", len(days), len(latest), d)
		}
		row := latest[0].(map[string]any)
		keys := slices.Sorted(maps.Keys(row))
		if want := []string{"at", "package", "reason", "repository", "request_id", "severity", "version"}; !slices.Equal(keys, want) {
			t.Errorf("a latest event's fields %v, want %v", keys, want)
		}
		if row["severity"] != "high" || row["repository"] != "npm-a" || row["version"] != "4.17.20" {
			t.Errorf("latest event %v", row)
		}
	}
	day := at.UTC().Format("2006-01-02")
	got := toString(blocks["days"])
	if blocks["enforced"] != 1.0 || blocks["report_only"] != 0.0 || !strings.Contains(got,
		`{"by":[{"enforced":1,"reason":"severity_high","report_only":0,"severity":"high"}],"day":"`+day+`","enforced":1,"report_only":0}`) {
		t.Errorf("blocks %v %v, days %s", blocks["enforced"], blocks["report_only"], got)
	}
	if failOpen["events"] != 1.0 || failOpen["latest"].([]any)[0].(map[string]any)["request_id"] != "req-pass_through_stale" {
		t.Errorf("fail-open %v", failOpen)
	}
	exceptions := f.dashboard("exceptions", viewer)
	if exceptions["waiting"] != 1.0 || exceptions["longest_wait"] == nil {
		t.Errorf("exceptions %v, want dave's request waiting", exceptions)
	}
}

func TestCacheDashboard(t *testing.T) {
	f := newFixture(t)
	viewer := f.signIn("vic", f.person("vic", "viewer"), nil)
	if resp, _ := f.send("GET", "/api/v1/dashboards/cache", "", nil); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("signed out: %d, want 401", resp.StatusCode)
	}
	s, err := f.cache.Stats(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]any{
		"since": s.Since.Format(time.RFC3339Nano), "hits": 0.0, "misses": 0.0, "hit_rate": nil, "referenced_bytes": 0.0,
	}
	check := func() {
		t.Helper()
		if got := f.dashboard("cache", viewer); !maps.Equal(got, want) {
			t.Errorf("cache dashboard = %v, want %v", got, want)
		}
	}
	check()
	f.cache.RecordServed(false)
	want["misses"], want["hit_rate"] = 1.0, 0.0
	check()
	f.cache.RecordServed(true)
	want["hits"], want["hit_rate"] = 1.0, 0.5
	check()
}

// TestImpactCountsNewAdvisory: the advisory impact counts an advisory on the read after it
// arrives, with no cache to clear.
func TestImpactCountsNewAdvisory(t *testing.T) {
	f := newFixture(t)
	f.registerFindings()
	viewer := f.signIn("vic", f.person("vic", "viewer"), nil)
	at := time.Now().Add(-time.Hour)
	dave := core.Consumer{ID: "dave", Kind: core.ConsumerUser, Credential: "tok-1"}
	f.record(audit.ArtifactServed, dave, "npm-a", core.NPM, "lodash", "4.17.21", at)
	f.record(audit.ArtifactServed, dave, "npm-b", core.NPM, "lodash", "4.17.21", at)
	f.record(audit.ArtifactServed, dave, "npm-a", core.NPM, "debug", "2.6.8", at)
	impact := func() string {
		t.Helper()
		got := f.dashboard("impact", viewer)
		return toString(got["versions"]) + " " + toString(got["severities"]) + " " + toString(got["incomplete"])
	}
	const none = `{"critical":0,"high":0,"low":0,"medium":0,"none":2,"unrated":0}`
	if got := impact(); got != "2 "+none+" 0" {
		t.Errorf("impact before the advisory: %s", got)
	}
	f.findings.byPackage = map[string][]core.Finding{"lodash@4.17.21": {finding("GHSA-new", core.Vulnerability, core.SeverityCritical)}}
	if got := impact(); got != `2 {"critical":1,"high":0,"low":0,"medium":0,"none":1,"unrated":0} 0` {
		t.Errorf("impact on the next read: %s", got)
	}
}

// TestDashboardsDeadline: the advisory impact, whose findings reads outlast the deadline, answers
// 503.
func TestDashboardsDeadline(t *testing.T) {
	f := newFixture(t)
	f.registerFindings()
	viewer := f.signIn("vic", f.person("vic", "viewer"), nil)
	f.record(audit.ArtifactServed, core.Consumer{ID: "dave", Kind: core.ConsumerUser}, "npm-a", core.NPM, "lodash", "4.17.21", time.Now())
	mux, _ := newMux(f.db, f.ids, f.pol, f.cache, f.repos, "", nil, 50*time.Millisecond, dryRunDeadline, &kevFeed{})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	f.srv = srv
	f.findings.slow.Store(true)
	resp, body := f.send("GET", "/api/v1/dashboards/impact", "", viewer)
	if resp.StatusCode != http.StatusServiceUnavailable || errorOf(body) != "the read did not finish within its 50ms deadline" {
		t.Errorf("impact with slow findings: %d %v, want 503", resp.StatusCode, body)
	}
}
