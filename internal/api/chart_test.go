// SPDX-License-Identifier: AGPL-3.0-or-later

package api

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/OttawaCloudConsulting/decant-server/internal/audit"
	"github.com/OttawaCloudConsulting/decant-server/internal/core"
	"github.com/OttawaCloudConsulting/decant-server/internal/findings"
	"github.com/OttawaCloudConsulting/decant-server/internal/policy"
)

type imageScans map[string]core.VersionFindings

func (s imageScans) Lookup(_ context.Context, _ core.PackageRef, versions []core.VersionRef) (core.FindingSet, error) {
	fs := core.FindingSet{AsOf: dataAsOf}
	for _, v := range versions {
		fs.ByVersion = append(fs.ByVersion, s[v.Digest])
	}
	return fs, nil
}

func (f *fixture) serveCharts(coverage *findings.Coverage) {
	t := f.t
	t.Helper()
	repos := map[core.RepoID]core.Ecosystem{"charts": core.Helm, "other": core.Helm, "npm": core.NPM}
	pol, err := policy.New(t.Context(), f.db, f.rec, policy.Config{
		Repos: repos, Findings: func(core.Ecosystem) findings.Source { return coverage },
		Now: func() time.Time { return dataAsOf.Add(time.Minute) },
	})
	if err != nil {
		t.Fatal(err)
	}
	f.srv = httptest.NewServer(New(f.db, f.ids, pol, f.cache, repos, "https://packages.example", map[core.RepoID]bool{"other": true}, nil, BugReports{}))
	t.Cleanup(f.srv.Close)
}

func TestChartRepositoryModes(t *testing.T) {
	f := newFixture(t)
	f.serveCharts(nil)
	status, _, body := f.call("GET", "/api/v1/repositories", "", "")
	const want = `[{"ecosystem":"helm","id":"charts"},{"ecosystem":"npm","id":"npm"},{"ecosystem":"helm","helm_mode":"index","id":"other"}]`
	if status != 200 || toString(body["repositories"]) != want {
		t.Errorf("repositories: %d %v", status, body)
	}
}

func TestExplainChartPull(t *testing.T) {
	ctx := t.Context()
	f := newFixture(t)
	digest := func(c string) string { return "sha256:" + strings.Repeat(c, 64) }
	first, second := digest("1"), digest("2")
	scans := imageScans{
		first:       {State: core.Complete, Findings: []core.Finding{{ID: "CVE-old", Class: core.Vulnerability, Severity: core.SeverityHigh}}},
		second:      {State: core.Complete, Findings: []core.Finding{{ID: "CVE-new", Class: core.Vulnerability, Severity: core.SeverityLow}}},
		digest("3"): {State: core.Pending},
		digest("4"): {State: core.Stale},
	}
	coverage, err := findings.NewCoverage(ctx, f.db, scans)
	if err != nil {
		t.Fatal(err)
	}
	f.serveCharts(coverage)
	settings := strings.Replace(defaultSettings, "fail_open", "fail_closed", 1)
	if status, _, body := f.call("PUT", "/api/v1/settings", settings, ""); status != 200 {
		t.Fatalf("settings: %d %v", status, body)
	}
	alice := f.signIn("alice", f.person("alice", "developer"), nil)
	bob := f.signIn("bob", f.person("bob", "developer"), nil)
	analyst := f.signIn("analyst", f.person("analyst", "security_analyst"), nil)
	pull := audit.Event{
		At: time.Now().Add(-40 * 24 * time.Hour), Kind: audit.ArtifactServed, Repo: "charts",
		Consumer: core.Consumer{ID: "alice", Kind: core.ConsumerUser},
		Package:  core.PackageRef{Ecosystem: core.Helm, Name: "team/demo"}, Version: "1.0.0",
		Decision: audit.DecisionFacts{Effect: core.EffectAllow, Enforced: true, Reason: "no_findings"},
	}
	record := func(id string, ev audit.Event) {
		t.Helper()
		ev.RequestID = id
		if _, err := f.rec.Record(ctx, ev); err != nil {
			t.Fatal(err)
		}
	}
	const path = "/api/v1/explain?account=alice&repository=charts&package=team/demo&version=1.0.0"
	const linked = path + "&request_id="
	cases := []struct {
		id, key, leaf, data, finding string
		block                        bool
	}{
		{"served", "a", first, "complete", "CVE-old", true},
		{"refused", "b", second, "complete", "CVE-new", false},
		{"pending", "c", digest("3"), "pending", "", true},
		{"stale", "d", digest("4"), "stale", "", true},
		{"missing", "e", "", "unavailable", "", true},
		{"incomplete", "f", second, "unavailable", "CVE-new", true},
	}
	for _, tc := range cases {
		key := digest(tc.key)
		if tc.leaf != "" {
			if err := coverage.Track(ctx, key, []string{tc.leaf}, tc.id == "incomplete"); err != nil {
				t.Fatal(err)
			}
		}
		ev := pull
		ev.Detail = []byte(fmt.Sprintf(`{"coverage_digest":%q}`, key))
		if tc.id == "refused" {
			ev.Kind = audit.ArtifactRefused
			ev.Decision.Effect, ev.Decision.Reason = core.EffectBlock, "rule_block"
		}
		record(tc.id, ev)
	}
	for _, tc := range cases {
		t.Run(tc.id, func(t *testing.T) {
			_, before := f.send("GET", "/api/v1/requests/"+tc.id, "", alice)
			for _, reader := range []http.Header{alice, analyst} {
				resp, body := f.send("GET", linked+tc.id, "", reader)
				if resp.StatusCode != 200 || !reflect.DeepEqual(body["recorded"], before["events"].([]any)[0]) {
					t.Fatalf("recorded: %d %v, want %v", resp.StatusCode, body, before)
				}
				d := body["decisions"].([]any)[0].(map[string]any)
				if d["digest"] != digest(tc.key) || d["withhold"] != tc.block || d["data"] != tc.data {
					t.Fatalf("current: %v", d)
				}
				got := d["findings"].([]any)
				if tc.finding == "" && len(got) != 0 || tc.finding != "" && (len(got) != 1 || got[0].(map[string]any)["id"] != tc.finding) {
					t.Fatalf("findings %v, want %s", got, tc.finding)
				}
			}
			if _, after := f.send("GET", "/api/v1/requests/"+tc.id, "", alice); !reflect.DeepEqual(before, after) {
				t.Fatal("audit event changed")
			}
		})
	}
	if d := f.explain(strings.TrimPrefix(path, "/api/v1/explain?")); d["data"] != "unavailable" || d["withhold"] != true || d["digest"] != nil {
		t.Fatalf("unlinked explanation: %v", d)
	}
	resp, unknown := f.send("GET", linked+"unknown", "", bob)
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("unknown request: %d %v", resp.StatusCode, unknown)
	}
	missing := func(reader http.Header, url string) {
		t.Helper()
		resp, body := f.send("GET", url, "", reader)
		if resp.StatusCode != 404 || !reflect.DeepEqual(body, unknown) {
			t.Errorf("%s: %d %v, want 404 %v", url, resp.StatusCode, body, unknown)
		}
	}
	missing(bob, linked+"served")
	missing(bob, linked+"refused")
	for _, change := range [][2]string{{"alice", "bob"}, {"charts", "other"}, {"team/demo", "team/other"}, {"1.0.0", "2.0.0"}} {
		missing(analyst, strings.Replace(linked+"served", change[0], change[1], 1))
	}
	for _, url := range []string{
		linked,
		linked + "served&version=2.0.0",
		linked + "served&request_id=refused",
		linked + "served&package=team/other",
		linked + "served&repository=other",
		linked + "served&account=bob",
		path + "&coverage_digest=" + digest("a"),
		linked + "served&digest=" + digest("b"),
		linked + "served&coverage_key=" + digest("b"),
		strings.Replace(linked+"served", "charts", "npm", 1),
	} {
		if resp, body := f.send("GET", url, "", alice); resp.StatusCode != 400 {
			t.Errorf("%s: %d %v", url, resp.StatusCode, body)
		}
	}
	record("no-key", pull)
	missing(alice, linked+"no-key")
	pull.Detail = []byte(fmt.Sprintf(`{"coverage_digest":%q,"blob":%q}`, digest("a"), first))
	record("blob", pull)
	missing(alice, linked+"blob")
	pull.Detail = []byte(`{"coverage_digest":"invalid"}`)
	record("invalid-key", pull)
	missing(alice, linked+"invalid-key")
	if _, err := audit.Prune(ctx, f.db, time.Now(), time.Now().Add(-31*24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	missing(alice, linked+"served")
}

func TestChartException(t *testing.T) {
	ctx := t.Context()
	f := newFixture(t)
	digest := func(c string) string { return "sha256:" + strings.Repeat(c, 64) }
	leaf, key := digest("1"), digest("a")
	scans := imageScans{leaf: {State: core.Complete}, digest("2"): {State: core.Complete}}
	coverage, err := findings.NewCoverage(ctx, f.db, scans)
	if err != nil {
		t.Fatal(err)
	}
	for k, child := range map[string]string{key: leaf, digest("b"): digest("2"), digest("c"): leaf} {
		if err := coverage.Track(ctx, k, []string{child}, k == digest("c")); err != nil {
			t.Fatal(err)
		}
	}
	f.serveCharts(coverage)
	alice := f.signIn("alice", f.person("alice", "security_analyst"), nil)
	bob := f.signIn("bob", f.person("bob", "security_analyst"), nil)
	const path = "/api/v1/exceptions"
	const body = `{"repository":"charts","package":"team/demo","versions":["1.0.0"],"reason":"test","request_id":"first"}`
	post := func(who http.Header, suffix, payload string, status int) map[string]any {
		t.Helper()
		resp, got := f.send("POST", path+suffix, payload, who)
		if resp.StatusCode != status {
			t.Fatalf("%s %s: got %d %v, want %d", suffix, payload, resp.StatusCode, got, status)
		}
		return got
	}
	refusal := audit.Event{
		At: time.Now().Add(-40 * 24 * time.Hour), Kind: audit.ArtifactRefused, Repo: "charts",
		Consumer: core.Consumer{ID: "alice", Kind: core.ConsumerUser, Credential: "tok-a"},
		Package:  core.PackageRef{Ecosystem: core.Helm, Name: "team/demo"}, Version: "1.0.0",
		Decision: audit.DecisionFacts{Effect: core.EffectBlock, Enforced: true, Basis: core.ByRule, Reason: "rule_block"},
		Detail:   []byte(fmt.Sprintf(`{"coverage_digest":%q}`, key)),
	}
	record := func(id string, e audit.Event) {
		t.Helper()
		e.RequestID = id
		if _, err := f.rec.Record(ctx, e); err != nil {
			t.Fatal(err)
		}
	}
	record("first", refusal)
	for id, adjust := range map[string]func(*audit.Event){
		"served":  func(e *audit.Event) { e.Kind = audit.ArtifactServed },
		"allowed": func(e *audit.Event) { e.Decision.Effect = core.EffectAllow },
		"report":  func(e *audit.Event) { e.Decision.Enforced = false },
		"service": func(e *audit.Event) { e.Consumer.Kind = core.ConsumerService },
		"blob":    func(e *audit.Event) { e.Detail = []byte(fmt.Sprintf(`{"coverage_digest":%q,"blob":%q}`, key, leaf)) },
	} {
		ev := refusal
		adjust(&ev)
		record(id, ev)
		post(alice, "", strings.Replace(body, "first", id, 1), 404)
	}
	unknown := post(alice, "", strings.Replace(body, "first", "unknown", 1), 404)
	if foreign := post(bob, "", body, 404); !reflect.DeepEqual(foreign, unknown) {
		t.Fatalf("foreign revealed: %v", foreign)
	}
	for _, pair := range [][2]string{{"charts", "other"}, {"team/demo", "team/other"}, {"1.0.0", "1.0.1"}} {
		post(alice, "", strings.Replace(body, pair[0], pair[1], 1), 404)
	}
	for _, pair := range [][2]string{
		{"charts", "npm"}, {`"1.0.0"`, `"1.0.0","1.0.1"`},
		{`"first"`, `""`}, {`"first"`, "null"}, {`"first"`, `"first","request_id":"first"`},
		{"}", `,"digest":"forged"}`}, {"}", `,"coverage_digest":"forged"}`},
	} {
		post(alice, "", strings.Replace(body, pair[0], pair[1], 1), 400)
	}
	settings := strings.Replace(defaultSettings, "fail_open", "fail_closed", 1)
	if status, _, got := f.call("PUT", "/api/v1/settings", settings, ""); status != 200 {
		t.Fatalf("settings: %d %v", status, got)
	}
	const block = `{"target":{"ecosystem":"helm","name":{"kind":"exact","value":"team/demo"},"versions":{"all":true}},"scope":{"kind":"credential","id":"tok-a"},"action":"block","reason":"review"}`
	if status, _, got := f.call("POST", "/api/v1/rules", block, ""); status != 201 {
		t.Fatalf("rule: %d %v", status, got)
	}
	post(alice, "", strings.Replace(body, `,"request_id":"first"`, "", 1), 400)
	for _, id := range []string{"c", "d"} {
		ev := refusal
		ev.Detail = []byte(fmt.Sprintf(`{"coverage_digest":%q}`, digest(id)))
		record(id, ev)
		post(alice, "", strings.Replace(body, "first", id, 1), 400)
	}
	const linked = "/api/v1/explain?account=alice&repository=charts&package=team/demo&version=1.0.0&request_id=first"
	for _, reader := range []http.Header{alice, bob} {
		resp, trace := f.send("GET", linked, "", reader)
		if resp.StatusCode != 200 || trace["decisions"].([]any)[0].(map[string]any)["withhold"] != true {
			t.Fatalf("expected the refusal credential's block in the trace: %d %v", resp.StatusCode, trace)
		}
	}
	x := post(alice, "", body, 201)
	if x["request_id"] != "first" {
		t.Fatalf("request: %v", x)
	}
	id := "/" + x["id"].(string)
	f.serveCharts(coverage)
	_, list := f.send("GET", path, "", bob)
	if q := list["exceptions"].([]any); len(q) != 1 || q[0].(map[string]any)["request_id"] != "first" {
		t.Fatalf("queue after restart: %v", list)
	}
	post(alice, id+"/approve", "{}", 403)
	newer := refusal
	newer.At = time.Now()
	newer.Detail = []byte(fmt.Sprintf(`{"coverage_digest":%q}`, digest("b")))
	record("later", newer)
	for _, scan := range []core.VersionFindings{
		{State: core.Stale}, {State: core.Pending},
		{State: core.Complete, Findings: []core.Finding{{ID: "mal", Class: core.Malware, Severity: core.SeverityHigh}}},
	} {
		scans[leaf] = scan
		post(alice, "", body, 400)
		post(bob, id+"/approve", "{}", 400)
	}
	scans[leaf] = core.VersionFindings{State: core.Complete}
	if got := post(bob, id+"/approve", "{}", 200); got["request_id"] != "first" || got["state"] != "approved" {
		t.Fatalf("approval: %v", got)
	}
	post(bob, id+"/revoke", "{}", 200)
	pending := post(alice, "", body, 201)
	approve := "/" + pending["id"].(string) + "/approve"
	if status, _, got := f.call("POST", "/api/v1/rules", strings.Replace(block, `"block"`, `"block_hard"`, 1), ""); status != 201 {
		t.Fatalf("hard rule: %d %v", status, got)
	}
	post(bob, approve, "{}", 400)
	if _, err := audit.Prune(ctx, f.db, time.Now(), time.Now().Add(-31*24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	post(bob, approve, "{}", 404)
	if n := f.count(`SELECT count(*) FROM policy_rule`); n != 2 {
		t.Fatalf("expected only the two manual rules, got %d", n)
	}
}
