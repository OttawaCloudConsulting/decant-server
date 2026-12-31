// SPDX-License-Identifier: AGPL-3.0-or-later

package api

import (
	"context"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/OttawaCloudConsulting/decant-server/internal/audit"
	"github.com/OttawaCloudConsulting/decant-server/internal/core"
	"github.com/OttawaCloudConsulting/decant-server/internal/store"
	"github.com/OttawaCloudConsulting/decant-server/internal/store/storetest"
)

// eventSets records the four sets of decision events of the table test: the developer dave's
// own, another person's (erin's), the anonymous consumer's and a service account's (ci-a's). Each
// set holds an artifact_refused and an artifact_served event of lodash, each with its own request
// ID, and a metadata_filtered event of left-pad. A fifth set holds a service account's event
// recorded under dave's name, which is not his, because it is not a person's. It returns each
// set's event IDs and request IDs.
func (f *fixture) eventSets() (events, requests map[string][]string) {
	f.t.Helper()
	consumers := map[string]core.Consumer{
		"own":                       {ID: "dave", Kind: core.ConsumerUser, Credential: "tok-dave", Source: netip.MustParseAddr("192.0.2.1")},
		"another":                   {ID: "erin", Kind: core.ConsumerUser, Credential: "tok-erin", Groups: []core.GroupID{"dex1:devs"}},
		"anonymous":                 {ID: core.AnonymousID, Kind: core.ConsumerAnonymous, Source: netip.MustParseAddr("10.0.0.9")},
		"service":                   {ID: "ci-a", Kind: core.ConsumerService, Credential: "tok-ci-a"},
		"dave's name, not a person": {ID: "dave", Kind: core.ConsumerService, Credential: "tok-other"},
	}
	events, requests = map[string][]string{}, map[string][]string{}
	at, n := time.Now().Add(-time.Hour), 0
	for _, set := range slices.Sorted(maps.Keys(consumers)) {
		c := consumers[set]
		for _, ev := range []audit.Event{
			{Kind: audit.ArtifactRefused, Package: core.PackageRef{Ecosystem: core.NPM, Name: "lodash"}, Version: "4.17.20",
				Decision: audit.DecisionFacts{Effect: core.EffectBlock, Enforced: true, Basis: core.ByBaseline, Reason: "severity_high",
					FindingIDs: []string{"GHSA-x"}, TopSeverity: core.SeverityHigh, PolicyGen: 3, FindingsGen: 42}},
			{Kind: audit.ArtifactServed, Package: core.PackageRef{Ecosystem: core.NPM, Name: "lodash"}, Version: "4.17.21",
				Decision: audit.DecisionFacts{Effect: core.EffectAllow, Enforced: true, Basis: core.ByBaseline, Reason: "no_findings", PolicyGen: 3, FindingsGen: 42}},
			{Kind: audit.MetadataFiltered, Package: core.PackageRef{Ecosystem: core.NPM, Name: "left-pad"},
				Detail: []byte(`{"listed":2,"withheld":1,"passed_through":0,"groups":[{"facts":{"effect":3,"enforced":true,"basis":1,"reason":"malware"},"versions":["1.3.0"]}]}`)},
		} {
			at, n = at.Add(time.Second), n+1
			ev.ID, ev.At, ev.Consumer, ev.Repo, ev.RequestID = audit.NewEventID(), at, c, "npm-a", fmt.Sprintf("%032x", n)
			if _, err := f.rec.Record(context.Background(), ev); err != nil {
				f.t.Fatal(err)
			}
			events[set] = append(events[set], string(ev.ID))
			requests[set] = append(requests[set], ev.RequestID)
		}
	}
	return events, requests
}

// pages reads every page of GET /api/v1/audit?query with header, 2 events a page, following each
// next cursor, and returns the event IDs, sorted.
func (f *fixture) pages(header http.Header, query string) []string {
	f.t.Helper()
	var ids []string
	cursor := ""
	for range 1000 {
		path := "/api/v1/audit?limit=2&" + query
		if cursor != "" {
			path += "&cursor=" + url.QueryEscape(cursor)
		}
		resp, body := f.send("GET", path, "", header)
		if resp.StatusCode != http.StatusOK {
			f.t.Fatalf("GET %s: %d %v", path, resp.StatusCode, body)
		}
		for _, ev := range body["events"].([]any) {
			ids = append(ids, ev.(map[string]any)["id"].(string))
		}
		next, _ := body["next"].(string)
		if next == "" {
			slices.Sort(ids)
			return ids
		}
		cursor = next
	}
	f.t.Fatalf("GET /api/v1/audit?%s: more than 1,000 pages", query)
	return nil
}

func sorted(sets ...[]string) []string {
	out := slices.Concat(sets...)
	slices.Sort(out)
	return out
}

// TestAuditOwnEvents runs every role against the four sets of events of decision 6. A
// Developer pages only their own, whatever account says, and gets 404 for every other request
// ID, as for an unknown one. A Security analyst, a Policy admin and an Admin page and read all
// four. A Viewer and a person with no role get the gate's 403 on both routes.
func TestAuditOwnEvents(t *testing.T) {
	f := newFixture(t)
	developer := f.signIn("dave", f.person("dave", "developer"), nil)
	_, daveToken := f.personalToken("dave", "api")
	readers := map[string]http.Header{}
	for _, role := range []string{"security_analyst", "policy_admin", "admin"} {
		name := "r-" + strings.ReplaceAll(role, "_", "-")
		readers[role] = f.signIn(name, f.person(name, role), nil)
	}
	refused := map[string]http.Header{
		"no role": f.signIn("n-none", f.person("n-none"), nil),
		"viewer":  f.signIn("n-viewer", f.person("n-viewer", "viewer"), nil),
	}
	f.person("erin", "developer")
	events, requests := f.eventSets()
	own := events["own"]
	all := func() []string {
		t.Helper()
		var ids []string
		err := f.db.Read(context.Background(), func(tx store.Tx) error {
			rows, err := tx.Query(`SELECT id FROM audit_event ORDER BY id`)
			if err != nil {
				return err
			}
			defer rows.Close()
			for rows.Next() {
				var id string
				if err := rows.Scan(&id); err != nil {
					return err
				}
				ids = append(ids, id)
			}
			return rows.Err()
		})
		if err != nil {
			t.Fatal(err)
		}
		return ids
	}()
	if n := len(all) - len(sorted(events["own"], events["another"], events["anonymous"], events["service"], events["dave's name, not a person"])); n < 3 {
		t.Fatalf("the trail holds %d control-plane events, want dave's sign-in and token among them", n)
	}

	for _, tc := range []struct {
		who    string
		header http.Header
		query  string
		want   []string
	}{
		{"developer", developer, "", sorted(own)},
		{"developer's api token", http.Header{"Authorization": {"Bearer " + daveToken}}, "", sorted(own)},
		{"developer naming erin", developer, "account=erin", sorted(own)},
		{"developer naming anonymous", developer, "account=anonymous", sorted(own)},
		{"developer naming ci-a", developer, "account=ci-a", sorted(own)},
		{"developer, lodash", developer, "ecosystem=npm&package=lodash", sorted(own[:2])},
		{"developer naming erin, lodash", developer, "account=erin&ecosystem=npm&package=lodash", sorted(own[:2])},
		{"developer until 2000", developer, "until=2000-01-01T00:00:00Z", nil},
	} {
		if got := f.pages(tc.header, tc.query); !slices.Equal(got, tc.want) {
			t.Errorf("%s: pages hold %v, want %v", tc.who, got, tc.want)
		}
	}
	for role, header := range readers {
		for _, tc := range []struct {
			query string
			want  []string
		}{
			{"", all},
			{"account=dave", sorted(own, events["dave's name, not a person"])},
			{"account=erin", sorted(events["another"])},
			{"account=anonymous", sorted(events["anonymous"])},
			{"account=ci-a", sorted(events["service"])},
			{"until=2000-01-01T00:00:00Z", nil},
			{"account=erin&since=2000-01-01T00:00:00Z", sorted(events["another"])},
			{"account=erin&since=2100-01-01T00:00:00Z", nil},
			{"ecosystem=npm&package=left-pad",
				sorted(own[2:], events["another"][2:], events["anonymous"][2:], events["service"][2:], events["dave's name, not a person"][2:])},
		} {
			if got := f.pages(header, tc.query); !slices.Equal(got, tc.want) {
				t.Errorf("%s with %q: pages hold %v, want %v", role, tc.query, got, tc.want)
			}
		}
	}

	unknown := func(id string) string { return `request "` + id + `" not found` }
	for set, ids := range requests {
		for i, id := range ids {
			for role, header := range readers {
				resp, body := f.send("GET", "/api/v1/requests/"+id, "", header)
				evs, _ := body["events"].([]any)
				if resp.StatusCode != http.StatusOK || len(evs) != 1 || body["request_id"] != id ||
					evs[0].(map[string]any)["id"] != events[set][i] {
					t.Errorf("%s reads %s's request %s: %d %v, want its one event", role, set, id, resp.StatusCode, body)
				}
			}
			resp, body := f.send("GET", "/api/v1/requests/"+id, "", developer)
			switch {
			case set == "own" && (resp.StatusCode != http.StatusOK || len(body["events"].([]any)) != 1):
				t.Errorf("dave reads his own request %s: %d %v, want its one event", id, resp.StatusCode, body)
			case set != "own" && (resp.StatusCode != http.StatusNotFound || len(body) != 1 || body["error"] != unknown(id)):
				t.Errorf("dave reads %s's request %s: %d %v, want the 404 of an unknown one", set, id, resp.StatusCode, body)
			}
		}
	}
	for _, h := range []http.Header{developer, readers["security_analyst"]} {
		if resp, body := f.send("GET", "/api/v1/requests/no-such-request", "", h); resp.StatusCode != http.StatusNotFound ||
			len(body) != 1 || body["error"] != unknown("no-such-request") {
			t.Errorf("an unknown request ID: %d %v, want 404", resp.StatusCode, body)
		}
	}
	for who, header := range refused {
		for _, path := range []string{"/api/v1/audit", "/api/v1/requests/" + requests["own"][0]} {
			resp, body := f.send("GET", path, "", header)
			if msg, _ := body["error"].(string); resp.StatusCode != http.StatusForbidden || !strings.Contains(msg, "needs the explain_own permission") {
				t.Errorf("%s GET %s: %d %v, want the gate's 403", who, path, resp.StatusCode, body)
			}
		}
	}

	for _, tc := range []struct {
		who    string
		header http.Header
		query  string
		want   int
	}{
		{"developer", developer, "", len(own)},
		{"developer naming erin", developer, "account=erin", len(own)},
		{"developer, left-pad", developer, "ecosystem=npm&package=left-pad", 1},
		{"analyst naming dave", readers["security_analyst"], "account=dave", len(own) + 3},
		{"analyst naming erin", readers["security_analyst"], "account=erin", 3},
		{"analyst, lodash", readers["security_analyst"], "ecosystem=npm&package=lodash", 10},
	} {
		resp, body := f.send("GET", "/api/v1/audit?count=true&"+tc.query, "", tc.header)
		if resp.StatusCode != http.StatusOK || body["count"] != float64(tc.want) {
			t.Errorf("%s with count=true: %d count %v, want %d", tc.who, resp.StatusCode, body["count"], tc.want)
		}
	}
	if _, body := f.send("GET", "/api/v1/audit", "", developer); body["count"] != nil {
		t.Errorf("a page without count=true has count %v", body["count"])
	}
}

// TestAuditEventForm: an event answers with its decision facts in their stored form and its
// detail, and leaves out each field with no value.
func TestAuditEventForm(t *testing.T) {
	f := newFixture(t)
	analyst := f.signIn("sam", f.person("sam", "security_analyst"), nil)
	_, requests := f.eventSets()
	id := requests["another"][0]
	resp, body := f.send("GET", "/api/v1/requests/"+id, "", analyst)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET request %s: %d %v", id, resp.StatusCode, body)
	}
	ev := body["events"].([]any)[0].(map[string]any)
	delete(ev, "id")
	if _, err := time.Parse(time.RFC3339Nano, ev["at"].(string)); err != nil {
		t.Errorf("at: %v", err)
	}
	delete(ev, "at")
	want := `{"consumer":{"credential":"tok-erin","groups":["dex1:devs"],"id":"erin","kind":2},` +
		`"decision":{"basis":3,"effect":3,"enforced":true,"finding_ids":["GHSA-x"],"findings_gen":42,"policy_gen":3,"reason":"severity_high","top_severity":4},` +
		`"kind":"artifact_refused","package":{"ecosystem":"npm","name":"lodash"},"repository":"npm-a","request_id":"` + id + `","version":"4.17.20"}`
	if got := toString(ev); got != want {
		t.Errorf("the refusal reads\n%s\nwant\n%s", got, want)
	}

	id = requests["anonymous"][2]
	_, body = f.send("GET", "/api/v1/requests/"+id, "", analyst)
	ev = body["events"].([]any)[0].(map[string]any)
	if got := toString(ev["consumer"]) + " " + toString(ev["detail"]); got !=
		`{"id":"anonymous","kind":3,"source":"10.0.0.9"} {"groups":[{"facts":{"basis":1,"effect":3,"enforced":true,"reason":"malware"},"versions":["1.3.0"]}],"listed":2,"passed_through":0,"withheld":1}` {
		t.Errorf("the anonymous metadata event's consumer and detail: %s", got)
	}
	if _, ok := ev["decision"]; ok {
		t.Errorf("a metadata event with no facts of its own has decision %v", ev["decision"])
	}

	// sam's sign-in is a control-plane event: an actor and a source, and no consumer.
	_, body = f.send("GET", "/api/v1/audit?limit=1000", "", analyst)
	var signIn map[string]any
	for _, e := range body["events"].([]any) {
		if e := e.(map[string]any); e["kind"] == "sign_in" && e["actor"] == "sam" {
			signIn = e
		}
	}
	if signIn == nil || signIn["consumer"] != nil || signIn["decision"] != nil || signIn["detail"] == nil {
		t.Errorf("sam's sign-in: %v, want an actor and a detail, and no consumer or decision", signIn)
	}
}

// TestAuditRefusals: each malformed filter gets 400 before any read.
func TestAuditRefusals(t *testing.T) {
	f := newFixture(t)
	developer := f.signIn("dave", f.person("dave", "developer"), nil)
	analyst := f.signIn("sam", f.person("sam", "security_analyst"), nil)
	f.eventSets()
	_, body := f.send("GET", "/api/v1/audit?limit=1&ecosystem=npm&package=lodash", "", analyst)
	lodash, _ := body["next"].(string)
	_, body = f.send("GET", "/api/v1/audit?limit=1", "", developer)
	own, _ := body["next"].(string)
	if lodash == "" || own == "" {
		t.Fatalf("no cursors: lodash %q, dave's own %q", lodash, own)
	}
	for _, tc := range []struct {
		name   string
		header http.Header
		query  string
		error  string
	}{
		{"limit above 1,000", analyst, "limit=1001", "limit must be a whole number from 1 to 1000"},
		{"limit 0", analyst, "limit=0", "limit must be a whole number from 1 to 1000"},
		{"limit not a number", analyst, "limit=ten", "limit must be a whole number from 1 to 1000"},
		{"a cursor from another filter", analyst, "ecosystem=npm&package=left-pad&cursor=" + lodash, "the cursor does not belong to this filter"},
		{"a cursor from another window", analyst, "ecosystem=npm&package=lodash&since=2026-01-01T00:00:00Z&cursor=" + lodash, "the cursor does not belong to this filter"},
		{"another caller's cursor", developer, "ecosystem=npm&package=lodash&cursor=" + lodash, "the cursor does not belong to this filter"},
		{"a cursor from a developer's own page, under a filter", analyst, "account=dave&cursor=" + own, "the cursor does not belong to this filter"},
		{"a malformed cursor", analyst, "cursor=not-a-cursor", "the cursor does not belong to this filter"},
		{"an ecosystem without a package", analyst, "ecosystem=npm", "give both or neither"},
		{"a package without an ecosystem", developer, "package=lodash", "give both or neither"},
		{"an unknown ecosystem", analyst, "ecosystem=NPM&package=lodash", `ecosystem "NPM" is not one of cargo, composer, go, helm, maven, npm, nuget, oci, pypi, rubygems`},
		{"since not RFC 3339", analyst, "since=yesterday", "since must be an RFC 3339 time"},
		{"until not RFC 3339", developer, "until=2026-12-10", "until must be an RFC 3339 time"},
		{"count not a boolean", analyst, "account=dave&count=maybe", "count must be true or false"},
		{"count with neither an account nor a package", analyst, "count=true", "count needs an account or a package"},
	} {
		resp, body := f.send("GET", "/api/v1/audit?"+tc.query, "", tc.header)
		if msg, _ := body["error"].(string); resp.StatusCode != http.StatusBadRequest || !strings.Contains(msg, tc.error) {
			t.Errorf("%s: %d %v, want 400 containing %q", tc.name, resp.StatusCode, body, tc.error)
		}
	}
	// A Developer's page names their own account, so a count needs no filter.
	if resp, body := f.send("GET", "/api/v1/audit?count=true", "", developer); resp.StatusCode != http.StatusOK || body["count"] != float64(3) {
		t.Errorf("a Developer's count of their own events: %d %v, want 3", resp.StatusCode, body)
	}
	// A name in another form reads the package's normalized one.
	_, err := f.rec.Record(context.Background(), audit.Event{Kind: audit.ArtifactServed, RequestID: "r-pypi", Repo: "pypi-a",
		Consumer: core.Consumer{ID: "ci-a", Kind: core.ConsumerService, Credential: "tok-ci-a"},
		Package:  core.PackageRef{Ecosystem: core.PyPI, Name: "typing-extensions"}, Version: "4.12.2",
		Decision: audit.DecisionFacts{Effect: core.EffectAllow, Enforced: true, Basis: core.ByBaseline, Reason: "no_findings"}})
	if err != nil {
		t.Fatal(err)
	}
	if resp, body := f.send("GET", "/api/v1/audit?ecosystem=pypi&package=Typing_Extensions&count=true", "", analyst); resp.StatusCode != http.StatusOK ||
		body["count"] != float64(1) || len(body["events"].([]any)) != 1 {
		t.Errorf("typing-extensions named as Typing_Extensions: %d %v, want its one event", resp.StatusCode, body)
	}
}

// TestAuditDeadline serves both routes on a database whose read pool another reader holds in
// full, with a deadline of 50 ms. Each read waits for a connection until its deadline, and the
// route answers 503. The gate's reads use the fixture's own database, so they do not wait.
func TestAuditDeadline(t *testing.T) {
	f := newFixture(t)
	developer := f.signIn("dave", f.person("dave", "developer"), nil)
	other := storetest.Open(t, testBudget)
	if _, err := audit.New(context.Background(), other, audit.Config{}); err != nil {
		t.Fatal(err)
	}
	release := make(chan struct{})
	var held sync.WaitGroup
	readers := max(4, runtime.GOMAXPROCS(0))
	var in sync.WaitGroup
	in.Add(readers)
	for range readers {
		held.Go(func() {
			other.Read(context.Background(), func(store.Tx) error {
				in.Done()
				<-release
				return nil
			})
		})
	}
	in.Wait()
	defer func() {
		close(release)
		held.Wait()
	}()
	probe, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if err := other.Read(probe, func(store.Tx) error { return nil }); err == nil {
		t.Fatalf("a read got a connection while %d readers held the pool", readers)
	}

	mux, _ := newMux(other, f.ids, f.pol, f.cache, f.repos, "", nil, 50*time.Millisecond, dryRunDeadline, &kevFeed{})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	f.srv = srv
	for _, path := range []string{"/api/v1/audit", "/api/v1/audit?count=true", "/api/v1/requests/" + strings.Repeat("0", 32)} {
		resp, body := f.send("GET", path, "", developer)
		if msg, _ := body["error"].(string); resp.StatusCode != http.StatusServiceUnavailable || msg != "the read did not finish within its 50ms deadline" {
			t.Errorf("GET %s with the pool held: %d %v, want 503", path, resp.StatusCode, body)
		}
	}
}
