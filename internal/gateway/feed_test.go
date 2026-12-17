// SPDX-License-Identifier: AGPL-3.0-or-later

package gateway_test

import (
	"context"
	"crypto/sha1"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/OttawaCloudConsulting/decant-server/cmd/fakeupstream/upstream"
	"github.com/OttawaCloudConsulting/decant-server/internal/adapter"
	"github.com/OttawaCloudConsulting/decant-server/internal/adapter/npm"
	"github.com/OttawaCloudConsulting/decant-server/internal/audit"
	"github.com/OttawaCloudConsulting/decant-server/internal/cache"
	"github.com/OttawaCloudConsulting/decant-server/internal/core"
	"github.com/OttawaCloudConsulting/decant-server/internal/gateway"
	"github.com/OttawaCloudConsulting/decant-server/internal/policy"
	"github.com/OttawaCloudConsulting/decant-server/internal/store"
)

// routes is npm with two more paths: "-/index.json" parses as Plumbing and "-/feed" as an
// AdvisoryFeed. It has neither capability.
type routes struct{ npm.Adapter }

func (r routes) Parse(in core.Inbound) (adapter.Request, error) {
	kind, ok := map[string]adapter.Kind{"-/index.json": adapter.Plumbing, "-/feed": adapter.AdvisoryFeed}[in.Path]
	if !ok {
		return r.Adapter.Parse(in)
	}
	cred := core.PresentedCredential{Scheme: "none"}
	if scheme, secret, _ := strings.Cut(http.Header(in.Header).Get("Authorization"), " "); strings.EqualFold(scheme, "bearer") && secret != "" {
		cred = core.PresentedCredential{Scheme: "bearer", Secret: secret}
	}
	return adapter.Request{Kind: kind, Credential: cred}, nil
}

// feedAdapter serves a service index that names the feed, and a feed over every stored full
// packument.
type feedAdapter struct{ routes }

func (feedAdapter) RenderPlumbing(_ adapter.Request, base *url.URL) core.Response {
	body, _ := json.Marshal(map[string]string{"feed": base.JoinPath("-/feed").String()})
	return core.Response{Status: http.StatusOK, Header: map[string][]string{"Content-Type": {"application/json"}}, Body: body}
}

func (a feedAdapter) FeedRequest(ref core.UpstreamRef) (adapter.Request, bool) {
	if !slices.Equal(ref.Header["Accept"], []string{"application/json"}) {
		return adapter.Request{}, false
	}
	req, err := a.Adapter.Parse(core.Inbound{Method: "GET", Path: ref.Path, Header: ref.Header})
	return req, err == nil && req.Kind == adapter.Metadata
}

type feedEntry struct {
	Package  string        `json:"package"`
	Version  string        `json:"version"`
	Severity core.Severity `json:"severity"`
	URL      string        `json:"url"`
}

type feedDoc struct {
	RequestID string      `json:"request_id"`
	Entries   []feedEntry `json:"entries"`
}

func (feedAdapter) RenderFeed(_ adapter.Request, feed adapter.Feed) (core.Response, error) {
	doc := feedDoc{RequestID: feed.RequestID, Entries: []feedEntry{}}
	for _, e := range feed.Entries {
		doc.Entries = append(doc.Entries, feedEntry{e.Package.Name, e.Version.Version, e.Severity, e.Explain.String()})
	}
	body, err := json.Marshal(doc)
	return core.Response{Status: http.StatusOK, Header: map[string][]string{"Content-Type": {"application/json"}}, Body: body}, err
}

func newFeedFixture(t testing.TB, ttl time.Duration) *fixture {
	t.Helper()
	return newFixtureWith(t, setup{ttl: ttl, adapter: feedAdapter{}})
}

func finding(id string, sev core.Severity) []core.Finding {
	return []core.Finding{{ID: id, Class: core.Vulnerability, Severity: sev}}
}

// threePackages gives is-number, simple-plist and pad findings that warn (medium), block (high)
// and allow (low) under the default thresholds, and stores their full packuments. It also stores
// is-number's abbreviated packument, which FeedRequest rejects, and the full packument of empty,
// which lists no version.
func (f *fixture) threePackages() []string {
	f.t.Helper()
	f.findings.byPackage = map[string]map[string][]core.Finding{
		"is-number":    {"7.0.0": finding("GHSA-0001", core.SeverityMedium), "6.0.0": finding("GHSA-0002", core.SeverityHigh), "5.0.0": finding("GHSA-0003", core.SeverityLow)},
		"simple-plist": {"1.3.1": finding("GHSA-0004", core.SeverityMedium), "1.3.0": finding("GHSA-0005", core.SeverityCritical)},
		"pad":          {"1.0.0": append(finding("GHSA-0007", core.SeverityLow), finding("DECANT TEST/0006", core.SeverityMedium)...)},
	}
	put(f.t, f.dir, "/empty", []byte(`{"name":"empty","versions":{}}`))
	names := []string{"is-number", "simple-plist", "pad", "empty"}
	for _, name := range names {
		if r := f.get("/npm-public/"+name, f.tokens["ci-a"]); r.status != http.StatusOK {
			f.t.Fatalf("%s: status %d: %s", name, r.status, r.body)
		}
	}
	if r := f.get("/npm-public/is-number", f.tokens["ci-a"], "Accept", "application/vnd.npm.install-v1+json"); r.status != http.StatusOK {
		f.t.Fatalf("abbreviated is-number: status %d: %s", r.status, r.body)
	}
	return names
}

func (f *fixture) feed(token string) (response, feedDoc) {
	f.t.Helper()
	r := f.get("/npm-public/-/feed", token)
	if r.status != http.StatusOK {
		f.t.Fatalf("feed: status %d: %s", r.status, r.body)
	}
	var doc feedDoc
	if err := json.Unmarshal(r.body, &doc); err != nil {
		f.t.Fatal(err)
	}
	return r, doc
}

// warned asks Decide directly for every version upstream lists of each package, and returns the
// versions it warns account about, as "name@version severity URL", where the URL is the osv.dev
// page of the most severe finding.
func (f *fixture) warned(account string, names []string) []string {
	f.t.Helper()
	var out []string
	for _, name := range names {
		body, err := os.ReadFile(upstream.File(f.dir, httptest.NewRequest("GET", "/"+name, nil)))
		if err != nil {
			f.t.Fatal(err)
		}
		var doc struct {
			Versions map[string]json.RawMessage `json:"versions"`
		}
		if err := json.Unmarshal(body, &doc); err != nil {
			f.t.Fatal(err)
		}
		var versions []core.VersionRef
		for v := range maps.Keys(doc.Versions) {
			versions = append(versions, core.VersionRef{Version: v})
		}
		pd, err := f.pol.Decide(context.Background(), policy.Query{
			Consumer: core.Consumer{ID: core.ConsumerID(account), Kind: core.ConsumerService},
			Repo:     repo, Package: core.PackageRef{Ecosystem: core.NPM, Name: name}, Versions: versions,
		})
		if err != nil {
			f.t.Fatal(err)
		}
		for _, d := range pd.Decisions {
			if d.Effect == core.EffectWarn {
				top := d.Findings[0]
				for _, x := range d.Findings[1:] {
					if x.Severity > top.Severity {
						top = x
					}
				}
				out = append(out, fmt.Sprintf("%s@%s %d https://osv.dev/vulnerability/%s", name, d.Version.Version, top.Severity, url.PathEscape(top.ID)))
			}
		}
	}
	slices.Sort(out)
	return out
}

func listed(doc feedDoc) []string {
	var out []string
	for _, e := range doc.Entries {
		out = append(out, fmt.Sprintf("%s@%s %d %s", e.Package, e.Version, e.Severity, e.URL))
	}
	slices.Sort(out)
	return out
}

// allEvents counts the audit events of every kind recorded for a request ID, or for every
// request when id is empty.
func (f *fixture) allEvents(id string) int {
	f.t.Helper()
	var n int
	err := f.db.Read(context.Background(), func(tx store.Tx) error {
		return tx.QueryRow(`SELECT count(*) FROM audit_event WHERE ? = '' OR request_id = ?`, id, id).Scan(&n)
	})
	if err != nil {
		f.t.Fatal(err)
	}
	return n
}

func TestPlumbingReadsDecidesAndRecordsNothing(t *testing.T) {
	f := newFeedFixture(t, time.Minute)
	events, before := f.allEvents(""), counters(t)
	r := f.get("/npm-public/-/index.json", f.tokens["ci-a"])
	after := counters(t)
	var doc map[string]string
	if r.status != http.StatusOK || json.Unmarshal(r.body, &doc) != nil || doc["feed"] != f.srv.URL+"/npm-public/-/feed" {
		t.Fatalf("status %d, body %s; want 200 naming %s", r.status, r.body, f.srv.URL+"/npm-public/-/feed")
	}
	if d := after.decide - before.decide; d != 0 {
		t.Errorf("a Plumbing request made %d Decide calls, want 0", d)
	}
	if n := f.allEvents(""); n != events {
		t.Errorf("a Plumbing request wrote %d audit events, want 0", n-events)
	}
	f.upstream.Close()
	if s := f.log.String(); s != "" {
		t.Errorf("a Plumbing request reached upstream:\n%s", s)
	}
}

func TestFeedListsExactlyWhatDecideWarns(t *testing.T) {
	f := newFeedFixture(t, time.Minute)
	names := f.threePackages()
	f.rule(core.Allow, core.Scope{Kind: core.ScopeConsumer, ID: "ci-b"}, "is-number", "7.0.0")

	feeds := map[string][]string{}
	for _, account := range []string{"ci-a", "ci-b"} {
		before := counters(t)
		r, doc := f.feed(f.tokens[account])
		if d := counters(t).decide - before.decide; d != int64(len(names)) {
			t.Errorf("%s: the feed made %d Decide calls, want one per package, %d", account, d, len(names))
		}
		got, want := listed(doc), f.warned(account, names)
		if len(want) == 0 || !slices.Equal(got, want) {
			t.Errorf("%s: feed lists %q, Decide warns %q", account, got, want)
		}
		feeds[account] = got
		for k, v := range map[string]string{"Cache-Control": "private, no-cache", "Vary": "Authorization"} {
			if r.header.Get(k) != v {
				t.Errorf("%s: %s = %q, want %q", account, k, r.header.Get(k), v)
			}
		}

		id := r.header.Get(gateway.RequestIDHeader)
		evs := f.eventsOf(audit.AdvisoryFeedServed, id)
		if doc.RequestID != id || len(evs) != 1 || f.allEvents(id) != 1 {
			t.Fatalf("%s: request %q (feed says %q) recorded %d feed events and %d in all, want 1", account, id, doc.RequestID, len(evs), f.allEvents(id))
		}
		ev := evs[0]
		var detail gateway.FeedDetail
		if err := json.Unmarshal(ev.Detail, &detail); err != nil {
			t.Fatal(err)
		}
		var recorded []string
		for _, p := range detail.Packages {
			for _, g := range p.Groups {
				for _, v := range g.Versions {
					recorded = append(recorded, fmt.Sprintf("%s@%s %d", p.Name, v, g.Facts.TopSeverity))
				}
				if g.Facts.Effect != core.EffectWarn || g.Facts.FindingsGen != 7 || g.Facts.PolicyGen == 0 {
					t.Errorf("%s: group facts %+v, want a warning at findings generation 7", account, g.Facts)
				}
			}
		}
		slices.Sort(recorded)
		var listedFacts []string
		for _, e := range got {
			listedFacts = append(listedFacts, strings.Join(strings.Fields(e)[:2], " "))
		}
		if string(ev.Consumer.ID) != account || ev.Repo != repo || detail.Warned != len(got) || !slices.Equal(recorded, listedFacts) || len(detail.Skipped) != 0 {
			t.Errorf("%s: event consumer %q repo %q, detail %+v; want the %d listed versions %q", account, ev.Consumer.ID, ev.Repo, detail, len(got), got)
		}
	}
	if want := "pad@1.0.0 3 https://osv.dev/vulnerability/DECANT%20TEST%2F0006"; !slices.Contains(feeds["ci-a"], want) {
		t.Errorf("ci-a's feed %q lacks %q: the medium finding's escaped osv.dev page", feeds["ci-a"], want)
	}
	isNumber := "is-number@7.0.0 3 https://osv.dev/vulnerability/GHSA-0001"
	if !slices.Contains(feeds["ci-a"], isNumber) || slices.Contains(feeds["ci-b"], isNumber) {
		t.Errorf("only ci-b's allow rule should drop is-number 7.0.0: ci-a %q, ci-b %q", feeds["ci-a"], feeds["ci-b"])
	}
	for _, account := range []string{"ci-a", "ci-b"} {
		for _, e := range feeds[account] {
			if strings.HasPrefix(e, "is-number@6.0.0") || strings.HasPrefix(e, "simple-plist@1.3.0") {
				t.Errorf("%s: the feed lists blocked %s", account, e)
			}
		}
	}
}

func TestFeedNeverReachesUpstream(t *testing.T) {
	f := newFeedFixture(t, 0) // every stored copy is past its TTL
	names := f.threePackages()
	fetches := f.fetches("")
	_, doc := f.feed(f.tokens["ci-a"])
	if n := f.fetches(""); n != fetches {
		t.Errorf("the feed made %d upstream requests, want 0:\n%s", n-fetches, f.log.String())
	}
	if got, want := listed(doc), f.warned("ci-a", names); len(want) == 0 || !slices.Equal(got, want) {
		t.Errorf("feed lists %q, Decide warns %q", got, want)
	}
}

func TestFeedLeavesOutADocumentThatDoesNotIndex(t *testing.T) {
	f := newFeedFixture(t, time.Minute)
	names := f.threePackages()
	put(t, f.dir, "/broken", []byte("not a packument"))
	if r := f.get("/npm-public/broken", f.tokens["ci-a"]); r.status != http.StatusBadGateway {
		t.Fatalf("broken: status %d, want 502", r.status)
	}
	r, doc := f.feed(f.tokens["ci-a"])
	if got, want := listed(doc), f.warned("ci-a", names); len(want) == 0 || !slices.Equal(got, want) {
		t.Errorf("feed lists %q, Decide warns %q", got, want)
	}
	evs := f.eventsOf(audit.AdvisoryFeedServed, r.header.Get(gateway.RequestIDHeader))
	if len(evs) != 1 {
		t.Fatalf("%d feed events, want 1", len(evs))
	}
	var detail gateway.FeedDetail
	if err := json.Unmarshal(evs[0].Detail, &detail); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(detail.Skipped, []string{"broken"}) {
		t.Errorf("skipped = %q, want broken", detail.Skipped)
	}
}

func TestFeedFailures(t *testing.T) {
	for _, tc := range []struct {
		name  string
		fault func(*fixture)
	}{
		{"audit", func(f *fixture) { f.rec.Close() }},
		{"findings", func(f *fixture) { f.findings.err = errors.New("findings are down") }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFeedFixture(t, time.Minute)
			f.threePackages()
			tc.fault(f)
			r := f.get("/npm-public/-/feed", f.tokens["ci-a"])
			id := r.header.Get(gateway.RequestIDHeader)
			if r.status != http.StatusServiceUnavailable || id == "" || !strings.Contains(string(r.body), id) || strings.Contains(string(r.body), "entries") {
				t.Errorf("status %d, body %s; want 503 with request ID %q and no feed", r.status, r.body, id)
			}
		})
	}
}

func TestRepositoryDocumentsNeedATokenAndTheCapability(t *testing.T) {
	f := newFeedFixture(t, time.Minute)
	bare := newFixtureWith(t, setup{ttl: time.Minute, adapter: routes{}})
	events := f.allEvents("") + bare.allEvents("")
	for _, path := range []string{"/npm-public/-/index.json", "/npm-public/-/feed"} {
		if r := f.get(path, ""); r.status != http.StatusUnauthorized || !strings.HasPrefix(r.header.Get("WWW-Authenticate"), "Bearer") {
			t.Errorf("%s without a token: status %d, WWW-Authenticate %q; want npm's 401", path, r.status, r.header.Get("WWW-Authenticate"))
		}
		if r := bare.get(path, bare.tokens["ci-a"]); r.status != http.StatusNotFound {
			t.Errorf("%s on an adapter without the capability: status %d, want 404", path, r.status)
		}
	}
	if n := f.allEvents("") + bare.allEvents(""); n != events {
		t.Errorf("the requests wrote %d audit events, want 0", n-events)
	}
}

// BenchmarkAdvisoryFeed is P23's perf probe: one feed request over 3,000 stored documents, of
// which 1,000 are full packuments with 20 versions each, and 100 of those packages have a
// medium and a high finding. The other 2,000 are each package's abbreviated packument and a
// document under <name>/-/, which FeedRequest rejects. Findings are faked, so the time holds no
// OSV lookup. It reports each request's p50 and p95.
func BenchmarkAdvisoryFeed(b *testing.B) {
	f := newFeedFixture(b, time.Hour)
	f.findings.byPackage = map[string]map[string][]core.Finding{}
	ctx := context.Background()
	for i := range 1000 {
		name := fmt.Sprintf("bench-%04d", i)
		versions := map[string]any{}
		for j := range 20 {
			v := fmt.Sprintf("1.%d.0", j)
			sum := sha1.Sum([]byte(name + v))
			versions[v] = map[string]any{"name": name, "version": v, "dist": map[string]string{
				"tarball": "https://registry.npmjs.org/" + name + "/-/" + name + "-" + v + ".tgz", "shasum": hex.EncodeToString(sum[:]),
			}}
		}
		doc, err := json.Marshal(map[string]any{"name": name, "dist-tags": map[string]string{"latest": "1.19.0"}, "versions": versions})
		if err != nil {
			b.Fatal(err)
		}
		put(b, f.dir, "/"+name, doc)
		put(b, f.dir, "/"+name+"/-/sidecar", []byte("sidecar"))
		for _, ref := range []core.UpstreamRef{
			{Path: name, Header: map[string][]string{"Accept": {"application/json"}}},
			{Path: name, Header: map[string][]string{"Accept": {"application/vnd.npm.install-v1+json"}}},
			{Path: name + "/-/sidecar"},
		} {
			if _, err := f.cache.Source(repo, cache.DefaultBudget).Read(ctx, ref); err != nil {
				b.Fatal(err)
			}
		}
		if i%10 == 0 {
			f.findings.byPackage[name] = map[string][]core.Finding{
				"1.0.0": finding("GHSA-0001", core.SeverityMedium), "1.1.0": finding("GHSA-0002", core.SeverityHigh),
			}
		}
	}
	if refs, err := f.cache.StoredRefs(ctx, repo); err != nil || len(refs) != 3000 {
		b.Fatalf("%d stored documents, %v; want 3,000", len(refs), err)
	}
	if _, doc := f.feed(f.tokens["ci-a"]); len(doc.Entries) != 100 {
		b.Fatalf("the feed lists %d versions, want 100", len(doc.Entries))
	}
	var samples []time.Duration
	for b.Loop() {
		start := time.Now()
		r := f.get("/npm-public/-/feed", f.tokens["ci-a"])
		samples = append(samples, time.Since(start))
		if r.status != http.StatusOK {
			b.Fatalf("status %d", r.status)
		}
	}
	slices.Sort(samples)
	ms := func(q float64) float64 { return float64(samples[int(q*float64(len(samples)-1))].Microseconds()) / 1000 }
	b.ReportMetric(ms(0.5), "p50-ms")
	b.ReportMetric(ms(0.95), "p95-ms")
}
