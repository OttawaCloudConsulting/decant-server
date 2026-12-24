// SPDX-License-Identifier: AGPL-3.0-or-later

package gateway_test

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"expvar"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/OttawaCloudConsulting/decant-server/cmd/fakeupstream/upstream"
	"github.com/OttawaCloudConsulting/decant-server/internal/adapter"
	"github.com/OttawaCloudConsulting/decant-server/internal/adapter/maven"
	"github.com/OttawaCloudConsulting/decant-server/internal/adapter/npm"
	"github.com/OttawaCloudConsulting/decant-server/internal/adapter/nuget"
	"github.com/OttawaCloudConsulting/decant-server/internal/adapter/pypi"
	"github.com/OttawaCloudConsulting/decant-server/internal/audit"
	"github.com/OttawaCloudConsulting/decant-server/internal/cache"
	blobfs "github.com/OttawaCloudConsulting/decant-server/internal/cache/blob/fs"
	"github.com/OttawaCloudConsulting/decant-server/internal/core"
	"github.com/OttawaCloudConsulting/decant-server/internal/findings"
	"github.com/OttawaCloudConsulting/decant-server/internal/gateway"
	"github.com/OttawaCloudConsulting/decant-server/internal/identity"
	"github.com/OttawaCloudConsulting/decant-server/internal/identity/oidctest"
	"github.com/OttawaCloudConsulting/decant-server/internal/policy"
	"github.com/OttawaCloudConsulting/decant-server/internal/ratelimit"
	"github.com/OttawaCloudConsulting/decant-server/internal/store"
	"github.com/OttawaCloudConsulting/decant-server/internal/store/storetest"
)

const (
	repo  core.RepoID = "npm-public"
	other core.RepoID = "npm-other"
)

var admin = identity.Actor{ID: identity.AdminActor}

// fakeFindings answers every version with one state, and with byVersion's findings, or
// byPackage's for a package it names. A set err fails every lookup.
type fakeFindings struct {
	state     core.DataState
	byVersion map[string][]core.Finding
	byPackage map[string]map[string][]core.Finding
	err       error
}

func (f fakeFindings) Lookup(_ context.Context, p core.PackageRef, vs []core.VersionRef) (core.FindingSet, error) {
	if f.err != nil {
		return core.FindingSet{}, f.err
	}
	byVersion := f.byVersion
	if m, ok := f.byPackage[p.Name]; ok {
		byVersion = m
	}
	fs := core.FindingSet{Gen: 7, AsOf: time.Now(), ByVersion: make([]core.VersionFindings, len(vs))}
	for i, v := range vs {
		fs.ByVersion[i] = core.VersionFindings{State: f.state, Findings: byVersion[v.Version]}
	}
	return fs, nil
}

// fixture is the gateway in front of real identity, policy, audit and cache, with an
// in-process fakeupstream that serves the committed npm fixtures and the pad package from disk.
type fixture struct {
	t        testing.TB
	db       *store.DB
	cache    *cache.Cache
	rec      *audit.Writer
	ids      *identity.Service
	pol      *policy.Service
	upstream *httptest.Server
	log      *syncBuffer
	srv      *httptest.Server
	dir      string
	blobs    string
	// dex is the provider dex1, which identity has discovered.
	dex      *oidctest.Provider
	findings fakeFindings
	// tokens maps an account to a secret granted repo, and "other" to one granted only other.
	tokens map[string]string
}

type setup struct {
	publicURL  string
	gatewayURL *url.URL
	ttl        time.Duration
	corrupt    []string
	// hold, when set, runs before upstream answers each request.
	hold    func(*http.Request)
	tarball http.HandlerFunc
	// adapter serves both repositories. Nil means npm.
	adapter adapter.Adapter
	// limits, when set, limits the gateway's package requests.
	limits *ratelimit.Limiter
	// anonymous makes every request without a credential the anonymous consumer.
	anonymous bool
	// now, when set, is identity's clock.
	now func() time.Time
	// maxSignInAge, when set, is dex1's max_sign_in_age. Zero means 30 days.
	maxSignInAge time.Duration
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	return newFixtureWith(t, setup{ttl: time.Minute})
}

func newFixtureWith(t testing.TB, s setup) *fixture {
	t.Helper()
	ctx := context.Background()
	f := &fixture{t: t, log: &syncBuffer{}, tokens: map[string]string{}, findings: fakeFindings{state: core.Complete}}
	dir := t.TempDir()
	f.dir = dir
	for _, name := range []string{"is-number", "simple-plist"} {
		body, err := os.ReadFile("../adapter/npm/testdata/full/" + name + ".json")
		if err != nil {
			t.Fatal(err)
		}
		put(t, dir, "/"+name, body)
	}
	writePad(t, dir)
	h, err := upstream.New(upstream.Config{Dir: dir, Log: f.log, Corrupt: s.corrupt})
	if err != nil {
		t.Fatal(err)
	}
	if s.hold != nil {
		inner := h
		h = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			s.hold(r)
			inner.ServeHTTP(w, r)
		})
	}
	if s.tarball != nil {
		mux := http.NewServeMux()
		mux.HandleFunc("/pad/-/", s.tarball)
		mux.Handle("/", h)
		h = mux
	}
	f.upstream = httptest.NewServer(h)
	t.Cleanup(f.upstream.Close)

	f.db = storetest.Open(t, 5*time.Second)
	if f.rec, err = audit.New(ctx, f.db, audit.Config{}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(f.rec.Close)
	now := s.now
	if now == nil {
		now = time.Now
	}
	f.dex = oidctest.New(t, now)
	ids, err := identity.New(ctx, f.db, f.rec, identity.Config{
		Repos: []core.RepoID{repo, other}, Now: s.now, PublicURL: "https://decant.example",
		Providers: []identity.ProviderConfig{{ID: "dex1", Issuer: f.dex.Issuer, ClientID: oidctest.ClientID, ClientSecret: f.dex.Secret,
			UsernameClaim: "preferred_username", GroupsClaim: "groups", MaxSignInAge: cmp.Or(s.maxSignInAge, 30*24*time.Hour)}},
	})
	if err != nil {
		t.Fatal(err)
	}
	ids.RunDiscovery(ctx)
	f.ids = ids
	for account, repos := range map[string][]core.RepoID{"ci-a": {repo}, "ci-b": {repo}, "other": {other}} {
		if _, err := ids.CreateAccount(ctx, identity.Actor{ID: identity.AdminActor}, core.ConsumerID(account)); err != nil {
			t.Fatal(err)
		}
		_, secret, err := ids.CreateToken(ctx, admin, core.ConsumerID(account), repos)
		if err != nil {
			t.Fatal(err)
		}
		f.tokens[account] = secret
	}
	f.pol, err = policy.New(ctx, f.db, f.rec, policy.Config{
		Repos:    map[core.RepoID]core.Ecosystem{repo: core.NPM, other: core.NPM},
		Findings: func(core.Ecosystem) findings.Source { return f.findings },
	})
	if err != nil {
		t.Fatal(err)
	}
	f.blobs = t.TempDir()
	blobs, err := blobfs.New(f.blobs)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { blobs.Close() })
	up, _ := url.Parse(f.upstream.URL)
	f.cache, err = cache.New(ctx, f.db, cache.Config{
		Repos: []cache.Repo{{ID: repo, Upstream: up}, {ID: other, Upstream: up}},
		Blobs: blobs,
		TTL:   s.ttl,
	})
	if err != nil {
		t.Fatal(err)
	}
	a := s.adapter
	if a == nil {
		a = npm.Adapter{}
	}
	var gwIDs identity.Identifier = ids
	if s.anonymous {
		gwIDs = anonymousIDs{ids}
	}
	f.srv = httptest.NewServer(gateway.New(
		[]gateway.Repo{{ID: repo, Adapter: a}, {ID: other, Adapter: a}},
		gwIDs, f.pol, f.cache, f.rec, s.limits, s.publicURL, s.gatewayURL))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fixture) block(scope core.Scope, name string, versions ...string) core.RuleID {
	f.t.Helper()
	return f.rule(core.Block, scope, name, versions...)
}

func (f *fixture) rule(action core.Action, scope core.Scope, name string, versions ...string) core.RuleID {
	f.t.Helper()
	r, err := f.pol.PutRule(context.Background(), admin, core.Rule{
		Target: core.Target{Ecosystem: core.NPM, Name: core.NameMatch{Kind: core.NameExact, Value: name},
			Versions: core.VersionSet{Exact: versions}},
		Scope:  scope,
		Action: action,
		Reason: "test",
	})
	if err != nil {
		f.t.Fatal(err)
	}
	return r.ID
}

var everyone = core.Scope{Kind: core.ScopeEveryone}

type response struct {
	status int
	header http.Header
	body   []byte
}

// get sends a GET for path below the gateway with token as a bearer token, when set, and
// the header pairs in kv.
func (f *fixture) get(path, token string, kv ...string) response {
	f.t.Helper()
	return f.do("GET", path, token, kv...)
}

func (f *fixture) do(method, path, token string, kv ...string) response {
	f.t.Helper()
	req, err := http.NewRequest(method, f.srv.URL+path, nil)
	if err != nil {
		f.t.Fatal(err)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	for i := 0; i+1 < len(kv); i += 2 {
		req.Header.Set(kv[i], kv[i+1])
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		f.t.Fatal(err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		f.t.Fatal(err)
	}
	return response{resp.StatusCode, resp.Header, body}
}

type packument struct {
	DistTags map[string]string `json:"dist-tags"`
	Versions map[string]struct {
		Deprecated string `json:"deprecated"`
		Dist       struct {
			Tarball string `json:"tarball"`
		} `json:"dist"`
	} `json:"versions"`
	Time map[string]string `json:"time"`
}

func decode(t *testing.T, r response) packument {
	t.Helper()
	if r.status != http.StatusOK {
		t.Fatalf("status %d, want 200: %s", r.status, r.body)
	}
	var p packument
	if err := json.Unmarshal(r.body, &p); err != nil {
		t.Fatal(err)
	}
	return p
}

// events returns the metadata_filtered events recorded for a request ID, or for every
// request when id is empty.
func (f *fixture) events(id string) []audit.Event {
	f.t.Helper()
	return f.eventsOf(audit.MetadataFiltered, id)
}

// eventsOf returns the events of one kind recorded for a request ID, or for every request
// when id is empty.
func (f *fixture) eventsOf(kind audit.Kind, id string) []audit.Event {
	f.t.Helper()
	var ids []audit.EventID
	err := f.db.Read(context.Background(), func(tx store.Tx) error {
		rows, err := tx.Query(`SELECT id FROM audit_event WHERE kind = ? AND (? = '' OR request_id = ?) ORDER BY id`, kind, id, id)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var e audit.EventID
			if err := rows.Scan(&e); err != nil {
				return err
			}
			ids = append(ids, e)
		}
		return rows.Err()
	})
	if err != nil {
		f.t.Fatal(err)
	}
	var evs []audit.Event
	for _, e := range ids {
		ev, err := audit.Get(context.Background(), f.db, e)
		if err != nil {
			f.t.Fatal(err)
		}
		evs = append(evs, ev)
	}
	return evs
}

func detail(t *testing.T, ev audit.Event) audit.MetadataDetail {
	t.Helper()
	var d audit.MetadataDetail
	if err := json.Unmarshal(ev.Detail, &d); err != nil {
		t.Fatal(err)
	}
	return d
}

func TestPackageLinks(t *testing.T) {
	body, err := os.ReadFile("../adapter/npm/testdata/full/@sideway%2Fformula.json")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ gateway, request, want string }{
		{"", "http://direct.test:8080", "http://direct.test:8080"},
		{"", "https://direct.test", "https://direct.test"},
		{"https://mirror.test:9443/gateway", "http://backend", "https://mirror.test:9443/gateway"},
		{"https://mirror.test:9443/gateway/", "http://other", "https://mirror.test:9443/gateway"},
		{"https://mirror.test/a%2Fb/", "http://backend", "https://mirror.test/a%2Fb"},
	} {
		t.Run(tc.gateway+" via "+tc.request, func(t *testing.T) {
			s := setup{publicURL: testPublicURL}
			if tc.gateway != "" {
				s.gatewayURL, _ = url.Parse(tc.gateway)
			}
			f := newFixtureWith(t, s)
			put(t, f.dir, "/@sideway%2Fformula", body)
			req := httptest.NewRequest("GET", tc.request+"/npm-public/@sideway%2fformula", nil)
			req.Header.Set("Authorization", "Bearer "+f.tokens["ci-a"])
			req.Header.Set("X-Forwarded-Proto", "https")
			req.Header.Set("X-Forwarded-Host", "forwarded.test")
			req.Header.Set("Forwarded", "host=forwarded.test;proto=http")
			w := httptest.NewRecorder()
			f.srv.Config.Handler.ServeHTTP(w, req)
			doc := decode(t, response{w.Code, w.Header(), w.Body.Bytes()})
			want := tc.want + "/npm-public/@sideway/formula/-/formula-3.0.1.tgz"
			if got := doc.Versions["3.0.1"].Dist.Tarball; got != want {
				t.Errorf("tarball = %q, want %q", got, want)
			}
		})
	}
}

func TestWithheldVersionsAreAbsentAndAudited(t *testing.T) {
	f := newFixture(t)
	rule := f.block(everyone, "is-number", "7.0.0", "6.0.0")
	r := f.get("/npm-public/is-number", f.tokens["ci-a"])
	p := decode(t, r)
	for _, v := range []string{"7.0.0", "6.0.0"} {
		if _, ok := p.Versions[v]; ok {
			t.Errorf("versions lists withheld %s", v)
		}
		if _, ok := p.Time[v]; ok {
			t.Errorf("time lists withheld %s", v)
		}
	}
	if _, ok := p.Versions["5.0.0"]; !ok || len(p.Versions) == 0 {
		t.Errorf("visible versions missing: %v", slices.Sorted(maps.Keys(p.Versions)))
	}
	if got := p.DistTags["latest"]; got != "5.0.0" {
		t.Errorf("latest = %q, want 5.0.0", got)
	}
	for v, m := range p.Versions {
		if want := f.srv.URL + "/npm-public/is-number/-/is-number-" + v + ".tgz"; m.Dist.Tarball != want {
			t.Errorf("%s tarball = %q, want %q", v, m.Dist.Tarball, want)
		}
	}

	id := r.header.Get(gateway.RequestIDHeader)
	evs := f.events(id)
	if id == "" || len(evs) != 1 {
		t.Fatalf("request %q recorded %d metadata_filtered events, want 1", id, len(evs))
	}
	ev := evs[0]
	if ev.Consumer.ID != "ci-a" || ev.Repo != repo || ev.Package.Name != "is-number" || ev.Decision.PolicyGen == 0 || ev.Decision.FindingsGen != 7 {
		t.Errorf("event = consumer %q, repo %q, package %q, generations %d/%d", ev.Consumer.ID, ev.Repo, ev.Package.Name, ev.Decision.PolicyGen, ev.Decision.FindingsGen)
	}
	d := detail(t, ev)
	if d.Withheld != 2 || d.PassedThrough != 0 || d.Listed != len(p.Versions) || len(d.Groups) != 1 {
		t.Fatalf("detail = %+v, want 2 withheld in one group and %d listed", d, len(p.Versions))
	}
	g := d.Groups[0]
	if !slices.Equal(slices.Sorted(slices.Values(g.Versions)), []string{"6.0.0", "7.0.0"}) ||
		g.Facts.Effect != core.EffectBlock || !g.Facts.Enforced || g.Facts.Basis != core.ByRule || g.Facts.Rule != rule {
		t.Errorf("group = %+v", g)
	}
}

func TestNothingWithheldWritesNoEvent(t *testing.T) {
	f := newFixture(t)
	f.block(core.Scope{Kind: core.ScopeConsumer, ID: "ci-b"}, "is-number", "7.0.0")
	p := decode(t, f.get("/npm-public/is-number", f.tokens["ci-a"]))
	if _, ok := p.Versions["7.0.0"]; !ok || p.DistTags["latest"] != "7.0.0" {
		t.Errorf("ci-a lost 7.0.0, which only ci-b's rule blocks: latest %q", p.DistTags["latest"])
	}
	if evs := f.events(""); len(evs) != 0 {
		t.Errorf("%d metadata_filtered events, want none", len(evs))
	}
}

func TestTwoConsumersShareOneRawCopy(t *testing.T) {
	f := newFixture(t)
	f.block(everyone, "is-number", "7.0.0")
	f.rule(core.Allow, core.Scope{Kind: core.ScopeConsumer, ID: "ci-b"}, "is-number", "7.0.0")
	a := decode(t, f.get("/npm-public/is-number", f.tokens["ci-a"]))
	b := decode(t, f.get("/npm-public/is-number", f.tokens["ci-b"]))
	if _, ok := a.Versions["7.0.0"]; ok {
		t.Error("ci-a sees 7.0.0")
	}
	if _, ok := b.Versions["7.0.0"]; !ok {
		t.Error("ci-b does not see 7.0.0")
	}
	f.upstream.Close()
	var fetches int
	for _, line := range strings.Split(strings.TrimSpace(f.log.String()), "\n") {
		if strings.Contains(line, `"path":"/is-number"`) {
			fetches++
		}
	}
	if fetches != 1 {
		t.Errorf("upstream served is-number %d times, want 1:\n%s", fetches, f.log.String())
	}
}

func TestETagHashesTheRenderedBytes(t *testing.T) {
	f := newFixture(t)
	token := f.tokens["ci-a"]
	first := f.get("/npm-public/is-number", token)
	tag := first.header.Get("ETag")
	if first.status != 200 || tag == "" {
		t.Fatalf("status %d, ETag %q", first.status, tag)
	}
	for k, want := range map[string]string{"Cache-Control": "private, no-cache", "Vary": "Authorization, Accept", "Content-Type": "application/json"} {
		if got := first.header.Get(k); got != want {
			t.Errorf("%s = %q, want %q", k, got, want)
		}
	}

	again := f.get("/npm-public/is-number", token, "If-None-Match", tag)
	if again.status != http.StatusNotModified || len(again.body) != 0 || again.header.Get("ETag") != tag {
		t.Errorf("matching If-None-Match: status %d, %d body bytes, ETag %q; want 304, none, %q", again.status, len(again.body), again.header.Get("ETag"), tag)
	}
	if r := f.get("/npm-public/is-number", token, "If-None-Match", `"other", W/`+tag); r.status != http.StatusNotModified {
		t.Errorf("weak tag in a list: status %d, want 304", r.status)
	}
	if r := f.get("/npm-public/is-number", "", "If-None-Match", tag); r.status != http.StatusUnauthorized {
		t.Errorf("matching tag without a token: status %d, want 401", r.status)
	}

	up, err := http.Get(f.upstream.URL + "/is-number")
	if err != nil {
		t.Fatal(err)
	}
	up.Body.Close()
	upTag := up.Header.Get("ETag")
	if r := f.get("/npm-public/is-number", token, "If-None-Match", upTag); upTag == "" || r.status != http.StatusOK {
		t.Errorf("upstream ETag %q: status %d, want 200", upTag, r.status)
	}

	f.block(everyone, "is-number", "7.0.0")
	changed := f.get("/npm-public/is-number", token, "If-None-Match", tag)
	if changed.status != http.StatusOK || changed.header.Get("ETag") == tag {
		t.Errorf("after a rule change: status %d, ETag %q; want 200 and a new tag", changed.status, changed.header.Get("ETag"))
	}
	if r := f.get("/npm-public/is-number", token, "If-None-Match", changed.header.Get("ETag")); r.status != http.StatusNotModified {
		t.Errorf("new tag: status %d, want 304", r.status)
	}
	if evs := f.events(""); len(evs) != 2 {
		t.Errorf("%d events for the two filtered responses, the 304 included; want 2", len(evs))
	}
}

func TestMissingTokenGetsChallenge(t *testing.T) {
	f := newFixture(t)
	for name, auth := range map[string]string{
		"missing": "", "unknown": "Bearer decant_not-a-token",
		"non-base64 basic": "Basic !!!", "empty bearer": "Bearer", "unknown scheme": "Digest abc",
	} {
		var kv []string
		if auth != "" {
			kv = []string{"Authorization", auth}
		}
		r := f.get("/npm-public/is-number", "", kv...)
		if r.status != http.StatusUnauthorized || !strings.HasPrefix(r.header.Get("WWW-Authenticate"), "Bearer") {
			t.Errorf("%s token: status %d, WWW-Authenticate %q; want 401 with a Bearer challenge", name, r.status, r.header.Get("WWW-Authenticate"))
		}
		if bytes.Contains(r.body, []byte("versions")) {
			t.Errorf("%s token: body holds package data: %s", name, r.body)
		}
	}
	if r := f.get("/npm-public/is-number", f.tokens["other"]); r.status != http.StatusForbidden {
		t.Errorf("token for another repository: status %d, want 403", r.status)
	}
	f.upstream.Close()
	if s := f.log.String(); s != "" {
		t.Errorf("unauthenticated requests reached upstream:\n%s", s)
	}
}

// identified is what one Identify call received.
type identified struct {
	cred      core.PresentedCredential
	forwarded []string
}

// identifyLog is an Identifier that keeps what each call received and challenges every request,
// so no request reaches the cache or policy.
type identifyLog struct {
	mu    sync.Mutex
	calls []identified
}

func (l *identifyLog) Identify(_ context.Context, cred core.PresentedCredential, _ netip.AddrPort,
	forwarded []string, _ core.RepoID) (core.Consumer, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.calls = append(l.calls, identified{cred, forwarded})
	return core.Consumer{}, identity.ErrUnauthenticated
}

// identify sends GET path, with header added, to a gateway that serves a with an identifyLog,
// and returns what its one Identify call received.
func identify(t *testing.T, a adapter.Adapter, path string, header http.Header) identified {
	t.Helper()
	ids := &identifyLog{}
	srv := httptest.NewServer(gateway.New([]gateway.Repo{{ID: "repo", Adapter: a}}, ids, nil, nil, nil, nil, "", nil))
	defer srv.Close()
	req, err := http.NewRequest("GET", srv.URL+"/repo/"+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	for k, vs := range header {
		for _, v := range vs {
			req.Header.Add(k, v)
		}
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	ids.mu.Lock()
	defer ids.mu.Unlock()
	if resp.StatusCode != http.StatusUnauthorized || len(ids.calls) != 1 {
		t.Fatalf("GET %s: status %d after %d Identify calls, want 401 after 1", path, resp.StatusCode, len(ids.calls))
	}
	return ids.calls[0]
}

// TestIdentifyGetsForwardedLines sends X-Forwarded-For as separate header lines. Identify gets
// every line in order and unsplit, and nil when the header is absent, because resolving the
// source from them is identity's job.
func TestIdentifyGetsForwardedLines(t *testing.T) {
	for _, tc := range []struct {
		name  string
		lines []string
	}{
		{"absent", nil},
		{"one line", []string{"192.0.2.10"}},
		{"several lines", []string{"10.0.0.1, ::1", "127.0.0.1", "2001:db8::7"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := identify(t, npm.Adapter{}, "is-number", http.Header{"X-Forwarded-For": tc.lines}).forwarded
			if !slices.Equal(got, tc.lines) || (got == nil) != (tc.lines == nil) {
				t.Errorf("Identify got forwarded %#v, want %#v", got, tc.lines)
			}
		})
	}
}

// TestMalformedCredentialIsInvalid sends an Authorization header that no adapter can read.
// Identify gets the scheme "invalid", not the "none" of a request without the header, so a
// malformed credential is never taken for a missing one.
func TestMalformedCredentialIsInvalid(t *testing.T) {
	adapters := []struct {
		name string
		a    adapter.Adapter
		path string
	}{
		{"npm", npm.Adapter{}, "is-number"},
		{"pypi", pypi.Adapter{}, "simple/six/"},
		{"maven", maven.Adapter{}, "com/google/code/gson/gson/maven-metadata.xml"},
		{"nuget", nuget.Adapter{}, "v3/index.json"},
	}
	for _, ad := range adapters {
		for _, tc := range []struct {
			name   string
			header http.Header
			want   core.PresentedCredential
		}{
			{"no header", nil, core.PresentedCredential{Scheme: "none"}},
			{"basic that is not base64", http.Header{"Authorization": {"Basic !!!"}}, core.PresentedCredential{Scheme: "invalid"}},
			{"empty bearer", http.Header{"Authorization": {"Bearer"}}, core.PresentedCredential{Scheme: "invalid"}},
			{"unknown scheme", http.Header{"Authorization": {"Digest abc"}}, core.PresentedCredential{Scheme: "invalid"}},
			{"bearer", http.Header{"Authorization": {"Bearer decant_abc"}}, core.PresentedCredential{Scheme: "bearer", Secret: "decant_abc"}},
		} {
			t.Run(ad.name+"/"+tc.name, func(t *testing.T) {
				if got := identify(t, ad.a, ad.path, tc.header).cred; got != tc.want {
					t.Errorf("Identify got credential %+v, want %+v", got, tc.want)
				}
			})
		}
	}
}

func TestRequestsTheAdapterCannotParse(t *testing.T) {
	f := newFixture(t)
	token := f.tokens["ci-a"]
	for _, tc := range []struct{ method, path string }{
		{"POST", "/npm-public/-/npm/v1/security/audits/quick"},
		{"PUT", "/npm-public/is-number"},
		{"GET", "/npm-public/is-number/7.0.0"},
		{"GET", "/no-such-repo/is-number"},
		{"GET", "/npm-public/"},
	} {
		r := f.do(tc.method, tc.path, token)
		if r.status != http.StatusNotFound || !strings.Contains(string(r.body), r.header.Get(gateway.RequestIDHeader)) {
			t.Errorf("%s %s: status %d, body %s; want 404 with the request ID", tc.method, tc.path, r.status, r.body)
		}
	}
	if r := f.get("/npm-public/no-such-package", token); r.status != http.StatusNotFound {
		t.Errorf("package upstream lacks: status %d, want 404", r.status)
	}
}

func TestWarnedVersionIsDeprecated(t *testing.T) {
	f := newFixture(t)
	f.findings.byVersion = map[string][]core.Finding{"7.0.0": {{
		ID: "GHSA-test-0001", Class: core.Vulnerability, Severity: core.SeverityMedium,
	}}}
	p := decode(t, f.get("/npm-public/is-number", f.tokens["ci-a"]))
	if got, want := p.Versions["7.0.0"].Deprecated, "decant warns: severity_medium (GHSA-test-0001)"; got != want {
		t.Errorf("7.0.0 deprecated = %q, want %q", got, want)
	}
	if got := p.Versions["6.0.0"].Deprecated; got != "" {
		t.Errorf("6.0.0 deprecated = %q", got)
	}
	if evs := f.events(""); len(evs) != 0 {
		t.Errorf("a warning wrote %d events, want none", len(evs))
	}
}

func TestPassThroughIsAudited(t *testing.T) {
	f := newFixture(t)
	f.findings.state = core.Stale
	r := f.get("/npm-public/is-number", f.tokens["ci-a"])
	p := decode(t, r)
	evs := f.events(r.header.Get(gateway.RequestIDHeader))
	if len(evs) != 1 {
		t.Fatalf("%d events, want 1", len(evs))
	}
	d := detail(t, evs[0])
	if d.Withheld != 0 || d.PassedThrough != len(p.Versions) || d.Listed != len(p.Versions) || len(d.Groups) != 1 ||
		d.Groups[0].Facts.Reason != "pass_through_stale" || len(d.Groups[0].Versions) != len(p.Versions) {
		t.Errorf("detail = %+v, want all %d versions passed through as stale", d, len(p.Versions))
	}
}

func TestReportOnlyBlockIsListedAndAudited(t *testing.T) {
	f := newFixture(t)
	st := policy.Defaults()
	st.ReportOnly = map[core.RepoID]bool{repo: true}
	if err := f.pol.PutSettings(context.Background(), admin, f.pol.Current().Gen(), st); err != nil {
		t.Fatal(err)
	}
	f.block(everyone, "is-number", "7.0.0")
	r := f.get("/npm-public/is-number", f.tokens["ci-a"])
	p := decode(t, r)
	if _, ok := p.Versions["7.0.0"]; !ok || p.DistTags["latest"] != "7.0.0" {
		t.Errorf("report-only hid 7.0.0: latest %q", p.DistTags["latest"])
	}
	evs := f.events(r.header.Get(gateway.RequestIDHeader))
	if len(evs) != 1 {
		t.Fatalf("%d events, want 1", len(evs))
	}
	d := detail(t, evs[0])
	if d.Withheld != 0 || d.PassedThrough != 1 || d.Listed != len(p.Versions) || len(d.Groups) != 1 ||
		!slices.Equal(d.Groups[0].Versions, []string{"7.0.0"}) || d.Groups[0].Facts.Effect != core.EffectBlock || d.Groups[0].Facts.Enforced {
		t.Errorf("detail = %+v, want 7.0.0 passed through as an unenforced block", d)
	}
}

func TestAuditFailureWithholdsTheDocument(t *testing.T) {
	f := newFixture(t)
	f.block(everyone, "is-number", "7.0.0")
	f.rec.Close()
	r := f.get("/npm-public/is-number", f.tokens["ci-a"])
	id := r.header.Get(gateway.RequestIDHeader)
	if r.status != http.StatusServiceUnavailable || id == "" || !strings.Contains(string(r.body), id) || bytes.Contains(r.body, []byte("versions")) {
		t.Errorf("status %d, body %s; want 503 with request ID %q and no document", r.status, r.body, id)
	}
	if r.header.Get("ETag") != "" {
		t.Errorf("503 carries ETag %q", r.header.Get("ETag"))
	}
}

// TestCounters reads the per-process counters around one request, as the live scenarios do.
func TestCounters(t *testing.T) {
	f := newFixture(t)
	f.block(everyone, "is-number", "7.0.0")
	token := f.tokens["ci-a"]
	decode(t, f.get("/npm-public/simple-plist", token))
	before := counters(t)
	decode(t, f.get("/npm-public/is-number", token))
	after := counters(t)
	if d := after.decide - before.decide; d != 1 {
		t.Errorf("one request made %d Decide calls, want 1", d)
	}
	// Identify and the cache_metadata row. The fake findings source reads nothing.
	if d := after.reads - before.reads; d != 2 {
		t.Errorf("one request made %d store reads, want 2", d)
	}
}

type snapshot struct {
	decide, reads, mismatches, limitedConsumer, limitedSource int64
	decisions                                                 map[string]map[string]int64
}

func counters(t *testing.T) snapshot {
	t.Helper()
	var s snapshot
	var gw, st struct {
		Decisions           map[string]map[string]int64
		DecideCalls         int64 `json:"decide_calls"`
		IntegrityMismatches int64 `json:"integrity_mismatches"`
		LimitedConsumer     int64 `json:"limited_consumer"`
		LimitedSource       int64 `json:"limited_source"`
		Reads               int64 `json:"reads"`
	}
	if err := json.Unmarshal([]byte(expvar.Get("gateway").String()), &gw); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal([]byte(expvar.Get("store").String()), &st); err != nil {
		t.Fatal(err)
	}
	s.decisions = gw.Decisions
	s.decide, s.reads, s.mismatches = gw.DecideCalls, st.Reads, gw.IntegrityMismatches
	s.limitedConsumer, s.limitedSource = gw.LimitedConsumer, gw.LimitedSource
	return s
}

type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

// TestClearCatalogInvalidatesMetadataIndexCache verifies that a desktop cache purge (which
// deletes cache_metadata rows so the next fetch restarts at gen 1) invalidates cached gateway
// metadata indexes even when upstream sends identical headers (fixed Date, no ETag/Last-Modified).
func TestClearCatalogInvalidatesMetadataIndexCache(t *testing.T) {
	f := newFixture(t)
	token := f.tokens["ci-a"]
	makePack := func(ver string) []byte {
		return []byte(`{"name":"demo","dist-tags":{"latest":"` + ver + `"},"versions":{"` + ver + `":{"name":"demo","version":"` + ver + `","dist":{"shasum":"` + strings.Repeat("a", 40) + `","tarball":"https://registry.example/demo/-/demo-` + ver + `.tgz"}}}}`)
	}
	var mu sync.Mutex
	body := makePack("1.0.0")
	f.upstream.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		b := body
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Date", "Mon, 01 Jan 2026 00:00:00 GMT")
		w.WriteHeader(http.StatusOK)
		w.Write(b)
	})
	first := decode(t, f.get("/npm-public/demo", token))
	if _, ok := first.Versions["1.0.0"]; !ok {
		t.Fatalf("first fetch versions = %v, want 1.0.0", first.Versions)
	}
	if err := f.cache.ClearCatalog(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	body = makePack("2.0.0")
	mu.Unlock()
	second := decode(t, f.get("/npm-public/demo", token))
	if _, ok := second.Versions["2.0.0"]; !ok {
		t.Fatalf("after ClearCatalog versions = %v, want 2.0.0 (stale 1.0.0 served)", second.Versions)
	}
	if _, stale := second.Versions["1.0.0"]; stale {
		t.Fatalf("after ClearCatalog stale version 1.0.0 still present: %v", second.Versions)
	}
}
