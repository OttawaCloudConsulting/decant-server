// SPDX-License-Identifier: AGPL-3.0-or-later

package gateway_test

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/OttawaCloudConsulting/decant-server/internal/adapter"
	"github.com/OttawaCloudConsulting/decant-server/internal/adapter/maven"
	"github.com/OttawaCloudConsulting/decant-server/internal/adapter/npm"
	"github.com/OttawaCloudConsulting/decant-server/internal/adapter/nuget"
	"github.com/OttawaCloudConsulting/decant-server/internal/adapter/pypi"
	"github.com/OttawaCloudConsulting/decant-server/internal/api"
	"github.com/OttawaCloudConsulting/decant-server/internal/core"
	"github.com/OttawaCloudConsulting/decant-server/internal/gateway"
	"github.com/OttawaCloudConsulting/decant-server/internal/identity"
)

// administrator is an Admin, who sets any person's password.
var administrator = identity.Actor{ID: identity.AdminActor, Roles: []identity.Role{identity.RoleAdmin}}

// providerPerson signs username in through dex1 with groups, as a browser would, and returns the
// person's name, dex1:<username>, and their session.
func (f *fixture) providerPerson(username string, groups ...string) (core.ConsumerID, string) {
	f.t.Helper()
	ctx := context.Background()
	authURL, browser, err := f.ids.StartSignIn(ctx, "dex1", "")
	if err != nil {
		f.t.Fatal(err)
	}
	back, err := url.Parse(f.dex.SignIn(f.t, authURL, map[string]any{"sub": "sub-" + username, "preferred_username": username, "groups": groups}))
	if err != nil {
		f.t.Fatal(err)
	}
	session, err := f.ids.FinishSignIn(ctx, netip.MustParseAddr("192.0.2.7"), "dex1",
		identity.Callback{State: back.Query().Get("state"), Code: back.Query().Get("code"), Browser: browser})
	if err != nil {
		f.t.Fatal(err)
	}
	return core.ConsumerID(session.Actor.ID), session.Secret
}

// personalToken creates a token of purpose for owner, which lasts 90 days when expires is zero.
func (f *fixture) personalToken(owner core.ConsumerID, purpose identity.Purpose, expires time.Time, repos ...core.RepoID) (identity.Token, string) {
	f.t.Helper()
	tok, secret, err := f.ids.CreatePersonalToken(context.Background(), identity.Actor{ID: core.ActorID(owner)}, purpose, repos, expires)
	if err != nil {
		f.t.Fatal(err)
	}
	return tok, secret
}

// TestPersonalTokenShapes sends a person's pull token in each shape that the four package
// clients send a credential: npm's bearer and basic, and the basic of pip, mvn and dotnet, with
// the usernames their setup gives. Each gives the person's consumer with their stored groups.
func TestPersonalTokenShapes(t *testing.T) {
	f := newFixture(t)
	f.providerPerson("alice", "devs")
	tok, secret := f.personalToken("dex1:alice", identity.PurposePull, time.Time{}, repo)
	basic := func(user string) http.Header {
		return http.Header{"Authorization": {"Basic " + base64.StdEncoding.EncodeToString([]byte(user+":"+secret))}}
	}
	peer := netip.MustParseAddrPort("192.0.2.7:41000")
	want := core.Consumer{ID: "dex1:alice", Kind: core.ConsumerUser, Credential: tok.ID, Groups: []core.GroupID{"dex1:devs"}, Source: peer.Addr()}
	for _, tc := range []struct {
		name   string
		a      adapter.Adapter
		path   string
		header http.Header
	}{
		{"npm _authToken", npm.Adapter{}, "is-number", http.Header{"Authorization": {"Bearer " + secret}}},
		{"npm _auth", npm.Adapter{}, "is-number", basic("alice")},
		{"pip", pypi.Adapter{}, "simple/six/", basic("__token__")},
		{"mvn", maven.Adapter{}, "com/google/code/gson/gson/maven-metadata.xml", basic("alice")},
		{"dotnet", nuget.Adapter{}, "v3/index.json", basic("alice")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cred := identify(t, tc.a, tc.path, tc.header).cred
			c, err := f.ids.Identify(context.Background(), cred, peer, nil, repo)
			if err != nil || c.ID != want.ID || c.Kind != want.Kind || c.Credential != want.Credential ||
				!slices.Equal(c.Groups, want.Groups) || c.Source != want.Source {
				t.Errorf("Identify(%s) = %+v, %v; want %+v", cred.Scheme, c, err, want)
			}
		})
	}
}

// TestGroupRuleForPerson: a block rule scoped to a person's stored group withholds the version
// from that person's pulls, which are audited as the person, and not from a service account's.
func TestGroupRuleForPerson(t *testing.T) {
	f := newFixture(t)
	f.providerPerson("alice", "devs")
	tok, secret := f.personalToken("dex1:alice", identity.PurposePull, time.Time{}, repo)
	rule := f.block(core.Scope{Kind: core.ScopeGroup, ID: "dex1:devs"}, "is-number", "7.0.0")

	r := f.get("/npm-public/is-number", secret)
	if _, ok := decode(t, r).Versions["7.0.0"]; ok {
		t.Error("dex1:alice sees 7.0.0, which a rule for her group blocks")
	}
	evs := f.events(r.header.Get(gateway.RequestIDHeader))
	if len(evs) != 1 {
		t.Fatalf("%d metadata_filtered events for alice's request, want 1", len(evs))
	}
	c := evs[0].Consumer
	if c.ID != "dex1:alice" || c.Kind != core.ConsumerUser || c.Credential != tok.ID || !slices.Equal(c.Groups, []core.GroupID{"dex1:devs"}) {
		t.Errorf("the event's consumer = %+v, want dex1:alice, a user with group dex1:devs and token %s", c, tok.ID)
	}
	if g := detail(t, evs[0]).Groups; len(g) != 1 || g[0].Facts.Rule != rule {
		t.Errorf("the event's groups = %+v, want one withheld by rule %s", g, rule)
	}

	r = f.get("/npm-public/is-number", f.tokens["ci-a"])
	if _, ok := decode(t, r).Versions["7.0.0"]; !ok {
		t.Error("service account ci-a lost 7.0.0, which only a group rule blocks")
	}
	if evs := f.events(r.header.Get(gateway.RequestIDHeader)); len(evs) != 0 {
		t.Errorf("ci-a's request recorded %d metadata_filtered events, want none", len(evs))
	}
}

// testClock is identity's clock in a test.
type testClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *testClock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *testClock) advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

// credentials are one person's session and personal tokens, each lasting an hour.
type credentials struct {
	session, pull, api  string
	pullToken, apiToken core.CredentialID
}

// TestCredentialStates runs each credential of a person against each state that must end it.
// The credentials are a session, a pull token and an api token. The states are revoked, owned by
// a disabled person, expired, and a stale provider sign-in, older than dex1's max_sign_in_age of
// 30 minutes. Before the state, each credential works where it belongs and is refused where it
// does not. After it, the pull token gets the gateway's challenge, never 503, and the session and
// the api token get 401 on the management API. A state that a new sign-in ends restores all
// three. Each state is a row, so a later state appends one.
func TestCredentialStates(t *testing.T) {
	ctx := context.Background()
	clock := &testClock{t: time.Date(2026, 12, 10, 9, 0, 0, 0, time.UTC)}
	f := newFixtureWith(t, setup{ttl: time.Minute, now: clock.now, maxSignInAge: 30 * time.Minute})
	mgmt := httptest.NewServer(api.New(f.db, f.ids, f.pol, f.cache, map[core.RepoID]core.Ecosystem{repo: core.NPM, other: core.NPM}, "", nil, nil, api.BugReports{}))
	t.Cleanup(mgmt.Close)
	client := netip.MustParseAddr("192.0.2.7")

	// start signs in a local person name, or with provider, the person dex1:<name>, and returns
	// their name and credentials.
	start := func(name core.ConsumerID, provider bool) (core.ConsumerID, credentials) {
		t.Helper()
		var session string
		if provider {
			name, session = f.providerPerson(string(name))
		} else {
			if _, err := f.ids.CreateUser(ctx, administrator, name, ""); err != nil {
				t.Fatal(err)
			}
			if _, err := f.ids.UpdateUser(ctx, administrator, name, identity.UserChange{Roles: &[]identity.Role{identity.RoleDeveloper}}); err != nil {
				t.Fatal(err)
			}
			password := rand.Text()
			if err := f.ids.SetPassword(ctx, administrator, name, "", password); err != nil {
				t.Fatal(err)
			}
			var err error
			if _, session, err = f.ids.SignIn(ctx, client, string(name), password); err != nil {
				t.Fatal(err)
			}
		}
		hour := clock.now().Add(time.Hour)
		pull, pullSecret := f.personalToken(name, identity.PurposePull, hour, repo)
		apiTok, apiSecret := f.personalToken(name, identity.PurposeAPI, hour)
		return name, credentials{session: session, pull: pullSecret, api: apiSecret, pullToken: pull.ID, apiToken: apiTok.ID}
	}
	me := func(header http.Header) int {
		t.Helper()
		req, err := http.NewRequest("GET", mgmt.URL+"/api/v1/me", nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header = header
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	bySession := func(c credentials) http.Header { return http.Header{"Cookie": {"__Host-decant_session=" + c.session}} }
	byToken := func(secret string) http.Header { return http.Header{"Authorization": {"Bearer " + secret}} }
	challenged := func(what, secret string) {
		t.Helper()
		r := f.get("/npm-public/is-number", secret)
		if r.status != http.StatusUnauthorized || r.header.Get("WWW-Authenticate") == "" {
			t.Errorf("%s on the gateway: %d, WWW-Authenticate %q; want 401 with the challenge", what, r.status, r.header.Get("WWW-Authenticate"))
		}
	}

	for i, st := range []struct {
		name string
		end  func(name core.ConsumerID, c credentials)
		// provider makes the person sign in through dex1, and restore, when set, ends the state.
		provider bool
		restore  func(name core.ConsumerID)
	}{
		{name: "revoked", end: func(name core.ConsumerID, c credentials) {
			owner := identity.Actor{ID: core.ActorID(name), Roles: []identity.Role{identity.RoleDeveloper}}
			for _, id := range []core.CredentialID{c.pullToken, c.apiToken} {
				if err := f.ids.RevokeToken(ctx, owner, id); err != nil {
					t.Fatal(err)
				}
			}
			if err := f.ids.SignOut(ctx, c.session); err != nil {
				t.Fatal(err)
			}
		}},
		{name: "owned by a disabled person", end: func(name core.ConsumerID, _ credentials) {
			if _, err := f.ids.UpdateUser(ctx, administrator, name, identity.UserChange{Disabled: new(true)}); err != nil {
				t.Fatal(err)
			}
		}},
		{name: "expired", end: func(core.ConsumerID, credentials) { clock.advance(time.Hour) }},
		{name: "a stale provider sign-in", provider: true,
			end:     func(core.ConsumerID, credentials) { clock.advance(30 * time.Minute) },
			restore: func(name core.ConsumerID) { f.providerPerson(strings.TrimPrefix(string(name), "dex1:")) }},
	} {
		t.Run(st.name, func(t *testing.T) {
			name, c := start(core.ConsumerID(fmt.Sprintf("person-%d", i)), st.provider)
			works := func(when string) {
				t.Helper()
				if r := f.get("/npm-public/is-number", c.pull); r.status != http.StatusOK {
					t.Fatalf("the pull token on the gateway %s: %d %s", when, r.status, r.body)
				}
				challenged("the api token "+when, c.api)
				for what, h := range map[string]http.Header{"the session": bySession(c), "the api token": byToken(c.api)} {
					if got := me(h); got != http.StatusOK {
						t.Fatalf("%s on the API %s: %d, want 200", what, when, got)
					}
				}
				if got := me(byToken(c.pull)); got != http.StatusUnauthorized {
					t.Errorf("the pull token on the API %s: %d, want 401", when, got)
				}
			}
			works("before")

			st.end(name, c)
			challenged("the pull token", c.pull)
			for what, h := range map[string]http.Header{"the session": bySession(c), "the api token": byToken(c.api)} {
				if got := me(h); got != http.StatusUnauthorized {
					t.Errorf("%s on the API: %d, want 401", what, got)
				}
			}
			if st.restore != nil {
				st.restore(name)
				works("after a new sign-in")
			}
		})
	}
}
