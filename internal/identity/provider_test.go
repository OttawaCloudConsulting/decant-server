// SPDX-License-Identifier: AGPL-3.0-or-later

package identity

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"net/url"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/OttawaCloudConsulting/decant-server/internal/audit"
	"github.com/OttawaCloudConsulting/decant-server/internal/core"
	"github.com/OttawaCloudConsulting/decant-server/internal/identity/oidctest"
	"github.com/OttawaCloudConsulting/decant-server/internal/store"
	"github.com/OttawaCloudConsulting/decant-server/internal/store/storetest"
)

// providerFixture is a service on a test clock with two providers, dex1 and dex2, which map the
// group admins to the Admin role, as a Dex configuration would.
type providerFixture struct {
	s     *Service
	db    *store.DB
	clock *testClock
	dex   map[string]*oidctest.Provider
}

// newProviderFixture returns the fixture before discovery. edit, when not nil, changes each
// provider's configuration first.
func newProviderFixture(t *testing.T, edit func(*ProviderConfig)) *providerFixture {
	t.Helper()
	ctx := context.Background()
	f := &providerFixture{db: storetest.Open(t, testBudget), clock: &testClock{t: time.Date(2026, 12, 10, 9, 0, 0, 0, time.UTC)},
		dex: map[string]*oidctest.Provider{}}
	rec, err := audit.New(ctx, f.db, audit.Config{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(rec.Close)
	var cfgs []ProviderConfig
	for _, id := range []string{"dex1", "dex2"} {
		f.dex[id] = oidctest.New(t, f.clock.now)
		c := ProviderConfig{ID: id, Issuer: f.dex[id].Issuer, ClientID: oidctest.ClientID, ClientSecret: f.dex[id].Secret,
			Scopes: []string{"profile", "groups"}, UsernameClaim: "preferred_username", GroupsClaim: "groups", RolesClaim: "groups",
			RoleMap: map[string]Role{"admins": RoleAdmin}, MaxSignInAge: 30 * 24 * time.Hour}
		if edit != nil {
			edit(&c)
		}
		cfgs = append(cfgs, c)
	}
	f.s, err = New(ctx, f.db, rec, Config{BootstrapToken: bootstrapToken, Repos: []core.RepoID{"npm-a"}, Now: f.clock.now,
		PublicURL: "https://decant.example", Providers: cfgs})
	if err != nil {
		t.Fatal(err)
	}
	h := &recordingHasher{argon2id: argon2id{memory: 8, passes: 1}}
	f.s.hasher, f.s.dummy = h, h.argon2id.hash(rand.Text())
	return f
}

// discover runs discovery, which every provider answers.
func (f *providerFixture) discover(t *testing.T) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), testBudget)
	defer cancel()
	f.s.RunDiscovery(ctx)
	for _, p := range f.s.Providers() {
		if !p.Available {
			t.Fatalf("provider %s was not discovered", p.ID)
		}
	}
}

// start starts a sign-in through id, plays the provider for a person with claims, and returns the
// callback that the browser brings back, with the browser's sign-in cookie.
func (f *providerFixture) start(t *testing.T, id string, claims map[string]any) Callback {
	t.Helper()
	authURL, cookie, err := f.s.StartSignIn(context.Background(), id, "")
	if err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(f.dex[id].SignIn(t, authURL, claims))
	if err != nil {
		t.Fatal(err)
	}
	if want := "https://decant.example/api/v1/auth/" + id + "/callback"; u.Scheme+"://"+u.Host+u.Path != want {
		t.Fatalf("the provider sends the browser back to %s, want %s", u, want)
	}
	return Callback{State: u.Query().Get("state"), Code: u.Query().Get("code"), Browser: cookie}
}

// signIn signs a person with claims in through id, from client.
func (f *providerFixture) signIn(t *testing.T, id string, claims map[string]any) (Actor, string, error) {
	t.Helper()
	session, err := f.s.FinishSignIn(context.Background(), client, id, f.start(t, id, claims))
	return session.Actor, session.Secret, err
}

// mustSignIn signs a person in and fails the test when the sign-in fails.
func (f *providerFixture) mustSignIn(t *testing.T, id string, claims map[string]any) (Actor, string) {
	t.Helper()
	by, session, err := f.signIn(t, id, claims)
	if err != nil {
		t.Fatalf("sign in through %s with %v: %v", id, claims, err)
	}
	return by, session
}

// person is the claims of a person with sub and preferred_username, and groups when any are given.
func person(sub, username string, groups ...string) map[string]any {
	c := map[string]any{"sub": sub, "preferred_username": username}
	if groups != nil {
		c["groups"] = groups
	}
	return c
}

// providerEvents returns "kind actor source detail" for each event of a provider sign-in, oldest
// first.
func providerEvents(t *testing.T, db *store.DB) []string {
	t.Helper()
	var out []string
	err := db.Read(context.Background(), func(tx store.Tx) error {
		rows, err := tx.Query(`SELECT kind, actor, source, detail FROM audit_event
			WHERE kind IN ('user_created', 'sign_in', 'sign_in_failed') AND detail ->> 'provider' IS NOT NULL ORDER BY id`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var kind, actor, source, detail string
			if err := rows.Scan(&kind, &actor, &source, &detail); err != nil {
				return err
			}
			out = append(out, strings.Join([]string{kind, actor, source, detail}, " "))
		}
		return rows.Err()
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// TestProviderSignIn: a first sign-in creates dex1:alice with the group dex1:devs and records
// user_created and sign_in with the client's address. A second sign-in with other groups replaces
// the groups and the claim-mapped roles, and keeps the role that an administrator granted.
func TestProviderSignIn(t *testing.T) {
	ctx := context.Background()
	f := newProviderFixture(t, nil)
	f.discover(t)
	by, session := f.mustSignIn(t, "dex1", person("sub-alice", "alice", "devs"))
	if by.ID != "dex1:alice" || len(by.Roles) != 0 || by.Source != client {
		t.Errorf("first sign-in = %+v, want dex1:alice with no role, from %s", by, client)
	}
	if got, err := f.s.Session(ctx, session); err != nil || got.ID != "dex1:alice" {
		t.Errorf("Session = %+v, %v; want dex1:alice", got, err)
	}
	c, err := f.s.Consumer(ctx, "dex1:alice")
	if err != nil || c.Kind != core.ConsumerUser || !slices.Equal(c.Groups, []core.GroupID{"dex1:devs"}) {
		t.Errorf("Consumer(dex1:alice) = %+v, %v; want a user in dex1:devs", c, err)
	}
	want := []string{
		`user_created dex1:alice 203.0.113.9 {"account":"dex1:alice","provider":"dex1"}`,
		`sign_in dex1:alice 203.0.113.9 {"account":"dex1:alice","provider":"dex1"}`,
	}
	if got := providerEvents(t, f.db); !slices.Equal(got, want) {
		t.Errorf("events after the first sign-in:\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}

	if _, err := f.s.UpdateUser(ctx, admin, "dex1:alice", UserChange{Roles: roles(RoleSecurityAnalyst)}); err != nil {
		t.Fatal(err)
	}
	by, session = f.mustSignIn(t, "dex1", person("sub-alice", "alice", "ops", "admins", "ops"))
	if !slices.Equal(by.Roles, []Role{RoleAdmin, RoleSecurityAnalyst}) {
		t.Errorf("second sign-in's roles %v, want the claim-mapped admin and the granted security_analyst", by.Roles)
	}
	if got, err := f.s.Session(ctx, session); err != nil || !slices.Equal(got.Roles, by.Roles) {
		t.Errorf("Session after the second sign-in = %+v, %v; want roles %v", got, err, by.Roles)
	}
	if c, _ := f.s.Consumer(ctx, "dex1:alice"); !slices.Equal(c.Groups, []core.GroupID{"dex1:admins", "dex1:ops"}) {
		t.Errorf("groups after the second sign-in %v, want [dex1:admins dex1:ops]", c.Groups)
	}
	us, err := f.s.Users(ctx)
	if err != nil || len(us) != 1 || !slices.Equal(us[0].Roles, []Role{RoleSecurityAnalyst}) {
		t.Errorf("Users = %+v, %v; want dex1:alice with only the granted role", us, err)
	}
	if n := count(t, f.db, `SELECT count(*) FROM audit_event WHERE kind = 'user_created'`); n != 1 {
		t.Errorf("%d user_created events after two sign-ins, want 1", n)
	}
}

// TestStartSignInWritesNothing: starting a provider sign-in causes no write transaction, so a
// flood of starts never queues on the writer that package requests and audit events share (#56).
func TestStartSignInWritesNothing(t *testing.T) {
	ctx := context.Background()
	var writes atomic.Int64
	db, err := store.Open(ctx, store.Config{Path: filepath.Join(t.TempDir(), "decant.db"), OnWrite: func(time.Duration) { writes.Add(1) }})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	rec, err := audit.New(ctx, db, audit.Config{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(rec.Close)
	dex := oidctest.New(t, time.Now)
	s, err := New(ctx, db, rec, Config{PublicURL: "https://decant.example", Providers: []ProviderConfig{{ID: "dex1", Issuer: dex.Issuer,
		ClientID: oidctest.ClientID, ClientSecret: dex.Secret, UsernameClaim: "preferred_username", MaxSignInAge: time.Hour}}})
	if err != nil {
		t.Fatal(err)
	}
	bounded, cancel := context.WithTimeout(ctx, testBudget)
	defer cancel()
	s.RunDiscovery(bounded)
	before := writes.Load()
	if _, _, err := s.StartSignIn(ctx, "dex1", ""); err != nil {
		t.Fatal(err)
	}
	if n := writes.Load() - before; n != 0 {
		t.Errorf("StartSignIn caused %d write transactions, want 0", n)
	}
}

// TestProviderRoles: a claim value in role_map grants its role, a single string counts as one
// value, and default_role applies when no value matches.
func TestProviderRoles(t *testing.T) {
	f := newProviderFixture(t, func(c *ProviderConfig) {
		c.RolesClaim, c.RoleMap, c.DefaultRole = "roles", map[string]Role{"decant-admins": RoleAdmin, "decant-devs": RoleDeveloper}, RoleViewer
	})
	f.discover(t)
	for _, tc := range []struct {
		sub   string
		roles any
		want  []Role
	}{
		{"bob", []string{"decant-devs", "other"}, []Role{RoleDeveloper}},
		{"carol", []string{"decant-devs", "decant-admins"}, []Role{RoleAdmin, RoleDeveloper}},
		{"dave", "decant-admins", []Role{RoleAdmin}},
		{"erin", []string{"other"}, []Role{RoleViewer}},
		{"frank", nil, []Role{RoleViewer}},
	} {
		claims := person(tc.sub, tc.sub)
		if tc.roles != nil {
			claims["roles"] = tc.roles
		}
		if by, _ := f.mustSignIn(t, "dex1", claims); !slices.Equal(by.Roles, tc.want) {
			t.Errorf("%s with roles %v: %v, want %v", tc.sub, tc.roles, by.Roles, tc.want)
		}
	}
}

// TestProvidersSideBySide: two providers that both send the group devs give dex1:devs and
// dex2:devs, and a rule scoped to dex1:devs matches only the first provider's person.
func TestProvidersSideBySide(t *testing.T) {
	ctx := context.Background()
	f := newProviderFixture(t, nil)
	f.discover(t)
	f.mustSignIn(t, "dex1", person("sub-1", "alice", "devs"))
	f.mustSignIn(t, "dex2", person("sub-1", "alice", "devs"))
	rule := core.Scope{Kind: core.ScopeGroup, ID: "dex1:devs"}
	for name, matches := range map[core.ConsumerID]bool{"dex1:alice": true, "dex2:alice": false} {
		c, err := f.s.Consumer(ctx, name)
		if err != nil {
			t.Fatal(err)
		}
		if want := []core.GroupID{core.GroupID(string(name)[:4] + ":devs")}; !slices.Equal(c.Groups, want) {
			t.Errorf("%s's groups %v, want %v", name, c.Groups, want)
		}
		if rule.Matches(c) != matches {
			t.Errorf("a rule scoped to dex1:devs matches %s: %v, want %v", name, !matches, matches)
		}
	}
}

// TestProviderNames: a person's name is fixed at their first sign-in, and a changed or missing
// username claim keeps it. A new person whose name another person holds fails with the conflict, and a username
// that cannot be a name fails too. Each failure records sign_in_failed and creates nothing.
func TestProviderNames(t *testing.T) {
	f := newProviderFixture(t, nil)
	f.discover(t)
	f.mustSignIn(t, "dex1", person("sub-alice", "alice"))
	if by, _ := f.mustSignIn(t, "dex1", person("sub-alice", "alice.renamed")); by.ID != "dex1:alice" {
		t.Errorf("after a changed preferred_username the name is %s, want dex1:alice", by.ID)
	}
	if by, _ := f.mustSignIn(t, "dex1", map[string]any{"sub": "sub-alice", "groups": []string{"devs"}}); by.ID != "dex1:alice" {
		t.Errorf("with no preferred_username the name is %s, want dex1:alice", by.ID)
	}
	before := count(t, f.db, `SELECT count(*) FROM identity_account`)
	_, session, err := f.signIn(t, "dex1", person("sub-mallory", "alice"))
	if !errors.Is(err, ErrExists) || !strings.Contains(err.Error(), `"dex1:alice"`) || session != "" {
		t.Errorf("another sub with the name alice: %v, session %q; want ErrExists naming dex1:alice", err, session)
	}
	for _, claims := range []map[string]any{
		{"sub": "sub-none"},
		person("sub-space", "a b"),
		person("sub-slash", "a/b"),
		{"sub": "sub-number", "preferred_username": 7},
		{"sub": "sub-groups", "preferred_username": "groups", "groups": 7},
	} {
		if _, _, err := f.signIn(t, "dex1", claims); !errors.Is(err, ErrUnauthenticated) {
			t.Errorf("sign-in with claims %v: %v, want ErrUnauthenticated", claims, err)
		}
	}
	if after := count(t, f.db, `SELECT count(*) FROM identity_account`); after != before {
		t.Errorf("the failed sign-ins created %d accounts", after-before)
	}
	failures := providerEvents(t, f.db)[4:]
	if len(failures) != 6 || failures[0] != `sign_in_failed  203.0.113.9 {"account":"dex1:alice","provider":"dex1","reason":"name_taken"}` {
		t.Errorf("failure events:\n%s\nwant name_taken for dex1:alice, then 5 for invalid claims", strings.Join(failures, "\n"))
	}
	if n := count(t, f.db, `SELECT count(*) FROM audit_event WHERE kind = 'sign_in_failed' AND detail ->> 'reason' = 'invalid_claims'`); n != 5 {
		t.Errorf("%d sign_in_failed events with the reason invalid_claims, want 5", n)
	}
}

// TestCallbackRefusals: a wrong state, a callback with another start's cookie, one from the other
// provider, an expired one, a provider's error, a wrong nonce and a used code are each refused with
// their reason, one sign_in_failed event and no session. A callback with no cookie, or with a
// changed one that does not open, is refused as unknown_state and writes nothing, because any page
// can make a browser send it. A refused callback consumes nothing, so it still works in the browser
// that started it, and once it has, the provider refuses its code again.
func TestCallbackRefusals(t *testing.T) {
	ctx := context.Background()
	f := newProviderFixture(t, nil)
	f.discover(t)
	refuse := func(what, id string, cb Callback, reason string) {
		t.Helper()
		sessions := count(t, f.db, `SELECT count(*) FROM identity_session`)
		failures := count(t, f.db, `SELECT count(*) FROM audit_event WHERE kind = 'sign_in_failed' AND source = ? AND detail ->> 'provider' = ? AND detail ->> 'reason' = ?`,
			client.String(), id, reason)
		if _, err := f.s.FinishSignIn(ctx, client, id, cb); !errors.Is(err, ErrUnauthenticated) {
			t.Errorf("%s: %v, want ErrUnauthenticated", what, err)
		}
		if n := count(t, f.db, `SELECT count(*) FROM identity_session`); n != sessions {
			t.Errorf("%s created a session", what)
		}
		if n := count(t, f.db, `SELECT count(*) FROM audit_event WHERE kind = 'sign_in_failed' AND source = ? AND detail ->> 'provider' = ? AND detail ->> 'reason' = ?`,
			client.String(), id, reason); n != failures+1 {
			t.Errorf("%s: %d new sign_in_failed events with the reason %s, want 1", what, n-failures, reason)
		}
	}
	unrecorded := func(what string, cb Callback) {
		t.Helper()
		before := dump(t, f.db)
		if _, err := f.s.FinishSignIn(ctx, client, "dex1", cb); !errors.Is(err, ErrUnauthenticated) || SignInErrorCode(err) != reasonUnknownState {
			t.Errorf("%s: %v, want ErrUnauthenticated with %s", what, err, reasonUnknownState)
		}
		if after := dump(t, f.db); after != before {
			t.Errorf("%s wrote:\nbefore\n%s\nafter\n%s", what, before, after)
		}
	}
	alice := person("sub-alice", "alice")

	cb, other := f.start(t, "dex1", alice), f.start(t, "dex1", alice)
	changed := []byte(cb.Browser)
	changed[len(changed)/2] = map[bool]byte{true: 'B', false: 'A'}[changed[len(changed)/2] == 'A']
	refuse("a wrong state", "dex1", Callback{State: "wrong", Code: cb.Code, Browser: cb.Browser}, reasonUnknownState)
	refuse("the other provider's callback", "dex2", cb, reasonWrongProvider)
	unrecorded("a callback without the sign-in cookie", Callback{State: cb.State, Code: cb.Code})
	refuse("a callback with another start's cookie", "dex1", Callback{State: cb.State, Code: cb.Code, Browser: other.Browser}, reasonUnknownState)
	unrecorded("a callback with a changed cookie", Callback{State: cb.State, Code: cb.Code, Browser: string(changed)})
	if _, err := f.s.FinishSignIn(ctx, client, "dex1", cb); err != nil {
		t.Errorf("the refused callback in the browser that started it: %v", err)
	}
	refuse("the same callback again", "dex1", cb, reasonExchangeFailed)

	cb = f.start(t, "dex1", alice)
	f.clock.advance(signInStateLife)
	refuse("a cookie 10 minutes old", "dex1", cb, reasonExpiredState)

	cb = f.start(t, "dex1", alice)
	refuse("the provider's access_denied", "dex1", Callback{State: cb.State, Error: "access_denied", Browser: cb.Browser}, reasonProviderError)
	cb = f.start(t, "dex1", alice)
	_, err := f.s.FinishSignIn(ctx, client, "dex1", Callback{State: cb.State, Error: strings.Repeat("x", 1<<20), Browser: cb.Browser})
	if !errors.Is(err, ErrUnauthenticated) || len(err.Error()) > 200 {
		t.Errorf("a callback with a 1 MiB error: %d bytes of %v, want a short ErrUnauthenticated", len(err.Error()), err)
	}
	if n := count(t, f.db, `SELECT max(length(detail)) FROM audit_event WHERE kind = 'sign_in_failed'`); n > 200 {
		t.Errorf("the longest sign_in_failed detail has %d bytes, want the provider's error cut short", n)
	}
	cb = f.start(t, "dex1", map[string]any{"sub": "sub-alice", "preferred_username": "alice", "nonce": "another"})
	refuse("a wrong nonce", "dex1", cb, reasonExchangeFailed)
	if n := count(t, f.db, `SELECT count(*) FROM audit_event WHERE detail ->> 'reason' = 'exchange_failed' AND detail ->> 'error' LIKE '%nonce%'`); n != 1 {
		t.Errorf("the wrong nonce's event does not say why: %d events name the nonce", n)
	}
}

// TestCallbackSourceLimit: a provider callback's failures count toward its source's limit. Past
// it, a callback gets a *LimitedError and writes nothing, a valid one included, and it does not
// wait for the writer that package requests and audit events share.
func TestCallbackSourceLimit(t *testing.T) {
	ctx := context.Background()
	f := newProviderFixture(t, nil)
	f.discover(t)
	cb := f.start(t, "dex1", person("sub-alice", "alice"))
	for range sourceLimit {
		if _, err := f.s.FinishSignIn(ctx, mallory, "dex1", Callback{State: randomSecret(), Code: "c", Browser: cb.Browser}); !errors.Is(err, ErrUnauthenticated) {
			t.Fatalf("a wrong state: %v", err)
		}
	}
	before, limited := dump(t, f.db), signInLimited.Value()
	held, release, done := make(chan struct{}), make(chan struct{}), make(chan error, 1)
	go func() {
		done <- f.db.Write(ctx, func(store.Tx) error { close(held); <-release; return nil })
	}()
	<-held
	bounded, cancel := context.WithTimeout(ctx, 5*time.Second)
	var le *LimitedError
	_, err := f.s.FinishSignIn(bounded, mallory, "dex1", cb)
	cancel()
	close(release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if !errors.As(err, &le) || le.RetryAfter <= 0 {
		t.Fatalf("a callback from a source over its limit, while another write holds the writer: %v, want a *LimitedError", err)
	}
	if after := dump(t, f.db); after != before {
		t.Errorf("the limited callback wrote:\nbefore\n%s\nafter\n%s", before, after)
	}
	if n := signInLimited.Value() - limited; n != 1 {
		t.Errorf("sign_in_limited rose by %d, want 1", n)
	}
	if _, err := f.s.FinishSignIn(ctx, client, "dex1", cb); err != nil {
		t.Errorf("the same callback from another source: %v", err)
	}
}

// TestCrossSiteCallbacksCountNothing: any web page can make a visitor's browser fetch the callback,
// without the sign-in cookie, which SameSite=Lax keeps back, or with one that does not open. Twice
// the source limit of those callbacks each get unknown_state, and write no source failure and no
// event, so they cannot shut the visitor's address out of signing in, and a flood of them writes
// nothing. The visitor's own sign-in then works.
func TestCrossSiteCallbacksCountNothing(t *testing.T) {
	ctx := context.Background()
	f := newProviderFixture(t, nil)
	f.discover(t)
	before := dump(t, f.db)
	for i := range 2 * sourceLimit {
		cb := Callback{State: randomSecret(), Code: "c"}
		if i%2 == 1 {
			cb.Browser = randomSecret()
		}
		if _, err := f.s.FinishSignIn(ctx, client, "dex1", cb); !errors.Is(err, ErrUnauthenticated) || SignInErrorCode(err) != reasonUnknownState {
			t.Fatalf("cross-site callback %d: %v, want ErrUnauthenticated with %s", i+1, err, reasonUnknownState)
		}
	}
	if after := dump(t, f.db); after != before {
		t.Errorf("the cross-site callbacks wrote:\nbefore\n%s\nafter\n%s", before, after)
	}
	f.mustSignIn(t, "dex1", person("sub-alice", "alice"))
}

// TestCallbackExchangesBounded: 100 callbacks at once from one source, with one cookie whose code
// the provider redeems once, send at most the source limit plus the provider's exchange slots to
// the token endpoint, because a callback reads the source limit again once it holds a slot and
// holds it until its failure is counted. The token endpoint holds each request until more than
// that bound arrive, or a second passes.
func TestCallbackExchangesBounded(t *testing.T) {
	ctx := context.Background()
	f := newProviderFixture(t, nil)
	f.discover(t)
	dex := f.dex["dex1"]
	cb := f.start(t, "dex1", person("sub-alice", "alice"))
	release := make(chan struct{})
	dex.HoldTokens(release)
	bound := int64(sourceLimit + maxExchanges)
	var wg sync.WaitGroup
	var signedIn, refused, limited atomic.Int64
	for range 100 {
		wg.Go(func() {
			_, err := f.s.FinishSignIn(ctx, mallory, "dex1", cb)
			var le *LimitedError
			switch {
			case err == nil:
				signedIn.Add(1)
			case errors.As(err, &le):
				limited.Add(1)
			case errors.Is(err, ErrUnauthenticated):
				refused.Add(1)
			default:
				t.Errorf("a callback: %v", err)
			}
		})
	}
	for deadline := time.Now().Add(time.Second); dex.TokenRequests() <= bound && time.Now().Before(deadline); {
		time.Sleep(5 * time.Millisecond)
	}
	close(release)
	wg.Wait()
	if n := dex.TokenRequests(); n > bound {
		t.Errorf("100 callbacks from one source sent %d token requests, want at most %d", n, bound)
	}
	if signedIn.Load() > 1 || refused.Load() > sourceLimit || signedIn.Load()+refused.Load()+limited.Load() != 100 {
		t.Errorf("%d signed in, %d refused and %d limited, want at most 1, at most %d, and the rest limited",
			signedIn.Load(), refused.Load(), limited.Load(), sourceLimit)
	}
}

// TestSignInKeyShared: two services that start at once on one database keep one sign-in key, so a
// sign-in started on either finishes on the other, as it would on two replicas. A cookie sealed
// under another database's key does not open.
func TestSignInKeyShared(t *testing.T) {
	ctx := context.Background()
	f := newProviderFixture(t, nil)
	f.discover(t)
	db := storetest.Open(t, testBudget)
	rec, err := audit.New(ctx, db, audit.Config{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(rec.Close)
	var cfgs []ProviderConfig
	for _, id := range []string{"dex1", "dex2"} {
		cfgs = append(cfgs, f.s.providers[id].cfg)
	}
	var services [2]*Service
	var errs [2]error
	var wg sync.WaitGroup
	for i := range services {
		wg.Go(func() {
			services[i], errs[i] = New(ctx, db, rec, Config{Now: f.clock.now, PublicURL: "https://decant.example", Providers: cfgs})
		})
	}
	wg.Wait()
	bounded, cancel := context.WithTimeout(ctx, testBudget)
	defer cancel()
	for i, s := range services {
		if errs[i] != nil {
			t.Fatal(errs[i])
		}
		s.RunDiscovery(bounded)
	}
	if n := count(t, db, `SELECT count(*) FROM identity_sign_in_key`); n != 1 {
		t.Errorf("%d sign-in keys after two services started at once, want 1", n)
	}
	for i, s := range services {
		authURL, cookie, err := s.StartSignIn(ctx, "dex1", "")
		if err != nil {
			t.Fatal(err)
		}
		u, err := url.Parse(f.dex["dex1"].SignIn(t, authURL, person("sub-alice", "alice")))
		if err != nil {
			t.Fatal(err)
		}
		cb := Callback{State: u.Query().Get("state"), Code: u.Query().Get("code"), Browser: cookie}
		if _, err := services[1-i].FinishSignIn(ctx, client, "dex1", cb); err != nil {
			t.Errorf("a sign-in started on service %d and finished on the other: %v", i, err)
		}
	}
	if _, err := services[0].FinishSignIn(ctx, client, "dex1", f.start(t, "dex1", person("sub-alice", "alice"))); !errors.Is(err, ErrUnauthenticated) {
		t.Errorf("a cookie sealed under another database's key: %v, want ErrUnauthenticated", err)
	}
}

// TestUpgradeDropsSignInState runs migration 8 over a database that migration 7 wrote with a
// provider sign-in in flight. identity_sign_in_state is gone, and that sign-in's callback, whose
// cookie holds the browser secret that the previous build set, gets unknown_state and records
// nothing.
func TestUpgradeDropsSignInState(t *testing.T) {
	ctx := context.Background()
	f := newProviderFixture(t, nil)
	db := storetest.Open(t, testBudget)
	rec, err := audit.New(ctx, db, audit.Config{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(rec.Close)
	if err := db.Migrate(ctx, store.Schema{Owner: schema.Owner, Migrations: schema.Migrations[:7]}); err != nil {
		t.Fatal(err)
	}
	state, browser := randomSecret(), randomSecret()
	hash := sha256.Sum256([]byte(browser))
	if err := db.Write(ctx, func(tx store.Tx) error {
		_, err := tx.Exec(`INSERT INTO identity_sign_in_state (state, provider, nonce, verifier, browser_hash, expires_at)
			VALUES (?, 'dex1', ?, ?, ?, ?)`, state, randomSecret(), randomSecret(), hash[:], f.clock.now().Add(signInStateLife).UnixNano())
		return err
	}); err != nil {
		t.Fatal(err)
	}
	cfgs := []ProviderConfig{f.s.providers["dex1"].cfg}
	f.s, err = New(ctx, db, rec, Config{Now: f.clock.now, PublicURL: "https://decant.example", Providers: cfgs})
	if err != nil {
		t.Fatal(err)
	}
	f.db = db
	if v := count(t, db, `SELECT version FROM schema_version WHERE owner = 'identity'`); v != len(schema.Migrations) {
		t.Errorf("identity schema version %d, want %d", v, len(schema.Migrations))
	}
	if n := count(t, db, `SELECT count(*) FROM sqlite_schema WHERE name LIKE 'identity_sign_in_state%'`); n != 0 {
		t.Errorf("%d identity_sign_in_state objects after migration 8, want 0", n)
	}
	f.discover(t)
	if _, err := f.s.FinishSignIn(ctx, client, "dex1", Callback{State: state, Code: "c", Browser: browser}); !errors.Is(err, ErrUnauthenticated) {
		t.Errorf("the callback of a sign-in in flight across the upgrade: %v, want ErrUnauthenticated", err)
	}
	// The cookie that the previous build set does not open, so the callback writes nothing.
	if n := count(t, db, `SELECT count(*) FROM audit_event WHERE kind = 'sign_in_failed'`); n != 0 {
		t.Errorf("%d sign_in_failed events, want 0", n)
	}
	f.mustSignIn(t, "dex1", person("sub-alice", "alice"))
}

// TestProviderPersonLimits: a disabled person's sign-in is refused, the local sign-in switch does
// not apply to provider sign-ins, and a person from a provider has no password and no service
// token.
func TestProviderPersonLimits(t *testing.T) {
	ctx := context.Background()
	f := newProviderFixture(t, nil)
	f.discover(t)
	alice := person("sub-alice", "alice")
	f.mustSignIn(t, "dex1", alice)
	if _, err := f.s.UpdateUser(ctx, admin, "dex1:alice", UserChange{Disabled: flag(true)}); err != nil {
		t.Fatal(err)
	}
	if _, session, err := f.signIn(t, "dex1", alice); !errors.Is(err, ErrForbidden) || session != "" {
		t.Errorf("a disabled person's sign-in: %v, want ErrForbidden and no session", err)
	}
	if n := count(t, f.db, `SELECT count(*) FROM audit_event WHERE kind = 'sign_in_failed' AND detail ->> 'reason' = 'disabled' AND detail ->> 'account' = 'dex1:alice'`); n != 1 {
		t.Errorf("%d sign_in_failed events for the disabled person, want 1", n)
	}
	if _, err := f.s.UpdateUser(ctx, admin, "dex1:alice", UserChange{Disabled: flag(false)}); err != nil {
		t.Fatal(err)
	}

	f.s.Bootstrap(ctx, client, bootstrapToken, "root", rand.Text())
	mustBreakGlass(t, f.s, "root")
	if _, err := f.s.SetLocalSignIn(ctx, admin, LocalSignInBreakGlassOnly); err != nil {
		t.Fatal(err)
	}
	f.mustSignIn(t, "dex1", alice)

	if err := f.s.SetPassword(ctx, admin, "dex1:alice", "", rand.Text()); !errors.Is(err, ErrInvalid) {
		t.Errorf("an Admin sets a provider person's password: %v, want ErrInvalid", err)
	}
	if err := f.s.SetPassword(ctx, Actor{ID: "dex1:alice"}, "dex1:alice", "", rand.Text()); !errors.Is(err, ErrInvalid) {
		t.Errorf("a provider person sets their own password: %v, want ErrInvalid", err)
	}
	if _, _, err := f.s.CreateToken(ctx, admin, "dex1:alice", []core.RepoID{"npm-a"}); !errors.Is(err, ErrNotFound) {
		t.Errorf("a service token for a provider person: %v, want ErrNotFound", err)
	}
}

// TestStaleProviderSignIn: once a person's last sign-in is max_sign_in_age old, their session,
// pull token and api token are refused, and a new sign-in restores all three. A person whose
// provider is no longer configured is refused too, and a local person is never stale.
func TestStaleProviderSignIn(t *testing.T) {
	ctx := context.Background()
	f := newProviderFixture(t, func(c *ProviderConfig) { c.MaxSignInAge = 30 * time.Minute })
	f.discover(t)
	alice := person("sub-alice", "alice", "devs")
	by, session := f.mustSignIn(t, "dex1", alice)
	_, pull, err := f.s.CreatePersonalToken(ctx, by, PurposePull, []core.RepoID{"npm-a"}, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	_, api, err := f.s.CreatePersonalToken(ctx, by, PurposeAPI, nil, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	works := func(when string, want error) {
		t.Helper()
		if _, err := f.s.Session(ctx, session); !errors.Is(err, want) {
			t.Errorf("%s: the session gives %v, want %v", when, err, want)
		}
		if _, err := f.s.APIToken(ctx, bearer(api)); !errors.Is(err, want) {
			t.Errorf("%s: the api token gives %v, want %v", when, err, want)
		}
		if _, err := f.s.Identify(ctx, bearer(pull), peer, nil, "npm-a"); !errors.Is(err, want) {
			t.Errorf("%s: the pull token gives %v, want %v", when, err, want)
		}
	}
	works("at the sign-in", nil)
	f.clock.advance(29 * time.Minute)
	works("29 minutes after", nil)
	f.clock.advance(time.Minute)
	works("30 minutes after", ErrUnauthenticated)
	f.mustSignIn(t, "dex1", alice)
	works("after a new sign-in", nil)

	local := mustPerson(t, f.s, "local")
	_, localSession, err := f.s.SignIn(ctx, client, "local", local)
	if err != nil {
		t.Fatal(err)
	}
	f.clock.advance(59 * time.Minute)
	if _, err := f.s.Session(ctx, localSession); err != nil {
		t.Errorf("a local person's session 59 minutes on: %v", err)
	}

	rec, err := audit.New(ctx, f.db, audit.Config{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(rec.Close)
	f.mustSignIn(t, "dex1", alice)
	without, err := New(ctx, f.db, rec, Config{Repos: []core.RepoID{"npm-a"}, Now: f.clock.now})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := without.Identify(ctx, bearer(pull), peer, nil, "npm-a"); !errors.Is(err, ErrUnauthenticated) {
		t.Errorf("the pull token of a person whose provider is gone: %v, want ErrUnauthenticated", err)
	}
}

// TestDiscoveryRetries: decant starts while a provider's discovery document cannot be read. A
// sign-in through it gets ErrUnavailable naming it, provider_unavailable counts it, and a local
// sign-in works. Discovery retries after 1, 2 and 4 seconds, and the provider works once it
// answers.
func TestDiscoveryRetries(t *testing.T) {
	ctx := context.Background()
	gauge := providerUnavailable.Value()
	f := newProviderFixture(t, nil)
	if n := providerUnavailable.Value() - gauge; n != 2 {
		t.Errorf("provider_unavailable rose by %d with two providers before discovery, want 2", n)
	}
	f.dex["dex1"].SetDown(true)
	if _, _, err := f.s.StartSignIn(ctx, "dex1", ""); !errors.Is(err, ErrUnavailable) || !strings.Contains(err.Error(), `"dex1"`) {
		t.Errorf("a sign-in before discovery: %v, want ErrUnavailable naming dex1", err)
	}
	password := mustPerson(t, f.s, "local")
	if _, _, err := f.s.SignIn(ctx, client, "local", password); err != nil {
		t.Errorf("a local sign-in while no provider is discovered: %v", err)
	}
	// Only dex1's discovery waits, because dex2 answers the first time.
	var waits []time.Duration
	f.s.sleep = func(_ context.Context, d time.Duration) error {
		waits = append(waits, d)
		if _, _, err := f.s.StartSignIn(ctx, "dex1", ""); !errors.Is(err, ErrUnavailable) {
			t.Errorf("a sign-in while dex1 is down: %v, want ErrUnavailable", err)
		}
		if len(waits) == 3 {
			f.dex["dex1"].SetDown(false)
		}
		return nil
	}
	f.s.RunDiscovery(ctx)
	if !slices.Equal(waits, []time.Duration{time.Second, 2 * time.Second, 4 * time.Second}) {
		t.Errorf("discovery waited %v, want [1s 2s 4s]", waits)
	}
	if n := providerUnavailable.Value() - gauge; n != 0 {
		t.Errorf("provider_unavailable is %d above where it started once both are discovered, want 0", n)
	}
	f.mustSignIn(t, "dex1", person("sub-alice", "alice"))
}

// TestUpgradeFromP43Database runs migration 7 over a database that the previous migrations wrote
// with a provider person. The person signs in again through the same issuer and keeps their name.
func TestUpgradeFromP43Database(t *testing.T) {
	ctx := context.Background()
	f := newProviderFixture(t, nil)
	db := storetest.Open(t, testBudget)
	rec, err := audit.New(ctx, db, audit.Config{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(rec.Close)
	if err := db.Migrate(ctx, store.Schema{Owner: schema.Owner, Migrations: schema.Migrations[:6]}); err != nil {
		t.Fatal(err)
	}
	if err := db.Write(ctx, func(tx store.Tx) error {
		if _, err := tx.Exec(`INSERT INTO identity_account (id, kind, created_at) VALUES ('dex1:alice', 'user', 1)`); err != nil {
			return err
		}
		_, err := tx.Exec(`INSERT INTO identity_provider_link (issuer, subject, account_id, signed_in_at, groups, claim_roles)
			VALUES (?, 'sub-alice', 'dex1:alice', 1, '["dex1:old"]', '[]')`, f.dex["dex1"].Issuer)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	cfgs := []ProviderConfig{{ID: "dex1", Issuer: f.dex["dex1"].Issuer, ClientID: oidctest.ClientID, ClientSecret: f.dex["dex1"].Secret,
		UsernameClaim: "preferred_username", GroupsClaim: "groups", MaxSignInAge: time.Hour}}
	f.s, err = New(ctx, db, rec, Config{Repos: []core.RepoID{"npm-a"}, Now: f.clock.now, PublicURL: "https://decant.example", Providers: cfgs})
	if err != nil {
		t.Fatal(err)
	}
	f.db = db
	if v := count(t, db, `SELECT version FROM schema_version WHERE owner = 'identity'`); v != len(schema.Migrations) {
		t.Errorf("identity schema version %d, want %d", v, len(schema.Migrations))
	}
	f.discover(t)
	if by, _ := f.mustSignIn(t, "dex1", person("sub-alice", "alice.new", "devs")); by.ID != "dex1:alice" {
		t.Errorf("after the upgrade the person signs in as %s, want dex1:alice", by.ID)
	}
	if c, _ := f.s.Consumer(ctx, "dex1:alice"); !slices.Equal(c.Groups, []core.GroupID{"dex1:devs"}) {
		t.Errorf("groups after the upgrade's sign-in %v, want [dex1:devs]", c.Groups)
	}
}

func TestSignInErrorCode(t *testing.T) {
	for _, reason := range []string{"unknown_state", "expired_state", "wrong_provider", "provider_error", "exchange_failed", "invalid_claims", "name_taken", "disabled"} {
		if got := SignInErrorCode(refused(reason, "private")); got != reason {
			t.Errorf("%s: %q", reason, got)
		}
	}
	for err, want := range map[error]string{
		&LimitedError{}: "rate_limited", ErrUnavailable: "provider_unavailable", ErrNotFound: "unknown_provider", refused("private", "private"): "internal_error", errors.New("private"): "internal_error",
	} {
		if got := SignInErrorCode(err); got != want {
			t.Errorf("%v: %q, want %q", err, got, want)
		}
	}
}
