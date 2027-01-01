// SPDX-License-Identifier: AGPL-3.0-or-later

package api

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/OttawaCloudConsulting/decant-server/internal/identity"
	"github.com/OttawaCloudConsulting/decant-server/internal/identity/oidctest"
	"github.com/OttawaCloudConsulting/decant-server/internal/store"
)

const publicURL = "https://decant.example"

// newProviderFixture serves the API with the providers dex1 and dex2, before discovery. dex1 maps
// the group admins to the Admin role.
func newProviderFixture(t *testing.T) (*fixture, map[string]*oidctest.Provider) {
	t.Helper()
	dex := map[string]*oidctest.Provider{"dex1": oidctest.New(t, time.Now), "dex2": oidctest.New(t, time.Now)}
	var cfgs []identity.ProviderConfig
	for _, id := range []string{"dex1", "dex2"} {
		cfgs = append(cfgs, identity.ProviderConfig{ID: id, Issuer: dex[id].Issuer, ClientID: oidctest.ClientID, ClientSecret: dex[id].Secret,
			Scopes: []string{"profile", "groups"}, UsernameClaim: "preferred_username", GroupsClaim: "groups", MaxSignInAge: time.Hour})
	}
	cfgs[0].RolesClaim, cfgs[0].RoleMap = "groups", map[string]identity.Role{"admins": identity.RoleAdmin}
	return newFixtureWith(t, identity.Config{PublicURL: publicURL, Providers: cfgs}), dex
}

// browser sends a request as a browser with cookies would, without following a redirect.
func (f *fixture) browser(path string, cookies ...*http.Cookie) *http.Response {
	f.t.Helper()
	req, err := http.NewRequest("GET", f.srv.URL+path, nil)
	if err != nil {
		f.t.Fatal(err)
	}
	for _, c := range cookies {
		req.AddCookie(c)
	}
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Do(req)
	if err != nil {
		f.t.Fatal(err)
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	return resp
}

// cookie returns the cookie name that resp sets, or nil.
func cookie(resp *http.Response, name string) *http.Cookie {
	i := slices.IndexFunc(resp.Cookies(), func(c *http.Cookie) bool { return c.Name == name })
	if i < 0 {
		return nil
	}
	return resp.Cookies()[i]
}

// startSignIn starts a sign-in through id, plays the provider for claims, and returns the
// callback's path and query with the browser's sign-in cookie.
func (f *fixture) startSignIn(dex map[string]*oidctest.Provider, id string, claims map[string]any) (string, *http.Cookie) {
	f.t.Helper()
	resp := f.browser("/api/v1/auth/" + id + "/start")
	c := cookie(resp, signInCookie)
	if resp.StatusCode != http.StatusFound || c == nil || !c.HttpOnly || !c.Secure || c.SameSite != http.SameSiteLaxMode || c.Path != "/" || c.MaxAge != 600 {
		f.t.Fatalf("start through %s: %d, cookie %+v; want 302 with an HttpOnly, Secure, Lax %s for / that lasts 600 s", id, resp.StatusCode, c, signInCookie)
	}
	u, err := url.Parse(dex[id].SignIn(f.t, resp.Header.Get("Location"), claims))
	if err != nil {
		f.t.Fatal(err)
	}
	if want := publicURL + "/api/v1/auth/" + id + "/callback"; u.Scheme+"://"+u.Host+u.Path != want {
		f.t.Fatalf("the provider sends the browser back to %s, want %s", u, want)
	}
	return u.Path + "?" + u.RawQuery, c
}

// TestProviderSignInRoutes: a person signs in through each of two providers and reads me with
// their own groups and roles. A callback presented by a browser without the sign-in cookie, or
// with another sign-in's, is refused as unknown_state and sets no session, and the same callback
// then works in the browser that started it. Replayed there, the provider refuses its code. Only
// the callback with another sign-in's cookie records sign_in_failed: one without the cookie is
// what any page can make a browser send.
func TestProviderSignInRoutes(t *testing.T) {
	f, dex := newProviderFixture(t)
	f.ids.RunDiscovery(context.Background())

	callback, mine := f.startSignIn(dex, "dex1", map[string]any{"sub": "sub-1", "preferred_username": "alice", "groups": []string{"devs", "admins"}})
	_, other := f.startSignIn(dex, "dex1", map[string]any{"sub": "sub-2", "preferred_username": "bob"})
	for what, cookies := range map[string][]*http.Cookie{"no sign-in cookie": nil, "another sign-in's cookie": {other}} {
		resp := f.browser(callback, cookies...)
		if resp.StatusCode != http.StatusFound || resp.Header.Get("Location") != publicURL+"/sign-in?error=unknown_state" || cookie(resp, sessionCookie) != nil {
			t.Errorf("the callback with %s: %d, session cookie %v; want redirect to unknown_state and no session", what, resp.StatusCode, cookie(resp, sessionCookie))
		}
	}
	resp := f.browser(callback, mine)
	session, cleared := cookie(resp, sessionCookie), cookie(resp, signInCookie)
	if resp.StatusCode != http.StatusFound || resp.Header.Get("Location") != publicURL+"/" || session == nil || cleared == nil || cleared.MaxAge >= 0 {
		t.Fatalf("the callback in the browser that started it: %d to %q, session %v, sign-in cookie %v; want 302 to %s with a session, clearing the sign-in cookie",
			resp.StatusCode, resp.Header.Get("Location"), session, cleared, publicURL)
	}
	if resp := f.browser(callback, mine); resp.StatusCode != http.StatusFound || resp.Header.Get("Location") != publicURL+"/sign-in?error=exchange_failed" || cookie(resp, sessionCookie) != nil {
		t.Errorf("the same callback again: %d, want exchange_failed redirect without session", resp.StatusCode)
	}

	callback2, mine2 := f.startSignIn(dex, "dex2", map[string]any{"sub": "sub-1", "preferred_username": "alice", "groups": []string{"devs", "admins"}})
	session2 := cookie(f.browser(callback2, mine2), sessionCookie)
	if session2 == nil {
		t.Fatal("the sign-in through dex2 set no session")
	}
	for c, want := range map[*http.Cookie]string{
		session:  "map[bug_reports:true groups:[dex1:admins dex1:devs] name:dex1:alice permissions:[administer decide_exception explain_any explain_own own_tokens read_dashboards read_policy read_users request_exception signed_in write_policy] roles:[admin]]",
		session2: "map[bug_reports:true groups:[dex2:admins dex2:devs] name:dex2:alice permissions:[signed_in] roles:[]]",
	} {
		resp, got := f.send("GET", "/api/v1/me", "", http.Header{"Cookie": {c.Name + "=" + c.Value}})
		if resp.StatusCode != http.StatusOK || fmt.Sprint(got) != want {
			t.Errorf("me: %d %v, want %s", resp.StatusCode, got, want)
		}
	}
	if got := f.sources("sign_in"); !slices.Equal(got, []string{
		`127.0.0.1 {"account":"dex1:alice","provider":"dex1"}`, `127.0.0.1 {"account":"dex2:alice","provider":"dex2"}`,
	}) {
		t.Errorf("sign_in events %q, want one per provider from 127.0.0.1", got)
	}
	for reason, want := range map[string]int{"unknown_state": 1, "exchange_failed": 1} {
		if n := f.count(`SELECT count(*) FROM audit_event WHERE kind = 'sign_in_failed' AND detail ->> 'reason' = '` + reason + `'`); n != want {
			t.Errorf("%d sign_in_failed events with the reason %s, want %d", n, reason, want)
		}
	}
}

// TestProviderCallbackLogsInternalError: a callback that fails inside decant redirects as
// internal_error and logs why, without the code or state from its URL. A refused one, which
// sign_in_failed covers, logs nothing.
func TestProviderCallbackLogsInternalError(t *testing.T) {
	f, dex := newProviderFixture(t)
	f.ids.RunDiscovery(context.Background())
	callback, mine := f.startSignIn(dex, "dex1", map[string]any{"sub": "sub-1", "preferred_username": "alice"})
	var logs bytes.Buffer
	defer slog.SetDefault(slog.Default())
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))

	f.browser(callback)
	if logs.Len() != 0 {
		t.Errorf("a refused callback logged %q, want nothing", logs.String())
	}
	if err := f.db.Write(context.Background(), func(tx store.Tx) error {
		_, err := tx.Exec(`DROP TABLE identity_provider_link`)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if got := f.browser(callback, mine).Header.Get("Location"); got != publicURL+"/sign-in?error=internal_error" {
		t.Errorf("the callback redirects to %q, want internal_error", got)
	}
	got := logs.String()
	if !strings.Contains(got, "level=ERROR") || !strings.Contains(got, "provider=dex1") || !strings.Contains(got, "identity_provider_link") {
		t.Errorf("logged %q, want an error that names dex1 and the cause", got)
	}
	u, err := url.Parse(callback)
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"code", "state"} {
		if v := u.Query().Get(k); v == "" || strings.Contains(got, v) {
			t.Errorf("the callback's %s %q is empty or in the log %q", k, v, got)
		}
	}
}

// TestProviderUnavailableRoute: before a provider's discovery succeeds, a sign-in through it gets
// 503 naming it while a local sign-in works, and once discovery succeeds it redirects.
func TestProviderUnavailableRoute(t *testing.T) {
	f, dex := newProviderFixture(t)
	dex["dex1"].SetDown(true)
	resp, got := f.send("GET", "/api/v1/auth/dex1/start", "", nil)
	if resp.StatusCode != http.StatusServiceUnavailable || !strings.Contains(fmt.Sprint(got["error"]), `provider "dex1" is unavailable`) {
		t.Errorf("start while dex1 is undiscovered: %d %v, want 503 naming dex1", resp.StatusCode, got)
	}
	f.signIn("alice", f.person("alice"), nil)
	if resp, _ := f.send("GET", "/api/v1/auth/nope/start", "", nil); resp.StatusCode != http.StatusNotFound {
		t.Errorf("start through an unknown provider: %d, want 404", resp.StatusCode)
	}
	dex["dex1"].SetDown(false)
	f.ids.RunDiscovery(context.Background())
	if resp := f.browser("/api/v1/auth/dex1/start"); resp.StatusCode != http.StatusFound {
		t.Errorf("start once dex1 is discovered: %d, want 302", resp.StatusCode)
	}
}

// TestProvidersRoute: GET /api/v1/providers lists each provider's id, issuer and claims, and
// never a client secret.
func TestProvidersRoute(t *testing.T) {
	f, dex := newProviderFixture(t)
	dex["dex2"].SetDown(true)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); f.ids.RunDiscovery(ctx) }()
	defer func() { cancel(); <-done }()
	for deadline := time.Now().Add(testBudget); !f.ids.Providers()[0].Available; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("dex1 was not discovered")
		}
	}
	req, err := http.NewRequest("GET", f.srv.URL+"/api/v1/providers", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+f.admin)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	want := fmt.Sprintf(`{"providers":[`+
		`{"id":"dex1","issuer":%q,"client_id":"decant","scopes":["profile","groups"],"username_claim":"preferred_username","groups_claim":"groups","roles_claim":"groups","role_map":{"admins":"admin"},"default_role":"","max_sign_in_age":"1h0m0s","available":true},`+
		`{"id":"dex2","issuer":%q,"client_id":"decant","scopes":["profile","groups"],"username_claim":"preferred_username","groups_claim":"groups","roles_claim":"","role_map":{},"default_role":"","max_sign_in_age":"1h0m0s","available":false}]}`+"\n",
		dex["dex1"].Issuer, dex["dex2"].Issuer)
	if resp.StatusCode != http.StatusOK || string(raw) != want {
		t.Errorf("providers: %d\n%s\nwant\n%s", resp.StatusCode, raw, want)
	}
	for _, d := range dex {
		if strings.Contains(string(raw), d.Secret) {
			t.Error("providers shows a client secret")
		}
	}
}

// TestProviderPersonRoutes: a person from a provider gets no service token, 404 as a local person
// does, and an Admin cannot set their password.
func TestProviderPersonRoutes(t *testing.T) {
	f, dex := newProviderFixture(t)
	f.ids.RunDiscovery(context.Background())
	callback, c := f.startSignIn(dex, "dex1", map[string]any{"sub": "sub-1", "preferred_username": "alice"})
	if resp := f.browser(callback, c); resp.StatusCode != http.StatusFound {
		t.Fatalf("sign in: %d", resp.StatusCode)
	}
	analyst := f.signIn("analyst", f.person("analyst", "security_analyst"), nil)
	for _, query := range []string{"", "?local=false", "?local=true"} {
		resp, got := f.send("GET", "/api/v1/users"+query, "", analyst)
		if resp.StatusCode != 200 || strings.Contains(fmt.Sprint(got), "dex1:alice") || !strings.Contains(fmt.Sprint(got), "root") {
			t.Errorf("analyst list %s: %d %v", query, resp.StatusCode, got)
		}
	}
	for _, query := range []string{"", "?local=true"} {
		status, _, got := f.call("GET", "/api/v1/users"+query, "", "")
		if status != 200 || strings.Contains(fmt.Sprint(got), "dex1:alice") != (query == "") {
			t.Errorf("admin list %s: %d %v", query, status, got)
		}
	}
	if status, _, _ := f.call("DELETE", "/api/v1/users/dex1:alice", "", ""); status != 404 {
		t.Errorf("delete provider user: %d", status)
	}
	tokens := f.count(`SELECT count(*) FROM identity_token`)
	if status, _, body := f.call("POST", "/api/v1/service-accounts/dex1:alice/tokens", `{"repositories":["npm-a"]}`, ""); status != http.StatusNotFound {
		t.Errorf("a service token for dex1:alice: %d %v, want 404", status, body)
	}
	if n := f.count(`SELECT count(*) FROM identity_token`); n != tokens {
		t.Error("the refused service token was created")
	}
	if status, _, body := f.call("PUT", "/api/v1/users/dex1:alice/password", `{"password":"`+strings.Repeat("p", 20)+`"}`, ""); status != http.StatusBadRequest ||
		!strings.Contains(fmt.Sprint(body["error"]), "signs in through a provider") {
		t.Errorf("an Admin sets dex1:alice's password: %d %v, want 400", status, body)
	}
}

func TestSignInReturnPath(t *testing.T) {
	f, dex := newProviderFixture(t)
	f.ids.RunDiscovery(t.Context())
	const start = "/api/v1/auth/dex1/start?next="
	for _, path := range []string{"//evil", "/\\evil", "https://evil", "http://evil", "javascript:alert(1)", "/a\nb", "/\x00", "/" + strings.Repeat("a", 512)} {
		if resp := f.browser(start + url.QueryEscape(path)); resp.StatusCode != 400 || cookie(resp, signInCookie) != nil {
			t.Errorf("start with %q: %d", path, resp.StatusCode)
		}
	}
	for _, path := range []string{"/", "/requests/01a2", "/exceptions?state=requested", "/" + strings.Repeat("a", 511)} {
		resp := f.browser(start + url.QueryEscape(path))
		if resp.StatusCode != 302 {
			t.Fatalf("start %q: %d", path, resp.StatusCode)
		}
		u, err := url.Parse(dex["dex1"].SignIn(t, resp.Header.Get("Location"), map[string]any{"sub": "a", "preferred_username": "alice"}))
		if err != nil {
			t.Fatal(err)
		}
		back := f.browser(u.RequestURI()+"&next=//evil", cookie(resp, signInCookie))
		if back.StatusCode != 302 || back.Header.Get("Location") != publicURL+path || cookie(back, sessionCookie) == nil {
			t.Errorf("callback for %q: %d %s", path, back.StatusCode, back.Header.Get("Location"))
		}
	}
	resp := f.browser(start + "/")
	u, _ := url.Parse(resp.Header.Get("Location"))
	back := f.browser("/api/v1/auth/dex1/callback?state="+url.QueryEscape(u.Query().Get("state"))+"&error=private", cookie(resp, signInCookie))
	if back.Header.Get("Location") != publicURL+"/sign-in?error=provider_error" || cookie(back, sessionCookie) != nil {
		t.Errorf("provider error: %s", back.Header.Get("Location"))
	}
}

func TestPublicOptions(t *testing.T) {
	f, _ := newProviderFixture(t)
	resp, got := f.send("GET", "/api/v1/sign-in-options", "", nil)
	if resp.StatusCode != 200 || fmt.Sprint(got) != "map[bootstrap_open:false local:all providers:[map[available:false id:dex1] map[available:false id:dex2]]]" {
		t.Errorf("options: %d %v", resp.StatusCode, got)
	}
	for path, code := range map[string]string{"dex1": "provider_unavailable", "missing": "unknown_provider"} {
		r := f.browser("/api/v1/auth/" + path + "/callback")
		if r.StatusCode != 302 || r.Header.Get("Location") != publicURL+"/sign-in?error="+code || cookie(r, sessionCookie) != nil {
			t.Errorf("callback for %s: %v", path, r.Header)
		}
	}
}
