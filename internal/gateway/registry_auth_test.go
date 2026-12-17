// SPDX-License-Identifier: AGPL-3.0-or-later

package gateway_test

import (
	"encoding/json"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/OttawaCloudConsulting/decant-server/internal/core"
	"github.com/OttawaCloudConsulting/decant-server/internal/gateway"
	"github.com/OttawaCloudConsulting/decant-server/internal/identity"
)

const (
	registryURL = "https://registry.example:5000/prefix/"
	challenge   = `Bearer realm="https://registry.example:5000/prefix/v2/token",service="registry.example:5000"`
	pullScope   = "repository:npm-public/team/app:pull"
)

func exchange(t *testing.T, a *gateway.RegistryAuth, secret, scope string) string {
	t.Helper()
	req := httptest.NewRequest("GET", "/v2/token?service=registry.example:5000&scope="+scope, nil)
	req.SetBasicAuth("ignored", secret)
	w := httptest.NewRecorder()
	a.ServeHTTP(w, req)
	var grant struct {
		Token   string `json:"token"`
		Expires int    `json:"expires_in"`
	}
	if w.Code != 200 || w.Header().Get("Cache-Control") != "no-store" || json.Unmarshal(w.Body.Bytes(), &grant) != nil ||
		grant.Token == "" || strings.Contains(grant.Token, secret) || grant.Expires != int(identity.RegistryTokenTTL/time.Second) {
		t.Fatalf("invalid registry token response, status %d", w.Code)
	}
	return grant.Token
}

func TestRegistryLogin(t *testing.T) {
	f := newFixture(t)
	a := gateway.NewRegistryAuth(f.ids, registryURL, []core.RepoID{other, repo})
	ping := func(token string, want int) {
		t.Helper()
		r := httptest.NewRequest("GET", "http://attacker.invalid/v2/", nil)
		r.Header.Set("X-Forwarded-Host", "attacker.invalid")
		if token != "" {
			r.Header.Set("Authorization", "Bearer "+token)
		}
		w := httptest.NewRecorder()
		a.ServeHTTP(w, r)
		if w.Code != want || w.Header().Get("Docker-Distribution-API-Version") != "registry/2.0" ||
			(want == 401 && w.Header().Get("WWW-Authenticate") != challenge) {
			t.Fatalf("ping = %d, %v", w.Code, w.Header())
		}
	}
	ping("", 401)
	ping(f.tokens["ci-a"], 401)
	login := exchange(t, a, f.tokens["ci-a"], "")
	ping(login, 200)
	pull := exchange(t, a, f.tokens["ci-a"], pullScope)
	for _, tc := range []struct {
		method, token string
		status        int
	}{
		{"GET", "", 401},
		{"GET", login, 401},
		{"GET", pull, 200},
		{"HEAD", pull, 200},
		{"POST", pull, 405},
		{"PATCH", pull, 405},
		{"PUT", pull, 405},
		{"DELETE", pull, 405},
	} {
		r := httptest.NewRequest(tc.method, "/v2/npm-public/team/app/manifests/latest", nil)
		if tc.token != "" {
			r.Header.Set("Authorization", "Bearer "+tc.token)
		}
		w := httptest.NewRecorder()
		c, _, ok := a.Identify(w, r, repo, "team/app")
		if w.Code != tc.status || ok != (tc.status == 200) || (ok && c.ID != "ci-a") {
			t.Errorf("%s: consumer %+v, ok %t, status %d, want %d", tc.method, c, ok, w.Code, tc.status)
		}
		if tc.status == 401 && w.Header().Get("WWW-Authenticate") != challenge+`,scope="`+pullScope+`"` {
			t.Errorf("pull challenge = %q", w.Header().Get("WWW-Authenticate"))
		}
	}
}

func TestRegistryExchangeDenials(t *testing.T) {
	f := newFixture(t)
	a := gateway.NewRegistryAuth(f.ids, registryURL, []core.RepoID{repo, other})
	for _, tc := range []struct {
		query  string
		status int
	}{
		{"scope=repository:npm-other/team/app:pull", 403},
		{"scope=repository:unknown/team/app:pull", 403},
		{"scope=repository:npm-public/team/app:push", 403},
		{"scope=repository:npm-public/team/app:pull,push", 403},
		{"scope=repository:npm-public/team/app:delete", 403},
		{"scope=registry:catalog:*", 403},
		{"scope=repository:npm-public:pull", 403},
		{"scope=repository:npm-public/../app:pull", 403},
		{"scope=repository:npm-public/app:tag:pull", 403},
		{"scope=" + pullScope + "&scope=repository:npm-public/team/app:push", 400},
		{"scope=" + pullScope + "+repository:npm-public/team/app:push", 403},
		{"scope=%zz", 400},
		{"service=other.example", 400},
	} {
		r := httptest.NewRequest("GET", "/v2/token?"+tc.query, nil)
		r.SetBasicAuth("ci-a", f.tokens["ci-a"])
		w := httptest.NewRecorder()
		a.ServeHTTP(w, r)
		if w.Code != tc.status || strings.Contains(w.Body.String(), `"token"`) {
			t.Errorf("%s = %d, want %d and no token", tc.query, w.Code, tc.status)
		}
	}
	a = gateway.NewRegistryAuth(f.ids, registryURL, []core.RepoID{other})
	r := httptest.NewRequest("GET", "/v2/token", nil)
	r.SetBasicAuth("ci-a", f.tokens["ci-a"])
	w := httptest.NewRecorder()
	a.ServeHTTP(w, r)
	if w.Code != 403 {
		t.Errorf("login with no registry grant = %d, want 403", w.Code)
	}
}

func TestRegistryPersonalToken(t *testing.T) {
	clock := &testClock{t: time.Now()}
	f := newFixtureWith(t, setup{now: clock.now})
	a := gateway.NewRegistryAuth(f.ids, registryURL, []core.RepoID{repo})
	owner, _ := f.providerPerson("alice", "devs")
	tok, secret := f.personalToken(owner, identity.PurposePull, clock.now().Add(time.Minute), repo)
	r := httptest.NewRequest("GET", "/", nil)
	r.Header.Set("Authorization", "Bearer "+exchange(t, a, secret, pullScope))
	c, _, ok := a.Identify(httptest.NewRecorder(), r, repo, "team/app")
	if !ok || c.Kind != core.ConsumerUser || c.ID != owner || c.Credential != tok.ID || !slices.Equal(c.Groups, []core.GroupID{"dex1:devs"}) {
		t.Fatalf("pull consumer = %+v, want alice and her groups", c)
	}
	clock.advance(time.Minute)
	w := httptest.NewRecorder()
	if _, _, ok := a.Identify(w, r, repo, "team/app"); ok || w.Code != 401 {
		t.Errorf("expired personal token = %d, want 401", w.Code)
	}
	access := identity.AnonymousAccess{Enabled: true, Ranges: []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}}
	if _, err := f.ids.SetAnonymousAccess(t.Context(), administrator, repo, access); err != nil {
		t.Fatal(err)
	}
	_, api := f.personalToken(owner, identity.PurposeAPI, time.Time{})
	for _, auth := range []string{"", "Basic ???", "Bearer " + secret, "duplicate", "api"} {
		r := httptest.NewRequest("GET", "/v2/token?scope="+pullScope, nil)
		switch auth {
		case "duplicate":
			r.SetBasicAuth("ci-a", f.tokens["ci-a"])
			r.Header.Add("Authorization", "Basic ???")
		case "api":
			r.SetBasicAuth("alice", api)
		default:
			r.Header.Set("Authorization", auth)
		}
		w := httptest.NewRecorder()
		a.ServeHTTP(w, r)
		if w.Code != 401 {
			t.Errorf("invalid credential on anonymous repository = %d, want 401", w.Code)
		}
	}
}

func TestRegistryMissingGatewayURL(t *testing.T) {
	a := gateway.NewRegistryAuth(nil, "", []core.RepoID{repo})
	r := httptest.NewRequest("GET", "http://attacker.invalid/v2/", nil)
	w := httptest.NewRecorder()
	a.ServeHTTP(w, r)
	if w.Code != 503 || w.Header().Get("WWW-Authenticate") != "" {
		t.Errorf("no gateway URL: status %d, headers %v", w.Code, w.Header())
	}
}
