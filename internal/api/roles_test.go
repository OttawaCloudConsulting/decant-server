// SPDX-License-Identifier: AGPL-3.0-or-later

package api

import (
	"cmp"
	"context"
	"crypto/rand"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/OttawaCloudConsulting/decant-server/internal/core"
	"github.com/OttawaCloudConsulting/decant-server/internal/identity"
	"github.com/OttawaCloudConsulting/decant-server/internal/store"
)

// decision4 is the role table of decision 4 of the fifth slice, extended by decision 5 of the
// sixth, transcribed by hand for the routes that exist: whether each caller passes the gate. An
// open route needs no credential. Approve and deny are "another person's": the matrix asks them
// of a request by a person who is never a caller.
// The columns are a person with no role, then viewer, developer, security analyst, policy admin
// and admin. A person's api token has its owner's column.
var decision4 = map[string]string{
	"GET /api/v1/health":                          "open",
	"GET /api/v1/sign-in-options":                 "open",
	"POST /api/v1/sign-in":                        "open",
	"POST /api/v1/bootstrap":                      "open",
	"GET /api/v1/auth/{provider}/start":           "open",
	"GET /api/v1/auth/{provider}/callback":        "open",
	"GET /api/v1/me":                              "yes yes yes yes yes yes",
	"GET /api/v1/bug-report":                      "yes yes yes yes yes yes",
	"POST /api/v1/sign-out":                       "yes yes yes yes yes yes",
	"PUT /api/v1/users/{name}/password":           "yes yes yes yes yes yes",
	"GET /api/v1/dashboards/osv":                  "no  yes yes yes yes yes",
	"GET /api/v1/dashboards/kev":                  "no  yes yes yes yes yes",
	"GET /api/v1/dashboards/blocks":               "no  yes yes yes yes yes",
	"GET /api/v1/dashboards/fail-open":            "no  yes yes yes yes yes",
	"GET /api/v1/dashboards/impact":               "no  yes yes yes yes yes",
	"GET /api/v1/dashboards/exceptions":           "no  yes yes yes yes yes",
	"GET /api/v1/dashboards/cache":                "no  yes yes yes yes yes",
	"GET /api/v1/me/tokens":                       "no  no  yes yes yes yes",
	"POST /api/v1/me/tokens":                      "no  no  yes yes yes yes",
	"DELETE /api/v1/tokens/{id}":                  "no  no  yes yes yes yes",
	"GET /api/v1/repositories":                    "no  no  yes yes yes yes",
	"GET /api/v1/explain":                         "no  no  yes yes yes yes",
	"POST /api/v1/audit/export":                   "no no yes yes yes yes",
	"GET /api/v1/audit":                           "no  no  yes yes yes yes",
	"GET /api/v1/requests/{id}":                   "no  no  yes yes yes yes",
	"GET /api/v1/pulled":                          "no  no  yes yes yes yes",
	"POST /api/v1/check":                          "no  no  yes yes yes yes",
	"POST /api/v1/exceptions":                     "no  no  yes yes yes yes",
	"GET /api/v1/exceptions":                      "no  no  yes yes yes yes",
	"GET /api/v1/exceptions/{id}":                 "no  no  yes yes yes yes",
	"POST /api/v1/exceptions/{id}/approve":        "no  no  no  yes yes yes",
	"POST /api/v1/exceptions/{id}/deny":           "no  no  no  yes yes yes",
	"POST /api/v1/exceptions/{id}/revoke":         "no  no  no  yes yes yes",
	"GET /api/v1/rules":                           "no  no  no  yes yes yes",
	"GET /api/v1/settings":                        "no  no  no  yes yes yes",
	"GET /api/v1/repositories/{id}/anonymous":     "no  no  no  yes yes yes",
	"POST /api/v1/rules/dry-run":                  "no  no  no  yes yes yes",
	"POST /api/v1/rules":                          "no  no  no  no  yes yes",
	"DELETE /api/v1/rules/{id}":                   "no  no  no  no  yes yes",
	"PUT /api/v1/settings":                        "no  no  no  no  yes yes",
	"PUT /api/v1/repositories/{id}/anonymous":     "no  no  no  no  no  yes",
	"POST /api/v1/service-accounts":               "no  no  no  no  no  yes",
	"POST /api/v1/service-accounts/{name}/tokens": "no  no  no  no  no  yes",
	"GET /api/v1/users":                           "no  no  no  yes no  yes",
	"DELETE /api/v1/users/{name}":                 "no  no  no  no  no  yes",
	"POST /api/v1/users":                          "no  no  no  no  no  yes",
	"PATCH /api/v1/users/{name}":                  "no  no  no  no  no  yes",
	"GET /api/v1/local-sign-in":                   "no  no  no  no  no  yes",
	"PUT /api/v1/local-sign-in":                   "no  no  no  no  no  yes",
	"GET /api/v1/providers":                       "no  no  no  no  no  yes",
}

const blockRule = `{"target":{"ecosystem":"npm","name":{"kind":"exact","value":"lodash"},"versions":{"all":true}},"scope":{"kind":"everyone"},"action":"block"}`

// matrixCaller is one column of the matrix: no credential, or a person signed in or holding an
// api token.
type matrixCaller struct {
	label    string
	person   string // empty for no credential
	col      int    // the column of decision4; -1 for no credential
	password string
	header   http.Header
	session  bool // header holds a session cookie
	stale    bool // the last call ended the session
}

// matrixCall is a request that an allowed caller of the route succeeds with, and its status.
type matrixCall struct {
	path, body func(c *matrixCaller) string
	ok         int
}

// ownToken creates a pull token of the person account, and returns its ID.
func (f *fixture) ownToken(account string) string {
	f.t.Helper()
	tok, _ := f.personalToken(account, identity.PurposePull)
	return string(tok.ID)
}

// personalToken creates a token of purpose for the person account, granted npm-a when it is a
// pull token, and returns it with its secret.
func (f *fixture) personalToken(account string, purpose identity.Purpose) (identity.Token, string) {
	f.t.Helper()
	var repos []core.RepoID
	if purpose == identity.PurposePull {
		repos = []core.RepoID{"npm-a"}
	}
	tok, secret, err := f.ids.CreatePersonalToken(context.Background(), identity.Actor{ID: core.ActorID(account)}, purpose, repos, time.Time{})
	if err != nil {
		f.t.Fatal(err)
	}
	return tok, secret
}

// created calls a route with the admin token and returns the id of what it created.
func (f *fixture) created(method, path, body string) string {
	f.t.Helper()
	status, _, m := f.call(method, path, body, "")
	id, _ := m["id"].(string)
	if status != http.StatusCreated || id == "" {
		f.t.Fatalf("%s %s: %d %v", method, path, status, m)
	}
	return id
}

// TestRoleMatrix calls every registered route as every caller, with no credential, and with a
// session and an api token for a person with no role and for each role, and
// checks the status against decision 4's table: 401 without a credential, 403 for a caller that
// the table refuses, and the route's success otherwise. A registered route with no row in either
// table fails.
func TestRoleMatrix(t *testing.T) {
	f := newFixture(t)
	f.accounts("ci-a")
	signer := f.person("signer")
	f.person("spare")
	f.person("requester", "developer")
	callers := []*matrixCaller{
		{label: "no credential", col: -1},
	}
	for i, role := range []string{"", "viewer", "developer", "security_analyst", "policy_admin", "admin"} {
		c := &matrixCaller{label: "role " + role, person: "p-" + strings.ReplaceAll(role, "_", "-"), col: i}
		if role == "" {
			c.label, c.person = "no role", "p-none"
			c.password = f.person(c.person)
		} else {
			c.password = f.person(c.person, role)
		}
		c.header, c.session = f.signIn(c.person, c.password, nil), true
		expected := []string{
			"signed_in",
			"read_dashboards signed_in",
			"explain_own own_tokens read_dashboards request_exception signed_in",
			"decide_exception explain_any explain_own own_tokens read_dashboards read_policy read_users request_exception signed_in",
			"decide_exception explain_any explain_own own_tokens read_dashboards read_policy request_exception signed_in write_policy",
			"administer decide_exception explain_any explain_own own_tokens read_dashboards read_policy read_users request_exception signed_in write_policy",
		}
		_, me := f.send("GET", "/api/v1/me", "", c.header)
		if got := fmt.Sprint(me["permissions"]); got != "["+expected[i]+"]" {
			t.Errorf("permissions for %s: %s", c.label, got)
		}
		_, secret := f.personalToken(c.person, identity.PurposeAPI)
		callers = append(callers, c, &matrixCaller{label: "api token of " + c.label, person: c.person, col: i, password: c.password,
			header: http.Header{"Authorization": {"Bearer " + secret}}})
	}

	n := 0
	unique := func(prefix string) string { n++; return prefix + "-" + strings.Repeat("x", n) }
	fixed := func(s string) func(*matrixCaller) string { return func(*matrixCaller) string { return s } }
	calls := map[string]matrixCall{
		"GET /api/v1/health":          {ok: 200},
		"GET /api/v1/sign-in-options": {ok: 200},
		"POST /api/v1/sign-in":        {body: fixed(`{"name":"signer","password":"` + signer + `"}`), ok: 200},
		// The fixture has bootstrapped, so every caller gets 401, and none gets the gate's 403.
		"POST /api/v1/bootstrap":               {body: fixed(`{"token":"` + bootstrapToken + `","name":"second","password":"` + signer + `"}`), ok: 401},
		"GET /api/v1/auth/{provider}/start":    {path: fixed("/api/v1/auth/dex1/start"), ok: 404},
		"GET /api/v1/auth/{provider}/callback": {path: fixed("/api/v1/auth/dex1/callback?state=s&code=c"), ok: 302},
		"GET /api/v1/providers":                {ok: 200},
		"GET /api/v1/me":                       {ok: 200},
		"GET /api/v1/bug-report":               {ok: 200},
		"POST /api/v1/sign-out":                {ok: 204},
		"PUT /api/v1/users/{name}/password": {
			path: func(c *matrixCaller) string {
				if c.person == "" {
					return "/api/v1/users/spare/password"
				}
				return "/api/v1/users/" + c.person + "/password"
			},
			body: func(c *matrixCaller) string {
				if c.person == "" {
					return `{"password":"` + rand.Text() + `"}`
				}
				return `{"password":"` + c.password + `","current_password":"` + c.password + `"}`
			},
			ok: 204,
		},
		"GET /api/v1/dashboards/osv":        {ok: 200},
		"GET /api/v1/dashboards/kev":        {ok: 200},
		"GET /api/v1/dashboards/blocks":     {ok: 200},
		"GET /api/v1/dashboards/fail-open":  {ok: 200},
		"GET /api/v1/dashboards/impact":     {ok: 200},
		"GET /api/v1/dashboards/exceptions": {ok: 200},
		"GET /api/v1/dashboards/cache":      {ok: 200},
		"GET /api/v1/me/tokens":             {ok: 200},
		"POST /api/v1/me/tokens":            {body: fixed(`{"purpose":"pull","repositories":["npm-a"]}`), ok: 201},
		"DELETE /api/v1/tokens/{id}": {
			path: func(c *matrixCaller) string {
				if c.person == "" {
					return "/api/v1/tokens/" + f.created("POST", "/api/v1/service-accounts/ci-a/tokens", `{"repositories":["npm-a"]}`)
				}
				return "/api/v1/tokens/" + f.ownToken(c.person)
			},
			ok: 204,
		},
		"GET /api/v1/repositories":  {ok: 200},
		"GET /api/v1/explain":       {path: fixed("/api/v1/explain?account=ci-a&package=lodash&version=1.0.0&repository=npm-a"), ok: 200},
		"POST /api/v1/audit/export": {path: fixed("/api/v1/audit/export?since=2026-10-01T00:00:00Z&until=2026-10-02T00:00:00Z"), ok: 200},
		"GET /api/v1/audit":         {ok: 200},
		// No event has the ID, so every caller that the gate lets through gets the route's 404.
		"GET /api/v1/requests/{id}": {path: fixed("/api/v1/requests/no-such-request"), ok: 404},
		"POST /api/v1/exceptions":   {body: func(*matrixCaller) string { return f.freshRequest() }, ok: 201},
		"GET /api/v1/pulled":        {ok: 200},
		"POST /api/v1/check":        {path: fixed("/api/v1/check?format=requirements&repository=pypi-a"), body: fixed("six==1.16.0\n"), ok: 200},
		"GET /api/v1/exceptions":    {ok: 200},
		// The caller's own exception, because a Developer reads only their own.
		"GET /api/v1/exceptions/{id}": {
			path: func(c *matrixCaller) string {
				return "/api/v1/exceptions/" + f.requested(cmp.Or(c.person, "requester"))
			},
			ok: 200,
		},
		"POST /api/v1/exceptions/{id}/approve": {
			path: func(*matrixCaller) string { return "/api/v1/exceptions/" + f.requested("requester") + "/approve" }, ok: 200,
		},
		"POST /api/v1/exceptions/{id}/deny": {
			path: func(*matrixCaller) string { return "/api/v1/exceptions/" + f.requested("requester") + "/deny" },
			body: fixed(`{"reason":"use another version"}`), ok: 200,
		},
		"POST /api/v1/exceptions/{id}/revoke": {
			path: func(*matrixCaller) string { return "/api/v1/exceptions/" + f.approved("requester") + "/revoke" }, ok: 200,
		},
		"GET /api/v1/rules":                       {ok: 200},
		"GET /api/v1/settings":                    {ok: 200},
		"GET /api/v1/repositories/{id}/anonymous": {path: fixed("/api/v1/repositories/npm-a/anonymous"), ok: 200},
		"POST /api/v1/rules/dry-run":              {body: fixed(`{"add":` + blockRule + `}`), ok: 200},
		"POST /api/v1/rules":                      {body: fixed(blockRule), ok: 201},
		"DELETE /api/v1/rules/{id}": {
			path: func(*matrixCaller) string { return "/api/v1/rules/" + f.created("POST", "/api/v1/rules", blockRule) },
			ok:   204,
		},
		"PUT /api/v1/settings":                    {body: fixed(defaultSettings), ok: 200},
		"PUT /api/v1/repositories/{id}/anonymous": {path: fixed("/api/v1/repositories/npm-a/anonymous"), body: fixed(`{"enabled":false}`), ok: 200},
		"POST /api/v1/service-accounts":           {body: func(*matrixCaller) string { return `{"name":"` + unique("sa") + `"}` }, ok: 201},
		"POST /api/v1/service-accounts/{name}/tokens": {
			path: fixed("/api/v1/service-accounts/ci-a/tokens"), body: fixed(`{"repositories":["npm-a"]}`), ok: 201,
		},
		"GET /api/v1/users": {ok: 200},
		"DELETE /api/v1/users/{name}": {path: func(c *matrixCaller) string {
			name := unique("delete")
			if c.col == 5 {
				f.person(name)
			}
			return "/api/v1/users/" + name
		}, ok: 204},
		"POST /api/v1/users":         {body: func(*matrixCaller) string { return `{"name":"` + unique("u") + `"}` }, ok: 201},
		"PATCH /api/v1/users/{name}": {path: fixed("/api/v1/users/spare"), body: fixed(`{"disabled":false}`), ok: 200},
		"GET /api/v1/local-sign-in":  {ok: 200},
		// all, because break_glass_only would refuse the sign-ins that follow.
		"PUT /api/v1/local-sign-in": {body: fixed(`{"mode":"all"}`), ok: 200},
	}

	_, registered := newMux(f.db, f.ids, nil, f.cache, nil, "", nil, readDeadline, dryRunDeadline, &kevFeed{})
	for _, p := range registered {
		if _, ok := decision4[p]; !ok {
			t.Errorf("%s is registered, and decision 4's table has no row for it", p)
		}
		if _, ok := permissions[p]; !ok {
			t.Errorf("%s is registered without an entry in permissions", p)
		}
		if _, ok := calls[p]; !ok {
			t.Errorf("%s is registered, and the matrix has no request for it", p)
		}
	}
	for p := range decision4 {
		if !slices.Contains(registered, p) {
			t.Errorf("decision 4's row %s names no registered route", p)
		}
	}
	for p := range permissions {
		if !slices.Contains(registered, p) {
			t.Errorf("permissions names %s, which is not registered", p)
		}
	}

	// sign-out and the password end a session, so they run last for each caller.
	last := map[string]int{"POST /api/v1/sign-out": 1, "PUT /api/v1/users/{name}/password": 2}
	routes := slices.Clone(registered)
	slices.SortFunc(routes, func(a, b string) int {
		if last[a] != last[b] {
			return last[a] - last[b]
		}
		return strings.Compare(a, b)
	})
	for _, p := range routes {
		row, call := decision4[p], calls[p]
		method, path, _ := strings.Cut(p, " ")
		if method != "GET" {
			cross := callers[1].header.Clone()
			cross.Set("Sec-Fetch-Site", "cross-site")
			resp, got := f.send(method, path, "{}", cross)
			if resp.StatusCode != http.StatusForbidden || got["error"] != "cross-origin request refused" {
				t.Errorf("cross-site %s: %d %v", p, resp.StatusCode, got)
			}
			if err := guarded(resp.Header); err != nil {
				t.Errorf("cross-site %s: %v", p, err)
			}
		}
		for _, c := range callers {
			if c.stale {
				c.header, c.stale = f.signIn(c.person, c.password, nil), false
			}
			if call.path != nil {
				path = call.path(c)
			}
			body := ""
			if call.body != nil {
				body = call.body(c)
			}
			want := http.StatusForbidden
			switch {
			case row == "open":
				want = call.ok
			case c.col < 0:
				want = http.StatusUnauthorized
			case strings.Fields(row)[c.col] == "yes":
				want = call.ok
			}
			resp, got := f.send(method, path, body, c.header)
			if resp.StatusCode != want {
				t.Errorf("%s as %s: %d %v, want %d", p, c.label, resp.StatusCode, got, want)
			}
			if err := guarded(resp.Header); err != nil {
				t.Errorf("%s as %s: %v", p, c.label, err)
			}
			if c.session && resp.StatusCode < 300 && last[p] > 0 {
				c.stale = true
			}
		}
	}
}

// TestRouteWithoutEntryRefusesEveryone removes GET /api/v1/me from the table. The admin token and
// every role then get 403, and a caller with no credential 401.
func TestRouteWithoutEntryRefusesEveryone(t *testing.T) {
	const route = "GET /api/v1/me"
	kept := permissions[route]
	delete(permissions, route)
	defer func() { permissions[route] = kept }()
	f := newFixture(t)
	session := f.signIn("alice", f.person("alice", "admin"), nil)
	for _, h := range []http.Header{{"Authorization": {"Bearer " + f.admin}}, session} {
		if resp, body := f.send("GET", "/api/v1/me", "", h); resp.StatusCode != http.StatusForbidden {
			t.Errorf("me with no table entry: %d %v, want 403", resp.StatusCode, body)
		}
	}
	if resp, _ := f.send("GET", "/api/v1/me", "", nil); resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("me with no table entry and no credential: %d, want 401", resp.StatusCode)
	}
}

// TestSettingsFieldGate: a Policy admin may change thresholds and nothing else, and an Admin may
// change every field.
func TestSettingsFieldGate(t *testing.T) {
	f := newFixture(t)
	policyAdmin := f.signIn("pat", f.person("pat", "policy_admin"), nil)
	admin := http.Header{"Authorization": {"Bearer " + f.admin}}
	settings := func() string {
		t.Helper()
		resp, body := f.send("GET", "/api/v1/settings", "", policyAdmin)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("GET settings: %d %v", resp.StatusCode, body)
		}
		return toString(body)
	}

	thresholds := strings.Replace(defaultSettings, `"block_at":"high"`, `"block_at":"medium"`, 1)
	if resp, body := f.send("PUT", "/api/v1/settings", thresholds, policyAdmin); resp.StatusCode != http.StatusOK {
		t.Fatalf("a Policy admin's threshold change: %d %v, want 200", resp.StatusCode, body)
	}
	want := settings()
	if !strings.Contains(want, `"block_at":"medium"`) {
		t.Fatalf("settings after the threshold change: %s", want)
	}
	for _, tc := range []struct{ field, from, to string }{
		{"failure_mode", `{"":"fail_open"}`, `{"":"fail_closed"}`},
		{"precedence", `"more_specific_target","narrower_scope"`, `"narrower_scope","more_specific_target"`},
		{"hard_block_classes", `["malware"]`, `[]`},
		{"report_only", `"report_only":{}`, `"report_only":{"npm-a":true}`},
		{"max_data_age", `"24h0m0s"`, `"48h0m0s"`},
	} {
		doc := strings.Replace(thresholds, tc.from, tc.to, 1)
		if doc == thresholds {
			t.Fatalf("%s: %q is not in the document", tc.field, tc.from)
		}
		resp, body := f.send("PUT", "/api/v1/settings", doc, policyAdmin)
		if msg, _ := body["error"].(string); resp.StatusCode != http.StatusForbidden || !strings.Contains(msg, "only an administrator") {
			t.Errorf("a Policy admin's %s change: %d %v, want 403", tc.field, resp.StatusCode, body)
		}
		if got := settings(); got != want {
			t.Errorf("a refused %s change left the settings %s, want %s", tc.field, got, want)
		}
		if resp, body := f.send("PUT", "/api/v1/settings", doc, admin); resp.StatusCode != http.StatusOK {
			t.Errorf("an Admin's %s change: %d %v, want 200", tc.field, resp.StatusCode, body)
		}
		if resp, body := f.send("PUT", "/api/v1/settings", thresholds, admin); resp.StatusCode != http.StatusOK {
			t.Fatalf("an Admin's reset: %d %v", resp.StatusCode, body)
		}
	}
}

// TestSettingsGeneration walks decision 4's race. A Policy admin reads the settings at generation
// 7, and an Admin then changes failure_mode, which makes generation 8. The Policy admin's
// threshold write with If-Match 7 gets 409. The same document with If-Match 8 gets 403, because
// it still holds generation 7's failure_mode. A retry that rereads generation 8 gets 200, and
// failure_mode keeps the Admin's value throughout.
func TestSettingsGeneration(t *testing.T) {
	f := newFixture(t)
	policyAdmin := f.signIn("pat", f.person("pat", "policy_admin"), nil)
	admin := http.Header{"Authorization": {"Bearer " + f.admin}}
	for range 7 {
		if resp, body := f.send("PUT", "/api/v1/settings", defaultSettings, admin); resp.StatusCode != http.StatusOK {
			t.Fatalf("PUT settings: %d %v", resp.StatusCode, body)
		}
	}
	read := func() (string, string) {
		t.Helper()
		resp, body := f.send("GET", "/api/v1/settings", "", policyAdmin)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("GET settings: %d %v", resp.StatusCode, body)
		}
		return resp.Header.Get("ETag"), toString(body)
	}
	put := func(doc, ifMatch string) (int, map[string]any) {
		t.Helper()
		h := http.Header{"Cookie": policyAdmin["Cookie"], "If-Match": {ifMatch}}
		resp, body := f.send("PUT", "/api/v1/settings", doc, h)
		return resp.StatusCode, body
	}
	failureMode := func() string {
		t.Helper()
		_, doc := read()
		return doc[strings.Index(doc, `"failure_mode"`):][:len(`"failure_mode":{"":"fail_closed"}`)]
	}

	tag, doc7 := read()
	if tag != `"7"` {
		t.Fatalf("ETag at generation 7: %q", tag)
	}
	closed := strings.Replace(defaultSettings, `"fail_open"`, `"fail_closed"`, 1)
	if resp, body := f.send("PUT", "/api/v1/settings", closed, admin); resp.StatusCode != http.StatusOK {
		t.Fatalf("an Admin's failure_mode change: %d %v", resp.StatusCode, body)
	}
	events := f.count(`SELECT count(*) FROM audit_event WHERE kind = 'settings_changed'`)
	mine := strings.Replace(doc7, `"block_at":"high"`, `"block_at":"medium"`, 1)
	if status, body := put(mine, `"7"`); status != http.StatusConflict {
		t.Errorf("a threshold write with If-Match 7 at generation 8: %d %v, want 409", status, body)
	}
	if got := failureMode(); got != `"failure_mode":{"":"fail_closed"}` {
		t.Errorf("after the stale write, %s; want the Admin's fail_closed", got)
	}
	if status, body := put(mine, `"8"`); status != http.StatusForbidden {
		t.Errorf("generation 7's document with If-Match 8: %d %v, want 403", status, body)
	}
	for _, malformed := range []string{"8", "*", `W/"8"`, `"8", "9"`} {
		if status, body := put(mine, malformed); status != http.StatusConflict {
			t.Errorf("If-Match %s: %d %v, want 409", malformed, status, body)
		}
	}
	if n := f.count(`SELECT count(*) FROM audit_event WHERE kind = 'settings_changed'`); n != events {
		t.Errorf("the refused writes recorded %d settings_changed events", n-events)
	}

	tag, doc8 := read()
	if tag != `"8"` {
		t.Fatalf("ETag after the Admin's change: %q, want \"8\"", tag)
	}
	if status, body := put(strings.Replace(doc8, `"block_at":"high"`, `"block_at":"medium"`, 1), tag); status != http.StatusOK {
		t.Errorf("the retry at generation 8: %d %v, want 200", status, body)
	}
	tag, doc9 := read()
	if tag != `"9"` || !strings.Contains(doc9, `"block_at":"medium"`) || failureMode() != `"failure_mode":{"":"fail_closed"}` {
		t.Errorf("after the retry: ETag %s, settings %s; want generation 9 with medium and fail_closed", tag, doc9)
	}
}

// TestBlockHardRules: only an Admin adds or deletes a block_hard rule. A Policy admin adds and
// deletes other rules.
func TestBlockHardRules(t *testing.T) {
	f := newFixture(t)
	policyAdmin := f.signIn("pat", f.person("pat", "policy_admin"), nil)
	hard := strings.Replace(blockRule, `"block"`, `"block_hard"`, 1)
	rules := func() int {
		t.Helper()
		status, _, body := f.call("GET", "/api/v1/rules", "", "")
		if status != http.StatusOK {
			t.Fatalf("GET rules: %d %v", status, body)
		}
		return len(body["rules"].([]any))
	}

	if resp, body := f.send("POST", "/api/v1/rules", hard, policyAdmin); resp.StatusCode != http.StatusForbidden {
		t.Errorf("a Policy admin's block_hard rule: %d %v, want 403", resp.StatusCode, body)
	}
	if n := rules(); n != 0 {
		t.Errorf("the refused rule left %d rules", n)
	}
	id := f.created("POST", "/api/v1/rules", hard)
	if resp, body := f.send("DELETE", "/api/v1/rules/"+id, "", policyAdmin); resp.StatusCode != http.StatusForbidden {
		t.Errorf("a Policy admin's DELETE of a block_hard rule: %d %v, want 403", resp.StatusCode, body)
	}
	if n := rules(); n != 1 {
		t.Errorf("after the refused delete, %d rules; want the block_hard rule", n)
	}
	resp, body := f.send("POST", "/api/v1/rules", blockRule, policyAdmin)
	block, _ := body["id"].(string)
	if resp.StatusCode != http.StatusCreated || body["author"] != "pat" {
		t.Fatalf("a Policy admin's block rule: %d %v, want 201 by pat", resp.StatusCode, body)
	}
	if resp, body := f.send("DELETE", "/api/v1/rules/"+block, "", policyAdmin); resp.StatusCode != http.StatusNoContent {
		t.Errorf("a Policy admin's DELETE of a block rule: %d %v, want 204", resp.StatusCode, body)
	}
	if resp, body := f.send("DELETE", "/api/v1/rules/no-such-rule", "", policyAdmin); resp.StatusCode != http.StatusNotFound {
		t.Errorf("a Policy admin's DELETE of an unknown rule: %d %v, want 404", resp.StatusCode, body)
	}
	if status, _, body := f.call("DELETE", "/api/v1/rules/"+id, "", ""); status != http.StatusNoContent {
		t.Errorf("an Admin's DELETE of the block_hard rule: %d %v, want 204", status, body)
	}
}

// TestRevokeOwnTokensOnly: a Developer revokes their own token, and another account's token gets
// 404 and keeps working.
func TestRevokeOwnTokensOnly(t *testing.T) {
	f := newFixture(t)
	f.accounts("ci-a")
	f.person("erin", "developer")
	developer := f.signIn("dave", f.person("dave", "developer"), nil)
	status, _, body := f.call("POST", "/api/v1/service-accounts/ci-a/tokens", `{"repositories":["npm-a"]}`, "")
	service, _ := body["id"].(string)
	if status != http.StatusCreated {
		t.Fatalf("create token: %d %v", status, body)
	}
	for _, id := range []string{service, f.ownToken("erin")} {
		if resp, body := f.send("DELETE", "/api/v1/tokens/"+id, "", developer); resp.StatusCode != http.StatusNotFound {
			t.Errorf("a Developer's DELETE of another account's token: %d %v, want 404", resp.StatusCode, body)
		}
	}
	if n := f.count(`SELECT count(*) FROM identity_token WHERE revoked_at IS NOT NULL`); n != 0 {
		t.Errorf("the refused revocations revoked %d tokens", n)
	}
	if resp, body := f.send("DELETE", "/api/v1/tokens/"+f.ownToken("dave"), "", developer); resp.StatusCode != http.StatusNoContent {
		t.Errorf("a Developer's DELETE of their own token: %d %v, want 204", resp.StatusCode, body)
	}
}

// TestExplainOwnAccount: a Developer's explain answers for their own account, whatever account
// and group= say. A Security analyst's answers for the account and groups named.
func TestExplainOwnAccount(t *testing.T) {
	f := newFixture(t)
	f.person("erin")
	developer := f.signIn("dave", f.person("dave", "developer"), nil)
	analyst := f.signIn("sam", f.person("sam", "security_analyst"), nil)
	scoped := func(pkg, kind, id string) string {
		return f.created("POST", "/api/v1/rules", `{"target":{"ecosystem":"npm","name":{"kind":"exact","value":"`+pkg+`"},`+
			`"versions":{"all":true}},"scope":{"kind":"`+kind+`","id":"`+id+`"},"action":"block"}`)
	}
	daves, groups := scoped("lodash", "consumer", "dave"), scoped("left-pad", "group", "g")
	for _, tc := range []struct {
		who    string
		header http.Header
		query  string
		want   string
	}{
		{"developer for erin", developer, "account=erin&package=lodash", "block " + daves},
		{"developer for nobody named", developer, "package=lodash", "block " + daves},
		{"developer for an unknown account", developer, "account=nobody&package=lodash", "block " + daves},
		{"developer with group g", developer, "account=dave&package=left-pad&group=g", "allow null"},
		{"analyst for erin", analyst, "account=erin&package=lodash", "allow null"},
		{"analyst for dave", analyst, "account=dave&package=lodash", "block " + daves},
		{"analyst for erin with group g", analyst, "account=erin&package=left-pad&group=g", "block " + groups},
	} {
		resp, body := f.send("GET", "/api/v1/explain?repository=npm-a&version=1.0.0&"+tc.query, "", tc.header)
		ds, _ := body["decisions"].([]any)
		if resp.StatusCode != http.StatusOK || len(ds) != 1 {
			t.Errorf("%s: %d %v", tc.who, resp.StatusCode, body)
			continue
		}
		d := ds[0].(map[string]any)
		if got := toString(d["effect"]) + " " + toString(d["rule"]); got != tc.want {
			t.Errorf("%s: %s, want %s", tc.who, got, tc.want)
		}
	}
	resp, body := f.send("GET", "/api/v1/explain?repository=npm-a&version=1.0.0&package=lodash&account=nobody", "", analyst)
	if msg, _ := body["error"].(string); resp.StatusCode != http.StatusNotFound || msg != `account "nobody" not found` {
		t.Errorf("explain for an account that does not exist: %d %v, want 404", resp.StatusCode, body)
	}
}

// TestExplainStoredGroups: explain for a person decides with the groups stored at their last
// provider sign-in, with no group= in the query.
func TestExplainStoredGroups(t *testing.T) {
	f := newFixture(t)
	f.person("bob")
	err := f.db.Write(context.Background(), func(tx store.Tx) error {
		if _, err := tx.Exec(`INSERT INTO identity_account (id, kind, created_at) VALUES ('dex1:alice', 'user', 0)`); err != nil {
			return err
		}
		_, err := tx.Exec(`INSERT INTO identity_provider_link (issuer, subject, account_id, signed_in_at, groups, claim_roles)
			VALUES ('http://127.0.0.1:5556/dex', 'alice-sub', 'dex1:alice', 0, '["dex1:devs"]', '[]')`)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	id := f.created("POST", "/api/v1/rules", `{"target":{"ecosystem":"npm","name":{"kind":"exact","value":"lodash"},`+
		`"versions":{"all":true}},"scope":{"kind":"group","id":"dex1:devs"},"action":"block"}`)
	for _, tc := range []struct{ account, want string }{
		{"dex1:alice", "effect=block rule=" + id},
		{"bob", "effect=allow rule=null"},
	} {
		if got := get(f.explain("account="+tc.account+"&package=lodash&version=1.0.0&repository=npm-a"), "effect", "rule"); got != tc.want {
			t.Errorf("explain for %s: %s, want %s", tc.account, got, tc.want)
		}
	}
}

func TestRepositories(t *testing.T) {
	f := newFixture(t)
	developer := f.signIn("dave", f.person("dave", "developer"), nil)
	resp, body := f.send("GET", "/api/v1/repositories", "", developer)
	const want = `[{"ecosystem":"maven","id":"maven-a"},{"ecosystem":"npm","id":"npm-a"},{"ecosystem":"npm","id":"npm-b"},{"ecosystem":"pypi","id":"pypi-a"}]`
	if resp.StatusCode != 200 || body["gateway_url"] != "https://packages.example" || toString(body["repositories"]) != want {
		t.Errorf("repositories: %d %v", resp.StatusCode, body)
	}
}

func TestExplainOnlyDecidingReasons(t *testing.T) {
	f := newFixture(t)
	developer := f.signIn("dave", f.person("dave", "developer"), nil)
	f.person("erin", "developer")
	rule := func(name, scope, reason string) string {
		return f.created("POST", "/api/v1/rules", `{"target":{"ecosystem":"npm","name":{"kind":"exact","value":"`+name+`"},"versions":{"all":true}},"scope":`+scope+`,"action":"block","reason":"`+reason+`"}`)
	}
	rule("lodash", `{"kind":"everyone"}`, "losing reason")
	rule("lodash", `{"kind":"consumer","id":"erin"}`, "another consumer")
	rule("left-pad", `{"kind":"everyone"}`, "another package")
	winner := rule("lodash", `{"kind":"consumer","id":"dave"}`, "restricted dependency")
	for _, tc := range []struct{ name, want string }{
		{"lodash", `{"` + winner + `":"restricted dependency"}`},
		{"react", `{}`},
	} {
		resp, body := f.send("GET", "/api/v1/explain?repository=npm-a&version=1.0.0&version=2.0.0&account=erin&package="+tc.name, "", developer)
		if resp.StatusCode != 200 || toString(body["rules"]) != tc.want {
			t.Errorf("%s: %d %v, want only %s", tc.name, resp.StatusCode, body, tc.want)
		}
	}
}

// guarded reports an answer's headers that let a browser sniff its type or a cache keep it.
func guarded(h http.Header) error {
	if got := h.Values("X-Content-Type-Options"); len(got) != 1 || got[0] != "nosniff" {
		return fmt.Errorf("X-Content-Type-Options %q, want nosniff", got)
	}
	if got := h.Values("Cache-Control"); len(got) != 1 || got[0] != "no-store" {
		return fmt.Errorf("Cache-Control %q, want no-store", got)
	}
	return nil
}
