// SPDX-License-Identifier: AGPL-3.0-or-later

package api

import (
	"context"
	"fmt"
	"net/http"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/OttawaCloudConsulting/decant-server/internal/core"
	"github.com/OttawaCloudConsulting/decant-server/internal/identity"
)

// TestPersonalTokenRoutes: a Developer creates a pull token and an api token for themselves,
// lists them without secrets, and revokes one. The pull token identifies them to the gateway.
// Each change records the Developer as both actor and account.
func TestPersonalTokenRoutes(t *testing.T) {
	f := newFixture(t)
	dev := f.signIn("dave", f.person("dave", "developer"), nil)

	resp, body := f.send("POST", "/api/v1/me/tokens", `{"purpose":"pull","repositories":["npm-b","npm-a","npm-b"]}`, dev)
	pullID, _ := body["id"].(string)
	pullSecret, _ := body["secret"].(string)
	if resp.StatusCode != http.StatusCreated || pullID == "" || !strings.HasPrefix(pullSecret, "decant_") || body["account"] != "dave" ||
		body["purpose"] != "pull" || fmt.Sprint(body["repositories"]) != "[npm-a npm-b]" {
		t.Fatalf("create a pull token: %d %v", resp.StatusCode, body)
	}
	created, _ := time.Parse(time.RFC3339Nano, toString(body["created_at"]))
	expires, _ := time.Parse(time.RFC3339Nano, toString(body["expires_at"]))
	if got := expires.Sub(created); got != 90*24*time.Hour {
		t.Errorf("a token with no expires_at lasts %v, want 90 days", got)
	}

	week := time.Now().Add(7 * 24 * time.Hour).UTC().Truncate(time.Second)
	resp, body = f.send("POST", "/api/v1/me/tokens", `{"purpose":"api","expires_at":"`+week.Format(time.RFC3339)+`"}`, dev)
	apiID, _ := body["id"].(string)
	if resp.StatusCode != http.StatusCreated || body["purpose"] != "api" || fmt.Sprint(body["repositories"]) != "[]" ||
		toString(body["expires_at"]) != week.Format(time.RFC3339) {
		t.Fatalf("create an api token: %d %v", resp.StatusCode, body)
	}

	c, err := f.ids.Identify(context.Background(), core.PresentedCredential{Scheme: "bearer", Secret: pullSecret},
		netip.MustParseAddrPort("192.0.2.7:1"), nil, "npm-b")
	if err != nil || c.ID != "dave" || c.Kind != core.ConsumerUser || c.Credential != core.CredentialID(pullID) {
		t.Errorf("Identify with dave's pull token = %+v, %v; want the user consumer dave", c, err)
	}

	if resp, body := f.send("DELETE", "/api/v1/tokens/"+apiID, "", dev); resp.StatusCode != http.StatusNoContent {
		t.Fatalf("revoke the api token: %d %v", resp.StatusCode, body)
	}
	resp, body = f.send("GET", "/api/v1/me/tokens", "", dev)
	tokens, _ := body["tokens"].([]any)
	if resp.StatusCode != http.StatusOK || len(tokens) != 2 {
		t.Fatalf("list: %d %v, want dave's two tokens", resp.StatusCode, body)
	}
	for i, want := range []struct {
		id      string
		revoked bool
	}{{pullID, false}, {apiID, true}} {
		tok := tokens[i].(map[string]any)
		_, secret := tok["secret"]
		_, revoked := tok["revoked_at"]
		if tok["id"] != want.id || secret || revoked != want.revoked || tok["expires_at"] == nil {
			t.Errorf("listed token %d = %v, want %s, no secret, revoked %v", i, tok, want.id, want.revoked)
		}
	}
	if n := f.count(`SELECT count(*) FROM audit_event WHERE kind = 'token_changed' AND actor = 'dave' AND detail ->> 'account' = 'dave'`); n != 3 {
		t.Errorf("%d token_changed events with dave as actor and account, want 3: two created, one revoked", n)
	}
	if n := f.count(`SELECT count(*) FROM audit_event WHERE kind = 'token_changed' AND detail ->> 'action' = 'created'
		AND detail ->> 'purpose' IS NOT NULL AND detail ->> 'expires_at' IS NOT NULL AND detail ->> 'account' = 'dave'`); n != 2 {
		t.Errorf("%d created events with a purpose and an expiry, want 2", n)
	}

	before := f.count(`SELECT (SELECT count(*) FROM identity_token) + (SELECT count(*) FROM audit_event)`)
	for _, tc := range []struct {
		name, body string
		header     http.Header
		status     int
		error      string
	}{
		{"no purpose", `{"repositories":["npm-a"]}`, dev, 400, `purpose "" is not pull or api`},
		{"unknown purpose", `{"purpose":"admin"}`, dev, 400, `purpose "admin" is not pull or api`},
		{"pull without repositories", `{"purpose":"pull"}`, dev, 400, "at least one repository"},
		{"unknown repository", `{"purpose":"pull","repositories":["npm-z"]}`, dev, 400, `repository "npm-z" is not configured`},
		{"api with repositories", `{"purpose":"api","repositories":["npm-a"]}`, dev, 400, "an api token takes no repositories"},
		{"expiry in the past", `{"purpose":"api","expires_at":"2020-01-01T00:00:00Z"}`, dev, 400, "expires_at must be in the future"},
		{"expiry past a year", `{"purpose":"api","expires_at":"` + time.Now().Add(366*24*time.Hour).Format(time.RFC3339) + `"}`, dev, 400, "lasts at most 365 days"},
		{"expiry not a time", `{"purpose":"api","expires_at":"soon"}`, dev, 400, "invalid request body"},
		{"another account", `{"purpose":"api","account":"erin"}`, dev, 400, `unknown field "account"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			resp, body := f.send("POST", "/api/v1/me/tokens", tc.body, tc.header)
			if msg, _ := body["error"].(string); resp.StatusCode != tc.status || !strings.Contains(msg, tc.error) {
				t.Errorf("%d %q, want %d and an error containing %q", resp.StatusCode, msg, tc.status, tc.error)
			}
		})
	}
	if n := f.count(`SELECT (SELECT count(*) FROM identity_token) + (SELECT count(*) FROM audit_event)`); n != before {
		t.Errorf("refused creations added %d tokens and events", n-before)
	}
}

// TestAPITokenActsAsOwner: a person's api token reaches the routes that their roles allow at
// each request, and their pull token gets 401. After an Admin removes their role, the same api
// token gets 403.
func TestAPITokenActsAsOwner(t *testing.T) {
	f := newFixture(t)
	f.person("dave", "developer")
	_, apiSecret := f.personalToken("dave", identity.PurposeAPI)
	_, pullSecret := f.personalToken("dave", identity.PurposePull)
	byAPI := http.Header{"Authorization": {"Bearer " + apiSecret}}
	roles := func(rs string) {
		t.Helper()
		if status, _, body := f.call("PATCH", "/api/v1/users/dave", `{"roles":[`+rs+`]}`, ""); status != http.StatusOK {
			t.Fatalf("set dave's roles to %s: %d %v", rs, status, body)
		}
	}

	resp, body := f.send("GET", "/api/v1/me", "", byAPI)
	if resp.StatusCode != http.StatusOK || body["name"] != "dave" || fmt.Sprint(body["roles"]) != "[developer]" {
		t.Errorf("me with dave's api token: %d %v, want dave, a developer", resp.StatusCode, body)
	}
	if resp, body := f.send("POST", "/api/v1/me/tokens", `{"purpose":"pull","repositories":["npm-a"]}`, byAPI); resp.StatusCode != http.StatusCreated {
		t.Errorf("a developer's api token creates a token: %d %v, want 201", resp.StatusCode, body)
	}
	if n := f.count(`SELECT count(*) FROM audit_event WHERE kind = 'token_changed' AND actor = 'dave' AND source = '127.0.0.1'`); n != 1 {
		t.Errorf("%d token_changed events by dave from 127.0.0.1, want 1", n)
	}
	if resp, body := f.send("GET", "/api/v1/rules", "", byAPI); resp.StatusCode != http.StatusForbidden {
		t.Errorf("a developer's api token reads rules: %d %v, want 403", resp.StatusCode, body)
	}
	roles(`"developer","security_analyst"`)
	if resp, body := f.send("GET", "/api/v1/rules", "", byAPI); resp.StatusCode != http.StatusOK {
		t.Errorf("a security analyst's api token reads rules: %d %v, want 200", resp.StatusCode, body)
	}
	resp, body = f.send("GET", "/api/v1/me", "", http.Header{"Authorization": {"Bearer " + pullSecret}})
	if resp.StatusCode != http.StatusUnauthorized || resp.Header.Get("WWW-Authenticate") == "" {
		t.Errorf("me with dave's pull token: %d %v, want 401 with a challenge", resp.StatusCode, body)
	}
	roles(``)
	if resp, body := f.send("GET", "/api/v1/me/tokens", "", byAPI); resp.StatusCode != http.StatusForbidden {
		t.Errorf("the api token after dave lost his roles: %d %v, want 403", resp.StatusCode, body)
	}
}
