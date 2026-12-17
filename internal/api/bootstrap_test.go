// SPDX-License-Identifier: AGPL-3.0-or-later

package api

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net/http"
	"strings"
	"testing"
)

// TestBootstrapRoute: the fixture's bootstrap closed the route, so the right token gets 401.
// Once reopened, it creates one local Admin with the client's address on its event, and then
// gets 401 again.
func TestBootstrapRoute(t *testing.T) {
	f := newFixture(t)
	password := rand.Text()
	body := func(token, name string) string {
		return `{"token":"` + token + `","name":"` + name + `","password":"` + password + `"}`
	}
	if resp, got := f.send("POST", "/api/v1/bootstrap", body(bootstrapToken, "second"), nil); resp.StatusCode != http.StatusUnauthorized ||
		resp.Header.Get("WWW-Authenticate") == "" {
		t.Errorf("bootstrap after the fixture's: %d %v, want 401 with a challenge", resp.StatusCode, got)
	}
	if _, err := f.ids.ReopenBootstrap(context.Background()); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, body string
		status     int
		error      string
	}{
		{"wrong token", body("x"+bootstrapToken[1:], "second"), 401, "the bootstrap token is wrong, or bootstrap is done"},
		{"reserved name", body(bootstrapToken, "admin"), 400, `"admin" is reserved`},
		{"existing name", body(bootstrapToken, adminName), 409, `person "root" already exists`},
		{"short password", `{"token":"` + bootstrapToken + `","name":"second","password":"short"}`, 400, "at least 15 characters"},
		{"unknown field", `{"token":"` + bootstrapToken + `","name":"second","password":"` + password + `","roles":["admin"]}`, 400, `unknown field "roles"`},
	} {
		if resp, got := f.send("POST", "/api/v1/bootstrap", tc.body, nil); resp.StatusCode != tc.status || !strings.Contains(fmt.Sprint(got["error"]), tc.error) {
			t.Errorf("%s: %d %v, want %d and an error containing %q", tc.name, resp.StatusCode, got, tc.status, tc.error)
		}
	}
	resp, got := f.send("POST", "/api/v1/bootstrap", body(bootstrapToken, "second"), nil)
	if resp.StatusCode != http.StatusCreated || got["name"] != "second" || fmt.Sprint(got["roles"]) != "[admin]" || got["break_glass"] != false {
		t.Fatalf("bootstrap after reopening: %d %v", resp.StatusCode, got)
	}
	if n := f.count(`SELECT count(*) FROM audit_event WHERE kind = 'bootstrap_completed' AND actor = 'second' AND source = '127.0.0.1'`); n != 1 {
		t.Errorf("%d bootstrap_completed events by second from 127.0.0.1, want 1", n)
	}
	if resp, got := f.send("POST", "/api/v1/bootstrap", body(bootstrapToken, "third"), nil); resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("a second bootstrap: %d %v, want 401", resp.StatusCode, got)
	}
	f.signIn("second", password, nil)
}

// TestAdminTokenGone: a bearer token shaped like the admin token that serve.sh made, 64 hex
// characters, gets 401 on every route that it reached.
func TestAdminTokenGone(t *testing.T) {
	f := newFixture(t)
	b := make([]byte, 32)
	rand.Read(b)
	old := http.Header{"Authorization": {"Bearer " + hex.EncodeToString(b)}}
	for _, route := range []string{"GET /api/v1/me", "GET /api/v1/settings", "GET /api/v1/users", "POST /api/v1/service-accounts"} {
		method, path, _ := strings.Cut(route, " ")
		if resp, got := f.send(method, path, `{"name":"ci-x"}`, old); resp.StatusCode != http.StatusUnauthorized ||
			got["error"] != "a session or a valid api token is required" {
			t.Errorf("%s with an admin-token-shaped bearer: %d %v, want 401", route, resp.StatusCode, got)
		}
	}
}

// TestLocalSignInRoutes: an Admin marks a local Admin as break-glass and turns local sign-in to
// break_glass_only. Then the break-glass Admin signs in, and another Admin gets 403 with the
// switch's message. The last local Admin and the last break-glass Admin cannot be removed.
func TestLocalSignInRoutes(t *testing.T) {
	f := newFixture(t)
	glass := f.person("glass", "admin")
	other := f.person("other", "admin")
	call := func(method, path, body string, want int) map[string]any {
		t.Helper()
		status, _, got := f.call(method, path, body, "")
		if status != want {
			t.Errorf("%s %s %s: %d %v, want %d", method, path, body, status, got, want)
		}
		return got
	}

	if got := call("GET", "/api/v1/local-sign-in", "", 200); got["mode"] != "all" {
		t.Errorf("the switch starts at %v, want all", got)
	}
	if got := call("PUT", "/api/v1/local-sign-in", `{"mode":"break_glass_only"}`, 400); !strings.Contains(fmt.Sprint(got["error"]), "no enabled local Admin with a password is break-glass") {
		t.Errorf("break_glass_only with no break-glass Admin: %v", got)
	}
	call("PUT", "/api/v1/local-sign-in", `{"mode":"nobody"}`, 400)
	if got := call("PATCH", "/api/v1/users/glass", `{"break_glass":true}`, 200); got["break_glass"] != true {
		t.Errorf("PATCH break_glass: %v", got)
	}
	if got := call("PUT", "/api/v1/local-sign-in", `{"mode":"break_glass_only"}`, 200); got["mode"] != "break_glass_only" {
		t.Errorf("PUT break_glass_only: %v", got)
	}
	session := f.signIn("glass", glass, nil)
	resp, got := f.send("POST", "/api/v1/sign-in", `{"name":"other","password":"`+other+`"}`, nil)
	if resp.StatusCode != http.StatusForbidden || !strings.Contains(fmt.Sprint(got["error"]), "local sign-in is limited to break-glass accounts") {
		t.Errorf("another Admin under break_glass_only: %d %v, want 403 with the switch's message", resp.StatusCode, got)
	}

	if got := call("PATCH", "/api/v1/users/glass", `{"break_glass":false}`, 400); !strings.Contains(fmt.Sprint(got["error"]), "last enabled break-glass Admin") {
		t.Errorf("clearing the last break-glass Admin: %v", got)
	}
	call("PATCH", "/api/v1/users/other", `{"disabled":true}`, 200)
	call("PATCH", "/api/v1/users/"+adminName, `{"disabled":true}`, 200)
	// root is disabled, so glass, the last local Admin, goes on with their session.
	for _, tc := range []struct{ body, error string }{
		{`{"roles":[]}`, "only a local Admin may be break-glass"},
		{`{"roles":[],"break_glass":false}`, "last enabled local Admin"},
		{`{"disabled":true}`, "last enabled local Admin"},
	} {
		if resp, got := f.send("PATCH", "/api/v1/users/glass", tc.body, session); resp.StatusCode != http.StatusBadRequest ||
			!strings.Contains(fmt.Sprint(got["error"]), tc.error) {
			t.Errorf("PATCH glass %s: %d %v, want 400 containing %q", tc.body, resp.StatusCode, got, tc.error)
		}
	}
	if n := f.count(`SELECT count(*) FROM audit_event WHERE kind IN ('break_glass_changed', 'local_sign_in_changed') AND actor = 'root' AND source = '127.0.0.1'`); n != 2 {
		t.Errorf("%d break_glass_changed and local_sign_in_changed events by root from 127.0.0.1, want 2", n)
	}
}
