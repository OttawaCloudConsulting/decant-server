// SPDX-License-Identifier: AGPL-3.0-or-later

package api

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"io"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"testing"

	"github.com/OttawaCloudConsulting/decant-server/internal/store"
)

// send sends body with the given headers, and no Authorization header unless they set one. It
// decodes a JSON answer into a map.
func (f *fixture) send(method, path, body string, header http.Header) (*http.Response, map[string]any) {
	f.t.Helper()
	req, err := http.NewRequest(method, f.srv.URL+path, strings.NewReader(body))
	if err != nil {
		f.t.Fatal(err)
	}
	for k, vs := range header {
		req.Header[k] = vs
	}
	client := http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Do(req)
	if err != nil {
		f.t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		f.t.Fatal(err)
	}
	var m map[string]any
	if len(raw) > 0 && resp.StatusCode != http.StatusFound {
		if err := json.Unmarshal(raw, &m); err != nil {
			f.t.Fatalf("%s %s: body %q is not a JSON object: %v", method, path, raw, err)
		}
	}
	return resp, m
}

// person creates the person name with the admin token and sets a random password, which it
// returns.
func (f *fixture) person(name string, roles ...string) string {
	f.t.Helper()
	if status, _, body := f.call("POST", "/api/v1/users", `{"name":"`+name+`"}`, ""); status != http.StatusCreated {
		f.t.Fatalf("create %s: %d %v", name, status, body)
	}
	if len(roles) > 0 {
		b, _ := json.Marshal(map[string]any{"roles": roles})
		if status, _, body := f.call("PATCH", "/api/v1/users/"+name, string(b), ""); status != http.StatusOK {
			f.t.Fatalf("grant %s: %d %v", name, status, body)
		}
	}
	password := rand.Text()
	if status, _, body := f.call("PUT", "/api/v1/users/"+name+"/password", `{"password":"`+password+`"}`, ""); status != http.StatusNoContent {
		f.t.Fatalf("set the password of %s: %d %v", name, status, body)
	}
	return password
}

// signIn signs name in and returns the session cookie as a Cookie header.
func (f *fixture) signIn(name, password string, header http.Header) http.Header {
	f.t.Helper()
	resp, body := f.send("POST", "/api/v1/sign-in", `{"name":"`+name+`","password":"`+password+`"}`, header)
	if resp.StatusCode != http.StatusOK {
		f.t.Fatalf("sign in %s: %d %v", name, resp.StatusCode, body)
	}
	for _, c := range resp.Cookies() {
		if c.Name == sessionCookie {
			return http.Header{"Cookie": {c.Name + "=" + c.Value}}
		}
	}
	f.t.Fatalf("sign in %s: no %s cookie in %v", name, sessionCookie, resp.Header["Set-Cookie"])
	return nil
}

// sources returns "kind source" for each event of kind, oldest first.
func (f *fixture) sources(kind string) []string {
	f.t.Helper()
	var out []string
	err := f.db.Read(context.Background(), func(tx store.Tx) error {
		rows, err := tx.Query(`SELECT source, detail FROM audit_event WHERE kind = ? ORDER BY id`, kind)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var source, detail string
			if err := rows.Scan(&source, &detail); err != nil {
				return err
			}
			out = append(out, source+" "+detail)
		}
		return rows.Err()
	})
	if err != nil {
		f.t.Fatal(err)
	}
	return out
}

func TestSignInSessionAndSignOut(t *testing.T) {
	f := newFixture(t)
	password := f.person("alice", "developer")

	resp, body := f.send("POST", "/api/v1/sign-in", `{"name":"alice","password":"`+password+`"}`, nil)
	if resp.StatusCode != http.StatusOK || body["name"] != "alice" || len(body["roles"].([]any)) != 1 {
		t.Fatalf("sign in: %d %v", resp.StatusCode, body)
	}
	cookie := resp.Header.Get("Set-Cookie")
	for _, attr := range []string{sessionCookie + "=", "Path=/", "Max-Age=43200", "HttpOnly", "Secure", "SameSite=Lax"} {
		if !strings.Contains(cookie, attr) {
			t.Errorf("Set-Cookie %q lacks %s", cookie, attr)
		}
	}
	session := http.Header{"Cookie": {strings.Split(cookie, ";")[0]}}

	if resp, body := f.send("GET", "/api/v1/me", "", session); resp.StatusCode != http.StatusOK || body["name"] != "alice" || body["roles"].([]any)[0] != "developer" {
		t.Errorf("me with the session: %d %v", resp.StatusCode, body)
	}
	if status, _, body := f.call("GET", "/api/v1/me", "", ""); status != http.StatusOK || body["name"] != "root" || body["roles"].([]any)[0] != "admin" {
		t.Errorf("me with the admin token: %d %v", status, body)
	}
	if resp, _ := f.send("GET", "/api/v1/users", "", session); resp.StatusCode != http.StatusForbidden {
		t.Errorf("an admin route with a developer's session: %d, want 403", resp.StatusCode)
	}
	if resp, _ := f.send("GET", "/api/v1/me", "", http.Header{"Cookie": {sessionCookie + "=" + rand.Text()}}); resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("me with an unknown session: %d, want 401", resp.StatusCode)
	}
	if resp, _ := f.send("GET", "/api/v1/me", "", nil); resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("me with nothing: %d, want 401", resp.StatusCode)
	}

	resp, _ = f.send("POST", "/api/v1/sign-out", "", session)
	if resp.StatusCode != http.StatusNoContent || !strings.Contains(resp.Header.Get("Set-Cookie"), "Max-Age=0") {
		t.Errorf("sign out: %d, Set-Cookie %q; want 204 and the cookie cleared", resp.StatusCode, resp.Header.Get("Set-Cookie"))
	}
	if resp, _ := f.send("GET", "/api/v1/me", "", session); resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("me after sign-out: %d, want 401", resp.StatusCode)
	}

	resp, body = f.send("POST", "/api/v1/sign-in", `{"name":"alice","password":"`+password+`x"}`, nil)
	if resp.StatusCode != http.StatusUnauthorized || resp.Header.Get("Set-Cookie") != "" {
		t.Errorf("a wrong password: %d %v, want 401 with no cookie", resp.StatusCode, body)
	}
	if got := f.sources("sign_in_failed"); len(got) != 1 {
		t.Errorf("sign_in_failed events %q, want 1", got)
	}
}

// TestSignInFlood sends 21 wrong passwords for alice from one address. Each gets 401 until the
// source limit, the fifth locks alice, and the 21st gets 429 with Retry-After.
func TestSignInFlood(t *testing.T) {
	f := newFixture(t)
	f.person("alice")
	for i := 1; i <= 21; i++ {
		resp, body := f.send("POST", "/api/v1/sign-in", `{"name":"alice","password":"`+rand.Text()+`"}`, nil)
		want := http.StatusUnauthorized
		if i == 21 {
			want = http.StatusTooManyRequests
		}
		if resp.StatusCode != want {
			t.Fatalf("attempt %d: %d %v, want %d", i, resp.StatusCode, body, want)
		}
		if i == 21 {
			if s, err := strconv.Atoi(resp.Header.Get("Retry-After")); err != nil || s < 1 || s > 900 {
				t.Errorf("Retry-After %q, want 1 to 900 seconds", resp.Header.Get("Retry-After"))
			}
		}
	}
	failed := f.sources("sign_in_failed")
	if len(failed) != 20 || failed[4] != `127.0.0.1 {"account":"alice","reason":"bad_password"}` ||
		failed[5] != `127.0.0.1 {"account":"alice","reason":"locked"}` {
		t.Errorf("sign_in_failed events %q, want 5 bad_password and 15 locked from 127.0.0.1", failed)
	}
	if got := f.sources("account_locked"); len(got) != 1 || !strings.HasPrefix(got[0], "127.0.0.1 ") {
		t.Errorf("account_locked events %q, want 1 from 127.0.0.1", got)
	}
}

// TestCrossSiteForgery sends a forged cross-site POST with a valid session cookie. It gets 403,
// and the session still works.
func TestCrossSiteForgery(t *testing.T) {
	f := newFixture(t)
	session := f.signIn("alice", f.person("alice"), nil)
	for _, forged := range []http.Header{{"Sec-Fetch-Site": {"cross-site"}}, {"Origin": {"https://evil.example"}}} {
		forged["Cookie"] = session["Cookie"]
		if resp, body := f.send("POST", "/api/v1/sign-out", "", forged); resp.StatusCode != http.StatusForbidden {
			t.Errorf("forged sign-out with %v: %d %v, want 403", forged, resp.StatusCode, body)
		}
	}
	if resp, _ := f.send("GET", "/api/v1/me", "", session); resp.StatusCode != http.StatusOK {
		t.Errorf("me after the forged sign-outs: %d, want 200", resp.StatusCode)
	}
}

// TestEventSource checks the source of a sign-in event and of a user_roles_changed event from
// the admin token, behind a trusted proxy and from an untrusted peer that sends X-Forwarded-For.
func TestEventSource(t *testing.T) {
	forwarded := http.Header{"X-Forwarded-For": {"203.0.113.9"}}
	for _, tc := range []struct {
		name    string
		trusted []netip.Prefix
		want    string
	}{
		{"trusted proxy", []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}, "203.0.113.9"},
		{"untrusted peer", nil, "127.0.0.1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t, tc.trusted...)
			f.signIn("alice", f.person("alice"), forwarded)
			admin := http.Header{"Authorization": {"Bearer " + f.admin}, "X-Forwarded-For": forwarded["X-Forwarded-For"]}
			if resp, body := f.send("PATCH", "/api/v1/users/alice", `{"roles":["viewer"]}`, admin); resp.StatusCode != http.StatusOK {
				t.Fatalf("grant: %d %v", resp.StatusCode, body)
			}
			if got := f.sources("sign_in"); len(got) != 1 || got[0] != tc.want+` {"account":"alice"}` {
				t.Errorf("sign_in events %q, want one from %s", got, tc.want)
			}
			if got := f.sources("user_roles_changed"); len(got) != 1 || !strings.HasPrefix(got[0], tc.want+" ") {
				t.Errorf("user_roles_changed events %q, want one from %s", got, tc.want)
			}
		})
	}
}

func TestPasswordRoute(t *testing.T) {
	f := newFixture(t)
	password := f.person("alice")
	f.person("bob")
	session := f.signIn("alice", password, nil)
	put := func(name, body string, header http.Header) int {
		t.Helper()
		resp, _ := f.send("PUT", "/api/v1/users/"+name+"/password", body, header)
		return resp.StatusCode
	}
	next := rand.Text()
	for _, tc := range []struct {
		what   string
		name   string
		body   string
		header http.Header
		want   int
	}{
		{"no session", "alice", `{"password":"` + next + `","current_password":"` + password + `"}`, nil, http.StatusUnauthorized},
		{"bob's", "bob", `{"password":"` + next + `","current_password":"` + password + `"}`, session, http.StatusForbidden},
		{"a wrong current password", "alice", `{"password":"` + next + `","current_password":"` + rand.Text() + `"}`, session, http.StatusForbidden},
		{"a short one", "alice", `{"password":"short","current_password":"` + password + `"}`, session, http.StatusBadRequest},
		{"her own", "alice", `{"password":"` + next + `","current_password":"` + password + `"}`, session, http.StatusNoContent},
		{"after the change ended her session", "alice", `{"password":"` + rand.Text() + `","current_password":"` + next + `"}`, session, http.StatusUnauthorized},
		{"no person", "nobody", `{"password":"` + next + `"}`, http.Header{"Authorization": {"Bearer " + f.admin}}, http.StatusNotFound},
	} {
		if got := put(tc.name, tc.body, tc.header); got != tc.want {
			t.Errorf("%s: %d, want %d", tc.what, got, tc.want)
		}
	}
	f.signIn("alice", next, nil)
}
