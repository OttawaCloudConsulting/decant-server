// SPDX-License-Identifier: AGPL-3.0-or-later

package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/netip"
	"strings"
	"testing"

	"github.com/OttawaCloudConsulting/decant-server/internal/core"
	"github.com/OttawaCloudConsulting/decant-server/internal/identity"
	"github.com/OttawaCloudConsulting/decant-server/internal/store"
)

func (f *fixture) count(query string) int {
	f.t.Helper()
	var n int
	if err := f.db.Read(context.Background(), func(tx store.Tx) error { return tx.QueryRow(query).Scan(&n) }); err != nil {
		f.t.Fatal(err)
	}
	return n
}

func TestAnonymousAccess(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	const path = "/api/v1/repositories/npm-a/anonymous"
	call := func(method, body string) string {
		t.Helper()
		status, _, m := f.call(method, path, body, "")
		b, _ := json.Marshal(m)
		if status != http.StatusOK {
			t.Fatalf("%s %s %s: %d %s", method, path, body, status, b)
		}
		return string(b)
	}
	client := netip.MustParseAddrPort("127.0.0.1:50000")
	identify := func() (core.Consumer, error) {
		return f.ids.Identify(ctx, core.PresentedCredential{Scheme: "none"}, client, nil, "npm-a")
	}

	for _, tc := range []struct{ method, body, want string }{
		{"GET", "", `{"enabled":false,"ranges":[]}`},
		{"PUT", `{"enabled":true}`, `{"enabled":true,"ranges":["10.0.0.0/8","172.16.0.0/12","192.168.0.0/16"]}`},
		{"GET", "", `{"enabled":true,"ranges":["10.0.0.0/8","172.16.0.0/12","192.168.0.0/16"]}`},
		{"PUT", `{"enabled":true,"ranges":["::1/128","127.0.0.1/8"]}`, `{"enabled":true,"ranges":["127.0.0.0/8","::1/128"]}`},
		{"GET", "", `{"enabled":true,"ranges":["127.0.0.0/8","::1/128"]}`},
	} {
		if got := call(tc.method, tc.body); got != tc.want {
			t.Errorf("%s %s: %s, want %s", tc.method, tc.body, got, tc.want)
		}
	}
	if c, err := identify(); err != nil || c.ID != core.AnonymousID || c.Kind != core.ConsumerAnonymous || c.Source != client.Addr() {
		t.Errorf("Identify with no credential from %s = %+v, %v; want the anonymous consumer", client, c, err)
	}
	if got, want := call("PUT", `{"enabled":false}`), `{"enabled":false,"ranges":[]}`; got != want {
		t.Errorf("PUT disabled: %s, want %s", got, want)
	}
	if c, err := identify(); !errors.Is(err, identity.ErrUnauthenticated) {
		t.Errorf("Identify with no credential after disabling = %+v, %v; want ErrUnauthenticated", c, err)
	}
	if n := f.count(`SELECT count(*) FROM audit_event WHERE kind = 'anonymous_access_changed' AND repo = 'npm-a' AND actor = 'root'`); n != 3 {
		t.Errorf("%d anonymous_access_changed events for npm-a, want 3, one per PUT", n)
	}
}

func TestAnonymousAccessErrors(t *testing.T) {
	f := newFixture(t)
	before := f.count(`SELECT count(*) FROM audit_event`)
	const path = "/api/v1/repositories/npm-a/anonymous"
	for _, tc := range []struct {
		name, method, path, body, auth string
		status                         int
		error                          string
	}{
		{"range that does not parse", "PUT", path, `{"enabled":true,"ranges":["10.0.0.0/8","10.0.0.0/33"]}`, "", 400, `10.0.0.0/33`},
		{"address, not a prefix", "PUT", path, `{"enabled":true,"ranges":["10.0.0.1"]}`, "", 400, `10.0.0.1`},
		{"empty range", "PUT", path, `{"enabled":true,"ranges":[""]}`, "", 400, "ranges[0] is not an address prefix"},
		{"range not a string", "PUT", path, `{"enabled":true,"ranges":[8]}`, "", 400, "invalid request body"},
		{"no enabled", "PUT", path, `{"ranges":["10.0.0.0/8"]}`, "", 400, "enabled is required"},
		{"empty object", "PUT", path, `{}`, "", 400, "enabled is required"},
		{"empty list of ranges", "PUT", path, `{"enabled":true,"ranges":[]}`, "", 400, "at least one range"},
		{"ranges when disabled", "PUT", path, `{"enabled":false,"ranges":["10.0.0.0/8"]}`, "", 400, "ranges apply only when anonymous access is enabled"},
		{"unknown field", "PUT", path, `{"enabled":true,"open":true}`, "", 400, `unknown field "open"`},
		{"repository not configured, GET", "GET", "/api/v1/repositories/npm-z/anonymous", "", "", 404, `repository "npm-z" not found`},
		{"repository not configured, PUT", "PUT", "/api/v1/repositories/npm-z/anonymous", `{"enabled":true}`, "", 404, `repository "npm-z" not found`},
		{"no token, GET", "GET", path, "", "-", 401, "a valid api token is required"},
		{"no token, PUT", "PUT", path, `{"enabled":true}`, "-", 401, "a valid api token is required"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			status, _, body := f.call(tc.method, tc.path, tc.body, tc.auth)
			msg, _ := body["error"].(string)
			if status != tc.status || !strings.Contains(msg, tc.error) {
				t.Errorf("%d %q, want %d and an error containing %q", status, msg, tc.status, tc.error)
			}
		})
	}
	if n := f.count(`SELECT count(*) FROM audit_event`) - before; n != 0 {
		t.Errorf("the refused calls wrote %d audit events, want 0", n)
	}
	if n := f.count(`SELECT count(*) FROM identity_anonymous`); n != 0 {
		t.Errorf("the refused calls left %d identity_anonymous rows, want 0", n)
	}
}
