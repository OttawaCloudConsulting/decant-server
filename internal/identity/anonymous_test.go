// SPDX-License-Identifier: AGPL-3.0-or-later

package identity

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/OttawaCloudConsulting/decant-server/internal/core"
	"github.com/OttawaCloudConsulting/decant-server/internal/store"
)

func prefixes(s ...string) []netip.Prefix {
	ps := make([]netip.Prefix, len(s))
	for i, p := range s {
		ps[i] = netip.MustParsePrefix(p)
	}
	return ps
}

var none = core.PresentedCredential{Scheme: "none"}

// TestAnonymousIdentify: npm-a admits anonymous consumers from 192.0.2.0/24, 2001:db8::/32 and
// the trusted proxies' own range, so a proxy's address in place of the client's would be
// admitted. npm-b admits none.
func TestAnonymousIdentify(t *testing.T) {
	ctx := context.Background()
	s, _ := newService(t, netip.MustParsePrefix("198.51.100.0/24"))
	tok, secret := mustToken(t, s, "ci-a", "npm-a", "npm-b")
	_, npmB := mustToken(t, s, "ci-b", "npm-b")
	revoked, revokedSecret := mustToken(t, s, "ci-a", "npm-a")
	if err := s.RevokeToken(ctx, admin, revoked.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SetAnonymousAccess(ctx, admin, "npm-a", AnonymousAccess{Enabled: true,
		Ranges: prefixes("192.0.2.0/24", "2001:db8::/32", "198.51.100.0/24")}); err != nil {
		t.Fatal(err)
	}
	var (
		client  = netip.MustParseAddrPort("192.0.2.7:51234")
		client6 = netip.MustParseAddrPort("[2001:db8::5]:51234")
		outside = netip.MustParseAddrPort("203.0.113.9:51234")
		proxy   = netip.MustParseAddrPort("198.51.100.1:443")
	)
	anonymous := func(source string) core.Consumer {
		return core.Consumer{ID: core.AnonymousID, Kind: core.ConsumerAnonymous, Source: netip.MustParseAddr(source)}
	}
	service := core.Consumer{ID: "ci-a", Kind: core.ConsumerService, Credential: tok.ID, Source: client.Addr()}

	for _, tc := range []struct {
		name      string
		cred      core.PresentedCredential
		peer      netip.AddrPort
		forwarded []string
		repo      core.RepoID
		want      core.Consumer
		err       error
	}{
		{name: "no credential, repository with no row", cred: none, peer: client, repo: "npm-b", err: ErrUnauthenticated},
		{name: "no credential, source in range", cred: none, peer: client, repo: "npm-a", want: anonymous("192.0.2.7")},
		{name: "no credential, IPv6 source in range", cred: none, peer: client6, repo: "npm-a", want: anonymous("2001:db8::5")},
		{name: "no credential, source outside the ranges", cred: none, peer: outside, repo: "npm-a", err: ErrUnauthenticated},
		{name: "no credential, behind a trusted proxy", cred: none, peer: proxy, forwarded: []string{"192.0.2.7"}, repo: "npm-a", want: anonymous("192.0.2.7")},
		{name: "no credential, behind a trusted proxy, outside the ranges", cred: none, peer: proxy, forwarded: []string{"203.0.113.9"}, repo: "npm-a", err: ErrUnauthenticated},
		{name: "no credential, unresolved source", cred: none, peer: proxy, repo: "npm-a", err: ErrUnauthenticated},
		{name: "no credential, X-Forwarded-For from an untrusted peer in range", cred: none, peer: client, forwarded: []string{"192.0.2.8"}, repo: "npm-a", err: ErrUnauthenticated},
		{name: "wrong token", cred: bearer(newSecret()), peer: client, repo: "npm-a", err: ErrUnauthenticated},
		{name: "revoked token", cred: bearer(revokedSecret), peer: client, repo: "npm-a", err: ErrUnauthenticated},
		{name: "unreadable credential", cred: core.PresentedCredential{Scheme: "invalid"}, peer: client, repo: "npm-a", err: ErrUnauthenticated},
		{name: "empty bearer secret", cred: bearer(""), peer: client, repo: "npm-a", err: ErrUnauthenticated},
		{name: "token not granted the repository", cred: bearer(npmB), peer: client, repo: "npm-a", err: ErrForbidden},
		{name: "valid token", cred: bearer(secret), peer: client, repo: "npm-a", want: service},
		{name: "valid token, X-Forwarded-For from an untrusted peer", cred: bearer(secret), peer: client, forwarded: []string{"192.0.2.8"}, repo: "npm-a", want: service},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := s.Identify(ctx, tc.cred, tc.peer, tc.forwarded, tc.repo)
			if tc.err != nil {
				if !errors.Is(err, tc.err) {
					t.Errorf("Identify = %+v, %v; want %v", got, err, tc.err)
				}
				return
			}
			if err != nil || got.ID != tc.want.ID || got.Kind != tc.want.Kind || got.Credential != tc.want.Credential ||
				got.Source != tc.want.Source || got.Groups != nil {
				t.Errorf("Identify = %+v, %v; want %+v", got, err, tc.want)
			}
		})
	}

	if _, err := s.SetAnonymousAccess(ctx, admin, "npm-a", AnonymousAccess{}); err != nil {
		t.Fatal(err)
	}
	if c, err := s.Identify(ctx, none, client, nil, "npm-a"); !errors.Is(err, ErrUnauthenticated) {
		t.Errorf("Identify with no credential after disabling = %+v, %v; want ErrUnauthenticated", c, err)
	}
}

// anonymousEvents returns the repo and detail of every anonymous_access_changed event, oldest
// first, and checks that the administrator made each one.
func anonymousEvents(t *testing.T, db *store.DB) []string {
	t.Helper()
	var events []string
	err := db.Read(context.Background(), func(tx store.Tx) error {
		rows, err := tx.Query(`SELECT actor, repo, detail FROM audit_event WHERE kind = 'anonymous_access_changed' ORDER BY id`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var actor, repo, detail string
			if err := rows.Scan(&actor, &repo, &detail); err != nil {
				return err
			}
			if actor != string(AdminActor) {
				t.Errorf("event actor = %q, want %q", actor, AdminActor)
			}
			events = append(events, repo+" "+detail)
		}
		return rows.Err()
	})
	if err != nil {
		t.Fatal(err)
	}
	return events
}

func TestAnonymousAccessChanges(t *testing.T) {
	ctx := context.Background()
	s, db := newService(t)
	get := func() string {
		t.Helper()
		a, err := s.AnonymousAccess(ctx, "npm-a")
		if err != nil {
			t.Fatal(err)
		}
		b, _ := json.Marshal(a)
		return string(b)
	}
	set := func(a AnonymousAccess) string {
		t.Helper()
		got, err := s.SetAnonymousAccess(ctx, admin, "npm-a", a)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := json.Marshal(got)
		if g := get(); g != string(b) {
			t.Errorf("AnonymousAccess after the change = %s, want what SetAnonymousAccess returned, %s", g, b)
		}
		return string(b)
	}
	const (
		disabled = `{"enabled":false,"ranges":[]}`
		rfc1918  = `{"enabled":true,"ranges":["10.0.0.0/8","172.16.0.0/12","192.168.0.0/16"]}`
		loopback = `{"enabled":true,"ranges":["127.0.0.0/8","::1/128"]}`
	)

	if got := get(); got != disabled {
		t.Errorf("a repository never changed: %s, want %s", got, disabled)
	}
	if got := set(AnonymousAccess{Enabled: true}); got != rfc1918 {
		t.Errorf("enabled with no ranges named: %s, want the RFC 1918 ranges %s", got, rfc1918)
	}
	if got := set(AnonymousAccess{Enabled: true, Ranges: prefixes("::1/128", "127.0.0.1/8", "127.0.0.0/8")}); got != loopback {
		t.Errorf("enabled with ranges: %s, want them masked, sorted and without duplicates, %s", got, loopback)
	}
	set(AnonymousAccess{Enabled: true, Ranges: prefixes("127.0.0.0/8", "::1/128")})
	if got := set(AnonymousAccess{}); got != disabled {
		t.Errorf("disabled: %s, want %s", got, disabled)
	}
	set(AnonymousAccess{})
	if n := count(t, db, `SELECT count(*) FROM identity_anonymous`); n != 0 {
		t.Errorf("identity_anonymous holds %d rows after disabling, want 0", n)
	}
	want := []string{"npm-a " + rfc1918, "npm-a " + loopback, "npm-a " + disabled}
	if got := anonymousEvents(t, db); !slices.Equal(got, want) {
		t.Errorf("events = %q, want one per change, and none for setting the same access twice: %q", got, want)
	}
}

func TestAnonymousAccessRefused(t *testing.T) {
	ctx := context.Background()
	s, db := newService(t)
	if _, err := s.SetAnonymousAccess(ctx, admin, "npm-a", AnonymousAccess{Enabled: true}); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name   string
		repo   core.RepoID
		access AnonymousAccess
		want   error
	}{
		{"repository not configured", "npm-z", AnonymousAccess{Enabled: true}, ErrNotFound},
		{"enabled with an empty list of ranges", "npm-a", AnonymousAccess{Enabled: true, Ranges: []netip.Prefix{}}, ErrInvalid},
		{"disabled with ranges", "npm-a", AnonymousAccess{Ranges: prefixes("10.0.0.0/8")}, ErrInvalid},
		{"a zero prefix", "npm-a", AnonymousAccess{Enabled: true, Ranges: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8"), {}}}, ErrInvalid},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if a, err := s.SetAnonymousAccess(ctx, admin, tc.repo, tc.access); !errors.Is(err, tc.want) {
				t.Errorf("SetAnonymousAccess = %+v, %v; want %v", a, err, tc.want)
			}
		})
	}
	if a, err := s.AnonymousAccess(ctx, "npm-z"); !errors.Is(err, ErrNotFound) {
		t.Errorf("AnonymousAccess(npm-z) = %+v, %v; want ErrNotFound", a, err)
	}
	if a, err := s.AnonymousAccess(ctx, "npm-a"); err != nil || !slices.Equal(a.Ranges, defaultRanges) {
		t.Errorf("after the refused changes, npm-a = %+v, %v; want the RFC 1918 ranges", a, err)
	}
	if n := len(anonymousEvents(t, db)); n != 1 {
		t.Errorf("%d anonymous_access_changed events, want only the 1 before the refused changes", n)
	}
}

// TestAuditFailureBlocksAnonymousChanges uses the P4 fault switch: a trigger that fails every
// insert into audit_event. A change whose event cannot be written must not happen.
func TestAuditFailureBlocksAnonymousChanges(t *testing.T) {
	ctx := context.Background()
	s, db := newService(t)
	if _, err := s.SetAnonymousAccess(ctx, admin, "npm-a", AnonymousAccess{Enabled: true}); err != nil {
		t.Fatal(err)
	}
	exec := func(sql string) {
		t.Helper()
		if err := db.Write(ctx, func(tx store.Tx) error { _, err := tx.Exec(sql); return err }); err != nil {
			t.Fatal(err)
		}
	}
	exec(`CREATE TRIGGER audit_fail BEFORE INSERT ON audit_event BEGIN SELECT RAISE(ABORT, 'injected'); END`)
	for _, tc := range []struct {
		repo   core.RepoID
		access AnonymousAccess
	}{
		{"npm-a", AnonymousAccess{Enabled: true, Ranges: prefixes("127.0.0.0/8")}},
		{"npm-a", AnonymousAccess{}},
		{"npm-b", AnonymousAccess{Enabled: true}},
	} {
		if _, err := s.SetAnonymousAccess(ctx, admin, tc.repo, tc.access); err == nil || !strings.Contains(err.Error(), "injected") {
			t.Errorf("SetAnonymousAccess(%s, %+v) with audit failing: %v, want the injected error", tc.repo, tc.access, err)
		}
	}
	if a, err := s.AnonymousAccess(ctx, "npm-a"); err != nil || !slices.Equal(a.Ranges, defaultRanges) {
		t.Errorf("npm-a after the failed changes = %+v, %v; want the RFC 1918 ranges", a, err)
	}
	if a, err := s.AnonymousAccess(ctx, "npm-b"); err != nil || a.Enabled {
		t.Errorf("npm-b after the failed change = %+v, %v; want disabled", a, err)
	}

	exec(`DROP TRIGGER audit_fail`)
	if _, err := s.SetAnonymousAccess(ctx, admin, "npm-a", AnonymousAccess{}); err != nil {
		t.Errorf("SetAnonymousAccess after the fault is removed: %v", err)
	}
}
