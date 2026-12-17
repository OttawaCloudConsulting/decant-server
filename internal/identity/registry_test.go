// SPDX-License-Identifier: AGPL-3.0-or-later

package identity

import (
	"errors"
	"net/netip"
	"testing"
	"time"

	"github.com/OttawaCloudConsulting/decant-server/internal/core"
)

func TestRegistryBearer(t *testing.T) {
	ctx := t.Context()
	s, _ := newService(t, netip.MustParsePrefix("192.0.2.0/24"))
	tok, secret := mustToken(t, s, "ci", "npm-a", "npm-b")
	cred := core.PresentedCredential{Scheme: "basic", Secret: secret}
	reg := NewRegistry(s, []core.RepoID{"npm-a", "npm-b"})
	now := time.Now()
	reg.now = func() time.Time { return now }
	const image = "team/app"
	token, err := reg.Exchange(ctx, cred, peer, []string{"203.0.113.9"}, "npm-a", image)
	if err != nil {
		t.Fatal(err)
	}
	check := func(bearer string, repo core.RepoID, name string, want error) {
		t.Helper()
		c, _, err := reg.Identify(ctx, bearer, peer, []string{"192.0.2.6", "198.51.100.7, 192.0.2.1"}, repo, name)
		if !errors.Is(err, want) {
			t.Fatalf("Identify(%s/%s) = %v, want %v", repo, name, err, want)
		}
		if err == nil && (c.ID != tok.Account || c.Credential != tok.ID || c.Source != netip.MustParseAddr("198.51.100.7")) {
			t.Fatalf("consumer = %+v, want ci and source of pull", c)
		}
	}
	check(token, "npm-a", image, nil)
	check(token, "npm-b", image, ErrUnauthenticated)
	check(token, "npm-a", "team/other", ErrUnauthenticated)
	check(secret, "npm-a", image, ErrUnauthenticated)
	tampered := []byte(token)
	tampered[len(token)/2] ^= 1
	check(string(tampered), "npm-a", image, ErrUnauthenticated)
	now = now.Add(RegistryTokenTTL)
	check(token, "npm-a", image, ErrUnauthenticated)
	fresh, err := reg.Exchange(ctx, cred, peer, nil, "npm-a", image)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.RevokeToken(ctx, admin, tok.ID); err != nil {
		t.Fatal(err)
	}
	check(fresh, "npm-a", image, ErrUnauthenticated)
	if _, err := reg.Exchange(ctx, cred, peer, nil, "npm-a", image); !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("exchange after revocation = %v", err)
	}
}

func TestRegistryAnonymous(t *testing.T) {
	ctx := t.Context()
	s, _ := newService(t)
	access := AnonymousAccess{Enabled: true, Ranges: []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}}
	if _, err := s.SetAnonymousAccess(ctx, admin, "npm-a", access); err != nil {
		t.Fatal(err)
	}
	reg := NewRegistry(s, []core.RepoID{"npm-a"})
	token, err := reg.Exchange(ctx, core.PresentedCredential{Scheme: "none"}, peer, nil, "npm-a", "app")
	if err != nil {
		t.Fatal(err)
	}
	c, _, err := reg.Identify(ctx, token, peer, nil, "npm-a", "app")
	if err != nil || c.Kind != core.ConsumerAnonymous || c.Source != peer.Addr() {
		t.Fatalf("anonymous pull = %+v, %v", c, err)
	}
	outside := netip.MustParseAddrPort("203.0.113.9:1234")
	if _, _, err := reg.Identify(ctx, token, outside, nil, "npm-a", "app"); !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("pull outside anonymous range = %v", err)
	}
}
