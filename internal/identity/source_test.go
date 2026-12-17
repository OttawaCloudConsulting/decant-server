// SPDX-License-Identifier: AGPL-3.0-or-later

package identity

import (
	"context"
	"errors"
	"expvar"
	"net/netip"
	"testing"

	"github.com/OttawaCloudConsulting/decant-server/internal/core"
)

// counter reads one count from the identity map in expvar.
func counter(t *testing.T, name string) int64 {
	t.Helper()
	v, ok := expvar.Get("identity").(*expvar.Map).Get(name).(*expvar.Int)
	if !ok {
		t.Fatalf("expvar identity.%s is missing", name)
	}
	return v.Value()
}

// TestIdentifyResolvesSource runs the X-Forwarded-For shapes that Go's httputil.ReverseProxy
// produced in the slice 4 prototypes, with 127.0.0.1/32 and 2001:db8:1::/48 trusted. A want of
// "" is the unresolved source, the zero Addr.
func TestIdentifyResolvesSource(t *testing.T) {
	ctx := context.Background()
	s, _ := newService(t, netip.MustParsePrefix("127.0.0.1/32"), netip.MustParsePrefix("2001:db8:1::/48"))
	_, secret := mustToken(t, s, "ci-a", "npm-a")
	proxy := "127.0.0.1:51234"

	for _, tc := range []struct {
		name      string
		peer      string
		forwarded []string
		want      string
		ignored   bool
	}{
		{"direct client with no header", "192.0.2.7:51234", nil, "192.0.2.7", false},
		{"one hop, IPv6 client", proxy, []string{"::1"}, "::1", false},
		{"one hop, IPv4 client", proxy, []string{"192.0.2.7"}, "192.0.2.7", false},
		{"two hops", proxy, []string{"::1, 127.0.0.1"}, "::1", false},
		{"forged leftmost entry, one hop", proxy, []string{"10.0.0.1, ::1"}, "::1", false},
		{"forged leftmost entry, two hops", proxy, []string{"10.0.0.1, ::1, 127.0.0.1"}, "::1", false},
		{"two forged entries", proxy, []string{"10.0.0.1, 10.0.0.2, ::1"}, "::1", false},
		{"several header lines", proxy, []string{"10.0.0.1", "::1, 127.0.0.1"}, "::1", false},
		{"the walk crosses header lines", proxy, []string{"192.0.2.7", "127.0.0.1"}, "192.0.2.7", false},
		{"IPv6 proxy, IPv6 client", "[2001:db8:1::5]:51234", []string{"2001:db8:2::7"}, "2001:db8:2::7", false},
		{"two IPv6 hops", "[2001:db8:1::5]:51234", []string{"10.0.0.1, 2001:db8:2::7, 2001:db8:1::9"}, "2001:db8:2::7", false},
		{"IPv4-mapped entries", proxy, []string{"::ffff:192.0.2.7, ::ffff:127.0.0.1"}, "192.0.2.7", false},
		{"IPv4-mapped peer", "[::ffff:127.0.0.1]:51234", []string{"::1"}, "::1", false},
		{"trusted peer with no header", proxy, nil, "", false},
		{"trusted peer with an empty header", proxy, []string{""}, "", false},
		{"header from an untrusted peer", "192.0.2.7:51234", []string{"10.0.0.1"}, "192.0.2.7", true},
		{"header from an untrusted IPv6 peer", "[::1]:51234", []string{"10.0.0.1, ::1, ::1"}, "::1", true},
		{"client whose own address is a trusted proxy", proxy, []string{"127.0.0.1"}, "", false},
		{"client whose own address is a trusted proxy, two hops", proxy, []string{"127.0.0.1, 127.0.0.1"}, "", false},
		// A request from a trusted address can name any source, which is why trusted_proxies
		// lists only proxies.
		{"trusted address with a forged entry", proxy, []string{"10.0.0.1, 127.0.0.1, 127.0.0.1"}, "10.0.0.1", false},
		{"entry that is not an address", proxy, []string{"unknown"}, "", false},
		{"entry with a port", proxy, []string{"192.0.2.7:51234"}, "", false},
		{"bracketed entry", proxy, []string{"[::1]"}, "", false},
		{"empty entry", proxy, []string{"::1,,127.0.0.1"}, "", false},
		{"entry that does not parse, reached first", proxy, []string{"::1, unknown"}, "", false},
		{"entry that does not parse, left of the source", proxy, []string{"unknown, ::1"}, "::1", false},
		{"peer that does not parse", "", []string{"::1"}, "", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var peer netip.AddrPort
			if tc.peer != "" {
				peer = netip.MustParseAddrPort(tc.peer)
			}
			ignored, unresolved := counter(t, "forwarded_ignored"), counter(t, "source_unresolved")
			c, err := s.Identify(ctx, bearer(secret), peer, tc.forwarded, "npm-a")
			if err != nil || c.ID != "ci-a" {
				t.Fatalf("Identify = %+v, %v; want ci-a, because a token identifies a request whatever its source", c, err)
			}
			var want netip.Addr
			if tc.want != "" {
				want = netip.MustParseAddr(tc.want)
			}
			if c.Source != want {
				t.Errorf("Source = %v, want %v", c.Source, want)
			}
			if got := counter(t, "forwarded_ignored") - ignored; got != b2i(tc.ignored) {
				t.Errorf("forwarded_ignored counted %d, want %d", got, b2i(tc.ignored))
			}
			if got := counter(t, "source_unresolved") - unresolved; got != b2i(tc.want == "") {
				t.Errorf("source_unresolved counted %d, want %d", got, b2i(tc.want == ""))
			}
		})
	}
}

func b2i(b bool) int64 {
	if b {
		return 1
	}
	return 0
}

// TestIdentifyWithNoTrustedProxies checks the default: every peer is untrusted, so the source is
// the socket peer and a header is ignored and counted.
func TestIdentifyWithNoTrustedProxies(t *testing.T) {
	ctx := context.Background()
	s, _ := newService(t)
	_, secret := mustToken(t, s, "ci-a", "npm-a")
	before := counter(t, "forwarded_ignored")
	c, err := s.Identify(ctx, bearer(secret), netip.MustParseAddrPort("127.0.0.1:51234"), []string{"10.0.0.1"}, "npm-a")
	if err != nil || c.Source != netip.MustParseAddr("127.0.0.1") {
		t.Errorf("Identify = %+v, %v; want the socket peer 127.0.0.1 as the source", c, err)
	}
	if got := counter(t, "forwarded_ignored") - before; got != 1 {
		t.Errorf("forwarded_ignored counted %d, want 1", got)
	}
}

// TestIdentifyCountsBeforeTheCredential checks that a request with no credential is counted, so
// that forwarded_ignored covers the anonymous requests that an untrusted proxy sends.
func TestIdentifyCountsBeforeTheCredential(t *testing.T) {
	s, _ := newService(t, netip.MustParsePrefix("127.0.0.1/32"))
	ignored, unresolved := counter(t, "forwarded_ignored"), counter(t, "source_unresolved")
	_, err := s.Identify(context.Background(), core.PresentedCredential{Scheme: "none"},
		netip.MustParseAddrPort("192.0.2.7:51234"), []string{"10.0.0.1"}, "npm-a")
	if !errors.Is(err, ErrUnauthenticated) {
		t.Errorf("Identify with no credential = %v, want ErrUnauthenticated", err)
	}
	_, err = s.Identify(context.Background(), core.PresentedCredential{Scheme: "none"},
		netip.MustParseAddrPort("127.0.0.1:51234"), nil, "npm-a")
	if !errors.Is(err, ErrUnauthenticated) {
		t.Errorf("Identify with no credential = %v, want ErrUnauthenticated", err)
	}
	if got := counter(t, "forwarded_ignored") - ignored; got != 1 {
		t.Errorf("forwarded_ignored counted %d, want 1", got)
	}
	if got := counter(t, "source_unresolved") - unresolved; got != 1 {
		t.Errorf("source_unresolved counted %d, want 1", got)
	}
}
