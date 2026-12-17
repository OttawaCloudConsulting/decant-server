// SPDX-License-Identifier: AGPL-3.0-or-later

package identity

import (
	"expvar"
	"net/netip"
	"slices"
	"strings"
)

// The identity map in expvar counts, per process, the requests whose X-Forwarded-For identity
// ignored because the peer is not a trusted proxy, the requests whose source it could not
// resolve, the sign-ins it refused because their source had passed its limit, and the sign-ins
// for a break-glass person that it checked, which an operator's monitoring alerts on.
// provider_unavailable is not a running count: it is the number of OIDC providers whose discovery
// document decant has not read yet, through which no one can sign in.
var forwardedIgnored, sourceUnresolved, signInLimited, breakGlassSignIns, providerUnavailable expvar.Int

func init() {
	m := expvar.NewMap("identity")
	m.Set("forwarded_ignored", &forwardedIgnored)
	m.Set("source_unresolved", &sourceUnresolved)
	m.Set("sign_in_limited", &signInLimited)
	m.Set("break_glass_sign_ins", &breakGlassSignIns)
	m.Set("provider_unavailable", &providerUnavailable)
}

// resolveSource returns the address of the client that sent a request, given the socket peer
// and the request's X-Forwarded-For lines. It returns the zero Addr when the address cannot be
// resolved. ignored reports that a peer that is not a trusted proxy sent X-Forwarded-For.
//
// Each proxy appends the address it received the request from, so only the right end of the
// list was written by a trusted proxy, and the leftmost entries are whatever the client sent.
//
//   - A peer that is not a trusted proxy is the source, and forwarded is ignored.
//   - Otherwise the walk starts at the right end of the lines joined with commas. It skips each
//     entry that is a trusted proxy, and the first other entry is the source.
//   - The source is unresolved when the walk reaches an entry that is not a bare address, or
//     runs out of entries. A trusted peer with no header, and a client whose own address is a
//     trusted proxy, are therefore unresolved.
func resolveSource(trusted []netip.Prefix, peer netip.Addr, forwarded []string) (source netip.Addr, ignored bool) {
	trusts := func(a netip.Addr) bool {
		return slices.ContainsFunc(trusted, func(p netip.Prefix) bool { return p.Contains(a) })
	}
	if peer = peer.Unmap(); !trusts(peer) {
		return peer, len(forwarded) > 0
	}
	for _, line := range slices.Backward(forwarded) {
		for _, entry := range slices.Backward(strings.Split(line, ",")) {
			a, err := netip.ParseAddr(strings.TrimSpace(entry))
			if err != nil {
				return netip.Addr{}, false
			}
			if a = a.Unmap(); !trusts(a) {
				return a, false
			}
		}
	}
	return netip.Addr{}, false
}
