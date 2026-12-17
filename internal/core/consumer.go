// SPDX-License-Identifier: AGPL-3.0-or-later

package core

import (
	"net/netip"
	"slices"
)

// Service: a service account's token. User: a person's personal token (phase 2).
// Anonymous: no credential, admitted by source range (phase 2).
type ConsumerKind uint8 // Service | User | Anonymous

const (
	ConsumerService ConsumerKind = iota + 1
	ConsumerUser
	ConsumerAnonymous
)

// AnonymousID is the ID that every anonymous consumer shares. identity reserves it, so no
// service account can have it.
const AnonymousID ConsumerID = "anonymous"

type Consumer struct {
	ID         ConsumerID // stable principal. All anonymous consumers share AnonymousID
	Kind       ConsumerKind
	Credential CredentialID // the token used for this request; empty for Anonymous
	Groups     []GroupID    // groups and roles resolved at authentication; nil in phase 1
	Source     netip.Addr   // client address after trusted-proxy resolution; zero when unresolved
}

// Scope is the "applies to" half of a rule. Narrowness is fixed by kind:
// ScopeEveryone < ScopeAnonymous < ScopeGroup < ScopeConsumer < ScopeCredential.
type ScopeKind uint8

const (
	ScopeEveryone ScopeKind = iota + 1
	ScopeAnonymous
	ScopeGroup
	ScopeConsumer
	ScopeCredential
)

// ID is a GroupID, ConsumerID or CredentialID; empty for Everyone and Anonymous.
type Scope struct {
	Kind ScopeKind
	ID   string
}

func (s Scope) Matches(c Consumer) bool {
	switch s.Kind {
	case ScopeEveryone:
		return true
	case ScopeAnonymous:
		return c.Kind == ConsumerAnonymous
	case ScopeGroup:
		return slices.Contains(c.Groups, GroupID(s.ID))
	case ScopeConsumer:
		return c.ID == ConsumerID(s.ID)
	case ScopeCredential:
		return c.Credential != "" && c.Credential == CredentialID(s.ID)
	}
	return false
}
