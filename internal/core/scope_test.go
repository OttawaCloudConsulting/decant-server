// SPDX-License-Identifier: AGPL-3.0-or-later

package core

import "testing"

func TestScopeMatches(t *testing.T) {
	service := Consumer{ID: "ci", Kind: ConsumerService, Credential: "tok-1", Groups: []GroupID{"ops", "devs"}}
	anonymous := Consumer{ID: "anonymous", Kind: ConsumerAnonymous}

	tests := []struct {
		name  string
		scope Scope
		c     Consumer
		want  bool
	}{
		{"everyone matches a service", Scope{Kind: ScopeEveryone}, service, true},
		{"everyone matches anonymous", Scope{Kind: ScopeEveryone}, anonymous, true},
		{"zero scope matches nothing", Scope{}, anonymous, false},
		{"anonymous matches anonymous", Scope{Kind: ScopeAnonymous}, anonymous, true},
		{"anonymous skips a service", Scope{Kind: ScopeAnonymous}, service, false},
		{"group matches a member", Scope{Kind: ScopeGroup, ID: "devs"}, service, true},
		{"group skips a non-member", Scope{Kind: ScopeGroup, ID: "admins"}, service, false},
		{"group skips no groups", Scope{Kind: ScopeGroup, ID: "devs"}, anonymous, false},
		{"consumer matches its id", Scope{Kind: ScopeConsumer, ID: "ci"}, service, true},
		{"consumer skips another id", Scope{Kind: ScopeConsumer, ID: "deploy"}, service, false},
		{"credential matches its token", Scope{Kind: ScopeCredential, ID: "tok-1"}, service, true},
		{"credential skips another token", Scope{Kind: ScopeCredential, ID: "tok-2"}, service, false},
		{"empty credential scope skips no credential", Scope{Kind: ScopeCredential}, anonymous, false},
		{"unknown kind matches nothing", Scope{Kind: ScopeKind(255)}, service, false},
	}
	for _, tt := range tests {
		if got := tt.scope.Matches(tt.c); got != tt.want {
			t.Errorf("%s: %+v.Matches(%+v) = %v, want %v", tt.name, tt.scope, tt.c, got, tt.want)
		}
	}
}

func TestDecisionWithhold(t *testing.T) {
	tests := []struct {
		name string
		d    Decision
		want bool
	}{
		{"enforced block", Decision{Effect: EffectBlock, Enforced: true}, true},
		{"report-only block", Decision{Effect: EffectBlock, Enforced: false}, false},
		{"enforced warn", Decision{Effect: EffectWarn, Enforced: true}, false},
		{"report-only allow", Decision{Effect: EffectAllow}, false},
		{"zero decision", Decision{}, true},
		{"unknown effect under report-only", Decision{Effect: Effect(255)}, true},
	}
	for _, tt := range tests {
		if got := tt.d.Withhold(); got != tt.want {
			t.Errorf("%s: Withhold() = %v, want %v", tt.name, got, tt.want)
		}
	}
}
