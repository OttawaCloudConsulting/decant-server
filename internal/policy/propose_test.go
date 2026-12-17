// SPDX-License-Identifier: AGPL-3.0-or-later

package policy

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/OttawaCloudConsulting/decant-server/internal/core"
)

// decideWith decides lodash 4.17.20 in npm-a for c against snap.
func decideWith(t *testing.T, s *Service, snap *Snapshot, c core.Consumer) core.Decision {
	t.Helper()
	pd, err := s.DecideWith(context.Background(), snap, Query{Consumer: c, Repo: "npm-a", Package: lodash, Versions: []core.VersionRef{{Version: "4.17.20"}}})
	if err != nil {
		t.Fatal(err)
	}
	return pd.Decisions[0]
}

func ruleIDs(rs []core.Rule) []core.RuleID {
	var out []core.RuleID
	for _, r := range rs {
		out = append(out, r.ID)
	}
	return out
}

// TestPropose: an added rule is stamped as PutRule stamps it, a deleted rule leaves the proposed
// snapshot, and DecideWith decides against the snapshot that it is given while Decide keeps
// deciding against the live one. Nothing is written, and the live snapshot is the same pointer
// at the same generation.
func TestPropose(t *testing.T) {
	ctx := context.Background()
	s, db, _ := newService(t, blocked)
	block, err := s.PutRule(ctx, admin, rule(core.Block, exact("lodash"), allVersions, everyone))
	if err != nil {
		t.Fatal(err)
	}
	live, before := s.Current(), footprintOf(t, s, db, "")

	allow := rule(core.Allow, exact("lodash"), versions("4.17.20"), consumer("ci-a"))
	add, err := s.Propose(sam, &allow, "")
	if err != nil {
		t.Fatal(err)
	}
	r := add.Rule
	if add.Delete || add.Current != live || r.ID == "" || r.Author != sam.ID || r.Origin != "manual" || r.Created.IsZero() || r.Action != core.Allow {
		t.Errorf("proposal to add: delete %v, current is live %v, rule %+v; want the live snapshot and a rule stamped as PutRule stamps it",
			add.Delete, add.Current == live, r)
	}
	if got, want := ruleIDs(add.Next.Rules()), []core.RuleID{block.ID, r.ID}; !slices.Equal(got, want) || add.Next.Gen() != live.Gen()+1 {
		t.Errorf("proposed snapshot holds %v at generation %d, want %v at %d", got, add.Next.Gen(), want, live.Gen()+1)
	}
	if d := decideWith(t, s, add.Next, ciA); d.Effect != core.EffectAllow || d.Rule != r.ID {
		t.Errorf("ci-a under the proposed allow: %+v, want allowed by rule %s", d, r.ID)
	}
	if d := decideWith(t, s, add.Next, ciB); d.Effect != core.EffectBlock || d.Rule != block.ID {
		t.Errorf("ci-b under the proposed allow: %+v, want still blocked by rule %s", d, block.ID)
	}
	if d := decideFor(t, s, ciA); d.Effect != core.EffectBlock || d.Rule != block.ID {
		t.Errorf("Decide for ci-a after the proposal: %+v, want the live block", d)
	}
	if d := decideWith(t, s, add.Current, ciA); d.Effect != core.EffectBlock || d.Rule != block.ID {
		t.Errorf("DecideWith the snapshot that the proposal read: %+v, want the live block", d)
	}

	del, err := s.Propose(sam, nil, block.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !del.Delete || del.Rule.ID != block.ID || len(del.Next.Rules()) != 0 || del.Next.Gen() != live.Gen()+1 {
		t.Errorf("proposal to delete: delete %v, rule %s, %d rules left at generation %d", del.Delete, del.Rule.ID, len(del.Next.Rules()), del.Next.Gen())
	}
	if d := decideWith(t, s, del.Next, ciA); d.Effect != core.EffectBlock || d.Basis != core.ByBaseline || d.Reason != "severity_high" {
		t.Errorf("ci-a with the block rule deleted: %+v, want the baseline's severity_high", d)
	}
	// The first proposal's rules are its own, though the second read the same snapshot.
	if got := ruleIDs(add.Next.Rules()); !slices.Equal(got, []core.RuleID{block.ID, r.ID}) {
		t.Errorf("after a second proposal, the first holds %v", got)
	}

	if s.Current() != live {
		t.Error("Propose swapped the live snapshot")
	}
	if after := footprintOf(t, s, db, ""); after != before {
		t.Errorf("Propose wrote: %+v became %+v", before, after)
	}
}

// TestProposeRefuses: a proposal is refused as the write that it models would be.
func TestProposeRefuses(t *testing.T) {
	ctx := context.Background()
	s, db, _ := newService(t, blocked)
	x, err := s.RequestException(ctx, dave, askFor("4.17.20"))
	if err != nil {
		t.Fatal(err)
	}
	if x, err = s.ApproveException(ctx, sam, x.ID, 0, ""); err != nil {
		t.Fatal(err)
	}
	before := footprintOf(t, s, db, x.ID)
	ok := rule(core.Block, exact("lodash"), allVersions, everyone)
	stamped := ok
	stamped.Origin = "exception:mine"
	unscoped := ok
	unscoped.Scope = core.Scope{Kind: core.ScopeConsumer}
	_, putErr := s.PutRule(ctx, admin, unscoped)
	for _, tc := range []struct {
		name string
		add  *core.Rule
		del  core.RuleID
		want error
		msg  string
	}{
		{"neither a rule nor an ID", nil, "", ErrInvalid, "give one rule to add or the ID of one rule to delete"},
		{"both a rule and an ID", &ok, x.Rule, ErrInvalid, "give one rule to add or the ID of one rule to delete"},
		{"a rule with its origin set", &stamped, "", ErrInvalid, "id, author, origin and created are set by the server"},
		{"a rule that PutRule refuses", &unscoped, "", ErrInvalid, putErr.Error()},
		{"an unknown rule", nil, "no-such-rule", ErrNotFound, `rule "no-such-rule" not found`},
		{"an exception's rule", nil, x.Rule, ErrConflict, "exception " + string(x.ID)},
	} {
		_, err := s.Propose(sam, tc.add, tc.del)
		if !errors.Is(err, tc.want) || !strings.Contains(err.Error(), tc.msg) {
			t.Errorf("%s: %v, want %v with %q", tc.name, err, tc.want, tc.msg)
		}
	}
	if after := footprintOf(t, s, db, x.ID); after != before {
		t.Errorf("a refused proposal wrote: %+v became %+v", before, after)
	}
}
