// SPDX-License-Identifier: AGPL-3.0-or-later

package policy

import (
	"cmp"
	"fmt"
	"slices"
	"strings"
	"uuid"

	"github.com/OttawaCloudConsulting/decant-server/internal/core"
	"github.com/OttawaCloudConsulting/decant-server/internal/identity"
)

// Proposal is one rule change that nothing wrote: the snapshot that Propose read, the snapshot
// that the change would make from it, and the rule that the change adds or deletes.
type Proposal struct {
	Current, Next *Snapshot
	Rule          core.Rule
	Delete        bool // Rule is deleted, not added
}

// Propose builds the snapshot that adding add, or deleting the rule del, would make from the
// current one (extension E11). Exactly one of add and del is set. An added rule is stamped and
// checked as PutRule stamps and checks it, and a deleted rule is refused as DeleteRule refuses it,
// so a dry-run predicts only a change that the write would make. Propose writes nothing, and never
// swaps Current.
func (s *Service) Propose(by identity.Actor, add *core.Rule, del core.RuleID) (Proposal, error) {
	p := Proposal{Current: s.Current(), Delete: add == nil}
	rules := p.Current.Rules()
	switch {
	case (add == nil) == (del == ""):
		return Proposal{}, invalid("give one rule to add or the ID of one rule to delete")
	case add != nil:
		r := *add
		if r.ID != "" || r.Author != "" || r.Origin != "" || !r.Created.IsZero() {
			return Proposal{}, fmt.Errorf("%w: id, author, origin and created are set by the server", ErrInvalid)
		}
		r.ID = core.RuleID(uuid.NewV7().String())
		r.Author, r.Origin, r.Created = by.ID, "manual", s.cfg.Now().UTC()
		if err := s.checkRule(r); err != nil {
			return Proposal{}, err
		}
		p.Rule = r
		rules = append(rules, r)
		slices.SortFunc(rules, func(a, b core.Rule) int { return cmp.Compare(a.ID, b.ID) })
	default:
		i := slices.IndexFunc(rules, func(r core.Rule) bool { return r.ID == del })
		if i < 0 {
			return Proposal{}, fmt.Errorf("rule %q %w", del, ErrNotFound)
		}
		p.Rule = rules[i]
		if x, ok := strings.CutPrefix(p.Rule.Origin, exceptionOrigin); ok {
			return Proposal{}, fmt.Errorf("%w: rule %q is exception %s's; revoke the exception instead", ErrConflict, del, x)
		}
		rules = slices.Delete(rules, i, i+1)
	}
	next, err := newSnapshot(p.Current.gen+1, p.Current.settings, rules)
	if err != nil {
		return Proposal{}, err
	}
	p.Next = next
	return p, nil
}
