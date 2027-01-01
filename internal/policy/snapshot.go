// SPDX-License-Identifier: AGPL-3.0-or-later

package policy

import (
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/OttawaCloudConsulting/decant-server/internal/core"
	"github.com/OttawaCloudConsulting/decant-server/internal/vercmp"
)

// Snapshot is an immutable, indexed copy of every rule and the settings at one policy
// generation.
type Snapshot struct {
	gen      uint64
	settings core.Settings
	rules    []core.Rule // ordered by ID
	byTarget map[targetKey]*nameIndex
	// blocksNames is set when some rule blocks every version of what it matches.
	blocksNames bool
}

// targetKey is a rule target's ecosystem and repository. Empty means all.
type targetKey struct {
	eco  core.Ecosystem
	repo core.RepoID
}

type nameIndex struct {
	exact           map[string][]*entry
	exactByConsumer map[string]map[core.ConsumerID][]*entry
	prefix          []*entry
	any             []*entry
}

// entry is a rule with what Decide needs to match and order it.
type entry struct {
	rule         core.Rule
	exactStrings map[string]struct{}
	exact        *vercmp.Matcher
	ranges       *vercmp.Matcher
	spec         [5]int
}

// comparerFor is vercmp.For. Tests replace it to decide under a comparer that no ecosystem has.
var comparerFor = vercmp.For

func newSnapshot(gen uint64, st core.Settings, rules []core.Rule) (*Snapshot, error) {
	s := &Snapshot{gen: gen, settings: st, rules: rules, byTarget: map[targetKey]*nameIndex{}}
	for _, r := range rules {
		e := &entry{rule: r, spec: specificity(r.Target)}
		vs := r.Target.Versions
		s.blocksNames = s.blocksNames || vs.All && r.Action != core.Allow
		if len(vs.Exact) > 0 {
			exact, err := parseExact(r.Target.Ecosystem, vs.Exact)
			if err != nil {
				return nil, fmt.Errorf("policy: rule %s: %w", r.ID, err)
			}
			e.exact = exact
			if len(vs.Exact) >= 4 {
				m := make(map[string]struct{}, len(vs.Exact))
				for _, s := range vs.Exact {
					m[s] = struct{}{}
				}
				e.exactStrings = m
			}
		}
		if len(vs.Ranges) > 0 {
			c, ok := comparerFor(r.Target.Ecosystem)
			if !ok {
				return nil, fmt.Errorf("policy: rule %s lists ranges but has no version comparer for ecosystem %q", r.ID, r.Target.Ecosystem)
			}
			e.ranges = vercmp.NewMatcher(c, core.VersionSet{Ranges: vs.Ranges})
		}
		k := targetKey{r.Target.Ecosystem, r.Target.Repo}
		n := s.byTarget[k]
		if n == nil {
			n = &nameIndex{exact: map[string][]*entry{}}
			s.byTarget[k] = n
		}
		switch r.Target.Name.Kind {
		case core.NameExact:
			if r.Scope.Kind == core.ScopeConsumer {
				if n.exactByConsumer == nil {
					n.exactByConsumer = map[string]map[core.ConsumerID][]*entry{}
				}
				byC := n.exactByConsumer[r.Target.Name.Value]
				if byC == nil {
					byC = map[core.ConsumerID][]*entry{}
					n.exactByConsumer[r.Target.Name.Value] = byC
				}
				byC[core.ConsumerID(r.Scope.ID)] = append(byC[core.ConsumerID(r.Scope.ID)], e)
			} else {
				n.exact[r.Target.Name.Value] = append(n.exact[r.Target.Name.Value], e)
			}
		case core.NamePrefix:
			n.prefix = append(n.prefix, e)
		default:
			n.any = append(n.any, e)
		}
	}
	return s, nil
}

func parseExact(eco core.Ecosystem, vs []string) (*vercmp.Matcher, error) {
	if eco == core.OCI {
		for _, v := range vs {
			if !core.ValidOCIDigest(v) {
				return nil, fmt.Errorf("expected a sha256 digest with 64 lowercase hexadecimal digits, got %q", v)
			}
		}
		// Decide matches canonical digests by string equality alone.
		return nil, nil
	}
	c, ok := comparerFor(eco)
	if !ok {
		return nil, fmt.Errorf("%s has no version comparer, so its versions cannot be listed", eco)
	}
	for _, s := range vs {
		if _, err := c.Parse(s); err != nil {
			return nil, err
		}
	}
	return vercmp.NewMatcher(c, core.VersionSet{Exact: vs}), nil
}

// specificity ranks a target for MoreSpecificTarget, compared in order: the name kind (exact,
// then prefix, then any), the prefix's length, a version list over all versions, a named
// repository, and a named ecosystem.
func specificity(t core.Target) [5]int {
	var s [5]int
	switch t.Name.Kind {
	case core.NameExact:
		s[0] = 3
	case core.NamePrefix:
		s[0], s[1] = 2, len(t.Name.Value)
	default:
		s[0] = 1
	}
	if !t.Versions.All {
		s[2] = 1
	}
	if t.Repo != "" {
		s[3] = 1
	}
	if t.Ecosystem != "" {
		s[4] = 1
	}
	return s
}

func (s *Snapshot) Gen() uint64 { return s.gen }

// Settings returns a copy of the settings.
func (s *Snapshot) Settings() core.Settings {
	st := s.settings
	st.HardBlockClasses = slices.Clone(st.HardBlockClasses)
	st.Thresholds = maps.Clone(st.Thresholds)
	st.FailureMode = maps.Clone(st.FailureMode)
	st.MaxDataAge = maps.Clone(st.MaxDataAge)
	st.ReportOnly = maps.Clone(st.ReportOnly)
	return st
}

// Rules returns every rule, ordered by ID, which orders them by creation. Callers must not
// modify the rules' version lists.
func (s *Snapshot) Rules() []core.Rule { return slices.Clone(s.rules) }

// candidates returns the rules that may match a version of p in repo for c at at: the target's
// ecosystem, repository and name match, the scope matches c, and the rule has not expired.
func (s *Snapshot) candidates(repo core.RepoID, p core.PackageRef, c core.Consumer, at time.Time) []*entry {
	var out []*entry
	keep := func(e *entry) {
		if e.rule.Scope.Matches(c) && (e.rule.Expires.IsZero() || at.Before(e.rule.Expires)) {
			out = append(out, e)
		}
	}
	for _, k := range [...]targetKey{{p.Ecosystem, repo}, {p.Ecosystem, ""}, {"", repo}, {"", ""}} {
		n := s.byTarget[k]
		if n == nil {
			continue
		}
		for _, e := range n.exact[p.Name] {
			keep(e)
		}
		if n.exactByConsumer != nil {
			if byC := n.exactByConsumer[p.Name]; byC != nil {
				for _, e := range byC[c.ID] {
					keep(e)
				}
			}
		}
		for _, e := range n.prefix {
			if strings.HasPrefix(p.Name, e.rule.Target.Name.Value) {
				keep(e)
			}
		}
		for _, e := range n.any {
			keep(e)
		}
	}
	return out
}
