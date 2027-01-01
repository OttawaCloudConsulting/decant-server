// SPDX-License-Identifier: AGPL-3.0-or-later

package policy

import (
	"cmp"
	"context"
	"encoding/binary"
	"fmt"
	"slices"
	"time"

	"github.com/OttawaCloudConsulting/decant-server/internal/core"
	"github.com/OttawaCloudConsulting/decant-server/internal/findings"
	"github.com/OttawaCloudConsulting/decant-server/internal/vercmp"
)

type Query struct {
	Consumer core.Consumer
	Repo     core.RepoID
	Package  core.PackageRef
	Versions []core.VersionRef
	// At is when rule expiry is judged. Zero means now.
	At time.Time
}

func (s *Service) checkQuery(q Query) error {
	eco, ok := s.cfg.Repos[q.Repo]
	if !ok || eco != q.Package.Ecosystem {
		return invalid("repository %q is not a configured %s repository", q.Repo, q.Package.Ecosystem)
	}
	if eco == core.OCI {
		for _, v := range q.Versions {
			if !core.ValidOCIDigest(v.Version) || (v.Digest != "" && v.Digest != v.Version) {
				return invalid("OCI versions must name the resolved sha256 manifest digest")
			}
		}
	}
	return nil
}

// Decide reads the findings for every version of q in one Lookup and decides each version
// against the current snapshot. Decisions are parallel to q.Versions. Versions with the same
// data state, findings and matching rules share one decision's Findings and Matched slices,
// which callers must not modify.
func (s *Service) Decide(ctx context.Context, q Query) (core.PackageDecisions, error) {
	return s.DecideWith(ctx, s.Current(), q)
}

// DecideName decides q's package by its name alone, for a caller that must not ask upstream
// which versions exist. It reports false unless enforced rules block every version, whatever
// their findings. The one decision returned names no version.
func (s *Service) DecideName(q Query) (core.PackageDecisions, bool) {
	snap := s.Current()
	if !snap.blocksNames || snap.settings.ReportOnly[q.Repo] {
		return core.PackageDecisions{}, false
	}
	q.At = s.cfg.Now()
	cands := snap.candidates(q.Repo, q.Package, q.Consumer, q.At)
	var every []*entry
	for _, e := range cands {
		if e.rule.Target.Versions.All {
			every = append(every, e)
		}
	}
	t := snap.terms(q)
	d := t.decide(core.Complete, nil, every)
	if d.Effect != core.EffectBlock {
		return core.PackageDecisions{}, false
	}
	if d.Basis == core.ByRule && snap.allowsSome(t, q, cands, d.Rule) {
		return core.PackageDecisions{}, false
	}
	return core.PackageDecisions{Package: q.Package, PolicyGen: snap.gen, Decisions: []core.Decision{d}}, true
}

// allowsSome reports whether an allow rule that ranks above winner, which blocks every version,
// lets a version through. Other rules can still block each version that such a rule lists.
func (s *Snapshot) allowsSome(t terms, q Query, cands []*entry, winner core.RuleID) bool {
	block := cands[slices.IndexFunc(cands, func(e *entry) bool { return e.rule.ID == winner })]
	for _, e := range cands {
		if r, _ := t.compare(e, block); r >= 0 || e.rule.Action != core.Allow {
			continue
		}
		if e.ranges != nil {
			return true
		}
		for _, v := range e.rule.Target.Versions.Exact {
			q.Versions = append(q.Versions, core.VersionRef{Version: v})
		}
	}
	fs := core.FindingSet{ByVersion: make([]core.VersionFindings, len(q.Versions))}
	for i := range fs.ByVersion {
		fs.ByVersion[i].State = core.Complete
	}
	return slices.ContainsFunc(s.decide(q, fs).Decisions, func(d core.Decision) bool { return !d.Withhold() })
}

// DecideWith is Decide against snap, which Current or Propose returned, for a dry-run
// (extension E11).
func (s *Service) DecideWith(ctx context.Context, snap *Snapshot, q Query) (core.PackageDecisions, error) {
	if err := s.checkQuery(q); err != nil {
		return core.PackageDecisions{}, err
	}
	if q.At.IsZero() {
		q.At = s.cfg.Now()
	}
	fs, err := s.cfg.Findings(q.Package.Ecosystem).Lookup(ctx, q.Package, q.Versions)
	if err != nil {
		return core.PackageDecisions{}, fmt.Errorf("policy: findings for %s: %w", q.Package.Name, err)
	}
	return s.decideFindings(snap, q, fs)
}

// LookupFindings fetches findings for one ecosystem's batch queries through the service's
// configured findings source.
func (s *Service) LookupFindings(ctx context.Context, eco core.Ecosystem, qs []findings.BatchQuery) ([]core.FindingSet, error) {
	return findings.LookupBatch(ctx, s.cfg.Findings(eco), qs)
}

// DecideWithFindings decides q against snap using findings fs that the caller already fetched.
func (s *Service) DecideWithFindings(snap *Snapshot, q Query, fs core.FindingSet) (core.PackageDecisions, error) {
	if err := s.checkQuery(q); err != nil {
		return core.PackageDecisions{}, err
	}
	if q.At.IsZero() {
		q.At = s.cfg.Now()
	}
	return s.decideFindings(snap, q, fs)
}

func (s *Service) decideFindings(snap *Snapshot, q Query, fs core.FindingSet) (core.PackageDecisions, error) {
	if len(fs.ByVersion) != len(q.Versions) {
		return core.PackageDecisions{}, fmt.Errorf("policy: findings for %s answered %d versions of %d", q.Package.Name, len(fs.ByVersion), len(q.Versions))
	}
	// The source judged its data's age with whatever MaxDataAge was current during Lookup. A
	// change since then must not let data older than this snapshot's limit read as current.
	forceStale := !fs.AsOf.IsZero() && s.cfg.Now().Sub(fs.AsOf) > snap.maxDataAge(q.Package.Ecosystem)
	return snap.decideWithStale(q, fs, forceStale), nil
}

// DecideMany decides all queries against one policy snapshot, in input order.
func (s *Service) DecideMany(ctx context.Context, qs []Query) ([]core.PackageDecisions, error) {
	if len(qs) == 0 {
		return nil, nil
	}
	snap := s.Current()
	now := s.cfg.Now()
	out := make([]core.PackageDecisions, len(qs))
	byEco := map[core.Ecosystem][]int{}
	for i, q := range qs {
		if err := s.checkQuery(q); err != nil {
			return nil, err
		}
		byEco[q.Package.Ecosystem] = append(byEco[q.Package.Ecosystem], i)
	}
	for eco, idxs := range byEco {
		bqs := make([]findings.BatchQuery, len(idxs))
		for j, idx := range idxs {
			bqs[j] = findings.BatchQuery{Package: qs[idx].Package, Versions: qs[idx].Versions}
		}
		fss, err := findings.LookupBatch(ctx, s.cfg.Findings(eco), bqs)
		if err != nil {
			return nil, fmt.Errorf("policy: findings for %s: %w", eco, err)
		}
		for j, idx := range idxs {
			q := qs[idx]
			if q.At.IsZero() {
				q.At = now
			}
			out[idx], err = s.decideFindings(snap, q, fss[j])
			if err != nil {
				return nil, err
			}
		}
	}
	return out, nil
}

// memoKey identifies the inputs of one version's decision. Lookup shares one Findings slice
// among versions with the same findings, so the slice's start and length stand for the set.
type memoKey struct {
	state    core.DataState
	findings *core.Finding
	n        int
	rules    string // indexes of the matching candidates
}

func (s *Snapshot) decide(q Query, fs core.FindingSet) core.PackageDecisions {
	return s.decideWithStale(q, fs, false)
}

func (s *Snapshot) decideWithStale(q Query, fs core.FindingSet, forceStale bool) core.PackageDecisions {
	out := core.PackageDecisions{
		Package:     q.Package,
		PolicyGen:   s.gen,
		FindingsGen: fs.Gen,
		DataAsOf:    fs.AsOf,
		Decisions:   make([]core.Decision, len(q.Versions)),
	}
	cands := s.candidates(q.Repo, q.Package, q.Consumer, q.At)
	t := s.terms(q)

	var (
		noFindDecision [5]core.Decision
		noFindReady    [5]bool
		memo           map[memoKey]core.Decision
	)

	if len(cands) == 0 {
		for i, v := range q.Versions {
			vf := fs.ByVersion[i]
			state := vf.State
			if forceStale && (state == core.Complete || state == core.Unparseable) {
				state = core.Stale
			}
			var d core.Decision
			if len(vf.Findings) == 0 && int(state) < len(noFindReady) {
				if !noFindReady[state] {
					noFindDecision[state] = t.decide(state, nil, nil)
					noFindReady[state] = true
				}
				d = noFindDecision[state]
			} else {
				k := memoKey{state: state, n: len(vf.Findings)}
				if len(vf.Findings) > 0 {
					k.findings = &vf.Findings[0]
				}
				var ok bool
				if memo != nil {
					d, ok = memo[k]
				}
				if !ok {
					if memo == nil {
						memo = map[memoKey]core.Decision{}
					}
					d = t.decide(state, vf.Findings, nil)
					memo[k] = d
				}
			}
			d.Version = v
			out.Decisions[i] = d
		}
		return out
	}

	c, _ := comparerFor(q.Package.Ecosystem)
	var key []byte
	var matched []*entry
	for i, v := range q.Versions {
		vf := fs.ByVersion[i]
		state := vf.State
		if forceStale && (state == core.Complete || state == core.Unparseable) {
			state = core.Stale
		}
		key, matched = key[:0], matched[:0]
		var (
			pv     vercmp.Version
			perr   error
			parsed bool
		)
		for j, e := range cands {
			vs := e.rule.Target.Versions
			in := vs.All
			if !in && len(vs.Exact) > 0 {
				if e.exactStrings != nil {
					_, in = e.exactStrings[v.Version]
				} else {
					in = slices.Contains(vs.Exact, v.Version)
				}
			}
			if !in && (e.exact != nil || e.ranges != nil) {
				if !parsed {
					pv, perr = c.Parse(v.Version)
					parsed = true
				}
				if perr == nil && e.exact != nil {
					in, _ = e.exact.Contains(pv)
				}
				if !in && e.ranges != nil {
					var err error
					if perr == nil {
						in, err = e.ranges.Contains(pv)
					}
					if !in && (perr != nil || err != nil) && state == core.Complete {
						// The rule may hold this version, so its decision cannot be complete.
						state = core.Unparseable
					}
				}
			}
			if in {
				key = binary.AppendUvarint(key, uint64(j))
				matched = append(matched, e)
			}
		}
		var d core.Decision
		if len(matched) == 0 && len(vf.Findings) == 0 && int(state) < len(noFindReady) {
			if !noFindReady[state] {
				noFindDecision[state] = t.decide(state, nil, nil)
				noFindReady[state] = true
			}
			d = noFindDecision[state]
		} else {
			k := memoKey{state: state, n: len(vf.Findings), rules: string(key)}
			if len(vf.Findings) > 0 {
				k.findings = &vf.Findings[0]
			}
			var ok bool
			if memo != nil {
				d, ok = memo[k]
			}
			if !ok {
				if memo == nil {
					memo = map[memoKey]core.Decision{}
				}
				d = t.decide(state, vf.Findings, matched)
				memo[k] = d
			}
		}
		d.Version = v
		out.Decisions[i] = d
	}
	return out
}

// terms are the settings that apply to one query.
type terms struct {
	hard       []core.FindingClass
	thresholds core.Thresholds
	failure    core.FailureMode
	precedence core.Precedence
	enforced   bool
}

func (s *Snapshot) terms(q Query) terms {
	st := s.settings
	th, ok := st.Thresholds[q.Package.Ecosystem]
	if !ok {
		th = st.Thresholds[""]
	}
	fm, ok := st.FailureMode[q.Package.Ecosystem]
	if !ok {
		fm = st.FailureMode[""]
	}
	return terms{st.HardBlockClasses, th, fm, st.Precedence, !st.ReportOnly[q.Repo]}
}

// decide runs the steps of section 3.4 for one version: the hard floor, then rules ordered by
// precedence, then the baseline thresholds, then completeness. Report-only is t.enforced.
func (t terms) decide(state core.DataState, fs []core.Finding, rules []*entry) core.Decision {
	d := core.Decision{Enforced: t.enforced, Data: state, Findings: fs}
	var hard, ordinary []*entry
	for _, e := range rules {
		if e.rule.Action == core.BlockHard {
			hard = append(hard, e)
		} else {
			ordinary = append(ordinary, e)
		}
	}
	t.sort(hard)
	t.sort(ordinary)

	switch f := t.hardFinding(fs); {
	case f != nil:
		d.Effect, d.Basis, d.Reason = core.EffectBlock, core.ByHardBlock, core.ReasonCode(classNames[f.Class])
		d.Matched = t.trace(nil, nil, append(hard, ordinary...))
	case len(hard) > 0:
		d.Effect, d.Basis, d.Reason, d.Rule = core.EffectBlock, core.ByHardBlock, "rule_block_hard", hard[0].rule.ID
		d.Matched = t.trace(hard[0], hard, ordinary)
	case len(ordinary) > 0:
		w := ordinary[0]
		d.Basis, d.Rule = core.ByRule, w.rule.ID
		d.Effect, d.Reason = core.EffectBlock, "rule_block"
		if w.rule.Action == core.Allow {
			d.Effect, d.Reason = core.EffectAllow, "rule_allow"
		}
		d.Matched = t.trace(w, ordinary, nil)
	default:
		d.Basis = core.ByBaseline
		d.Effect, d.Reason = t.baseline(fs)
	}

	// A known reason to block beats incomplete data. Otherwise incomplete data decides, and an
	// allow rule does not waive it.
	if d.Effect == core.EffectBlock || state == core.Complete {
		return d
	}
	d.Basis = core.ByUnverified
	if t.failure == core.FailClosed {
		d.Effect, d.Reason, d.Rule = core.EffectBlock, unverifiedReasons[state], ""
		for i := range d.Matched {
			if d.Matched[i].Outcome == core.Won {
				d.Matched[i].Outcome = core.Overridden
			}
		}
		return d
	}
	d.Reason = passThroughReasons[state]
	return d
}

func (t terms) hardFinding(fs []core.Finding) *core.Finding {
	for i := range fs {
		if slices.Contains(t.hard, fs[i].Class) {
			return &fs[i]
		}
	}
	return nil
}

// baseline compares the highest finding severity with the thresholds. An unrated finding counts
// as UnratedAs, and never reaches a threshold when UnratedAs is unset.
func (t terms) baseline(fs []core.Finding) (core.Effect, core.ReasonCode) {
	if len(fs) == 0 {
		return core.EffectAllow, "no_findings"
	}
	var top *core.Finding
	var topSev core.Severity
	for i := range fs {
		sev := fs[i].Severity
		if sev == core.SeverityUnrated {
			sev = t.thresholds.UnratedAs
		}
		if top == nil || sev > topSev {
			top, topSev = &fs[i], sev
		}
	}
	reason := severityReasons[top.Severity]
	switch th := t.thresholds; {
	case th.BlockAt != 0 && topSev >= th.BlockAt:
		return core.EffectBlock, reason
	case th.WarnAt != 0 && topSev >= th.WarnAt:
		return core.EffectWarn, reason
	}
	return core.EffectAllow, "below_threshold"
}

// sort orders rules best first under the precedence.
func (t terms) sort(es []*entry) {
	slices.SortFunc(es, func(a, b *entry) int {
		r, _ := t.compare(a, b)
		return r
	})
}

// compare returns a negative number when a ranks above b, and the criterion that separated
// them. Rules that tie on every criterion are ordered by ID, and the criterion is unset.
func (t terms) compare(a, b *entry) (int, core.Criterion) {
	for _, c := range t.precedence {
		var r int
		switch c {
		case core.MoreSpecificTarget:
			r = slices.Compare(b.spec[:], a.spec[:])
		case core.NarrowerScope:
			r = cmp.Compare(b.rule.Scope.Kind, a.rule.Scope.Kind)
		case core.BlockOverAllow:
			r = cmp.Compare(blocks(b), blocks(a))
		case core.NewerRule:
			r = b.rule.Created.Compare(a.rule.Created)
		}
		if r != 0 {
			return r, c
		}
	}
	return cmp.Compare(a.rule.ID, b.rule.ID), 0
}

func blocks(e *entry) int {
	if e.rule.Action == core.Allow {
		return 0
	}
	return 1
}

// trace lists every matching rule. winner won, each other rule in peers lost to it on the
// criterion that separated them, and every rule in overridden was set aside by the hard floor.
func (t terms) trace(winner *entry, peers, overridden []*entry) []core.RuleMatch {
	out := make([]core.RuleMatch, 0, len(peers)+len(overridden))
	for _, e := range peers {
		m := core.RuleMatch{Rule: e.rule.ID, Action: e.rule.Action, Outcome: core.Won}
		if e != winner {
			m.Outcome = core.Lost
			_, m.LostOn = t.compare(winner, e)
		}
		out = append(out, m)
	}
	for _, e := range overridden {
		out = append(out, core.RuleMatch{Rule: e.rule.ID, Action: e.rule.Action, Outcome: core.Overridden})
	}
	return out
}

var (
	unverifiedReasons = [...]core.ReasonCode{
		core.Complete:    "unverified_complete",
		core.Pending:     "unverified_pending",
		core.Stale:       "unverified_stale",
		core.Unavailable: "unverified_unavailable",
		core.Unparseable: "unverified_unparseable",
	}
	passThroughReasons = [...]core.ReasonCode{
		core.Complete:    "pass_through_complete",
		core.Pending:     "pass_through_pending",
		core.Stale:       "pass_through_stale",
		core.Unavailable: "pass_through_unavailable",
		core.Unparseable: "pass_through_unparseable",
	}
	severityReasons = [...]core.ReasonCode{
		core.SeverityUnrated:  "severity_unrated",
		core.SeverityLow:      "severity_low",
		core.SeverityMedium:   "severity_medium",
		core.SeverityHigh:     "severity_high",
		core.SeverityCritical: "severity_critical",
	}
)
