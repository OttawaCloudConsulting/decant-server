// SPDX-License-Identifier: AGPL-3.0-or-later

package policy

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/OttawaCloudConsulting/decant-server/internal/core"
)

// The JSON form of rules, settings and decisions is one codec, used by the API, by the
// policy_rule and policy_state rows, and by audit details. Each name table is indexed by the
// enum's value, and index 0, the unset value, is "".
var (
	actionNames    = []string{core.Allow: "allow", core.Block: "block", core.BlockHard: "block_hard"}
	scopeNames     = []string{core.ScopeEveryone: "everyone", core.ScopeAnonymous: "anonymous", core.ScopeGroup: "group", core.ScopeConsumer: "consumer", core.ScopeCredential: "credential"}
	nameKindNames  = []string{core.NameAny: "any", core.NameExact: "exact", core.NamePrefix: "prefix"}
	criterionNames = []string{core.MoreSpecificTarget: "more_specific_target", core.NarrowerScope: "narrower_scope", core.BlockOverAllow: "block_over_allow", core.NewerRule: "newer_rule"}
	failureNames   = []string{core.FailOpen: "fail_open", core.FailClosed: "fail_closed"}
	classNames     = []string{core.Malware: "malware", core.Vulnerability: "vulnerability"}
	severityNames  = []string{core.SeverityUnrated: "unrated", core.SeverityLow: "low", core.SeverityMedium: "medium", core.SeverityHigh: "high", core.SeverityCritical: "critical"}
	effectNames    = []string{core.EffectAllow: "allow", core.EffectWarn: "warn", core.EffectBlock: "block"}
	basisNames     = []string{core.ByHardBlock: "hard_block", core.ByRule: "rule", core.ByBaseline: "baseline", core.ByUnverified: "unverified"}
	stateNames     = []string{core.Complete: "complete", core.Pending: "pending", core.Stale: "stale", core.Unavailable: "unavailable", core.Unparseable: "unparseable"}
	outcomeNames   = []string{core.Won: "won", core.Lost: "lost", core.Overridden: "overridden"}
)

type (
	action       core.Action
	scopeKind    core.ScopeKind
	nameKind     core.NameMatchKind
	criterion    core.Criterion
	failureMode  core.FailureMode
	findingClass core.FindingClass
	severity     core.Severity
	effect       core.Effect
	basis        core.Basis
	dataState    core.DataState
	outcome      core.MatchOutcome
	duration     time.Duration
)

func (v action) MarshalText() ([]byte, error)        { return nameOf(actionNames, v) }
func (v *action) UnmarshalText(b []byte) error       { return valueOf(actionNames, b, v) }
func (v scopeKind) MarshalText() ([]byte, error)     { return nameOf(scopeNames, v) }
func (v *scopeKind) UnmarshalText(b []byte) error    { return valueOf(scopeNames, b, v) }
func (v nameKind) MarshalText() ([]byte, error)      { return nameOf(nameKindNames, v) }
func (v *nameKind) UnmarshalText(b []byte) error     { return valueOf(nameKindNames, b, v) }
func (v criterion) MarshalText() ([]byte, error)     { return nameOf(criterionNames, v) }
func (v *criterion) UnmarshalText(b []byte) error    { return valueOf(criterionNames, b, v) }
func (v failureMode) MarshalText() ([]byte, error)   { return nameOf(failureNames, v) }
func (v *failureMode) UnmarshalText(b []byte) error  { return valueOf(failureNames, b, v) }
func (v findingClass) MarshalText() ([]byte, error)  { return nameOf(classNames, v) }
func (v *findingClass) UnmarshalText(b []byte) error { return valueOf(classNames, b, v) }
func (v severity) MarshalText() ([]byte, error)      { return nameOf(severityNames, v) }
func (v *severity) UnmarshalText(b []byte) error     { return valueOf(severityNames, b, v) }
func (v effect) MarshalText() ([]byte, error)        { return nameOf(effectNames, v) }
func (v basis) MarshalText() ([]byte, error)         { return nameOf(basisNames, v) }
func (v dataState) MarshalText() ([]byte, error)     { return nameOf(stateNames, v) }
func (v outcome) MarshalText() ([]byte, error)       { return nameOf(outcomeNames, v) }

func (d duration) MarshalText() ([]byte, error) { return []byte(time.Duration(d).String()), nil }

func (d *duration) UnmarshalText(b []byte) error {
	v, err := time.ParseDuration(string(b))
	*d = duration(v)
	return err
}

func nameOf[T ~uint8](names []string, v T) ([]byte, error) {
	if int(v) >= len(names) {
		return nil, fmt.Errorf("policy: no name for value %d", v)
	}
	return []byte(names[v]), nil
}

func valueOf[T ~uint8](names []string, b []byte, v *T) error {
	i := slices.Index(names, string(b))
	if i < 0 {
		return fmt.Errorf("%q is not one of %s", b, oneOf(names))
	}
	*v = T(i)
	return nil
}

func oneOf(names []string) string { return strings.Join(names[1:], ", ") }

// valid reports whether v is set and has a name.
func valid[T ~uint8](names []string, v T) bool { return v > 0 && int(v) < len(names) }

// strict decodes b into v and fails on a field that v does not have.
func strict(b []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	return dec.Decode(v)
}

// RuleJSON is core.Rule in its JSON form.
// FailureModeName is m's name in the settings' JSON.
func FailureModeName(m core.FailureMode) string { return failureNames[m] }

type RuleJSON core.Rule

func (r RuleJSON) MarshalJSON() ([]byte, error) {
	t := r.Target
	return json.Marshal(ruleDoc{
		ID: r.ID,
		Target: targetDoc{
			Ecosystem: t.Ecosystem,
			Repo:      t.Repo,
			Name:      nameDoc{nameKind(t.Name.Kind), t.Name.Value},
			Versions:  versionsOf(t.Versions),
		},
		Scope:   scopeDoc{scopeKind(r.Scope.Kind), r.Scope.ID},
		Action:  action(r.Action),
		Reason:  r.Reason,
		Author:  r.Author,
		Origin:  r.Origin,
		Created: r.Created,
		Expires: r.Expires,
	})
}

func (r *RuleJSON) UnmarshalJSON(b []byte) error {
	var d ruleDoc
	if err := strict(b, &d); err != nil {
		return err
	}
	*r = RuleJSON{
		ID: d.ID,
		Target: core.Target{
			Ecosystem: d.Target.Ecosystem,
			Repo:      d.Target.Repo,
			Name:      core.NameMatch{Kind: core.NameMatchKind(d.Target.Name.Kind), Value: d.Target.Name.Value},
			Versions:  d.Target.Versions.set(),
		},
		Scope:   core.Scope{Kind: core.ScopeKind(d.Scope.Kind), ID: d.Scope.ID},
		Action:  core.Action(d.Action),
		Reason:  d.Reason,
		Author:  d.Author,
		Origin:  d.Origin,
		Created: d.Created,
		Expires: d.Expires,
	}
	return nil
}

type ruleDoc struct {
	ID      core.RuleID  `json:"id,omitzero"`
	Target  targetDoc    `json:"target"`
	Scope   scopeDoc     `json:"scope"`
	Action  action       `json:"action"`
	Reason  string       `json:"reason,omitzero"`
	Author  core.ActorID `json:"author,omitzero"`
	Origin  string       `json:"origin,omitzero"`
	Created time.Time    `json:"created,omitzero"`
	Expires time.Time    `json:"expires,omitzero"`
}

type targetDoc struct {
	Ecosystem core.Ecosystem `json:"ecosystem,omitzero"`
	Repo      core.RepoID    `json:"repository,omitzero"`
	Name      nameDoc        `json:"name"`
	Versions  versionsDoc    `json:"versions"`
}

type nameDoc struct {
	Kind  nameKind `json:"kind"`
	Value string   `json:"value,omitzero"`
}

type scopeDoc struct {
	Kind scopeKind `json:"kind"`
	ID   string    `json:"id,omitzero"`
}

type versionsDoc struct {
	All    bool       `json:"all,omitzero"`
	Exact  []string   `json:"exact,omitzero"`
	Ranges []rangeDoc `json:"ranges,omitzero"`
}

type rangeDoc struct {
	Introduced   string `json:"introduced,omitzero"`
	Fixed        string `json:"fixed,omitzero"`
	LastAffected string `json:"last_affected,omitzero"`
}

func versionsOf(s core.VersionSet) versionsDoc {
	d := versionsDoc{All: s.All, Exact: s.Exact}
	for _, r := range s.Ranges {
		d.Ranges = append(d.Ranges, rangeDoc(r))
	}
	return d
}

func (d versionsDoc) set() core.VersionSet {
	s := core.VersionSet{All: d.All, Exact: d.Exact}
	for _, r := range d.Ranges {
		s.Ranges = append(s.Ranges, core.VersionRange(r))
	}
	return s
}

// SettingsJSON is core.Settings in its JSON form. Decoding requires every field, because a PUT
// replaces the whole document: an omitted hard_block_classes must not quietly remove the
// malware floor.
type SettingsJSON core.Settings

type settingsDoc struct {
	HardBlockClasses *[]findingClass                   `json:"hard_block_classes"`
	Thresholds       *map[core.Ecosystem]thresholdsDoc `json:"thresholds"`
	Precedence       *[]criterion                      `json:"precedence"`
	FailureMode      *map[core.Ecosystem]failureMode   `json:"failure_mode"`
	MaxDataAge       *dataAges                         `json:"max_data_age"`
	ReportOnly       *map[core.RepoID]bool             `json:"report_only"`
}

// dataAges is max_data_age. A single duration, stored or submitted, is read as the default
// entry.
type dataAges map[core.Ecosystem]duration

func (a *dataAges) UnmarshalJSON(b []byte) error {
	if len(b) > 0 && b[0] == '"' {
		var d duration
		if err := json.Unmarshal(b, &d); err != nil {
			return err
		}
		*a = dataAges{"": d}
		return nil
	}
	return json.Unmarshal(b, (*map[core.Ecosystem]duration)(a))
}

type thresholdsDoc struct {
	BlockAt   severity `json:"block_at,omitzero"`
	WarnAt    severity `json:"warn_at,omitzero"`
	UnratedAs severity `json:"unrated_as,omitzero"`
}

func (s SettingsJSON) MarshalJSON() ([]byte, error) {
	classes := make([]findingClass, len(s.HardBlockClasses))
	for i, c := range s.HardBlockClasses {
		classes[i] = findingClass(c)
	}
	thresholds := make(map[core.Ecosystem]thresholdsDoc, len(s.Thresholds))
	for e, t := range s.Thresholds {
		thresholds[e] = thresholdsDoc{severity(t.BlockAt), severity(t.WarnAt), severity(t.UnratedAs)}
	}
	precedence := make([]criterion, len(s.Precedence))
	for i, c := range s.Precedence {
		precedence[i] = criterion(c)
	}
	failure := make(map[core.Ecosystem]failureMode, len(s.FailureMode))
	for e, m := range s.FailureMode {
		failure[e] = failureMode(m)
	}
	reportOnly := make(map[core.RepoID]bool, len(s.ReportOnly))
	for r, on := range s.ReportOnly {
		reportOnly[r] = on
	}
	ages := make(dataAges, len(s.MaxDataAge))
	for e, d := range s.MaxDataAge {
		ages[e] = duration(d)
	}
	return json.Marshal(settingsDoc{&classes, &thresholds, &precedence, &failure, &ages, &reportOnly})
}

func (s *SettingsJSON) UnmarshalJSON(b []byte) error {
	var d settingsDoc
	if err := strict(b, &d); err != nil {
		return err
	}
	var missing []string
	for _, f := range []struct {
		name string
		set  bool
	}{
		{"hard_block_classes", d.HardBlockClasses != nil},
		{"thresholds", d.Thresholds != nil},
		{"precedence", d.Precedence != nil},
		{"failure_mode", d.FailureMode != nil},
		{"max_data_age", d.MaxDataAge != nil},
		{"report_only", d.ReportOnly != nil},
	} {
		if !f.set {
			missing = append(missing, f.name)
		}
	}
	if len(missing) > 0 {
		return fmt.Errorf("settings replace the whole document, so every field is required; missing %s", strings.Join(missing, ", "))
	}
	if len(*d.Precedence) != len(core.Precedence{}) {
		return errors.New("precedence must list each criterion once")
	}
	out := core.Settings{
		HardBlockClasses: make([]core.FindingClass, len(*d.HardBlockClasses)),
		Thresholds:       make(map[core.Ecosystem]core.Thresholds, len(*d.Thresholds)),
		FailureMode:      make(map[core.Ecosystem]core.FailureMode, len(*d.FailureMode)),
		MaxDataAge:       make(map[core.Ecosystem]time.Duration, len(*d.MaxDataAge)),
		ReportOnly:       *d.ReportOnly,
	}
	for i, c := range *d.HardBlockClasses {
		out.HardBlockClasses[i] = core.FindingClass(c)
	}
	for e, t := range *d.Thresholds {
		out.Thresholds[e] = core.Thresholds{BlockAt: core.Severity(t.BlockAt), WarnAt: core.Severity(t.WarnAt), UnratedAs: core.Severity(t.UnratedAs)}
	}
	for i, c := range *d.Precedence {
		out.Precedence[i] = core.Criterion(c)
	}
	for e, m := range *d.FailureMode {
		out.FailureMode[e] = core.FailureMode(m)
	}
	for e, age := range *d.MaxDataAge {
		out.MaxDataAge[e] = time.Duration(age)
	}
	*s = SettingsJSON(out)
	return nil
}

// DecisionsJSON is core.PackageDecisions in its JSON form, for explain. It adds each decision's
// Withhold, the one question the gateway asks of it.
type DecisionsJSON core.PackageDecisions

type decisionsDoc struct {
	Package     packageDoc    `json:"package"`
	PolicyGen   uint64        `json:"policy_generation"`
	FindingsGen uint64        `json:"findings_generation"`
	DataAsOf    time.Time     `json:"data_as_of,omitzero"`
	Decisions   []decisionDoc `json:"decisions"`
}

type packageDoc struct {
	Ecosystem core.Ecosystem `json:"ecosystem"`
	Name      string         `json:"name"`
}

type decisionDoc struct {
	Version  string          `json:"version"`
	Digest   string          `json:"digest,omitzero"`
	Effect   effect          `json:"effect"`
	Enforced bool            `json:"enforced"`
	Withhold bool            `json:"withhold"`
	Basis    basis           `json:"basis"`
	Reason   core.ReasonCode `json:"reason"`
	Rule     core.RuleID     `json:"rule,omitzero"`
	Data     dataState       `json:"data"`
	Findings []findingDoc    `json:"findings"`
	Matched  []matchDoc      `json:"matched"`
}

type findingDoc struct {
	ID       string       `json:"id"`
	Class    findingClass `json:"class"`
	Severity severity     `json:"severity"`
	Summary  string       `json:"summary,omitzero"`
	URL      string       `json:"url,omitzero"`
	Aliases  []string     `json:"aliases,omitzero"`
	FixedIn  []string     `json:"fixed_in,omitzero"`
	Source   string       `json:"source,omitzero"`
	Affected versionsDoc  `json:"affected"`
}

type matchDoc struct {
	Rule    core.RuleID `json:"rule"`
	Action  action      `json:"action"`
	Outcome outcome     `json:"outcome"`
	LostOn  criterion   `json:"lost_on,omitzero"`
}

func (p DecisionsJSON) MarshalJSON() ([]byte, error) {
	return json.Marshal(p.doc())
}

type ExplainJSON struct {
	decisionsDoc
	DecidingReasons map[core.RuleID]string `json:"rules"`
}

func (s *Snapshot) ExplainJSON(pd core.PackageDecisions) ExplainJSON {
	out := ExplainJSON{DecisionsJSON(pd).doc(), make(map[core.RuleID]string)}
	for _, d := range pd.Decisions {
		if d.Rule == "" {
			continue
		}
		i, ok := slices.BinarySearchFunc(s.rules, d.Rule, func(r core.Rule, id core.RuleID) int { return strings.Compare(string(r.ID), string(id)) })
		if ok {
			out.DecidingReasons[d.Rule] = s.rules[i].Reason
		}
	}
	return out
}

func (p DecisionsJSON) doc() decisionsDoc {
	out := decisionsDoc{
		Package:     packageDoc{p.Package.Ecosystem, p.Package.Name},
		PolicyGen:   p.PolicyGen,
		FindingsGen: p.FindingsGen,
		DataAsOf:    p.DataAsOf,
		Decisions:   make([]decisionDoc, len(p.Decisions)),
	}
	for i, d := range p.Decisions {
		doc := decisionDoc{
			Version:  d.Version.Version,
			Digest:   d.Version.Digest,
			Effect:   effect(d.Effect),
			Enforced: d.Enforced,
			Withhold: d.Withhold(),
			Basis:    basis(d.Basis),
			Reason:   d.Reason,
			Rule:     d.Rule,
			Data:     dataState(d.Data),
			Findings: make([]findingDoc, len(d.Findings)),
			Matched:  make([]matchDoc, len(d.Matched)),
		}
		for j, f := range d.Findings {
			doc.Findings[j] = findingDoc{
				ID: f.ID, Class: findingClass(f.Class), Severity: severity(f.Severity), Summary: f.Summary, URL: f.URL,
				Aliases: f.Aliases, FixedIn: f.FixedIn, Source: f.Source, Affected: versionsOf(f.Affected),
			}
		}
		for j, m := range d.Matched {
			doc.Matched[j] = matchDoc{m.Rule, action(m.Action), outcome(m.Outcome), criterion(m.LostOn)}
		}
		out.Decisions[i] = doc
	}
	return out
}

func DataStateName(state core.DataState) string {
	return stateNames[state]
}
